//! Filesystem operations confined beneath one directory handle, for unpacking a received zip.
//!
//! Why this exists (review finding 4): extracting by path (`create_dir_all(root/a/b)`, then
//! `open(root/a/b/f)`) follows symlinks in every intermediate component. Anyone who can write
//! into the staging tree while we extract could swap `a` for a symlink and redirect later
//! entries outside it. On Unix every step here is relative to an open directory descriptor
//! and refuses to follow a symlink (`openat` with `O_NOFOLLOW | O_DIRECTORY`, `mkdirat`), so
//! a swapped component makes the entry fail instead of escaping. Everything is created
//! private (directories 0700, files 0600) from its first instant; the intended permissions
//! are applied by [`Beneath::set_mode`] once extraction is complete.
//!
//! The root handle keeps pointing at the same directory after it is renamed, which is how
//! final permissions are applied to a tree that has just been published.
//!
//! On non-Unix platforms the same API works by path with ordinary `std::fs` calls: Windows
//! has no portable no-follow `openat` in std, and creating symlinks there needs privileges
//! most attackers lack. That limitation is documented in DESIGN.md.

use std::fs::File;
use std::io;
use std::path::{Component, Path};

/// Mode for every directory we create while staging: owner only.
pub const PRIVATE_DIR_MODE: u32 = 0o700;
/// Mode for every file we create while staging: owner read/write only.
pub const PRIVATE_FILE_MODE: u32 = 0o600;
/// Random probe names tried before [`Beneath::default_dir_mode`] gives up.
#[cfg(unix)]
const PROBE_ATTEMPTS: usize = 16;

/// An open directory that every operation stays beneath.
#[derive(Debug)]
pub struct Beneath {
    #[cfg(unix)]
    root: rustix::fd::OwnedFd,
    #[cfg(not(unix))]
    root: std::path::PathBuf,
}

/// The plain-name components of a sanitised relative path; anything else is refused.
fn names(relative: &Path) -> io::Result<Vec<&std::ffi::OsStr>> {
    relative
        .components()
        .map(|component| match component {
            Component::Normal(name) => Ok(name),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("not a plain relative path: {}", relative.display()),
            )),
        })
        .collect()
}

#[cfg(unix)]
mod imp {
    use super::*;
    use rustix::fd::OwnedFd;
    use rustix::fs::{AtFlags, Mode, OFlags, fchmod, mkdirat, openat, statat};
    use rustix::io::Errno;

    const DIR_FLAGS: OFlags = OFlags::RDONLY
        .union(OFlags::DIRECTORY)
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC);

    impl Beneath {
        /// Opens `dir` (which must be a real directory, not a symlink to one).
        pub fn open(dir: &Path) -> io::Result<Beneath> {
            let root = openat(rustix::fs::CWD, dir, DIR_FLAGS, Mode::empty())?;
            Ok(Beneath { root })
        }

        /// Opens the directory `relative` (no component may be a symlink), creating missing
        /// components with mode 0700. Returns the handle and how many directories it made.
        fn walk(&self, relative: &Path, create: bool) -> io::Result<(OwnedFd, u64)> {
            let mut current = rustix::io::dup(&self.root)?;
            let mut created = 0;
            for name in names(relative)? {
                if create {
                    match mkdirat(&current, name, Mode::from_raw_mode(PRIVATE_DIR_MODE as _)) {
                        Ok(()) => created += 1,
                        Err(Errno::EXIST) => {}
                        Err(err) => return Err(err.into()),
                    }
                }
                // ELOOP or ENOTDIR here means the component is a symlink or a file: refuse.
                current = openat(&current, name, DIR_FLAGS, Mode::empty())?;
            }
            Ok((current, created))
        }

        /// `mkdir -p relative`, every new directory private. Returns how many it created.
        pub fn create_dir_all(&self, relative: &Path) -> io::Result<u64> {
            self.walk(relative, true).map(|(_, created)| created)
        }

        /// Creates the new file `relative` (mode 0600, never replacing anything, never
        /// following a symlink), creating its parents. Returns it and the directories made.
        pub fn create_file(&self, relative: &Path) -> io::Result<(File, u64)> {
            let (parent, name) = split(relative)?;
            let (dir, created) = self.walk(parent, true)?;
            let flags =
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            let fd = openat(
                &dir,
                name,
                flags,
                Mode::from_raw_mode(PRIVATE_FILE_MODE as _),
            )?;
            Ok((File::from(fd), created))
        }

        /// Sets the permission bits of `relative` (the root itself when empty), opening it
        /// without following symlinks.
        pub fn set_mode(&self, relative: &Path, mode: u32) -> io::Result<()> {
            let fd = if relative.as_os_str().is_empty() {
                rustix::io::dup(&self.root)?
            } else {
                let (parent, name) = split(relative)?;
                let (dir, _) = self.walk(parent, false)?;
                let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
                openat(&dir, name, flags, Mode::empty())?
            };
            fchmod(&fd, Mode::from_raw_mode(mode as _))?;
            Ok(())
        }

        /// The mode a plain `mkdir(0777)` gets here, i.e. `0777 & !umask`, found by making
        /// and removing a probe directory. Reading the umask directly would mean setting it,
        /// which races with every other thread creating files. The probe name is random and
        /// created exclusively (retried on a collision), so nothing already in the directory,
        /// such as a peer's archive entry, can stand in for it (finding r2#7).
        pub fn default_dir_mode(&self) -> io::Result<u32> {
            for _ in 0..PROBE_ATTEMPTS {
                let probe = format!(".wormhole-umask-probe.{:016x}", rand::random::<u64>());
                match mkdirat(&self.root, probe.as_str(), Mode::from_raw_mode(0o777)) {
                    Ok(()) => {}
                    Err(Errno::EXIST) => continue,
                    Err(err) => return Err(err.into()),
                }
                let stat = statat(&self.root, probe.as_str(), AtFlags::SYMLINK_NOFOLLOW);
                let _ = rustix::fs::unlinkat(&self.root, probe.as_str(), AtFlags::REMOVEDIR);
                return Ok(u32::from(stat?.st_mode as u16) & 0o777);
            }
            Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "could not find an unused name for the umask probe",
            ))
        }
    }
}

#[cfg(not(unix))]
mod imp {
    use super::*;

    impl Beneath {
        /// Opens `dir`.
        pub fn open(dir: &Path) -> io::Result<Beneath> {
            if !std::fs::symlink_metadata(dir)?.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "not a directory",
                ));
            }
            Ok(Beneath {
                root: dir.to_owned(),
            })
        }

        /// `mkdir -p relative`. Returns how many directories it created.
        pub fn create_dir_all(&self, relative: &Path) -> io::Result<u64> {
            let mut path = self.root.clone();
            let mut created = 0;
            for name in names(relative)? {
                path.push(name);
                match std::fs::create_dir(&path) {
                    Ok(()) => created += 1,
                    Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(err) => return Err(err),
                }
            }
            Ok(created)
        }

        /// Creates the new file `relative` and its parents.
        pub fn create_file(&self, relative: &Path) -> io::Result<(File, u64)> {
            let (parent, _) = split(relative)?;
            let created = self.create_dir_all(parent)?;
            let file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(self.root.join(relative))?;
            Ok((file, created))
        }

        /// Permission bits are not restored off Unix.
        pub fn set_mode(&self, _relative: &Path, _mode: u32) -> io::Result<()> {
            Ok(())
        }

        /// Unused off Unix.
        pub fn default_dir_mode(&self) -> io::Result<u32> {
            Ok(0o755)
        }
    }
}

/// Splits `relative` into its parent and final name; the name must be a plain component.
fn split(relative: &Path) -> io::Result<(&Path, &std::ffi::OsStr)> {
    match (relative.parent(), relative.file_name()) {
        (Some(parent), Some(name)) => Ok((parent, name)),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("not a plain relative path: {}", relative.display()),
        )),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    fn mode(path: &Path) -> u32 {
        fs::symlink_metadata(path).unwrap().permissions().mode() & 0o7777
    }

    #[test]
    fn everything_is_created_private() {
        let dir = tempfile::tempdir().unwrap();
        let root = Beneath::open(dir.path()).unwrap();
        let (mut file, created) = root.create_file(Path::new("a/b/c.txt")).unwrap();
        file.write_all(b"x").unwrap();
        assert_eq!(created, 2);
        assert_eq!(mode(&dir.path().join("a")), PRIVATE_DIR_MODE);
        assert_eq!(mode(&dir.path().join("a/b")), PRIVATE_DIR_MODE);
        assert_eq!(mode(&dir.path().join("a/b/c.txt")), PRIVATE_FILE_MODE);
        assert_eq!(root.create_dir_all(Path::new("a/b/d")).unwrap(), 1);
        assert!(
            root.create_file(Path::new("a/b/c.txt")).is_err(),
            "never replaces"
        );
    }

    /// The local race of finding 4, made deterministic: an intermediate component that is a
    /// symlink (as if swapped in mid-extraction) must stop the entry, not be followed.
    #[test]
    fn symlinked_components_are_never_followed() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let staging = dir.path().join("staging");
        fs::create_dir(&staging).unwrap();
        std::os::unix::fs::symlink(outside.path(), staging.join("a")).unwrap();
        let root = Beneath::open(&staging).unwrap();
        assert!(root.create_file(Path::new("a/evil.txt")).is_err());
        assert!(root.create_dir_all(Path::new("a/sub")).is_err());
        std::os::unix::fs::symlink(outside.path().join("target"), staging.join("f")).unwrap();
        assert!(root.create_file(Path::new("f")).is_err());
        assert!(root.set_mode(Path::new("a"), 0o777).is_err());
        assert_eq!(fs::read_dir(outside.path()).unwrap().count(), 0);
        // And the root itself must not be a symlink.
        assert!(Beneath::open(&staging.join("a")).is_err());
    }

    #[test]
    fn modes_follow_the_handle_across_a_rename() {
        let dir = tempfile::tempdir().unwrap();
        let staging = dir.path().join("staging");
        fs::create_dir(&staging).unwrap();
        let root = Beneath::open(&staging).unwrap();
        root.create_file(Path::new("f")).unwrap();
        let published = dir.path().join("published");
        fs::rename(&staging, &published).unwrap();
        root.set_mode(Path::new("f"), 0o444).unwrap();
        root.set_mode(Path::new(""), 0o750).unwrap();
        assert_eq!(mode(&published.join("f")), 0o444);
        assert_eq!(mode(&published), 0o750);
    }

    #[test]
    fn default_dir_mode_reflects_the_umask() {
        let dir = tempfile::tempdir().unwrap();
        let root = Beneath::open(dir.path()).unwrap();
        let probed = root.default_dir_mode().unwrap();
        let plain = dir.path().join("plain");
        fs::create_dir(&plain).unwrap();
        assert_eq!(probed, mode(&plain));
        assert_eq!(
            fs::read_dir(dir.path()).unwrap().count(),
            1,
            "probe removed"
        );
    }
}
