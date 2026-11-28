//! Temporary files and directories that delete themselves unless persisted.
//!
//! Every byte a receiver writes goes to a temporary name next to the destination and is
//! renamed into place only after the transfer is verified, so an error, a rejected hash or a
//! Ctrl-C (which drops the transfer future) never leaves a partial file behind. The sender's
//! directory zip uses the same guard in the system temp directory.
//!
//! This is ~60 lines rather than the `tempfile` crate because we need exactly two
//! operations, both in a caller-chosen directory, and nothing else.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

use rand::Rng;

/// A path that is removed (file or whole directory tree) when dropped, unless
/// [`TempPath::persist`] moved it into place first.
#[derive(Debug)]
pub struct TempPath {
    path: PathBuf,
    is_dir: bool,
    armed: bool,
}

impl TempPath {
    /// Creates a new, empty file `dir/.{stem}.{random}.part`, readable only by us, and
    /// returns it opened for writing. Fails rather than reuse an existing name.
    pub fn create_file(dir: &Path, stem: &str) -> io::Result<(TempPath, File)> {
        for _ in 0..16 {
            let path = dir.join(random_name(stem));
            let mut options = OpenOptions::new();
            options.write(true).read(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
            match options.open(&path) {
                Ok(file) => return Ok((Self::armed(path, false), file)),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not find an unused temporary name",
        ))
    }

    /// Creates a new, empty directory `dir/.{stem}.{random}.part`, accessible only by us
    /// from the moment it exists (mode 0700 on Unix): received files are staged in it before
    /// their final permissions are known (finding 4).
    pub fn create_dir(dir: &Path, stem: &str) -> io::Result<TempPath> {
        for _ in 0..16 {
            let path = dir.join(random_name(stem));
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
            match builder.create(&path) {
                Ok(()) => return Ok(Self::armed(path, true)),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not find an unused temporary name",
        ))
    }

    /// Where the temporary file or directory is.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Renames the temporary path to `target` and disarms the guard. Unless `overwrite` is
    /// set, an existing `target` (file, directory or symlink) is an `AlreadyExists` error,
    /// decided atomically by the kernel where it can be (see [`rename_no_replace`]).
    pub fn persist(mut self, target: &Path, overwrite: bool) -> io::Result<()> {
        if overwrite {
            fs::rename(&self.path, target)?;
        } else {
            rename_no_replace(&self.path, target, self.is_dir)?;
        }
        self.armed = false;
        Ok(())
    }

    fn armed(path: PathBuf, is_dir: bool) -> Self {
        TempPath {
            path,
            is_dir,
            armed: true,
        }
    }
}

impl Drop for TempPath {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        // Best effort: there is nobody to report a cleanup failure to.
        let _ = if self.is_dir {
            fs::remove_dir_all(&self.path)
        } else {
            fs::remove_file(&self.path)
        };
    }
}

/// Moves `from` to `to`, failing with `AlreadyExists` if `to` exists, without the
/// check-then-rename race (finding 6):
///
/// - Linux (`renameat2(RENAME_NOREPLACE)`) and macOS (`renamex_np(RENAME_EXCL)`), via rustix:
///   atomic for files and directories. A filesystem without support (`EINVAL`/`ENOTSUP`, e.g.
///   some network mounts) falls through to the next rule.
/// - Elsewhere, and on that fallback, a regular file is hard-linked to `to` (`link` never
///   replaces, so it is atomic too) and then unlinked from `from`.
/// - A directory with no atomic rename is refused with `Unsupported` on Unix (other Unixes,
///   or the fallback), because nothing short of that primitive stops a racer's empty
///   directory being replaced (finding r2#8). On Windows the plain rename is used: it never
///   replaces an existing directory or makes a directory replace a file.
fn rename_no_replace(from: &Path, to: &Path, is_dir: bool) -> io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    {
        use rustix::fs::{CWD, RenameFlags, renameat_with};
        match renameat_with(CWD, from, CWD, to, RenameFlags::NOREPLACE) {
            Ok(()) => return Ok(()),
            Err(err) if err == rustix::io::Errno::INVAL || err == rustix::io::Errno::NOTSUP => {}
            Err(err) => return Err(err.into()),
        }
    }
    rename_without_atomic(from, to, is_dir, &|| {})
}

/// The no-atomic-rename half of [`rename_no_replace`]. `before_publish` runs just before
/// the step that publishes; tests use it to play the racer.
fn rename_without_atomic(
    from: &Path,
    to: &Path,
    is_dir: bool,
    before_publish: &dyn Fn(),
) -> io::Result<()> {
    if !is_dir {
        before_publish();
        fs::hard_link(from, to)?;
        // The data is published; a leftover temp name is only clutter, and Drop is disarmed
        // by our caller only on success, so remove it here and ignore failure.
        let _ = fs::remove_file(from);
        return Ok(());
    }
    before_publish();
    publish_directory_without_atomic(from, to)
}

/// Windows: `MoveFileExW` never replaces an existing directory and never lets a directory
/// replace a file, so the plain rename is already no-replace for a directory.
#[cfg(windows)]
fn publish_directory_without_atomic(from: &Path, to: &Path) -> io::Result<()> {
    fs::rename(from, to)
}

/// Unix without an atomic no-replace rename: a plain `rename` silently replaces an empty
/// directory created a moment earlier, and checking first only narrows that window
/// (finding r2#8). Refuse instead of publishing with a weaker guarantee than we promise.
#[cfg(not(windows))]
fn publish_directory_without_atomic(_from: &Path, to: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        format!(
            "cannot safely create {}: this system or filesystem has no atomic no-replace \
             rename for directories; receive into a local Linux or macOS filesystem instead",
            to.display()
        ),
    ))
}

/// `.{stem}.{8 random hex}.part`; the stem is cut to keep the name well under NAME_MAX.
fn random_name(stem: &str) -> String {
    let stem: String = stem.chars().take(100).collect();
    format!(".{stem}.{:08x}.part", rand::thread_rng().r#gen::<u32>())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn dropped_temp_paths_disappear() {
        let dir = tempfile::tempdir().unwrap();
        let (temp, mut file) = TempPath::create_file(dir.path(), "x").unwrap();
        file.write_all(b"partial").unwrap();
        let path = temp.path().to_owned();
        assert!(path.exists());
        drop(temp);
        assert!(!path.exists());

        let temp = TempPath::create_dir(dir.path(), "d").unwrap();
        fs::write(temp.path().join("inner"), b"x").unwrap();
        let path = temp.path().to_owned();
        drop(temp);
        assert!(!path.exists());
    }

    #[test]
    fn persist_renames_and_refuses_to_clobber() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("final");
        let (temp, mut file) = TempPath::create_file(dir.path(), "final").unwrap();
        file.write_all(b"data").unwrap();
        temp.persist(&target, false).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"data");

        let (temp, _) = TempPath::create_file(dir.path(), "final").unwrap();
        let temp_path = temp.path().to_owned();
        assert!(temp.persist(&target, false).is_err());
        assert!(!temp_path.exists(), "a failed persist still cleans up");
        assert_eq!(fs::read(&target).unwrap(), b"data");

        let (temp, mut file) = TempPath::create_file(dir.path(), "final").unwrap();
        file.write_all(b"new").unwrap();
        temp.persist(&target, true).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"new");
    }

    /// Finding 6: publishers racing for one name must not clobber each other. Exactly one
    /// may win, and the target must hold the winner's bytes.
    #[test]
    fn racing_publishers_never_clobber() {
        use std::sync::{Arc, Barrier};
        const RACERS: usize = 8;
        for round in 0..100 {
            let dir = tempfile::tempdir().unwrap();
            let target = dir.path().join("final");
            let barrier = Arc::new(Barrier::new(RACERS));
            let handles: Vec<_> = (0..RACERS)
                .map(|n| {
                    let (temp, mut file) = TempPath::create_file(dir.path(), "final").unwrap();
                    file.write_all(format!("racer {n}").as_bytes()).unwrap();
                    let (barrier, target) = (Arc::clone(&barrier), target.clone());
                    std::thread::spawn(move || {
                        barrier.wait();
                        temp.persist(&target, false).is_ok().then_some(n)
                    })
                })
                .collect();
            let winners: Vec<usize> = handles
                .into_iter()
                .filter_map(|h| h.join().unwrap())
                .collect();
            assert_eq!(winners.len(), 1, "round {round}: winners {winners:?}");
            let content = fs::read_to_string(&target).unwrap();
            assert_eq!(content, format!("racer {}", winners[0]), "round {round}");
        }
    }

    /// A completed directory must not replace an empty directory created meanwhile.
    #[test]
    fn directories_do_not_replace_an_existing_empty_directory() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("tree");
        let temp = TempPath::create_dir(dir.path(), "tree").unwrap();
        fs::write(temp.path().join("inner"), b"x").unwrap();
        fs::create_dir(&target).unwrap();
        assert!(temp.persist(&target, false).is_err());
        assert_eq!(fs::read_dir(&target).unwrap().count(), 0);
    }

    /// Finding r2#8: without an atomic no-replace rename, publishing must never replace a
    /// path another process creates at the last moment: a file loses to a racing file, and
    /// a directory to a racing (empty) directory.
    #[test]
    fn fallback_never_replaces_a_racing_target() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("final");
        let (temp, mut file) = TempPath::create_file(dir.path(), "final").unwrap();
        file.write_all(b"ours").unwrap();
        let racer = || fs::write(&target, b"theirs").unwrap();
        assert!(rename_without_atomic(temp.path(), &target, false, &racer).is_err());
        assert_eq!(fs::read(&target).unwrap(), b"theirs");

        let target = dir.path().join("tree");
        let temp = TempPath::create_dir(dir.path(), "tree").unwrap();
        fs::write(temp.path().join("inner"), b"x").unwrap();
        let racer = || fs::create_dir(&target).unwrap();
        let result = rename_without_atomic(temp.path(), &target, true, &racer);
        assert!(result.is_err(), "the racer's directory was replaced");
        #[cfg(unix)]
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Unsupported);
        assert_eq!(
            fs::read_dir(&target).unwrap().count(),
            0,
            "racer's dir intact"
        );
        assert!(
            temp.path().join("inner").exists(),
            "staging kept for cleanup"
        );
    }
}
