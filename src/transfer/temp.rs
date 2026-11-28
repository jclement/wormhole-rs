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

    /// Creates a new, empty directory `dir/.{stem}.{random}.part`.
    pub fn create_dir(dir: &Path, stem: &str) -> io::Result<TempPath> {
        for _ in 0..16 {
            let path = dir.join(random_name(stem));
            match fs::create_dir(&path) {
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
    /// set, an existing `target` is an error (checked just before the rename; the caller
    /// has already refused existing destinations, this closes most of the race).
    pub fn persist(mut self, target: &Path, overwrite: bool) -> io::Result<()> {
        if !overwrite && fs::symlink_metadata(target).is_ok() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("refusing to overwrite {}", target.display()),
            ));
        }
        fs::rename(&self.path, target)?;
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
}
