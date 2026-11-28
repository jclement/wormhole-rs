//! Where this binary came from, and replacing it in place.
//!
//! A binary that a package manager owns must not be overwritten behind its back: the manager's
//! records would then lie, and its next upgrade could fail or roll us back. So `update` first
//! classifies the running executable's canonical path ([`InstallKind`]) and only replaces
//! standalone installs; Homebrew and mise installs get the manager's own upgrade command, and
//! containers are told to pull a new image (replacing a file inside a container is lost on
//! the next start anyway).
//!
//! The replacement is atomic: the new binary is written to a temporary file in the same
//! directory, flushed to disk, given the old file's permissions, then renamed over the old
//! one, so a crash or a full disk leaves either the old binary or the new one, never half of
//! one. On Windows, where a running `.exe` cannot be overwritten, `self-replace` does the
//! equivalent dance.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};

/// How the running binary was installed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallKind {
    /// A file we may replace (downloaded from the releases page, `cargo install`, …).
    Standalone(PathBuf),
    /// Installed by Homebrew (under a `Cellar` or `Caskroom`, or the linuxbrew prefix).
    Homebrew(PathBuf),
    /// Installed by mise (under its `installs` directory).
    Mise(PathBuf),
    /// Running in a container.
    Container,
}

/// Classifies `exe` (already canonical, see [`current_exe`]); `in_container` comes from
/// [`running_in_container`] and is a parameter so tests can set it.
pub fn classify(exe: &Path, in_container: bool) -> InstallKind {
    if in_container {
        InstallKind::Container
    } else if is_homebrew_path(exe) {
        InstallKind::Homebrew(exe.to_owned())
    } else if is_mise_path(exe) {
        InstallKind::Mise(exe.to_owned())
    } else {
        InstallKind::Standalone(exe.to_owned())
    }
}

/// The running executable with symlinks resolved (Homebrew and mise put symlinks or shims
/// on `PATH`; what matters is where the file really lives).
pub fn current_exe() -> io::Result<PathBuf> {
    std::env::current_exe()?.canonicalize()
}

/// Whether we appear to be inside a Docker or Podman container (their marker files).
pub fn running_in_container() -> bool {
    Path::new("/.dockerenv").exists() || Path::new("/run/.containerenv").exists()
}

/// Homebrew keeps formulae in `<prefix>/Cellar/<name>/<version>/` and casks in
/// `<prefix>/Caskroom/<name>/<version>/`; Linuxbrew's prefix is `/home/linuxbrew/.linuxbrew`
/// (or `~/.linuxbrew`).
pub fn is_homebrew_path(path: &Path) -> bool {
    path.components().any(|component| {
        matches!(component, Component::Normal(name)
            if name == "Cellar" || name == "Caskroom" || name == ".linuxbrew")
    })
}

/// mise keeps tools in `<data dir>/installs/<tool>/<version>/`, where the data dir is
/// `~/.local/share/mise` by default or `$MISE_DATA_DIR`. We look for a `mise` directory
/// followed by `installs`, or for `$MISE_DATA_DIR/installs`.
pub fn is_mise_path(path: &Path) -> bool {
    let data_dir = std::env::var_os("MISE_DATA_DIR").map(PathBuf::from);
    is_mise_path_with(path, data_dir.as_deref())
}

/// [`is_mise_path`] with the data directory passed in (for tests).
pub fn is_mise_path_with(path: &Path, mise_data_dir: Option<&Path>) -> bool {
    if let Some(data_dir) = mise_data_dir
        && path.starts_with(data_dir.join("installs"))
    {
        return true;
    }
    let names: Vec<_> = path.components().collect();
    names.windows(2).any(|pair| {
        matches!(pair, [Component::Normal(a), Component::Normal(b)]
            if *a == "mise" && *b == "installs")
    })
}

/// Atomically replaces the file at `target` with `contents`, keeping its permissions. On any
/// error the original file is left exactly as it was and the temporary file is removed.
pub fn replace_binary(target: &Path, contents: &[u8]) -> io::Result<()> {
    let dir = target
        .parent()
        .ok_or_else(|| io::Error::other(format!("{} has no parent directory", target.display())))?;
    let file_name = target
        .file_name()
        .ok_or_else(|| io::Error::other(format!("{} has no file name", target.display())))?;
    let temp = dir.join(format!(
        ".{}.update-{}",
        file_name.to_string_lossy(),
        std::process::id()
    ));
    let result =
        write_new_file(&temp, target, contents).and_then(|()| swap_into_place(&temp, target));
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

/// Writes `contents` to a new file at `temp` with `target`'s permissions and flushes it to disk.
fn write_new_file(temp: &Path, target: &Path, contents: &[u8]) -> io::Result<()> {
    // A leftover from an earlier crashed update with our pid is ours to remove.
    let _ = fs::remove_file(temp);
    let mut file = OpenOptions::new().write(true).create_new(true).open(temp)?;
    file.write_all(contents)?;
    file.sync_all()?;
    let permissions = match fs::metadata(target) {
        Ok(metadata) => metadata.permissions(),
        Err(_) => default_permissions(&file)?,
    };
    fs::set_permissions(temp, permissions)
}

#[cfg(unix)]
fn default_permissions(_file: &File) -> io::Result<fs::Permissions> {
    use std::os::unix::fs::PermissionsExt;
    Ok(fs::Permissions::from_mode(0o755))
}

#[cfg(not(unix))]
fn default_permissions(file: &File) -> io::Result<fs::Permissions> {
    Ok(file.metadata()?.permissions())
}

#[cfg(unix)]
fn swap_into_place(temp: &Path, target: &Path) -> io::Result<()> {
    fs::rename(temp, target)?;
    // Persist the rename itself; best effort, since not every filesystem allows it.
    if let Some(dir) = target.parent()
        && let Ok(handle) = File::open(dir)
    {
        let _ = handle.sync_all();
    }
    Ok(())
}

#[cfg(windows)]
fn swap_into_place(temp: &Path, target: &Path) -> io::Result<()> {
    let running = current_exe().is_ok_and(|exe| exe == target);
    if running {
        self_replace::self_replace(temp)?;
        let _ = fs::remove_file(temp);
        Ok(())
    } else {
        fs::rename(temp, target)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn homebrew_paths_are_recognised() {
        for path in [
            "/opt/homebrew/Caskroom/wormhole-rs/0.1.0/wormhole-rs",
            "/usr/local/Cellar/wormhole-rs/0.1.0/bin/wormhole-rs",
            "/home/linuxbrew/.linuxbrew/Cellar/wormhole-rs/0.1.0/bin/wormhole-rs",
            "/home/me/.linuxbrew/bin/wormhole-rs",
        ] {
            assert!(is_homebrew_path(Path::new(path)), "{path}");
            assert!(matches!(
                classify(Path::new(path), false),
                InstallKind::Homebrew(_)
            ));
        }
        for path in [
            "/usr/local/bin/wormhole-rs",
            "/home/me/cellar-door/wormhole-rs",
        ] {
            assert!(!is_homebrew_path(Path::new(path)), "{path}");
        }
    }

    #[test]
    fn mise_paths_are_recognised() {
        let default = Path::new(
            "/home/me/.local/share/mise/installs/github-jclement-wormhole-rs/0.1.0/wormhole-rs",
        );
        assert!(is_mise_path_with(default, None));
        assert!(matches!(classify(default, false), InstallKind::Mise(_)));
        let custom =
            Path::new("/data/tools/installs/github-jclement-wormhole-rs/0.1.0/wormhole-rs");
        assert!(!is_mise_path_with(custom, None));
        assert!(is_mise_path_with(custom, Some(Path::new("/data/tools"))));
        assert!(!is_mise_path_with(
            Path::new("/home/me/bin/wormhole-rs"),
            None
        ));
        assert!(!is_mise_path_with(Path::new("/srv/mise/wormhole-rs"), None));
    }

    #[test]
    fn containers_win_and_other_paths_are_standalone() {
        let path = Path::new("/usr/local/bin/wormhole-rs");
        assert_eq!(classify(path, true), InstallKind::Container);
        assert_eq!(
            classify(path, false),
            InstallKind::Standalone(path.to_owned())
        );
    }

    #[test]
    fn replace_swaps_contents_and_keeps_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("wormhole-rs");
        fs::write(&target, b"old").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&target, fs::Permissions::from_mode(0o750)).unwrap();
        }
        replace_binary(&target, b"new binary").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"new binary");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o750);
        }
        let leftovers: Vec<_> = fs::read_dir(dir.path()).unwrap().collect();
        assert_eq!(leftovers.len(), 1, "no temporary file left behind");
    }

    #[cfg(unix)]
    #[test]
    fn a_failed_replace_leaves_the_original_intact() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("wormhole-rs");
        fs::write(&target, b"old").unwrap();
        // a read-only directory: the temporary file cannot be created
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o555)).unwrap();
        let result = replace_binary(&target, b"new");
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
        if result.is_ok() {
            // running as root: permissions do not apply, nothing to learn here
            return;
        }
        assert_eq!(fs::read(&target).unwrap(), b"old");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}
