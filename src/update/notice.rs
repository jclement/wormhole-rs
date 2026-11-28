//! The "newer version available" notice: when it may be shown, the once-a-day throttle, and
//! the small cache file that remembers the last answer.
//!
//! The rules (DESIGN.md §"update"): only release builds, only on a terminal, never in
//! `--plain` mode, never when `WORMHOLE_NO_UPDATE_CHECK` is set, and at most one network check
//! per [`CHECK_INTERVAL`]. The cache (`$XDG_CACHE_HOME/wormhole-rs/update-check.json`) holds
//! when we last asked GitHub and what the latest tag was, so `--version` and runs between
//! checks can still show the notice without touching the network. A failed check is recorded
//! too: being offline must not mean a request on every run.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use super::version::Version;

/// Minimum time between two network checks.
pub const CHECK_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

/// Setting this environment variable (to anything but empty, `0`, `false`, `no` or `off`)
/// turns the background check and the notice off.
pub const DISABLE_ENV: &str = "WORMHOLE_NO_UPDATE_CHECK";

/// Largest cache file we will read; ours is about 60 bytes.
const MAX_CACHE_BYTES: u64 = 4096;

/// What the cache file remembers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckRecord {
    /// When we last asked GitHub, in seconds since the Unix epoch.
    pub checked_at: u64,
    /// The latest release tag it reported, if any check has ever succeeded.
    pub latest: Option<String>,
}

/// Whether the environment variable's value disables the check.
pub fn disabled_by(value: Option<&str>) -> bool {
    value.is_some_and(|v| {
        !matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "" | "0" | "false" | "no" | "off"
        )
    })
}

/// Whether a notice (and the background check feeding it) is allowed at all: a release
/// build, not disabled by [`DISABLE_ENV`], writing to a terminal, not in `--plain` mode.
pub fn notice_allowed(
    current_version: &str,
    env_value: Option<&str>,
    terminal: bool,
    plain: bool,
) -> bool {
    terminal && !plain && !disabled_by(env_value) && super::version::is_release(current_version)
}

/// [`notice_allowed`] for this process (reads [`DISABLE_ENV`]).
pub fn notice_allowed_here(current_version: &str, terminal: bool, plain: bool) -> bool {
    let env = std::env::var(DISABLE_ENV).ok();
    notice_allowed(current_version, env.as_deref(), terminal, plain)
}

/// Whether a new network check is due: never checked, the interval has passed, or the
/// clock moved backwards past the recorded time (so a bad clock cannot silence it forever).
pub fn is_due(record: Option<&CheckRecord>, now: u64) -> bool {
    match record {
        None => true,
        Some(record) => {
            now < record.checked_at || now - record.checked_at >= CHECK_INTERVAL.as_secs()
        }
    }
}

/// The notice text, `v0.1.0 (v0.2.0 available — wormhole-rs update)`, when `latest_tag` is
/// newer than `current_version`; `None` otherwise or when either does not parse.
pub fn notice_text(current_version: &str, latest_tag: &str) -> Option<String> {
    let current = Version::parse(current_version)?;
    let latest = Version::parse(latest_tag)?;
    (latest > current).then(|| format!("v{current} (v{latest} available — wormhole-rs update)"))
}

/// Seconds since the Unix epoch, now.
pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The cache file's path for this user, or `None` when no home/cache directory is known.
pub fn cache_file() -> Option<PathBuf> {
    let var = |name| std::env::var_os(name).map(PathBuf::from);
    cache_dir_from(var("XDG_CACHE_HOME"), var("HOME"), var("LOCALAPPDATA"))
        .map(|dir| dir.join("wormhole-rs").join("update-check.json"))
}

/// The user cache directory: `$XDG_CACHE_HOME`, else `$HOME/.cache` (macOS included, as
/// XDG says), else Windows' `%LOCALAPPDATA%`. Relative values are ignored, as the XDG spec
/// requires.
pub fn cache_dir_from(
    xdg_cache_home: Option<PathBuf>,
    home: Option<PathBuf>,
    local_app_data: Option<PathBuf>,
) -> Option<PathBuf> {
    let absolute = |p: &PathBuf| p.is_absolute();
    xdg_cache_home
        .filter(absolute)
        .or_else(|| home.filter(absolute).map(|h| h.join(".cache")))
        .or_else(|| local_app_data.filter(absolute))
}

/// Reads the cache file; a missing, oversized or unparseable file is "no record".
pub fn read_record(path: &Path) -> Option<CheckRecord> {
    let metadata = std::fs::metadata(path).ok()?;
    if metadata.len() > MAX_CACHE_BYTES {
        return None;
    }
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

/// Writes the cache file via a temporary file and a rename, so a run that exits mid-write
/// (the check is dropped when the transfer ends) never leaves a torn file behind.
pub fn write_record(path: &Path, record: &CheckRecord) -> std::io::Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| std::io::Error::other("cache path has no directory"))?;
    std::fs::create_dir_all(dir)?;
    let temp = dir.join(format!(".update-check.{}.tmp", std::process::id()));
    let json = serde_json::to_vec(record).map_err(std::io::Error::other)?;
    std::fs::write(&temp, json)?;
    std::fs::rename(&temp, path).inspect_err(|_| {
        let _ = std::fs::remove_file(&temp);
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_env_var_and_plain_mode_suppress_the_notice() {
        assert!(notice_allowed("0.1.0", None, true, false));
        assert!(!notice_allowed("0.1.0", Some("1"), true, false));
        assert!(!notice_allowed("0.1.0", Some("yes"), true, false));
        assert!(notice_allowed("0.1.0", Some("0"), true, false));
        assert!(notice_allowed("0.1.0", Some(""), true, false));
        assert!(!notice_allowed("0.1.0", None, true, true), "--plain");
        assert!(
            !notice_allowed("0.1.0", None, false, false),
            "not a terminal"
        );
        assert!(!notice_allowed("0.0.0-dev", None, true, false), "dev build");
    }

    #[test]
    fn checks_at_most_once_a_day() {
        let day = CHECK_INTERVAL.as_secs();
        let record = CheckRecord {
            checked_at: 1_000_000,
            latest: None,
        };
        assert!(is_due(None, 5));
        assert!(!is_due(Some(&record), 1_000_000));
        assert!(!is_due(Some(&record), 1_000_000 + day - 1));
        assert!(is_due(Some(&record), 1_000_000 + day));
        assert!(is_due(Some(&record), 999_999), "clock went backwards");
    }

    #[test]
    fn notice_text_only_for_newer_releases() {
        assert_eq!(
            notice_text("0.1.0", "v0.2.0").as_deref(),
            Some("v0.1.0 (v0.2.0 available — wormhole-rs update)")
        );
        assert_eq!(notice_text("0.2.0", "v0.2.0"), None);
        assert_eq!(notice_text("0.3.0", "v0.2.0"), None);
        assert_eq!(notice_text("0.1.0", "garbage"), None);
    }

    #[test]
    fn cache_dir_follows_xdg() {
        let p = |s: &str| Some(PathBuf::from(s));
        assert_eq!(
            cache_dir_from(p("/x/cache"), p("/home/me"), None),
            p("/x/cache")
        );
        assert_eq!(
            cache_dir_from(p("relative"), p("/home/me"), None),
            p("/home/me/.cache")
        );
        assert_eq!(
            cache_dir_from(None, None, p("C:\\Users\\me\\AppData\\Local")).is_some(),
            cfg!(windows)
        );
        assert_eq!(cache_dir_from(None, None, None), None);
    }

    #[test]
    fn records_round_trip_and_junk_is_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub").join("update-check.json");
        assert_eq!(read_record(&path), None);
        let record = CheckRecord {
            checked_at: 42,
            latest: Some("v0.2.0".into()),
        };
        write_record(&path, &record).unwrap();
        assert_eq!(read_record(&path), Some(record));
        std::fs::write(&path, b"{not json").unwrap();
        assert_eq!(read_record(&path), None);
        std::fs::write(&path, vec![b' '; 5000]).unwrap();
        assert_eq!(read_record(&path), None);
    }
}
