//! Self-update: find the latest GitHub release, decide whether to install it, download the
//! platform archive and `checksums.txt`, check the archive's SHA-256, extract the binary and
//! replace the running one in place. Also the background "newer version available" notice.
//!
//! **What is and is not verified** (DESIGN.md decision 10): the download is authenticated by
//! HTTPS to GitHub (webpki roots) and the archive must match its line in the release's
//! `checksums.txt`. The cosign signature on `checksums.txt` is *not* verified in-process;
//! the README shows how to verify it by hand with `cosign verify-blob`.
//!
//! Layout: [`version`] (semver), [`release`] (GitHub JSON, asset names, checksums),
//! [`http`] (a small HTTPS GET client), [`archive`] (tar.gz/zip extraction), [`install`]
//! (Homebrew/mise/container detection and the atomic replace), [`notice`] (throttle, cache).
//! `cli.rs` drives these and does all the printing.

pub mod archive;
pub mod http;
pub mod install;
pub mod notice;
pub mod release;
pub mod version;

use std::path::{Path, PathBuf};
use std::time::Duration;

use sha2::{Digest, Sha256};

use self::archive::ArchiveError;
use self::http::{HttpClient, HttpError};
use self::release::{CHECKSUMS_ASSET, ChecksumError, Platform, Release};
use self::version::Version;

/// GitHub's "latest release" endpoint for this project.
pub const LATEST_RELEASE_URL: &str =
    "https://api.github.com/repos/jclement/wormhole-rs/releases/latest";

/// The releases page, for "download it yourself" messages.
pub const RELEASES_PAGE_URL: &str = "https://github.com/jclement/wormhole-rs/releases";

/// The version this binary was built as (the git tag without `v` for releases, `0.0.0-dev`
/// for local builds; see `build.rs`).
pub const CURRENT_VERSION: &str = env!("WORMHOLE_VERSION");

/// Deadline for the background notice check: a slow GitHub must never be noticed.
pub const NOTICE_CHECK_TIMEOUT: Duration = Duration::from_secs(10);

/// Caps on everything we download, so a misbehaving server cannot exhaust memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The `releases/latest` JSON (ours is ~10 KiB).
    pub release_json: usize,
    /// `checksums.txt` (ours is ~600 bytes).
    pub checksums: usize,
    /// The archive (ours are ~1.7 MiB).
    pub archive: usize,
    /// The extracted binary (ours is ~3 MiB).
    pub binary: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            release_json: 1024 * 1024,
            checksums: 64 * 1024,
            archive: 64 * 1024 * 1024,
            binary: 64 * 1024 * 1024,
        }
    }
}

/// Everything an update needs to know; tests swap the URL, client and platform.
#[derive(Clone)]
pub struct UpdateConfig {
    /// The `releases/latest` URL.
    pub latest_url: String,
    /// The running version.
    pub current_version: String,
    /// The platform to download for (`None`: no release is built for it).
    pub platform: Option<Platform>,
    /// The HTTP client (HTTPS-only outside tests).
    pub client: HttpClient,
    /// Download caps.
    pub limits: Limits,
}

impl UpdateConfig {
    /// The configuration for this build: GitHub, this version and platform, HTTPS only,
    /// User-Agent `wormhole-rs/<version>` and nothing else identifying.
    pub fn for_this_build() -> Result<Self, UpdateError> {
        let client = HttpClient::new(user_agent()).map_err(|source| UpdateError::Http {
            what: "setting up HTTPS".into(),
            source,
        })?;
        Ok(Self {
            latest_url: LATEST_RELEASE_URL.into(),
            current_version: CURRENT_VERSION.into(),
            platform: Platform::current(),
            client,
            limits: Limits::default(),
        })
    }
}

/// The User-Agent every request sends: `wormhole-rs/<version>`, nothing about the user.
pub fn user_agent() -> String {
    format!("wormhole-rs/{CURRENT_VERSION}")
}

/// Why an update could not be checked or installed. Messages say what to do next.
#[derive(Debug, thiserror::Error)]
pub enum UpdateError {
    /// A download failed.
    #[error("{what}: {source}")]
    Http {
        /// What we were fetching.
        what: String,
        /// Why it failed.
        source: HttpError,
    },
    /// The release metadata was unusable.
    #[error("the latest release looks wrong ({0}); download it from {RELEASES_PAGE_URL}")]
    BadRelease(String),
    /// This is a development build, which has no release to compare against.
    #[error(
        "this is a development build ({0}); self-update works on release builds. \
         Install a release from {RELEASES_PAGE_URL}, or rebuild from source"
    )]
    DevBuild(String),
    /// Releases are not built for this platform.
    #[error("no release is built for {0}; build from source instead")]
    UnsupportedPlatform(String),
    /// The release lacks this platform's archive or the checksums file.
    #[error("the release has no {0}; download it from {RELEASES_PAGE_URL}")]
    MissingAsset(String),
    /// `checksums.txt` gave no digest for the archive.
    #[error("{0}; not installing an unverified download")]
    Checksum(#[from] ChecksumError),
    /// The archive's digest does not match `checksums.txt`.
    #[error(
        "{asset} does not match checksums.txt (expected sha256 {expected}, got {actual}); \
         not installing it. Try again later, or download from {RELEASES_PAGE_URL}"
    )]
    ChecksumMismatch {
        /// The archive.
        asset: String,
        /// The digest checksums.txt lists.
        expected: String,
        /// The digest of what we downloaded.
        actual: String,
    },
    /// The verified archive did not yield a usable binary.
    #[error("{0}")]
    Archive(#[from] ArchiveError),
    /// Replacing the binary failed; the old one is untouched.
    #[error(
        "cannot replace {path}: {source}. The installed binary is unchanged; \
         if the directory is not writable, re-run with the needed permissions"
    )]
    Install {
        /// The binary we tried to replace.
        path: PathBuf,
        /// Why.
        source: std::io::Error,
    },
}

/// What `update` should do, given the running and latest versions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Plan {
    /// The latest release is newer: install it.
    Upgrade,
    /// Same version and `--force`: install it again.
    Reinstall,
    /// Same version, no `--force`: nothing to do.
    UpToDate,
    /// The running version is newer than the latest release: nothing to do, even with
    /// `--force` (we never downgrade; a newer local build is deliberate).
    Ahead,
}

/// Decides what to do. Fails for development builds, which have nothing to compare.
pub fn plan(current_version: &str, latest: &Release, force: bool) -> Result<Plan, UpdateError> {
    let current = Version::parse(current_version)
        .filter(|v| !v.is_dev())
        .ok_or_else(|| UpdateError::DevBuild(current_version.to_owned()))?;
    Ok(match latest.version.cmp(&current) {
        std::cmp::Ordering::Greater => Plan::Upgrade,
        std::cmp::Ordering::Equal if force => Plan::Reinstall,
        std::cmp::Ordering::Equal => Plan::UpToDate,
        std::cmp::Ordering::Less => Plan::Ahead,
    })
}

/// Fetches and parses the latest release.
pub async fn fetch_latest(config: &UpdateConfig) -> Result<Release, UpdateError> {
    let json = config
        .client
        .get(
            &config.latest_url,
            "application/vnd.github+json",
            config.limits.release_json,
        )
        .await
        .map_err(|source| UpdateError::Http {
            what: "asking GitHub for the latest release".into(),
            source,
        })?;
    Release::from_github_json(&json).map_err(UpdateError::BadRelease)
}

/// A binary that passed every check, ready to install.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedBinary {
    /// The archive it came from.
    pub asset_name: String,
    /// The archive's SHA-256, which matched `checksums.txt`.
    pub archive_sha256: [u8; 32],
    /// The archive's size in bytes.
    pub archive_size: usize,
    /// The executable itself.
    pub binary: Vec<u8>,
}

/// Downloads this platform's archive and `checksums.txt` from `release`, checks the archive
/// against its checksum line, and extracts the executable. Nothing touches the disk.
pub async fn download_verified(
    config: &UpdateConfig,
    release: &Release,
) -> Result<VerifiedBinary, UpdateError> {
    let platform = config.platform.ok_or_else(|| {
        UpdateError::UnsupportedPlatform(format!(
            "{}/{}",
            std::env::consts::OS,
            std::env::consts::ARCH
        ))
    })?;
    let asset_name = platform.asset_name(&release.version_text);
    let asset = release
        .asset(&asset_name)
        .ok_or_else(|| UpdateError::MissingAsset(asset_name.clone()))?;
    let checksums_asset = release
        .asset(CHECKSUMS_ASSET)
        .ok_or_else(|| UpdateError::MissingAsset(CHECKSUMS_ASSET.into()))?;

    let checksums = download(
        config,
        &checksums_asset.url,
        CHECKSUMS_ASSET,
        config.limits.checksums,
    )
    .await?;
    let checksums = String::from_utf8(checksums)
        .map_err(|_| UpdateError::BadRelease("checksums.txt is not text".into()))?;
    let expected = release::checksum_for(&checksums, &asset_name)?;

    let archive = download(config, &asset.url, &asset_name, config.limits.archive).await?;
    let actual: [u8; 32] = Sha256::digest(&archive).into();
    if actual != expected {
        return Err(UpdateError::ChecksumMismatch {
            asset: asset_name,
            expected: hex::encode(expected),
            actual: hex::encode(actual),
        });
    }
    let binary = archive::extract_binary(
        &archive,
        &asset_name,
        platform.binary_name(),
        platform.os,
        config.limits.binary,
    )?;
    Ok(VerifiedBinary {
        asset_name,
        archive_sha256: actual,
        archive_size: archive.len(),
        binary,
    })
}

async fn download(
    config: &UpdateConfig,
    url: &str,
    name: &str,
    limit: usize,
) -> Result<Vec<u8>, UpdateError> {
    config
        .client
        .get(url, "application/octet-stream", limit)
        .await
        .map_err(|source| UpdateError::Http {
            what: format!("downloading {name}"),
            source,
        })
}

/// Atomically replaces `target` with the verified binary (see [`install::replace_binary`]).
pub fn install_binary(verified: &VerifiedBinary, target: &Path) -> Result<(), UpdateError> {
    install::replace_binary(target, &verified.binary).map_err(|source| UpdateError::Install {
        path: target.to_owned(),
        source,
    })
}

/// The background check behind the notice: if a check is due, asks GitHub for the latest
/// tag (within [`NOTICE_CHECK_TIMEOUT`]) and records the answer in the cache. Returns the
/// latest tag known afterwards. Never errors: a notice that cannot be computed is simply not
/// shown.
///
/// The attempt is recorded *before* the request goes out, keeping the previously known tag
/// (finding r3#3): the CLI aborts a check still running when the transfer ends, and an
/// attempt that never got to write its timestamp would leave the next run due again, so
/// every short transfer during a GitHub outage would make a request. Only a success
/// rewrites the record afterwards. Two processes starting at the same instant can still
/// both check; serialising that would need a file lock, which a once-a-day hint is not worth.
pub async fn refresh_notice_cache(
    client: &HttpClient,
    latest_url: &str,
    cache: &Path,
    now: u64,
) -> Option<String> {
    let previous = notice::read_record(cache);
    if !notice::is_due(previous.as_ref(), now) {
        return previous.and_then(|r| r.latest);
    }
    let known = previous.and_then(|r| r.latest);
    let claim = notice::CheckRecord {
        checked_at: now,
        latest: known.clone(),
    };
    let _ = notice::write_record(cache, &claim);
    let request = client.get(
        latest_url,
        "application/vnd.github+json",
        Limits::default().release_json,
    );
    let fetched = match tokio::time::timeout(NOTICE_CHECK_TIMEOUT, request).await {
        Ok(Ok(json)) => Release::from_github_json(&json).ok().map(|r| r.tag),
        _ => None,
    };
    let Some(tag) = fetched else {
        return known;
    };
    let record = notice::CheckRecord {
        checked_at: now,
        latest: Some(tag.clone()),
    };
    let _ = notice::write_record(cache, &record);
    Some(tag)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn release(tag: &str) -> Release {
        let json = format!(r#"{{"tag_name":"{tag}","assets":[]}}"#);
        Release::from_github_json(json.as_bytes()).unwrap()
    }

    #[test]
    fn plans_upgrade_reinstall_and_never_downgrade() {
        assert_eq!(
            plan("0.1.0", &release("v0.2.0"), false).unwrap(),
            Plan::Upgrade
        );
        assert_eq!(
            plan("0.1.0", &release("v0.2.0"), true).unwrap(),
            Plan::Upgrade
        );
        assert_eq!(
            plan("0.2.0", &release("v0.2.0"), false).unwrap(),
            Plan::UpToDate
        );
        assert_eq!(
            plan("0.2.0", &release("v0.2.0"), true).unwrap(),
            Plan::Reinstall
        );
        assert_eq!(
            plan("0.3.0", &release("v0.2.0"), false).unwrap(),
            Plan::Ahead
        );
        assert_eq!(
            plan("0.3.0", &release("v0.2.0"), true).unwrap(),
            Plan::Ahead,
            "no downgrade"
        );
        assert_eq!(
            plan("0.2.0-rc.1", &release("v0.2.0"), false).unwrap(),
            Plan::Upgrade
        );
        assert!(matches!(
            plan("0.0.0-dev", &release("v0.2.0"), true),
            Err(UpdateError::DevBuild(_))
        ));
    }

    #[test]
    fn user_agent_is_just_name_and_version() {
        assert_eq!(user_agent(), format!("wormhole-rs/{CURRENT_VERSION}"));
    }
}
