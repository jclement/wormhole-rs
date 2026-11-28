//! The CLI side of self-update: the `update` subcommand's wording and exit codes, the
//! background notice check that runs alongside a TUI transfer, and the `--version` line.
//! The mechanics (downloads, checksums, the atomic replace, the throttle) live in
//! `wormhole::update`; this file only decides what to say.
//!
//! Exit codes for `update`: 0 when up to date, after a successful install, and for `--check`
//! whatever it finds; 1 when nothing was installed although an install was wanted (a failure,
//! a development build, or an install a package manager or container owns).

use futures_util::FutureExt;
use tokio::task::JoinHandle;

use wormhole::update::http::HttpClient;
use wormhole::update::install::{self, InstallKind};
use wormhole::update::release::Release;
use wormhole::update::{
    self, CURRENT_VERSION, LATEST_RELEASE_URL, Plan, UpdateConfig, UpdateError, notice,
};

/// `wormhole-rs update [--check] [--force]`.
pub async fn run_update(check: bool, force: bool) -> i32 {
    match update_inner(check, force).await {
        Ok(code) => code,
        Err(err) => {
            eprintln!("ERROR: {err}");
            1
        }
    }
}

async fn update_inner(check: bool, force: bool) -> Result<i32, UpdateError> {
    println!("Current version: {CURRENT_VERSION}");
    if !update::version::is_release(CURRENT_VERSION) {
        return Err(UpdateError::DevBuild(CURRENT_VERSION.into()));
    }
    let config = UpdateConfig::for_this_build()?;
    let latest = update::fetch_latest(&config).await?;
    println!("Latest release:  {} ({})", latest.tag, latest.page_url);
    remember_latest(&latest.tag);
    let plan = update::plan(CURRENT_VERSION, &latest, force)?;
    match plan {
        Plan::UpToDate => {
            println!("wormhole-rs is up to date.");
            return Ok(0);
        }
        Plan::Ahead => {
            println!("This build is newer than the latest release; nothing to do.");
            return Ok(0);
        }
        Plan::Upgrade | Plan::Reinstall => {}
    }
    let kind = match install::current_exe() {
        Ok(exe) => install::classify(&exe, install::running_in_container()),
        Err(source) => {
            return Err(UpdateError::Install {
                path: "the running executable".into(),
                source,
            });
        }
    };
    if check {
        let verb = if plan == Plan::Upgrade {
            "Update available"
        } else {
            "Would reinstall"
        };
        println!("{verb}: {}", how_to_update(&kind, &latest));
        return Ok(0);
    }
    let InstallKind::Standalone(target) = kind else {
        eprintln!("Not updating: {}", how_to_update(&kind, &latest));
        return Ok(1);
    };
    install_release(&config, &latest, &target).await?;
    Ok(0)
}

/// Records what we just learned in the notice cache, so the next transfer's notice matches
/// (best effort: an unwritable cache only means a later re-check).
fn remember_latest(tag: &str) {
    if let Some(path) = notice::cache_file() {
        let record = notice::CheckRecord {
            checked_at: notice::now_secs(),
            latest: Some(tag.to_owned()),
        };
        let _ = notice::write_record(&path, &record);
    }
}

/// Downloads, verifies and installs; prints each step.
async fn install_release(
    config: &UpdateConfig,
    latest: &Release,
    target: &std::path::Path,
) -> Result<(), UpdateError> {
    println!("Downloading {}..", latest.tag);
    let verified = update::download_verified(config, latest).await?;
    println!(
        "Verified {} ({} bytes) against checksums.txt: sha256 {}",
        verified.asset_name,
        verified.archive_size,
        hex::encode(verified.archive_sha256)
    );
    update::install_binary(&verified, target)?;
    println!("Updated {} to {}.", target.display(), latest.tag);
    Ok(())
}

/// What to do about an available release, given how we were installed.
fn how_to_update(kind: &InstallKind, latest: &Release) -> String {
    match kind {
        InstallKind::Standalone(_) => {
            format!("run 'wormhole-rs update' to install {}.", latest.tag)
        }
        InstallKind::Homebrew(_) => "wormhole-rs is managed by Homebrew; upgrade it with\n  \
             brew upgrade --cask jclement/tap/wormhole-rs"
            .into(),
        InstallKind::Mise(_) => format!(
            "wormhole-rs is managed by mise; upgrade it with\n  \
             mise upgrade github:jclement/wormhole-rs\n\
             or, if your version is pinned,\n  \
             mise use -g github:jclement/wormhole-rs@{}",
            latest.version_text
        ),
        InstallKind::Container => format!(
            "running in a container, where a replaced binary would not survive a restart; \
             pull an image with {} instead.",
            latest.tag
        ),
    }
}

/// The background check behind the notice. Started when a TUI transfer starts; read (never
/// awaited) when it ends. A check still in flight is dropped.
pub struct NoticeCheck {
    /// The latest tag the cache already knew.
    cached: Option<String>,
    /// A network check, if one was due.
    task: Option<JoinHandle<Option<String>>>,
}

impl NoticeCheck {
    /// Reads the cache and, if a check is due, starts one in the background. The caller has
    /// already decided a notice is allowed (`notice::notice_allowed_here`).
    pub fn start() -> Self {
        let Some(cache) = notice::cache_file() else {
            return Self {
                cached: None,
                task: None,
            };
        };
        let record = notice::read_record(&cache);
        let now = notice::now_secs();
        let due = notice::is_due(record.as_ref(), now);
        let cached = record.and_then(|r| r.latest);
        let task = due
            .then(|| HttpClient::new(update::user_agent()).ok())
            .flatten()
            .map(|client| {
                tokio::spawn(async move {
                    update::refresh_notice_cache(&client, LATEST_RELEASE_URL, &cache, now).await
                })
            });
        Self { cached, task }
    }

    /// The notice to print, if a newer release is known by now.
    pub fn take(self) -> Option<String> {
        let latest = match self.task {
            Some(task) if task.is_finished() => task
                .now_or_never()
                .and_then(Result::ok)
                .flatten()
                .or(self.cached),
            Some(task) => {
                task.abort();
                self.cached
            }
            None => self.cached,
        };
        notice::notice_text(CURRENT_VERSION, &latest?)
    }
}

/// The `--version` line: clap's usual one, with the version replaced by the notice when the
/// cache knows of a newer release. Never touches the network, so `--version` stays instant.
pub fn version_line(base: &str, terminal: bool, plain: bool) -> String {
    let notice = notice::notice_allowed_here(CURRENT_VERSION, terminal, plain)
        .then(notice::cache_file)
        .flatten()
        .and_then(|path| notice::read_record(&path))
        .and_then(|record| record.latest)
        .and_then(|latest| notice::notice_text(CURRENT_VERSION, &latest));
    match notice {
        Some(notice) => base.replacen(CURRENT_VERSION, &notice, 1),
        None => base.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn release(tag: &str) -> Release {
        Release::from_github_json(format!(r#"{{"tag_name":"{tag}","assets":[]}}"#).as_bytes())
            .unwrap()
    }

    #[test]
    fn package_managed_installs_get_their_managers_command() {
        let latest = release("v0.2.0");
        let brew = how_to_update(&InstallKind::Homebrew("/x".into()), &latest);
        assert!(
            brew.contains("brew upgrade --cask jclement/tap/wormhole-rs"),
            "{brew}"
        );
        let mise = how_to_update(&InstallKind::Mise("/x".into()), &latest);
        assert!(
            mise.contains("mise upgrade github:jclement/wormhole-rs"),
            "{mise}"
        );
        assert!(
            mise.contains("mise use -g github:jclement/wormhole-rs@0.2.0"),
            "{mise}"
        );
        let docker = how_to_update(&InstallKind::Container, &latest);
        assert!(docker.contains("pull an image"), "{docker}");
    }

    #[test]
    fn version_line_is_unchanged_without_a_notice() {
        // plain mode never shows the notice, whatever the cache says
        let base = format!("wormhole-rs {CURRENT_VERSION} — tagline");
        assert_eq!(version_line(&base, true, true), base);
        assert_eq!(version_line(&base, false, false), base);
    }
}
