//! `update` end to end against the in-process HTTP server (`wormhole::testing::http`): the
//! real client fetches release JSON, follows a redirect to a "CDN", checks the archive
//! against `checksums.txt`, extracts and atomically installs into a temp dir. Every refusal
//! leaves the target untouched. Also: archive names against the real v0.1.0 release, and the
//! notice's once-a-day throttle. No network, except the one `#[ignore]`d live test.

use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use wormhole::testing::http::{HttpTestServer, Route};
use wormhole::update::http::{HttpClient, HttpError, MAX_REDIRECTS};
use wormhole::update::release::{Platform, Release, checksum_for};
use wormhole::update::{
    self, Limits, Plan, UpdateConfig, UpdateError, notice, plan, refresh_notice_cache,
};

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/update/v0.1.0");
const UA: &str = "wormhole-rs/0.1.0";

// ---- archive helpers (the library's own are private to its unit tests) ----

fn platform() -> Platform {
    Platform::current().expect("tests run on a release platform")
}

/// Bytes that pass the library's executable check for this OS.
fn fake_binary(tag: &str) -> Vec<u8> {
    let magic: &[u8] = match platform().os {
        "linux" => b"\x7fELF",
        "darwin" => b"\xcf\xfa\xed\xfe",
        _ => b"MZ",
    };
    [magic, format!(" fake wormhole-rs {tag}").as_bytes()].concat()
}

fn tar_header(name: &str, size: usize) -> [u8; 512] {
    let mut header = [0u8; 512];
    header[..name.len()].copy_from_slice(name.as_bytes());
    header[100..107].copy_from_slice(b"0000755");
    header[124..135].copy_from_slice(format!("{size:011o}").as_bytes());
    header[156] = b'0';
    header[257..263].copy_from_slice(b"ustar\0");
    header[148..156].copy_from_slice(b"        ");
    let sum: usize = header.iter().map(|&b| usize::from(b)).sum();
    header[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
    header
}

/// A GoReleaser-shaped archive (LICENSE, README.md, the binary) for this platform.
fn archive(binary: &[u8]) -> Vec<u8> {
    let p = platform();
    let files: [(&str, &[u8]); 3] = [
        ("LICENSE", b"MIT"),
        ("README.md", b"# hi"),
        (p.binary_name(), binary),
    ];
    if p.os == "windows" {
        let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        for (name, contents) in files {
            zip.start_file(name, zip::write::SimpleFileOptions::default())
                .unwrap();
            zip.write_all(contents).unwrap();
        }
        return zip.finish().unwrap().into_inner();
    }
    let mut tar = Vec::new();
    for (name, contents) in files {
        tar.extend_from_slice(&tar_header(name, contents.len()));
        tar.extend_from_slice(contents);
        tar.resize(tar.len().div_ceil(512) * 512, 0);
    }
    tar.extend_from_slice(&[0u8; 1024]);
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gz.write_all(&tar).unwrap();
    gz.finish().unwrap()
}

// ---- a fake release on the test server ----

/// What to serve; tests break one piece at a time.
struct FakeRelease {
    tag: String,
    archive: Vec<u8>,
    checksums: String,
    include_platform_asset: bool,
}

impl FakeRelease {
    fn good(tag: &str) -> Self {
        let archive = archive(&fake_binary(tag));
        let name = asset_name(tag);
        let checksums = format!(
            "{}  {name}\n{}  wormhole-rs_x_other_arch.tar.gz\n",
            hex::encode(Sha256::digest(&archive)),
            "00".repeat(32)
        );
        Self {
            tag: tag.into(),
            archive,
            checksums,
            include_platform_asset: true,
        }
    }
}

fn asset_name(tag: &str) -> String {
    platform().asset_name(tag.trim_start_matches('v'))
}

/// Serves `/latest` (GitHub JSON), downloads that redirect to `/cdn/…` like GitHub's do.
async fn serve(release: &FakeRelease) -> (HttpTestServer, UpdateConfig) {
    let name = asset_name(&release.tag);
    let server = HttpTestServer::start(HashMap::new()).await.unwrap();
    server.route(
        "/cdn/checksums",
        Route::Body(release.checksums.clone().into_bytes()),
    );
    server.route(
        "/cdn/archive",
        Route::Chunked(release.archive.clone(), 4096),
    );
    server.route(
        "/download/checksums.txt",
        Route::Redirect("/cdn/checksums".into()),
    );
    server.route(
        &format!("/download/{name}"),
        Route::Redirect(server.url("/cdn/archive")),
    );
    let mut assets = vec![format!(
        r#"{{"name":"checksums.txt","browser_download_url":"{}","size":1}}"#,
        server.url("/download/checksums.txt")
    )];
    if release.include_platform_asset {
        assets.push(format!(
            r#"{{"name":"{name}","browser_download_url":"{}","size":{}}}"#,
            server.url(&format!("/download/{name}")),
            release.archive.len()
        ));
    }
    let json = format!(
        r#"{{"tag_name":"{}","html_url":"https://example/r","draft":false,"prerelease":false,"assets":[{}]}}"#,
        release.tag,
        assets.join(",")
    );
    server.route("/latest", Route::Body(json.into_bytes()));
    let config = UpdateConfig {
        latest_url: server.url("/latest"),
        current_version: "0.1.0".into(),
        platform: Some(platform()),
        client: HttpClient::new(UA).unwrap().allowing_plain_http(),
        limits: Limits::default(),
    };
    (server, config)
}

fn target_with_old_binary() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join(platform().binary_name());
    std::fs::write(&target, b"old binary").unwrap();
    (dir, target)
}

async fn run_update(config: &UpdateConfig, target: &Path) -> Result<Plan, UpdateError> {
    let latest = update::fetch_latest(config).await?;
    let plan = plan(&config.current_version, &latest, false)?;
    if plan == Plan::Upgrade {
        let verified = update::download_verified(config, &latest).await?;
        update::install_binary(&verified, target)?;
    }
    Ok(plan)
}

// ---- the tests ----

#[tokio::test]
async fn happy_path_installs_the_verified_binary() {
    let release = FakeRelease::good("v0.2.0");
    let (server, config) = serve(&release).await;
    let (_dir, target) = target_with_old_binary();
    assert_eq!(run_update(&config, &target).await.unwrap(), Plan::Upgrade);
    assert_eq!(std::fs::read(&target).unwrap(), fake_binary("v0.2.0"));
    let seen = server.seen();
    let paths: Vec<_> = seen.iter().map(|r| r.path.as_str()).collect();
    assert_eq!(paths[0], "/latest");
    assert!(
        paths.contains(&"/cdn/archive"),
        "followed the redirect: {paths:?}"
    );
    assert!(
        seen.iter().all(|r| r.user_agent.as_deref() == Some(UA)),
        "only our User-Agent"
    );
}

#[tokio::test]
async fn a_checksum_mismatch_installs_nothing() {
    let mut release = FakeRelease::good("v0.2.0");
    release.archive = archive(&fake_binary("tampered"));
    let (_server, config) = serve(&release).await;
    let (_dir, target) = target_with_old_binary();
    let err = run_update(&config, &target).await.unwrap_err();
    assert!(matches!(err, UpdateError::ChecksumMismatch { .. }), "{err}");
    assert_eq!(std::fs::read(&target).unwrap(), b"old binary");
}

#[tokio::test]
async fn a_missing_checksum_line_installs_nothing() {
    let mut release = FakeRelease::good("v0.2.0");
    release.checksums = format!("{}  some_other_file.tar.gz\n", "ab".repeat(32));
    let (_server, config) = serve(&release).await;
    let (_dir, target) = target_with_old_binary();
    let err = run_update(&config, &target).await.unwrap_err();
    assert!(matches!(err, UpdateError::Checksum(_)), "{err}");
    assert_eq!(std::fs::read(&target).unwrap(), b"old binary");
}

#[tokio::test]
async fn a_missing_platform_archive_is_reported() {
    let mut release = FakeRelease::good("v0.2.0");
    release.include_platform_asset = false;
    let (_server, config) = serve(&release).await;
    let (_dir, target) = target_with_old_binary();
    let err = run_update(&config, &target).await.unwrap_err();
    assert!(matches!(err, UpdateError::MissingAsset(_)), "{err}");
}

#[tokio::test]
async fn oversized_downloads_are_refused() {
    let release = FakeRelease::good("v0.2.0");
    let (_server, mut config) = serve(&release).await;
    let (_dir, target) = target_with_old_binary();
    config.limits.archive = release.archive.len() - 1;
    let err = run_update(&config, &target).await.unwrap_err();
    assert!(
        matches!(
            err,
            UpdateError::Http {
                source: HttpError::TooLarge(_),
                ..
            }
        ),
        "chunked archive over the limit: {err}"
    );
    config.limits = Limits {
        release_json: 16,
        ..Limits::default()
    };
    let err = run_update(&config, &target).await.unwrap_err();
    assert!(
        matches!(
            err,
            UpdateError::Http {
                source: HttpError::TooLarge(16),
                ..
            }
        ),
        "{err}"
    );
    assert_eq!(std::fs::read(&target).unwrap(), b"old binary");
}

#[tokio::test]
async fn up_to_date_and_ahead_install_nothing() {
    let release = FakeRelease::good("v0.2.0");
    let (server, mut config) = serve(&release).await;
    let (_dir, target) = target_with_old_binary();
    for (current, want) in [("0.2.0", Plan::UpToDate), ("0.3.0", Plan::Ahead)] {
        config.current_version = current.into();
        assert_eq!(run_update(&config, &target).await.unwrap(), want);
    }
    assert_eq!(std::fs::read(&target).unwrap(), b"old binary");
    assert!(
        server.seen().iter().all(|r| r.path == "/latest"),
        "no downloads"
    );
}

#[tokio::test]
async fn http_client_limits_redirects_and_bodies() {
    let mut routes = HashMap::new();
    routes.insert("/loop".to_owned(), Route::Redirect("/loop".into()));
    routes.insert(
        "/missing-length".to_owned(),
        Route::UntilClose(vec![b'x'; 100]),
    );
    routes.insert("/gone".to_owned(), Route::Status(404));
    let server = HttpTestServer::start(routes).await.unwrap();
    let client = HttpClient::new(UA).unwrap().allowing_plain_http();
    let err = client
        .get(&server.url("/loop"), "*/*", 1000)
        .await
        .unwrap_err();
    assert!(
        matches!(err, HttpError::TooManyRedirects(MAX_REDIRECTS)),
        "{err}"
    );
    assert_eq!(server.seen().len(), MAX_REDIRECTS + 1);
    let body = client
        .get(&server.url("/missing-length"), "*/*", 100)
        .await
        .unwrap();
    assert_eq!(body.len(), 100);
    let err = client
        .get(&server.url("/missing-length"), "*/*", 99)
        .await
        .unwrap_err();
    assert!(matches!(err, HttpError::TooLarge(99)), "{err}");
    let err = client
        .get(&server.url("/gone"), "*/*", 99)
        .await
        .unwrap_err();
    assert!(matches!(err, HttpError::Status(404)), "{err}");
    // the production client refuses plain HTTP outright
    let strict = HttpClient::new(UA).unwrap();
    let err = strict
        .get(&server.url("/gone"), "*/*", 99)
        .await
        .unwrap_err();
    assert!(matches!(err, HttpError::Insecure(_)), "{err}");
}

#[tokio::test]
async fn the_notice_checks_at_most_once_a_day() {
    let mut routes = HashMap::new();
    routes.insert(
        "/latest".to_owned(),
        Route::Body(br#"{"tag_name":"v0.2.0","assets":[]}"#.to_vec()),
    );
    let server = HttpTestServer::start(routes).await.unwrap();
    let client = HttpClient::new(UA).unwrap().allowing_plain_http();
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("wormhole-rs").join("update-check.json");
    let day = notice::CHECK_INTERVAL.as_secs();
    let url = server.url("/latest");

    let latest = refresh_notice_cache(&client, &url, &cache, 1_000_000).await;
    assert_eq!(latest.as_deref(), Some("v0.2.0"));
    assert_eq!(server.seen().len(), 1);
    let latest = refresh_notice_cache(&client, &url, &cache, 1_000_000 + day - 1).await;
    assert_eq!(latest.as_deref(), Some("v0.2.0"), "served from the cache");
    assert_eq!(server.seen().len(), 1, "no second request within 24h");
    // a day later the check runs again; when it fails, the old answer and the time are kept
    let broken = server.url("/nope");
    let latest = refresh_notice_cache(&client, &broken, &cache, 1_000_000 + day).await;
    assert_eq!(latest.as_deref(), Some("v0.2.0"));
    assert_eq!(server.seen().len(), 2);
    let record = notice::read_record(&cache).unwrap();
    assert_eq!(
        record.checked_at,
        1_000_000 + day,
        "a failed check still counts"
    );
    assert_eq!(
        notice::notice_text("0.1.0", latest.as_deref().unwrap()).as_deref(),
        Some("v0.1.0 (v0.2.0 available — wormhole-rs update)")
    );
}

#[test]
fn asset_names_match_the_real_v0_1_0_release() {
    let listed: serde_json::Value = serde_json::from_slice(
        &std::fs::read(Path::new(FIXTURES).join("release-assets.json")).unwrap(),
    )
    .unwrap();
    let names: Vec<&str> = listed["assets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["name"].as_str().unwrap())
        .collect();
    let checksums = std::fs::read_to_string(Path::new(FIXTURES).join("checksums.txt")).unwrap();
    let targets = [
        ("linux", "x86_64"),
        ("linux", "aarch64"),
        ("linux", "arm"),
        ("macos", "x86_64"),
        ("macos", "aarch64"),
        ("windows", "x86_64"),
    ];
    let mut expected: Vec<String> = targets
        .iter()
        .map(|(os, arch)| Platform::from_target(os, arch).unwrap().asset_name("0.1.0"))
        .collect();
    for name in &expected {
        assert!(
            names.contains(&name.as_str()),
            "{name} not in the v0.1.0 release: {names:?}"
        );
        checksum_for(&checksums, name).unwrap_or_else(|e| panic!("{e}"));
    }
    // and every archive in the release is one we know how to pick
    expected.push("checksums.txt".into());
    expected.push("checksums.txt.sigstore.json".into());
    for name in names {
        assert!(
            expected.iter().any(|e| e == name),
            "unmapped release asset {name}"
        );
    }
    let tag = listed["tagName"].as_str().unwrap();
    let release =
        Release::from_github_json(format!(r#"{{"tag_name":"{tag}","assets":[]}}"#).as_bytes())
            .unwrap();
    assert_eq!(release.version_text, "0.1.0");
}

/// `update --check` against the real GitHub API. Run with
/// `mise exec -- cargo test --test update_flow -- --ignored live`.
#[tokio::test]
#[ignore = "talks to api.github.com"]
async fn live_check_against_github() {
    let config = UpdateConfig::for_this_build().unwrap();
    let latest = update::fetch_latest(&config).await.unwrap();
    assert!(latest.version >= wormhole::update::version::Version::parse("0.1.0").unwrap());
    let name = platform().asset_name(&latest.version_text);
    assert!(
        latest.asset(&name).is_some(),
        "{name} missing from {}",
        latest.tag
    );
    assert!(latest.asset("checksums.txt").is_some());
}

/// r3#3: a check that is aborted mid-request (the transfer ended first; `NoticeCheck::take`
/// drops it) must still count against the daily throttle, or every short transfer while
/// GitHub is slow makes another request.
#[tokio::test]
async fn an_aborted_notice_check_still_counts_against_the_throttle() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    // accepts connections and never answers, like an unreachable-but-routable GitHub
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/latest", listener.local_addr().unwrap());
    let connections = Arc::new(AtomicUsize::new(0));
    let counter = connections.clone();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((socket, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            held.push(socket);
        }
    });

    let client = HttpClient::new(UA).unwrap().allowing_plain_http();
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("wormhole-rs").join("update-check.json");
    notice::write_record(
        &cache,
        &notice::CheckRecord {
            checked_at: 1,
            latest: Some("v0.1.5".into()),
        },
    )
    .unwrap();
    let now = 1_000_000;

    let check = {
        let (client, url, cache) = (client.clone(), url.clone(), cache.clone());
        tokio::spawn(async move { refresh_notice_cache(&client, &url, &cache, now).await })
    };
    for _ in 0..200 {
        if connections.load(Ordering::SeqCst) > 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert_eq!(connections.load(Ordering::SeqCst), 1, "the request started");
    check.abort();
    let _ = check.await;

    let record = notice::read_record(&cache).expect("the attempt was recorded");
    assert_eq!(record.checked_at, now);
    assert_eq!(
        record.latest.as_deref(),
        Some("v0.1.5"),
        "the known tag is kept"
    );
    let latest = refresh_notice_cache(&client, &url, &cache, now + 60).await;
    assert_eq!(latest.as_deref(), Some("v0.1.5"));
    assert_eq!(
        connections.load(Ordering::SeqCst),
        1,
        "no second request within 24h"
    );
}
