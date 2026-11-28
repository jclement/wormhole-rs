//! What a GitHub release looks like to `update`: the `releases/latest` JSON (only the fields we
//! use), the archive name GoReleaser gives each platform, and `checksums.txt`.
//!
//! Archive names come from `.goreleaser.yaml`'s
//! `{{ .ProjectName }}_{{ .Version }}_{{ .Os }}_{{ .Arch }}{{ with .Arm }}v{{ . }}{{ end }}`,
//! `.tar.gz` everywhere but Windows (`.zip`). [`Platform::current`] maps this binary's compile
//! target onto GoReleaser's Go-style names; `tests/fixtures/update/v0.1.0/` holds the real
//! v0.1.0 asset list it is tested against. If a target is added to `.goreleaser.yaml`, add it
//! here too.

use serde::Deserialize;

use super::version::Version;

/// The project name GoReleaser puts at the front of every archive.
pub const PROJECT_NAME: &str = "wormhole-rs";

/// The checksums file every release carries (GoReleaser `checksum.name_template`).
pub const CHECKSUMS_ASSET: &str = "checksums.txt";

/// Most assets we look at in one release; ours has eight.
const MAX_ASSETS: usize = 100;

/// A platform as GoReleaser names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Platform {
    /// `linux`, `darwin` or `windows`.
    pub os: &'static str,
    /// `amd64`, `arm64` or `armv7` (GoReleaser's `arm` + `v7`).
    pub arch: &'static str,
}

impl Platform {
    /// The platform this binary was compiled for, or `None` when releases do not include it
    /// (then `update` says to build from source).
    pub fn current() -> Option<Self> {
        Self::from_target(std::env::consts::OS, std::env::consts::ARCH)
    }

    /// Maps Rust's `target_os`/`target_arch` onto GoReleaser's names, for the targets
    /// `.goreleaser.yaml` builds. 32-bit ARM releases are armv7 only.
    pub fn from_target(os: &str, arch: &str) -> Option<Self> {
        let os = match os {
            "linux" => "linux",
            "macos" => "darwin",
            "windows" => "windows",
            _ => return None,
        };
        let arch = match (os, arch) {
            (_, "x86_64") => "amd64",
            ("windows", "aarch64") => return None, // not built: see .goreleaser.yaml
            (_, "aarch64") => "arm64",
            ("linux", "arm") => "armv7",
            _ => return None,
        };
        Some(Self { os, arch })
    }

    /// The archive extension GoReleaser uses here.
    pub fn archive_extension(&self) -> &'static str {
        if self.os == "windows" {
            "zip"
        } else {
            "tar.gz"
        }
    }

    /// The executable's name inside the archive.
    pub fn binary_name(&self) -> &'static str {
        if self.os == "windows" {
            "wormhole-rs.exe"
        } else {
            "wormhole-rs"
        }
    }

    /// The archive asset for `version_text` (the tag without its `v`, exactly as GoReleaser's
    /// `.Version` spells it).
    pub fn asset_name(&self, version_text: &str) -> String {
        format!(
            "{PROJECT_NAME}_{version_text}_{}_{}.{}",
            self.os,
            self.arch,
            self.archive_extension()
        )
    }
}

/// One downloadable file of a release.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Asset {
    /// File name, e.g. `wormhole-rs_0.1.0_linux_amd64.tar.gz`.
    pub name: String,
    /// Where to download it (GitHub redirects this to its CDN).
    #[serde(rename = "browser_download_url")]
    pub url: String,
    /// Size in bytes, as GitHub reports it.
    #[serde(default)]
    pub size: u64,
}

/// The latest release, as far as `update` cares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    /// The git tag, e.g. `v0.2.0`.
    pub tag: String,
    /// The tag without its leading `v` (GoReleaser's `.Version`, used in asset names).
    pub version_text: String,
    /// The parsed version.
    pub version: Version,
    /// The release page, for "download it yourself" messages.
    pub page_url: String,
    /// Its files.
    pub assets: Vec<Asset>,
}

#[derive(Deserialize)]
struct GithubRelease {
    tag_name: String,
    #[serde(default)]
    html_url: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    assets: Vec<Asset>,
}

impl Release {
    /// Parses GitHub's `releases/latest` response. Rejects drafts, pre-releases (which
    /// `latest` should never return, but a wrong answer must not install one) and tags that
    /// are not versions.
    pub fn from_github_json(json: &[u8]) -> Result<Self, String> {
        let raw: GithubRelease =
            serde_json::from_slice(json).map_err(|err| format!("unexpected JSON: {err}"))?;
        if raw.draft || raw.prerelease {
            return Err(format!("{} is a draft or pre-release", raw.tag_name));
        }
        if raw.assets.len() > MAX_ASSETS {
            return Err(format!(
                "{} lists {} assets",
                raw.tag_name,
                raw.assets.len()
            ));
        }
        let version = Version::parse(&raw.tag_name)
            .ok_or_else(|| format!("tag {:?} is not a version", raw.tag_name))?;
        let version_text = raw
            .tag_name
            .strip_prefix('v')
            .unwrap_or(&raw.tag_name)
            .to_owned();
        Ok(Self {
            tag: raw.tag_name,
            version_text,
            version,
            page_url: raw.html_url,
            assets: raw.assets,
        })
    }

    /// The asset called `name`, if the release has exactly one.
    pub fn asset(&self, name: &str) -> Option<&Asset> {
        let mut matches = self.assets.iter().filter(|asset| asset.name == name);
        let first = matches.next()?;
        matches.next().is_none().then_some(first)
    }
}

/// Why `checksums.txt` gave no usable digest for an asset.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ChecksumError {
    /// No line names the asset.
    #[error("checksums.txt has no line for {0}")]
    Missing(String),
    /// Two lines name the asset with different digests.
    #[error("checksums.txt lists {0} more than once")]
    Ambiguous(String),
    /// A line is not `<64 hex digits>  <name>`.
    #[error("checksums.txt line {0} is malformed")]
    Malformed(usize),
}

/// Finds `asset`'s SHA-256 in a GoReleaser `checksums.txt` (`<hex>  <name>` per line, the
/// format of `sha256sum`). Every line must be well formed, so a truncated or tampered file
/// fails loudly instead of yielding a partial answer.
pub fn checksum_for(checksums: &str, asset: &str) -> Result<[u8; 32], ChecksumError> {
    let mut found: Option<[u8; 32]> = None;
    for (index, line) in checksums.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let mut fields = line.split_whitespace();
        let (Some(hex_digest), Some(name), None) = (fields.next(), fields.next(), fields.next())
        else {
            return Err(ChecksumError::Malformed(index + 1));
        };
        let mut digest = [0u8; 32];
        hex::decode_to_slice(hex_digest, &mut digest)
            .map_err(|_| ChecksumError::Malformed(index + 1))?;
        // sha256sum marks binary-mode lines with a leading '*' on the name
        if name.strip_prefix('*').unwrap_or(name) != asset {
            continue;
        }
        if found.is_some_and(|previous| previous != digest) {
            return Err(ChecksumError::Ambiguous(asset.to_owned()));
        }
        found = Some(digest);
    }
    found.ok_or_else(|| ChecksumError::Missing(asset.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINE: &str = "7d0fe0c64d37f984ffd2f4aae99e026ecf577077beaad4f93da262721c7ef943";

    #[test]
    fn maps_every_release_target() {
        let cases = [
            ("linux", "x86_64", "wormhole-rs_1.2.3_linux_amd64.tar.gz"),
            ("linux", "aarch64", "wormhole-rs_1.2.3_linux_arm64.tar.gz"),
            ("linux", "arm", "wormhole-rs_1.2.3_linux_armv7.tar.gz"),
            ("macos", "x86_64", "wormhole-rs_1.2.3_darwin_amd64.tar.gz"),
            ("macos", "aarch64", "wormhole-rs_1.2.3_darwin_arm64.tar.gz"),
            ("windows", "x86_64", "wormhole-rs_1.2.3_windows_amd64.zip"),
        ];
        for (os, arch, want) in cases {
            let platform = Platform::from_target(os, arch).unwrap();
            assert_eq!(platform.asset_name("1.2.3"), want);
        }
        for (os, arch) in [
            ("windows", "aarch64"),
            ("freebsd", "x86_64"),
            ("linux", "riscv64"),
        ] {
            assert!(Platform::from_target(os, arch).is_none(), "{os}/{arch}");
        }
        assert!(
            Platform::current().is_some(),
            "this host should be a release target"
        );
    }

    #[test]
    fn checksum_lines_are_found_exactly() {
        let text = format!("{LINE}  a.tar.gz\n{LINE}  a.tar.gz.extra\n");
        assert_eq!(hex::encode(checksum_for(&text, "a.tar.gz").unwrap()), LINE);
        assert_eq!(
            checksum_for(&text, "a.tar"),
            Err(ChecksumError::Missing("a.tar".into()))
        );
        let starred = format!("{LINE} *b.zip\n");
        assert!(checksum_for(&starred, "b.zip").is_ok());
    }

    #[test]
    fn checksum_files_must_be_well_formed_and_unambiguous() {
        let other = LINE.replace('7', "8");
        let twice = format!("{LINE}  a\n{other}  a\n");
        assert_eq!(
            checksum_for(&twice, "a"),
            Err(ChecksumError::Ambiguous("a".into()))
        );
        for bad in [
            "xyz  a\n",
            "abcd\n",
            &format!("{LINE}  a  b\n"),
            &format!("{}  a\n", &LINE[1..]),
        ] {
            assert!(
                matches!(checksum_for(bad, "a"), Err(ChecksumError::Malformed(1))),
                "{bad}"
            );
        }
    }

    #[test]
    fn github_json_parses_and_rejects_prereleases() {
        let json = br#"{"tag_name":"v0.2.0","html_url":"https://x/r","assets":[
            {"name":"checksums.txt","browser_download_url":"https://x/c","size":1}]}"#;
        let release = Release::from_github_json(json).unwrap();
        assert_eq!(
            (release.tag.as_str(), release.version_text.as_str()),
            ("v0.2.0", "0.2.0")
        );
        assert_eq!(
            release.asset(CHECKSUMS_ASSET).map(|a| a.url.as_str()),
            Some("https://x/c")
        );
        let pre = br#"{"tag_name":"v0.3.0-rc.1","prerelease":true,"assets":[]}"#;
        assert!(Release::from_github_json(pre).is_err());
        assert!(Release::from_github_json(br#"{"tag_name":"latest","assets":[]}"#).is_err());
        assert!(Release::from_github_json(b"[]").is_err());
    }
}
