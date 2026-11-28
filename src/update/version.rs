//! Release version numbers: just enough semver to order our own tags (`v0.1.0`, `0.2.0-rc.1`)
//! and to recognise a development build, which has no release to compare against.
//!
//! Ordering follows semver §11: `major.minor.patch` numerically, then a version with a
//! pre-release tag sorts below the same version without one, pre-release identifiers compare
//! numerically when both are numbers and as ASCII otherwise, and numbers sort below words.
//! Build metadata (`+…`) is ignored.

use std::cmp::Ordering;
use std::fmt;

/// Longest version string we will parse; anything longer is not one of our tags.
const MAX_VERSION_LEN: usize = 64;

/// A parsed `major.minor.patch[-pre]` version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    /// Major version.
    pub major: u64,
    /// Minor version.
    pub minor: u64,
    /// Patch version.
    pub patch: u64,
    /// Pre-release identifiers (`rc.1` is `[Alpha("rc"), Numeric(1)]`); empty for a release.
    pub pre: Vec<Identifier>,
}

/// One dot-separated pre-release identifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Identifier {
    /// All digits.
    Numeric(u64),
    /// Anything else.
    Alpha(String),
}

impl Version {
    /// Parses `1.2.3`, `v1.2.3`, `1.2.3-rc.1` or `1.2.3+build`. Returns `None` for anything
    /// else (including empty parts, non-digits in the core, or an over-long string).
    pub fn parse(text: &str) -> Option<Self> {
        if text.len() > MAX_VERSION_LEN {
            return None;
        }
        let text = text.strip_prefix('v').unwrap_or(text);
        let text = text.split_once('+').map_or(text, |(core, _build)| core);
        let (core, pre) = match text.split_once('-') {
            Some((core, pre)) => (core, Some(pre)),
            None => (text, None),
        };
        let mut parts = core.split('.');
        let major = parse_number(parts.next()?)?;
        let minor = parse_number(parts.next()?)?;
        let patch = parse_number(parts.next()?)?;
        if parts.next().is_some() {
            return None;
        }
        let pre = match pre {
            None => Vec::new(),
            Some(pre) => pre
                .split('.')
                .map(parse_identifier)
                .collect::<Option<_>>()?,
        };
        Some(Self {
            major,
            minor,
            patch,
            pre,
        })
    }

    /// Whether this is a development or snapshot build rather than a tagged release: `0.0.0`
    /// (the Cargo version when no release version was given) or a pre-release tag containing
    /// `dev` or `snapshot` (GoReleaser's `--snapshot`). Such builds get no update notice.
    pub fn is_dev(&self) -> bool {
        if (self.major, self.minor, self.patch) == (0, 0, 0) {
            return true;
        }
        self.pre.iter().any(|id| match id {
            Identifier::Alpha(word) => {
                let word = word.to_ascii_lowercase();
                word.contains("dev") || word.contains("snapshot")
            }
            Identifier::Numeric(_) => false,
        })
    }
}

/// Whether `text` is a version this binary can update from: parseable and not a dev build.
pub fn is_release(text: &str) -> bool {
    Version::parse(text).is_some_and(|v| !v.is_dev())
}

fn parse_number(part: &str) -> Option<u64> {
    if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    part.parse().ok()
}

fn parse_identifier(part: &str) -> Option<Identifier> {
    if part.is_empty() || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return None;
    }
    Some(match parse_number(part) {
        Some(number) => Identifier::Numeric(number),
        None => Identifier::Alpha(part.to_owned()),
    })
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (self.pre.is_empty(), other.pre.is_empty()) {
                (true, true) => Ordering::Equal,
                // a release outranks any pre-release of the same version
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => self.pre.cmp(&other.pre),
            })
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Identifier {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Identifier::Numeric(a), Identifier::Numeric(b)) => a.cmp(b),
            (Identifier::Numeric(_), Identifier::Alpha(_)) => Ordering::Less,
            (Identifier::Alpha(_), Identifier::Numeric(_)) => Ordering::Greater,
            (Identifier::Alpha(a), Identifier::Alpha(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for Identifier {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        for (index, id) in self.pre.iter().enumerate() {
            f.write_str(if index == 0 { "-" } else { "." })?;
            match id {
                Identifier::Numeric(number) => write!(f, "{number}")?,
                Identifier::Alpha(word) => f.write_str(word)?,
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(text: &str) -> Version {
        Version::parse(text).unwrap_or_else(|| panic!("{text} should parse"))
    }

    #[test]
    fn parses_tags_and_plain_versions() {
        assert_eq!(v("v0.1.0"), v("0.1.0"));
        assert_eq!(v("1.2.3+build.7"), v("1.2.3"));
        assert_eq!(v("1.2.3-rc.1").to_string(), "1.2.3-rc.1");
        assert_eq!(v("10.20.30").to_string(), "10.20.30");
    }

    #[test]
    fn rejects_garbage() {
        for bad in [
            "",
            "v",
            "1",
            "1.2",
            "1.2.3.4",
            "1..3",
            "a.b.c",
            "1.2.x",
            "1.2.3-",
            "1.2.3-rc..1",
            "1.2.3-r c",
            " 1.2.3",
            "-1.2.3",
        ] {
            assert!(Version::parse(bad).is_none(), "{bad:?} should not parse");
        }
        assert!(Version::parse(&format!("1.2.3-{}", "a".repeat(80))).is_none());
    }

    #[test]
    fn orders_like_semver() {
        let ascending = [
            "0.0.9",
            "0.1.0-alpha",
            "0.1.0-alpha.1",
            "0.1.0-alpha.beta",
            "0.1.0-beta.2",
            "0.1.0-beta.11",
            "0.1.0-rc.1",
            "0.1.0",
            "0.1.1",
            "0.2.0",
            "0.10.0",
            "1.0.0",
        ];
        for pair in ascending.windows(2) {
            assert!(v(pair[0]) < v(pair[1]), "{} < {}", pair[0], pair[1]);
        }
        assert_eq!(v("v1.0.0").cmp(&v("1.0.0+meta")), Ordering::Equal);
    }

    #[test]
    fn recognises_dev_builds() {
        assert!(v("0.0.0-dev").is_dev());
        assert!(v("0.0.0").is_dev());
        assert!(v("0.1.1-SNAPSHOT-abc1234").is_dev());
        assert!(!v("0.1.0").is_dev());
        assert!(!v("0.2.0-rc.1").is_dev());
        assert!(!is_release("0.0.0-dev"));
        assert!(!is_release("not a version"));
        assert!(is_release("0.1.0"));
    }
}
