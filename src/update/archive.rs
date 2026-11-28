//! Pulls the executable out of a release archive (`.tar.gz`, or `.zip` on Windows) and checks
//! it looks like an executable for this OS before anything is written to disk.
//!
//! The tar reader is a few dozen lines of our own rather than the `tar` crate: GoReleaser's
//! archives are three short-named regular files (`LICENSE`, `README.md`, `wormhole-rs`), and
//! all we need is "find the one entry with this name", with every size checked against the
//! data actually present. PAX and GNU long-name headers are skipped like any other entry;
//! our binary's name is short enough never to need them.
//!
//! The archive's SHA-256 has already been checked against the release's `checksums.txt`
//! before this runs; the bounds here are about not trusting even that further than needed.

use std::io::{Cursor, Read};

use flate2::read::GzDecoder;

/// Size of a tar header and the unit tar data is padded to.
const TAR_BLOCK: usize = 512;

/// Room for the other files in the archive (LICENSE, README) on top of the binary limit.
const ARCHIVE_SLACK: usize = 1024 * 1024;

/// Why no binary could be taken from an archive.
#[derive(Debug, thiserror::Error)]
pub enum ArchiveError {
    /// The archive is corrupt or not the format its name says.
    #[error("corrupt archive: {0}")]
    Corrupt(String),
    /// No entry with the binary's name.
    #[error("the archive does not contain {0}")]
    NoBinary(String),
    /// More than one entry with the binary's name.
    #[error("the archive contains {0} more than once")]
    Duplicate(String),
    /// The binary (or the decompressed archive) is bigger than allowed.
    #[error("the archive's contents exceed {0} bytes")]
    TooLarge(usize),
    /// The entry is not an executable for this operating system.
    #[error("{0} in the archive is not a {1} executable")]
    NotExecutable(String, &'static str),
}

/// Extracts `binary_name` from the archive called `asset_name` (format chosen by extension),
/// refusing anything over `limit` bytes, and checks it is an executable for `os`
/// (GoReleaser's name: `linux`, `darwin`, `windows`).
pub fn extract_binary(
    archive: &[u8],
    asset_name: &str,
    binary_name: &str,
    os: &str,
    limit: usize,
) -> Result<Vec<u8>, ArchiveError> {
    let binary = if asset_name.ends_with(".zip") {
        extract_from_zip(archive, binary_name, limit)?
    } else if asset_name.ends_with(".tar.gz") {
        extract_from_tar_gz(archive, binary_name, limit)?
    } else {
        return Err(ArchiveError::Corrupt(format!(
            "unknown archive type {asset_name}"
        )));
    };
    check_executable(&binary, binary_name, os)?;
    Ok(binary)
}

fn extract_from_tar_gz(archive: &[u8], name: &str, limit: usize) -> Result<Vec<u8>, ArchiveError> {
    let cap = limit.saturating_add(ARCHIVE_SLACK);
    let mut tar = Vec::new();
    GzDecoder::new(archive)
        .take(u64::try_from(cap).unwrap_or(u64::MAX).saturating_add(1))
        .read_to_end(&mut tar)
        .map_err(|err| ArchiveError::Corrupt(format!("gzip: {err}")))?;
    if tar.len() > cap {
        return Err(ArchiveError::TooLarge(cap));
    }
    find_in_tar(&tar, name, limit)
}

/// Walks tar headers looking for exactly one regular file whose last path component is
/// `name`. Every header's checksum and size are validated before its data is touched.
fn find_in_tar(tar: &[u8], name: &str, limit: usize) -> Result<Vec<u8>, ArchiveError> {
    let mut found: Option<&[u8]> = None;
    let mut offset = 0;
    while let Some(header) = tar.get(offset..offset + TAR_BLOCK) {
        if header.iter().all(|&b| b == 0) {
            break; // end-of-archive marker
        }
        let entry = TarHeader::parse(header)?;
        let data_start = offset + TAR_BLOCK;
        let data = data_start
            .checked_add(entry.size)
            .and_then(|end| tar.get(data_start..end))
            .ok_or_else(|| ArchiveError::Corrupt("tar entry runs past the end".into()))?;
        if entry.is_regular_file && base_name(&entry.path) == name {
            if found.is_some() {
                return Err(ArchiveError::Duplicate(name.to_owned()));
            }
            if data.len() > limit {
                return Err(ArchiveError::TooLarge(limit));
            }
            found = Some(data);
        }
        offset = data_start + entry.size.div_ceil(TAR_BLOCK) * TAR_BLOCK;
    }
    found
        .map(<[u8]>::to_vec)
        .ok_or_else(|| ArchiveError::NoBinary(name.to_owned()))
}

/// The fields of a ustar header we use.
struct TarHeader {
    path: String,
    size: usize,
    is_regular_file: bool,
}

impl TarHeader {
    fn parse(header: &[u8]) -> Result<Self, ArchiveError> {
        verify_tar_checksum(header)?;
        let size = parse_octal(&header[124..136])
            .ok_or_else(|| ArchiveError::Corrupt("bad tar entry size".into()))?;
        let name = nul_terminated(&header[0..100]);
        // ustar keeps long paths' directories in a separate prefix field
        let path = if &header[257..262] == b"ustar" {
            let prefix = nul_terminated(&header[345..500]);
            if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            }
        } else {
            name
        };
        let type_flag = header[156];
        Ok(Self {
            path,
            size,
            is_regular_file: type_flag == b'0' || type_flag == 0,
        })
    }
}

/// Tar's checksum: the byte sum of the header with the checksum field read as spaces.
fn verify_tar_checksum(header: &[u8]) -> Result<(), ArchiveError> {
    let stored = parse_octal(&header[148..156])
        .ok_or_else(|| ArchiveError::Corrupt("bad tar header checksum field".into()))?;
    let sum: usize = header
        .iter()
        .enumerate()
        .map(|(i, &b)| {
            if (148..156).contains(&i) {
                32
            } else {
                usize::from(b)
            }
        })
        .sum();
    if sum != stored {
        return Err(ArchiveError::Corrupt("tar header checksum mismatch".into()));
    }
    Ok(())
}

/// Parses a NUL/space-padded octal field. Base-256 (huge) sizes are refused: no entry we
/// could accept is over 8 GiB.
fn parse_octal(field: &[u8]) -> Option<usize> {
    let text = std::str::from_utf8(field).ok()?;
    let digits = text.trim_matches(|c: char| c == '\0' || c == ' ');
    if digits.is_empty() || !digits.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return None;
    }
    usize::from_str_radix(digits, 8).ok()
}

fn nul_terminated(field: &[u8]) -> String {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    String::from_utf8_lossy(&field[..end]).into_owned()
}

fn base_name(path: &str) -> &str {
    path.trim_end_matches('/')
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(path)
}

fn extract_from_zip(archive: &[u8], name: &str, limit: usize) -> Result<Vec<u8>, ArchiveError> {
    let corrupt = |err: zip::result::ZipError| ArchiveError::Corrupt(format!("zip: {err}"));
    let mut zip = zip::ZipArchive::new(Cursor::new(archive)).map_err(corrupt)?;
    let mut found = None;
    for index in 0..zip.len() {
        let entry = zip.by_index(index).map_err(corrupt)?;
        let entry_name = entry.name().map_err(corrupt)?;
        if entry.is_file() && base_name(&entry_name) == name {
            if found.is_some() {
                return Err(ArchiveError::Duplicate(name.to_owned()));
            }
            found = Some(index);
        }
    }
    let index = found.ok_or_else(|| ArchiveError::NoBinary(name.to_owned()))?;
    let entry = zip.by_index(index).map_err(corrupt)?;
    // The declared size is advisory (a hostile zip can lie), so the read is capped as well.
    let mut binary = Vec::new();
    entry
        .take(u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1))
        .read_to_end(&mut binary)
        .map_err(|err| ArchiveError::Corrupt(format!("zip: {err}")))?;
    if binary.len() > limit {
        return Err(ArchiveError::TooLarge(limit));
    }
    Ok(binary)
}

/// Checks the file's magic number: ELF on Linux, Mach-O (thin or universal) on macOS, PE
/// (`MZ`) on Windows. A wrong-platform or garbage file is caught here rather than after it
/// has replaced a working binary.
fn check_executable(binary: &[u8], name: &str, os: &str) -> Result<(), ArchiveError> {
    const MACHO: [[u8; 4]; 4] = [
        [0xcf, 0xfa, 0xed, 0xfe], // 64-bit little-endian
        [0xce, 0xfa, 0xed, 0xfe], // 32-bit little-endian
        [0xca, 0xfe, 0xba, 0xbe], // universal ("fat")
        [0xca, 0xfe, 0xba, 0xbf], // universal, 64-bit offsets
    ];
    let (ok, kind) = match os {
        "linux" => (binary.starts_with(b"\x7fELF"), "Linux (ELF)"),
        "darwin" => (
            MACHO.iter().any(|m| binary.starts_with(m)),
            "macOS (Mach-O)",
        ),
        "windows" => (binary.starts_with(b"MZ"), "Windows (PE)"),
        _ => (false, "known"),
    };
    if ok {
        Ok(())
    } else {
        Err(ArchiveError::NotExecutable(name.to_owned(), kind))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::Write;

    /// A ustar entry header for `name` of `size` bytes, with a correct checksum.
    pub(crate) fn tar_header(name: &str, size: usize, type_flag: u8) -> [u8; TAR_BLOCK] {
        let mut header = [0u8; TAR_BLOCK];
        header[..name.len()].copy_from_slice(name.as_bytes());
        header[100..107].copy_from_slice(b"0000755");
        header[124..135].copy_from_slice(format!("{size:011o}").as_bytes());
        header[156] = type_flag;
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        header[148..156].copy_from_slice(b"        ");
        let sum: usize = header.iter().map(|&b| usize::from(b)).sum();
        header[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
        header
    }

    /// A gzipped tar of `(name, contents)` regular files.
    pub(crate) fn tar_gz(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut tar = Vec::new();
        for (name, contents) in files {
            tar.extend_from_slice(&tar_header(name, contents.len(), b'0'));
            tar.extend_from_slice(contents);
            tar.resize(tar.len().div_ceil(TAR_BLOCK) * TAR_BLOCK, 0);
        }
        tar.extend_from_slice(&[0u8; TAR_BLOCK * 2]);
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(&tar).unwrap();
        gz.finish().unwrap()
    }

    fn zip_of(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, contents) in files {
            writer
                .start_file(*name, zip::write::SimpleFileOptions::default())
                .unwrap();
            writer.write_all(contents).unwrap();
        }
        writer.finish().unwrap().into_inner()
    }

    const ELF: &[u8] = b"\x7fELF fake binary";

    #[test]
    fn finds_the_binary_among_goreleaser_files() {
        let archive = tar_gz(&[
            ("LICENSE", b"MIT"),
            ("README.md", b"# hi"),
            ("wormhole-rs", ELF),
        ]);
        let got = extract_binary(&archive, "x.tar.gz", "wormhole-rs", "linux", 1024).unwrap();
        assert_eq!(got, ELF);
        let archive = tar_gz(&[("dir/wormhole-rs", ELF)]);
        assert!(extract_binary(&archive, "x.tar.gz", "wormhole-rs", "linux", 1024).is_ok());
    }

    #[test]
    fn zip_archives_work_too() {
        let archive = zip_of(&[("LICENSE", b"MIT"), ("wormhole-rs.exe", b"MZ fake")]);
        let got = extract_binary(&archive, "x.zip", "wormhole-rs.exe", "windows", 1024).unwrap();
        assert_eq!(got, b"MZ fake");
        let dup = zip_of(&[("a/wormhole-rs.exe", b"MZ"), ("b/wormhole-rs.exe", b"MZ")]);
        assert!(matches!(
            extract_binary(&dup, "x.zip", "wormhole-rs.exe", "windows", 1024),
            Err(ArchiveError::Duplicate(_))
        ));
    }

    #[test]
    fn refuses_missing_duplicate_oversized_and_foreign_binaries() {
        let extract = |archive: &[u8], limit| {
            extract_binary(archive, "x.tar.gz", "wormhole-rs", "linux", limit)
        };
        let missing = tar_gz(&[("wormhole-rs-other", ELF)]);
        assert!(matches!(
            extract(&missing, 1024),
            Err(ArchiveError::NoBinary(_))
        ));
        let dup = tar_gz(&[("wormhole-rs", ELF), ("x/wormhole-rs", ELF)]);
        assert!(matches!(
            extract(&dup, 1024),
            Err(ArchiveError::Duplicate(_))
        ));
        let big = tar_gz(&[("wormhole-rs", ELF)]);
        assert!(matches!(extract(&big, 4), Err(ArchiveError::TooLarge(4))));
        let macho = tar_gz(&[("wormhole-rs", b"\xcf\xfa\xed\xfe mach-o")]);
        assert!(matches!(
            extract(&macho, 1024),
            Err(ArchiveError::NotExecutable(..))
        ));
        assert!(extract_binary(&macho, "x.tar.gz", "wormhole-rs", "darwin", 1024).is_ok());
        assert!(matches!(
            extract(b"not gzip", 1024),
            Err(ArchiveError::Corrupt(_))
        ));
    }

    #[test]
    fn corrupt_tar_headers_are_refused() {
        // a size field claiming more data than the archive holds
        let mut tar = tar_header("wormhole-rs", 1 << 20, b'0').to_vec();
        tar.extend_from_slice(&[0u8; TAR_BLOCK]);
        assert!(matches!(
            find_in_tar(&tar, "wormhole-rs", 1 << 30),
            Err(ArchiveError::Corrupt(_))
        ));
        // a flipped byte breaks the header checksum
        let mut tar = tar_header("wormhole-rs", 0, b'0').to_vec();
        tar[0] ^= 1;
        tar.extend_from_slice(&[0u8; TAR_BLOCK * 2]);
        assert!(matches!(
            find_in_tar(&tar, "wormhole-rs", 1024),
            Err(ArchiveError::Corrupt(_))
        ));
        // a symlink with the binary's name is not the binary
        let mut tar = tar_header("wormhole-rs", 0, b'2').to_vec();
        tar.extend_from_slice(&[0u8; TAR_BLOCK * 2]);
        assert!(matches!(
            find_in_tar(&tar, "wormhole-rs", 1024),
            Err(ArchiveError::NoBinary(_))
        ));
    }
}
