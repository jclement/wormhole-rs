//! Directory transfer: zip a directory for sending, and unzip a received one safely.
//!
//! **Sending.** Python streams a sized zip (`zipstream`); wormhole-william writes a temporary
//! zip file. We do what Go does: the offer must state `zipsize` before the first byte, and a
//! temp file gives the exact size with ordinary deflate and no seeking tricks. Like Python's
//! `walk(followlinks=True, preserve_empty=True)`, symlinks are followed (their targets are
//! sent), empty directories are kept, and arcnames are relative to the directory.
//!
//! **Receiving.** The zip comes from a peer and is hostile until proven otherwise. Every
//! entry name goes through [`sanitize_entry_name`] (no absolute paths, drive prefixes or
//! `..`); symlinks, devices, FIFOs and sockets are refused; the number of files and the
//! number of bytes actually decompressed are capped at what the offer promised (`numfiles`,
//! `numbytes`), which is also what the user agreed to and what free space was checked
//! against, so a zip bomb stops at the promise. Extraction goes into a fresh temporary
//! directory that the caller renames into place, so nothing is ever written outside it and
//! a failure leaves nothing behind. Entries are opened with `create_new`, so duplicate
//! names inside one zip are refused rather than silently overwritten.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, Read, Seek, Write};
use std::path::{Component, Path, PathBuf};

use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use super::temp::TempPath;

/// Unix file-type bits of a zip entry's external attributes (`st_mode & S_IFMT`).
const S_IFMT: u32 = 0o170000;
const S_IFREG: u32 = 0o100000;
const S_IFDIR: u32 = 0o040000;

/// Why a received zip was refused or could not be built.
#[derive(Debug, thiserror::Error)]
pub enum ZipDirError {
    #[error("{context}: {source}")]
    Io { context: String, source: io::Error },
    #[error("bad zip archive: {0}")]
    Zip(String),
    #[error("unsafe entry {name:?} in the received zip: {reason}")]
    Unsafe { name: String, reason: &'static str },
    #[error(
        "the received zip holds more than the {limit} {what} the sender offered; refusing to unpack it"
    )]
    OverLimit { what: &'static str, limit: u64 },
}

fn io_err(context: impl Into<String>) -> impl FnOnce(io::Error) -> ZipDirError {
    let context = context.into();
    move |source| ZipDirError::Io { context, source }
}

// ---- Sending ----

/// A zip of a directory, ready to stream, with the numbers the offer needs.
#[derive(Debug)]
pub struct BuiltZip {
    /// The zip, deleted when this is dropped.
    pub temp: TempPath,
    /// Size of the zip in bytes (`zipsize`).
    pub zip_size: u64,
    /// Sum of the uncompressed file sizes (`numbytes`).
    pub total_bytes: u64,
    /// Number of regular files (`numfiles`; directories are not counted, as upstream).
    pub file_count: u64,
}

/// Zips `dir` into a temporary file in `temp_dir`. Blocking; run it off the async runtime.
pub fn build_zip(dir: &Path, temp_dir: &Path) -> Result<BuiltZip, ZipDirError> {
    let (temp, file) = TempPath::create_file(temp_dir, "wormhole-dir.zip")
        .map_err(io_err("creating a temporary zip file"))?;
    let mut entries = Vec::new();
    let mut seen_dirs = HashSet::new();
    collect_entries(dir, Path::new(""), &mut entries, &mut seen_dirs)?;

    let mut writer = ZipWriter::new(io::BufWriter::new(file));
    let mut total_bytes = 0u64;
    let mut file_count = 0u64;
    for entry in &entries {
        let arcname = arcname(&entry.relative);
        let options = SimpleFileOptions::default()
            .compression_method(CompressionMethod::Deflated)
            .unix_permissions(entry.mode & 0o777)
            .large_file(entry.size >= u64::from(u32::MAX));
        if entry.is_dir {
            writer
                .add_directory(arcname, options)
                .map_err(|err| ZipDirError::Zip(err.to_string()))?;
            continue;
        }
        writer
            .start_file(arcname, options)
            .map_err(|err| ZipDirError::Zip(err.to_string()))?;
        let source = dir.join(&entry.relative);
        let mut input =
            File::open(&source).map_err(io_err(format!("reading {}", source.display())))?;
        let copied = io::copy(&mut input, &mut writer)
            .map_err(io_err(format!("zipping {}", source.display())))?;
        total_bytes = total_bytes.saturating_add(copied);
        file_count += 1;
    }
    let mut out = writer
        .finish()
        .map_err(|err| ZipDirError::Zip(err.to_string()))?;
    out.flush().map_err(io_err("writing the temporary zip"))?;
    let zip_size = out
        .get_mut()
        .seek(io::SeekFrom::End(0))
        .map_err(io_err("sizing the temporary zip"))?;
    Ok(BuiltZip {
        temp,
        zip_size,
        total_bytes,
        file_count,
    })
}

struct WalkEntry {
    relative: PathBuf,
    is_dir: bool,
    mode: u32,
    size: u64,
}

/// Depth-first walk in name order (deterministic zips), following symlinks like Python's
/// `walk(followlinks=True)`. A symlink loop is cut at the second visit of a directory.
fn collect_entries(
    root: &Path,
    relative: &Path,
    out: &mut Vec<WalkEntry>,
    seen_dirs: &mut HashSet<PathBuf>,
) -> Result<(), ZipDirError> {
    let here = root.join(relative);
    let canonical =
        fs::canonicalize(&here).map_err(io_err(format!("reading {}", here.display())))?;
    if !seen_dirs.insert(canonical) {
        return Ok(());
    }
    let mut names: Vec<_> = fs::read_dir(&here)
        .map_err(io_err(format!("listing {}", here.display())))?
        .map(|entry| entry.map(|e| e.file_name()))
        .collect::<Result<_, _>>()
        .map_err(io_err(format!("listing {}", here.display())))?;
    names.sort();
    if names.is_empty() && !relative.as_os_str().is_empty() {
        out.push(WalkEntry {
            relative: relative.to_owned(),
            is_dir: true,
            mode: 0o755,
            size: 0,
        });
    }
    for name in names {
        let child = relative.join(&name);
        let full = root.join(&child);
        // metadata() follows symlinks, as upstream does.
        let meta = fs::metadata(&full).map_err(io_err(format!("reading {}", full.display())))?;
        if meta.is_dir() {
            collect_entries(root, &child, out, seen_dirs)?;
        } else if meta.is_file() {
            out.push(WalkEntry {
                relative: child,
                is_dir: false,
                mode: file_mode(&meta),
                size: meta.len(),
            });
        }
        // Sockets, FIFOs and devices inside a directory are skipped: there is nothing
        // meaningful to send.
    }
    Ok(())
}

#[cfg(unix)]
fn file_mode(meta: &fs::Metadata) -> u32 {
    std::os::unix::fs::PermissionsExt::mode(&meta.permissions())
}

#[cfg(not(unix))]
fn file_mode(meta: &fs::Metadata) -> u32 {
    if meta.permissions().readonly() {
        0o444
    } else {
        0o644
    }
}

/// The zip name for a relative path: components joined with `/` on every platform.
fn arcname(relative: &Path) -> String {
    relative
        .components()
        .map(|c| c.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

// ---- Receiving ----

/// The limits the offer promised; extraction stops the moment either is exceeded.
#[derive(Debug, Clone, Copy)]
pub struct ExtractLimits {
    pub max_files: u64,
    pub max_bytes: u64,
}

/// Turns a zip entry name into a safe relative path, or explains why it is not one.
///
/// Both `/` and `\` separate components (Windows zippers emit `\`). Empty and `.`
/// components are dropped (`./a//b` is `a/b`); `..`, a leading separator, a drive or UNC
/// prefix, and NUL bytes are refused. The result has at least one component and only
/// plain names, so `dest.join(result)` is always inside `dest`.
pub fn sanitize_entry_name(name: &str) -> Result<PathBuf, &'static str> {
    if name.contains('\0') {
        return Err("contains a NUL byte");
    }
    if name.starts_with('/') || name.starts_with('\\') {
        return Err("absolute path");
    }
    let mut clean = PathBuf::new();
    for part in name.split(['/', '\\']) {
        match part {
            "" | "." => continue,
            ".." => return Err("parent-directory component"),
            _ if is_windows_prefix(part) => return Err("drive or device prefix"),
            _ => clean.push(part),
        }
    }
    // Belt and braces: whatever the platform's parser makes of it, only plain names.
    if clean.as_os_str().is_empty()
        || !clean
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
    {
        return Err("empty or not a plain relative path");
    }
    Ok(clean)
}

/// `C:`-style drive letters anywhere are refused on every platform (they would be
/// prefixes on Windows); on Windows any `:` is refused (alternate data streams).
fn is_windows_prefix(part: &str) -> bool {
    let bytes = part.as_bytes();
    let drive = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    drive || (cfg!(windows) && part.contains(':'))
}

/// Unpacks the zip at `zip_path` into a new temporary directory in `parent`, enforcing
/// `limits`. Returns the temporary directory for the caller to rename into place.
/// Blocking; run it off the async runtime.
pub fn extract_zip(
    zip_path: &Path,
    parent: &Path,
    stem: &str,
    limits: ExtractLimits,
) -> Result<TempPath, ZipDirError> {
    let file = File::open(zip_path).map_err(io_err("opening the received zip"))?;
    let mut archive = ZipArchive::new(io::BufReader::new(file))
        .map_err(|err| ZipDirError::Zip(err.to_string()))?;
    let target = TempPath::create_dir(parent, stem).map_err(io_err(format!(
        "creating a directory in {}",
        parent.display()
    )))?;
    let mut files = 0u64;
    let mut bytes_left = limits.max_bytes;
    for index in 0..archive.len() {
        let mut entry = archive
            .by_index(index)
            .map_err(|err| ZipDirError::Zip(err.to_string()))?;
        let raw_name = String::from_utf8_lossy(entry.name_raw()).into_owned();
        let unsafe_entry = |reason| ZipDirError::Unsafe {
            name: raw_name.clone(),
            reason,
        };
        let relative = sanitize_entry_name(&raw_name).map_err(unsafe_entry)?;
        let kind = entry.unix_mode().map(|mode| mode & S_IFMT).unwrap_or(0);
        if entry.is_symlink() || !(kind == 0 || kind == S_IFREG || kind == S_IFDIR) {
            return Err(unsafe_entry("symlink, device, FIFO or socket"));
        }
        let out_path = target.path().join(&relative);
        if entry.is_dir() || kind == S_IFDIR {
            fs::create_dir_all(&out_path).map_err(io_err(format!("creating {raw_name:?}")))?;
            continue;
        }
        files += 1;
        if files > limits.max_files {
            return Err(ZipDirError::OverLimit {
                what: "files",
                limit: limits.max_files,
            });
        }
        if let Some(dir) = out_path.parent() {
            fs::create_dir_all(dir).map_err(io_err(format!("creating {raw_name:?}")))?;
        }
        let mut out = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&out_path)
            .map_err(io_err(format!("writing {raw_name:?}")))?;
        bytes_left = copy_limited(&mut entry, &mut out, bytes_left).map_err(|err| match err {
            CopyError::Io(source) => ZipDirError::Io {
                context: format!("unpacking {raw_name:?}"),
                source,
            },
            CopyError::OverLimit => ZipDirError::OverLimit {
                what: "bytes",
                limit: limits.max_bytes,
            },
        })?;
        set_permissions(&out_path, entry.unix_mode());
    }
    Ok(target)
}

enum CopyError {
    Io(io::Error),
    OverLimit,
}

/// Copies `reader` to `writer`, failing as soon as more than `budget` bytes come out. The
/// count is of bytes actually produced by the decompressor, never the header's claim.
fn copy_limited(
    reader: &mut impl Read,
    writer: &mut impl Write,
    mut budget: u64,
) -> Result<u64, CopyError> {
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf).map_err(CopyError::Io)?;
        if n == 0 {
            return Ok(budget);
        }
        let n64 = n as u64;
        if n64 > budget {
            return Err(CopyError::OverLimit);
        }
        budget -= n64;
        writer.write_all(&buf[..n]).map_err(CopyError::Io)?;
    }
}

/// Restores permission bits like Python's receiver: `mode & 0o755`, so no setuid, setgid,
/// sticky or group/world-write bits ever come from a peer.
#[cfg(unix)]
fn set_permissions(path: &Path, mode: Option<u32>) {
    use std::os::unix::fs::PermissionsExt;
    if let Some(mode) = mode {
        // Owner must keep read/write or we could not clean up or overwrite later.
        let bits = (mode & 0o755) | 0o600;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(bits));
    }
}

#[cfg(not(unix))]
fn set_permissions(_path: &Path, _mode: Option<u32>) {}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn write_zip(path: &Path, entries: &[(&str, &[u8])]) {
        let mut zip = ZipWriter::new(File::create(path).unwrap());
        for (name, data) in entries {
            if name.ends_with('/') {
                zip.add_directory(*name, SimpleFileOptions::default())
                    .unwrap();
            } else {
                zip.start_file(*name, SimpleFileOptions::default()).unwrap();
                zip.write_all(data).unwrap();
            }
        }
        zip.finish().unwrap();
    }

    const ROOMY: ExtractLimits = ExtractLimits {
        max_files: 100,
        max_bytes: 1 << 20,
    };

    #[test]
    fn sanitizer_accepts_normal_names_and_normalises() {
        assert_eq!(
            sanitize_entry_name("a.txt").unwrap(),
            PathBuf::from("a.txt")
        );
        assert_eq!(
            sanitize_entry_name("./sub//deeper/c.txt").unwrap(),
            Path::new("sub").join("deeper").join("c.txt")
        );
        assert_eq!(
            sanitize_entry_name("win\\style\\name.txt").unwrap(),
            Path::new("win").join("style").join("name.txt")
        );
        assert_eq!(sanitize_entry_name("dir/").unwrap(), PathBuf::from("dir"));
        assert_eq!(
            sanitize_entry_name("ünï cødé/文件.txt").unwrap(),
            Path::new("ünï cødé").join("文件.txt")
        );
        assert_eq!(
            sanitize_entry_name("..hidden").unwrap(),
            PathBuf::from("..hidden")
        );
    }

    #[test]
    fn sanitizer_rejects_escapes() {
        for bad in [
            "/etc/passwd",
            "\\windows\\system32",
            "../escape",
            "a/../../escape",
            "a\\..\\..\\escape",
            "C:/Windows",
            "c:evil",
            "",
            ".",
            "./",
            "a\0b",
        ] {
            assert!(sanitize_entry_name(bad).is_err(), "{bad:?} must be refused");
        }
    }

    proptest! {
        #[test]
        fn sanitized_paths_never_escape(name in "\\PC{0,40}") {
            if let Ok(path) = sanitize_entry_name(&name) {
                prop_assert!(path.components().all(|c| matches!(c, Component::Normal(_))));
                let dest = Path::new("/target/dir");
                prop_assert!(dest.join(&path).starts_with(dest));
                prop_assert!(!path.as_os_str().is_empty());
            }
        }

        #[test]
        fn sanitizer_on_hostile_alphabet(parts in proptest::collection::vec(
            prop_oneof![Just(".."), Just("."), Just(""), Just("/"), Just("\\"),
                        Just("C:"), Just("a"), Just("b c"), Just("\0")], 0..8)) {
            let name = parts.concat();
            if let Ok(path) = sanitize_entry_name(&name) {
                prop_assert!(path.components().all(|c| matches!(c, Component::Normal(_))));
                prop_assert!(!name.split(['/', '\\']).any(|p| p == ".."));
            }
        }
    }

    #[test]
    fn round_trip_keeps_tree_and_counts() {
        let src = tempfile::tempdir().unwrap();
        let root = src.path().join("tree");
        fs::create_dir_all(root.join("sub/deeper")).unwrap();
        fs::create_dir_all(root.join("empty")).unwrap();
        fs::create_dir_all(root.join("with space")).unwrap();
        fs::write(root.join("a.txt"), b"hello\n").unwrap();
        fs::write(root.join("sub/b.bin"), vec![7u8; 30_000]).unwrap();
        fs::write(root.join("sub/deeper/c.txt"), b"deep\n").unwrap();
        fs::write(root.join("with space/d.txt"), b"spaced\n").unwrap();
        fs::write(root.join("ünïcode.txt"), b"u\n").unwrap();

        let tmp = tempfile::tempdir().unwrap();
        let built = build_zip(&root, tmp.path()).unwrap();
        assert_eq!(built.file_count, 5);
        assert_eq!(built.total_bytes, 6 + 30_000 + 5 + 7 + 2);
        assert_eq!(
            built.zip_size,
            fs::metadata(built.temp.path()).unwrap().len()
        );

        let out = tempfile::tempdir().unwrap();
        let limits = ExtractLimits {
            max_files: built.file_count,
            max_bytes: built.total_bytes,
        };
        let extracted = extract_zip(built.temp.path(), out.path(), "tree", limits).unwrap();
        let dest = out.path().join("tree");
        extracted.persist(&dest, false).unwrap();
        assert_eq!(fs::read(dest.join("sub/deeper/c.txt")).unwrap(), b"deep\n");
        assert_eq!(
            fs::read(dest.join("with space/d.txt")).unwrap(),
            b"spaced\n"
        );
        assert_eq!(fs::read(dest.join("ünïcode.txt")).unwrap(), b"u\n");
        assert!(dest.join("empty").is_dir());
    }

    #[cfg(unix)]
    #[test]
    fn sender_follows_symlinks_and_survives_loops() {
        let src = tempfile::tempdir().unwrap();
        let root = src.path().join("tree");
        fs::create_dir_all(root.join("real")).unwrap();
        fs::write(root.join("real/file.txt"), b"x").unwrap();
        std::os::unix::fs::symlink(root.join("real/file.txt"), root.join("link.txt")).unwrap();
        std::os::unix::fs::symlink(&root, root.join("real/loop")).unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let built = build_zip(&root, tmp.path()).unwrap();
        assert_eq!(
            built.file_count, 2,
            "link.txt is sent as a file; the loop is cut"
        );
    }

    #[test]
    fn zip_slip_entries_are_refused_and_nothing_is_left() {
        for evil in ["../evil.txt", "/abs.txt", "a/../../evil.txt", "C:/x.txt"] {
            let tmp = tempfile::tempdir().unwrap();
            let zip_path = tmp.path().join("in.zip");
            write_zip(&zip_path, &[("fine.txt", b"ok"), (evil, b"pwned")]);
            let out = tmp.path().join("out");
            fs::create_dir(&out).unwrap();
            let err = extract_zip(&zip_path, &out, "d", ROOMY).unwrap_err();
            assert!(matches!(err, ZipDirError::Unsafe { .. }), "{evil}: {err}");
            assert_eq!(fs::read_dir(&out).unwrap().count(), 0, "temp dir removed");
            assert!(!tmp.path().join("evil.txt").exists());
        }
    }

    #[test]
    fn symlink_entries_are_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let zip_path = tmp.path().join("in.zip");
        let mut zip = ZipWriter::new(File::create(&zip_path).unwrap());
        zip.add_symlink("link", "/etc/passwd", SimpleFileOptions::default())
            .unwrap();
        zip.finish().unwrap();
        let err = extract_zip(&zip_path, tmp.path(), "d", ROOMY).unwrap_err();
        assert!(matches!(err, ZipDirError::Unsafe { .. }), "{err}");
    }

    #[test]
    fn device_entries_are_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let zip_path = tmp.path().join("in.zip");
        let mut zip = ZipWriter::new(File::create(&zip_path).unwrap());
        // A character device (S_IFCHR = 0o020000).
        // unix_permissions() masks the type bits away; set the raw attributes instead.
        let options = SimpleFileOptions::default().external_attributes(0o020644 << 16);
        zip.start_file("dev", options).unwrap();
        zip.finish().unwrap();
        let err = extract_zip(&zip_path, tmp.path(), "d", ROOMY).unwrap_err();
        assert!(matches!(err, ZipDirError::Unsafe { .. }), "{err}");
    }

    #[test]
    fn bombs_stop_at_the_offered_numbers() {
        let tmp = tempfile::tempdir().unwrap();
        let zip_path = tmp.path().join("bomb.zip");
        let zeros = vec![0u8; 2 << 20];
        write_zip(&zip_path, &[("zeros", &zeros)]);
        let limits = ExtractLimits {
            max_files: 1,
            max_bytes: 1 << 20,
        };
        let err = extract_zip(&zip_path, tmp.path(), "d", limits).unwrap_err();
        assert!(
            matches!(err, ZipDirError::OverLimit { what: "bytes", .. }),
            "{err}"
        );

        write_zip(&zip_path, &[("a", b"1"), ("b", b"2"), ("c", b"3")]);
        let limits = ExtractLimits {
            max_files: 2,
            max_bytes: 100,
        };
        let err = extract_zip(&zip_path, tmp.path(), "d", limits).unwrap_err();
        assert!(
            matches!(err, ZipDirError::OverLimit { what: "files", .. }),
            "{err}"
        );
    }

    #[test]
    fn duplicate_names_are_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let zip_path = tmp.path().join("dup.zip");
        // The zip crate refuses duplicate names when writing, so differ only by "./".
        write_zip(&zip_path, &[("a.txt", b"first"), ("./a.txt", b"second")]);
        assert!(extract_zip(&zip_path, tmp.path(), "d", ROOMY).is_err());
    }

    #[test]
    fn garbage_is_a_zip_error() {
        let tmp = tempfile::tempdir().unwrap();
        let zip_path = tmp.path().join("junk.zip");
        fs::write(&zip_path, b"PK\x03\x04 this is not really a zip").unwrap();
        assert!(matches!(
            extract_zip(&zip_path, tmp.path(), "d", ROOMY),
            Err(ZipDirError::Zip(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn dangerous_permission_bits_are_stripped() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let zip_path = tmp.path().join("perm.zip");
        let mut zip = ZipWriter::new(File::create(&zip_path).unwrap());
        let suid = SimpleFileOptions::default().external_attributes(0o104777 << 16);
        zip.start_file("suid", suid).unwrap();
        zip.write_all(b"x").unwrap();
        zip.finish().unwrap();
        let out = extract_zip(&zip_path, tmp.path(), "d", ROOMY).unwrap();
        let mode = fs::metadata(out.path().join("suid"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o7777, 0o755);
    }
}
