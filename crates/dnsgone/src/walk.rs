//! Walking directories and reading files for `scan`.
//!
//! Everything under the given paths is untrusted: the tree may contain
//! symlinks pointing anywhere, huge files, binaries, FIFOs, oversized ignore
//! files and names with control characters. The walker therefore
//!
//! - does not follow symlinks found inside a directory (a path named on the
//!   command line is followed, because `/etc/resolv.conf` is often one);
//! - reads regular files only, up to a size cap enforced while reading, and
//!   opens them so that a FIFO swapped in at the last moment cannot block;
//! - skips files that look binary, after decoding UTF-16 with a byte-order
//!   mark;
//! - limits directory depth and the size of ignore files it will honour;
//! - counts everything it could not look at, so the caller can say that a
//!   result is incomplete instead of reporting a false all-clear;
//! - never writes, and never executes anything.

use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result, bail};
use ignore::WalkBuilder;
use serde::Serialize;

/// Largest file that is read, in bytes.
pub const MAX_FILE_BYTES: u64 = 5 * 1024 * 1024;

/// Deepest directory level that is entered.
pub const MAX_DEPTH: usize = 64;

/// Largest ignore file that is honoured, in bytes. Compiling the patterns of
/// a 7 MB `.gitignore` was measured at 2.6 GB of memory.
pub const MAX_IGNORE_FILE_BYTES: u64 = 64 * 1024;

/// How much of a file is checked for NUL bytes to detect binaries.
const BINARY_SNIFF_BYTES: usize = 8192;

/// Per-directory ignore file, same syntax as `.gitignore`.
const IGNORE_FILE: &str = ".dnsgoneignore";

/// Ignore files the walker would load from a directory.
const IGNORE_FILES: [&str; 4] = [".gitignore", ".ignore", IGNORE_FILE, ".git/info/exclude"];

/// How to walk.
#[derive(Debug, Clone, Copy, Default)]
pub struct WalkOptions {
    /// Do not honour any ignore file.
    pub no_ignore: bool,
    /// Scan files that contain NUL bytes too, decoding them lossily.
    pub include_binary: bool,
}

/// Counters describing what the walk did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct WalkStats {
    /// Text files read and scanned.
    pub files_scanned: u64,
    /// Files skipped because they exceed the size cap.
    pub skipped_large: u64,
    /// Files skipped because they contain NUL bytes.
    pub skipped_binary: u64,
    /// Symlinks inside directories, which are not followed.
    pub skipped_symlinks: u64,
    /// Sockets, FIFOs, devices and the like.
    pub skipped_special: u64,
    /// Files or directories that could not be read.
    pub unreadable: u64,
    /// Directories at the depth limit, which were not entered.
    pub depth_limited: u64,
    /// Directories not entered because an ignore file in them is too large.
    pub ignore_too_large: u64,
}

/// What reading one file produced.
enum Content {
    Text(String),
    TooLarge,
    Binary,
    NotAFile,
}

/// Walks `paths` and calls `visit(path, text)` for every text file.
/// Problems with individual entries go to `warn` and are counted.
pub fn walk(
    paths: &[PathBuf],
    options: WalkOptions,
    mut visit: impl FnMut(&Path, &str),
    mut warn: impl FnMut(&str),
) -> Result<WalkStats> {
    let mut roots = Vec::with_capacity(paths.len());
    for path in paths {
        let root = resolve_root(path)?;
        if !options.no_ignore {
            check_root_ignore_files(&root)?;
        }
        roots.push(root);
    }
    let Some((first, rest)) = roots.split_first() else {
        return Ok(WalkStats::default());
    };

    let honour_ignore = !options.no_ignore;
    let oversized_ignore = Arc::new(AtomicU64::new(0));
    let oversized_in_filter = Arc::clone(&oversized_ignore);

    let mut builder = WalkBuilder::new(first);
    for root in rest {
        builder.add(root);
    }
    builder
        .follow_links(false)
        .max_depth(Some(MAX_DEPTH))
        // Hidden files such as .env and .github/ are exactly where resolver
        // settings hide; only version-control metadata is skipped.
        .hidden(false)
        .parents(honour_ignore)
        .ignore(honour_ignore)
        .git_ignore(honour_ignore)
        .git_global(honour_ignore)
        .git_exclude(honour_ignore)
        // Honour .gitignore in unpacked tarballs and exports too.
        .require_git(false)
        .filter_entry(move |entry| {
            if entry.file_name() == ".git" {
                return false;
            }
            // The walker loads a directory's ignore files when it enters the
            // directory, so an oversized one has to be caught before that.
            if honour_ignore
                && entry.depth() > 0
                && entry.file_type().is_some_and(|t| t.is_dir())
                && has_oversized_ignore_file(entry.path())
            {
                oversized_in_filter.fetch_add(1, Ordering::Relaxed);
                return false;
            }
            true
        })
        .sort_by_file_path(Ord::cmp);
    if honour_ignore {
        builder.add_custom_ignore_filename(IGNORE_FILE);
    }

    let mut stats = WalkStats::default();
    for entry in builder.build() {
        let entry = match entry {
            Ok(entry) => entry,
            Err(err) => {
                stats.unreadable += 1;
                warn(&err.to_string());
                continue;
            }
        };
        let Some(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_dir() {
            if entry.depth() >= MAX_DEPTH {
                stats.depth_limited += 1;
            }
            continue;
        }
        if file_type.is_symlink() {
            stats.skipped_symlinks += 1;
            continue;
        }
        if !file_type.is_file() {
            stats.skipped_special += 1;
            continue;
        }
        match read_text(entry.path(), options.include_binary) {
            Ok(Content::Text(text)) => {
                stats.files_scanned += 1;
                visit(entry.path(), &text);
            }
            Ok(Content::TooLarge) => stats.skipped_large += 1,
            Ok(Content::Binary) => stats.skipped_binary += 1,
            Ok(Content::NotAFile) => stats.skipped_special += 1,
            Err(err) => {
                stats.unreadable += 1;
                warn(&format!("{}: {err}", entry.path().display()));
            }
        }
    }
    stats.ignore_too_large = oversized_ignore.load(Ordering::Relaxed);
    Ok(stats)
}

/// Checks that a command-line path exists. If it is a symlink it is resolved
/// once, here, so that the walk itself never has to follow one.
fn resolve_root(path: &Path) -> Result<PathBuf> {
    let meta =
        fs::symlink_metadata(path).with_context(|| format!("cannot read {}", path.display()))?;
    if meta.file_type().is_symlink() {
        fs::canonicalize(path).with_context(|| format!("cannot resolve {}", path.display()))
    } else {
        Ok(path.to_path_buf())
    }
}

/// The walker loads ignore files from a root directory and from all of its
/// parents before any filter runs, so those are checked up front.
fn check_root_ignore_files(root: &Path) -> Result<()> {
    // If the path cannot be made absolute, the walker cannot find parent
    // ignore files either; check what is there.
    let absolute = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    for dir in absolute.ancestors() {
        if has_oversized_ignore_file(dir) {
            bail!(
                "an ignore file in {} is larger than {} KiB; \
                 pass --no-ignore to scan without ignore files",
                dir.display(),
                MAX_IGNORE_FILE_BYTES / 1024
            );
        }
    }
    Ok(())
}

fn has_oversized_ignore_file(dir: &Path) -> bool {
    IGNORE_FILES.iter().any(|name| {
        // `metadata` follows symlinks, as the walker's own open would.
        fs::metadata(dir.join(name)).is_ok_and(|meta| meta.len() > MAX_IGNORE_FILE_BYTES)
    })
}

/// Opens a file found by the walker.
///
/// On Unix, `O_NONBLOCK` keeps `open` from waiting on a FIFO that replaced
/// the file after it was listed, and `O_NOFOLLOW` refuses a symlink that
/// replaced it. Neither changes how a regular file is read.
#[cfg(unix)]
fn open_for_scan(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)
}

#[cfg(not(unix))]
fn open_for_scan(path: &Path) -> io::Result<File> {
    File::open(path)
}

fn read_text(path: &Path, include_binary: bool) -> io::Result<Content> {
    let file = open_for_scan(path)?;
    // Check the opened handle, not the path: the entry may have been swapped
    // between listing and opening.
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Ok(Content::NotAFile);
    }
    if meta.len() > MAX_FILE_BYTES {
        return Ok(Content::TooLarge);
    }
    // The file may grow after the check, so the cap is enforced on the read.
    let mut bytes = Vec::new();
    file.take(MAX_FILE_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Ok(Content::TooLarge);
    }
    Ok(decode(bytes, include_binary))
}

fn decode(bytes: Vec<u8>, include_binary: bool) -> Content {
    // Windows tools write UTF-16 with a byte-order mark. Without this the
    // NUL bytes would make every such config file look binary.
    let utf16 = match bytes.as_slice() {
        [0xff, 0xfe, rest @ ..] => Some((rest, u16::from_le_bytes as fn([u8; 2]) -> u16)),
        [0xfe, 0xff, rest @ ..] => Some((rest, u16::from_be_bytes as fn([u8; 2]) -> u16)),
        _ => None,
    };
    if let Some((rest, to_unit)) = utf16 {
        // A trailing odd byte is dropped.
        let units = rest.as_chunks::<2>().0.iter().map(|pair| to_unit(*pair));
        let text: String = char::decode_utf16(units)
            .map(|unit| unit.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect();
        // Real UTF-16 text has no NUL characters; UTF-32 and binaries do.
        if include_binary || !text.chars().take(BINARY_SNIFF_BYTES).any(|c| c == '\0') {
            return Content::Text(text);
        }
        return Content::Binary;
    }
    if !include_binary && bytes.iter().take(BINARY_SNIFF_BYTES).any(|b| *b == 0) {
        return Content::Binary;
    }
    Content::Text(match String::from_utf8(bytes) {
        Ok(text) => text,
        Err(err) => String::from_utf8_lossy(err.as_bytes()).into_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(bytes: &[u8], include_binary: bool) -> Option<String> {
        match decode(bytes.to_vec(), include_binary) {
            Content::Text(text) => Some(text),
            _ => None,
        }
    }

    fn utf16(text: &str, big_endian: bool) -> Vec<u8> {
        let mut out = if big_endian {
            vec![0xfe, 0xff]
        } else {
            vec![0xff, 0xfe]
        };
        for unit in text.encode_utf16() {
            out.extend(if big_endian {
                unit.to_be_bytes()
            } else {
                unit.to_le_bytes()
            });
        }
        out
    }

    #[test]
    fn utf16_with_a_byte_order_mark_is_decoded() {
        let line = "nameserver 1.1.1.1 é 🦀\r\n";
        assert_eq!(text(&utf16(line, false), false).as_deref(), Some(line));
        assert_eq!(text(&utf16(line, true), false).as_deref(), Some(line));
    }

    #[test]
    fn broken_utf16_is_decoded_lossily() {
        let mut bytes = utf16("dns", false);
        bytes.extend([0x00, 0xd8]); // lone surrogate
        bytes.push(0x41); // odd trailing byte, dropped
        assert_eq!(text(&bytes, false).as_deref(), Some("dns\u{fffd}"));
    }

    #[test]
    fn binaries_are_skipped_unless_asked_for() {
        let elf = b"\x7fELF\0\0nameserver 1.1.1.1\n";
        assert_eq!(text(elf, false), None);
        assert!(text(elf, true).is_some_and(|t| t.contains("nameserver 1.1.1.1")));
        // UTF-32 LE starts with the UTF-16 LE mark but is full of NULs.
        let utf32 = b"\xff\xfe\0\0n\0\0\0a\0\0\0";
        assert_eq!(text(utf32, false), None);
    }

    #[test]
    fn invalid_utf8_is_read_lossily() {
        assert_eq!(
            text(b"# r\xe9solveur\n", false).as_deref(),
            Some("# r\u{fffd}solveur\n")
        );
    }

    #[test]
    fn empty_input_is_empty_text() {
        assert_eq!(text(b"", false).as_deref(), Some(""));
        assert_eq!(text(b"\xff\xfe", false).as_deref(), Some(""));
    }
}
