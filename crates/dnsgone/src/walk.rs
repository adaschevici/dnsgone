//! Walking directories and reading files for `scan`.
//!
//! Everything under the given paths is untrusted: the tree may contain
//! symlinks pointing anywhere, huge files, binaries, FIFOs and names with
//! control characters. The walker therefore
//!
//! - does not follow symlinks found inside a directory (a path named on the
//!   command line is followed, because `/etc/resolv.conf` is often one);
//! - reads regular files only, up to a size cap enforced while reading;
//! - skips files that look binary;
//! - limits directory depth;
//! - never writes, and never executes anything.

use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use ignore::WalkBuilder;
use serde::Serialize;

/// Largest file that is read, in bytes.
pub const MAX_FILE_BYTES: u64 = 5 * 1024 * 1024;

/// Deepest directory level that is entered.
const MAX_DEPTH: usize = 64;

/// How much of a file is checked for NUL bytes to detect binaries.
const BINARY_SNIFF_BYTES: usize = 8192;

/// Per-directory ignore file, same syntax as `.gitignore`.
const IGNORE_FILE: &str = ".dnsgoneignore";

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
}

/// What reading one file produced.
enum Read1 {
    Text(String),
    TooLarge,
    Binary,
    NotAFile,
}

/// Walks `paths` and calls `visit(path, text)` for every text file.
/// Problems with individual entries go to `warn` and are counted.
pub fn walk(
    paths: &[PathBuf],
    no_ignore: bool,
    mut visit: impl FnMut(&Path, &str),
    mut warn: impl FnMut(&str),
) -> Result<WalkStats> {
    let mut roots = Vec::with_capacity(paths.len());
    for path in paths {
        roots.push(resolve_root(path)?);
    }
    let Some((first, rest)) = roots.split_first() else {
        return Ok(WalkStats::default());
    };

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
        .parents(!no_ignore)
        .ignore(!no_ignore)
        .git_ignore(!no_ignore)
        .git_global(!no_ignore)
        .git_exclude(!no_ignore)
        // Honour .gitignore in unpacked tarballs and exports too.
        .require_git(false)
        .filter_entry(|entry| entry.file_name() != ".git")
        .sort_by_file_path(Ord::cmp);
    if !no_ignore {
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
        match read_text(entry.path()) {
            Ok(Read1::Text(text)) => {
                stats.files_scanned += 1;
                visit(entry.path(), &text);
            }
            Ok(Read1::TooLarge) => stats.skipped_large += 1,
            Ok(Read1::Binary) => stats.skipped_binary += 1,
            Ok(Read1::NotAFile) => stats.skipped_special += 1,
            Err(err) => {
                stats.unreadable += 1;
                warn(&format!("{}: {err}", entry.path().display()));
            }
        }
    }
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

fn read_text(path: &Path) -> io::Result<Read1> {
    let file = File::open(path)?;
    // Check the opened handle, not the path: the entry may have been swapped
    // between listing and opening.
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Ok(Read1::NotAFile);
    }
    if meta.len() > MAX_FILE_BYTES {
        return Ok(Read1::TooLarge);
    }
    // The file may grow after the check, so the cap is enforced on the read.
    let mut bytes = Vec::new();
    file.take(MAX_FILE_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Ok(Read1::TooLarge);
    }
    if bytes.iter().take(BINARY_SNIFF_BYTES).any(|b| *b == 0) {
        return Ok(Read1::Binary);
    }
    Ok(Read1::Text(match String::from_utf8(bytes) {
        Ok(text) => text,
        Err(err) => String::from_utf8_lossy(err.as_bytes()).into_owned(),
    }))
}
