//! Scans the text of one file for resolvers from the dataset.
//!
//! This is the pure part of `dnsgone scan`: text in, findings out. Reading
//! files and walking directories is the caller's job.

use serde::Serialize;

use crate::classify::{Classifier, Confidence};
use crate::extract::{Match, MatchKind, Matcher};

/// Most findings kept per file. A file with more is reported as truncated.
pub const MAX_FINDINGS_PER_FILE: usize = 1000;

/// Longest excerpt kept per finding, in characters.
pub const MAX_EXCERPT_CHARS: usize = 160;

/// One place where a known resolver appears.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    /// Line number, starting at 1.
    pub line: usize,
    /// Column of the match in characters, starting at 1.
    pub column: usize,
    /// The matched text as written in the file.
    pub text: String,
    /// Index into the dataset's operators.
    #[serde(skip)]
    pub operator: usize,
    /// Address or hostname.
    pub kind: MatchKind,
    /// Setting or mention.
    pub confidence: Confidence,
    /// The line, trimmed and shortened.
    pub excerpt: String,
}

/// The findings for one file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileScan {
    /// Findings in file order.
    pub findings: Vec<Finding>,
    /// True if the file had more findings than [`MAX_FINDINGS_PER_FILE`].
    pub truncated: bool,
}

/// Scans `text`. `path_hint` is only used to recognise documentation and a
/// few file types; it is never opened.
pub fn scan_text(matcher: &Matcher<'_>, path_hint: &str, text: &str) -> FileScan {
    let mut result = FileScan::default();
    let mut classifier = Classifier::for_path(path_hint);
    let mut matches: Vec<Match> = Vec::new();
    let mut confidences: Vec<Confidence> = Vec::new();

    for (index, raw) in text.split('\n').enumerate() {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        matches.clear();
        confidences.clear();
        matcher.find(line, &mut matches);
        // The classifier keeps block state, so it sees every line.
        classifier.line(line, &matches, &mut confidences);

        for (m, confidence) in matches.iter().zip(&confidences) {
            if result.findings.len() >= MAX_FINDINGS_PER_FILE {
                result.truncated = true;
                return result;
            }
            let (Some(before), Some(matched)) = (line.get(..m.start), line.get(m.start..m.end))
            else {
                continue;
            };
            result.findings.push(Finding {
                line: index.saturating_add(1),
                column: before.chars().count().saturating_add(1),
                text: matched.to_owned(),
                operator: m.operator,
                kind: m.kind,
                confidence: *confidence,
                excerpt: excerpt(line),
            });
        }
    }
    result
}

fn excerpt(line: &str) -> String {
    let trimmed = line.trim();
    let mut out: String = trimmed.chars().take(MAX_EXCERPT_CHARS).collect();
    if out.len() < trimmed.len() {
        out.push('…');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dataset::Dataset;
    use proptest::prelude::*;

    fn scan(path: &str, text: &str) -> FileScan {
        let data = Dataset::embedded().unwrap();
        let matcher = Matcher::new(&data, None);
        scan_text(&matcher, path, text)
    }

    #[test]
    fn reports_line_column_text_and_excerpt() {
        let result = scan(
            "/etc/resolv.conf",
            "# managed by hand\r\nsearch lan\r\n  nameserver 1.1.1.1  \r\nnameserver 192.168.1.1\r\n",
        );
        assert!(!result.truncated);
        assert_eq!(result.findings.len(), 1);
        let f = &result.findings[0];
        assert_eq!((f.line, f.column), (3, 14));
        assert_eq!(f.text, "1.1.1.1");
        assert_eq!(f.kind, MatchKind::Address);
        assert_eq!(f.confidence, Confidence::Config);
        assert_eq!(f.excerpt, "nameserver 1.1.1.1");
    }

    #[test]
    fn column_counts_characters_not_bytes() {
        let result = scan("x.conf", "résolveur dns = 1.1.1.1");
        assert_eq!(result.findings[0].column, 17);
    }

    #[test]
    fn long_lines_get_a_short_excerpt() {
        let line = format!("dns = 1.1.1.1 {}", "é".repeat(1000));
        let result = scan("x.conf", &line);
        let excerpt = &result.findings[0].excerpt;
        assert_eq!(excerpt.chars().count(), MAX_EXCERPT_CHARS + 1);
        assert!(excerpt.ends_with('…'));
    }

    #[test]
    fn findings_per_file_are_capped() {
        let text = "nameserver 1.1.1.1\n".repeat(MAX_FINDINGS_PER_FILE + 50);
        let result = scan("resolv.conf", &text);
        assert!(result.truncated);
        assert_eq!(result.findings.len(), MAX_FINDINGS_PER_FILE);
    }

    #[test]
    fn empty_and_clean_files_have_no_findings() {
        assert_eq!(scan("a", ""), FileScan::default());
        assert_eq!(scan("a", "nameserver 192.168.1.1\n"), FileScan::default());
    }

    proptest! {
        #[test]
        fn never_panics_and_positions_are_sane(text in "(\\PC{0,50}(1\\.1\\.1\\.1)?\r?\n){0,10}") {
            let result = scan("some/file.conf", &text);
            let lines = text.split('\n').count();
            for f in result.findings {
                prop_assert!(f.line >= 1 && f.line <= lines);
                prop_assert!(f.column >= 1);
                prop_assert!(!f.text.is_empty());
            }
        }
    }
}
