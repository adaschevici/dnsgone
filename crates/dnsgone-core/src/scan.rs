//! Scans the text of one file for resolvers from the dataset.
//!
//! This is the pure part of `dnsgone scan`: text in, findings out. Reading
//! files and walking directories is the caller's job.

use serde::Serialize;

use crate::classify::{Classifier, Confidence};
use crate::extract::{Match, MatchKind, Matcher, Spelling};

/// Most findings kept per file. A file with more is reported as truncated.
pub const MAX_FINDINGS_PER_FILE: usize = 1000;

/// Characters of context kept before a match in the excerpt.
pub const EXCERPT_BEFORE_CHARS: usize = 48;

/// Characters of context kept after a match in the excerpt.
pub const EXCERPT_AFTER_CHARS: usize = 12;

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
    /// The match with a little context on either side, never the whole
    /// line: config lines often carry secrets next to the resolver.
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

        // Matches come in order of position, so the column is counted
        // forward from the previous match instead of from the line start.
        let mut counted_to = 0;
        let mut chars_before = 0usize;
        for (m, confidence) in matches.iter().zip(&confidences) {
            if m.spelling != Spelling::Standard && *confidence != Confidence::Config {
                // `1.1` or `16843009` outside a resolver setting: a version
                // or some other number, not an address.
                continue;
            }
            if result.findings.len() >= MAX_FINDINGS_PER_FILE {
                result.truncated = true;
                return result;
            }
            let (Some(gap), Some(matched)) =
                (line.get(counted_to..m.start), line.get(m.start..m.end))
            else {
                continue;
            };
            chars_before = chars_before.saturating_add(gap.chars().count());
            counted_to = m.start;
            result.findings.push(Finding {
                line: index.saturating_add(1),
                column: chars_before.saturating_add(1),
                text: matched.to_owned(),
                operator: m.operator,
                kind: m.kind,
                confidence: *confidence,
                excerpt: excerpt(line, m.start, m.end),
            });
        }
    }
    result
}

/// The match with a bounded window of context. `…` marks a cut.
fn excerpt(line: &str, start: usize, end: usize) -> String {
    let (Some(before), Some(matched), Some(after)) =
        (line.get(..start), line.get(start..end), line.get(end..))
    else {
        return String::new();
    };
    let before = before.trim_start();
    let after = after.trim_end();

    // Walk back from the match over at most EXCERPT_BEFORE_CHARS characters.
    let head_start = before
        .char_indices()
        .rev()
        .nth(EXCERPT_BEFORE_CHARS.saturating_sub(1))
        .map_or(0, |(index, _)| index);
    let tail_end = after
        .char_indices()
        .nth(EXCERPT_AFTER_CHARS)
        .map_or(after.len(), |(index, _)| index);

    let mut out = String::new();
    if head_start > 0 {
        out.push('…');
    }
    out.push_str(before.get(head_start..).unwrap_or(""));
    out.push_str(matched);
    out.push_str(after.get(..tail_end).unwrap_or(""));
    if tail_end < after.len() {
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
    fn columns_of_several_matches_on_one_line() {
        let result = scan("x.conf", "dns = é 1.1.1.1, é 1.0.0.1, 9.9.9.9");
        let columns: Vec<_> = result.findings.iter().map(|f| f.column).collect();
        assert_eq!(columns, [9, 20, 29]);
    }

    #[test]
    fn excerpt_is_a_window_around_the_match() {
        let line = format!(
            "  {} dns = 1.1.1.1 {}  ",
            "é".repeat(1000),
            "ü".repeat(1000)
        );
        let result = scan("x.conf", &line);
        let excerpt = &result.findings[0].excerpt;
        assert!(excerpt.starts_with('…') && excerpt.ends_with('…'));
        assert!(excerpt.contains("dns = 1.1.1.1 ü"));
        assert_eq!(
            excerpt.chars().count(),
            1 + EXCERPT_BEFORE_CHARS + "1.1.1.1".len() + EXCERPT_AFTER_CHARS + 1
        );
    }

    #[test]
    fn excerpt_does_not_carry_the_rest_of_the_line() {
        let result = scan(
            "run.sh",
            "docker run --dns 1.1.1.1 -e DB_PASSWORD=hunter2-s3cret -e API_TOKEN=abcdef img",
        );
        let excerpt = &result.findings[0].excerpt;
        assert_eq!(excerpt, "docker run --dns 1.1.1.1 -e DB_PASSW…");
        assert!(!excerpt.contains("hunter2"));
        assert!(!excerpt.contains("API_TOKEN"));
    }

    #[test]
    fn legacy_spellings_count_only_inside_a_setting() {
        let result = scan(
            "/etc/resolv.conf",
            "nameserver 16843009\nnameserver 1.1\noptions timeout:1.1\n",
        );
        let texts: Vec<_> = result.findings.iter().map(|f| f.text.as_str()).collect();
        assert_eq!(texts, ["16843009", "1.1"]);
        assert!(
            result
                .findings
                .iter()
                .all(|f| f.confidence == Confidence::Config)
        );

        assert_eq!(
            scan("Cargo.toml", "version = \"1.1\"\n"),
            FileScan::default()
        );
        assert_eq!(
            scan("notes.md", "nameserver 16843009\n"),
            FileScan::default()
        );
    }

    #[test]
    fn late_matches_on_a_huge_line_stay_cheap() {
        let line = format!("{} dns{}", "é".repeat(2_000_000), " 1.1.1.1".repeat(999));
        let started = std::time::Instant::now();
        let result = scan("x.conf", &line);
        assert_eq!(result.findings.len(), 999);
        assert_eq!(result.findings[998].column, 2_000_000 + 4 + 998 * 8 + 2);
        // Quadratic counting took several seconds in a debug build.
        assert!(started.elapsed() < std::time::Duration::from_secs(3));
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
