//! Scanning arbitrary file content against the built-in dataset must never
//! panic, and every finding must point inside the text it came from.
#![no_main]

use std::sync::OnceLock;

use dnsgone_core::{Dataset, Matcher, scan_text};
use libfuzzer_sys::fuzz_target;

fn dataset() -> &'static Dataset {
    static DATASET: OnceLock<Dataset> = OnceLock::new();
    DATASET.get_or_init(|| Dataset::embedded().expect("the built-in dataset is valid"))
}

fuzz_target!(|data: &[u8]| {
    // The first line is the file name, which steers the classifier; the
    // rest is the file content.
    let text = String::from_utf8_lossy(data);
    let (path, content) = text.split_once('\n').unwrap_or(("fuzz.conf", &text));
    let lines = content.lines().count();
    for country in [None, Some("BE")] {
        let matcher = Matcher::new(dataset(), country);
        let scan = scan_text(&matcher, path, content);
        for finding in &scan.findings {
            assert!(finding.line >= 1);
            assert!(finding.line <= lines.max(1));
        }
    }
});
