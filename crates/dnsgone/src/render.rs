//! Helpers for printing text to a terminal.

use std::borrow::Cow;
use std::fmt::Write as _;

/// Replaces control characters with a visible `\u{..}` escape.
///
/// Everything printed for humans goes through this, so that text taken from
/// files, DNS answers or error messages cannot move the cursor, change
/// colours or rewrite earlier output with terminal escape sequences. It also
/// neutralises the Unicode bidirectional controls used to disguise text.
pub fn escape(text: &str) -> Cow<'_, str> {
    if !text.chars().any(needs_escape) {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len().saturating_add(8));
    for c in text.chars() {
        if needs_escape(c) {
            // Writing to a String cannot fail.
            let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
        } else {
            out.push(c);
        }
    }
    Cow::Owned(out)
}

fn needs_escape(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_text_is_borrowed() {
        assert!(matches!(
            escape("Cloudflare 1.1.1.1 – België"),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn control_characters_become_visible() {
        assert_eq!(escape("a\x1b[31mb"), "a\\u{1b}[31mb");
        assert_eq!(escape("line\nbreak\r\t"), "line\\u{a}break\\u{d}\\u{9}");
        assert_eq!(
            escape("bell\x07 del\x7f c1\u{9b}"),
            "bell\\u{7} del\\u{7f} c1\\u{9b}"
        );
    }

    #[test]
    fn bidi_overrides_become_visible() {
        assert_eq!(escape("abc\u{202e}fed"), "abc\\u{202e}fed");
        assert_eq!(escape("\u{2066}x\u{2069}"), "\\u{2066}x\\u{2069}");
    }
}
