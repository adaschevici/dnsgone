//! Helpers for printing text to a terminal.

use std::borrow::Cow;
use std::fmt::Write as _;

/// Replaces control and invisible characters with a visible `\u{..}` escape.
///
/// Everything printed for humans goes through this, so that text taken from
/// files, DNS answers or error messages cannot move the cursor, change
/// colours or rewrite earlier output with terminal escape sequences. It also
/// neutralises characters that are invisible or reorder text, which could
/// make a printed line read differently from the file it came from.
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

/// Control characters (Unicode category Cc), format characters (Cf), and
/// the line and paragraph separators. The format ranges follow Unicode 16;
/// a character missing here is shown as is, which is the old behaviour.
fn needs_escape(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{ad}'
                | '\u{600}'..='\u{605}'
                | '\u{61c}'
                | '\u{6dd}'
                | '\u{70f}'
                | '\u{890}'..='\u{891}'
                | '\u{8e2}'
                | '\u{180e}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{feff}'
                | '\u{fff9}'..='\u{fffb}'
                | '\u{110bd}'
                | '\u{110cd}'
                | '\u{13430}'..='\u{1343f}'
                | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}'
                | '\u{e0001}'
                | '\u{e0020}'..='\u{e007f}'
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
    fn invisible_and_format_characters_become_visible() {
        for c in [
            '\u{ad}',
            '\u{61c}',
            '\u{200b}',
            '\u{200d}',
            '\u{2028}',
            '\u{2029}',
            '\u{2060}',
            '\u{feff}',
            '\u{fff9}',
            '\u{e0001}',
            '\u{e0041}',
            '\u{85}',
        ] {
            let escaped = escape(&format!("a{c}b")).into_owned();
            assert_eq!(
                escaped,
                format!("a\\u{{{:x}}}b", u32::from(c)),
                "{:x}",
                u32::from(c)
            );
        }
        // Ordinary non-ASCII text, spaces and emoji are left alone.
        let plain = "naïve 日本語 \u{a0}nbsp 🦀 \u{301}";
        assert!(matches!(escape(plain), Cow::Borrowed(_)));
    }

    #[test]
    fn bidi_overrides_become_visible() {
        assert_eq!(escape("abc\u{202e}fed"), "abc\\u{202e}fed");
        assert_eq!(escape("\u{2066}x\u{2069}"), "\\u{2066}x\\u{2069}");
    }
}
