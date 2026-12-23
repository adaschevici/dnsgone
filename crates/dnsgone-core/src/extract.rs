//! Finds resolver addresses and hostnames from the dataset inside a line of
//! text.
//!
//! Addresses are parsed and compared as addresses, never as substrings, so
//! `1.1.1.10`, `11.1.1.1` and `1.1.1.1.1` do not match `1.1.1.1`, while
//! every spelling of an IPv6 address does match.
//!
//! The input is untrusted: any bytes that made it through lossy UTF-8
//! decoding. Nothing here panics or allocates in proportion to anything but
//! the number of matches.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::Serialize;

use crate::dataset::{Dataset, OperatorStatus, WithdrawalStatus, canonical_ip};

/// Longest word worth looking at. A hostname is at most 253 bytes and an
/// IPv6 address at most 45; the margin allows for a scheme and a port.
const MAX_WORD_BYTES: usize = 320;

/// What kind of thing matched.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum MatchKind {
    /// An IP address literal.
    Address,
    /// A DoH or DoT hostname.
    Hostname,
}

/// How an address was written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Spelling {
    /// The usual form, or a hostname.
    Standard,
    /// A form only the old `inet_aton` parser accepts: one number
    /// (`16843009`), three parts (`1.1.257`), hex or octal parts
    /// (`0x1.0x1.0x1.0x1`, `1.1.1.01`). System resolvers still honour these.
    Legacy,
    /// Two parts, as in `1.1` for `1.0.0.1`. Kept apart because it looks
    /// exactly like a version number.
    LegacyTwoPart,
}

/// One occurrence of a known resolver in a line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Match {
    /// Byte offset of the first matched byte in the line.
    pub start: usize,
    /// Byte offset one past the last matched byte.
    pub end: usize,
    /// Index into [`Dataset::operators`].
    pub operator: usize,
    /// Address or hostname.
    pub kind: MatchKind,
    /// Whether the address is written in a legacy form. Legacy matches are
    /// only meaningful inside a resolver setting; see [`crate::classify`].
    pub spelling: Spelling,
}

/// A lookup table built from a [`Dataset`].
#[derive(Debug)]
pub struct Matcher<'a> {
    addresses: HashMap<IpAddr, usize>,
    hostnames: HashMap<&'a str, usize>,
}

impl<'a> Matcher<'a> {
    /// Builds a matcher for the operators that matter.
    ///
    /// With `country` set, only operators that are discontinued or have a
    /// withdrawal (announced or active) for that country are included.
    /// Without it, every operator with any such withdrawal is included.
    /// `country` is compared ignoring ASCII case.
    pub fn new(dataset: &'a Dataset, country: Option<&str>) -> Self {
        let mut addresses = HashMap::new();
        let mut hostnames = HashMap::new();
        for (index, op) in dataset.operators.iter().enumerate() {
            let withdrawn = dataset.withdrawals.iter().any(|w| {
                w.operator == op.id
                    && w.status != WithdrawalStatus::Reversed
                    && country.is_none_or(|c| w.country.eq_ignore_ascii_case(c))
            });
            if op.status != OperatorStatus::Discontinued && !withdrawn {
                continue;
            }
            for addr in &op.addresses {
                addresses.insert(canonical_ip(*addr), index);
            }
            for host in &op.hostnames {
                hostnames.insert(host.as_str(), index);
            }
        }
        Self {
            addresses,
            hostnames,
        }
    }

    /// Whether the matcher would match nothing at all.
    pub fn is_empty(&self) -> bool {
        self.addresses.is_empty() && self.hostnames.is_empty()
    }

    /// Appends every match in `line` to `out`, in order of position.
    pub fn find(&self, line: &str, out: &mut Vec<Match>) {
        let bytes = line.as_bytes();
        let mut pos = 0;
        while pos < bytes.len() {
            // Skip delimiters. Every non-ASCII byte is a delimiter, so word
            // boundaries always fall on UTF-8 character boundaries.
            let Some(offset) = bytes
                .get(pos..)
                .and_then(|rest| rest.iter().position(|b| is_word_byte(*b)))
            else {
                break;
            };
            let start = pos + offset;
            let len = bytes
                .get(start..)
                .and_then(|rest| rest.iter().position(|b| !is_word_byte(*b)))
                .unwrap_or(bytes.len() - start);
            let end = start + len;
            if len <= MAX_WORD_BYTES
                && let Some(word) = line.get(start..end)
            {
                self.find_in_word(word, start, out);
            }
            pos = end;
        }
    }

    fn find_in_word(&self, word: &str, base: usize, out: &mut Vec<Match>) {
        // An IPv6 literal uses the colon itself, so try the whole word first.
        if word.bytes().filter(|b| *b == b':').count() >= 2 {
            let (trimmed, offset) = trim_ipv6(word);
            if let Ok(v6) = trimmed.parse::<Ipv6Addr>() {
                if let Some(&operator) = self.addresses.get(&canonical_ip(IpAddr::V6(v6))) {
                    out.push(Match {
                        start: base + offset,
                        end: base + offset + trimmed.len(),
                        operator,
                        kind: MatchKind::Address,
                        spelling: Spelling::Standard,
                    });
                }
                return;
            }
        }
        // Otherwise a colon separates things: `host:port`, `key:value`,
        // `https:`. Look at each piece on its own.
        let mut offset = 0;
        for piece in word.split(':') {
            let (trimmed, lead) = trim_edges(piece);
            if !trimmed.is_empty() {
                let start = base + offset + lead;
                let end = start + trimmed.len();
                if let Ok(v4) = trimmed.parse::<Ipv4Addr>() {
                    if let Some(&operator) = self.addresses.get(&IpAddr::V4(v4)) {
                        out.push(Match {
                            start,
                            end,
                            operator,
                            kind: MatchKind::Address,
                            spelling: Spelling::Standard,
                        });
                    }
                } else if let Some(operator) = self.lookup_hostname(trimmed) {
                    out.push(Match {
                        start,
                        end,
                        operator,
                        kind: MatchKind::Hostname,
                        spelling: Spelling::Standard,
                    });
                } else if let Some((v4, spelling)) = parse_legacy_ipv4(trimmed)
                    && let Some(&operator) = self.addresses.get(&IpAddr::V4(v4))
                {
                    out.push(Match {
                        start,
                        end,
                        operator,
                        kind: MatchKind::Address,
                        spelling,
                    });
                }
            }
            offset += piece.len() + 1;
        }
    }

    fn lookup_hostname(&self, candidate: &str) -> Option<usize> {
        if !candidate.contains('.') || candidate.contains('_') {
            return None;
        }
        if candidate.bytes().any(|b| b.is_ascii_uppercase()) {
            self.hostnames
                .get(candidate.to_ascii_lowercase().as_str())
                .copied()
        } else {
            self.hostnames.get(candidate).copied()
        }
    }
}

/// Parses the IPv4 forms that `inet_aton` accepts and `Ipv4Addr::from_str`
/// rejects: 1 to 4 parts, each decimal, octal (leading `0`) or hex (`0x`),
/// where the last part fills all remaining bytes.
///
/// Returns `None` for the standard dotted quad, which the caller has already
/// tried, and for anything that is not a number.
fn parse_legacy_ipv4(text: &str) -> Option<(Ipv4Addr, Spelling)> {
    if text.len() > 43 {
        // Four parts of at most ten digits each, plus three dots.
        return None;
    }
    let mut parts = [0u32; 4];
    let mut count = 0;
    for piece in text.split('.') {
        let slot = parts.get_mut(count)?;
        *slot = parse_legacy_number(piece)?;
        count += 1;
    }
    let [a, b, c, d] = parts;
    let byte = |n: u32| u8::try_from(n).ok();
    let (value, spelling) = match count {
        1 => (a, Spelling::Legacy),
        2 if b <= 0x00ff_ffff => (u32::from(byte(a)?) << 24 | b, Spelling::LegacyTwoPart),
        3 if c <= 0xffff => (
            u32::from(byte(a)?) << 24 | u32::from(byte(b)?) << 16 | c,
            Spelling::Legacy,
        ),
        4 => (
            u32::from_be_bytes([byte(a)?, byte(b)?, byte(c)?, byte(d)?]),
            Spelling::Legacy,
        ),
        _ => return None,
    };
    Some((Ipv4Addr::from(value), spelling))
}

fn parse_legacy_number(piece: &str) -> Option<u32> {
    let (digits, radix) = if let Some(hex) = piece
        .strip_prefix("0x")
        .or_else(|| piece.strip_prefix("0X"))
    {
        (hex, 16)
    } else if piece.len() > 1 && piece.starts_with('0') {
        (piece, 8)
    } else {
        (piece, 10)
    };
    // `from_str_radix` would accept a sign; digits only here.
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u32::from_str_radix(digits, radix).ok()
}

/// Bytes that can be part of an address, a hostname or a `host:port` pair.
fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b':' | b'-' | b'_')
}

/// Strips sentence punctuation around a piece: `1.1.1.1.` or `-1.1.1.1`.
/// Returns the trimmed text and how many bytes were removed from the front.
fn trim_edges(piece: &str) -> (&str, usize) {
    let front = piece.trim_start_matches(['.', '-']);
    let lead = piece.len() - front.len();
    (front.trim_end_matches(['.', '-']), lead)
}

/// Strips what can trail an IPv6 literal in prose or config: a full stop, or
/// one colon as in `2606:4700:4700::1111:` (but not the `::` of `2a0f:fc80::`).
fn trim_ipv6(word: &str) -> (&str, usize) {
    let front = word.trim_start_matches(['.', '-']);
    let lead = word.len() - front.len();
    let mut rest = front.trim_end_matches(['.', '-']);
    if rest.ends_with(':') && !rest.ends_with("::") {
        rest = rest.get(..rest.len() - 1).unwrap_or(rest);
    }
    (rest, lead)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn data() -> Dataset {
        Dataset::embedded().unwrap()
    }

    /// Matches in the standard spelling, which is what counts everywhere.
    fn found<'a>(matcher: &Matcher<'_>, line: &'a str) -> Vec<&'a str> {
        let mut out = Vec::new();
        matcher.find(line, &mut out);
        out.iter()
            .filter(|m| m.spelling == Spelling::Standard)
            .map(|m| &line[m.start..m.end])
            .collect()
    }

    fn legacy(line: &str) -> Vec<(String, Spelling)> {
        let data = data();
        let matcher = Matcher::new(&data, None);
        let mut out = Vec::new();
        matcher.find(line, &mut out);
        out.iter()
            .filter(|m| m.spelling != Spelling::Standard)
            .map(|m| (line[m.start..m.end].to_owned(), m.spelling))
            .collect()
    }

    #[test]
    fn legacy_spellings_of_known_addresses_are_reported_as_legacy() {
        for (line, spelling) in [
            ("16843009", Spelling::Legacy), // 1.1.1.1
            ("0x01010101", Spelling::Legacy),
            ("0X1010101", Spelling::Legacy),
            ("0100200401", Spelling::Legacy), // octal 1.1.1.1
            ("1.1.257", Spelling::Legacy),
            ("0x1.0x1.0x1.0x1", Spelling::Legacy),
            ("1.1.1.01", Spelling::Legacy),
            ("01.01.01.01", Spelling::Legacy),
            ("1.1", Spelling::LegacyTwoPart),      // 1.0.0.1
            ("1.65793", Spelling::LegacyTwoPart),  // 1.1.1.1
            ("9.592137", Spelling::LegacyTwoPart), // 9.9.9.9
        ] {
            assert_eq!(legacy(line), [(line.to_owned(), spelling)], "{line}");
        }
    }

    #[test]
    fn legacy_parser_rejects_what_inet_aton_rejects() {
        for text in [
            "",
            ".",
            "1.",
            ".1",
            "1..1",
            "1.1.1.1.1",
            "256.1.1.1",
            "1.256.1.1",
            "1.1.65536",
            "1.16777216",
            "4294967296",
            "0x",
            "0x1g",
            "09",
            "1.1.1.0x",
            "+1.1",
            "-1",
            "1e3",
            "１.１",
            "0x100000000",
        ] {
            assert_eq!(parse_legacy_ipv4(text), None, "{text:?}");
        }
        assert_eq!(
            parse_legacy_ipv4("4294967295"),
            Some((Ipv4Addr::BROADCAST, Spelling::Legacy))
        );
        assert_eq!(
            parse_legacy_ipv4("0"),
            Some((Ipv4Addr::UNSPECIFIED, Spelling::Legacy))
        );
    }

    #[test]
    fn legacy_spellings_of_other_addresses_do_not_match() {
        for line in ["2.90", "1.4", "16843020", "3.11.4", "0x7f000001"] {
            assert!(legacy(line).is_empty(), "{line}");
        }
    }

    #[test]
    fn finds_addresses_in_common_shapes() {
        let data = data();
        let m = Matcher::new(&data, None);
        for (line, expect) in [
            ("nameserver 1.1.1.1", vec!["1.1.1.1"]),
            ("DNS=1.1.1.1 1.0.0.1", vec!["1.1.1.1", "1.0.0.1"]),
            ("dns:1.1.1.1", vec!["1.1.1.1"]),
            ("server=1.1.1.1#53", vec!["1.1.1.1"]),
            (
                "forward-addr: 1.1.1.1@853#cloudflare-dns.com",
                vec!["1.1.1.1", "cloudflare-dns.com"],
            ),
            ("upstream 1.1.1.1:53;", vec!["1.1.1.1"]),
            (
                "\"dns\": [\"1.1.1.1\",\"9.9.9.9\"]",
                vec!["1.1.1.1", "9.9.9.9"],
            ),
            ("use 1.1.1.1.", vec!["1.1.1.1"]),
            ("allow 1.1.1.1/32", vec!["1.1.1.1"]),
            ("dig @1.1.1.1 example.com", vec!["1.1.1.1"]),
            ("https://1.1.1.1/dns-query", vec!["1.1.1.1"]),
            ("(1.1.1.1)", vec!["1.1.1.1"]),
            ("résolveur→1.1.1.1←ici", vec!["1.1.1.1"]),
        ] {
            assert_eq!(found(&m, line), expect, "{line}");
        }
    }

    #[test]
    fn does_not_match_longer_or_different_addresses() {
        let data = data();
        let m = Matcher::new(&data, None);
        for line in [
            "1.1.1.10",
            "11.1.1.1",
            "1.1.1.1.1",
            "1.1.1",
            "v1.1.1.1",
            "1.1.1.1a",
            "01.1.1.1",
            "1.1.1.1_backup",
            "version 21.1.1.1",
            "8.8.8.8",
            "192.168.1.1",
            "2606:4700:4700::1111:1",
            "2606:4700:4700::11111",
            "",
            ":::::",
            "....",
        ] {
            assert!(found(&m, line).is_empty(), "{line:?}");
        }
    }

    #[test]
    fn finds_every_spelling_of_an_ipv6_address() {
        let data = data();
        let m = Matcher::new(&data, None);
        for line in [
            "2606:4700:4700::1111",
            "2606:4700:4700:0:0:0:0:1111",
            "2606:4700:4700:0000:0000:0000:0000:1111",
            "2606:4700:4700::1111.",
            "[2606:4700:4700::1111]:53",
            "DNS=2606:4700:4700::1111#53",
            "2606:4700:4700::1111%eth0",
            "::ffff:1.1.1.1",
            "2A0F:FC80::",
        ] {
            assert_eq!(found(&m, line).len(), 1, "{line}");
        }
        assert_eq!(
            found(&m, "addr: 2606:4700:4700::1111:"),
            ["2606:4700:4700::1111"]
        );
    }

    #[test]
    fn finds_hostnames_exactly_and_case_insensitively() {
        let data = data();
        let m = Matcher::new(&data, None);
        for (line, expect) in [
            (
                "https://cloudflare-dns.com/dns-query",
                vec!["cloudflare-dns.com"],
            ),
            ("tls://one.one.one.one", vec!["one.one.one.one"]),
            (
                "Mozilla.Cloudflare-DNS.com:443",
                vec!["Mozilla.Cloudflare-DNS.com"],
            ),
            ("dns.quad9.net.", vec!["dns.quad9.net"]),
            ("user@dns.quad9.net", vec!["dns.quad9.net"]),
        ] {
            assert_eq!(found(&m, line), expect, "{line}");
        }
        for line in [
            "notcloudflare-dns.com",
            "cloudflare-dns.com.evil.example",
            "x.cloudflare-dns.com",
            "cloudflare-dns_com",
            "cloudflare-dns",
        ] {
            assert!(found(&m, line).is_empty(), "{line}");
        }
    }

    #[test]
    fn country_filter_limits_operators() {
        let data = data();
        let be = Matcher::new(&data, Some("be"));
        // Quad9 left France, not Belgium.
        assert!(found(&be, "9.9.9.9").is_empty());
        assert_eq!(found(&be, "1.1.1.1 208.67.222.222").len(), 2);
        // Discontinued services matter everywhere.
        assert_eq!(found(&be, "dns.mullvad.net").len(), 1);

        let fr = Matcher::new(&data, Some("FR"));
        assert_eq!(found(&fr, "9.9.9.9").len(), 1);
        assert!(found(&fr, "1.1.1.1").is_empty());

        let nowhere = Matcher::new(&data, Some("ZZ"));
        assert!(found(&nowhere, "1.1.1.1 9.9.9.9").is_empty());
        assert!(!nowhere.is_empty());
    }

    #[test]
    fn match_reports_operator_and_kind() {
        let data = data();
        let m = Matcher::new(&data, None);
        let mut out = Vec::new();
        m.find("1.1.1.1 dns.quad9.net", &mut out);
        assert_eq!(out.len(), 2);
        assert_eq!(data.operators[out[0].operator].id, "cloudflare");
        assert_eq!(out[0].kind, MatchKind::Address);
        assert_eq!(data.operators[out[1].operator].id, "quad9");
        assert_eq!(out[1].kind, MatchKind::Hostname);
    }

    #[test]
    fn very_long_words_are_skipped_quickly() {
        let data = data();
        let m = Matcher::new(&data, None);
        let line = format!("{} 1.1.1.1", "1.".repeat(200_000));
        assert_eq!(found(&m, &line), ["1.1.1.1"]);
    }

    proptest! {
        #[test]
        fn never_panics_and_offsets_are_valid(line in "\\PC{0,200}") {
            let data = data();
            let m = Matcher::new(&data, None);
            let mut out = Vec::new();
            m.find(&line, &mut out);
            for hit in out {
                prop_assert!(hit.start < hit.end && hit.end <= line.len());
                prop_assert!(line.get(hit.start..hit.end).is_some());
            }
        }

        #[test]
        fn legacy_parser_never_panics(text in "[0-9a-fxX.]{0,48}") {
            let _ = parse_legacy_ipv4(&text);
        }

        #[test]
        fn legacy_parser_agrees_with_plain_decimal(value: u32) {
            let parsed = parse_legacy_ipv4(&value.to_string());
            prop_assert_eq!(parsed, Some((Ipv4Addr::from(value), Spelling::Legacy)));
        }

        #[test]
        fn noise_from_the_address_alphabet_never_panics(line in "[0-9a-f.:_ -]{0,120}") {
            let data = data();
            let m = Matcher::new(&data, None);
            let mut out = Vec::new();
            m.find(&line, &mut out);
            for hit in out {
                prop_assert!(line.get(hit.start..hit.end).is_some());
            }
        }

        /// The property the tool is sold on: an IPv4 match is exactly a known
        /// address, whatever digits surround it.
        #[test]
        fn an_ipv4_match_is_always_a_dataset_address(
            a in 0u8..=255, b in 0u8..=255, c in 0u8..=255, d in 0u8..=255,
            before in "[0-9.]{0,3}", after in "[0-9.]{0,3}",
        ) {
            let data = data();
            let m = Matcher::new(&data, None);
            let line = format!("{before}{a}.{b}.{c}.{d}{after}");
            let mut out = Vec::new();
            m.find(&line, &mut out);
            for hit in out {
                if hit.spelling != Spelling::Standard {
                    continue;
                }
                let text = &line[hit.start..hit.end];
                let addr: IpAddr = text.parse().unwrap();
                prop_assert!(data.operator_for_address(addr).is_some(), "{} in {}", text, line);
            }
        }
    }
}
