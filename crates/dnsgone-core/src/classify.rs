//! Decides whether a match is a real resolver setting or only a mention.
//!
//! The classifier is a heuristic over lines, not a parser for any config
//! format. It answers one question: does the text around this address say
//! "use this as a DNS server"? It looks at three things:
//!
//! 1. the words before the match on the same line (`nameserver 1.1.1.1`,
//!    `dns: [1.1.1.1]`, `--dns=1.1.1.1`, `dig @1.1.1.1`);
//! 2. whether the line sits inside a block opened by such a word
//!    (`dns:` followed by an indented list, `"dns": [` over several lines);
//! 3. a DoH path right after a hostname (`cloudflare-dns.com/dns-query`).
//!
//! When in doubt it says [`Confidence::Mention`]. Documentation files and
//! comment lines are always mentions.

use serde::Serialize;

use crate::extract::{Match, Spelling};

/// How sure the classifier is that a match is a resolver setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    /// The address or hostname appears, but not recognisably as a setting.
    Mention,
    /// The text around it configures or queries a DNS resolver.
    Config,
}

/// Deepest block nesting that is tracked. Deeper blocks are ignored.
const MAX_DEPTH: usize = 64;

#[derive(Debug, Clone, Copy)]
struct Block {
    indent: usize,
    dns: bool,
}

/// Per-file state. Feed it every line of the file, in order.
#[derive(Debug)]
pub struct Classifier {
    documentation: bool,
    dnsmasq: bool,
    blocks: Vec<Block>,
}

impl Classifier {
    /// Creates a classifier for a file. `path` is only used as a hint: its
    /// file name and extension decide whether the file is documentation.
    pub fn for_path(path: &str) -> Self {
        let lower = path.to_ascii_lowercase().replace('\\', "/");
        let name = lower.rsplit('/').next().unwrap_or(&lower);
        let extension = name.rsplit_once('.').map(|(_, ext)| ext);
        let documentation = matches!(
            extension,
            Some("md" | "markdown" | "txt" | "rst" | "adoc" | "html" | "htm" | "tex" | "org")
        ) || [
            "readme",
            "changelog",
            "license",
            "licence",
            "copying",
            "notice",
        ]
        .iter()
        .any(|stem| name.starts_with(stem));
        let dnsmasq = name.contains("dnsmasq") || lower.contains("/dnsmasq.d/");
        Self {
            documentation,
            dnsmasq,
            blocks: Vec::new(),
        }
    }

    /// Classifies the matches found in `line` and updates the block state.
    ///
    /// Must be called for every line, including lines without matches.
    /// Appends one [`Confidence`] per entry of `matches` to `out`.
    ///
    /// A match in a legacy spelling ([`Spelling::Legacy`]) that comes back as
    /// [`Confidence::Mention`] is noise, such as a version number, and the
    /// caller should drop it.
    pub fn line(&mut self, line: &str, matches: &[Match], out: &mut Vec<Confidence>) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return;
        }
        if self.documentation || is_comment(trimmed) {
            out.extend(matches.iter().map(|_| Confidence::Mention));
            return;
        }

        let indent = line.len() - line.trim_start().len();
        let list_item = trimmed.starts_with('-');
        // Leave blocks that this line is not inside. A YAML list item may sit
        // at the same indent as the key that opened its list.
        while let Some(top) = self.blocks.last() {
            if top.indent > indent || (top.indent == indent && !list_item) {
                self.blocks.pop();
            } else {
                break;
            }
        }
        let inside_dns_block = self.blocks.iter().any(|b| b.dns);

        // Words before a match decide, but earlier matches are not words:
        // `"dns.quad9.net", "dns10.quad9.net"` must not vouch for itself.
        let mut dns_word_seen = false;
        let mut cursor = 0;
        for m in matches {
            let gap = line.get(cursor..m.start).unwrap_or("");
            dns_word_seen = dns_word_seen || self.has_dns_word(gap);
            cursor = m.end;
            let after = line.get(m.end..).unwrap_or("");
            let config = match m.spelling {
                // `1.1` reads as a version number almost everywhere, so it
                // only counts directly after the resolv.conf keyword.
                Spelling::LegacyTwoPart => last_word_is(gap, "nameserver"),
                Spelling::Standard | Spelling::Legacy => {
                    inside_dns_block || dns_word_seen || after.starts_with("/dns-query")
                }
            };
            out.push(if config {
                Confidence::Config
            } else {
                Confidence::Mention
            });
        }

        if opens_block(trimmed) && self.blocks.len() < MAX_DEPTH {
            self.blocks.push(Block {
                indent,
                dns: self.has_dns_word(trimmed),
            });
        }
    }

    /// Whether `text` contains a word that marks a resolver setting.
    fn has_dns_word(&self, text: &str) -> bool {
        text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
            .filter(|word| !word.is_empty())
            .any(|word| {
                let w = word.to_ascii_lowercase();
                let w = w.trim_matches(['-', '_']);
                w.contains("dns")
                    || w.contains("nameserver")
                    || w.contains("name-server")
                    || w.contains("resolver")
                    || w.contains("doh")
                    || w.starts_with("forward")
                    || w.starts_with("upstream")
                    || matches!(
                        w,
                        "dot" | "trr" | "dig" | "kdig" | "drill" | "delv" | "nslookup"
                    )
                    || (self.dnsmasq && w == "server")
            })
    }
}

fn is_comment(trimmed: &str) -> bool {
    // A bare `*` is not a comment marker: crontab lines start with one.
    ["#", "//", ";", "/*", "<!--"]
        .iter()
        .any(|marker| trimmed.starts_with(marker))
}

fn last_word_is(text: &str, word: &str) -> bool {
    text.split_whitespace()
        .next_back()
        .is_some_and(|last| last.eq_ignore_ascii_case(word))
}

/// A line that ends by opening a list, map or block: `dns:`, `"dns": [`,
/// `forwarders {`, `dns_servers = [`, `nameservers =`.
fn opens_block(trimmed: &str) -> bool {
    matches!(
        trimmed.chars().next_back(),
        Some(':' | '[' | '{' | '(' | '=')
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dataset::Dataset;
    use crate::extract::Matcher;
    use proptest::prelude::*;

    /// Runs a whole file through matcher and classifier and returns
    /// `(matched text, confidence)` pairs.
    fn run(path: &str, text: &str) -> Vec<(String, Confidence)> {
        let data = Dataset::embedded().unwrap();
        let matcher = Matcher::new(&data, None);
        let mut classifier = Classifier::for_path(path);
        let mut result = Vec::new();
        for line in text.lines() {
            let mut matches = Vec::new();
            matcher.find(line, &mut matches);
            let mut confidences = Vec::new();
            classifier.line(line, &matches, &mut confidences);
            assert_eq!(matches.len(), confidences.len());
            for (m, c) in matches.iter().zip(confidences) {
                result.push((line[m.start..m.end].to_owned(), c));
            }
        }
        result
    }

    fn all(path: &str, text: &str, expect: Confidence, count: usize) {
        let got = run(path, text);
        assert_eq!(got.len(), count, "{path}: {got:?}");
        assert!(got.iter().all(|(_, c)| *c == expect), "{path}: {got:?}");
    }

    #[test]
    fn single_line_settings_are_config() {
        for (path, text) in [
            ("/etc/resolv.conf", "nameserver 1.1.1.1"),
            (
                "/etc/systemd/resolved.conf",
                "DNS=1.1.1.1#cloudflare-dns.com",
            ),
            ("/etc/systemd/resolved.conf", "FallbackDNS=9.9.9.9"),
            ("wg0.conf", "DNS = 1.1.1.1"),
            ("home.nmconnection", "dns=1.1.1.1;"),
            ("ifcfg-eth0", "DNS1=1.1.1.1"),
            ("interfaces", "    dns-nameservers 1.1.1.1"),
            ("daemon.json", r#"{"dns": ["1.1.1.1"]}"#),
            ("Corefile", "    forward . 1.1.1.1"),
            ("unbound.conf", "    forward-addr: 1.1.1.1@853"),
            ("named.conf", "forwarders { 1.1.1.1; };"),
            ("dhcpd.conf", "option domain-name-servers 1.1.1.1;"),
            ("dnsmasq.conf", "server=1.1.1.1"),
            ("/etc/dnsmasq.d/upstream", "server=1.1.1.1"),
            ("nginx.conf", "resolver 1.1.1.1 valid=30s;"),
            ("main.tf", r#"dns_servers = ["1.1.1.1"]"#),
            ("vars.yml", "upstream_dns: 1.1.1.1"),
            (".env", "PIHOLE_DNS_=1.1.1.1"),
            ("run.sh", "docker run --dns 1.1.1.1 alpine"),
            ("run.sh", "docker run --dns=1.1.1.1 alpine"),
            ("check.sh", "dig @1.1.1.1 example.com +short"),
            ("check.sh", "nslookup example.com 1.1.1.1"),
            (
                "Dockerfile",
                r#"RUN echo "nameserver 1.1.1.1" > /etc/resolv.conf"#,
            ),
            (
                "policies.json",
                r#""ProviderURL": "https://cloudflare-dns.com/dns-query""#,
            ),
            (
                "user.js",
                r#"user_pref("network.trr.uri", "https://mozilla.cloudflare-dns.com/dns-query");"#,
            ),
            (
                "stubby.yml",
                "tls_auth_name: \"cloudflare-dns.com\"\ndns_x: 1.1.1.1",
            ),
            ("crontab", "* * * * * dig @1.1.1.1 example.com"),
            ("/etc/resolv.conf", "nameserver 16843009"),
            ("/etc/resolv.conf", "nameserver 1.1"),
            ("/etc/resolv.conf", "NameServer\t1.1"),
            ("/etc/resolv.conf", "nameserver 0x1.0x1.0x1.0x1"),
            ("x.yml", "dns: 1.1.257"),
        ] {
            let got = run(path, text);
            assert!(!got.is_empty(), "{path}: nothing matched in {text:?}");
            assert!(
                got.iter().any(|(_, c)| *c == Confidence::Config),
                "{path}: {text:?} gave {got:?}"
            );
        }
    }

    #[test]
    fn yaml_lists_under_a_dns_key_are_config() {
        let compose = "\
services:
  web:
    image: nginx
    dns:
      - 1.1.1.1
      - 1.0.0.1
    ports:
      - \"1.1.1.1:53:53\"
";
        let got = run("docker-compose.yml", compose);
        assert_eq!(
            got,
            [
                ("1.1.1.1".to_owned(), Confidence::Config),
                ("1.0.0.1".to_owned(), Confidence::Config),
                ("1.1.1.1".to_owned(), Confidence::Mention),
            ]
        );

        // List items at the same indent as the key are valid YAML.
        let k8s = "\
spec:
  dnsPolicy: None
  dnsConfig:
    nameservers:
    - 1.1.1.1
    searches:
    - example.com
  hostAliases:
  - ip: 1.0.0.1
";
        let got = run("pod.yaml", k8s);
        assert_eq!(
            got,
            [
                ("1.1.1.1".to_owned(), Confidence::Config),
                ("1.0.0.1".to_owned(), Confidence::Mention),
            ]
        );
    }

    #[test]
    fn multi_line_json_toml_and_brace_blocks_are_config() {
        all(
            "daemon.json",
            "{\n  \"dns\": [\n    \"1.1.1.1\",\n    \"1.0.0.1\"\n  ],\n  \"bip\": \"10.0.0.1/24\"\n}",
            Confidence::Config,
            2,
        );
        all(
            "main.tf",
            "resource \"x\" \"y\" {\n  dns_servers = [\n    \"1.1.1.1\",\n  ]\n}",
            Confidence::Config,
            1,
        );
        all(
            "named.conf",
            "options {\n    forwarders {\n        1.1.1.1;\n        1.0.0.1;\n    };\n};",
            Confidence::Config,
            2,
        );
        all(
            "Corefile",
            ".:53 {\n    forward . tls://1.1.1.1 {\n        tls_servername cloudflare-dns.com\n    }\n}",
            Confidence::Config,
            2,
        );
    }

    #[test]
    fn a_dns_block_ends_when_the_indent_returns() {
        let text = "\
dns:
  - 9.9.9.9
other:
  - 1.1.1.1
";
        let got = run("x.yml", text);
        assert_eq!(got[0].1, Confidence::Config);
        assert_eq!(got[1].1, Confidence::Mention);
    }

    #[test]
    fn mentions_stay_mentions() {
        for (path, text) in [
            ("README.md", "Set `nameserver 1.1.1.1` in resolv.conf."),
            ("docs/setup.txt", "dns: 1.1.1.1"),
            ("CHANGELOG", "dns: 1.1.1.1"),
            ("/etc/resolv.conf", "# nameserver 1.1.1.1"),
            ("x.yml", "    # dns: 1.1.1.1"),
            ("main.rs", "// let dns = \"1.1.1.1\";"),
            ("php.ini", "; dns=1.1.1.1"),
            ("ping.sh", "ping -c1 1.1.1.1"),
            ("hosts", "1.1.1.1 one.example"),
            ("fw.rules", "-A OUTPUT -d 1.1.1.1 -j ACCEPT"),
            ("test.py", "assert parse('1.1.1.1') == ok"),
            ("some.conf", "server=1.1.1.1"),
            (
                "list.toml",
                r#"hostnames = ["dns.quad9.net", "dns10.quad9.net"]"#,
            ),
            ("list.toml", r#"hosts = ["cloudflare-dns.com", "1.1.1.1"]"#),
        ] {
            let got = run(path, text);
            assert!(!got.is_empty(), "{path}: nothing matched");
            assert!(
                got.iter().all(|(_, c)| *c == Confidence::Mention),
                "{path}: {text:?} gave {got:?}"
            );
        }
    }

    #[test]
    fn legacy_spellings_outside_a_setting_are_mentions() {
        for (path, text) in [
            ("requirements.txt", "dnspython==1.1"),
            ("versions.yml", "coredns: 1.1"),
            ("versions.yml", "dns_version: 1.1"),
            ("build.gradle", "version = 1.1"),
            ("x.conf", "retries 16843009"),
            ("/etc/resolv.conf", "# nameserver 1.1"),
            ("/etc/resolv.conf", "options ndots:1 timeout 1.1"),
        ] {
            let got = run(path, text);
            assert!(
                got.iter().all(|(_, c)| *c == Confidence::Mention),
                "{path}: {text:?} gave {got:?}"
            );
        }
    }

    #[test]
    fn deep_nesting_is_bounded() {
        let mut text = String::new();
        for depth in 0..500 {
            text.push_str(&" ".repeat(depth));
            text.push_str("k:\n");
        }
        text.push_str(&" ".repeat(500));
        text.push_str("- 1.1.1.1\n");
        // No panic, no unbounded growth; the verdict itself is unimportant.
        assert_eq!(run("deep.yml", &text).len(), 1);
    }

    #[test]
    fn confidence_orders_mention_below_config() {
        assert!(Confidence::Mention < Confidence::Config);
    }

    proptest! {
        #[test]
        fn never_panics(path in "\\PC{0,40}", text in "(\\PC{0,60}\n){0,12}") {
            let _ = run(&path, &text);
        }

        #[test]
        fn structured_noise_never_panics(text in "([ \t]{0,6}[-#;a-z\"\\[\\]{}:=. 0-9]{0,30}(1\\.1\\.1\\.1)?[:\\[{=]?\n){0,20}") {
            let _ = run("x.yml", &text);
        }
    }
}
