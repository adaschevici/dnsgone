//! Works out which public resolver a local resolver, such as a router,
//! forwards to.
//!
//! Two kinds of question are put to the local resolver, the same one this
//! machine already uses for every lookup:
//!
//! - A "who asked" name. Its name servers answer with the address the
//!   question reached them from, which is the public resolver behind the
//!   router. That address is compared with the blocks operators publish.
//! - Marker names that an operator documents as answered only by its own
//!   resolver.
//!
//! Every name is fixed: the first is a constant and the others come from the
//! dataset. Nothing from the user's files or history is ever looked up.

use std::net::IpAddr;

use dnsgone_core::Dataset;
use dnsgone_core::verdict::{Upstream, is_local_address};
use serde::Serialize;

use crate::probe::TxtOutcome;

/// Akamai's "who asked" name. A TXT lookup returns `ns <address>`, the
/// address of the resolver that reached Akamai's name servers. Documented at
/// <https://www.akamai.com/blog/developers/introducing-new-whoami-tool-dns-resolver-information>.
pub const WHOAMI_NAME: &str = "whoami.ds.akahelp.net";

/// Local resolvers asked in one run.
pub const MAX_FORWARDERS: usize = 2;

/// Marker names asked per local resolver.
const MAX_MARKERS: usize = 8;

/// What one question showed, without the answer text: the text can hold the
/// user's own public address, which has no place in a report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LookupResult {
    /// The name has TXT records.
    Records,
    /// A clear "no such name" or "no such record".
    Absent,
    /// A failure, a refusal, a timeout or a network error.
    Unusable,
}

/// One question that was put to a local resolver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Lookup {
    /// The name asked for.
    pub name: String,
    /// What came back.
    pub result: LookupResult,
}

/// What was found out about one local resolver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UpstreamReport {
    /// The local resolver that was asked.
    pub address: IpAddr,
    /// The public address its queries leave from, if that could be seen.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub egress: Option<IpAddr>,
    /// Ids of the dataset operators it forwards to.
    pub operators: Vec<String>,
    /// True when every question got a clear answer, so that an empty
    /// `operators` means "none of the listed ones".
    pub conclusive: bool,
    /// The questions that were asked.
    pub lookups: Vec<Lookup>,
}

impl UpstreamReport {
    /// The same finding in the shape the verdict logic takes.
    pub fn upstream(&self) -> Upstream {
        if !self.operators.is_empty() {
            Upstream::Operators(self.operators.clone())
        } else if self.conclusive {
            Upstream::NotListed
        } else {
            Upstream::Unknown
        }
    }
}

/// The names [`identify`] asks for, in order, so the caller can show them
/// before anything is sent.
pub fn names(dataset: &Dataset) -> Vec<&str> {
    let mut names = vec![WHOAMI_NAME];
    names.extend(dataset.markers().take(MAX_MARKERS).map(|(_, name)| name));
    names
}

/// The resolver address in a "who asked" answer: the record `ns <address>`.
/// An address that only means something on a local network is not accepted,
/// because it cannot be where a public resolver asked from.
fn whoami_address(records: &[String]) -> Option<IpAddr> {
    records.iter().find_map(|record| {
        let address: IpAddr = record.strip_prefix("ns ")?.trim().parse().ok()?;
        (!is_local_address(address)).then_some(address)
    })
}

/// Asks the local resolver at `address` the questions above through `lookup`
/// and works out which dataset operators it forwards to.
pub fn identify(
    dataset: &Dataset,
    address: IpAddr,
    lookup: &mut dyn FnMut(&str) -> TxtOutcome,
) -> UpstreamReport {
    let mut report = UpstreamReport {
        address,
        egress: None,
        operators: Vec::new(),
        conclusive: true,
        lookups: Vec::new(),
    };
    let add = |report: &mut UpstreamReport, id: &str| {
        if !report.operators.iter().any(|known| known == id) {
            report.operators.push(id.to_owned());
        }
    };

    let outcome = lookup(WHOAMI_NAME);
    let result = match &outcome {
        TxtOutcome::Records(records) => {
            report.egress = whoami_address(records);
            LookupResult::Records
        }
        TxtOutcome::Absent => LookupResult::Absent,
        TxtOutcome::Unusable => LookupResult::Unusable,
    };
    report.lookups.push(Lookup {
        name: WHOAMI_NAME.to_owned(),
        result,
    });
    match report.egress {
        Some(egress) => {
            if let Some(op) = dataset.operator_for_egress(egress) {
                add(&mut report, &op.id);
            }
        }
        // Without it, an operator known only by its address blocks cannot
        // be ruled out.
        None => report.conclusive = false,
    }

    for (op, name) in dataset.markers().take(MAX_MARKERS) {
        let result = match lookup(name) {
            TxtOutcome::Records(_) => {
                add(&mut report, &op.id);
                LookupResult::Records
            }
            TxtOutcome::Absent => LookupResult::Absent,
            TxtOutcome::Unusable => {
                report.conclusive = false;
                LookupResult::Unusable
            }
        };
        report.lookups.push(Lookup {
            name: name.to_owned(),
            result,
        });
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    fn router() -> IpAddr {
        "192.168.1.1".parse().unwrap()
    }

    fn records(texts: &[&str]) -> TxtOutcome {
        TxtOutcome::Records(texts.iter().map(|t| (*t).to_owned()).collect())
    }

    fn run(answers: impl Fn(&str) -> TxtOutcome) -> (UpstreamReport, Vec<String>) {
        let data = Dataset::embedded().unwrap();
        let mut asked = Vec::new();
        let report = identify(&data, router(), &mut |name| {
            asked.push(name.to_owned());
            answers(name)
        });
        (report, asked)
    }

    #[test]
    fn the_names_asked_are_fixed_and_announced_in_order() {
        let data = Dataset::embedded().unwrap();
        let (_, asked) = run(|_| TxtOutcome::Absent);
        assert_eq!(asked, names(&data));
        assert_eq!(
            asked,
            [WHOAMI_NAME, "proto.on.quad9.net", "debug.opendns.com"]
        );
    }

    #[test]
    fn a_cloudflare_egress_address_means_cloudflare() {
        for address in ["162.158.201.33", "2400:cb00:71:1024::a29e:5b1d"] {
            let (report, _) = run(|name| match name {
                WHOAMI_NAME => records(&[&format!("ns {address}")]),
                _ => TxtOutcome::Absent,
            });
            assert_eq!(report.operators, ["cloudflare"]);
            assert_eq!(report.egress, Some(address.parse().unwrap()));
            assert!(report.conclusive);
            assert_eq!(
                report.upstream(),
                Upstream::Operators(vec!["cloudflare".to_owned()])
            );
        }
    }

    #[test]
    fn a_marker_answer_means_that_operator() {
        let (report, _) = run(|name| match name {
            WHOAMI_NAME => records(&["ns 74.63.16.243"]),
            "proto.on.quad9.net" => records(&["do53-udp"]),
            _ => TxtOutcome::Absent,
        });
        assert_eq!(report.operators, ["quad9"]);

        let (report, _) = run(|name| match name {
            WHOAMI_NAME => records(&["ns 146.112.128.5"]),
            "debug.opendns.com" => records(&["server m84.fra", "source 203.0.113.9:4711"]),
            _ => TxtOutcome::Absent,
        });
        assert_eq!(report.operators, ["opendns"]);
        // The answer text, which names the user's address, is not kept.
        let json = serde_json::to_string(&report).unwrap();
        assert!(!json.contains("203.0.113.9"), "{json}");
    }

    #[test]
    fn a_router_with_two_upstreams_reports_both_once() {
        let (report, _) = run(|name| match name {
            WHOAMI_NAME => records(&["ns 172.70.1.1"]),
            "proto.on.quad9.net" => records(&["do53-udp", "do53-udp"]),
            _ => TxtOutcome::Absent,
        });
        assert_eq!(report.operators, ["cloudflare", "quad9"]);
    }

    #[test]
    fn clear_answers_that_match_nothing_are_an_all_clear() {
        let (report, _) = run(|name| match name {
            WHOAMI_NAME => records(&["ns 195.130.130.5"]),
            _ => TxtOutcome::Absent,
        });
        assert!(report.operators.is_empty());
        assert!(report.conclusive);
        assert_eq!(report.upstream(), Upstream::NotListed);
    }

    #[test]
    fn anything_unclear_is_never_an_all_clear() {
        let whoami_ok = |name: &str| name == WHOAMI_NAME;
        let cases: [&dyn Fn(&str) -> TxtOutcome; 6] = [
            // Nothing works.
            &|_| TxtOutcome::Unusable,
            // The "who asked" name is filtered or unknown.
            &|_| TxtOutcome::Absent,
            // Its answer has no address in it.
            &|name| {
                if whoami_ok(name) {
                    records(&["hello", "ns not-an-address", "ns"])
                } else {
                    TxtOutcome::Absent
                }
            },
            // Its answer names a private address: something local made it up.
            &|name| {
                if whoami_ok(name) {
                    records(&["ns 192.168.1.1"])
                } else {
                    TxtOutcome::Absent
                }
            },
            &|name| {
                if whoami_ok(name) {
                    records(&["ns ::1"])
                } else {
                    TxtOutcome::Absent
                }
            },
            // One marker question failed.
            &|name| match name {
                WHOAMI_NAME => records(&["ns 195.130.130.5"]),
                "debug.opendns.com" => TxtOutcome::Unusable,
                _ => TxtOutcome::Absent,
            },
        ];
        for (index, answers) in cases.iter().enumerate() {
            let (report, asked) = run(answers);
            assert!(report.operators.is_empty(), "case {index}");
            assert!(!report.conclusive, "case {index}");
            assert_eq!(report.upstream(), Upstream::Unknown, "case {index}");
            assert_eq!(asked.len(), 3, "case {index}");
        }
    }

    #[test]
    fn a_match_counts_even_when_another_question_failed() {
        let (report, _) = run(|name| match name {
            WHOAMI_NAME => TxtOutcome::Unusable,
            "proto.on.quad9.net" => records(&["do53-udp"]),
            _ => TxtOutcome::Absent,
        });
        assert_eq!(report.operators, ["quad9"]);
        assert!(!report.conclusive);
        assert_eq!(
            report.upstream(),
            Upstream::Operators(vec!["quad9".to_owned()])
        );
    }

    #[test]
    fn whoami_answers_are_read_strictly() {
        let address = |texts: &[&str]| {
            whoami_address(&texts.iter().map(|t| (*t).to_owned()).collect::<Vec<_>>())
        };
        assert_eq!(address(&["ns 198.51.100.7"]), "198.51.100.7".parse().ok());
        assert_eq!(address(&["ns 2001:db8::7"]), "2001:db8::7".parse().ok());
        // The first usable record wins; other records are ignored.
        assert_eq!(
            address(&["ecs 203.0.113.0/24/0", "ns 198.51.100.7", "ns 198.51.100.8"]),
            "198.51.100.7".parse().ok()
        );
        for unusable in [
            "",
            "ns",
            "ns ",
            "NS 198.51.100.7",
            "ns198.51.100.7",
            "ns 198.51.100.7 extra",
            "ns 198.51.100.7:53",
            "ns 198.51.100",
            "ns 0.0.0.0",
            "ns 10.2.0.1",
            "ns 100.64.0.1",
            "ns ::ffff:192.168.1.1",
            "ns fe80::1",
            "ns \u{1b}[2J",
        ] {
            assert_eq!(address(&[unusable]), None, "{unusable:?}");
        }
    }

    #[test]
    fn the_number_of_marker_questions_is_capped() {
        use std::fmt::Write as _;
        let mut text = String::from("schema = 1\nupdated = \"2026-12-17\"\n");
        for index in 0..20 {
            write!(
                text,
                "\n[[operator]]\nid = \"op{index}\"\nname = \"Op {index}\"\nstatus = \"active\"\n\
                 addresses = [\"192.0.2.{index}\"]\n\
                 [operator.marker]\nname = \"m{index}.example.net\"\n\
                 source = {{ url = \"https://example.net/{index}\", kind = \"operator\", retrieved = \"2026-12-17\" }}\n"
            )
            .unwrap();
        }
        let data = Dataset::from_toml(&text).unwrap();
        assert_eq!(data.markers().count(), 20);
        let mut asked = 0;
        let report = identify(&data, router(), &mut |_| {
            asked += 1;
            records(&["yes"])
        });
        assert_eq!(asked, 1 + MAX_MARKERS);
        assert_eq!(names(&data).len(), 1 + MAX_MARKERS);
        assert_eq!(report.operators.len(), MAX_MARKERS);
    }

    use proptest::prelude::*;

    proptest! {
        /// Whatever a resolver answers, the address taken from it is public.
        #[test]
        fn a_whoami_answer_never_yields_a_local_address(
            records in proptest::collection::vec("(ns )?[0-9a-f:. ]{0,40}", 0..6),
        ) {
            if let Some(address) = whoami_address(&records) {
                prop_assert!(!is_local_address(address));
            }
        }
    }
}
