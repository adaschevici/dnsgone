//! Turns what was observed on a machine into one verdict.
//!
//! This is a pure function: the caller passes in the date, the country if it
//! is known, the resolver addresses the machine is configured to use and the
//! result of any probes. Nothing here touches the network or the clock, so
//! every combination can be unit tested and `--as-of` works.

use std::net::IpAddr;

use serde::Serialize;

use crate::dataset::{Dataset, Operator, OperatorStatus, Phase, WithdrawalStatus, canonical_ip};
use crate::date::Date;

/// What one probe of a resolver address showed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeResult {
    /// The resolver answered the query normally.
    Serving,
    /// The resolver answered, and the answer was a refusal or a failure.
    NotServing,
    /// Nothing usable came back: a timeout, a network error or a reply that
    /// could not be trusted. This says nothing about the resolver, because a
    /// network that blocks outbound DNS looks the same.
    NoAnswer,
}

/// A probe result for one resolver address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeObservation {
    /// The resolver address that was queried.
    pub address: IpAddr,
    /// What came back.
    pub result: ProbeResult,
}

/// Everything the verdict is based on.
#[derive(Debug, Clone, Copy)]
pub struct Evidence<'a> {
    /// The day to evaluate for.
    pub today: Date,
    /// ISO 3166-1 alpha-2 country, upper case, if it is known.
    pub country: Option<&'a str>,
    /// Resolver addresses the machine is configured to use.
    pub configured: &'a [IpAddr],
    /// Probe results. Addresses that were not probed are simply absent.
    pub probes: &'a [ProbeObservation],
}

/// The answer to "am I affected", most severe first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Verdict {
    /// A configured resolver does not serve this machine today.
    AffectedNow,
    /// A configured resolver stops serving this country on a known date.
    AffectedFrom {
        /// First day without service.
        date: Date,
        /// Days until then, at least 1.
        days_left: i64,
    },
    /// A configured resolver is listed as withdrawn here, yet still answers.
    AtRisk,
    /// Part of the picture is missing, so no all-clear can be given.
    Inconclusive,
    /// No configured resolver is known to be withdrawn here.
    NotAffected,
}

impl Verdict {
    /// Higher is worse. `Inconclusive` outranks `NotAffected`: a missing
    /// piece must never be reported as an all-clear.
    fn severity(self) -> u8 {
        match self {
            Verdict::AffectedNow => 4,
            Verdict::AffectedFrom { .. } => 3,
            Verdict::AtRisk => 2,
            Verdict::Inconclusive => 1,
            Verdict::NotAffected => 0,
        }
    }
}

/// Why a configured resolver contributes to the verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Finding {
    /// The service was shut down everywhere.
    Discontinued {
        /// Last announced day of service.
        on: Date,
    },
    /// The shutdown of the service is announced for a later day.
    DiscontinuationPending {
        /// Announced day of the shutdown.
        on: Date,
        /// Days until then, at least 1.
        days_left: i64,
    },
    /// Withdrawn from the country; the probe confirms it does not answer.
    WithdrawnConfirmed {
        /// First day without service in the country.
        since: Date,
    },
    /// Withdrawn from the country per the dataset; no probe result.
    WithdrawnUnconfirmed {
        /// First day without service in the country.
        since: Date,
    },
    /// Withdrawn from the country per the dataset, but it answered here.
    WithdrawnButServing {
        /// First day without service in the country.
        since: Date,
    },
    /// Leaves the country on a later day.
    WithdrawalPending {
        /// First day without service in the country.
        effective: Date,
        /// Days until then, at least 1.
        days_left: i64,
    },
    /// It refused this machine although the dataset lists no withdrawal that
    /// applies. Geolocation by the operator can differ from where you are.
    RefusedHere,
    /// Withdrawn from other countries; it answered here.
    ServingHere,
    /// Withdrawn from some countries, and whether that includes this one is
    /// not known: no country was given and no probe answered.
    CountryUnknown,
    /// A private or loopback address such as a router. What it forwards to
    /// cannot be seen from the resolver list.
    Forwarder,
    /// A public resolver that is not in the dataset.
    NotListed,
}

impl Finding {
    fn verdict(self) -> Verdict {
        match self {
            Finding::Discontinued { .. }
            | Finding::WithdrawnConfirmed { .. }
            | Finding::WithdrawnUnconfirmed { .. }
            | Finding::RefusedHere => Verdict::AffectedNow,
            Finding::DiscontinuationPending { on, days_left } => Verdict::AffectedFrom {
                date: on,
                days_left,
            },
            Finding::WithdrawalPending {
                effective,
                days_left,
            } => Verdict::AffectedFrom {
                date: effective,
                days_left,
            },
            Finding::WithdrawnButServing { .. } => Verdict::AtRisk,
            Finding::CountryUnknown | Finding::Forwarder => Verdict::Inconclusive,
            Finding::ServingHere | Finding::NotListed => Verdict::NotAffected,
        }
    }
}

/// One configured resolver and what was concluded about it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResolverAssessment<'a> {
    /// The configured resolver address.
    pub address: IpAddr,
    /// Operator id, if the address is in the dataset.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operator: Option<&'a str>,
    /// Display name of that operator.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operator_name: Option<&'a str>,
    /// Probe result for this address, if it was probed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub probe: Option<ProbeResult>,
    /// What was concluded about this address.
    pub finding: Finding,
}

/// The verdict and what it rests on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Assessment<'a> {
    /// The most severe conclusion over all resolvers.
    pub verdict: Verdict,
    /// One entry per distinct configured address, in the order given.
    pub resolvers: Vec<ResolverAssessment<'a>>,
}

/// Whether `addr` is one that only means something on the local network:
/// loopback, private, link-local, carrier-grade NAT or unique local.
pub fn is_local_address(addr: IpAddr) -> bool {
    match canonical_ip(addr) {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                // 100.64.0.0/10, carrier-grade NAT (RFC 6598)
                || (a == 100 && (b & 0xc0) == 64)
        }
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                // fc00::/7 unique local, fe80::/10 link-local
                || (first & 0xfe00) == 0xfc00
                || (first & 0xffc0) == 0xfe80
        }
    }
}

/// Configured addresses that are worth probing: those of an operator that
/// still runs and has left at least one country. Probing them sends the same
/// kind of query, to the same address, that the machine already sends.
pub fn probe_targets(dataset: &Dataset, configured: &[IpAddr], limit: usize) -> Vec<IpAddr> {
    let mut targets: Vec<IpAddr> = Vec::new();
    for addr in configured.iter().map(|a| canonical_ip(*a)) {
        if targets.len() >= limit {
            break;
        }
        let Some(op) = dataset.operator_for_address(addr) else {
            continue;
        };
        let has_withdrawal = dataset
            .withdrawals
            .iter()
            .any(|w| w.operator == op.id && w.status != WithdrawalStatus::Reversed);
        if op.status == OperatorStatus::Active && has_withdrawal && !targets.contains(&addr) {
            targets.push(addr);
        }
    }
    targets
}

/// Combines the evidence into one verdict.
pub fn assess<'a>(dataset: &'a Dataset, evidence: Evidence<'_>) -> Assessment<'a> {
    let mut resolvers: Vec<ResolverAssessment<'a>> = Vec::new();
    for addr in evidence.configured.iter().map(|a| canonical_ip(*a)) {
        if resolvers.iter().any(|r| r.address == addr) {
            continue;
        }
        let probe = evidence
            .probes
            .iter()
            .find(|p| canonical_ip(p.address) == addr)
            .map(|p| p.result);
        let operator = dataset.operator_for_address(addr);
        let finding = match operator {
            Some(op) => assess_operator(dataset, op, &evidence, probe),
            None if is_local_address(addr) => Finding::Forwarder,
            None => Finding::NotListed,
        };
        resolvers.push(ResolverAssessment {
            address: addr,
            operator: operator.map(|op| op.id.as_str()),
            operator_name: operator.map(|op| op.name.as_str()),
            probe,
            finding,
        });
    }

    let verdict = resolvers
        .iter()
        .map(|r| r.finding.verdict())
        .max_by(|a, b| {
            a.severity()
                .cmp(&b.severity())
                // Of two future dates, the earlier one matters.
                .then_with(|| days_left(*b).cmp(&days_left(*a)))
        })
        // No resolver list at all: nothing can be said.
        .unwrap_or(Verdict::Inconclusive);

    Assessment { verdict, resolvers }
}

fn days_left(verdict: Verdict) -> i64 {
    match verdict {
        Verdict::AffectedFrom { days_left, .. } => days_left,
        _ => 0,
    }
}

fn assess_operator(
    dataset: &Dataset,
    op: &Operator,
    evidence: &Evidence<'_>,
    probe: Option<ProbeResult>,
) -> Finding {
    if let Some(on) = op.discontinued_on {
        let days_left = evidence.today.days_until(on);
        return if days_left > 0 {
            Finding::DiscontinuationPending { on, days_left }
        } else {
            Finding::Discontinued { on }
        };
    }

    let withdrawals = || {
        dataset
            .withdrawals
            .iter()
            .filter(|w| w.operator == op.id && w.status != WithdrawalStatus::Reversed)
    };
    let here = evidence
        .country
        .and_then(|country| withdrawals().find(|w| w.country.eq_ignore_ascii_case(country)));

    match (here.map(|w| (w.effective, w.phase(evidence.today))), probe) {
        (Some((since, Phase::InEffect)), Some(ProbeResult::NotServing)) => {
            Finding::WithdrawnConfirmed { since }
        }
        (Some((since, Phase::InEffect)), Some(ProbeResult::Serving)) => {
            Finding::WithdrawnButServing { since }
        }
        (Some((since, Phase::InEffect)), _) => Finding::WithdrawnUnconfirmed { since },
        // A refusal is a fact about this network, whatever the dataset says.
        (_, Some(ProbeResult::NotServing)) => Finding::RefusedHere,
        (Some((effective, Phase::Pending { days_left })), _) => Finding::WithdrawalPending {
            effective,
            days_left,
        },
        (_, Some(ProbeResult::Serving)) => Finding::ServingHere,
        // The country is known and this operator has not left it.
        (None, _) if evidence.country.is_some() => Finding::NotListed,
        // No country, no usable probe: it matters only if the operator has
        // left somewhere.
        _ if withdrawals().next().is_some() => Finding::CountryUnknown,
        _ => Finding::NotListed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DATA: &str = r#"
schema = 1
updated = "2026-12-17"

[[operator]]
id = "leaver"
name = "Leaver DNS"
status = "active"
addresses = ["192.0.2.53", "2001:db8::53"]
hostnames = ["dns.leaver.example"]

[[operator]]
id = "stayer"
name = "Stayer DNS"
status = "active"
addresses = ["198.51.100.53"]
hostnames = ["dns.stayer.example"]

[[operator]]
id = "gone"
name = "Gone DNS"
status = "discontinued"
discontinued_on = "2026-11-02"
addresses = ["203.0.113.53"]
hostnames = ["dns.gone.example"]
sources = [
    { url = "https://gone.example/bye", kind = "operator", retrieved = "2026-12-17" },
]

[[withdrawal]]
operator = "leaver"
country = "BE"
effective = "2027-01-09"
status = "announced"
sources = [
    { url = "https://leaver.example/be", kind = "operator", retrieved = "2026-12-17" },
]

[[withdrawal]]
operator = "leaver"
country = "FR"
effective = "2026-11-24"
status = "active"
sources = [
    { url = "https://leaver.example/fr", kind = "operator", retrieved = "2026-12-17" },
]

[[withdrawal]]
operator = "leaver"
country = "PT"
effective = "2024-06-28"
status = "reversed"
sources = [
    { url = "https://leaver.example/pt", kind = "operator", retrieved = "2026-12-17" },
]
"#;

    fn data() -> Dataset {
        Dataset::from_toml(DATA).unwrap()
    }

    fn d(s: &str) -> Date {
        s.parse().unwrap()
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    const LEAVER: &str = "192.0.2.53";

    fn run(
        today: &str,
        country: Option<&str>,
        configured: &[&str],
        probes: &[(&str, ProbeResult)],
    ) -> (Verdict, Vec<Finding>) {
        let data = data();
        let configured: Vec<IpAddr> = configured.iter().map(|s| ip(s)).collect();
        let probes: Vec<ProbeObservation> = probes
            .iter()
            .map(|(a, result)| ProbeObservation {
                address: ip(a),
                result: *result,
            })
            .collect();
        let assessment = assess(
            &data,
            Evidence {
                today: d(today),
                country,
                configured: &configured,
                probes: &probes,
            },
        );
        (
            assessment.verdict,
            assessment.resolvers.iter().map(|r| r.finding).collect(),
        )
    }

    #[test]
    fn withdrawal_in_effect_is_affected_now_with_or_without_a_probe() {
        let since = d("2026-11-24");
        for (probes, finding) in [
            (
                vec![(LEAVER, ProbeResult::NotServing)],
                Finding::WithdrawnConfirmed { since },
            ),
            (vec![], Finding::WithdrawnUnconfirmed { since }),
            (
                vec![(LEAVER, ProbeResult::NoAnswer)],
                Finding::WithdrawnUnconfirmed { since },
            ),
        ] {
            let (verdict, findings) = run("2026-12-26", Some("FR"), &[LEAVER], &probes);
            assert_eq!(verdict, Verdict::AffectedNow);
            assert_eq!(findings, [finding]);
        }
    }

    #[test]
    fn withdrawn_but_still_answering_is_at_risk() {
        let (verdict, findings) = run(
            "2026-12-26",
            Some("FR"),
            &[LEAVER],
            &[(LEAVER, ProbeResult::Serving)],
        );
        assert_eq!(verdict, Verdict::AtRisk);
        assert_eq!(
            findings,
            [Finding::WithdrawnButServing {
                since: d("2026-11-24")
            }]
        );
    }

    #[test]
    fn pending_withdrawal_gives_the_date_and_days_left() {
        for probes in [vec![], vec![(LEAVER, ProbeResult::Serving)]] {
            let (verdict, _) = run("2026-12-26", Some("BE"), &[LEAVER], &probes);
            assert_eq!(
                verdict,
                Verdict::AffectedFrom {
                    date: d("2027-01-09"),
                    days_left: 14
                }
            );
        }
        // On the day itself it is in effect.
        let (verdict, _) = run("2027-01-09", Some("BE"), &[LEAVER], &[]);
        assert_eq!(verdict, Verdict::AffectedNow);
    }

    #[test]
    fn a_refusal_counts_even_where_the_dataset_lists_nothing() {
        // Before the date, in a country that is not listed, or with no
        // country at all: the resolver said no to this machine.
        for country in [Some("BE"), Some("NL"), None] {
            let (verdict, findings) = run(
                "2026-12-26",
                country,
                &[LEAVER],
                &[(LEAVER, ProbeResult::NotServing)],
            );
            assert_eq!(verdict, Verdict::AffectedNow, "{country:?}");
            assert_eq!(findings, [Finding::RefusedHere]);
        }
    }

    #[test]
    fn without_a_country_only_a_probe_can_clear_a_leaver() {
        let (verdict, findings) = run("2026-12-26", None, &[LEAVER], &[]);
        assert_eq!(verdict, Verdict::Inconclusive);
        assert_eq!(findings, [Finding::CountryUnknown]);

        let (verdict, _) = run(
            "2026-12-26",
            None,
            &[LEAVER],
            &[(LEAVER, ProbeResult::NoAnswer)],
        );
        assert_eq!(verdict, Verdict::Inconclusive);

        let (verdict, findings) = run(
            "2026-12-26",
            None,
            &[LEAVER],
            &[(LEAVER, ProbeResult::Serving)],
        );
        assert_eq!(verdict, Verdict::NotAffected);
        assert_eq!(findings, [Finding::ServingHere]);
    }

    #[test]
    fn a_country_the_operator_has_not_left_is_not_affected() {
        let (verdict, findings) = run("2026-12-26", Some("NL"), &[LEAVER], &[]);
        assert_eq!(verdict, Verdict::NotAffected);
        assert_eq!(findings, [Finding::NotListed]);
        // A reversed withdrawal does not count.
        let (verdict, _) = run("2026-12-26", Some("PT"), &[LEAVER], &[]);
        assert_eq!(verdict, Verdict::NotAffected);
        // Country codes are matched ignoring case.
        let (verdict, _) = run("2026-12-26", Some("fr"), &[LEAVER], &[]);
        assert_eq!(verdict, Verdict::AffectedNow);
    }

    #[test]
    fn a_discontinued_service_is_affected_everywhere() {
        for country in [None, Some("NL")] {
            let (verdict, findings) = run("2026-12-26", country, &["203.0.113.53"], &[]);
            assert_eq!(verdict, Verdict::AffectedNow);
            assert_eq!(
                findings,
                [Finding::Discontinued {
                    on: d("2026-11-02")
                }]
            );
        }
        let (verdict, _) = run("2026-10-31", None, &["203.0.113.53"], &[]);
        assert_eq!(
            verdict,
            Verdict::AffectedFrom {
                date: d("2026-11-02"),
                days_left: 2
            }
        );
    }

    #[test]
    fn a_router_address_is_never_an_all_clear() {
        for addr in [
            "192.168.1.1",
            "10.0.0.1",
            "172.16.0.1",
            "127.0.0.53",
            "100.64.0.1",
            "169.254.1.1",
            "::1",
            "fe80::1",
            "fd00::1",
            "::ffff:192.168.1.1",
        ] {
            assert!(is_local_address(ip(addr)), "{addr}");
            let (verdict, findings) = run("2026-12-26", Some("NL"), &[addr], &[]);
            assert_eq!(verdict, Verdict::Inconclusive, "{addr}");
            assert_eq!(findings, [Finding::Forwarder]);
        }
        for addr in [
            "8.8.8.8",
            "100.128.0.1",
            "172.32.0.1",
            "2001:4860:4860::8888",
        ] {
            assert!(!is_local_address(ip(addr)), "{addr}");
        }
    }

    #[test]
    fn an_unlisted_public_resolver_is_not_affected() {
        let (verdict, findings) = run("2026-12-26", Some("BE"), &["8.8.8.8", "198.51.100.53"], &[]);
        assert_eq!(verdict, Verdict::NotAffected);
        assert_eq!(findings, [Finding::NotListed, Finding::NotListed]);
    }

    #[test]
    fn the_worst_resolver_decides_and_nothing_configured_is_inconclusive() {
        let (verdict, findings) = run(
            "2026-12-26",
            Some("BE"),
            &["8.8.8.8", "192.168.1.1", LEAVER, "203.0.113.53"],
            &[],
        );
        assert_eq!(verdict, Verdict::AffectedNow);
        assert_eq!(findings.len(), 4);

        let (verdict, _) = run("2026-12-26", Some("BE"), &["8.8.8.8", "192.168.1.1"], &[]);
        assert_eq!(verdict, Verdict::Inconclusive);

        let (verdict, findings) = run("2026-12-26", Some("BE"), &[], &[]);
        assert_eq!(verdict, Verdict::Inconclusive);
        assert!(findings.is_empty());
    }

    #[test]
    fn duplicates_and_mapped_addresses_are_one_resolver() {
        let (_, findings) = run(
            "2026-12-26",
            Some("FR"),
            &[LEAVER, "::ffff:192.0.2.53", LEAVER],
            &[("::ffff:192.0.2.53", ProbeResult::NotServing)],
        );
        assert_eq!(
            findings,
            [Finding::WithdrawnConfirmed {
                since: d("2026-11-24")
            }]
        );
    }

    #[test]
    fn only_running_operators_that_left_somewhere_are_probed() {
        let data = data();
        let configured: Vec<IpAddr> = [
            "8.8.8.8",
            LEAVER,
            "192.168.1.1",
            "203.0.113.53",
            "198.51.100.53",
            "2001:db8::53",
            LEAVER,
        ]
        .iter()
        .map(|s| ip(s))
        .collect();
        assert_eq!(
            probe_targets(&data, &configured, 8),
            [ip(LEAVER), ip("2001:db8::53")]
        );
        assert_eq!(probe_targets(&data, &configured, 1), [ip(LEAVER)]);
        assert!(probe_targets(&data, &configured, 0).is_empty());
    }

    #[test]
    fn the_report_serialises_with_stable_names() {
        let data = data();
        let configured = [ip(LEAVER)];
        let assessment = assess(
            &data,
            Evidence {
                today: d("2026-12-26"),
                country: Some("BE"),
                configured: &configured,
                probes: &[],
            },
        );
        let json = serde_json::to_value(&assessment).unwrap();
        assert_eq!(json["verdict"]["state"], "affected_from");
        assert_eq!(json["verdict"]["date"], "2027-01-09");
        assert_eq!(json["verdict"]["days_left"], 14);
        assert_eq!(json["resolvers"][0]["operator"], "leaver");
        assert_eq!(
            json["resolvers"][0]["finding"]["kind"],
            "withdrawal_pending"
        );
        assert!(json["resolvers"][0].get("probe").is_none());
    }
}
