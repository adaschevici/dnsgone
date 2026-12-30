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

/// What asking a local resolver, such as a router, showed about the public
/// resolver behind it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Upstream {
    /// Not looked at, or the answers were not usable.
    Unknown,
    /// Every question got a clear answer and none pointed at an operator in
    /// the dataset.
    NotListed,
    /// Ids of the dataset operators the local resolver forwards to.
    Operators(Vec<String>),
}

/// What was observed about one local resolver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwarderObservation {
    /// The local resolver address.
    pub address: IpAddr,
    /// Whether it resolves an ordinary name right now.
    pub health: ProbeResult,
    /// What it forwards to, as far as that could be seen.
    pub upstream: Upstream,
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
    /// What local resolvers were seen to forward to. Local addresses that
    /// were not asked are simply absent.
    pub forwarders: &'a [ForwarderObservation],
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
    /// is not known.
    Forwarder,
    /// A local resolver that fails to resolve an ordinary name right now.
    ForwarderFailing,
    /// A local resolver that forwards to a resolver outside the dataset.
    ForwarderUpstreamNotListed,
    /// A public resolver that is not in the dataset.
    NotListed,
}

impl Finding {
    fn verdict(self) -> Verdict {
        match self {
            Finding::Discontinued { .. }
            | Finding::WithdrawnConfirmed { .. }
            | Finding::WithdrawnUnconfirmed { .. }
            | Finding::RefusedHere
            | Finding::ForwarderFailing => Verdict::AffectedNow,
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
            Finding::ServingHere | Finding::NotListed | Finding::ForwarderUpstreamNotListed => {
                Verdict::NotAffected
            }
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
    /// For a local resolver: id of the operator it was seen to forward to.
    /// The finding is then about that operator.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub forwards_to: Option<&'a str>,
    /// Display name of that operator.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub forwards_to_name: Option<&'a str>,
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
    /// Set when every configured resolver is run by the same operator, so
    /// that one decision by that operator would end name resolution here.
    /// A remark only: it never changes the verdict.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub single_operator: Option<SingleOperator<'a>>,
}

/// The one operator every configured resolver depends on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SingleOperator<'a> {
    /// Operator id.
    pub id: &'a str,
    /// Display name.
    pub name: &'a str,
}

/// The operator all of `resolvers` depend on, directly or through a local
/// resolver that was seen to forward to it. `None` as soon as one resolver
/// is run by someone else or by someone unknown: a resolver outside the
/// dataset, or a router whose upstream could not be identified.
fn single_operator<'a>(resolvers: &[ResolverAssessment<'a>]) -> Option<SingleOperator<'a>> {
    let mut found: Option<SingleOperator<'a>> = None;
    for resolver in resolvers {
        let this = match (resolver.operator, resolver.operator_name) {
            (Some(id), Some(name)) => SingleOperator { id, name },
            _ => match (resolver.forwards_to, resolver.forwards_to_name) {
                (Some(id), Some(name)) => SingleOperator { id, name },
                _ => return None,
            },
        };
        match found {
            Some(first) if first.id != this.id => return None,
            _ => found = Some(this),
        }
    }
    found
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

/// Configured addresses that are local resolvers, such as a router, in the
/// order given and without repeats. Asking them what they forward to sends
/// queries only to a resolver the machine already uses.
pub fn forwarder_targets(dataset: &Dataset, configured: &[IpAddr], limit: usize) -> Vec<IpAddr> {
    let mut targets: Vec<IpAddr> = Vec::new();
    for addr in configured.iter().map(|a| canonical_ip(*a)) {
        if targets.len() >= limit {
            break;
        }
        // 0.0.0.0 and :: are not a place to send anything.
        if is_local_address(addr)
            && !addr.is_unspecified()
            && dataset.operator_for_address(addr).is_none()
            && !targets.contains(&addr)
        {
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
        let mut probe = evidence
            .probes
            .iter()
            .find(|p| canonical_ip(p.address) == addr)
            .map(|p| p.result);
        let operator = dataset.operator_for_address(addr);
        let mut forwards_to = None;
        let finding = match operator {
            Some(op) => assess_operator(dataset, op, &evidence, probe),
            None if is_local_address(addr) => {
                let seen = evidence
                    .forwarders
                    .iter()
                    .find(|f| canonical_ip(f.address) == addr);
                probe = seen.map(|f| f.health).or(probe);
                let (finding, upstream) = assess_forwarder(dataset, &evidence, seen);
                forwards_to = upstream;
                finding
            }
            None => Finding::NotListed,
        };
        resolvers.push(ResolverAssessment {
            address: addr,
            operator: operator.map(|op| op.id.as_str()),
            operator_name: operator.map(|op| op.name.as_str()),
            forwards_to: forwards_to.map(|op| op.id.as_str()),
            forwards_to_name: forwards_to.map(|op| op.name.as_str()),
            probe,
            finding,
        });
    }

    let verdict = resolvers
        .iter()
        .map(|r| r.finding.verdict())
        .max_by(|a, b| worse(*a, *b))
        // No resolver list at all: nothing can be said.
        .unwrap_or(Verdict::Inconclusive);

    let single_operator = single_operator(&resolvers);
    Assessment {
        verdict,
        resolvers,
        single_operator,
    }
}

/// Orders verdicts so that the greater one is the one to report.
fn worse(a: Verdict, b: Verdict) -> std::cmp::Ordering {
    a.severity()
        .cmp(&b.severity())
        // Of two future dates, the earlier one matters.
        .then_with(|| days_left(b).cmp(&days_left(a)))
}

/// What a local resolver means for the verdict, and the operator behind it
/// if one was recognised.
fn assess_forwarder<'a>(
    dataset: &'a Dataset,
    evidence: &Evidence<'_>,
    seen: Option<&ForwarderObservation>,
) -> (Finding, Option<&'a Operator>) {
    let Some(seen) = seen else {
        return (Finding::Forwarder, None);
    };
    // It fails for an ordinary name: that is a fact about this network,
    // whatever sits behind it.
    if seen.health == ProbeResult::NotServing {
        return (Finding::ForwarderFailing, None);
    }
    match &seen.upstream {
        Upstream::Unknown => (Finding::Forwarder, None),
        Upstream::NotListed => (Finding::ForwarderUpstreamNotListed, None),
        Upstream::Operators(ids) => ids
            .iter()
            .filter_map(|id| dataset.operator(id))
            .map(|op| {
                // The local resolver's own health stands in for a probe of
                // the operator: it is what this machine actually gets.
                let finding = assess_operator(dataset, op, evidence, Some(seen.health));
                (finding, Some(op))
            })
            .max_by(|a, b| worse(a.0.verdict(), b.0.verdict()))
            .unwrap_or((Finding::Forwarder, None)),
    }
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
        // An operator that has left nowhere has nothing to report.
        _ if withdrawals().next().is_none() => Finding::NotListed,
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
                forwarders: &[],
            },
        );
        (
            assessment.verdict,
            assessment.resolvers.iter().map(|r| r.finding).collect(),
        )
    }

    const ROUTER: &str = "192.168.1.1";

    fn behind_router(
        country: Option<&str>,
        health: ProbeResult,
        upstream: Upstream,
    ) -> (Verdict, Finding, Option<String>) {
        let data = data();
        let forwarders = [ForwarderObservation {
            address: ip(ROUTER),
            health,
            upstream,
        }];
        let assessment = assess(
            &data,
            Evidence {
                today: d("2026-12-26"),
                country,
                configured: &[ip(ROUTER)],
                probes: &[],
                forwarders: &forwarders,
            },
        );
        let resolver = &assessment.resolvers[0];
        assert_eq!(resolver.probe, Some(health));
        (
            assessment.verdict,
            resolver.finding,
            resolver.forwards_to.map(str::to_owned),
        )
    }

    fn ops(ids: &[&str]) -> Upstream {
        Upstream::Operators(ids.iter().map(|id| (*id).to_owned()).collect())
    }

    #[test]
    fn a_router_that_forwards_to_a_leaver_is_judged_like_the_leaver() {
        let (verdict, finding, to) =
            behind_router(Some("BE"), ProbeResult::Serving, ops(&["leaver"]));
        assert_eq!(
            verdict,
            Verdict::AffectedFrom {
                date: d("2027-01-09"),
                days_left: 14
            }
        );
        assert!(matches!(finding, Finding::WithdrawalPending { .. }));
        assert_eq!(to.as_deref(), Some("leaver"));

        // Withdrawn here already, yet names still resolve through the router.
        let (verdict, finding, _) =
            behind_router(Some("FR"), ProbeResult::Serving, ops(&["leaver"]));
        assert_eq!(verdict, Verdict::AtRisk);
        assert!(matches!(finding, Finding::WithdrawnButServing { .. }));

        // A country the leaver still serves.
        let (verdict, finding, to) =
            behind_router(Some("NL"), ProbeResult::Serving, ops(&["leaver"]));
        assert_eq!(verdict, Verdict::NotAffected);
        assert_eq!(finding, Finding::ServingHere);
        assert_eq!(to.as_deref(), Some("leaver"));

        // No country: it works now, which is all that can be said.
        let (verdict, _, _) = behind_router(None, ProbeResult::Serving, ops(&["leaver"]));
        assert_eq!(verdict, Verdict::NotAffected);
    }

    #[test]
    fn of_two_upstreams_the_worse_one_decides() {
        let (verdict, _, to) = behind_router(
            Some("BE"),
            ProbeResult::Serving,
            ops(&["stayer", "leaver", "no-such-operator"]),
        );
        assert!(matches!(verdict, Verdict::AffectedFrom { .. }));
        assert_eq!(to.as_deref(), Some("leaver"));

        let (verdict, finding, to) =
            behind_router(Some("BE"), ProbeResult::Serving, ops(&["stayer"]));
        assert_eq!(verdict, Verdict::NotAffected);
        assert_eq!(finding, Finding::NotListed);
        assert_eq!(to.as_deref(), Some("stayer"));
    }

    #[test]
    fn a_router_with_an_unlisted_upstream_is_an_all_clear() {
        let (verdict, finding, to) =
            behind_router(Some("BE"), ProbeResult::Serving, Upstream::NotListed);
        assert_eq!(verdict, Verdict::NotAffected);
        assert_eq!(finding, Finding::ForwarderUpstreamNotListed);
        assert_eq!(to, None);
    }

    #[test]
    fn a_router_that_could_not_be_identified_stays_inconclusive() {
        for upstream in [Upstream::Unknown, ops(&[]), ops(&["no-such-operator"])] {
            for health in [ProbeResult::Serving, ProbeResult::NoAnswer] {
                let (verdict, finding, to) = behind_router(Some("BE"), health, upstream.clone());
                assert_eq!(verdict, Verdict::Inconclusive);
                assert_eq!(finding, Finding::Forwarder);
                assert_eq!(to, None);
            }
        }
    }

    #[test]
    fn a_failing_router_is_affected_now_whatever_is_behind_it() {
        for upstream in [Upstream::Unknown, Upstream::NotListed, ops(&["stayer"])] {
            let (verdict, finding, _) =
                behind_router(Some("NL"), ProbeResult::NotServing, upstream);
            assert_eq!(verdict, Verdict::AffectedNow);
            assert_eq!(finding, Finding::ForwarderFailing);
        }
    }

    #[test]
    fn addresses_that_are_not_a_destination_are_never_targets() {
        let data = data();
        let odd: Vec<IpAddr> = [
            "0.0.0.0",
            "::",
            "255.255.255.255",
            "224.0.0.251",
            "ff02::fb",
        ]
        .iter()
        .map(|s| ip(s))
        .collect();
        assert!(forwarder_targets(&data, &odd, 8).is_empty());
        assert!(probe_targets(&data, &odd, 8).is_empty());
        // They still show up in the assessment, and never as an all-clear
        // when they are local.
        let (verdict, findings) = run("2026-12-26", Some("BE"), &["0.0.0.0"], &[]);
        assert_eq!(verdict, Verdict::Inconclusive);
        assert_eq!(findings, [Finding::Forwarder]);
    }

    #[test]
    fn local_address_classes() {
        for local in [
            "127.0.0.1",
            "127.0.0.53",
            "10.2.0.1",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "169.254.1.1",
            "100.64.0.1",
            "100.127.255.255",
            "::1",
            "fe80::1",
            "febf::1",
            "fc00::1",
            "fdff::1",
            "::ffff:192.168.1.1",
            "::ffff:127.0.0.1",
        ] {
            assert!(is_local_address(ip(local)), "{local}");
        }
        for public in [
            "1.1.1.1",
            "100.63.255.255",
            "100.128.0.0",
            "172.15.255.255",
            "172.32.0.0",
            "169.253.0.1",
            "192.167.1.1",
            "2606:4700:4700::1111",
            "fec0::1",
            "::ffff:1.1.1.1",
        ] {
            assert!(!is_local_address(ip(public)), "{public}");
        }
    }

    #[test]
    fn a_discontinued_operator_behind_a_router_is_affected_now() {
        let (verdict, finding, to) =
            behind_router(Some("NL"), ProbeResult::Serving, ops(&["gone"]));
        assert_eq!(verdict, Verdict::AffectedNow);
        assert!(matches!(finding, Finding::Discontinued { .. }));
        assert_eq!(to.as_deref(), Some("gone"));
    }

    #[test]
    fn a_router_next_to_a_direct_resolver_does_not_hide_it() {
        let data = data();
        let forwarders = [ForwarderObservation {
            address: ip(ROUTER),
            health: ProbeResult::Serving,
            upstream: Upstream::NotListed,
        }];
        let configured = [ip(ROUTER), ip(LEAVER), ip("::ffff:192.168.1.1")];
        let assessment = assess(
            &data,
            Evidence {
                today: d("2026-12-26"),
                country: Some("FR"),
                configured: &configured,
                probes: &[],
                forwarders: &forwarders,
            },
        );
        // The mapped spelling of the router is the same resolver.
        assert_eq!(assessment.resolvers.len(), 2);
        assert_eq!(assessment.verdict, Verdict::AffectedNow);
        assert_eq!(
            assessment.resolvers[0].finding,
            Finding::ForwarderUpstreamNotListed
        );
    }

    #[test]
    fn an_observation_for_an_address_that_is_not_configured_is_ignored() {
        let data = data();
        let forwarders = [ForwarderObservation {
            address: ip("10.9.9.9"),
            health: ProbeResult::NotServing,
            upstream: Upstream::Unknown,
        }];
        let probes = [ProbeObservation {
            address: ip(LEAVER),
            result: ProbeResult::NotServing,
        }];
        let assessment = assess(
            &data,
            Evidence {
                today: d("2026-12-26"),
                country: Some("BE"),
                configured: &[ip("8.8.8.8")],
                probes: &probes,
                forwarders: &forwarders,
            },
        );
        assert_eq!(assessment.verdict, Verdict::NotAffected);
        assert_eq!(assessment.resolvers.len(), 1);
    }

    #[test]
    fn forwarder_targets_are_local_distinct_and_limited() {
        let data = data();
        let configured: Vec<IpAddr> = [
            "192.168.1.1",
            LEAVER,
            "192.168.1.1",
            "8.8.8.8",
            "::ffff:192.168.1.1",
            "fe80::1",
            "127.0.0.53",
        ]
        .iter()
        .map(|s| ip(s))
        .collect();
        assert_eq!(
            forwarder_targets(&data, &configured, 8),
            [ip("192.168.1.1"), ip("fe80::1"), ip("127.0.0.53")]
        );
        assert_eq!(
            forwarder_targets(&data, &configured, 1),
            [ip("192.168.1.1")]
        );
        assert!(forwarder_targets(&data, &configured, 0).is_empty());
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
                forwarders: &[],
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
