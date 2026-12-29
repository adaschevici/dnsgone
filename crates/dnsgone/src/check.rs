//! The `check` subcommand: is this machine set to use a resolver that has
//! been withdrawn?
//!
//! It reads the resolver list, optionally sends one DNS query to each
//! configured resolver that is known to have left a country, and hands
//! everything to the pure verdict logic in `dnsgone-core`.

use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr};

use anyhow::Result;
use dnsgone_core::verdict::{
    Assessment, Evidence, Finding, ProbeObservation, ResolverAssessment, Verdict, assess,
    probe_targets,
};
use dnsgone_core::{Dataset, Date, ProbeResult};
use serde::Serialize;

use crate::cli::CheckArgs;
use crate::probe::{self, DNS_PORT, Detail, PROBE_NAME, ProbeReport};
use crate::render::escape;
use crate::sysdns::{MAX_RESOLVERS, SystemResolvers};

const FORMAT_VERSION: u32 = 1;

/// Most resolvers probed in one run.
pub const MAX_PROBES: usize = 8;

/// The parts of `check` that touch the machine, so tests can replace them.
pub trait Environment {
    /// The system resolver list.
    fn system_resolvers(&self) -> Result<SystemResolvers>;
    /// Sends the probe query to one resolver.
    fn probe(&self, address: IpAddr) -> ProbeReport;
    /// Tells the user what is about to be sent, before it is sent.
    fn announce(&self, message: &str);
}

/// The real machine.
pub struct Host;

impl Environment for Host {
    fn system_resolvers(&self) -> Result<SystemResolvers> {
        crate::sysdns::read()
    }

    fn probe(&self, address: IpAddr) -> ProbeReport {
        probe::probe(SocketAddr::new(address, DNS_PORT))
    }

    fn announce(&self, message: &str) {
        // Best effort: a closed stderr must not stop the check.
        let _ = writeln!(io::stderr(), "dnsgone: {}", escape(message));
    }
}

/// Everything `check` prints, in a shape that is stable for `--json`.
#[derive(Debug, Serialize)]
pub struct CheckReport<'a> {
    /// Version of this JSON layout.
    pub format: u32,
    /// Day the dataset was last reviewed.
    pub dataset_updated: Date,
    /// Day the verdict was evaluated for.
    pub as_of: Date,
    /// Country the verdict is for, if one was given.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country: Option<&'a str>,
    /// Where the resolver list came from: a file, or `--resolver`.
    pub resolver_source: String,
    /// True when no query was sent.
    pub offline: bool,
    #[serde(flatten)]
    pub assessment: Assessment<'a>,
    /// One entry per query that was sent.
    pub probes: Vec<ProbeReport>,
}

/// Collects the evidence and builds the report.
pub fn run<'a>(
    dataset: &'a Dataset,
    today: Date,
    args: &'a CheckArgs,
    env: &dyn Environment,
) -> Result<CheckReport<'a>> {
    let system = if args.resolver.is_empty() {
        env.system_resolvers()?
    } else {
        SystemResolvers {
            addresses: args.resolver.iter().copied().take(MAX_RESOLVERS).collect(),
            source: "--resolver".to_owned(),
        }
    };

    let mut probes = Vec::new();
    if !args.offline {
        let targets = probe_targets(dataset, &system.addresses, MAX_PROBES);
        if !targets.is_empty() {
            let list: Vec<String> = targets.iter().map(ToString::to_string).collect();
            env.announce(&format!(
                "sending one DNS query for {PROBE_NAME} to: {}",
                list.join(", ")
            ));
        }
        for target in targets {
            probes.push(env.probe(target));
        }
    }

    let observations: Vec<ProbeObservation> = probes
        .iter()
        .map(|p| ProbeObservation {
            address: p.address,
            result: p.result,
        })
        .collect();
    let country = args.country.as_deref();
    let assessment = assess(
        dataset,
        Evidence {
            today,
            country,
            configured: &system.addresses,
            probes: &observations,
        },
    );

    Ok(CheckReport {
        format: FORMAT_VERSION,
        dataset_updated: dataset.updated,
        as_of: today,
        country,
        resolver_source: system.source,
        offline: args.offline,
        assessment,
        probes,
    })
}

fn days(count: i64) -> String {
    if count == 1 {
        "1 day".to_owned()
    } else {
        format!("{count} days")
    }
}

fn verdict_line(verdict: Verdict) -> String {
    match verdict {
        Verdict::AffectedNow => "AFFECTED NOW".to_owned(),
        Verdict::AffectedFrom { date, days_left } => {
            format!("AFFECTED FROM {date} (in {})", days(days_left))
        }
        Verdict::AtRisk => "AT RISK".to_owned(),
        Verdict::Inconclusive => "INCONCLUSIVE".to_owned(),
        Verdict::NotAffected => "NOT AFFECTED".to_owned(),
    }
}

fn probe_text(detail: &Detail) -> String {
    match detail {
        Detail::Answer(answer) => {
            let mut text = format!("{} over {}", answer.rcode, answer.transport);
            if answer.rcode != "NOERROR" && answer.rcode != "REFUSED" && answer.rcode != "SERVFAIL"
            {
                text.push_str(", which is not what a withdrawn resolver sends");
            }
            if !answer.extended_errors.is_empty() {
                let codes: Vec<String> = answer
                    .extended_errors
                    .iter()
                    .map(ToString::to_string)
                    .collect();
                text.push_str(&format!(", extended error {}", codes.join(", ")));
            }
            text
        }
        Detail::Timeout => "no answer within the time limit".to_owned(),
        Detail::NetworkError { message } => format!("network error: {message}"),
    }
}

fn finding_text(resolver: &ResolverAssessment<'_>, country: Option<&str>) -> String {
    let place = country.unwrap_or("this country");
    match resolver.finding {
        Finding::Discontinued { on } => format!("shut down everywhere on {on}"),
        Finding::DiscontinuationPending { on, days_left } => {
            format!("shuts down everywhere on {on}, in {}", days(days_left))
        }
        Finding::WithdrawnConfirmed { since } => {
            format!("withdrawn from {place} since {since}, and it does not serve this network")
        }
        Finding::WithdrawnUnconfirmed { since } => match resolver.probe {
            Some(_) => format!(
                "withdrawn from {place} since {since} according to the dataset; \
                 the probe got no answer"
            ),
            None => {
                format!("withdrawn from {place} since {since} according to the dataset; not probed")
            }
        },
        Finding::WithdrawnButServing { since } => format!(
            "withdrawn from {place} since {since}, yet it answered here. The operator may \
             place this network in another country. Do not rely on it"
        ),
        Finding::WithdrawalPending {
            effective,
            days_left,
        } => format!(
            "stops serving {place} on {effective}, in {}",
            days(days_left)
        ),
        Finding::RefusedHere if country.is_some() => format!(
            "it does not serve this network, although the dataset lists no withdrawal \
             from {place} today. The operator may place this network in a country it has left"
        ),
        Finding::RefusedHere => "it does not serve this network. The operator has left \
                                 some countries and appears to place this network in one \
                                 of them"
            .to_owned(),
        Finding::ServingHere => {
            "withdrawn from other countries; it answered normally here".to_owned()
        }
        Finding::CountryUnknown => match resolver.probe {
            Some(_) => "withdrawn from some countries, and the probe gave no usable answer. \
                        Pass --country to check yours"
                .to_owned(),
            None => "withdrawn from some countries. Pass --country to check yours, or run \
                     without --offline"
                .to_owned(),
        },
        Finding::Forwarder => "a local address, such as a router or a local stub. Which \
                               resolver it forwards to cannot be seen from this list"
            .to_owned(),
        Finding::NotListed => "not known to be withdrawn".to_owned(),
    }
}

fn advice(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::AffectedNow => {
            "Replace the affected resolver in your network settings or on your router. \
             `dnsgone list` shows which resolvers have left which country."
        }
        Verdict::AffectedFrom { .. } => {
            "Replace the resolver before that date. `dnsgone list` shows which resolvers \
             have left which country."
        }
        Verdict::AtRisk => {
            "It works today, but the operator has left this country. Plan to replace it."
        }
        Verdict::Inconclusive => {
            "No all-clear can be given from what is visible. Check the resolver set on \
             your router, or pass it with --resolver."
        }
        Verdict::NotAffected => "Nothing to change.",
    }
}

/// Writes the report for people.
pub fn write_human(out: &mut impl Write, report: &CheckReport<'_>) -> io::Result<()> {
    writeln!(out, "Verdict: {}", verdict_line(report.assessment.verdict))?;
    writeln!(out)?;

    let country = report.country;
    match country {
        Some(code) => writeln!(out, "Country: {} (from --country)", escape(code))?,
        None => writeln!(
            out,
            "Country: not given. Pass --country CC (for example BE) to apply the dataset \
             for your country."
        )?,
    }

    let resolvers = &report.assessment.resolvers;
    if resolvers.is_empty() {
        writeln!(
            out,
            "No resolver addresses found in {}.",
            escape(&report.resolver_source)
        )?;
    } else {
        writeln!(
            out,
            "Resolvers this machine is set to use (from {}):",
            escape(&report.resolver_source)
        )?;
    }
    for resolver in resolvers {
        match resolver.operator_name {
            Some(name) => writeln!(out, "  {}  {}", resolver.address, escape(name))?,
            None => writeln!(out, "  {}", resolver.address)?,
        }
        writeln!(out, "      {}", escape(&finding_text(resolver, country)))?;
        if let Some(probe) = report.probes.iter().find(|p| p.address == resolver.address) {
            let outcome = match probe.result {
                ProbeResult::Serving => "serving",
                ProbeResult::NotServing => "not serving",
                ProbeResult::NoAnswer => "no answer",
            };
            writeln!(
                out,
                "      probe: {outcome} ({})",
                escape(&probe_text(&probe.detail))
            )?;
        }
    }

    writeln!(out)?;
    writeln!(out, "{}", advice(report.assessment.verdict))?;
    if report.offline {
        writeln!(out, "No network was used (--offline).")?;
    }
    writeln!(
        out,
        "Not covered: resolvers set per interface or per VPN, and DNS settings inside a \
         browser."
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::Answer;
    use std::cell::RefCell;

    struct Fake {
        resolvers: Vec<&'static str>,
        answer: fn(IpAddr) -> (ProbeResult, Detail),
        probed: RefCell<Vec<IpAddr>>,
        announced: RefCell<Vec<String>>,
    }

    impl Fake {
        fn new(resolvers: &[&'static str], answer: fn(IpAddr) -> (ProbeResult, Detail)) -> Self {
            Fake {
                resolvers: resolvers.to_vec(),
                answer,
                probed: RefCell::new(Vec::new()),
                announced: RefCell::new(Vec::new()),
            }
        }
    }

    impl Environment for Fake {
        fn system_resolvers(&self) -> Result<SystemResolvers> {
            Ok(SystemResolvers {
                addresses: self.resolvers.iter().map(|s| s.parse().unwrap()).collect(),
                source: "/etc/resolv.conf".to_owned(),
            })
        }

        fn probe(&self, address: IpAddr) -> ProbeReport {
            self.probed.borrow_mut().push(address);
            let (result, detail) = (self.answer)(address);
            ProbeReport {
                address,
                result,
                detail,
            }
        }

        fn announce(&self, message: &str) {
            self.announced.borrow_mut().push(message.to_owned());
        }
    }

    fn refused(_: IpAddr) -> (ProbeResult, Detail) {
        (
            ProbeResult::NotServing,
            Detail::Answer(Answer {
                rcode: "REFUSED".to_owned(),
                answers: 0,
                extended_errors: vec![18],
                transport: "udp",
            }),
        )
    }

    fn serving(_: IpAddr) -> (ProbeResult, Detail) {
        (
            ProbeResult::Serving,
            Detail::Answer(Answer {
                rcode: "NOERROR".to_owned(),
                answers: 1,
                extended_errors: vec![],
                transport: "udp",
            }),
        )
    }

    fn silent(_: IpAddr) -> (ProbeResult, Detail) {
        (ProbeResult::NoAnswer, Detail::Timeout)
    }

    fn args(country: Option<&str>, offline: bool, resolver: &[&str]) -> CheckArgs {
        CheckArgs {
            country: country.map(str::to_owned),
            as_of: None,
            json: false,
            offline,
            resolver: resolver.iter().map(|s| s.parse().unwrap()).collect(),
        }
    }

    fn human(report: &CheckReport<'_>) -> String {
        let mut out = Vec::new();
        write_human(&mut out, report).unwrap();
        String::from_utf8(out).unwrap()
    }

    fn today() -> Date {
        "2026-12-26".parse().unwrap()
    }

    #[test]
    fn quad9_in_france_is_confirmed_by_the_probe() {
        let data = Dataset::embedded().unwrap();
        let env = Fake::new(&["9.9.9.9", "192.168.1.1", "8.8.8.8"], refused);
        let args = args(Some("FR"), false, &[]);
        let report = run(&data, today(), &args, &env).unwrap();
        assert_eq!(report.assessment.verdict, Verdict::AffectedNow);
        // Only the withdrawn resolver is probed, and it is announced first.
        assert_eq!(*env.probed.borrow(), ["9.9.9.9".parse::<IpAddr>().unwrap()]);
        assert_eq!(
            *env.announced.borrow(),
            ["sending one DNS query for example.com to: 9.9.9.9"]
        );
        let text = human(&report);
        assert!(text.starts_with("Verdict: AFFECTED NOW\n"), "{text}");
        assert!(text.contains("  9.9.9.9  Quad9\n"));
        assert!(
            text.contains("withdrawn from FR since 2026-11-24, and it does not serve this network")
        );
        assert!(text.contains("probe: not serving (REFUSED over udp, extended error 18)"));
        assert!(text.contains("  192.168.1.1\n      a local address"));
        assert!(text.contains("  8.8.8.8\n      not known to be withdrawn"));
    }

    #[test]
    fn cloudflare_in_belgium_before_the_date_counts_the_days() {
        let data = Dataset::embedded().unwrap();
        let env = Fake::new(&["1.1.1.1", "2606:4700:4700::1111"], serving);
        let args = args(Some("BE"), false, &[]);
        let report = run(&data, today(), &args, &env).unwrap();
        assert_eq!(
            report.assessment.verdict,
            Verdict::AffectedFrom {
                date: "2027-01-09".parse().unwrap(),
                days_left: 14
            }
        );
        assert_eq!(env.probed.borrow().len(), 2);
        let text = human(&report);
        assert!(text.starts_with("Verdict: AFFECTED FROM 2027-01-09 (in 14 days)\n"));
        assert!(text.contains("stops serving BE on 2027-01-09, in 14 days"));
    }

    #[test]
    fn offline_sends_nothing_and_says_so() {
        let data = Dataset::embedded().unwrap();
        let env = Fake::new(&["9.9.9.9"], refused);
        let args = args(Some("FR"), true, &[]);
        let report = run(&data, today(), &args, &env).unwrap();
        assert!(env.probed.borrow().is_empty());
        assert!(env.announced.borrow().is_empty());
        assert_eq!(report.assessment.verdict, Verdict::AffectedNow);
        let text = human(&report);
        assert!(text.contains("according to the dataset; not probed"));
        assert!(text.contains("No network was used (--offline)."));
    }

    #[test]
    fn nothing_to_probe_means_no_network_and_no_announcement() {
        let data = Dataset::embedded().unwrap();
        let env = Fake::new(&["8.8.8.8", "192.168.1.1", "194.242.2.2"], refused);
        let args = args(Some("BE"), false, &[]);
        let report = run(&data, today(), &args, &env).unwrap();
        // Mullvad is shut down: the dataset decides, no query is needed.
        assert!(env.probed.borrow().is_empty());
        assert!(env.announced.borrow().is_empty());
        assert_eq!(report.assessment.verdict, Verdict::AffectedNow);
        assert!(human(&report).contains("shut down everywhere on 2026-11-02"));
    }

    #[test]
    fn a_router_only_list_is_inconclusive() {
        let data = Dataset::embedded().unwrap();
        let env = Fake::new(&["192.168.1.1"], refused);
        let args = args(Some("BE"), false, &[]);
        let report = run(&data, today(), &args, &env).unwrap();
        assert_eq!(report.assessment.verdict, Verdict::Inconclusive);
        assert!(human(&report).starts_with("Verdict: INCONCLUSIVE\n"));
    }

    #[test]
    fn without_a_country_the_probe_decides() {
        let data = Dataset::embedded().unwrap();
        for (answer, verdict) in [
            (refused as fn(IpAddr) -> _, Verdict::AffectedNow),
            (serving, Verdict::NotAffected),
            (silent, Verdict::Inconclusive),
        ] {
            let env = Fake::new(&["208.67.222.222"], answer);
            let args = args(None, false, &[]);
            let report = run(&data, today(), &args, &env).unwrap();
            assert_eq!(report.assessment.verdict, verdict);
            assert!(human(&report).contains("Country: not given."));
        }
    }

    #[test]
    fn resolver_flag_replaces_the_system_list_and_is_capped() {
        let data = Dataset::embedded().unwrap();
        let env = Fake::new(&["9.9.9.9"], refused);
        let args = args(Some("FR"), true, &["8.8.8.8"]);
        let report = run(&data, today(), &args, &env).unwrap();
        assert_eq!(report.resolver_source, "--resolver");
        assert_eq!(report.assessment.verdict, Verdict::NotAffected);
        assert!(human(&report).ends_with(
            "Nothing to change.\nNo network was used (--offline).\nNot covered: resolvers \
             set per interface or per VPN, and DNS settings inside a browser.\n"
        ));
    }

    #[test]
    fn the_number_of_probes_is_capped() {
        let data = Dataset::embedded().unwrap();
        let all: Vec<&'static str> = vec![
            "1.1.1.1",
            "1.0.0.1",
            "1.1.1.2",
            "1.0.0.2",
            "1.1.1.3",
            "1.0.0.3",
            "9.9.9.9",
            "9.9.9.10",
            "9.9.9.11",
            "208.67.222.222",
            "208.67.220.220",
        ];
        let env = Fake::new(&all, serving);
        let args = args(Some("BE"), false, &[]);
        run(&data, today(), &args, &env).unwrap();
        assert_eq!(env.probed.borrow().len(), MAX_PROBES);
    }

    #[test]
    fn json_has_the_verdict_the_resolvers_and_the_probes() {
        let data = Dataset::embedded().unwrap();
        let env = Fake::new(&["9.9.9.9"], refused);
        let args = args(Some("FR"), false, &[]);
        let report = run(&data, today(), &args, &env).unwrap();
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["format"], 1);
        assert_eq!(json["country"], "FR");
        assert_eq!(json["offline"], false);
        assert_eq!(json["resolver_source"], "/etc/resolv.conf");
        assert_eq!(json["verdict"]["state"], "affected_now");
        assert_eq!(json["resolvers"][0]["address"], "9.9.9.9");
        assert_eq!(json["resolvers"][0]["operator"], "quad9");
        assert_eq!(json["resolvers"][0]["probe"], "not_serving");
        assert_eq!(
            json["resolvers"][0]["finding"]["kind"],
            "withdrawn_confirmed"
        );
        assert_eq!(json["probes"][0]["detail"]["kind"], "answer");
        assert_eq!(json["probes"][0]["detail"]["rcode"], "REFUSED");
        assert_eq!(json["probes"][0]["detail"]["extended_errors"][0], 18);
    }

    #[test]
    fn hostile_text_in_a_network_error_is_escaped() {
        let data = Dataset::embedded().unwrap();
        let env = Fake::new(&["9.9.9.9"], |_| {
            (
                ProbeResult::NoAnswer,
                Detail::NetworkError {
                    message: "boom \u{1b}[2J".to_owned(),
                },
            )
        });
        let args = args(Some("FR"), false, &[]);
        let report = run(&data, today(), &args, &env).unwrap();
        let text = human(&report);
        assert!(!text.contains('\u{1b}'));
        assert!(text.contains("network error: boom \\u{1b}[2J"));
    }
}
