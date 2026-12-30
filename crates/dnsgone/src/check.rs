//! The `check` subcommand: is this machine set to use a resolver that has
//! been withdrawn?
//!
//! It reads the resolver list, optionally sends one DNS query to each
//! configured resolver that is known to have left a country, asks a local
//! resolver what it forwards to, and hands everything to the pure verdict
//! logic in `dnsgone-core`.

use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use anyhow::Result;
use dnsgone_core::verdict::{
    Assessment, Evidence, Finding, ForwarderObservation, ProbeObservation, ResolverAssessment,
    Upstream, Verdict, assess, forwarder_targets, probe_targets,
};
use dnsgone_core::{Dataset, Date, ProbeResult};
use serde::Serialize;

use crate::cli::CheckArgs;
use crate::geo::{self, Detected};
use crate::probe::{self, DNS_PORT, Detail, PROBE_NAME, ProbeReport, TxtOutcome};
use crate::render::escape;
use crate::sysdns::{MAX_RESOLVERS, SystemResolvers};
use crate::upstream::{self, MAX_FORWARDERS, UpstreamReport};

const FORMAT_VERSION: u32 = 1;

/// Most resolvers probed in one run.
pub const MAX_PROBES: usize = 8;

/// The parts of `check` that touch the machine, so tests can replace them.
pub trait Environment {
    /// The system resolver list.
    fn system_resolvers(&self) -> Result<SystemResolvers>;
    /// Sends the probe query to one resolver.
    fn probe(&self, address: IpAddr) -> ProbeReport;
    /// Asks one resolver for the TXT records of a name.
    fn lookup_txt(&self, address: IpAddr, name: &str) -> TxtOutcome;
    /// Asks which country this machine's public address is in.
    fn detect_country(&self) -> Result<Detected, String>;
    /// Tells the user what is about to be sent, before it is sent.
    fn announce(&self, message: &str);
    /// True once the time allowed for the whole run has passed. From then
    /// on nothing more is sent.
    fn out_of_time(&self) -> bool;
}

/// The real machine.
pub struct Host {
    deadline: Instant,
}

impl Host {
    /// A host whose network steps all end within `limit` from now.
    pub fn with_time_limit(limit: Duration) -> Self {
        let now = Instant::now();
        Self {
            // A limit too large to add to the clock is no limit; the
            // command line caps it far below that.
            deadline: now.checked_add(limit).unwrap_or(now),
        }
    }
}

impl Environment for Host {
    fn system_resolvers(&self) -> Result<SystemResolvers> {
        crate::sysdns::read()
    }

    fn probe(&self, address: IpAddr) -> ProbeReport {
        probe::probe(SocketAddr::new(address, DNS_PORT), self.deadline)
    }

    fn lookup_txt(&self, address: IpAddr, name: &str) -> TxtOutcome {
        probe::lookup_txt(SocketAddr::new(address, DNS_PORT), name, self.deadline)
    }

    fn detect_country(&self) -> Result<Detected, String> {
        geo::detect(self.deadline)
    }

    fn announce(&self, message: &str) {
        // Best effort: a closed stderr must not stop the check.
        let _ = writeln!(io::stderr(), "dnsgone: {}", escape(message));
    }

    fn out_of_time(&self) -> bool {
        Instant::now() >= self.deadline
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
    /// Country the verdict is for, if one is known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    /// How the country is known.
    pub country_source: CountrySource,
    /// Where the resolver list came from: a file, or `--resolver`.
    pub resolver_source: String,
    /// True when no query was sent.
    pub offline: bool,
    #[serde(flatten)]
    pub assessment: Assessment<'a>,
    /// True when the time limit (`--timeout`) was reached before every
    /// question had been asked and answered. The verdict is then never an
    /// all-clear.
    pub timed_out: bool,
    /// The time limit of the run, in seconds.
    pub timeout_seconds: u64,
    /// One entry per resolver that was probed, or would have been had the
    /// time limit not been reached.
    pub probes: Vec<ProbeReport>,
    /// One entry per local resolver that was asked what it forwards to.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub forwarders: Vec<UpstreamReport>,
}

/// How the country in a report is known.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CountrySource {
    /// No country was given or asked for.
    None,
    /// Passed with `--country`.
    Flag,
    /// Detected with `--detect-country`.
    Detected {
        /// The endpoint that answered.
        endpoint: &'static str,
    },
    /// `--detect-country` was given and detection failed.
    Failed {
        /// What went wrong.
        reason: String,
    },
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

    let (country, country_source) = if let Some(code) = &args.country {
        (Some(code.clone()), CountrySource::Flag)
    } else if args.detect_country && !args.offline {
        env.announce(&format!(
            "asking Cloudflare for your country with one HTTPS request to {}",
            geo::ENDPOINTS.join(", then if needed ")
        ));
        match env.detect_country() {
            Ok(found) => (
                Some(found.country),
                CountrySource::Detected {
                    endpoint: found.endpoint,
                },
            ),
            Err(reason) => (None, CountrySource::Failed { reason }),
        }
    } else {
        (None, CountrySource::None)
    };

    let mut probes = Vec::new();
    let mut forwarders = Vec::new();
    let mut seen_forwarders = Vec::new();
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
            probes.push(if env.out_of_time() {
                probe::not_sent(target)
            } else {
                env.probe(target)
            });
        }

        let locals = forwarder_targets(dataset, &system.addresses, MAX_FORWARDERS);
        if !locals.is_empty() {
            let list: Vec<String> = locals.iter().map(ToString::to_string).collect();
            env.announce(&format!(
                "asking the local resolver {} what it forwards to, with one DNS query each \
                 for: {PROBE_NAME}, {}",
                list.join(", "),
                upstream::names(dataset).join(", ")
            ));
        }
        for local in locals {
            let health = if env.out_of_time() {
                probe::not_sent(local)
            } else {
                env.probe(local)
            };
            // A resolver that does not resolve an ordinary name is not
            // asked anything else.
            let found = (health.result == ProbeResult::Serving).then(|| {
                upstream::identify(dataset, local, &mut |name| env.lookup_txt(local, name))
            });
            seen_forwarders.push(ForwarderObservation {
                address: local,
                health: health.result,
                upstream: found
                    .as_ref()
                    .map_or(Upstream::Unknown, UpstreamReport::upstream),
            });
            probes.push(health);
            forwarders.extend(found);
        }
    }
    // Asked after the last network step. Every step ends at the deadline,
    // so being past it means something was skipped or cut short.
    let timed_out = !args.offline && env.out_of_time();

    let observations: Vec<ProbeObservation> = probes
        .iter()
        .map(|p| ProbeObservation {
            address: p.address,
            result: p.result,
        })
        .collect();
    let mut assessment = assess(
        dataset,
        Evidence {
            today,
            country: country.as_deref(),
            configured: &system.addresses,
            probes: &observations,
            forwarders: &seen_forwarders,
        },
    );

    // An all-clear needs every answer. Findings that were already made
    // stand: they rest on the dataset or on answers that did arrive.
    if timed_out && assessment.verdict == Verdict::NotAffected {
        assessment.verdict = Verdict::Inconclusive;
    }

    Ok(CheckReport {
        format: FORMAT_VERSION,
        dataset_updated: dataset.updated,
        as_of: today,
        country,
        country_source,
        resolver_source: system.source,
        offline: args.offline,
        assessment,
        timed_out,
        timeout_seconds: args.timeout,
        probes,
        forwarders,
    })
}

fn seconds(count: u64) -> String {
    if count == 1 {
        "1 second".to_owned()
    } else {
        format!("{count} seconds")
    }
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
        Detail::NotSent => "not asked, the run's time limit was reached".to_owned(),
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
        Finding::Forwarder => match resolver.probe {
            Some(ProbeResult::Serving) => "a local resolver, such as a router. It resolves \
                                           names, but which resolver it forwards to could \
                                           not be worked out"
                .to_owned(),
            Some(_) => "a local resolver, such as a router. It gave no usable answer, so \
                        which resolver it forwards to is not known"
                .to_owned(),
            None => "a local address, such as a router or a local stub. Which resolver it \
                     forwards to cannot be seen from this list"
                .to_owned(),
        },
        Finding::ForwarderFailing => "a local resolver, such as a router, and it fails to \
                                      resolve names right now. If it forwards to a resolver \
                                      that has left this country, that is the cause"
            .to_owned(),
        Finding::ForwarderUpstreamNotListed => "a local resolver, such as a router. The \
                                                resolver it forwards to is not known to be \
                                                withdrawn"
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
    if report.timed_out {
        writeln!(
            out,
            "Stopped at the time limit of {} (--timeout). Some questions were not asked or \
             not answered, so this is not a complete check.",
            seconds(report.timeout_seconds)
        )?;
        writeln!(out)?;
    }

    let country = report.country.as_deref();
    match (&report.country_source, country) {
        (CountrySource::Detected { endpoint }, Some(code)) => writeln!(
            out,
            "Country: {} (where Cloudflare places your public address, asked at {}; a VPN \
             changes this)",
            escape(code),
            escape(endpoint)
        )?,
        (_, Some(code)) => writeln!(out, "Country: {} (from --country)", escape(code))?,
        (CountrySource::Failed { reason }, None) => writeln!(
            out,
            "Country: could not be detected ({}). Pass --country CC (for example BE).",
            escape(reason)
        )?,
        (_, None) => writeln!(
            out,
            "Country: not given. Pass --country CC (for example BE) or --detect-country to \
             apply the dataset for your country."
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
        match (resolver.operator_name, resolver.forwards_to_name) {
            (Some(name), _) => writeln!(out, "  {}  {}", resolver.address, escape(name))?,
            (None, Some(name)) => writeln!(
                out,
                "  {}  local resolver, forwards to {}",
                resolver.address,
                escape(name)
            )?,
            (None, None) => writeln!(out, "  {}", resolver.address)?,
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
        if let Some(egress) = report
            .forwarders
            .iter()
            .find(|f| f.address == resolver.address)
            .and_then(|f| f.egress)
        {
            writeln!(out, "      its queries reach the internet from {egress}")?;
        }
    }

    writeln!(out)?;
    writeln!(out, "{}", advice(report.assessment.verdict))?;
    // A remark for setups that work today. When something is already
    // wrong, the advice above is what matters.
    if let Some(operator) = report.assessment.single_operator
        && report.assessment.verdict != Verdict::AffectedNow
    {
        writeln!(
            out,
            "Note: every resolver this machine uses is run by {}. If it stops serving your \
             country, name lookups here stop with it. A second resolver from another \
             operator avoids that.",
            escape(operator.name)
        )?;
    }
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
        txt: fn(&str) -> TxtOutcome,
        country: Result<&'static str, &'static str>,
        probed: RefCell<Vec<IpAddr>>,
        asked: RefCell<Vec<(IpAddr, String)>>,
        announced: RefCell<Vec<String>>,
        /// Network steps allowed before the fake clock runs out.
        budget: usize,
    }

    impl Fake {
        fn new(resolvers: &[&'static str], answer: fn(IpAddr) -> (ProbeResult, Detail)) -> Self {
            Fake {
                resolvers: resolvers.to_vec(),
                answer,
                txt: |_| TxtOutcome::Unusable,
                country: Err("not asked in this test"),
                probed: RefCell::new(Vec::new()),
                asked: RefCell::new(Vec::new()),
                announced: RefCell::new(Vec::new()),
                budget: usize::MAX,
            }
        }

        fn with_budget(mut self, budget: usize) -> Self {
            self.budget = budget;
            self
        }

        fn with_txt(mut self, txt: fn(&str) -> TxtOutcome) -> Self {
            self.txt = txt;
            self
        }

        fn with_country(mut self, country: Result<&'static str, &'static str>) -> Self {
            self.country = country;
            self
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

        fn lookup_txt(&self, address: IpAddr, name: &str) -> TxtOutcome {
            self.asked.borrow_mut().push((address, name.to_owned()));
            (self.txt)(name)
        }

        fn detect_country(&self) -> Result<Detected, String> {
            match self.country {
                Ok(country) => Ok(Detected {
                    country: country.to_owned(),
                    endpoint: geo::ENDPOINTS[0],
                }),
                Err(reason) => Err(reason.to_owned()),
            }
        }

        fn announce(&self, message: &str) {
            self.announced.borrow_mut().push(message.to_owned());
        }

        fn out_of_time(&self) -> bool {
            // Out of time once this many network steps have been made.
            self.probed.borrow().len() + self.asked.borrow().len() >= self.budget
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
            detect_country: false,
            as_of: None,
            json: false,
            offline,
            resolver: resolver.iter().map(|s| s.parse().unwrap()).collect(),
            timeout: crate::cli::DEFAULT_TIMEOUT_SECONDS,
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
        let env = Fake::new(&["9.9.9.9", "192.168.1.1", "8.8.8.8"], |address| {
            if address == ROUTER.parse::<IpAddr>().unwrap() {
                serving(address)
            } else {
                refused(address)
            }
        });
        let args = args(Some("FR"), false, &[]);
        let report = run(&data, today(), &args, &env).unwrap();
        assert_eq!(report.assessment.verdict, Verdict::AffectedNow);
        // The withdrawn resolver and the router are asked, the unlisted
        // public resolver is not, and each step is announced first.
        assert_eq!(
            *env.probed.borrow(),
            ["9.9.9.9", ROUTER].map(|a| a.parse::<IpAddr>().unwrap())
        );
        assert_eq!(
            *env.announced.borrow(),
            [
                "sending one DNS query for example.com to: 9.9.9.9",
                "asking the local resolver 192.168.1.1 what it forwards to, with one DNS \
                 query each for: example.com, whoami.ds.akahelp.net, proto.on.quad9.net, \
                 debug.opendns.com"
            ]
        );
        let text = human(&report);
        assert!(text.starts_with("Verdict: AFFECTED NOW\n"), "{text}");
        assert!(text.contains("  9.9.9.9  Quad9\n"));
        assert!(
            text.contains("withdrawn from FR since 2026-11-24, and it does not serve this network")
        );
        assert!(text.contains("probe: not serving (REFUSED over udp, extended error 18)"));
        assert!(text.contains(
            "  192.168.1.1\n      a local resolver, such as a router. It resolves names, but"
        ));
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
        let env = Fake::new(&["8.8.8.8", "194.242.2.2"], refused);
        let args = args(Some("BE"), false, &[]);
        let report = run(&data, today(), &args, &env).unwrap();
        // Mullvad is shut down: the dataset decides, no query is needed.
        assert!(env.probed.borrow().is_empty());
        assert!(env.announced.borrow().is_empty());
        assert_eq!(report.assessment.verdict, Verdict::AffectedNow);
        assert!(human(&report).contains("shut down everywhere on 2026-11-02"));
    }

    const ROUTER: &str = "192.168.1.1";

    fn txt(texts: &[&str]) -> TxtOutcome {
        TxtOutcome::Records(texts.iter().map(|t| (*t).to_owned()).collect())
    }

    fn via_cloudflare(name: &str) -> TxtOutcome {
        match name {
            upstream::WHOAMI_NAME => txt(&["ns 162.158.201.33"]),
            _ => TxtOutcome::Absent,
        }
    }

    fn via_the_isp(name: &str) -> TxtOutcome {
        match name {
            upstream::WHOAMI_NAME => txt(&["ns 195.130.130.5"]),
            _ => TxtOutcome::Absent,
        }
    }

    #[test]
    fn a_router_only_list_is_inconclusive_offline() {
        let data = Dataset::embedded().unwrap();
        let env = Fake::new(&[ROUTER], serving).with_txt(via_cloudflare);
        let args = args(Some("BE"), true, &[]);
        let report = run(&data, today(), &args, &env).unwrap();
        assert_eq!(report.assessment.verdict, Verdict::Inconclusive);
        assert!(env.probed.borrow().is_empty());
        assert!(env.asked.borrow().is_empty());
        assert!(env.announced.borrow().is_empty());
        let text = human(&report);
        assert!(text.starts_with("Verdict: INCONCLUSIVE\n"));
        assert!(text.contains("cannot be seen from this list"));
    }

    #[test]
    fn a_router_that_forwards_to_cloudflare_in_belgium_counts_the_days() {
        let data = Dataset::embedded().unwrap();
        let env = Fake::new(&[ROUTER], serving).with_txt(via_cloudflare);
        let args = args(Some("BE"), false, &[]);
        let report = run(&data, today(), &args, &env).unwrap();
        assert_eq!(
            report.assessment.verdict,
            Verdict::AffectedFrom {
                date: "2027-01-09".parse().unwrap(),
                days_left: 14
            }
        );
        // Every question went to the router and to nothing else.
        let router: IpAddr = ROUTER.parse().unwrap();
        assert_eq!(*env.probed.borrow(), [router]);
        let asked = env.asked.borrow();
        assert!(asked.iter().all(|(address, _)| *address == router));
        let names: Vec<&str> = asked.iter().map(|(_, name)| name.as_str()).collect();
        assert_eq!(names, upstream::names(&data));

        let text = human(&report);
        assert!(text.contains("  192.168.1.1  local resolver, forwards to Cloudflare 1.1.1.1\n"));
        assert!(text.contains("stops serving BE on 2027-01-09, in 14 days"));
        assert!(text.contains("probe: serving (NOERROR over udp)"));
        assert!(text.contains("its queries reach the internet from 162.158.201.33"));

        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["resolvers"][0]["forwards_to"], "cloudflare");
        assert_eq!(json["forwarders"][0]["address"], ROUTER);
        assert_eq!(json["forwarders"][0]["egress"], "162.158.201.33");
        assert_eq!(json["forwarders"][0]["operators"][0], "cloudflare");
        assert_eq!(json["forwarders"][0]["conclusive"], true);
        assert_eq!(
            json["forwarders"][0]["lookups"][0]["name"],
            upstream::WHOAMI_NAME
        );
        assert_eq!(json["forwarders"][0]["lookups"][0]["result"], "records");
        assert_eq!(json["forwarders"][0]["lookups"][1]["result"], "absent");
    }

    #[test]
    fn a_router_that_forwards_to_an_unlisted_resolver_is_an_all_clear() {
        let data = Dataset::embedded().unwrap();
        let env = Fake::new(&[ROUTER], serving).with_txt(via_the_isp);
        let args = args(Some("BE"), false, &[]);
        let report = run(&data, today(), &args, &env).unwrap();
        assert_eq!(report.assessment.verdict, Verdict::NotAffected);
        let text = human(&report);
        assert!(text.contains("The resolver it forwards to is not known to be withdrawn"));
        assert!(text.contains("its queries reach the internet from 195.130.130.5"));
    }

    #[test]
    fn a_run_within_its_time_limit_says_so() {
        let data = Dataset::embedded().unwrap();
        let env = Fake::new(&[ROUTER], serving).with_txt(via_the_isp);
        let args = args(Some("BE"), false, &[]);
        let report = run(&data, today(), &args, &env).unwrap();
        assert!(!report.timed_out);
        assert!(!human(&report).contains("time limit"));
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["timed_out"], false);
        assert_eq!(json["timeout_seconds"], 30);
    }

    #[test]
    fn out_of_time_before_the_first_probe_sends_nothing_and_is_inconclusive() {
        let data = Dataset::embedded().unwrap();
        let env = Fake::new(&["1.1.1.1", ROUTER], serving)
            .with_txt(via_the_isp)
            .with_budget(0);
        let args = args(None, false, &[]);
        let report = run(&data, today(), &args, &env).unwrap();
        assert!(report.timed_out);
        assert_eq!(report.assessment.verdict, Verdict::Inconclusive);
        assert!(env.probed.borrow().is_empty());
        assert!(env.asked.borrow().is_empty());
        assert_eq!(report.probes.len(), 2);
        assert!(report.probes.iter().all(|p| p.detail == Detail::NotSent));
        let text = human(&report);
        assert!(text.contains("Stopped at the time limit of 30 seconds (--timeout)."));
        assert!(text.contains("not asked, the run's time limit was reached"));
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["timed_out"], true);
        assert_eq!(json["probes"][0]["detail"]["kind"], "not_sent");
    }

    #[test]
    fn a_run_that_ends_at_the_time_limit_is_never_an_all_clear() {
        let data = Dataset::embedded().unwrap();
        // The same answers give an all-clear when there is time for them
        // (see a_router_that_forwards_to_an_unlisted_resolver_is_an_all_clear).
        let env = Fake::new(&[ROUTER], serving)
            .with_txt(via_the_isp)
            .with_budget(2);
        let args = args(Some("BE"), false, &[]);
        let report = run(&data, today(), &args, &env).unwrap();
        assert!(report.timed_out);
        assert_eq!(report.assessment.verdict, Verdict::Inconclusive);
    }

    #[test]
    fn a_finding_made_before_the_time_limit_stands() {
        let data = Dataset::embedded().unwrap();
        let env = Fake::new(&["9.9.9.9", ROUTER], refused).with_budget(1);
        let args = args(Some("FR"), false, &[]);
        let report = run(&data, today(), &args, &env).unwrap();
        assert!(report.timed_out);
        assert_eq!(report.assessment.verdict, Verdict::AffectedNow);
        let nine: IpAddr = "9.9.9.9".parse().unwrap();
        assert_eq!(*env.probed.borrow(), [nine]);
    }

    #[test]
    fn an_offline_run_has_no_time_limit_to_reach() {
        let data = Dataset::embedded().unwrap();
        let env = Fake::new(&["8.8.8.8"], serving).with_budget(0);
        let args = args(Some("BE"), true, &[]);
        let report = run(&data, today(), &args, &env).unwrap();
        assert!(!report.timed_out);
        assert_eq!(report.assessment.verdict, Verdict::NotAffected);
    }

    fn single(resolvers: &[&'static str], txt: fn(&str) -> TxtOutcome) -> Option<String> {
        let data = Dataset::embedded().unwrap();
        let env = Fake::new(resolvers, serving).with_txt(txt);
        let args = args(Some("CH"), false, &[]);
        let report = run(&data, today(), &args, &env).unwrap();
        report.assessment.single_operator.map(|op| op.id.to_owned())
    }

    #[test]
    fn resolvers_of_one_operator_get_a_remark_and_the_same_verdict() {
        let data = Dataset::embedded().unwrap();
        let env = Fake::new(&["1.1.1.1", "2606:4700:4700::1001"], serving);
        let args = args(Some("CH"), false, &[]);
        let report = run(&data, today(), &args, &env).unwrap();
        assert_eq!(report.assessment.verdict, Verdict::NotAffected);
        let text = human(&report);
        assert!(
            text.contains("Note: every resolver this machine uses is run by Cloudflare 1.1.1.1."),
            "{text}"
        );
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["single_operator"]["id"], "cloudflare");
        assert_eq!(json["verdict"]["state"], "not_affected");
    }

    #[test]
    fn the_remark_needs_every_resolver_to_be_the_same_known_operator() {
        // Two operators, or one resolver nobody here knows.
        assert_eq!(single(&["1.1.1.1", "9.9.9.9"], via_the_isp), None);
        assert_eq!(single(&["1.1.1.1", "8.8.8.8"], via_the_isp), None);
        assert_eq!(single(&["8.8.8.8"], via_the_isp), None);
        assert_eq!(single(&[], via_the_isp), None);
        // A router counts as the operator it forwards to, if that is known.
        assert_eq!(
            single(&[ROUTER], via_cloudflare),
            Some("cloudflare".to_owned())
        );
        assert_eq!(
            single(&[ROUTER, "1.0.0.1"], via_cloudflare),
            Some("cloudflare".to_owned())
        );
        assert_eq!(single(&[ROUTER, "9.9.9.9"], via_cloudflare), None);
        assert_eq!(single(&[ROUTER], via_the_isp), None);
        assert_eq!(single(&[ROUTER], |_| TxtOutcome::Unusable), None);
    }

    #[test]
    fn the_remark_is_left_out_of_the_text_when_something_is_already_wrong() {
        let data = Dataset::embedded().unwrap();
        let env = Fake::new(&["9.9.9.9"], refused);
        let args = args(Some("FR"), false, &[]);
        let report = run(&data, today(), &args, &env).unwrap();
        assert_eq!(report.assessment.verdict, Verdict::AffectedNow);
        assert!(report.assessment.single_operator.is_some());
        assert!(!human(&report).contains("Note:"));
    }

    #[test]
    fn a_router_that_cannot_be_identified_stays_inconclusive() {
        let data = Dataset::embedded().unwrap();
        // Fake::new answers every TXT question with "unusable".
        let env = Fake::new(&[ROUTER], serving);
        let args = args(Some("BE"), false, &[]);
        let report = run(&data, today(), &args, &env).unwrap();
        assert_eq!(report.assessment.verdict, Verdict::Inconclusive);
        assert!(human(&report).contains("could not be worked out"));
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["forwarders"][0]["conclusive"], false);
    }

    #[test]
    fn a_failing_or_silent_router_is_asked_nothing_more() {
        let data = Dataset::embedded().unwrap();
        for (answer, verdict, phrase) in [
            (
                refused as fn(IpAddr) -> _,
                Verdict::AffectedNow,
                "it fails to resolve names right now",
            ),
            (silent, Verdict::Inconclusive, "It gave no usable answer"),
        ] {
            let env = Fake::new(&[ROUTER], answer).with_txt(via_cloudflare);
            let args = args(Some("BE"), false, &[]);
            let report = run(&data, today(), &args, &env).unwrap();
            assert_eq!(report.assessment.verdict, verdict);
            assert!(env.asked.borrow().is_empty());
            assert!(report.forwarders.is_empty());
            assert!(human(&report).contains(phrase), "{}", human(&report));
        }
    }

    #[test]
    fn the_number_of_local_resolvers_asked_is_capped() {
        let data = Dataset::embedded().unwrap();
        let env = Fake::new(
            &["192.168.1.1", "192.168.1.2", "10.0.0.1", "fe80::1"],
            serving,
        )
        .with_txt(via_the_isp);
        let args = args(Some("BE"), false, &[]);
        let report = run(&data, today(), &args, &env).unwrap();
        assert_eq!(env.probed.borrow().len(), MAX_FORWARDERS);
        assert_eq!(report.forwarders.len(), MAX_FORWARDERS);
        // The ones that were not asked keep the verdict from being an
        // all-clear.
        assert_eq!(report.assessment.verdict, Verdict::Inconclusive);
    }

    #[test]
    fn addresses_that_are_not_a_destination_get_no_query() {
        let data = Dataset::embedded().unwrap();
        let env = Fake::new(&["9.9.9.9"], serving).with_txt(via_the_isp);
        let args = args(
            Some("BE"),
            false,
            &[
                "0.0.0.0",
                "::",
                "255.255.255.255",
                "224.0.0.251",
                "ff02::fb",
            ],
        );
        let report = run(&data, today(), &args, &env).unwrap();
        assert!(env.probed.borrow().is_empty());
        assert!(env.asked.borrow().is_empty());
        assert!(env.announced.borrow().is_empty());
        // The unspecified addresses keep it from being an all-clear.
        assert_eq!(report.assessment.verdict, Verdict::Inconclusive);
    }

    #[test]
    fn a_router_and_a_withdrawn_resolver_are_both_asked_and_the_worse_wins() {
        let data = Dataset::embedded().unwrap();
        let env = Fake::new(&[ROUTER, "1.1.1.1", ROUTER], serving).with_txt(via_the_isp);
        let args = args(Some("BE"), false, &[]);
        let report = run(&data, today(), &args, &env).unwrap();
        assert!(matches!(
            report.assessment.verdict,
            Verdict::AffectedFrom { .. }
        ));
        assert_eq!(env.probed.borrow().len(), 2);
        assert_eq!(report.probes.len(), 2);
        assert_eq!(report.forwarders.len(), 1);
        assert_eq!(report.assessment.resolvers.len(), 2);
    }

    #[test]
    fn json_never_carries_raw_control_characters() {
        let data = Dataset::embedded().unwrap();
        let env = Fake::new(&["9.9.9.9"], |_| {
            (
                ProbeResult::NoAnswer,
                Detail::NetworkError {
                    message: "boom \u{1b}[2J\u{7}\n\u{0}".to_owned(),
                },
            )
        })
        .with_country(Err("no \u{1b}]0;title\u{7} route"));
        let args = detecting();
        let report = run(&data, today(), &args, &env).unwrap();
        let json = serde_json::to_string_pretty(&report).unwrap();
        assert!(!json.chars().any(|c| c.is_control() && c != '\n'), "{json}");
        assert!(json.contains("\\u001b"));
    }

    fn detecting() -> CheckArgs {
        CheckArgs {
            detect_country: true,
            ..args(None, false, &[])
        }
    }

    #[test]
    fn a_detected_country_is_used_and_its_origin_is_shown() {
        let data = Dataset::embedded().unwrap();
        let env = Fake::new(&["1.1.1.1"], serving).with_country(Ok("BE"));
        let args = detecting();
        let report = run(&data, today(), &args, &env).unwrap();
        assert!(matches!(
            report.assessment.verdict,
            Verdict::AffectedFrom { .. }
        ));
        assert_eq!(
            env.announced.borrow()[0],
            "asking Cloudflare for your country with one HTTPS request to \
             https://1.1.1.1/cdn-cgi/trace, then if needed \
             https://www.cloudflare.com/cdn-cgi/trace"
        );
        let text = human(&report);
        assert!(text.contains(
            "Country: BE (where Cloudflare places your public address, asked at \
             https://1.1.1.1/cdn-cgi/trace; a VPN changes this)"
        ));
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["country"], "BE");
        assert_eq!(json["country_source"]["kind"], "detected");
        assert_eq!(
            json["country_source"]["endpoint"],
            "https://1.1.1.1/cdn-cgi/trace"
        );
    }

    #[test]
    fn failed_detection_leaves_the_country_unknown_and_says_why() {
        let data = Dataset::embedded().unwrap();
        let env = Fake::new(&["1.1.1.1"], silent).with_country(Err("timed out \u{1b}[2J"));
        let args = detecting();
        let report = run(&data, today(), &args, &env).unwrap();
        assert_eq!(report.country, None);
        assert_eq!(report.assessment.verdict, Verdict::Inconclusive);
        let text = human(&report);
        assert!(text.contains("Country: could not be detected (timed out \\u{1b}[2J)."));
        assert!(!text.contains('\u{1b}'));
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["country_source"]["kind"], "failed");
        assert!(json.get("country").is_none());
    }

    #[test]
    fn detection_is_never_run_unless_asked_for() {
        let data = Dataset::embedded().unwrap();
        // The fake would report FR; nothing may ask it.
        for args in [
            args(None, false, &[]),
            args(Some("BE"), false, &[]),
            CheckArgs {
                detect_country: true,
                ..args(None, true, &[])
            },
        ] {
            let env = Fake::new(&["8.8.8.8"], serving).with_country(Ok("FR"));
            let report = run(&data, today(), &args, &env).unwrap();
            assert_ne!(report.country.as_deref(), Some("FR"));
            assert!(env.announced.borrow().is_empty());
        }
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
        assert_eq!(json["country_source"]["kind"], "flag");
        assert!(json.get("forwarders").is_none());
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
