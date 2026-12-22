//! The withdrawal dataset: which public resolvers stopped serving which
//! countries, and from when.
//!
//! The dataset ships inside the binary. It is still parsed and validated as
//! if it were untrusted, so a bad edit fails a test instead of producing a
//! wrong verdict.

use std::collections::HashSet;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::date::Date;

/// The dataset compiled into this crate.
pub const EMBEDDED_TOML: &str = include_str!("../data/resolvers.toml");

/// The only schema version this code understands.
pub const SCHEMA_VERSION: u32 = 1;

const MAX_INPUT_BYTES: usize = 1024 * 1024;
const MAX_OPERATORS: usize = 256;
const MAX_WITHDRAWALS: usize = 4096;
const MAX_ITEMS_PER_OPERATOR: usize = 256;
const MAX_SOURCES: usize = 16;
const MAX_TEXT_BYTES: usize = 1024;

/// Archives whose snapshots are accepted in [`Source::archived`].
const ARCHIVE_PREFIXES: [&str; 2] = ["https://web.archive.org/web/", "https://archive.ph/"];
const MAX_HOSTNAME_BYTES: usize = 253;
const MAX_LABEL_BYTES: usize = 63;

/// Why a dataset was rejected.
#[derive(Debug, thiserror::Error)]
pub enum DatasetError {
    /// The input is larger than the parser accepts.
    #[error("dataset is larger than {MAX_INPUT_BYTES} bytes")]
    TooLarge,
    /// The text is not valid TOML or does not match the expected shape.
    #[error("dataset is not valid: {0}")]
    Parse(#[from] toml::de::Error),
    /// The schema number is not one this build understands.
    #[error("dataset schema {found} is not supported (expected {SCHEMA_VERSION})")]
    Schema {
        /// The schema number found in the file.
        found: u32,
    },
    /// A value breaks a rule; the message names it.
    #[error("dataset is inconsistent: {0}")]
    Invalid(String),
}

/// Whether an operator still runs its public resolver anywhere.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OperatorStatus {
    /// The service exists; it may be withdrawn from some countries.
    Active,
    /// The service has closed everywhere.
    Discontinued,
}

/// The published state of a withdrawal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WithdrawalStatus {
    /// A cut-off date has been published.
    Announced,
    /// The operator confirms it no longer serves the country.
    Active,
    /// Service came back. Kept for history.
    Reversed,
}

/// Who published a source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SourceKind {
    /// The resolver operator itself: blog, support article, status page.
    Operator,
    /// A court document or an official register.
    Court,
    /// News reporting.
    Press,
    /// A published measurement of the resolver's behaviour.
    Measurement,
}

/// Evidence for an entry.
///
/// Pages move and disappear, so a source records when it was read and can
/// carry a snapshot from a web archive that outlives the original.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    /// The original page.
    pub url: String,
    /// Who published it.
    pub kind: SourceKind,
    /// Day the page was read and found to support the entry.
    pub retrieved: Date,
    /// Snapshot of the page at a web archive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archived: Option<String>,
}

/// What a withdrawal means on a given day.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Phase {
    /// The cut-off is in the future.
    Pending {
        /// Days left, at least 1.
        days_left: i64,
    },
    /// The resolver does not serve the country on this day.
    InEffect,
    /// Service was restored.
    Reversed,
}

/// A public resolver service and the names it is known by.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Operator {
    /// Stable identifier, lower-case ASCII.
    pub id: String,
    /// Name shown to people.
    pub name: String,
    /// Whether the service still exists.
    pub status: OperatorStatus,
    /// Last day of service, for discontinued operators.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discontinued_on: Option<Date>,
    /// Resolver addresses, as used in resolver settings.
    #[serde(default)]
    pub addresses: Vec<IpAddr>,
    /// Hostnames used for DoH and DoT, lower case, no trailing dot.
    #[serde(default)]
    pub hostnames: Vec<String>,
    /// Free text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Where the status is documented. Required for discontinued operators.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<Source>,
}

/// One operator leaving one country.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Withdrawal {
    /// The [`Operator::id`] this applies to.
    pub operator: String,
    /// ISO 3166-1 alpha-2 country code, upper case.
    pub country: String,
    /// First day on which clients in the country get no answers.
    pub effective: Date,
    /// Published state.
    pub status: WithdrawalStatus,
    /// Free text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Public evidence for the withdrawal. At least one is required.
    pub sources: Vec<Source>,
}

impl Withdrawal {
    /// What this withdrawal means on `today`.
    pub fn phase(&self, today: Date) -> Phase {
        if self.status == WithdrawalStatus::Reversed {
            return Phase::Reversed;
        }
        let days_left = today.days_until(self.effective);
        if days_left > 0 {
            Phase::Pending { days_left }
        } else {
            Phase::InEffect
        }
    }
}

/// The whole dataset, validated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Dataset {
    /// Schema number of the source file.
    pub schema: u32,
    /// Day the data was last reviewed.
    pub updated: Date,
    /// Known operators, in file order.
    pub operators: Vec<Operator>,
    /// Known withdrawals, sorted by effective date, newest first.
    pub withdrawals: Vec<Withdrawal>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDataset {
    schema: u32,
    updated: Date,
    #[serde(default, rename = "operator")]
    operators: Vec<Operator>,
    #[serde(default, rename = "withdrawal")]
    withdrawals: Vec<Withdrawal>,
}

impl Dataset {
    /// The dataset compiled into this crate.
    pub fn embedded() -> Result<Self, DatasetError> {
        Self::from_toml(EMBEDDED_TOML)
    }

    /// Parses and validates a dataset.
    pub fn from_toml(text: &str) -> Result<Self, DatasetError> {
        if text.len() > MAX_INPUT_BYTES {
            return Err(DatasetError::TooLarge);
        }
        let raw: RawDataset = toml::from_str(text)?;
        if raw.schema != SCHEMA_VERSION {
            return Err(DatasetError::Schema { found: raw.schema });
        }
        if raw.operators.len() > MAX_OPERATORS || raw.withdrawals.len() > MAX_WITHDRAWALS {
            return Err(invalid("too many entries"));
        }

        let mut ids = HashSet::new();
        let mut addresses = HashSet::new();
        let mut hostnames = HashSet::new();
        for op in &raw.operators {
            validate_operator(op)?;
            if !ids.insert(op.id.as_str()) {
                return Err(invalid(format!("operator id {:?} appears twice", op.id)));
            }
            for addr in &op.addresses {
                if !addresses.insert(*addr) {
                    return Err(invalid(format!("address {addr} appears twice")));
                }
            }
            for host in &op.hostnames {
                if !hostnames.insert(host.as_str()) {
                    return Err(invalid(format!("hostname {host:?} appears twice")));
                }
            }
        }

        let mut seen = HashSet::new();
        for w in &raw.withdrawals {
            validate_withdrawal(w)?;
            if !ids.contains(w.operator.as_str()) {
                return Err(invalid(format!(
                    "withdrawal names unknown operator {:?}",
                    w.operator
                )));
            }
            if !seen.insert((w.operator.as_str(), w.country.as_str(), w.effective)) {
                return Err(invalid(format!(
                    "withdrawal {} {} {} appears twice",
                    w.operator, w.country, w.effective
                )));
            }
        }

        let mut withdrawals = raw.withdrawals;
        withdrawals.sort_by(|a, b| {
            b.effective
                .cmp(&a.effective)
                .then_with(|| a.country.cmp(&b.country))
                .then_with(|| a.operator.cmp(&b.operator))
        });

        Ok(Self {
            schema: raw.schema,
            updated: raw.updated,
            operators: raw.operators,
            withdrawals,
        })
    }

    /// Looks up an operator by id.
    pub fn operator(&self, id: &str) -> Option<&Operator> {
        self.operators.iter().find(|op| op.id == id)
    }

    /// The operator that owns a resolver address, if any.
    pub fn operator_for_address(&self, addr: IpAddr) -> Option<&Operator> {
        let addr = canonical_ip(addr);
        self.operators
            .iter()
            .find(|op| op.addresses.iter().any(|a| canonical_ip(*a) == addr))
    }

    /// Withdrawals for one country. `country` is matched ignoring ASCII case.
    pub fn withdrawals_for<'a>(&'a self, country: &'a str) -> impl Iterator<Item = &'a Withdrawal> {
        self.withdrawals
            .iter()
            .filter(move |w| w.country.eq_ignore_ascii_case(country))
    }
}

/// Maps IPv4-mapped IPv6 addresses (`::ffff:1.1.1.1`) to plain IPv4, so the
/// two spellings of one resolver compare equal.
pub fn canonical_ip(addr: IpAddr) -> IpAddr {
    match addr {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(addr, IpAddr::V4),
        IpAddr::V4(_) => addr,
    }
}

/// Whether `code` has the shape of an ISO 3166-1 alpha-2 code in upper case.
/// This checks the shape only, not that the country exists.
pub fn is_country_code(code: &str) -> bool {
    code.len() == 2 && code.bytes().all(|b| b.is_ascii_uppercase())
}

fn invalid(message: impl Into<String>) -> DatasetError {
    DatasetError::Invalid(message.into())
}

fn validate_text(field: &str, value: &str) -> Result<(), DatasetError> {
    if value.is_empty() || value.len() > MAX_TEXT_BYTES {
        return Err(invalid(format!("{field} is empty or too long")));
    }
    if value.chars().any(char::is_control) {
        return Err(invalid(format!("{field} contains control characters")));
    }
    Ok(())
}

fn validate_url(value: &str) -> Result<(), DatasetError> {
    validate_text("source url", value)?;
    if !value.starts_with("https://") || value.contains(char::is_whitespace) {
        return Err(invalid(format!("source {value:?} is not an https URL")));
    }
    Ok(())
}

fn validate_sources(owner: &str, sources: &[Source]) -> Result<(), DatasetError> {
    if sources.len() > MAX_SOURCES {
        return Err(invalid(format!("{owner} has too many sources")));
    }
    let mut seen = HashSet::new();
    for source in sources {
        validate_url(&source.url)?;
        if !seen.insert(source.url.as_str()) {
            return Err(invalid(format!(
                "{owner} lists source {:?} twice",
                source.url
            )));
        }
        if let Some(archived) = &source.archived {
            validate_url(archived)?;
            if !ARCHIVE_PREFIXES.iter().any(|p| archived.starts_with(p)) {
                return Err(invalid(format!(
                    "archived link {archived:?} is not from a known web archive"
                )));
            }
        }
    }
    Ok(())
}

fn validate_hostname(host: &str) -> Result<(), DatasetError> {
    let label_ok = |label: &str| {
        !label.is_empty()
            && label.len() <= MAX_LABEL_BYTES
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    if host.is_empty() || host.len() > MAX_HOSTNAME_BYTES || !host.split('.').all(label_ok) {
        return Err(invalid(format!(
            "hostname {host:?} must be lower-case ASCII labels without a trailing dot"
        )));
    }
    if !host.contains('.') {
        return Err(invalid(format!("hostname {host:?} has a single label")));
    }
    Ok(())
}

fn validate_operator(op: &Operator) -> Result<(), DatasetError> {
    let id_ok = !op.id.is_empty()
        && op.id.len() <= 32
        && op
            .id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if !id_ok {
        return Err(invalid(format!("operator id {:?} is not valid", op.id)));
    }
    validate_text("operator name", &op.name)?;
    if op.addresses.len() > MAX_ITEMS_PER_OPERATOR || op.hostnames.len() > MAX_ITEMS_PER_OPERATOR {
        return Err(invalid(format!("operator {} has too many entries", op.id)));
    }
    if op.addresses.is_empty() && op.hostnames.is_empty() {
        return Err(invalid(format!(
            "operator {} has no addresses or hostnames",
            op.id
        )));
    }
    for addr in &op.addresses {
        if addr.is_unspecified() || addr.is_loopback() || addr.is_multicast() {
            return Err(invalid(format!("address {addr} is not a resolver address")));
        }
    }
    for host in &op.hostnames {
        validate_hostname(host)?;
    }
    if let Some(note) = &op.note {
        validate_text("note", note)?;
    }
    validate_sources(&op.id, &op.sources)?;
    match (op.status, op.discontinued_on) {
        (OperatorStatus::Discontinued, None) => Err(invalid(format!(
            "operator {} is discontinued but has no discontinued_on",
            op.id
        ))),
        (OperatorStatus::Active, Some(_)) => Err(invalid(format!(
            "operator {} is active but has discontinued_on",
            op.id
        ))),
        (OperatorStatus::Discontinued, Some(_)) if op.sources.is_empty() => Err(invalid(format!(
            "operator {} is discontinued but has no source",
            op.id
        ))),
        _ => Ok(()),
    }
}

fn validate_withdrawal(w: &Withdrawal) -> Result<(), DatasetError> {
    if !is_country_code(&w.country) {
        return Err(invalid(format!(
            "country {:?} is not a two-letter upper-case code",
            w.country
        )));
    }
    if let Some(note) = &w.note {
        validate_text("note", note)?;
    }
    if w.sources.is_empty() {
        return Err(invalid(format!(
            "withdrawal {} {} has no source",
            w.operator, w.country
        )));
    }
    validate_sources("withdrawal", &w.sources)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn d(s: &str) -> Date {
        s.parse().unwrap()
    }

    const MINIMAL: &str = r#"
schema = 1
updated = "2026-12-17"

[[operator]]
id = "example"
name = "Example DNS"
status = "active"
addresses = ["192.0.2.53", "2001:db8::53"]
hostnames = ["dns.example.net"]

[[withdrawal]]
operator = "example"
country = "BE"
effective = "2027-01-02"
status = "announced"
sources = [
    { url = "https://example.net/notice", kind = "operator", retrieved = "2026-12-17" },
]
"#;

    fn with(extra: &str) -> Result<Dataset, DatasetError> {
        Dataset::from_toml(&format!("{MINIMAL}\n{extra}"))
    }

    fn message(result: Result<Dataset, DatasetError>) -> String {
        result.unwrap_err().to_string()
    }

    #[test]
    fn embedded_dataset_is_valid() {
        let data = Dataset::embedded().unwrap();
        assert_eq!(data.schema, SCHEMA_VERSION);
        assert!(data.operator("cloudflare").is_some());
        // Every withdrawal has a source and points at a known operator;
        // from_toml enforces both, this guards the entry most people look for.
        let cf_be = data
            .withdrawals_for("BE")
            .find(|w| w.operator == "cloudflare")
            .unwrap();
        assert_eq!(cf_be.effective, d("2027-01-09"));
    }

    /// Editorial rule for the shipped data: an entry stands on the operator's
    /// own notice, or on at least two independent reports.
    #[test]
    fn embedded_entries_are_well_sourced() {
        let data = Dataset::embedded().unwrap();
        let strong = |sources: &[Source]| {
            sources.len() >= 2
                || sources
                    .iter()
                    .any(|s| matches!(s.kind, SourceKind::Operator | SourceKind::Court))
        };
        for w in &data.withdrawals {
            assert!(strong(&w.sources), "{} {}", w.operator, w.country);
            for s in &w.sources {
                assert!(s.retrieved <= data.updated, "{}", s.url);
                assert!(s.archived.is_some(), "no archive snapshot: {}", s.url);
            }
        }
        for op in &data.operators {
            if op.status == OperatorStatus::Discontinued {
                assert!(strong(&op.sources), "{}", op.id);
                for s in &op.sources {
                    assert!(s.archived.is_some(), "no archive snapshot: {}", s.url);
                }
            }
        }
    }

    #[test]
    fn sources_are_validated() {
        let ok = MINIMAL.replace(
            "retrieved = \"2026-12-17\" }",
            "retrieved = \"2026-12-17\", archived = \"https://web.archive.org/web/20261217000000/https://example.net/notice\" }",
        );
        assert_ne!(ok, MINIMAL);
        let data = Dataset::from_toml(&ok).unwrap();
        assert!(data.withdrawals[0].sources[0].archived.is_some());

        let bad_archive = ok.replace("https://web.archive.org/web/", "https://evil.example/web/");
        assert!(message(Dataset::from_toml(&bad_archive)).contains("known web archive"));

        let none = MINIMAL.replace(
            "    { url = \"https://example.net/notice\", kind = \"operator\", retrieved = \"2026-12-17\" },\n",
            "",
        );
        assert_ne!(none, MINIMAL);
        assert!(message(Dataset::from_toml(&none)).contains("has no source"));

        let twice = MINIMAL.replace(
            "sources = [\n",
            "sources = [\n    { url = \"https://example.net/notice\", kind = \"press\", retrieved = \"2026-12-17\" },\n",
        );
        assert_ne!(twice, MINIMAL);
        assert!(message(Dataset::from_toml(&twice)).contains("twice"));
    }

    #[test]
    fn embedded_dataset_knows_the_famous_addresses() {
        let data = Dataset::embedded().unwrap();
        for (addr, id) in [
            ("1.1.1.1", "cloudflare"),
            ("1.0.0.1", "cloudflare"),
            ("2606:4700:4700:0:0:0:0:1111", "cloudflare"),
            ("::ffff:1.1.1.1", "cloudflare"),
            ("9.9.9.9", "quad9"),
            ("208.67.222.222", "opendns"),
        ] {
            let op = data.operator_for_address(addr.parse().unwrap());
            assert_eq!(op.map(|o| o.id.as_str()), Some(id), "{addr}");
        }
        for addr in ["1.1.1.10", "11.1.1.1", "8.8.8.8", "192.168.1.1"] {
            assert!(
                data.operator_for_address(addr.parse().unwrap()).is_none(),
                "{addr}"
            );
        }
    }

    #[test]
    fn phase_depends_on_the_day() {
        let data = Dataset::from_toml(MINIMAL).unwrap();
        let w = &data.withdrawals[0];
        assert_eq!(w.phase(d("2026-12-17")), Phase::Pending { days_left: 16 });
        assert_eq!(w.phase(d("2027-01-01")), Phase::Pending { days_left: 1 });
        assert_eq!(w.phase(d("2027-01-02")), Phase::InEffect);
        assert_eq!(w.phase(d("2030-06-01")), Phase::InEffect);
    }

    #[test]
    fn reversed_withdrawals_are_never_in_effect() {
        let text = MINIMAL.replace("\"announced\"", "\"reversed\"");
        let data = Dataset::from_toml(&text).unwrap();
        assert_eq!(data.withdrawals[0].phase(d("2028-01-01")), Phase::Reversed);
    }

    #[test]
    fn withdrawals_are_sorted_newest_first_and_filtered_by_country() {
        let data = with(
            r#"
[[withdrawal]]
operator = "example"
country = "FR"
effective = "2027-03-01"
status = "announced"
sources = [{ url = "https://example.net/fr", kind = "press", retrieved = "2026-12-17" }]

[[withdrawal]]
operator = "example"
country = "BE"
effective = "2025-04-11"
status = "reversed"
sources = [{ url = "https://example.net/old", kind = "press", retrieved = "2026-12-17" }]
"#,
        )
        .unwrap();
        let order: Vec<_> = data.withdrawals.iter().map(|w| w.effective).collect();
        assert_eq!(order, [d("2027-03-01"), d("2027-01-02"), d("2025-04-11")]);
        assert_eq!(data.withdrawals_for("be").count(), 2);
        assert_eq!(data.withdrawals_for("FR").count(), 1);
        assert_eq!(data.withdrawals_for("DE").count(), 0);
    }

    #[test]
    fn rejects_wrong_schema_and_unknown_fields() {
        let text = MINIMAL.replace("schema = 1", "schema = 2");
        assert!(matches!(
            Dataset::from_toml(&text),
            Err(DatasetError::Schema { found: 2 })
        ));
        let text = MINIMAL.replace("name = \"Example DNS\"", "name = \"x\"\nsurprise = 1");
        assert!(matches!(
            Dataset::from_toml(&text),
            Err(DatasetError::Parse(_))
        ));
    }

    #[test]
    fn rejects_bad_values() {
        let cases = [
            ("\"192.0.2.53\"", "\"192.0.2.999\"", "not valid"),
            ("\"192.0.2.53\"", "\"127.0.0.1\"", "not a resolver address"),
            ("\"192.0.2.53\"", "\"2001:db8::53\"", "appears twice"),
            ("dns.example.net", "DNS.example.net", "lower-case"),
            ("dns.example.net", "dns.example.net.", "lower-case"),
            ("dns.example.net", "localhost", "single label"),
            ("\"BE\"", "\"be\"", "two-letter"),
            ("\"BE\"", "\"BEL\"", "two-letter"),
            ("\"2027-01-02\"", "\"2027-02-30\"", "not valid"),
            ("kind = \"operator\"", "kind = \"rumour\"", "not valid"),
            (
                "retrieved = \"2026-12-17\"",
                "retrieved = \"yesterday\"",
                "not valid",
            ),
            (
                "https://example.net/notice",
                "http://example.net/notice",
                "not an https URL",
            ),
            (
                "operator = \"example\"",
                "operator = \"other\"",
                "unknown operator",
            ),
            ("id = \"example\"", "id = \"Example\"", "not valid"),
            (
                "name = \"Example DNS\"",
                "name = \"Example\\u001b[31m\"",
                "control characters",
            ),
        ];
        for (from, to, expect) in cases {
            let text = MINIMAL.replacen(from, to, 1);
            assert_ne!(text, MINIMAL, "pattern {from:?} did not match");
            let msg = message(Dataset::from_toml(&text));
            assert!(msg.contains(expect), "{to:?}: {msg}");
        }
    }

    #[test]
    fn rejects_duplicates_and_inconsistent_status() {
        let dup = r#"
[[withdrawal]]
operator = "example"
country = "BE"
effective = "2027-01-02"
status = "active"
sources = [{ url = "https://example.net/again", kind = "press", retrieved = "2026-12-17" }]
"#;
        assert!(message(with(dup)).contains("appears twice"));

        let text = MINIMAL.replace("status = \"active\"", "status = \"discontinued\"");
        assert!(message(Dataset::from_toml(&text)).contains("no discontinued_on"));

        let text = MINIMAL.replace(
            "status = \"active\"",
            "status = \"active\"\ndiscontinued_on = \"2026-01-01\"",
        );
        assert!(message(Dataset::from_toml(&text)).contains("is active but"));
    }

    #[test]
    fn rejects_oversized_input() {
        let big = format!("{MINIMAL}\n# {}", "x".repeat(MAX_INPUT_BYTES));
        assert!(matches!(
            Dataset::from_toml(&big),
            Err(DatasetError::TooLarge)
        ));
    }

    #[test]
    fn country_code_shape() {
        assert!(is_country_code("BE"));
        for bad in ["", "B", "be", "BEL", "B1", "ÉE"] {
            assert!(!is_country_code(bad), "{bad:?}");
        }
    }

    proptest! {
        #[test]
        fn from_toml_never_panics(text in ".{0,400}") {
            let _ = Dataset::from_toml(&text);
        }

        #[test]
        fn mutated_dataset_never_panics(pos in 0usize..MINIMAL.len(), byte in 0x20u8..0x7f) {
            let mut bytes = MINIMAL.as_bytes().to_vec();
            bytes[pos] = byte;
            if let Ok(text) = String::from_utf8(bytes) {
                let _ = Dataset::from_toml(&text);
            }
        }
    }
}
