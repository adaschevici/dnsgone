//! The `list` subcommand: show the built-in dataset.

use std::io::{self, Write};
use std::net::IpAddr;

use dnsgone_core::{Dataset, Date, OperatorStatus, Phase, Source, SourceKind, WithdrawalStatus};
use serde::Serialize;

use crate::render::escape;

/// Everything `list` prints, in a shape that is stable for `--json`.
#[derive(Debug, Serialize)]
pub struct ListReport<'a> {
    /// Version of this JSON layout.
    pub format: u32,
    /// Day the dataset was last reviewed.
    pub dataset_updated: Date,
    /// Day the phases were evaluated for.
    pub as_of: Date,
    /// Country filter, if one was given.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country: Option<&'a str>,
    pub withdrawals: Vec<WithdrawalRow<'a>>,
    pub discontinued: Vec<DiscontinuedRow<'a>>,
    pub operators: Vec<OperatorRow<'a>>,
}

#[derive(Debug, Serialize)]
pub struct WithdrawalRow<'a> {
    pub country: &'a str,
    pub operator: &'a str,
    pub operator_name: &'a str,
    pub effective: Date,
    pub status: WithdrawalStatus,
    pub phase: Phase,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<&'a str>,
    pub sources: &'a [Source],
}

#[derive(Debug, Serialize)]
pub struct DiscontinuedRow<'a> {
    pub operator: &'a str,
    pub operator_name: &'a str,
    pub discontinued_on: Date,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<&'a str>,
    pub sources: &'a [Source],
}

#[derive(Debug, Serialize)]
pub struct OperatorRow<'a> {
    pub operator: &'a str,
    pub operator_name: &'a str,
    pub status: OperatorStatus,
    pub addresses: &'a [IpAddr],
    pub hostnames: &'a [String],
}

const FORMAT_VERSION: u32 = 1;

/// Builds the report. `country` must already be upper case.
pub fn build<'a>(dataset: &'a Dataset, today: Date, country: Option<&'a str>) -> ListReport<'a> {
    let withdrawals = dataset
        .withdrawals
        .iter()
        .filter(|w| country.is_none_or(|c| w.country == c))
        .map(|w| WithdrawalRow {
            country: &w.country,
            operator: &w.operator,
            // The dataset guarantees the operator exists; fall back to the id
            // instead of panicking if that ever stops being true.
            operator_name: dataset
                .operator(&w.operator)
                .map_or(w.operator.as_str(), |op| op.name.as_str()),
            effective: w.effective,
            status: w.status,
            phase: w.phase(today),
            note: w.note.as_deref(),
            sources: &w.sources,
        })
        .collect();

    let discontinued = dataset
        .operators
        .iter()
        .filter_map(|op| {
            Some(DiscontinuedRow {
                operator: &op.id,
                operator_name: &op.name,
                discontinued_on: op.discontinued_on?,
                note: op.note.as_deref(),
                sources: &op.sources,
            })
        })
        .collect();

    let operators = dataset
        .operators
        .iter()
        .map(|op| OperatorRow {
            operator: &op.id,
            operator_name: &op.name,
            status: op.status,
            addresses: &op.addresses,
            hostnames: &op.hostnames,
        })
        .collect();

    ListReport {
        format: FORMAT_VERSION,
        dataset_updated: dataset.updated,
        as_of: today,
        country,
        withdrawals,
        discontinued,
        operators,
    }
}

fn phase_text(phase: Phase) -> String {
    match phase {
        Phase::Pending { days_left: 1 } => "starts tomorrow".to_owned(),
        Phase::Pending { days_left } => format!("starts in {days_left} days"),
        Phase::InEffect => "in effect".to_owned(),
        Phase::Reversed => "reversed, service restored".to_owned(),
    }
}

fn kind_text(kind: SourceKind) -> &'static str {
    match kind {
        SourceKind::Operator => "operator",
        SourceKind::Court => "court",
        SourceKind::Press => "press",
        SourceKind::Measurement => "measurement",
    }
}

fn write_sources(out: &mut impl Write, sources: &[Source]) -> io::Result<()> {
    for source in sources {
        writeln!(
            out,
            "      source ({}, read {}): {}",
            kind_text(source.kind),
            source.retrieved,
            escape(&source.url)
        )?;
        if let Some(archived) = &source.archived {
            writeln!(out, "        archived: {}", escape(archived))?;
        }
    }
    Ok(())
}

/// Writes the report for people.
pub fn write_human(out: &mut impl Write, report: &ListReport<'_>) -> io::Result<()> {
    writeln!(
        out,
        "dnsgone dataset reviewed {}, evaluated for {}",
        report.dataset_updated, report.as_of
    )?;

    writeln!(out)?;
    match report.country {
        Some(country) => writeln!(out, "Resolvers withdrawn from {}", escape(country))?,
        None => writeln!(out, "Resolvers withdrawn from a country")?,
    }
    if report.withdrawals.is_empty() {
        writeln!(out, "  none known")?;
    }
    for w in &report.withdrawals {
        writeln!(
            out,
            "  {}  {}  {}  {}",
            escape(w.country),
            w.effective,
            escape(w.operator_name),
            phase_text(w.phase)
        )?;
        if let Some(note) = w.note {
            writeln!(out, "      {}", escape(note))?;
        }
        write_sources(out, w.sources)?;
    }

    writeln!(out)?;
    writeln!(out, "Resolvers shut down everywhere")?;
    if report.discontinued.is_empty() {
        writeln!(out, "  none known")?;
    }
    for d in &report.discontinued {
        writeln!(out, "  {}  {}", d.discontinued_on, escape(d.operator_name))?;
        if let Some(note) = d.note {
            writeln!(out, "      {}", escape(note))?;
        }
        write_sources(out, d.sources)?;
    }

    writeln!(out)?;
    writeln!(out, "Addresses and hostnames dnsgone recognises")?;
    for op in &report.operators {
        writeln!(out, "  {}", escape(op.operator_name))?;
        for addr in op.addresses {
            writeln!(out, "      {addr}")?;
        }
        for host in op.hostnames {
            writeln!(out, "      {}", escape(host))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(s: &str) -> Date {
        s.parse().unwrap()
    }

    #[test]
    fn country_filter_applies_to_withdrawals_only() {
        let data = Dataset::embedded().unwrap();
        let all = build(&data, d("2026-12-17"), None);
        let be = build(&data, d("2026-12-17"), Some("BE"));
        assert!(be.withdrawals.len() < all.withdrawals.len());
        assert!(be.withdrawals.iter().all(|w| w.country == "BE"));
        assert_eq!(be.operators.len(), all.operators.len());
        assert!(
            build(&data, d("2026-12-17"), Some("ZZ"))
                .withdrawals
                .is_empty()
        );
    }

    #[test]
    fn phase_wording() {
        assert_eq!(
            phase_text(Phase::Pending { days_left: 16 }),
            "starts in 16 days"
        );
        assert_eq!(
            phase_text(Phase::Pending { days_left: 1 }),
            "starts tomorrow"
        );
        assert_eq!(phase_text(Phase::InEffect), "in effect");
    }

    #[test]
    fn human_output_has_no_control_characters_besides_newlines() {
        let data = Dataset::embedded().unwrap();
        let mut buf = Vec::new();
        write_human(&mut buf, &build(&data, d("2026-12-17"), None)).unwrap();
        let text = String::from_utf8(buf).unwrap();
        assert!(text.chars().all(|c| c == '\n' || !c.is_control()));
    }
}
