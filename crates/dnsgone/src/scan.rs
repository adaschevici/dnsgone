//! The `scan` subcommand: find withdrawn resolvers hardcoded in files.

use std::io::{self, Write};

use anyhow::Result;
use dnsgone_core::{
    Confidence, Dataset, Date, MatchKind, Matcher, OperatorStatus, Phase, WithdrawalStatus,
    scan_text,
};
use serde::Serialize;

use crate::cli::{FailOn, ScanArgs};
use crate::render::escape;
use crate::walk::{self, MAX_FILE_BYTES, WalkStats};

const FORMAT_VERSION: u32 = 1;

/// Most warnings about unreadable entries printed before going quiet.
const MAX_WARNINGS: u64 = 20;

/// Everything `scan` prints, in a shape that is stable for `--json`.
#[derive(Debug, Serialize)]
pub struct ScanReport<'a> {
    /// Version of this JSON layout.
    pub format: u32,
    /// Day the dataset was last reviewed.
    pub dataset_updated: Date,
    /// Day the phases were evaluated for.
    pub as_of: Date,
    /// Country filter, if one was given.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country: Option<&'a str>,
    pub findings: Vec<FindingRow<'a>>,
    /// Operators that were found, with why they matter.
    pub operators: Vec<OperatorRow<'a>>,
    pub stats: Stats,
}

#[derive(Debug, Serialize)]
pub struct FindingRow<'a> {
    /// Path as walked. Non-UTF-8 bytes are replaced.
    pub path: String,
    pub line: usize,
    pub column: usize,
    pub text: String,
    pub kind: MatchKind,
    pub confidence: Confidence,
    pub operator: &'a str,
    pub operator_name: &'a str,
    pub excerpt: String,
}

#[derive(Debug, Serialize)]
pub struct OperatorRow<'a> {
    pub operator: &'a str,
    pub operator_name: &'a str,
    pub status: OperatorStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub discontinued_on: Option<Date>,
    pub withdrawals: Vec<WithdrawalRow<'a>>,
    /// Number of findings for this operator.
    pub findings: usize,
}

#[derive(Debug, Serialize)]
pub struct WithdrawalRow<'a> {
    pub country: &'a str,
    pub effective: Date,
    pub phase: Phase,
}

#[derive(Debug, Default, Serialize)]
pub struct Stats {
    #[serde(flatten)]
    pub walk: WalkStats,
    pub files_with_findings: u64,
    /// Files with more findings than are reported per file.
    pub truncated_files: u64,
    pub config_findings: u64,
    pub mention_findings: u64,
}

impl ScanReport<'_> {
    /// Whether the findings should turn the exit code to 1.
    pub fn fails(&self, level: FailOn) -> bool {
        match level {
            FailOn::Config => self.stats.config_findings > 0,
            FailOn::Mention => self.stats.config_findings + self.stats.mention_findings > 0,
            FailOn::Never => false,
        }
    }
}

/// Walks the paths in `args` and builds the report.
pub fn run<'a>(dataset: &'a Dataset, today: Date, args: &'a ScanArgs) -> Result<ScanReport<'a>> {
    let country = args.country.as_deref();
    let matcher = Matcher::new(dataset, country);

    let mut findings = Vec::new();
    let mut per_operator = vec![0usize; dataset.operators.len()];
    let mut stats = Stats::default();
    let mut warnings = 0u64;

    stats.walk = walk::walk(
        &args.paths,
        args.no_ignore,
        |path, text| {
            let shown = path.to_string_lossy();
            let result = scan_text(&matcher, &shown, text);
            if result.findings.is_empty() {
                return;
            }
            stats.files_with_findings += 1;
            if result.truncated {
                stats.truncated_files += 1;
            }
            for f in result.findings {
                let Some(op) = dataset.operators.get(f.operator) else {
                    continue;
                };
                if let Some(count) = per_operator.get_mut(f.operator) {
                    *count += 1;
                }
                match f.confidence {
                    Confidence::Config => stats.config_findings += 1,
                    Confidence::Mention => stats.mention_findings += 1,
                }
                findings.push(FindingRow {
                    path: shown.clone().into_owned(),
                    line: f.line,
                    column: f.column,
                    text: f.text,
                    kind: f.kind,
                    confidence: f.confidence,
                    operator: &op.id,
                    operator_name: &op.name,
                    excerpt: f.excerpt,
                });
            }
        },
        |message| {
            warnings += 1;
            // Best effort: a closed stderr must not stop the scan.
            if warnings <= MAX_WARNINGS {
                let _ = writeln!(io::stderr(), "dnsgone: warning: {}", escape(message));
            } else if warnings == MAX_WARNINGS + 1 {
                let _ = writeln!(io::stderr(), "dnsgone: warning: further warnings not shown");
            }
        },
    )?;

    let operators = dataset
        .operators
        .iter()
        .zip(&per_operator)
        .filter(|(_, count)| **count > 0)
        .map(|(op, count)| OperatorRow {
            operator: &op.id,
            operator_name: &op.name,
            status: op.status,
            discontinued_on: op.discontinued_on,
            withdrawals: dataset
                .withdrawals
                .iter()
                .filter(|w| {
                    w.operator == op.id
                        && w.status != WithdrawalStatus::Reversed
                        && country.is_none_or(|c| w.country == c)
                })
                .map(|w| WithdrawalRow {
                    country: &w.country,
                    effective: w.effective,
                    phase: w.phase(today),
                })
                .collect(),
            findings: *count,
        })
        .collect();

    Ok(ScanReport {
        format: FORMAT_VERSION,
        dataset_updated: dataset.updated,
        as_of: today,
        country,
        findings,
        operators,
        stats,
    })
}

fn plural(count: u64, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}

fn phase_text(phase: Phase) -> String {
    match phase {
        Phase::Pending { days_left: 1 } => "stops tomorrow".to_owned(),
        Phase::Pending { days_left } => format!("stops in {days_left} days"),
        Phase::InEffect => "already stopped".to_owned(),
        Phase::Reversed => "service restored".to_owned(),
    }
}

/// Writes the report for people.
pub fn write_human(out: &mut impl Write, report: &ScanReport<'_>) -> io::Result<()> {
    for f in &report.findings {
        let level = match f.confidence {
            Confidence::Config => "setting",
            Confidence::Mention => "mention",
        };
        writeln!(
            out,
            "{}:{}:{}: {}: {} ({})",
            escape(&f.path),
            f.line,
            f.column,
            level,
            escape(&f.text),
            escape(f.operator_name)
        )?;
        writeln!(out, "    {}", escape(&f.excerpt))?;
    }
    if !report.findings.is_empty() {
        writeln!(out)?;
    }

    let stats = &report.stats;
    let files = plural(stats.walk.files_scanned, "file", "files");
    if report.findings.is_empty() {
        writeln!(out, "No withdrawn resolvers found in {files}.")?;
    } else {
        writeln!(
            out,
            "Found {} and {} in {} of {files}.",
            plural(stats.config_findings, "setting", "settings"),
            plural(stats.mention_findings, "mention", "mentions"),
            stats.files_with_findings,
        )?;
    }

    for op in &report.operators {
        writeln!(out)?;
        writeln!(
            out,
            "{} ({})",
            escape(op.operator_name),
            plural(op.findings as u64, "finding", "findings")
        )?;
        if let Some(date) = op.discontinued_on {
            writeln!(out, "    shut down everywhere on {date}")?;
        }
        for w in &op.withdrawals {
            writeln!(
                out,
                "    {} from {}: {}",
                escape(w.country),
                w.effective,
                phase_text(w.phase)
            )?;
        }
    }

    let skipped = [
        (stats.walk.skipped_binary, "binary"),
        (stats.walk.skipped_large, "too large"),
        (stats.walk.skipped_symlinks, "symlinks, not followed"),
        (stats.walk.skipped_special, "not regular files"),
        (stats.walk.unreadable, "unreadable"),
    ];
    let parts: Vec<String> = skipped
        .iter()
        .filter(|(count, _)| *count > 0)
        .map(|(count, what)| format!("{count} {what}"))
        .collect();
    if !parts.is_empty() {
        writeln!(out)?;
        writeln!(
            out,
            "Skipped: {} (size limit {} MiB).",
            parts.join(", "),
            MAX_FILE_BYTES / (1024 * 1024)
        )?;
    }
    if stats.truncated_files > 0 {
        writeln!(
            out,
            "{} had more findings than are listed per file.",
            plural(stats.truncated_files, "file", "files")
        )?;
    }
    if !report.findings.is_empty() {
        writeln!(out)?;
        writeln!(
            out,
            "A \"setting\" is a line that configures or queries a DNS server. \
             A \"mention\" is any other occurrence. Run `dnsgone list` for sources."
        )?;
    }
    Ok(())
}
