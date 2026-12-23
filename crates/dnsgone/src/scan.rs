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
use crate::walk::{self, MAX_DEPTH, MAX_FILE_BYTES, MAX_IGNORE_FILE_BYTES, WalkOptions, WalkStats};

const FORMAT_VERSION: u32 = 1;

/// Most warnings about unreadable entries printed before going quiet.
const MAX_WARNINGS: u64 = 20;

/// Most findings kept in memory and reported in one run. Beyond this they
/// are still counted, so the totals and the exit code stay right.
pub const MAX_FINDINGS_TOTAL: usize = 100_000;

/// What a scan amounts to, in order of precedence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Everything was looked at and nothing at the failing level was found.
    Clean,
    /// Something at or above the failing level was found.
    Findings,
    /// Nothing at the failing level was found, but part of the tree could
    /// not be looked at, so this is not an all-clear.
    Incomplete,
}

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
    /// False when part of the tree could not be looked at. A scan with no
    /// findings is only an all-clear when this is true.
    pub complete: bool,
    /// Why the scan is not complete. Empty when `complete` is true.
    pub incomplete_reasons: Vec<String>,
    /// Whether .gitignore, .ignore and .dnsgoneignore files were honoured.
    pub ignore_files_honoured: bool,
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
    /// Part of the line around the match. Absent with `--no-excerpt`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub excerpt: Option<String>,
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
    /// True when more findings were counted than are listed.
    pub findings_truncated: bool,
}

impl ScanReport<'_> {
    /// What the scan amounts to at the given failing level.
    ///
    /// Findings win over incompleteness: a known problem is the more useful
    /// signal. `FailOn::Never` asks for a report only, so it is always
    /// `Clean`; the report itself still says when it is incomplete.
    pub fn outcome(&self, level: FailOn) -> Outcome {
        let failing = match level {
            FailOn::Config => self.stats.config_findings,
            FailOn::Mention => self.stats.config_findings + self.stats.mention_findings,
            FailOn::Never => return Outcome::Clean,
        };
        if failing > 0 {
            Outcome::Findings
        } else if self.complete {
            Outcome::Clean
        } else {
            Outcome::Incomplete
        }
    }
}

/// The failing level in force: `--strict` raises it to any mention.
pub fn fail_level(args: &ScanArgs) -> FailOn {
    if args.strict {
        FailOn::Mention
    } else {
        args.fail_on
    }
}

/// Lists what kept the scan from looking at everything.
fn incomplete_reasons(stats: &Stats, strict: bool) -> Vec<String> {
    let walk = &stats.walk;
    let mut reasons = Vec::new();
    if walk.unreadable > 0 {
        reasons.push(format!(
            "{} could not be read",
            plural(walk.unreadable, "file or directory", "files or directories")
        ));
    }
    if walk.depth_limited > 0 {
        reasons.push(format!(
            "{} at the depth limit of {MAX_DEPTH} not entered",
            plural(walk.depth_limited, "directory", "directories")
        ));
    }
    if walk.ignore_too_large > 0 {
        reasons.push(format!(
            "{} not entered because an ignore file there is over {} KiB",
            plural(walk.ignore_too_large, "directory", "directories"),
            MAX_IGNORE_FILE_BYTES / 1024
        ));
    }
    if strict && walk.skipped_large > 0 {
        reasons.push(format!(
            "{} over the size limit of {} MiB not read",
            plural(walk.skipped_large, "file", "files"),
            MAX_FILE_BYTES / (1024 * 1024)
        ));
    }
    reasons
}

/// Walks the paths in `args` and builds the report.
pub fn run<'a>(dataset: &'a Dataset, today: Date, args: &'a ScanArgs) -> Result<ScanReport<'a>> {
    let country = args.country.as_deref();
    let matcher = Matcher::new(dataset, country);

    let mut findings = Vec::new();
    let mut per_operator = vec![0usize; dataset.operators.len()];
    let mut stats = Stats::default();
    let mut warnings = 0u64;

    let options = WalkOptions {
        no_ignore: args.no_ignore || args.strict,
        include_binary: args.strict,
    };
    let keep_excerpt = !args.no_excerpt;

    stats.walk = walk::walk(
        &args.paths,
        options,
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
                if findings.len() >= MAX_FINDINGS_TOTAL {
                    stats.findings_truncated = true;
                    continue;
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
                    excerpt: keep_excerpt.then_some(f.excerpt),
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

    let incomplete_reasons = incomplete_reasons(&stats, args.strict);

    Ok(ScanReport {
        format: FORMAT_VERSION,
        dataset_updated: dataset.updated,
        as_of: today,
        country,
        complete: incomplete_reasons.is_empty(),
        incomplete_reasons,
        ignore_files_honoured: !options.no_ignore,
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
        if let Some(excerpt) = &f.excerpt {
            writeln!(out, "    {}", escape(excerpt))?;
        }
    }
    if !report.findings.is_empty() {
        writeln!(out)?;
    }

    let stats = &report.stats;
    let files = plural(stats.walk.files_scanned, "file", "files");
    if report.findings.is_empty() && !report.complete {
        writeln!(
            out,
            "INCOMPLETE: no withdrawn resolvers found in {files}, but not everything could be checked."
        )?;
    } else if report.findings.is_empty() {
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
    if !report.complete {
        writeln!(out)?;
        writeln!(out, "Not checked:")?;
        for reason in &report.incomplete_reasons {
            writeln!(out, "    {reason}")?;
        }
    }
    if stats.findings_truncated {
        writeln!(
            out,
            "Only the first {MAX_FINDINGS_TOTAL} findings are listed; the totals count all of them."
        )?;
    }
    if report.findings.is_empty() && report.ignore_files_honoured {
        writeln!(
            out,
            "Files excluded by .gitignore, .ignore and .dnsgoneignore were not scanned; \
             use --no-ignore to include them."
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
