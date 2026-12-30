//! `dnsgone`: check whether a public DNS resolver you rely on has been
//! withdrawn from your country.
//!
//! Data goes to stdout, diagnostics to stderr.
//! Exit codes: 0 success, nothing found or not affected; 1 findings or
//! affected now; 2 usage or internal error; 3 incomplete or inconclusive
//! (nothing found, but no all-clear can be given).

mod check;
mod cli;
mod geo;
mod list;
mod probe;
mod render;
mod scan;
mod sysdns;
mod upstream;
mod walk;

use std::io::{self, Write};
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use clap::Parser;
use dnsgone_core::{Dataset, Date, Verdict};

use crate::cli::{Cli, Command};

const EXIT_OK: u8 = 0;
const EXIT_FINDINGS: u8 = 1;
const EXIT_ERROR: u8 = 2;
const EXIT_INCOMPLETE: u8 = 3;

fn main() -> ExitCode {
    // clap prints usage errors itself and exits with code 2.
    let cli = Cli::parse();
    match run(&cli) {
        Ok(code) => ExitCode::from(code),
        Err(err) if is_broken_pipe(&err) => ExitCode::from(EXIT_OK),
        Err(err) => {
            // Best effort: if stderr is gone there is nowhere left to report.
            let _ = writeln!(
                io::stderr(),
                "dnsgone: error: {}",
                render::escape(&format!("{err:#}"))
            );
            ExitCode::from(EXIT_ERROR)
        }
    }
}

fn run(cli: &Cli) -> Result<u8> {
    let dataset = Dataset::embedded().context("the built-in dataset is broken")?;
    match &cli.command {
        Command::List(args) => {
            let today = match args.as_of {
                Some(date) => date,
                None => today_utc()?,
            };
            let report = list::build(&dataset, today, args.country.as_deref());
            let mut out = io::stdout().lock();
            if args.json {
                serde_json::to_writer_pretty(&mut out, &report)?;
                writeln!(out)?;
            } else {
                list::write_human(&mut out, &report)?;
            }
            out.flush()?;
            Ok(EXIT_OK)
        }
        Command::Check(args) => {
            let today = match args.as_of {
                Some(date) => date,
                None => today_utc()?,
            };
            let host = check::Host::with_time_limit(Duration::from_secs(args.timeout));
            let report = check::run(&dataset, today, args, &host)?;
            let code = match report.assessment.verdict {
                Verdict::AffectedNow => EXIT_FINDINGS,
                Verdict::Inconclusive => EXIT_INCOMPLETE,
                Verdict::AffectedFrom { .. } | Verdict::AtRisk | Verdict::NotAffected => EXIT_OK,
            };
            let write = || -> Result<()> {
                let mut out = io::stdout().lock();
                if args.json {
                    serde_json::to_writer_pretty(&mut out, &report)?;
                    writeln!(out)?;
                } else {
                    check::write_human(&mut out, &report)?;
                }
                out.flush()?;
                Ok(())
            };
            match write() {
                Ok(()) => Ok(code),
                // As with scan: the verdict does not depend on the reader.
                Err(err) if is_broken_pipe(&err) => Ok(code),
                Err(err) => Err(err),
            }
        }
        Command::Scan(args) => {
            let today = match args.as_of {
                Some(date) => date,
                None => today_utc()?,
            };
            let report = scan::run(&dataset, today, args)?;
            // Decided before anything is written: the verdict must not
            // depend on whether the reader of the output stays around.
            let code = match report.outcome(scan::fail_level(args)) {
                scan::Outcome::Clean => EXIT_OK,
                scan::Outcome::Findings => EXIT_FINDINGS,
                scan::Outcome::Incomplete => EXIT_INCOMPLETE,
            };
            match write_scan(&report, args.json) {
                Ok(()) => Ok(code),
                // `dnsgone scan | head` must still fail the pipeline.
                Err(err) if is_broken_pipe(&err) => Ok(code),
                Err(err) => Err(err),
            }
        }
    }
}

fn write_scan(report: &scan::ScanReport<'_>, json: bool) -> Result<()> {
    let mut out = io::stdout().lock();
    if json {
        serde_json::to_writer_pretty(&mut out, report)?;
        writeln!(out)?;
    } else {
        scan::write_human(&mut out, report)?;
    }
    out.flush()?;
    Ok(())
}

fn today_utc() -> Result<Date> {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("the system clock is set before 1970; pass --as-of YYYY-MM-DD")?
        .as_secs();
    Date::from_unix_seconds(seconds)
        .context("the system clock is out of range; pass --as-of YYYY-MM-DD")
}

/// `dnsgone list | head` closes the pipe early; that is not an error.
fn is_broken_pipe(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        if let Some(io_err) = cause.downcast_ref::<io::Error>() {
            return io_err.kind() == io::ErrorKind::BrokenPipe;
        }
        cause
            .downcast_ref::<serde_json::Error>()
            .and_then(serde_json::Error::io_error_kind)
            == Some(io::ErrorKind::BrokenPipe)
    })
}
