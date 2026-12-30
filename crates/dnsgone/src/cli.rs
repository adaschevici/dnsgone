//! Command-line definition.

use std::net::IpAddr;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use dnsgone_core::Date;
use dnsgone_core::dataset::is_country_code;

/// Check whether a public DNS resolver you rely on has been withdrawn from
/// your country.
///
/// dnsgone only reads. It never changes DNS settings or files, needs no
/// administrator rights and sends no telemetry.
#[derive(Debug, Parser)]
#[command(version, propagate_version = true)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Check whether this machine is set to use a withdrawn resolver.
    ///
    /// Reads the system resolver list. Unless --offline is given, it then
    /// sends one DNS query for example.com to each configured resolver that
    /// is known to have left a country, and asks a local resolver such as a
    /// router a few fixed questions to learn what it forwards to. It says
    /// what it sends before sending it. Nothing else is contacted unless
    /// --detect-country is given, and nothing is changed.
    ///
    /// Exits with 1 when affected now, and with 3 when no all-clear can be
    /// given.
    Check(CheckArgs),
    /// Print the built-in list of resolver withdrawals. Uses no network.
    List(ListArgs),
    /// Find withdrawn resolvers hardcoded in files. Reads only; no network.
    ///
    /// Exits with 1 when something at or above --fail-on is found, and with
    /// 3 when nothing was found but part of the tree could not be checked.
    Scan(ScanArgs),
}

/// Seconds a `check` run may take in total unless `--timeout` says otherwise.
pub const DEFAULT_TIMEOUT_SECONDS: u64 = 30;

#[derive(Debug, Args)]
pub struct CheckArgs {
    /// The country this machine is in (ISO 3166-1 alpha-2, e.g. BE). Without
    /// it, only a probe can tell whether a resolver serves you.
    #[arg(long, value_name = "CC", value_parser = parse_country)]
    pub country: Option<String>,

    /// Ask Cloudflare which country your public address is in, with one
    /// HTTPS request to https://1.1.1.1/cdn-cgi/trace (or, if that fails,
    /// to www.cloudflare.com). A VPN changes the answer.
    #[arg(long, conflicts_with_all = ["country", "offline"])]
    pub detect_country: bool,

    /// Evaluate as if today were this date (YYYY-MM-DD). Default: today, UTC.
    #[arg(long, value_name = "DATE", value_parser = parse_date)]
    pub as_of: Option<Date>,

    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,

    /// Send nothing over the network; judge by the dataset alone.
    #[arg(long)]
    pub offline: bool,

    /// Check these resolver addresses instead of the system list, for
    /// example the upstream set on your router. Can be repeated.
    #[arg(long, value_name = "ADDRESS")]
    pub resolver: Vec<IpAddr>,

    /// Stop after this many seconds in total (1 to 600). Questions that
    /// were not asked or answered by then count as unanswered, and the
    /// verdict is then never an all-clear.
    #[arg(
        long,
        value_name = "SECONDS",
        default_value_t = DEFAULT_TIMEOUT_SECONDS,
        value_parser = clap::value_parser!(u64).range(1..=600)
    )]
    pub timeout: u64,
}

#[derive(Debug, Args)]
pub struct ScanArgs {
    /// Files or directories to scan.
    #[arg(value_name = "PATH", default_value = ".")]
    pub paths: Vec<PathBuf>,

    /// Only report resolvers withdrawn from this country (e.g. BE), plus
    /// resolvers that shut down everywhere. Default: any country.
    #[arg(long, value_name = "CC", value_parser = parse_country)]
    pub country: Option<String>,

    /// Evaluate as if today were this date (YYYY-MM-DD). Default: today, UTC.
    #[arg(long, value_name = "DATE", value_parser = parse_date)]
    pub as_of: Option<Date>,

    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,

    /// What makes the exit code 1: a resolver setting, any mention, or never.
    #[arg(long, value_enum, value_name = "LEVEL", default_value_t = FailOn::Config)]
    pub fail_on: FailOn,

    /// Also scan files excluded by .gitignore, .ignore and .dnsgoneignore.
    #[arg(long)]
    pub no_ignore: bool,

    /// For trees you do not control: ignore files are not honoured, files
    /// with NUL bytes are scanned too, any mention makes the exit code 1,
    /// and files over the size limit make the scan incomplete (exit 3).
    #[arg(long, conflicts_with = "fail_on")]
    pub strict: bool,

    /// Do not print the line a finding is on. Use this when the output goes
    /// to logs and scanned lines may hold secrets.
    #[arg(long)]
    pub no_excerpt: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum FailOn {
    /// Exit 1 only for recognised resolver settings.
    Config,
    /// Exit 1 for any occurrence, including documentation and comments.
    Mention,
    /// Always exit 0 unless the scan itself fails.
    Never,
}

#[derive(Debug, Args)]
pub struct ListArgs {
    /// Only show withdrawals for this country (ISO 3166-1 alpha-2, e.g. BE).
    #[arg(long, value_name = "CC", value_parser = parse_country)]
    pub country: Option<String>,

    /// Evaluate as if today were this date (YYYY-MM-DD). Default: today, UTC.
    #[arg(long, value_name = "DATE", value_parser = parse_date)]
    pub as_of: Option<Date>,

    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

fn parse_country(value: &str) -> Result<String, String> {
    let upper = value.to_ascii_uppercase();
    if is_country_code(&upper) {
        Ok(upper)
    } else {
        Err("expected a two-letter country code such as BE".to_owned())
    }
}

fn parse_date(value: &str) -> Result<Date, String> {
    value.parse::<Date>().map_err(|err| err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn definition_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn country_is_normalised() {
        assert_eq!(parse_country("be"), Ok("BE".to_owned()));
        assert!(parse_country("Belgium").is_err());
        assert!(parse_country("B1").is_err());
        assert!(parse_country("").is_err());
    }
}
