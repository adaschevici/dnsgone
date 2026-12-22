//! Command-line definition.

use clap::{Args, Parser, Subcommand};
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
    /// Print the built-in list of resolver withdrawals. Uses no network.
    List(ListArgs),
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
