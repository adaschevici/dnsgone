//! End-to-end tests of `dnsgone list`.

// Helper functions outside #[test] are not covered by clippy.toml.
#![allow(clippy::unwrap_used)]

use assert_cmd::Command;

fn dnsgone() -> Command {
    Command::cargo_bin("dnsgone").unwrap()
}

fn stdout(args: &[&str]) -> String {
    let output = dnsgone().args(args).assert().success().get_output().clone();
    assert!(output.stderr.is_empty(), "unexpected stderr");
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn list_shows_the_belgian_cutoff_before_it_happens() {
    let text = stdout(&["list", "--as-of", "2026-12-17"]);
    assert!(text.contains("evaluated for 2026-12-17"));
    assert!(text.contains("BE  2027-01-09  Cloudflare 1.1.1.1  starts in 23 days"));
    assert!(text.contains("FR  2026-11-24  Quad9  in effect"));
    assert!(text.contains("2606:4700:4700::1111"));
    assert!(text.contains("source (operator, read 2026-12-22): https://blog.cloudflare.com/"));
}

#[test]
fn list_shows_the_belgian_cutoff_on_the_day() {
    let text = stdout(&["list", "--as-of", "2027-01-09", "--country", "be"]);
    assert!(text.contains("Resolvers withdrawn from BE"));
    assert!(text.contains("BE  2027-01-09  Cloudflare 1.1.1.1  in effect"));
    assert!(!text.contains("FR  "));
}

#[test]
fn list_json_is_stable_and_parseable() {
    let text = stdout(&["list", "--json", "--as-of", "2026-12-17", "--country", "BE"]);
    let json: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(json["format"], 1);
    assert_eq!(json["as_of"], "2026-12-17");
    assert_eq!(json["country"], "BE");
    let cloudflare = json["withdrawals"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["operator"] == "cloudflare")
        .unwrap();
    assert_eq!(cloudflare["effective"], "2027-01-09");
    assert_eq!(cloudflare["status"], "announced");
    assert_eq!(cloudflare["phase"]["state"], "pending");
    assert_eq!(cloudflare["phase"]["days_left"], 23);
    let sources = cloudflare["sources"].as_array().unwrap();
    assert!(sources.iter().any(|s| s["kind"] == "operator"));
    assert!(
        sources
            .iter()
            .all(|s| s["url"].as_str().unwrap().starts_with("https://"))
    );
    assert!(json["operators"].as_array().unwrap().len() >= 3);
}

#[test]
fn list_without_as_of_uses_the_clock() {
    let text = stdout(&["list"]);
    assert!(text.starts_with("dnsgone dataset reviewed "));
}

#[test]
fn unknown_country_is_not_an_error() {
    let text = stdout(&["list", "--country", "ZZ", "--as-of", "2026-12-17"]);
    assert!(text.contains("none known"));
}

#[test]
fn bad_arguments_exit_with_2_and_explain_on_stderr() {
    for args in [
        &["list", "--as-of", "2027-02-30"][..],
        &["list", "--as-of", "tomorrow"],
        &["list", "--country", "Belgium"],
        &["list", "--nope"],
        &["frobnicate"],
        &[],
    ] {
        let output = dnsgone().args(args).assert().code(2).get_output().clone();
        assert!(output.stdout.is_empty(), "{args:?} wrote to stdout");
        assert!(!output.stderr.is_empty(), "{args:?} was silent");
    }
}

#[test]
fn list_shows_a_restored_service_as_reversed() {
    let out = stdout(&["list", "--country", "PT", "--as-of", "2026-12-30"]);
    assert!(out.contains("reversed, service restored"), "{out}");
    assert!(out.contains("PT  2024-06-28  Cisco OpenDNS"), "{out}");
}
