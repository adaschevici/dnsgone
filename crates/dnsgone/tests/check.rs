//! End-to-end tests of `dnsgone check`.
//!
//! These never use the network: they pass `--offline`, or resolver
//! addresses that give `check` nothing to probe. The probe itself is tested
//! against a local server in the binary's unit tests.

// Helper functions outside #[test] are not covered by clippy.toml.
#![allow(clippy::unwrap_used)]

use assert_cmd::Command;

/// Runs `dnsgone check` and returns (exit code, stdout, stderr).
fn check(args: &[&str]) -> (i32, String, String) {
    let output = Command::cargo_bin("dnsgone")
        .unwrap()
        .arg("check")
        .args(["--as-of", "2026-12-26"])
        .args(args)
        .output()
        .unwrap();
    (
        output.status.code().unwrap(),
        String::from_utf8(output.stdout).unwrap(),
        String::from_utf8(output.stderr).unwrap(),
    )
}

#[test]
fn affected_now_exits_1() {
    let (code, stdout, stderr) = check(&["--offline", "--country", "fr", "--resolver", "9.9.9.9"]);
    assert_eq!(code, 1, "{stdout}{stderr}");
    assert!(stderr.is_empty(), "{stderr}");
    assert_eq!(
        stdout,
        "Verdict: AFFECTED NOW\n\
         \n\
         Country: FR (from --country)\n\
         Resolvers this machine is set to use (from --resolver):\n\
         \x20 9.9.9.9  Quad9\n\
         \x20     withdrawn from FR since 2026-11-24 according to the dataset; not probed\n\
         \n\
         Replace the affected resolver in your network settings or on your router. \
         `dnsgone list` shows which resolvers have left which country.\n\
         No network was used (--offline).\n\
         Not covered: resolvers set per interface or per VPN, and DNS settings inside a \
         browser.\n"
    );
}

#[test]
fn a_future_cut_off_exits_0_and_counts_the_days() {
    let (code, stdout, _) = check(&["--offline", "--country", "BE", "--resolver", "1.1.1.1"]);
    assert_eq!(code, 0);
    assert!(stdout.starts_with("Verdict: AFFECTED FROM 2027-01-09 (in 14 days)\n"));

    // On the day it turns into exit 1.
    let output = Command::cargo_bin("dnsgone")
        .unwrap()
        .args(["check", "--offline", "--country", "BE", "--resolver"])
        .args(["1.1.1.1", "--as-of", "2027-01-09"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
}

#[test]
fn a_router_address_exits_3() {
    let (code, stdout, _) = check(&["--offline", "--country", "BE", "--resolver", "192.168.1.1"]);
    assert_eq!(code, 3);
    assert!(stdout.starts_with("Verdict: INCONCLUSIVE\n"));
    assert!(stdout.contains("a local address, such as a router"));
}

#[test]
fn an_unlisted_resolver_needs_no_network_and_exits_0() {
    // Not offline: there is simply nothing to probe, so nothing is sent
    // and nothing is announced.
    let (code, stdout, stderr) = check(&["--country", "BE", "--resolver", "8.8.8.8"]);
    assert_eq!(code, 0);
    assert!(stderr.is_empty(), "{stderr}");
    assert!(stdout.starts_with("Verdict: NOT AFFECTED\n"));
    assert!(!stdout.contains("--offline"));
}

#[test]
fn several_resolvers_and_ipv6_are_accepted() {
    let (code, stdout, _) = check(&[
        "--offline",
        "--country",
        "BE",
        "--resolver",
        "8.8.8.8",
        "--resolver",
        "2a07:e340::2",
        "--resolver",
        "::ffff:8.8.8.8",
    ]);
    assert_eq!(code, 1);
    assert!(stdout.contains("  2a07:e340::2  Mullvad public encrypted DNS\n"));
    assert!(stdout.contains("shut down everywhere on 2026-11-02"));
    // The mapped spelling of 8.8.8.8 is the same resolver.
    assert_eq!(stdout.matches("8.8.8.8").count(), 1);
}

#[test]
fn json_output_is_machine_readable() {
    let (code, stdout, _) = check(&[
        "--json",
        "--offline",
        "--country",
        "FR",
        "--resolver",
        "208.67.222.222",
    ]);
    assert_eq!(code, 1);
    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["format"], 1);
    assert_eq!(report["as_of"], "2026-12-26");
    assert_eq!(report["country"], "FR");
    assert_eq!(report["offline"], true);
    assert_eq!(report["resolver_source"], "--resolver");
    assert_eq!(report["verdict"]["state"], "affected_now");
    assert_eq!(report["resolvers"][0]["operator"], "opendns");
    assert_eq!(
        report["resolvers"][0]["finding"]["kind"],
        "withdrawn_unconfirmed"
    );
    assert_eq!(report["resolvers"][0]["finding"]["since"], "2024-06-28");
    assert_eq!(report["probes"].as_array().unwrap().len(), 0);
}

#[test]
fn json_says_how_the_country_is_known() {
    let (_, stdout, _) = check(&["--offline", "--json", "--resolver", "8.8.8.8"]);
    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["country_source"]["kind"], "none");
    assert!(report.get("country").is_none());
    assert!(report.get("forwarders").is_none());

    let (_, stdout, _) = check(&[
        "--offline",
        "--json",
        "--country",
        "be",
        "--resolver",
        "192.168.1.1",
    ]);
    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["country"], "BE");
    assert_eq!(report["country_source"]["kind"], "flag");
    assert_eq!(report["verdict"]["state"], "inconclusive");
    assert_eq!(report["resolvers"][0]["finding"]["kind"], "forwarder");
}

#[test]
fn bad_arguments_are_usage_errors() {
    for args in [
        vec!["--resolver", "dns.quad9.net"],
        vec!["--resolver", "1.1.1.1:53"],
        vec!["--resolver", "1.1.1.1.1"],
        vec!["--country", "Belgium"],
        vec!["--as-of", "tomorrow"],
        // Detection needs the network and replaces --country.
        vec!["--detect-country", "--offline", "--resolver", "8.8.8.8"],
        vec![
            "--detect-country",
            "--country",
            "BE",
            "--resolver",
            "8.8.8.8",
        ],
    ] {
        let (code, stdout, stderr) = check(&args);
        assert_eq!(code, 2, "{args:?}");
        assert!(stdout.is_empty());
        assert!(!stderr.is_empty());
    }
}

#[cfg(unix)]
#[test]
fn the_system_resolver_list_is_read_without_error() {
    if !std::path::Path::new("/etc/resolv.conf").exists() {
        return;
    }
    let (code, stdout, stderr) = check(&["--offline"]);
    assert!([0, 1, 3].contains(&code), "{code} {stderr}");
    assert!(stdout.starts_with("Verdict: "));
    assert!(stdout.contains("resolv.conf"));
}

/// The one test that makes the real system call on Windows.
#[cfg(windows)]
#[test]
fn the_network_adapters_are_read_without_error_on_windows() {
    let (code, stdout, stderr) = check(&["--offline"]);
    assert!([0, 1, 3].contains(&code), "{code} {stderr}");
    assert!(stdout.starts_with("Verdict: "), "{stdout}");
    assert!(stdout.contains("the network adapters"), "{stdout}");
}

#[test]
fn the_time_limit_must_be_between_1_and_600_seconds() {
    for value in ["0", "601", "-1", "soon", ""] {
        let (code, stdout, stderr) = check(&["--offline", "--timeout", value]);
        assert_eq!(code, 2, "{value:?}: {stdout}{stderr}");
        assert!(stdout.is_empty(), "{stdout}");
    }
    for value in ["1", "600"] {
        let (code, _, stderr) = check(&["--offline", "--timeout", value, "--resolver", "8.8.8.8"]);
        assert_eq!(code, 0, "{value:?}: {stderr}");
    }
}

#[test]
fn a_reversed_withdrawal_is_an_all_clear_for_that_country() {
    // OpenDNS left Portugal in June 2024 and came back a month later.
    let (code, stdout, stderr) = check(&[
        "--offline",
        "--country",
        "PT",
        "--resolver",
        "208.67.222.222",
    ]);
    assert_eq!(code, 0, "{stdout}{stderr}");
    assert!(stdout.starts_with("Verdict: NOT AFFECTED\n"), "{stdout}");
    // The same resolver in France, where it did not come back.
    let (code, stdout, _) = check(&[
        "--offline",
        "--country",
        "FR",
        "--resolver",
        "208.67.222.222",
    ]);
    assert_eq!(code, 1, "{stdout}");
}

#[test]
fn a_single_operator_is_remarked_on_without_changing_the_exit_code() {
    let (code, stdout, _) = check(&["--offline", "--country", "CH", "--resolver", "1.1.1.1"]);
    assert_eq!(code, 0, "{stdout}");
    assert!(stdout.contains("Note: every resolver this machine uses is run by Cloudflare"));
    let (code, stdout, _) = check(&[
        "--offline",
        "--country",
        "CH",
        "--resolver",
        "1.1.1.1",
        "--resolver",
        "8.8.8.8",
    ]);
    assert_eq!(code, 0, "{stdout}");
    assert!(!stdout.contains("Note:"), "{stdout}");
}
