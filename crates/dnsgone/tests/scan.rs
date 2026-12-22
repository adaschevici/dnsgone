//! End-to-end tests of `dnsgone scan` on temporary directory trees.

// Helper functions outside #[test] are not covered by clippy.toml.
#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::Path;

use assert_cmd::Command;
use tempfile::TempDir;

fn dnsgone() -> Command {
    Command::cargo_bin("dnsgone").unwrap()
}

fn write(root: &Path, rel: &str, content: impl AsRef<[u8]>) {
    let path = root.join(rel);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, content).unwrap();
}

/// Runs `dnsgone scan` inside `dir` and returns (exit code, stdout, stderr).
fn scan(dir: &Path, args: &[&str]) -> (i32, String, String) {
    let output = dnsgone()
        .current_dir(dir)
        .arg("scan")
        .args(["--as-of", "2026-12-18"])
        .args(args)
        .output()
        .unwrap();
    (
        output.status.code().unwrap(),
        String::from_utf8(output.stdout).unwrap(),
        String::from_utf8(output.stderr).unwrap(),
    )
}

fn json(dir: &Path, args: &[&str]) -> (i32, serde_json::Value) {
    let mut all = vec!["--json"];
    all.extend_from_slice(args);
    let (code, stdout, _) = scan(dir, &all);
    (code, serde_json::from_str(&stdout).unwrap())
}

fn sample_tree() -> TempDir {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    write(
        root,
        "etc/resolv.conf",
        "search lan\nnameserver 1.1.1.1\nnameserver 192.168.1.1\n",
    );
    write(
        root,
        "docker-compose.yml",
        "services:\n  web:\n    dns:\n      - 1.0.0.1\n      - 9.9.9.9\n",
    );
    write(
        root,
        "README.md",
        "We used to recommend `nameserver 1.1.1.1`.\n",
    );
    write(
        root,
        "src/clean.rs",
        "fn main() { println!(\"8.8.8.8\"); }\n",
    );
    write(root, ".env", "DOH_URL=https://dns.mullvad.net/dns-query\n");
    dir
}

#[test]
fn finds_settings_and_mentions_and_exits_1() {
    let dir = sample_tree();
    let (code, stdout, stderr) = scan(dir.path(), &[]);
    assert_eq!(code, 1, "{stdout}{stderr}");
    assert!(stderr.is_empty(), "{stderr}");

    let sep = std::path::MAIN_SEPARATOR;
    assert!(stdout.contains(&format!(
        ".{sep}etc{sep}resolv.conf:2:12: setting: 1.1.1.1 (Cloudflare 1.1.1.1)\n    nameserver 1.1.1.1"
    )), "{stdout}");
    assert!(stdout.contains("docker-compose.yml:4:9: setting: 1.0.0.1"));
    assert!(stdout.contains("docker-compose.yml:5:9: setting: 9.9.9.9 (Quad9)"));
    assert!(stdout.contains("README.md:1:34: mention: 1.1.1.1"));
    assert!(stdout.contains(".env:1:17: setting: dns.mullvad.net"));
    assert!(!stdout.contains("clean.rs"));
    assert!(!stdout.contains("192.168.1.1:"));

    assert!(stdout.contains("Found 4 settings and 1 mention in 4 of 5 files."));
    assert!(stdout.contains("BE from 2027-01-09: stops in 22 days"));
    assert!(stdout.contains("FR from 2026-11-24: already stopped"));
    assert!(stdout.contains("shut down everywhere on 2026-11-02"));
}

#[test]
fn country_filter_drops_resolvers_that_still_serve_it() {
    let dir = sample_tree();
    let (code, report) = json(dir.path(), &["--country", "be"]);
    assert_eq!(code, 1);
    let operators: Vec<_> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["operator"].as_str().unwrap())
        .collect();
    // Quad9 serves Belgium; Mullvad is gone everywhere.
    assert!(!operators.contains(&"quad9"));
    assert!(operators.contains(&"cloudflare"));
    assert!(operators.contains(&"mullvad"));
    assert_eq!(report["country"], "BE");
}

#[test]
fn json_report_has_positions_stats_and_operator_summary() {
    let dir = sample_tree();
    let (_, report) = json(dir.path(), &["etc"]);
    assert_eq!(report["format"], 1);
    assert_eq!(report["as_of"], "2026-12-18");
    let findings = report["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1);
    let f = &findings[0];
    assert!(f["path"].as_str().unwrap().ends_with("resolv.conf"));
    assert_eq!(f["line"], 2);
    assert_eq!(f["column"], 12);
    assert_eq!(f["text"], "1.1.1.1");
    assert_eq!(f["kind"], "address");
    assert_eq!(f["confidence"], "config");
    assert_eq!(f["operator"], "cloudflare");
    assert_eq!(f["excerpt"], "nameserver 1.1.1.1");
    assert_eq!(report["stats"]["files_scanned"], 1);
    assert_eq!(report["stats"]["config_findings"], 1);
    let op = &report["operators"][0];
    assert_eq!(op["operator"], "cloudflare");
    assert_eq!(op["findings"], 1);
    assert_eq!(op["withdrawals"][0]["country"], "BE");
    assert_eq!(op["withdrawals"][0]["phase"]["state"], "pending");
    assert_eq!(op["withdrawals"][0]["phase"]["days_left"], 22);
}

#[test]
fn fail_on_controls_the_exit_code() {
    let dir = TempDir::new().unwrap();
    write(dir.path(), "README.md", "see 1.1.1.1\n");
    assert_eq!(
        scan(dir.path(), &[]).0,
        0,
        "a mention alone passes by default"
    );
    assert_eq!(scan(dir.path(), &["--fail-on", "mention"]).0, 1);
    assert_eq!(scan(dir.path(), &["--fail-on", "never"]).0, 0);

    write(dir.path(), "resolv.conf", "nameserver 1.1.1.1\n");
    assert_eq!(scan(dir.path(), &[]).0, 1);
    assert_eq!(scan(dir.path(), &["--fail-on", "never"]).0, 0);
}

#[test]
fn clean_tree_exits_0_and_says_so() {
    let dir = TempDir::new().unwrap();
    write(
        dir.path(),
        "resolv.conf",
        "nameserver 192.168.1.1\nnameserver 1.1.1.10\n",
    );
    let (code, stdout, _) = scan(dir.path(), &[]);
    assert_eq!(code, 0);
    assert_eq!(stdout, "No withdrawn resolvers found in 1 file.\n");
}

#[test]
fn a_single_file_can_be_scanned() {
    let dir = sample_tree();
    let (code, stdout, _) = scan(dir.path(), &["etc/resolv.conf"]);
    assert_eq!(code, 1);
    assert!(stdout.contains("Found 1 setting and 0 mentions in 1 of 1 file."));
}

#[test]
fn missing_path_is_an_error_not_a_clean_result() {
    let dir = TempDir::new().unwrap();
    let (code, stdout, stderr) = scan(dir.path(), &["does-not-exist"]);
    assert_eq!(code, 2);
    assert!(stdout.is_empty());
    assert!(stderr.contains("does-not-exist"));
}

#[test]
fn binary_and_oversized_files_are_skipped_and_counted() {
    let dir = TempDir::new().unwrap();
    write(dir.path(), "blob.bin", b"\x7fELF\0\0nameserver 1.1.1.1\n");
    let mut big = b"nameserver 1.1.1.1\n".to_vec();
    big.resize(5 * 1024 * 1024 + 1, b'#');
    write(dir.path(), "big.conf", big);
    write(
        dir.path(),
        "latin1.conf",
        b"# r\xe9solveur\nnameserver 1.1.1.1\n",
    );

    let (code, report) = json(dir.path(), &[]);
    assert_eq!(code, 1);
    assert_eq!(report["stats"]["skipped_binary"], 1);
    assert_eq!(report["stats"]["skipped_large"], 1);
    assert_eq!(report["stats"]["files_scanned"], 1);
    // Invalid UTF-8 is read lossily, not skipped.
    assert!(
        report["findings"][0]["path"]
            .as_str()
            .unwrap()
            .ends_with("latin1.conf")
    );

    let (_, stdout, _) = scan(dir.path(), &[]);
    assert!(stdout.contains("Skipped: 1 binary, 1 too large (size limit 5 MiB)."));
}

#[test]
fn ignore_files_are_honoured_unless_disabled() {
    let dir = TempDir::new().unwrap();
    write(dir.path(), ".dnsgoneignore", "fixtures/\n");
    write(dir.path(), "fixtures/resolv.conf", "nameserver 1.1.1.1\n");
    write(dir.path(), ".git/config", "nameserver 1.1.1.1\n");
    assert_eq!(scan(dir.path(), &[]).0, 0);

    let (code, report) = json(dir.path(), &["--no-ignore"]);
    assert_eq!(code, 1);
    let findings = report["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1, "the .git directory is never scanned");
    assert!(findings[0]["path"].as_str().unwrap().contains("fixtures"));
}

#[test]
fn terminal_escapes_in_file_content_are_neutralised() {
    let dir = TempDir::new().unwrap();
    write(
        dir.path(),
        "evil.conf",
        "dns = 1.1.1.1 \x1b[2J\x1b[31mowned\u{202e}\n",
    );
    let (_, stdout, _) = scan(dir.path(), &[]);
    assert!(!stdout.contains('\x1b'));
    assert!(!stdout.contains('\u{202e}'));
    assert!(stdout.contains("\\u{1b}[2J"));
}

#[cfg(unix)]
mod unix {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn symlinks_inside_a_tree_are_not_followed() {
        let outside = TempDir::new().unwrap();
        write(outside.path(), "secret/resolv.conf", "nameserver 1.1.1.1\n");
        let dir = TempDir::new().unwrap();
        write(dir.path(), "ok.txt", "nothing\n");
        symlink(outside.path().join("secret"), dir.path().join("link-dir")).unwrap();
        symlink(
            outside.path().join("secret/resolv.conf"),
            dir.path().join("link-file"),
        )
        .unwrap();

        let (code, report) = json(dir.path(), &[]);
        assert_eq!(code, 0);
        assert_eq!(report["findings"].as_array().unwrap().len(), 0);
        assert_eq!(report["stats"]["skipped_symlinks"], 2);
    }

    #[test]
    fn a_symlink_named_on_the_command_line_is_followed() {
        let target = TempDir::new().unwrap();
        write(target.path(), "stub-resolv.conf", "nameserver 1.1.1.1\n");
        let dir = TempDir::new().unwrap();
        symlink(
            target.path().join("stub-resolv.conf"),
            dir.path().join("resolv.conf"),
        )
        .unwrap();
        let (code, stdout, _) = scan(dir.path(), &["resolv.conf"]);
        assert_eq!(code, 1, "{stdout}");
        assert!(stdout.contains("setting: 1.1.1.1"));
    }

    #[test]
    fn unreadable_files_are_warned_about_and_counted() {
        let dir = TempDir::new().unwrap();
        write(dir.path(), "locked.conf", "nameserver 1.1.1.1\n");
        write(dir.path(), "open.conf", "nameserver 1.0.0.1\n");
        let locked = dir.path().join("locked.conf");
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        if fs::read(&locked).is_ok() {
            // Running as root: permissions do not apply, nothing to test.
            return;
        }
        let (code, stdout, stderr) = scan(dir.path(), &[]);
        assert_eq!(code, 1);
        assert!(stderr.contains("dnsgone: warning:") && stderr.contains("locked.conf"));
        assert!(stdout.contains("1 unreadable"));
        assert!(stdout.contains("open.conf"));
    }
}
