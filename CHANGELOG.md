# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.1] - 2026-12-30

### Added

- `dnsgone check` reads the resolver list on Windows: the DNS servers of
  every network adapter that is up, in order of preference. `--resolver`
  is no longer needed there. The system call is made by the `ipconfig`
  crate, a new dependency on Windows only.

- `dnsgone check --timeout <seconds>` limits the whole run, 30 seconds by
  default. At the limit nothing more is sent, the report says so
  (`timed_out` in JSON, and probes that were skipped have the detail
  `not_sent`), and the verdict is never an all-clear. Before, a network
  that dropped every query could keep a run going for a few minutes.

- `dnsgone check` remarks when every resolver the machine uses is run by
  one operator, directly or through a router (`single_operator` in JSON).
  It is a note only and never changes the verdict or the exit code.
- Dataset: OpenDNS in Portugal, withdrawn on 2024-06-28 and restored on
  2024-07-23 according to Cisco. It is listed as reversed, so it shows in
  `list` and never counts as a finding.

### Changed

- The crates.io workflow uses Trusted Publishing: a token that crates.io
  issues to the workflow run and revokes when it ends. No stored token is
  left.

## [0.1.0] - 2026-12-29

First release.

### Security

- A DNS answer over TCP now has one time limit for the whole exchange. A
  resolver that sent its answer one byte at a time could hold `check` for
  hours before.
- Egress blocks in the dataset must be public address space, and
  IPv4-mapped blocks are refused.
- `check` no longer sends anything to `0.0.0.0` or `::`.

### Added

- A workflow that publishes both crates to crates.io when a GitHub release
  is published, and a packaging check in CI.
- Fuzz targets for the dataset parser, the file scanner and the date and
  address block parsers (`fuzz/`), and property tests for the DNS answer,
  resolver configuration and trace page parsers.
- `SECURITY.md`, and a release workflow that builds binaries for Linux,
  macOS and Windows with a fixed compiler, writes `SHA256SUMS`, a build
  provenance attestation and third-party licence notices, and creates a
  draft release. It first runs the whole CI workflow on the tagged commit
  and refuses a tag that is not on `main`.
- `dnsgone check` sees through a router: a local resolver is asked what it
  forwards to, using Akamai's "who asked" name and the test names that
  Quad9 and Cisco document, and is then judged like the operator behind
  it. A local resolver that fails to resolve names gives "Affected now".
- `dnsgone check --detect-country`: one HTTPS request to Cloudflare's trace
  page to learn the country. Off unless asked for. Built by the default
  `detect-country` feature; `--no-default-features` leaves out the HTTPS
  client and the TLS library.
- Dataset: operators can carry a `marker` name and `egress` address blocks,
  each with the operator's own documentation as source. Added for Quad9,
  OpenDNS and Cloudflare.
- `check --json` gains `country_source`, `forwarders` and, per resolver,
  `forwards_to`.
- `dnsgone check`, first version: reads the system resolver list (Linux,
  macOS, other Unix), probes configured resolvers that have left a country
  with one DNS query each, and gives one verdict. Supports `--country`,
  `--as-of`, `--json`, `--offline` and `--resolver`.
- `dnsgone scan`: finds withdrawn resolvers hardcoded in files and
  directories, tells settings from mentions, and exits with 1 on findings.
  Supports `--country`, `--as-of`, `--json`, `--fail-on` and `--no-ignore`.
- `dnsgone list`: prints the built-in dataset of public DNS resolvers that
  were withdrawn from a country or shut down, with `--country`, `--as-of`
  and `--json`.
- Dataset entries for Cloudflare 1.1.1.1 (Belgium), Cisco OpenDNS (Belgium,
  France), Quad9 (France), Mullvad DNS and DNS0.EU.
- Dataset sources carry a kind, the day they were read and an optional web
  archive snapshot.
- Dataset reviewed on 2026-12-22: every source was opened and checked, and
  the remaining Mullvad, DNS0.EU (ZERO, KIDS) and OpenDNS sandbox addresses
  were added.
- Dataset reviewed on 2026-12-24: OpenDNS addresses now cite Cisco's own
  list, which adds the FamilyShield IPv6 addresses and two DoH names.
- `scan --strict` for trees you do not control, and `scan --no-excerpt`.
- `scan` reads UTF-16 files that start with a byte-order mark.
- `scan` finds legacy IPv4 spellings (`1.1`, `0x01010101`, `1.1.1.01`,
  `16843009`) inside resolver settings.

### Security

Hardening from the first security review, before any release:

- A scan that could not read everything and found nothing now exits with 3
  and says `INCOMPLETE`, instead of exiting 0 (unreadable files, directories
  past the depth limit of 64, oversized ignore files).
- Ignore files larger than 64 KiB are refused; a 7 MB `.gitignore` used
  2.6 GB of memory.
- At most 100,000 findings are kept in memory and listed; all are counted.
- Column numbers are computed incrementally; a long line with many matches
  no longer costs quadratic time.
- Excerpts are a short window around the match instead of the whole line.
- Invisible and format characters (zero-width, line separators, tags) are
  escaped in output, in addition to control and bidi characters.
- Files are opened without blocking and without following a symlink swapped
  in after listing (Unix).
- The exit code no longer turns to 0 when the reader of the output goes
  away.
- A leading `*` no longer makes a line a comment, so crontab lines count as
  settings.
- CI installs a pinned version of cargo-audit.
