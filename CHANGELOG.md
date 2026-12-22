# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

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
