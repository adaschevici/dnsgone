# dnsgone

Check whether a public DNS resolver you rely on has been withdrawn from your
country.

Several public resolvers have stopped answering clients in whole countries
after court orders, and others have shut down. Devices and configs that
hardcode them fail without an obvious explanation. `dnsgone` keeps a dated,
sourced list of those withdrawals and tells you what applies to you.

Status: early. `list` works today. `scan` (find hardcoded resolvers in files)
and `check` (am I affected on this network) are in progress.

## What it will and will not do

- It only reads. It never changes DNS settings or files.
- It needs no administrator rights.
- It sends no telemetry and has no update check.
- `list` uses no network at all.

## Install

dnsgone is not on crates.io yet. Until the first release, build it from a
checkout of this repository:

```sh
cargo install --locked --path crates/dnsgone
```

## Usage

```sh
dnsgone list                      # everything known
dnsgone list --country BE         # one country
dnsgone list --as-of 2027-01-09   # as if it were that day
dnsgone list --json               # machine-readable
```

Exit codes: `0` success, `2` usage or internal error. Data goes to stdout,
diagnostics to stderr.

## The dataset

The list lives in
[`crates/dnsgone-core/data/resolvers.toml`](crates/dnsgone-core/data/resolvers.toml)
and is compiled into the binary. Nothing is fetched at run time.

Every entry carries its evidence: the operator's own notice, or at least two
independent reports. Each source records the day it was read and can carry an
`archived` link to a snapshot at web.archive.org or archive.ph, so the
evidence survives if the original page moves or is deleted. The file's git
history shows who added what and when.

Corrections and additions are welcome as pull requests. Please include the
source, the date you read it, and an archive snapshot.

## Building from source

```sh
cargo test --workspace
cargo build --release -p dnsgone
```

Development uses the nightly toolchain named in `rust-toolchain.toml`. The
code uses no unstable features and also builds on stable Rust 1.97 or newer;
CI checks both.

## Licence

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in this work by you, as defined in the Apache-2.0
licence, shall be dual licensed as above, without any additional terms or
conditions.
