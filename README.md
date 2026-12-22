# dnsgone

Check whether a public DNS resolver you rely on has been withdrawn from your
country.

Several public resolvers have stopped answering clients in whole countries
after court orders, and others have shut down. Devices and configs that
hardcode them fail without an obvious explanation. `dnsgone` keeps a dated,
sourced list of those withdrawals and tells you what applies to you.

Status: early. `list` and `scan` work today. `check` (am I affected on this
network) is in progress.

## What it will and will not do

- It only reads. It never changes DNS settings or files.
- It needs no administrator rights.
- It sends no telemetry and has no update check.
- `list` and `scan` use no network at all.

## Install

dnsgone is not on crates.io yet. Until the first release, build it from a
checkout of this repository:

```sh
cargo install --locked --path crates/dnsgone
```

## Usage

### Find hardcoded resolvers

```sh
dnsgone scan                      # the current directory
dnsgone scan /etc ~/infra         # several files or directories
dnsgone scan --country BE         # only what stops working in Belgium
dnsgone scan --json               # machine-readable
```

```text
./etc/resolv.conf:1:12: setting: 1.1.1.1 (Cloudflare 1.1.1.1)
    nameserver 1.1.1.1
./k8s/pod.yaml:4:9: setting: 208.67.222.222 (Cisco OpenDNS)
    - 208.67.222.222

Found 2 settings and 0 mentions in 2 of 3 files.

Cloudflare 1.1.1.1 (1 finding)
    BE from 2027-01-09: stops in 22 days
```

Addresses are compared as addresses, not as text: `1.1.1.10` is not
`1.1.1.1`, and every spelling of `2606:4700:4700::1111` is found. DoH and DoT
hostnames such as `cloudflare-dns.com` are found too.

Each finding is a **setting** or a **mention**. A setting is a line that
configures or queries a DNS server: `nameserver 1.1.1.1`, a `dns:` list in
YAML, `"dns": [...]` in JSON, `--dns=1.1.1.1`, `dig @1.1.1.1`, a
`/dns-query` URL. Everything else is a mention, and so is anything in a
comment or in documentation. This is a heuristic over lines, not a parser for
each format, so read the findings before acting on them.

What `scan` reads: regular text files up to 5 MiB. It honours `.gitignore`,
`.ignore` and a `.dnsgoneignore` file with the same syntax (`--no-ignore`
turns that off), always skips `.git`, and does not follow symlinks inside a
directory. It cannot see settings that live outside files, such as a
router's DHCP options or a cloud console.

In CI, the exit code does the work:

```sh
dnsgone scan --country BE         # exit 1 if a setting is found
dnsgone scan --fail-on mention    # stricter: any occurrence
dnsgone scan --fail-on never      # report only
```

### Show the dataset

```sh
dnsgone list                      # everything known
dnsgone list --country BE         # one country
dnsgone list --as-of 2027-01-09   # as if it were that day
dnsgone list --json               # machine-readable
```

Exit codes: `0` success or nothing found, `1` findings, `2` usage or internal
error. Data goes to stdout, diagnostics to stderr.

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
