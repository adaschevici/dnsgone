# dnsgone

Check whether a public DNS resolver you rely on has been withdrawn from your
country.

Several public resolvers have stopped answering clients in whole countries
after court orders, and others have shut down. Devices and configs that
hardcode them fail without an obvious explanation. `dnsgone` keeps a dated,
sourced list of those withdrawals and tells you what applies to you.

Status: early. `list`, `scan` and a first version of `check` work today.
`check` does not yet detect your country or see through a router; see below.

## What it will and will not do

- It only reads. It never changes DNS settings or files.
- It needs no administrator rights.
- It sends no telemetry and has no update check.
- `list` and `scan` use no network at all.
- `check` sends at most one DNS query for `example.com` to each resolver
  your machine is already set to use, and only to resolvers that are known
  to have left a country. It prints the addresses before it sends anything,
  and `--offline` sends nothing.

## Install

dnsgone is not on crates.io yet. Until the first release, build it from a
checkout of this repository:

```sh
cargo install --locked --path crates/dnsgone
```

## Usage

### Am I affected

```sh
dnsgone check --country BE        # this machine, in Belgium
dnsgone check                     # no country: only a probe can tell
dnsgone check --offline --country BE          # send nothing
dnsgone check --resolver 1.1.1.1 --country BE # what my router uses
dnsgone check --json
```

```text
Verdict: AFFECTED FROM 2027-01-09 (in 14 days)

Country: BE (from --country)
Resolvers this machine is set to use (from /etc/resolv.conf):
  1.1.1.1  Cloudflare 1.1.1.1
      stops serving BE on 2027-01-09, in 14 days
      probe: serving (NOERROR over udp)

Replace the resolver before that date. `dnsgone list` shows which resolvers
have left which country.
```

| Verdict | Meaning | Exit code |
| --- | --- | --- |
| Affected now | A configured resolver does not serve you today | 1 |
| Affected from DATE | A configured resolver leaves your country on that day | 0 |
| At risk | Listed as withdrawn from your country, yet it still answers here | 0 |
| Not affected | No configured resolver is known to be withdrawn here | 0 |
| Inconclusive | Part of the picture is missing, so there is no all-clear | 3 |

How it decides:

1. It reads the resolver list from `/etc/resolv.conf`, or on Linux with
   systemd-resolved from `/run/systemd/resolve/resolv.conf`. No command is
   run. On Windows, pass the addresses with `--resolver` for now.
2. For each configured resolver that is known to have left a country, it
   sends one DNS query for `example.com` over UDP (TCP if the answer is
   truncated), with a 3 second timeout and one retry. A refusal, a server
   failure or an Extended DNS Error 15 to 18 counts as "not serving".
3. It combines both with the dataset and the date. The worst resolver
   decides.

What it cannot see yet:

- **Your country.** Pass `--country`. Without it, the dataset is not applied
  and only a probe result counts.
- **What your router forwards to.** If the list holds only a local address
  such as `192.168.1.1`, the verdict is "Inconclusive", never "Not
  affected". Look up the upstream on your router and pass it with
  `--resolver`.
- Resolvers set per interface or per VPN, and DNS settings inside a browser.

A timeout proves nothing, because a network that blocks outbound DNS looks
the same, so it never turns into "not serving". Privacy: the probed
resolver sees your public IP address and a query for `example.com`, exactly
as it does for every lookup your machine already sends it.

### Find hardcoded resolvers

```sh
dnsgone scan                      # the current directory
dnsgone scan /etc ~/infra         # several files or directories
dnsgone scan --country BE         # only what stops working in Belgium
dnsgone scan --json               # machine-readable
dnsgone scan --strict ./vendor    # a tree you do not control
dnsgone scan --no-excerpt         # do not print the matching lines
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
hostnames such as `cloudflare-dns.com` are found too. The old spellings that
C resolvers still accept (`1.1`, `0x01010101`, `1.1.1.01`, `16843009`) are
found when they sit in a resolver setting; elsewhere they are too likely to
be a version or a count, so they are not reported.

Each finding is a **setting** or a **mention**. A setting is a line that
configures or queries a DNS server: `nameserver 1.1.1.1`, a `dns:` list in
YAML, `"dns": [...]` in JSON, `--dns=1.1.1.1`, `dig @1.1.1.1`, a
`/dns-query` URL. Everything else is a mention, and so is anything in a
comment or in documentation. This is a heuristic over lines, not a parser for
each format, so read the findings before acting on them.

What `scan` reads: regular text files up to 5 MiB, in UTF-8 or in UTF-16
with a byte-order mark, in directories up to 64 levels deep. It honours
`.gitignore`, `.ignore` and a `.dnsgoneignore` file with the same syntax
(`--no-ignore` turns that off; ignore files over 64 KiB are refused), always
skips `.git`, and does not follow symlinks inside a directory. It cannot see
settings that live outside files, such as a router's DHCP options or a cloud
console.

Each finding shows a short window of its line: up to 48 characters before
the match and 12 after. Lines in config files can hold credentials, so if
the output goes to a shared log, use `--no-excerpt`.

If `scan` could not look at everything (a file it may not read, a directory
past the depth limit, an oversized ignore file) and found nothing, it says
`INCOMPLETE` and exits with 3 instead of reporting an all-clear.

#### Trees you do not control

`scan` is a lint for your own files. By default it trusts the tree: an
ignore file, a comment marker, a `.txt` extension or a NUL byte can hide a
resolver or turn a setting into a mention. `--strict` removes that trust:
ignore files are not honoured, files with NUL bytes are scanned, any mention
fails, and a file over the size limit makes the scan incomplete. Even then
it is a text search. It does not find an address that is assembled at run
time, encoded, or split across lines, so it is not a control against someone
who is trying to hide one.

In CI, the exit code does the work:

```sh
dnsgone scan --country BE         # exit 1 if a setting is found
dnsgone scan --fail-on mention    # stricter: any occurrence
dnsgone scan --fail-on never      # report only
dnsgone scan --strict             # any occurrence, and trust nothing in the tree
```

The exit code is decided before the report is printed, so
`dnsgone scan | head` still fails when there are findings.

### Show the dataset

```sh
dnsgone list                      # everything known
dnsgone list --country BE         # one country
dnsgone list --as-of 2027-01-09   # as if it were that day
dnsgone list --json               # machine-readable
```

Exit codes: `0` success, nothing found or not affected; `1` findings or
affected now; `2` usage or internal error; `3` nothing found but the scan
was incomplete, or the check was inconclusive. Data goes to stdout,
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
