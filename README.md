# dnsgone

Check whether a public DNS resolver you rely on has been withdrawn from your
country.

Several public resolvers have stopped answering clients in whole countries
after court orders, and others have shut down. Devices and configs that
hardcode them fail without an obvious explanation. `dnsgone` keeps a dated,
sourced list of those withdrawals and tells you what applies to you.

Status: early. `list`, `scan` and `check` work today. `check` can now see
which resolver a home router forwards to and can look up your country; its
limits are listed below.

## What it will and will not do

- It only reads. It never changes DNS settings or files.
- It needs no administrator rights.
- It sends no telemetry and has no update check.
- `list` and `scan` use no network at all.
- `check` sends DNS queries only to resolvers your machine is already set
  to use, and only for a few fixed names: `example.com`, plus three test
  names when the resolver is a router. It prints what it is about to send
  before sending it, and `--offline` sends nothing.
- `check --detect-country` makes one HTTPS request to Cloudflare. It never
  happens unless you pass that flag.

## Install

With a Rust toolchain (1.97 or newer):

```sh
cargo install --locked dnsgone
```

Or download a binary for Linux, macOS or Windows from the
[releases page](https://github.com/adaschevici/dnsgone/releases). Each
release carries a `SHA256SUMS` file and a build provenance attestation;
[SECURITY.md](SECURITY.md) explains how to check both. The binaries are not
signed with an Apple or Microsoft certificate, so macOS Gatekeeper and
Windows SmartScreen will warn on first run.

Building from source with `cargo install` needs a C compiler, because the
TLS library used by `--detect-country` contains C and assembly code. To
build without it, and without any HTTPS or TLS code at all:

```sh
cargo install --locked --no-default-features dnsgone
```

Everything except `--detect-country` works the same in that build.

## Usage

### Am I affected

```sh
dnsgone check --country BE        # this machine, in Belgium
dnsgone check --detect-country    # ask Cloudflare which country I am in
dnsgone check                     # no country: only a probe can tell
dnsgone check --offline --country BE          # send nothing
dnsgone check --resolver 1.1.1.1 --country BE # what my router uses
dnsgone check --timeout 10                    # give up after 10 seconds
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

Behind a home router the resolver list usually holds only the router. Then
`check` asks the router what it forwards to:

```text
Verdict: AFFECTED FROM 2027-01-09 (in 11 days)

Country: BE (from --country)
Resolvers this machine is set to use (from /etc/resolv.conf):
  192.168.1.1  local resolver, forwards to Cloudflare 1.1.1.1
      stops serving BE on 2027-01-09, in 11 days
      probe: serving (NOERROR over udp)
      its queries reach the internet from 162.158.201.33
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
   run. On Windows it asks the system for the DNS servers of every network
   adapter that is up, the preferred adapter first.
2. For each configured resolver that is known to have left a country, it
   sends one DNS query for `example.com` over UDP (TCP if the answer is
   truncated), with a 3 second timeout and one retry. A refusal, a server
   failure or an Extended DNS Error 15 to 18 counts as "not serving".
3. For a local resolver such as a router (at most two), it first asks for
   `example.com`. If that fails with a refusal or a server failure, the
   verdict is "Affected now": names do not resolve on this network,
   whatever the cause. If it works, three more questions go to the router,
   each a TXT lookup of a fixed name:
   - `whoami.ds.akahelp.net`, a name run by Akamai whose answer is the
     address the question arrived from. That is the public resolver behind
     the router. It is compared with the address blocks Cloudflare
     publishes for its resolver.
   - `proto.on.quad9.net`, which only Quad9 answers.
   - `debug.opendns.com`, which only OpenDNS answers.

   The answers are used to pick the operator and are not kept or printed,
   apart from the resolver address shown above.
4. It combines all of this with the dataset and the date. The worst
   resolver decides.

Your country:

- `--country CC` is the reliable way to give it.
- `--detect-country` makes one HTTPS request to
  `https://1.1.1.1/cdn-cgi/trace`, and to
  `https://www.cloudflare.com/cdn-cgi/trace` if the first fails, and reads
  the country Cloudflare places your public address in. The certificate is
  always verified, redirects are not followed, no proxy from the
  environment is used, and nothing but a `dnsgone/VERSION` user agent is
  sent. A VPN changes the answer. Cloudflare sees your public address, as
  any website you visit does.
  The second address is a host name, so using it also makes your system
  look up `www.cloudflare.com`.
- Without either, the dataset is not applied and only a probe counts.

Limits:

- A router is only an all-clear when every question got a clear answer and
  none matched. Anything unclear stays "Inconclusive". You can always look
  up the upstream on your router and pass it with `--resolver`.
- A router with two upstream resolvers may show only the one it used during
  the check.
- Ordinary DNS is not authenticated. Someone who can forge answers on the
  path between your router and the internet can also forge the answers
  `check` relies on, in either direction. Such a person already controls
  every name your machine looks up.
- When every resolver is run by one operator, the report ends with a note
  saying so. It is a remark about a single point of failure, not a finding:
  the verdict and the exit code stay as they are. A router only counts when
  the resolver behind it was identified.
- A run takes 30 seconds at most. `--timeout <seconds>` changes that, from 1
  to 600. When the limit is reached, nothing more is sent, questions that
  were not asked or answered count as unanswered, the report says so, and
  the verdict is never "not affected". A finding that was already made
  stands.
- Cloudflare is recognised by address blocks that cover all of Cloudflare,
  so "forwards to Cloudflare 1.1.1.1" also matches Cloudflare's paid DNS
  products.
- If your router resolves names itself instead of forwarding, the address
  shown as "its queries reach the internet from" is your own public address.
- On Windows the list holds the servers of all active adapters, so a VPN
  adapter and the physical one both appear. Which of them Windows asks for
  a given name can depend on rules this tool does not read.
- Not covered: resolvers set per domain or per VPN rule, and DNS settings
  inside a browser.

A timeout proves nothing, because a network that blocks outbound DNS looks
the same, so it never turns into "not serving". Privacy: a probed resolver
sees your public IP address and a query for a fixed name, exactly as it
does for every lookup your machine already sends it. Akamai's name servers
see a query from your resolver, not from you.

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

### Fuzzing

Every parser of untrusted input is covered by property tests, which run
with `cargo test`. The parsers in the core crate also have
[cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) targets in `fuzz/`:

```sh
cargo install cargo-fuzz --locked
mkdir -p fuzz/corpus/dataset fuzz/corpus/scan fuzz/corpus/text
cargo fuzz run dataset fuzz/corpus/dataset fuzz/seeds/dataset
cargo fuzz run scan fuzz/corpus/scan fuzz/seeds/scan
cargo fuzz run text fuzz/corpus/text fuzz/seeds/text
```

`fuzz/seeds/` holds the starting inputs and is kept in the repository;
`fuzz/corpus/` is where the fuzzer saves what it finds and is not. An input
that crashes a target belongs in a regression test.

## Security

See [SECURITY.md](SECURITY.md) for how to report a vulnerability and how to
verify a release. Releases carry SHA-256 checksums, a build provenance
attestation and the licence texts of every package in the binary.

## Licence

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in this work by you, as defined in the Apache-2.0
licence, shall be dual licensed as above, without any additional terms or
conditions.
