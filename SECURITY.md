# Security policy

## Reporting a vulnerability

Please report security problems privately, not in a public issue.

Use GitHub's private reporting for this repository: open the **Security**
tab, choose **Advisories**, then **Report a vulnerability**. Include the
version (`dnsgone --version`), the platform, what you ran and what
happened. A file or a captured DNS answer that triggers the problem helps
most.

You can expect a first answer within a week. Please allow time for a fix
before publishing details; you will be credited in the advisory unless you
prefer otherwise.

## Supported versions

Only the latest release receives fixes. The project is young and has no
long-term support branches.

## What counts

dnsgone reads files and DNS answers it has no reason to trust, so these are
treated as vulnerabilities:

- A crash, hang or unbounded memory use caused by a scanned file, a
  resolver configuration file, a DNS answer or an HTTPS response.
- Reading or following something it should not: symbolic links, devices,
  paths outside what was asked for.
- Terminal escape sequences or control characters from untrusted input
  reaching the terminal.
- Any network traffic other than what the README describes, or any request
  sent without being announced first.
- A TLS connection accepted without a valid certificate.
- A problem in the release process that lets a published binary differ
  from the tagged source.

A wrong verdict is a bug with high priority, and a wrong "Not affected" in
particular, but it is handled in the open as a normal issue unless someone
can cause it on purpose from outside the machine.

Outside the scope: an attacker who already controls the machine, its
resolver configuration or its local resolver. Such an attacker controls all
of the machine's DNS, with or without dnsgone.

## How the tool limits damage

- It only reads. It changes no settings and writes no files.
- It needs no administrator rights and runs no other program.
- `unsafe` code is forbidden in both crates.
- `list` and `scan` use no network. `check` sends a fixed set of DNS
  questions to resolvers the machine already uses, and makes an HTTPS
  request only with `--detect-country`.
- Every parser of untrusted input has size limits and is covered by
  property tests or fuzz targets (see `fuzz/`).
- Dependencies are locked, checked against the RustSec advisory database
  and limited to an allow-list of licences on every push.

## Verifying a release

Each release carries a `SHA256SUMS` file and a build provenance
attestation made by GitHub Actions.

```sh
sha256sum --check --ignore-missing SHA256SUMS        # Linux
shasum -a 256 --check --ignore-missing SHA256SUMS    # macOS
```

On Windows, `Get-FileHash` in PowerShell prints the SHA-256 of a file to
compare with the line in `SHA256SUMS`.

The checksums show that the download is intact. The attestation shows where
it was built. With the [GitHub CLI](https://cli.github.com/):

```sh
gh attestation verify dnsgone-*.tar.gz --repo OWNER/REPOSITORY
```

The command confirms that the archive was built by this repository's
release workflow from the tagged commit. Without the GitHub CLI, the same
attestations are listed in the repository under **Actions**, then
**Attestations**, where each entry shows the SHA-256 of the file it covers.

Replace `adaschevici/dnsgone` with the path of this repository on GitHub. The
second command confirms that the archive was built by this repository's
release workflow from the tagged commit.

The binaries are not signed with an Apple or Microsoft certificate, so
macOS Gatekeeper and Windows SmartScreen will warn about them. Building
from source with `cargo install` avoids that.
