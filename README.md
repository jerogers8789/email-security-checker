# email-security-checker

Read-only command-line checks for a domain's published SPF, DKIM, and DMARC records.

Author: Jeremiah Rogers, Oak Glen Tech Solutions

## What it does

Email authentication tells receiving mail servers whether a message that claims to come from a domain was actually sent by a server that domain authorized, and what to do when that proof is missing.

- **SPF** publishes the servers allowed to send mail for the domain.
- **DKIM** publishes a public key so receivers can verify a cryptographic signature on the message.
- **DMARC** ties those checks to the visible From domain and tells receivers whether to monitor, quarantine, or reject mail that fails.

Without these records, anyone can send mail that looks like it came from the domain, and legitimate mail is more likely to land in spam. This tool reads the public DNS records and reports what is present, what is weak, and what is missing. It does not change DNS and it does not send mail.

## Features

- SPF: case-insensitive mechanisms, qualifier handling, stop at the first `all`, follow `redirect=` when there is no `all`, and fail on missing, duplicate, or looping includes and on more than 10 lookups
- DKIM: parse each tag, accept dotted selectors, report each named selector separately, decode RSA and Ed25519 keys, and distinguish a revoked key from a missing one
- DMARC: require `v=DMARC1`, accept whitespace around `=`, validate `p`/`sp`/`np`/`rua`/`pct`/`t`, treat a missing `p` as `none`, and inherit a parent policy with the RFC 9989 tree walk
- MX context, including null MX and the implicit-MX address fallback
- Human-readable output, JSON, and an optional Markdown report that is not overwritten unless `--force` is passed
- Separate `spf`, `dkim`, and `dmarc` commands, each with its own `--help` text
- Resolver failures produce an inconclusive result and exit code 3
- If the system resolver returns an empty answer with no SOA, and `--server` was not set, the checker retries over DNS-over-HTTPS at dns.google

## Install

Needs Bash, `dig` (Debian/Ubuntu: `dnsutils`; RHEL: `bind-utils`), `python3`, and, for the DNS-over-HTTPS fallback, `curl`.

```bash
git clone https://github.com/jerogers8789/email-security-checker.git
cd email-security-checker
chmod +x email-security-checker
./email-security-checker --help
```

## Usage

```bash
./email-security-checker example.com
./email-security-checker spf example.com
./email-security-checker dkim --dkim-selector selector1 example.com
./email-security-checker dmarc --json example.com
./email-security-checker example.com --server 8.8.8.8 --report email.md
```

Exit code `0` means no check failed and every DNS query completed, `1` means at least one check failed, `2` means bad usage, and `3` means the result is inconclusive because a DNS query failed.

Score: PASS = 1, WARN = 0.5, FAIL = 0, as a percentage. Any FAIL caps the score at 69 so a high average cannot hide a failure.

### Sample output

Live run against the public test domain `example.com`:

```text
Email security check — example.com — 2026-12-29T02:00:23Z

MX records (where mail for this domain is delivered)
  [WARN] Null MX (0 .) — this domain declares it accepts no mail. Correct for a no-mail domain; wrong if anyone expects email here

SPF (which servers may send mail as this domain)
         SPF: v=spf1 -all
  [PASS] SPF present, ends in -all (hard fail for unlisted senders) — the strict, finished state

DKIM (cryptographic signature on outgoing mail)
         Selectors cannot be listed from DNS; trying common names. A miss here is not proof DKIM is absent.
  [WARN] DKIM selector google has an empty p= (revoked key) — fine if retired deliberately; remove stale selectors to avoid confusion
  [WARN] DKIM selector selector1 has an empty p= (revoked key) — fine if retired deliberately; remove stale selectors to avoid confusion
  [WARN] DKIM selector selector2 has an empty p= (revoked key) — fine if retired deliberately; remove stale selectors to avoid confusion
  [WARN] DKIM selector default has an empty p= (revoked key) — fine if retired deliberately; remove stale selectors to avoid confusion
  [WARN] DKIM selector k1 has an empty p= (revoked key) — fine if retired deliberately; remove stale selectors to avoid confusion
  [WARN] DKIM selector s1 has an empty p= (revoked key) — fine if retired deliberately; remove stale selectors to avoid confusion
  [WARN] DKIM selector s2 has an empty p= (revoked key) — fine if retired deliberately; remove stale selectors to avoid confusion
  [WARN] Every DKIM key found under the selectors tried is revoked — publish a current key or remove the stale selectors

DMARC (what receivers should do with mail that fails SPF/DKIM)
         DMARC: v=DMARC1;p=reject;sp=reject;adkim=s;aspf=s
  [PASS] DMARC policy reject — spoofed mail that fails alignment should be rejected
  [WARN] No rua reporting address — there is no visibility into who sends as this domain or what is failing. Add rua=mailto:dmarc@example.com or a DMARC report service
         Subdomain policy sp=reject

Summary: 2 passed, 10 warnings, 0 failed — score 58/100
Result: Mostly good — no failures; review the warnings.
```

SPF-only run against the same domain:

```bash
./email-security-checker spf example.com
```

```text
SPF (which servers may send mail as this domain)
         SPF: v=spf1 -all
  [PASS] SPF present, ends in -all (hard fail for unlisted senders) — the strict, finished state
```

## Architecture

```text
email-security-checker     CLI: argument parsing, command dispatch, exit codes
lib/common.sh              PASS/WARN/FAIL helpers, validation, output sanitizing
lib/dns.sh                 cached dig lookups, query budget, optional DoH fallback
lib/checks.sh              MX, SPF, DKIM, and DMARC evaluation
lib/dkim_key.py            DKIM public-key decode and size check
lib/report.sh              score, text summary, JSON, Markdown report
tests/mock-dig             offline dig stand-in used by the unit tests
tests/mock-curl            offline DoH stand-in used by the unit tests
tests/test-checker.sh      unit tests; no network required
```

The CLI resolves its own path, including when invoked through a symlink, then sources the libraries. Each check calls `dns_query`, which shells out to `dig`, caches the answer, and counts the query against a global budget. Unit tests put the mock `dig` and `curl` binaries first on `PATH` and set `EMAIL_CHECKER_DOH=0` unless a test is specifically covering the fallback.

## Limitations

- DNS only. The tool does not send test mail, read message headers, or confirm that a provider is actually signing outbound mail.
- DKIM selectors cannot be listed from DNS. A miss on the common selectors is not proof that DKIM is absent. Confirm the real selector from the mail provider or from a sent message's `DKIM-Signature` `s=` value.
- SPF macros such as `%{d}` are reported as a warning. They are not expanded.
- The DMARC tree walk is bounded to eight queries, matching RFC 9989. It does not implement the full public-suffix organizational-domain algorithm beyond that walk.
- MTA-STS, TLS-RPT, BIMI, and mailbox anti-phishing settings are out of scope.
- DNS answers can be cached. Re-check after a change and allow for TTL.

## Disclaimer

This is a read-only DNS inspection aid, not a security audit, penetration test, or guarantee that a domain cannot be spoofed. Results depend on public DNS at the time of the check. Use it only on domains you are authorized to review, and confirm findings before changing mail or DNS configuration.

## Development

```bash
shellcheck -x email-security-checker lib/*.sh tests/mock-dig tests/mock-curl tests/test-checker.sh
bash tests/test-checker.sh
```

GitHub Actions runs the same lint and test commands on pull requests and on pushes to `main`.
