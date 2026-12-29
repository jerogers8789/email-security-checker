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

- SPF: exactly one `v=spf1` record, the ending mechanism (`+all`, `?all`, `~all`, `-all`), deprecated `ptr`, and the 10-lookup limit including nested `include:` and `redirect=` lookups
- DKIM: public keys under common selectors plus any `--dkim-selector` you name; flags revoked (`p=` empty) and probably-1024-bit keys
- DMARC: exactly one `v=DMARC1` record, `p=` policy, `rua` reporting, `pct` rollout, and `sp=` subdomain policy
- MX context, including a null MX (`0 .`) for a domain that accepts no mail
- Human-readable output, JSON, and an optional Markdown report
- Separate `spf`, `dkim`, and `dmarc` commands, each with `--help` text
- Resolver failures are reported as "could not check," not as a missing record
- If the system resolver returns an empty answer with no SOA, the checker retries over DNS-over-HTTPS

## Install

Needs Bash, `dig` (Debian/Ubuntu: `dnsutils`; RHEL: `bind-utils`), and, for the DNS-over-HTTPS fallback, `curl` and `python3`.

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

Exit code `0` means no check failed, `1` means at least one check failed, and `2` means bad usage.

Score: PASS = 1, WARN = 0.5, FAIL = 0, as a percentage. Any FAIL caps the score at 69 so a high average cannot hide a failure.

### Sample output

Live run against the public test domain `example.com`:

```text
Email security check — example.com — 2026-12-29T01:48:02Z

MX records (where mail for this domain is delivered)
  [WARN] Null MX (0 .) — this domain declares it accepts no mail. Correct for a no-mail domain; wrong if anyone expects email here

SPF (which servers may send mail as this domain)
         SPF: v=spf1 -all
  [PASS] SPF present, ends in -all (hard fail for unlisted senders) — the strict, finished state

DKIM (cryptographic signature on outgoing mail)
         Selectors cannot be listed from DNS; trying common names. A miss here is not proof DKIM is absent.
  [WARN] No DKIM key found under the common selectors tried (google selector1 selector2 default k1 s1 s2). DKIM may still exist under a provider-specific selector — get it from the provider console or a sent message DKIM-Signature s= value, then re-run with --dkim-selector. If there is none, enable DKIM signing: unsigned mail increasingly lands in spam

DMARC (what receivers should do with mail that fails SPF/DKIM)
         DMARC: v=DMARC1;p=reject;sp=reject;adkim=s;aspf=s
  [PASS] DMARC policy p=reject — spoofed mail that fails alignment should be rejected. This is the finished state
  [WARN] No rua reporting address — there is no visibility into who sends as this domain or what is failing. Add rua=mailto:dmarc@example.com or a DMARC report service
         Subdomain policy sp=reject

Summary: 2 passed, 3 warnings, 0 failed — score 70/100
Result: Mostly good — no failures; review the warnings.
```

SPF-only run against the same domain:

```text
Email security check — example.com — 2026-12-29T01:48:04Z

SPF (which servers may send mail as this domain)
         SPF: v=spf1 -all
  [PASS] SPF present, ends in -all (hard fail for unlisted senders) — the strict, finished state

Summary: 1 passed, 0 warnings, 0 failed — score 100/100
Result: Good — all checks passed.
```

## Architecture

```text
email-security-checker     CLI: argument parsing, command dispatch, exit codes
lib/common.sh              PASS/WARN/FAIL helpers, JSON escaping, domain checks
lib/dns.sh                 dig lookups, with a DNS-over-HTTPS fallback
lib/checks.sh              MX, SPF, DKIM, and DMARC evaluation
lib/report.sh              score, text summary, JSON, Markdown report
tests/mock-dig             offline dig stand-in used by the unit tests
tests/test-checker.sh      unit tests; no network required
```

The CLI sources the libraries, validates the domain and options, runs the selected checks, then prints a summary. Each check calls `dns_query`, which shells out to `dig`. Unit tests put `tests/mock-dig` first on `PATH` and set `EMAIL_CHECKER_DOH=0`, so the suite never leaves the machine.

## Limitations

- DNS only. The tool does not send test mail, read message headers, or confirm that a provider is actually signing outbound mail.
- DKIM selectors cannot be listed from DNS. "No DKIM found" means no key was published under the selectors tried. Confirm the real selector from the mail provider or from a sent message's `DKIM-Signature` `s=` value.
- The SPF lookup count follows `include:` and `redirect=` records, but a lookup that fails at the resolver can still under-count.
- The 1024-bit DKIM warning is based on public-key length, not a full key parse.
- MTA-STS, TLS-RPT, BIMI, and mailbox anti-phishing settings are out of scope.
- DNS answers can be cached. Re-check after a change and allow for TTL.

## Disclaimer

This is a read-only DNS inspection aid, not a security audit, penetration test, or guarantee that a domain cannot be spoofed. Results depend on public DNS at the time of the check. Use it only on domains you are authorized to review, and confirm findings before changing mail or DNS configuration.

## Development

```bash
shellcheck -x email-security-checker tests/mock-dig tests/test-checker.sh
bash tests/test-checker.sh
```

GitHub Actions runs the same lint and test commands on push and pull request.
