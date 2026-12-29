#!/usr/bin/env bash
# Offline unit tests for email-security-checker. DNS is mocked; nothing is queried.
set -u

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CHECKER="${ROOT}/email-security-checker"
PASS=0
FAILED=0

check() {
  local name="$1"
  shift
  if "$@"; then
    PASS=$((PASS + 1))
    printf 'ok   - %s\n' "$name"
  else
    FAILED=$((FAILED + 1))
    printf 'FAIL - %s\n' "$name"
  fi
}

assert_eq() {
  local name="$1"
  local expected="$2"
  local actual="$3"
  if [ "$expected" = "$actual" ]; then
    PASS=$((PASS + 1))
    printf 'ok   - %s\n' "$name"
  else
    FAILED=$((FAILED + 1))
    printf 'FAIL - %s (expected %s, got %s)\n' "$name" "$expected" "$actual"
  fi
}

WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT
MOCK_BIN="${WORKDIR}/bin"
mkdir -p "$MOCK_BIN"
cp "${ROOT}/tests/mock-dig" "${MOCK_BIN}/dig"
chmod +x "${MOCK_BIN}/dig" "${CHECKER}"

# Keep every lookup on the mock resolver. DoH stays off so the suite is offline.
export PATH="${MOCK_BIN}:${PATH}"
export EMAIL_CHECKER_DOH=0

write_fixture() {
  local dir="$1"
  local file="$2"
  shift 2
  mkdir -p "$dir"
  printf '%s\n' "$@" >"${dir}/${file}"
}

nodata() {
  local dir="$1"
  local file="$2"
  write_fixture "$dir" "$file" "NOERROR" "SOA:ns.example.com. hostmaster.example.com. 1 7200 3600 1209600 300"
}

run_checker() {
  local dir="$1"
  shift
  MOCK_DNS_DIR="$dir" bash "$CHECKER" "$@"
}

# --- CLI ---
bash -n "$CHECKER"
check "bash -n email-security-checker" test $? -eq 0
bash -n "${ROOT}/lib/common.sh"
check "bash -n lib/common.sh" test $? -eq 0
bash -n "${ROOT}/lib/dns.sh"
check "bash -n lib/dns.sh" test $? -eq 0
bash -n "${ROOT}/lib/checks.sh"
check "bash -n lib/checks.sh" test $? -eq 0
bash -n "${ROOT}/lib/report.sh"
check "bash -n lib/report.sh" test $? -eq 0

help_out="$(bash "$CHECKER" --help)"
check "help mentions SPF" grep -q "SPF looks for exactly one" <<<"$help_out"
check "help mentions DKIM" grep -q "DKIM looks for public keys" <<<"$help_out"
check "help mentions DMARC" grep -q "DMARC looks for exactly one" <<<"$help_out"
check "help lists spf command" grep -q "spf      Check the SPF record only" <<<"$help_out"
check "help lists dkim command" grep -q "dkim     Check DKIM public keys only" <<<"$help_out"
check "help lists dmarc command" grep -q "dmarc    Check the DMARC policy" <<<"$help_out"

version_out="$(bash "$CHECKER" --version)"
assert_eq "version" "email-security-checker 1.0.0" "$version_out"

bash "$CHECKER" >/dev/null 2>&1
assert_eq "missing domain exits 2" "2" "$?"
bash "$CHECKER" "not a domain" >/dev/null 2>&1
assert_eq "invalid domain exits 2" "2" "$?"
bash "$CHECKER" --no-such-option example.com >/dev/null 2>&1
assert_eq "unknown option exits 2" "2" "$?"
bash "$CHECKER" --dkim-selector "bad selector" example.com >/dev/null 2>&1
assert_eq "invalid selector exits 2" "2" "$?"

# --- healthy domain ---
GOOD="${WORKDIR}/good"
write_fixture "$GOOD" "MX_example.com" "NOERROR" "10 mail.example.com."
write_fixture "$GOOD" "TXT_example.com" "NOERROR" '"v=spf1 include:_spf.example.net -all"'
write_fixture "$GOOD" "TXT__spf.example.net" "NOERROR" '"v=spf1 ip4:192.0.2.10 -all"'
write_fixture "$GOOD" "TXT_selector1._domainkey.example.com" "NOERROR" \
  '"v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0Z3VS5JJcds3xfn3"'
# Pad the key so the length heuristic treats it as 2048-bit.
python3 - <<PY
from pathlib import Path
p = Path("${GOOD}/TXT_selector1._domainkey.example.com")
key = "A" * 392
p.write_text('NOERROR\n"v=DKIM1; k=rsa; p=' + key + '"\n')
PY
write_fixture "$GOOD" "TXT__dmarc.example.com" "NOERROR" \
  '"v=DMARC1; p=reject; rua=mailto:dmarc@example.com"'
for sel in google selector2 default k1 s1 s2; do
  nodata "$GOOD" "TXT_${sel}._domainkey.example.com"
done

good_out="$(run_checker "$GOOD" example.com)"
good_rc=$?
assert_eq "healthy domain exits 0" "0" "$good_rc"
check "healthy SPF pass" grep -q "\[PASS\] SPF present, ends in -all" <<<"$good_out"
check "healthy DKIM pass" grep -q "\[PASS\] DKIM public key" <<<"$good_out"
check "healthy DMARC reject" grep -q "\[PASS\] DMARC policy p=reject" <<<"$good_out"
check "healthy DMARC rua" grep -q "\[PASS\] Aggregate reports" <<<"$good_out"
check "healthy MX pass" grep -q "\[PASS\] MX records present" <<<"$good_out"

spf_only="$(run_checker "$GOOD" spf example.com)"
if grep -q "DMARC (" <<<"$spf_only"; then
  check "spf command omits DMARC section" false
else
  check "spf command omits DMARC section" true
fi
check "spf command reports SPF" grep -q "SPF present" <<<"$spf_only"

# --- SPF failures and warnings ---
SPF_PLUS="${WORKDIR}/spf-plus"
write_fixture "$SPF_PLUS" "TXT_bad.example" "NOERROR" '"v=spf1 +all"'
plus_out="$(run_checker "$SPF_PLUS" spf bad.example)"
plus_rc=$?
assert_eq "SPF +all exits 1" "1" "$plus_rc"
check "SPF +all fails" grep -q "\[FAIL\] SPF ends in +all" <<<"$plus_out"

SPF_NONE="${WORKDIR}/spf-none"
nodata "$SPF_NONE" "TXT_bad.example"
none_out="$(run_checker "$SPF_NONE" spf bad.example)"
check "missing SPF fails" grep -q "\[FAIL\] No SPF record" <<<"$none_out"

SPF_DUP="${WORKDIR}/spf-dup"
write_fixture "$SPF_DUP" "TXT_bad.example" "NOERROR" '"v=spf1 -all"' '"v=spf1 ~all"'
dup_out="$(run_checker "$SPF_DUP" spf bad.example)"
check "duplicate SPF fails" grep -q "\[FAIL\] 2 SPF records" <<<"$dup_out"

SPF_PTR="${WORKDIR}/spf-ptr"
write_fixture "$SPF_PTR" "TXT_bad.example" "NOERROR" '"v=spf1 ptr ~all"'
ptr_out="$(run_checker "$SPF_PTR" spf bad.example)"
ptr_rc=$?
assert_eq "SPF ptr warning exits 0" "0" "$ptr_rc"
check "SPF ptr warns" grep -q "deprecated ptr" <<<"$ptr_out"

SPF_LOOKUPS="${WORKDIR}/spf-lookups"
write_fixture "$SPF_LOOKUPS" "TXT_bad.example" "NOERROR" \
  '"v=spf1 include:a.example include:b.example include:c.example include:d.example include:e.example include:f.example include:g.example include:h.example include:i.example include:j.example include:k.example -all"'
for host in a b c d e f g h i j k; do
  write_fixture "$SPF_LOOKUPS" "TXT_${host}.example" "NOERROR" '"v=spf1 -all"'
done
look_out="$(run_checker "$SPF_LOOKUPS" spf bad.example)"
check "SPF lookup limit warns" grep -q "over the 10-lookup limit" <<<"$look_out"

SPF_NESTED="${WORKDIR}/spf-nested"
write_fixture "$SPF_NESTED" "TXT_bad.example" "NOERROR" '"v=spf1 include:outer.example -all"'
write_fixture "$SPF_NESTED" "TXT_outer.example" "NOERROR" \
  '"v=spf1 include:n1.example include:n2.example include:n3.example include:n4.example include:n5.example include:n6.example include:n7.example include:n8.example include:n9.example include:n10.example -all"'
for n in n1 n2 n3 n4 n5 n6 n7 n8 n9 n10; do
  write_fixture "$SPF_NESTED" "TXT_${n}.example" "NOERROR" '"v=spf1 -all"'
done
nest_out="$(run_checker "$SPF_NESTED" spf bad.example)"
check "nested SPF includes count toward the limit" grep -q "over the 10-lookup limit" <<<"$nest_out"

# --- DKIM ---
DKIM_SHORT="${WORKDIR}/dkim-short"
write_fixture "$DKIM_SHORT" "TXT_selector1._domainkey.example.com" "NOERROR" \
  '"v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC"'
for sel in google selector2 default k1 s1 s2; do
  nodata "$DKIM_SHORT" "TXT_${sel}._domainkey.example.com"
done
short_out="$(run_checker "$DKIM_SHORT" dkim example.com)"
check "short DKIM key warns" grep -q "probably 1024-bit" <<<"$short_out"

DKIM_REVOKED="${WORKDIR}/dkim-revoked"
write_fixture "$DKIM_REVOKED" "TXT_selector1._domainkey.example.com" "NOERROR" '"v=DKIM1; k=rsa; p="'
python3 - <<PY
from pathlib import Path
p = Path("${DKIM_REVOKED}/TXT_google._domainkey.example.com")
p.write_text('NOERROR\n"v=DKIM1; k=rsa; p=' + ("B" * 392) + '"\n')
PY
for sel in selector2 default k1 s1 s2; do
  nodata "$DKIM_REVOKED" "TXT_${sel}._domainkey.example.com"
done
rev_out="$(run_checker "$DKIM_REVOKED" dkim example.com)"
check "revoked DKIM selector warns" grep -q "revoked key" <<<"$rev_out"

DKIM_MISS="${WORKDIR}/dkim-miss"
for sel in google selector1 selector2 default k1 s1 s2; do
  nodata "$DKIM_MISS" "TXT_${sel}._domainkey.example.com"
done
miss_out="$(run_checker "$DKIM_MISS" dkim example.com)"
miss_rc=$?
assert_eq "DKIM discovery miss exits 0" "0" "$miss_rc"
check "DKIM discovery miss warns" grep -q "No DKIM key found under the common selectors" <<<"$miss_out"

custom_out="$(run_checker "$DKIM_MISS" dkim --dkim-selector mail example.com)"
custom_rc=$?
assert_eq "named DKIM selector miss exits 1" "1" "$custom_rc"
check "named DKIM selector miss fails" grep -q "No DKIM key found under your selector" <<<"$custom_out"

# --- DMARC ---
DMARC_NONE="${WORKDIR}/dmarc-none"
nodata "$DMARC_NONE" "TXT__dmarc.example.com"
dmarc_none_out="$(run_checker "$DMARC_NONE" dmarc example.com)"
dmarc_none_rc=$?
assert_eq "missing DMARC exits 1" "1" "$dmarc_none_rc"
check "missing DMARC fails" grep -q "\[FAIL\] No DMARC record" <<<"$dmarc_none_out"

DMARC_MONITOR="${WORKDIR}/dmarc-monitor"
write_fixture "$DMARC_MONITOR" "TXT__dmarc.example.com" "NOERROR" '"v=DMARC1; p=none"'
mon_out="$(run_checker "$DMARC_MONITOR" dmarc example.com)"
mon_rc=$?
assert_eq "DMARC p=none exits 0" "0" "$mon_rc"
check "DMARC p=none warns" grep -q "p=none" <<<"$mon_out"
check "DMARC missing rua warns" grep -q "No rua reporting address" <<<"$mon_out"

DMARC_PCT="${WORKDIR}/dmarc-pct"
write_fixture "$DMARC_PCT" "TXT__dmarc.example.com" "NOERROR" \
  '"v=DMARC1; p=quarantine; pct=25; rua=mailto:dmarc@example.com; sp=reject"'
pct_out="$(run_checker "$DMARC_PCT" dmarc example.com)"
check "DMARC quarantine passes" grep -q "p=quarantine" <<<"$pct_out"
check "DMARC pct warns" grep -q "pct=25" <<<"$pct_out"
check "DMARC sp is noted" grep -q "Subdomain policy sp=reject" <<<"$pct_out"

DMARC_BAD="${WORKDIR}/dmarc-bad"
write_fixture "$DMARC_BAD" "TXT__dmarc.example.com" "NOERROR" '"v=spf1 -all"'
bad_out="$(run_checker "$DMARC_BAD" dmarc example.com)"
check "non-DMARC TXT at _dmarc fails" grep -q "not a DMARC record" <<<"$bad_out"

# --- resolver failure is a warning, not a missing record ---
DNS_FAIL="${WORKDIR}/dns-fail"
write_fixture "$DNS_FAIL" "TXT_example.com" "SERVFAIL"
dns_out="$(run_checker "$DNS_FAIL" spf example.com)"
dns_rc=$?
assert_eq "resolver failure exits 0" "0" "$dns_rc"
check "resolver failure warns" grep -q "Could not check SPF" <<<"$dns_out"
if grep -q "No SPF record" <<<"$dns_out"; then
  check "resolver failure is not reported as missing SPF" false
else
  check "resolver failure is not reported as missing SPF" true
fi

# --- JSON and report ---
json_out="$(run_checker "$GOOD" --json example.com)"
json_rc=$?
assert_eq "JSON healthy exit matches text" "0" "$json_rc"
python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["domain"]=="example.com" and d["score"]==100 and d["result"]=="good" and d["summary"]["fail"]==0' <<<"$json_out"
check "JSON is valid for a healthy domain" test $? -eq 0

report_path="${WORKDIR}/report.md"
run_checker "$GOOD" --report "$report_path" example.com >/dev/null
check "markdown report written" test -s "$report_path"
check "markdown report has a heading" grep -q "^# Email security check" "$report_path"

run_checker "$GOOD" --report "${WORKDIR}/missing-dir/report.md" example.com >/dev/null 2>&1
assert_eq "unwritable report exits 2" "2" "$?"

fail_json="$(run_checker "$SPF_PLUS" --json spf bad.example)"
fail_json_rc=$?
assert_eq "JSON SPF +all exits 1" "1" "$fail_json_rc"
python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["result"]=="action-needed" and d["score"]<=69 and d["score_cap"]==69' <<<"$fail_json"
check "JSON FAIL caps the score at 69" test $? -eq 0

printf '\n%s passed, %s failed\n' "$PASS" "$FAILED"
[ "$FAILED" -eq 0 ]
