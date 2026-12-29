#!/usr/bin/env bash
# Offline unit tests for email-security-checker. DNS is mocked; nothing is queried.
set -u
set -f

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
cp "${ROOT}/tests/mock-curl" "${MOCK_BIN}/curl"
chmod +x "${MOCK_BIN}/dig" "${MOCK_BIN}/curl" "${CHECKER}"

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

rsa_pub_b64() {
  openssl genrsa "$1" 2>/dev/null | openssl rsa -pubout -outform DER 2>/dev/null | base64 -w0
}

ed25519_pub_b64() {
  local der
  der="$(openssl genpkey -algorithm ed25519 2>/dev/null | openssl pkey -pubout -outform DER 2>/dev/null | base64 -w0)"
  python3 -c 'import base64,sys; raw=base64.b64decode(sys.argv[1]); print(base64.b64encode(raw[-32:]).decode())' "$der"
}

RSA2048="$(rsa_pub_b64 2048)"
RSA1024="$(rsa_pub_b64 1024)"
ED25519="$(ed25519_pub_b64)"

# --- CLI ---
bash -n "$CHECKER"
check "bash -n email-security-checker" test $? -eq 0

help_out="$(bash "$CHECKER" --help)"
check "default help lists commands" grep -q "spf      Check the SPF record only" <<<"$help_out"
spf_help="$(bash "$CHECKER" spf --help)"
check "spf help is specific" grep -q "stops at the first all" <<<"$spf_help"
dkim_help="$(bash "$CHECKER" dkim --help)"
check "dkim help is specific" grep -q "Ed25519" <<<"$dkim_help"
dmarc_help="$(bash "$CHECKER" dmarc --help)"
check "dmarc help is specific" grep -q "RFC 9989" <<<"$dmarc_help"

version_out="$(bash "$CHECKER" --version)"
assert_eq "version" "email-security-checker 1.1.0" "$version_out"

bash "$CHECKER" >/dev/null 2>&1
assert_eq "missing domain exits 2" "2" "$?"
bash "$CHECKER" "not a domain" >/dev/null 2>&1
assert_eq "invalid domain exits 2" "2" "$?"
bash "$CHECKER" $'example.com\nevil.example' >/dev/null 2>&1
assert_eq "embedded newline exits 2" "2" "$?"
bash "$CHECKER" --dkim-selector "bad selector" example.com >/dev/null 2>&1
assert_eq "invalid selector exits 2" "2" "$?"
bash "$CHECKER" --dkim-selector "s1.mail" --help >/dev/null
# dotted selector is accepted as a selector name; help exits before DNS
bash "$CHECKER" dkim --dkim-selector "s1.mail" --help >/dev/null
assert_eq "dotted selector is accepted" "0" "$?"

ln -s "$CHECKER" "${WORKDIR}/checker-link"
link_out="$(bash "${WORKDIR}/checker-link" --version)"
assert_eq "symlink still finds libraries" "email-security-checker 1.1.0" "$link_out"

# --- healthy domain ---
GOOD="${WORKDIR}/good"
write_fixture "$GOOD" "MX_example.com" "NOERROR" "10 mail.example.com."
write_fixture "$GOOD" "TXT_example.com" "NOERROR" '"v=spf1 include:_spf.example.net -all"'
write_fixture "$GOOD" "TXT__spf.example.net" "NOERROR" '"v=spf1 ip4:192.0.2.10 -all"'
write_fixture "$GOOD" "TXT_selector1._domainkey.example.com" "NOERROR" "\"v=DKIM1; k=rsa; p=${RSA2048}\""
write_fixture "$GOOD" "TXT__dmarc.example.com" "NOERROR" '"v=DMARC1; p=reject; rua=mailto:dmarc@example.com"'
for sel in google selector2 default k1 s1 s2; do
  nodata "$GOOD" "TXT_${sel}._domainkey.example.com"
done

good_out="$(run_checker "$GOOD" example.com)"
good_rc=$?
assert_eq "healthy domain exits 0" "0" "$good_rc"
check "healthy SPF pass" grep -q "\[PASS\] SPF present, ends in -all" <<<"$good_out"
check "healthy DKIM pass" grep -q "\[PASS\] DKIM public key found under selector selector1" <<<"$good_out"
check "healthy DMARC reject" grep -q "\[PASS\] DMARC policy reject" <<<"$good_out"
check "healthy DMARC rua" grep -q "\[PASS\] Aggregate reports" <<<"$good_out"
check "healthy MX pass" grep -q "\[PASS\] MX records present" <<<"$good_out"

# --- SPF: qualified and uppercase terms ---
SPF_QUAL="${WORKDIR}/spf-qual"
write_fixture "$SPF_QUAL" "TXT_bad.example" "NOERROR" \
  '"v=spf1 +INCLUDE:A.EXAMPLE +MX +A -all"'
write_fixture "$SPF_QUAL" "TXT_a.example" "NOERROR" '"v=spf1 -all"'
qual_out="$(run_checker "$SPF_QUAL" spf bad.example)"
check "qualified uppercase include is followed" grep -q "SPF present, ends in -all" <<<"$qual_out"
#  include + mx + a = 3 lookups, under the limit, and the nested record is fetched
check "uppercase include target was queried" test -f "$SPF_QUAL/TXT_a.example"

SPF_PTR_UP="${WORKDIR}/spf-ptr-up"
write_fixture "$SPF_PTR_UP" "TXT_bad.example" "NOERROR" '"v=spf1 +PTR ~all"'
ptr_out="$(run_checker "$SPF_PTR_UP" spf bad.example)"
check "uppercase qualified ptr warns" grep -q "deprecated ptr" <<<"$ptr_out"

# --- SPF: nested errors ---
SPF_NEST_FAIL="${WORKDIR}/spf-nest-fail"
write_fixture "$SPF_NEST_FAIL" "TXT_bad.example" "NOERROR" '"v=spf1 include:missing.example -all"'
nodata "$SPF_NEST_FAIL" "TXT_missing.example"
nest_miss="$(run_checker "$SPF_NEST_FAIL" spf bad.example)"
nest_miss_rc=$?
assert_eq "missing include exits 1" "1" "$nest_miss_rc"
check "missing include fails" grep -q "include:missing.example has no SPF record" <<<"$nest_miss"

SPF_NEST_DUP="${WORKDIR}/spf-nest-dup"
write_fixture "$SPF_NEST_DUP" "TXT_bad.example" "NOERROR" '"v=spf1 include:dup.example -all"'
write_fixture "$SPF_NEST_DUP" "TXT_dup.example" "NOERROR" '"v=spf1 -all"' '"v=spf1 ~all"'
nest_dup="$(run_checker "$SPF_NEST_DUP" spf bad.example)"
check "duplicate nested SPF fails" grep -q "more than one SPF record" <<<"$nest_dup"

SPF_LOOP="${WORKDIR}/spf-loop"
write_fixture "$SPF_LOOP" "TXT_bad.example" "NOERROR" '"v=spf1 include:loop.example -all"'
write_fixture "$SPF_LOOP" "TXT_loop.example" "NOERROR" '"v=spf1 include:bad.example -all"'
loop_out="$(run_checker "$SPF_LOOP" spf bad.example)"
loop_rc=$?
assert_eq "include loop exits 1" "1" "$loop_rc"
check "include loop fails" grep -q "loop" <<<"$loop_out"

SPF_NEST_DNS="${WORKDIR}/spf-nest-dns"
write_fixture "$SPF_NEST_DNS" "TXT_bad.example" "NOERROR" '"v=spf1 include:down.example -all"'
write_fixture "$SPF_NEST_DNS" "TXT_down.example" "SERVFAIL"
nest_dns="$(run_checker "$SPF_NEST_DNS" spf bad.example)"
nest_dns_rc=$?
assert_eq "nested SERVFAIL exits 3" "3" "$nest_dns_rc"
check "nested SERVFAIL is reported" grep -q "Could not follow SPF include:down.example" <<<"$nest_dns"

# --- SPF: first all, redirects, lookup limit ---
SPF_FIRST="${WORKDIR}/spf-first"
write_fixture "$SPF_FIRST" "TXT_bad.example" "NOERROR" '"v=spf1 +all -all"'
first_out="$(run_checker "$SPF_FIRST" spf bad.example)"
first_rc=$?
assert_eq "first all wins and +all exits 1" "1" "$first_rc"
check "first all is +all" grep -q "SPF uses +all" <<<"$first_out"

SPF_REDIR="${WORKDIR}/spf-redir"
write_fixture "$SPF_REDIR" "TXT_bad.example" "NOERROR" '"v=spf1 redirect=_spf.example.net"'
write_fixture "$SPF_REDIR" "TXT__spf.example.net" "NOERROR" '"v=spf1 -all"'
redir_out="$(run_checker "$SPF_REDIR" spf bad.example)"
redir_rc=$?
assert_eq "redirect-only record exits 0" "0" "$redir_rc"
check "redirect supplies the effective -all policy" grep -q "ends in -all" <<<"$redir_out"
if grep -q "no 'all' mechanism" <<<"$redir_out"; then
  check "redirect-only record is not told to add -all" false
else
  check "redirect-only record is not told to add -all" true
fi

SPF_AFTER="${WORKDIR}/spf-after"
write_fixture "$SPF_AFTER" "TXT_bad.example" "NOERROR" \
  '"v=spf1 -all include:late.example redirect=late.example"'
after_out="$(run_checker "$SPF_AFTER" spf bad.example)"
check "terms after the first all are ignored" grep -q "ends in -all" <<<"$after_out"

SPF_LOOKUPS="${WORKDIR}/spf-lookups"
write_fixture "$SPF_LOOKUPS" "TXT_bad.example" "NOERROR" \
  '"v=spf1 include:a.example include:b.example include:c.example include:d.example include:e.example include:f.example include:g.example include:h.example include:i.example include:j.example include:k.example -all"'
for host in a b c d e f g h i j k; do
  write_fixture "$SPF_LOOKUPS" "TXT_${host}.example" "NOERROR" '"v=spf1 -all"'
done
look_out="$(run_checker "$SPF_LOOKUPS" spf bad.example)"
look_rc=$?
assert_eq "lookup limit exits 1" "1" "$look_rc"
check "lookup limit fails" grep -q "over the 10-lookup limit" <<<"$look_out"

# --- query budget and cache ---
BUDGET="${WORKDIR}/budget"
write_fixture "$BUDGET" "TXT_bad.example" "NOERROR" '"v=spf1 include:shared.example include:shared.example -all"'
write_fixture "$BUDGET" "TXT_shared.example" "NOERROR" '"v=spf1 -all"'
LOG="${WORKDIR}/dns.log"
: >"$LOG"
MOCK_DNS_LOG="$LOG" MOCK_DNS_DIR="$BUDGET" bash "$CHECKER" spf bad.example >/dev/null
shared_queries="$(grep -c 'TXT shared.example' "$LOG" || true)"
assert_eq "repeated include is cached" "1" "$shared_queries"

BRANCH="${WORKDIR}/branch"
includes=""
for i in $(seq 1 12); do
  includes="${includes} include:b${i}.example"
  write_fixture "$BRANCH" "TXT_b${i}.example" "NOERROR" '"v=spf1 -all"'
done
write_fixture "$BRANCH" "TXT_bad.example" "NOERROR" "\"v=spf1${includes} -all\""
start="$(date +%s)"
EMAIL_CHECKER_QUERY_BUDGET=6 MOCK_DNS_DIR="$BRANCH" bash "$CHECKER" spf bad.example >"${WORKDIR}/branch.out" 2>&1
branch_rc=$?
end="$(date +%s)"
check "query budget stops a branching walk" test "$branch_rc" -ne 0
check "query budget finishes promptly" test $((end - start)) -lt 5
check "query budget is reported" grep -q "query budget" "${WORKDIR}/branch.out"

# --- DKIM key types, revoked keys, named selectors ---
DKIM_SHORT="${WORKDIR}/dkim-short"
write_fixture "$DKIM_SHORT" "TXT_selector1._domainkey.example.com" "NOERROR" "\"v=DKIM1; k=rsa; p=${RSA1024}\""
for sel in google selector2 default k1 s1 s2; do
  nodata "$DKIM_SHORT" "TXT_${sel}._domainkey.example.com"
done
short_out="$(run_checker "$DKIM_SHORT" dkim example.com)"
check "1024-bit RSA key warns" grep -q "1024-bit RSA" <<<"$short_out"

DKIM_ED="${WORKDIR}/dkim-ed"
write_fixture "$DKIM_ED" "TXT_selector1._domainkey.example.com" "NOERROR" "\"v=DKIM1; k=ed25519; p=${ED25519}\""
for sel in google selector2 default k1 s1 s2; do
  nodata "$DKIM_ED" "TXT_${sel}._domainkey.example.com"
done
ed_out="$(run_checker "$DKIM_ED" dkim example.com)"
check "ed25519 key is accepted" grep -q "ed25519, 256-bit" <<<"$ed_out"
if grep -q "RSA" <<<"$ed_out"; then
  check "ed25519 is not flagged as short RSA" false
else
  check "ed25519 is not flagged as short RSA" true
fi

DKIM_REVOKED="${WORKDIR}/dkim-revoked"
write_fixture "$DKIM_REVOKED" "TXT_selector1._domainkey.example.com" "NOERROR" '"v=DKIM1; k=rsa; p="'
for sel in google selector2 default k1 s1 s2; do
  nodata "$DKIM_REVOKED" "TXT_${sel}._domainkey.example.com"
done
rev_out="$(run_checker "$DKIM_REVOKED" dkim example.com)"
check "revoked key is reported as revoked" grep -q "revoked key" <<<"$rev_out"
if grep -q "No DKIM key found" <<<"$rev_out"; then
  check "all-revoked is not reported as no key found" false
else
  check "all-revoked is not reported as no key found" true
fi

DKIM_NOP="${WORKDIR}/dkim-nop"
write_fixture "$DKIM_NOP" "TXT_selector1._domainkey.example.com" "NOERROR" '"v=DKIM1; k=rsa"'
for sel in google selector2 default k1 s1 s2; do
  nodata "$DKIM_NOP" "TXT_${sel}._domainkey.example.com"
done
nop_out="$(run_checker "$DKIM_NOP" dkim example.com)"
check "missing p= is incomplete, not revoked" grep -q "no p= tag" <<<"$nop_out"

DKIM_TEST="${WORKDIR}/dkim-test"
write_fixture "$DKIM_TEST" "TXT_selector1._domainkey.example.com" "NOERROR" "\"v=DKIM1; k=rsa; t=y; p=${RSA2048}\""
for sel in google selector2 default k1 s1 s2; do
  nodata "$DKIM_TEST" "TXT_${sel}._domainkey.example.com"
done
testmode_out="$(run_checker "$DKIM_TEST" dkim example.com)"
check "DKIM t=y is reported" grep -q "testing mode" <<<"$testmode_out"

named_out="$(run_checker "$GOOD" dkim --dkim-selector mail example.com)"
named_rc=$?
assert_eq "missing named selector exits 1 even if another key works" "1" "$named_rc"
check "missing named selector fails by name" grep -q "Named DKIM selector mail" <<<"$named_out"

DKIM_DNS="${WORKDIR}/dkim-dns"
write_fixture "$DKIM_DNS" "TXT_mail._domainkey.example.com" "SERVFAIL"
for sel in google selector1 selector2 default k1 s1 s2; do
  nodata "$DKIM_DNS" "TXT_${sel}._domainkey.example.com"
done
dkim_dns_out="$(run_checker "$DKIM_DNS" dkim --dkim-selector mail example.com)"
dkim_dns_rc=$?
assert_eq "named selector SERVFAIL exits 3" "3" "$dkim_dns_rc"
check "named selector SERVFAIL is could-not-check" grep -q "Could not check DKIM selector mail" <<<"$dkim_dns_out"

# --- DMARC inheritance and tag validation ---
DMARC_INH="${WORKDIR}/dmarc-inh"
nodata "$DMARC_INH" "TXT__dmarc.mail.example.com"
write_fixture "$DMARC_INH" "TXT__dmarc.example.com" "NOERROR" \
  '"v=DMARC1; p=reject; sp=quarantine; rua=mailto:dmarc@example.com"'
inh_out="$(run_checker "$DMARC_INH" dmarc mail.example.com)"
inh_rc=$?
assert_eq "inherited DMARC exits 0" "0" "$inh_rc"
check "inherited DMARC names the parent" grep -q "inherited from example.com" <<<"$inh_out"
check "inherited DMARC uses sp" grep -q "policy quarantine" <<<"$inh_out"

DMARC_SPACE="${WORKDIR}/dmarc-space"
write_fixture "$DMARC_SPACE" "TXT__dmarc.example.com" "NOERROR" '"v = DMARC1; p = reject; rua = mailto:dmarc@example.com"'
space_out="$(run_checker "$DMARC_SPACE" dmarc example.com)"
check "whitespace around DMARC equals is accepted" grep -q "policy reject" <<<"$space_out"

DMARC_BADV="${WORKDIR}/dmarc-badv"
write_fixture "$DMARC_BADV" "TXT__dmarc.example.com" "NOERROR" '"v=DMARC10; p=reject; rua=mailto:dmarc@example.com"'
badv_out="$(run_checker "$DMARC_BADV" dmarc example.com)"
check "v=DMARC10 is not a DMARC record" grep -q "No DMARC record" <<<"$badv_out"

DMARC_CASE="${WORKDIR}/dmarc-case"
write_fixture "$DMARC_CASE" "TXT__dmarc.example.com" "NOERROR" '"v=dmarc1; p=reject; rua=mailto:dmarc@example.com"'
case_out="$(run_checker "$DMARC_CASE" dmarc example.com)"
check "lowercase dmarc1 is rejected" grep -q "No DMARC record" <<<"$case_out"

DMARC_RUA="${WORKDIR}/dmarc-rua"
write_fixture "$DMARC_RUA" "TXT__dmarc.example.com" "NOERROR" '"v=DMARC1; p=reject; rua=not-an-address"'
rua_out="$(run_checker "$DMARC_RUA" dmarc example.com)"
rua_rc=$?
assert_eq "invalid rua exits 1" "1" "$rua_rc"
check "invalid rua fails" grep -q "not a mailto: or https: reporting URI" <<<"$rua_out"

DMARC_PCT="${WORKDIR}/dmarc-pct"
write_fixture "$DMARC_PCT" "TXT__dmarc.example.com" "NOERROR" \
  '"v=DMARC1; p=quarantine; pct=999; sp=bogus; rua=mailto:dmarc@example.com"'
pct_out="$(run_checker "$DMARC_PCT" dmarc example.com)"
check "pct=999 fails" grep -q "pct=999 is not an integer from 0 to 100" <<<"$pct_out"
check "sp=bogus fails" grep -q "sp=bogus" <<<"$pct_out"

DMARC_NOP="${WORKDIR}/dmarc-nop"
write_fixture "$DMARC_NOP" "TXT__dmarc.example.com" "NOERROR" '"v=DMARC1; rua=mailto:dmarc@example.com"'
nopd_out="$(run_checker "$DMARC_NOP" dmarc example.com)"
check "missing p is treated as none" grep -q "missing p as p=none" <<<"$nopd_out"

DMARC_T="${WORKDIR}/dmarc-t"
write_fixture "$DMARC_T" "TXT__dmarc.example.com" "NOERROR" '"v=DMARC1; p=reject; t=y; rua=mailto:dmarc@example.com"'
t_out="$(run_checker "$DMARC_T" dmarc example.com)"
check "DMARC t=y is reported" grep -q "t=y" <<<"$t_out"

# --- MX implicit fallback ---
MX_IMPL="${WORKDIR}/mx-impl"
nodata "$MX_IMPL" "MX_example.com"
write_fixture "$MX_IMPL" "A_example.com" "NOERROR" "192.0.2.10"
mx_out="$(run_checker "$MX_IMPL" example.com)"
check "missing MX with an A record is implicit MX" grep -q "implicit MX" <<<"$mx_out"

# --- resolver failure is inconclusive ---
DNS_FAIL="${WORKDIR}/dns-fail"
write_fixture "$DNS_FAIL" "TXT_example.com" "SERVFAIL"
dns_out="$(run_checker "$DNS_FAIL" spf example.com)"
dns_rc=$?
assert_eq "resolver failure exits 3" "3" "$dns_rc"
check "resolver failure warns" grep -q "Could not check SPF" <<<"$dns_out"
check "resolver failure is inconclusive" grep -q "Inconclusive" <<<"$dns_out"

# --- DoH fallback and --server override ---
DOH="${WORKDIR}/doh"
write_fixture "$DOH" "TXT_example.com" "NOERROR"
CURL_LOG="${WORKDIR}/curl.log"
: >"$CURL_LOG"
doh_out="$(EMAIL_CHECKER_DOH=1 MOCK_CURL_LOG="$CURL_LOG" MOCK_DNS_DIR="$DOH" bash "$CHECKER" spf example.com)"
check "DoH fallback recovers an empty resolver answer" grep -q "ends in -all" <<<"$doh_out"
check "DoH fallback called curl" grep -q "dns.google/resolve" "$CURL_LOG"

: >"$CURL_LOG"
server_out="$(EMAIL_CHECKER_DOH=1 MOCK_CURL_LOG="$CURL_LOG" MOCK_DNS_DIR="$DOH" bash "$CHECKER" spf --server 127.0.0.1 example.com)"
if grep -q "dns.google" "$CURL_LOG"; then
  check "--server disables DoH fallback" false
else
  check "--server disables DoH fallback" true
fi
check "--server empty answer is not replaced by DoH" grep -q "No SPF record" <<<"$server_out"

# --- JSON, report overwrite, control characters ---
json_out="$(run_checker "$GOOD" --json example.com)"
python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["domain"]=="example.com" and d["result"]=="good"' <<<"$json_out"
check "JSON is valid for a healthy domain" test $? -eq 0

report_path="${WORKDIR}/report.md"
run_checker "$GOOD" --report "$report_path" example.com >/dev/null
check "markdown report written" test -s "$report_path"
run_checker "$GOOD" --report "$report_path" example.com >/dev/null 2>&1
assert_eq "existing report is not overwritten" "2" "$?"
run_checker "$GOOD" --report "$report_path" --force example.com >/dev/null
assert_eq "--force overwrites the report" "0" "$?"

CTRL="${WORKDIR}/ctrl"
write_fixture "$CTRL" "TXT_bad.example" "NOERROR" $'"v=spf1 -all\033[31m"'
ctrl_out="$(run_checker "$CTRL" spf bad.example)"
if grep -q $'\033' <<<"$ctrl_out"; then
  check "control characters are stripped from output" false
else
  check "control characters are stripped from output" true
fi

printf '\n%s passed, %s failed\n' "$PASS" "$FAILED"
[ "$FAILED" -eq 0 ]
