# shellcheck shell=bash
# DNS lookups for email-security-checker.
# DNS_RECORDS and DNS_STATUS are read by the check functions.
# Sets DNS_STATUS to ok | nxdomain | nodata | error:<detail>
# and DNS_RECORDS to one record per line.
# TXT values are unquoted with chunks joined. MX values are "pref host".

DNS_STATUS=""
DNS_RECORDS=""
DNS_SERVER="${DNS_SERVER:-}"
DNS_PORT="${DNS_PORT:-}"

# Tests set EMAIL_CHECKER_DOH=0 so lookups stay on the mocked dig binary.
doh_enabled() {
  [ "${EMAIL_CHECKER_DOH:-1}" != "0" ] && have curl && have python3
}

dns_query() {
  local type="$1"
  local name="$2"
  DNS_STATUS=""
  DNS_RECORDS=""

  if have dig; then
    dns_query_dig "$type" "$name"
  else
    DNS_STATUS="error:dig is required (install dnsutils or bind-utils)"
    DNS_ERRORS=$((DNS_ERRORS + 1))
    return 0
  fi

  # Some sandboxes answer UDP/TCP DNS with an empty NOERROR and no SOA.
  # That is a resolver intercept, not a missing record. Confirm over HTTPS.
  if [ "$DNS_STATUS" = "empty-noerror" ]; then
    if doh_enabled; then
      dns_query_doh "$type" "$name"
    else
      DNS_STATUS="nodata"
    fi
  fi
  return 0
}

dns_query_dig() {
  local type="$1"
  local name="$2"
  local out="" status="" answers="" authority=""
  local args=(+noall +answer +authority +comments +time=3 +tries=2)

  if [ -n "$DNS_SERVER" ]; then
    args+=("@${DNS_SERVER}")
  fi
  if [ -n "$DNS_PORT" ]; then
    args+=(-p "$DNS_PORT")
  fi

  if have timeout; then
    out="$(timeout 10 dig "${args[@]}" "$type" "$name" 2>/dev/null || true)"
  else
    out="$(dig "${args[@]}" "$type" "$name" 2>/dev/null || true)"
  fi

  status="$(printf '%s\n' "$out" | sed -n 's/.*status: \([A-Z]*\).*/\1/p' | head -n1)"
  if [ -z "$status" ]; then
    DNS_STATUS="error:no response from resolver (timeout or unreachable)"
    DNS_ERRORS=$((DNS_ERRORS + 1))
    return 0
  fi

  case "$status" in
    NOERROR) ;;
    NXDOMAIN)
      DNS_STATUS="nxdomain"
      return 0
      ;;
    *)
      DNS_STATUS="error:resolver returned ${status}"
      DNS_ERRORS=$((DNS_ERRORS + 1))
      return 0
      ;;
  esac

  answers="$(printf '%s\n' "$out" | awk -v t="$type" '
    $4 == t {
      $1=""; $2=""; $3=""; $4="";
      sub(/^[[:space:]]+/, "");
      print
    }')"
  authority="$(printf '%s\n' "$out" | awk '$4 == "SOA" { print }')"

  if [ "$type" = "TXT" ]; then
    answers="$(printf '%s\n' "$answers" | sed -e 's/"[[:space:]]*"//g' -e 's/^"//' -e 's/"$//')"
  fi
  answers="$(printf '%s\n' "$answers" | grep . || true)"

  if [ -n "$answers" ]; then
    DNS_RECORDS="$answers"
    DNS_STATUS="ok"
  elif [ -z "$authority" ]; then
    DNS_STATUS="empty-noerror"
  else
    DNS_STATUS="nodata"
  fi
  return 0
}

dns_query_doh() {
  local type="$1"
  local name="$2"
  local parsed=""

  parsed="$(
    TYPE="$type" NAME="$name" python3 - <<'PY'
import json, os, sys, urllib.parse, urllib.request

qtype = os.environ["TYPE"]
name = os.environ["NAME"]
url = "https://dns.google/resolve?" + urllib.parse.urlencode({"name": name, "type": qtype})
try:
    with urllib.request.urlopen(url, timeout=8) as resp:
        data = json.load(resp)
except Exception as exc:
    print("error:DoH lookup failed (%s)" % exc)
    sys.exit(0)

status = int(data.get("Status", -1))
if status == 3:
    print("nxdomain")
    sys.exit(0)
if status != 0:
    print("error:DoH resolver returned status %s" % status)
    sys.exit(0)

answers = data.get("Answer") or []
wanted = {"MX": 15, "TXT": 16}.get(qtype)
rows = []
for ans in answers:
    if wanted is not None and ans.get("type") != wanted:
        continue
    value = str(ans.get("data", "")).strip()
    if qtype == "TXT":
        # dns.google returns quoted chunks, sometimes already joined.
        if value.startswith('"') and value.endswith('"'):
            value = value[1:-1]
        value = value.replace('" "', "")
    rows.append(value)

if rows:
    print("ok")
    for row in rows:
        print(row)
elif data.get("Authority"):
    print("nodata")
else:
    print("nodata")
PY
  )"

  DNS_STATUS="$(printf '%s\n' "$parsed" | head -n1)"
  case "$DNS_STATUS" in
    ok)
      DNS_RECORDS="$(printf '%s\n' "$parsed" | tail -n +2 | grep . || true)"
      ;;
    nxdomain | nodata)
      DNS_RECORDS=""
      ;;
    error:*)
      DNS_RECORDS=""
      DNS_ERRORS=$((DNS_ERRORS + 1))
      ;;
    *)
      DNS_STATUS="error:DoH lookup returned an unexpected result"
      DNS_RECORDS=""
      DNS_ERRORS=$((DNS_ERRORS + 1))
      ;;
  esac
  return 0
}

dns_error_warn() {
  local what="$1"
  warn "Could not check ${what} — ${DNS_STATUS#error:}. This is a resolver problem, not proof the record is missing; retry, or query a public resolver with --server 8.8.8.8"
}
