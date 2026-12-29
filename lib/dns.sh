# shellcheck shell=bash
# DNS lookups for email-security-checker.
# DNS_STATUS is ok | nxdomain | nodata | error:<detail>
# DNS_RECORDS is one record per line. TXT values are unquoted and joined.
# MX values are "pref host".

DNS_STATUS=""
DNS_RECORDS=""
DNS_SERVER="${DNS_SERVER:-}"
DNS_PORT="${DNS_PORT:-}"
DNS_QUERY_COUNT=0
DNS_QUERY_BUDGET="${EMAIL_CHECKER_QUERY_BUDGET:-80}"
DOH_USED=0
declare -gA DNS_CACHE_STATUS=()
declare -gA DNS_CACHE_RECORDS=()

# DoH is a fallback only for the system resolver. An explicit --server is honored as-is.
# Tests set EMAIL_CHECKER_DOH=0 so lookups stay on the mocked dig binary.
doh_enabled() {
  [ "${EMAIL_CHECKER_DOH:-1}" != "0" ] && [ -z "$DNS_SERVER" ] && have curl && have python3
}

dns_cache_key() {
  printf '%s|%s' "$1" "$2"
}

dns_query() {
  local type="$1"
  local name="$2"
  local key
  DNS_STATUS=""
  DNS_RECORDS=""
  name="$(tolower "${name%.}")"

  if ! is_domain "$name" && [[ "$name" != _* ]]; then
    # Allow underscore labels used by DMARC and DKIM names after a separate check.
    if ! [[ "$name" =~ ^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)+$ ]]; then
      DNS_STATUS="error:refusing to query an invalid DNS name"
      DNS_ERRORS=$((DNS_ERRORS + 1))
      return 0
    fi
  fi

  key="$(dns_cache_key "$type" "$name")"
  if [ -n "${DNS_CACHE_STATUS[$key]+set}" ]; then
    DNS_STATUS="${DNS_CACHE_STATUS[$key]}"
    DNS_RECORDS="${DNS_CACHE_RECORDS[$key]}"
    return 0
  fi

  if [ "$DNS_QUERY_COUNT" -ge "$DNS_QUERY_BUDGET" ]; then
    DNS_STATUS="error:DNS query budget of ${DNS_QUERY_BUDGET} exceeded"
    DNS_ERRORS=$((DNS_ERRORS + 1))
    return 0
  fi
  DNS_QUERY_COUNT=$((DNS_QUERY_COUNT + 1))

  if have dig; then
    dns_query_dig "$type" "$name"
  else
    DNS_STATUS="error:dig is required (install dnsutils or bind-utils)"
    DNS_ERRORS=$((DNS_ERRORS + 1))
  fi

  # Some sandboxes answer DNS with an empty NOERROR and no SOA.
  # That is a resolver intercept, not a missing record. Confirm over HTTPS
  # only when the user did not choose a resolver.
  if [ "$DNS_STATUS" = "empty-noerror" ]; then
    if doh_enabled; then
      dns_query_doh "$type" "$name"
      DOH_USED=1
    else
      DNS_STATUS="nodata"
    fi
  fi

  DNS_CACHE_STATUS["$key"]="$DNS_STATUS"
  DNS_CACHE_RECORDS["$key"]="$DNS_RECORDS"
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
  answers="$(sanitize "$answers")"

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
  local raw="" parsed=""

  raw="$(curl -fsS --max-time 8 --get --data-urlencode "name=${name}" --data-urlencode "type=${type}" "https://dns.google/resolve" 2>/dev/null || true)"
  if [ -z "$raw" ]; then
    DNS_STATUS="error:DoH lookup failed"
    DNS_ERRORS=$((DNS_ERRORS + 1))
    return 0
  fi

  parsed="$(
    TYPE="$type" RAW="$raw" python3 - <<'PY'
import json, os, sys
qtype = os.environ["TYPE"]
try:
    data = json.loads(os.environ["RAW"])
except Exception:
    print("error:DoH lookup returned invalid JSON")
    sys.exit(0)
status = int(data.get("Status", -1))
if status == 3:
    print("nxdomain")
    sys.exit(0)
if status != 0:
    print("error:DoH resolver returned status %s" % status)
    sys.exit(0)
wanted = {"MX": 15, "TXT": 16, "A": 1, "AAAA": 28}.get(qtype)
rows = []
for ans in data.get("Answer") or []:
    if wanted is not None and ans.get("type") != wanted:
        continue
    value = str(ans.get("data", "")).strip()
    if qtype == "TXT":
        if value.startswith('"') and value.endswith('"'):
            value = value[1:-1]
        value = value.replace('" "', "")
    rows.append(value)
if rows:
    print("ok")
    for row in rows:
        print(row)
else:
    print("nodata")
PY
  )"

  DNS_STATUS="$(printf '%s\n' "$parsed" | head -n1)"
  case "$DNS_STATUS" in
    ok)
      DNS_RECORDS="$(sanitize "$(printf '%s\n' "$parsed" | tail -n +2)")"
      DNS_RECORDS="$(printf '%s\n' "$DNS_RECORDS" | grep . || true)"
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
