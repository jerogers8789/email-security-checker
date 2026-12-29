# shellcheck shell=bash
# SPF, DKIM, and DMARC checks. MX is reported as context for the domain.

DEFAULT_DKIM_SELECTORS=(google selector1 selector2 default k1 s1 s2)

spf_terms() {
  local record="$1"
  local term
  # Record text is split on whitespace only; globbing is disabled by the CLI.
  for term in $record; do
    printf '%s\n' "$term"
  done
}

spf_normalize() {
  local term="$1"
  case "$term" in
    +* | -* | '~'* | '?'*) term="${term:1}" ;;
  esac
  tolower "$term"
}

spf_note_warn() {
  SPF_WARNINGS+=("$1")
}

spf_pop() {
  local origin="$1"
  SPF_STACK="${SPF_STACK% "${origin}"}"
  SPF_STACK="${SPF_STACK% }"
}

spf_note_error() {
  SPF_HARD_ERRORS+=("$1")
}

spf_note_dns() {
  SPF_DNS_ERRORS+=("$1")
}

spf_fetch_record() {
  # Sets SPF_FETCH_STATUS and SPF_FETCH_RECORD for one domain's SPF TXT.
  local name="$1"
  local records count
  SPF_FETCH_STATUS=""
  SPF_FETCH_RECORD=""
  dns_query TXT "$name"
  case "$DNS_STATUS" in
    error:*)
      SPF_FETCH_STATUS="dns"
      return 0
      ;;
    nxdomain | nodata)
      SPF_FETCH_STATUS="missing"
      return 0
      ;;
  esac
  records="$(printf '%s\n' "$DNS_RECORDS" | grep -iE '^v=spf1([[:space:]]|$)' || true)"
  count="$(printf '%s\n' "$records" | grep -c . || true)"
  case "$count" in
    '' | *[!0-9]*) count=0 ;;
  esac
  if [ "$count" -eq 0 ]; then
    SPF_FETCH_STATUS="missing"
  elif [ "$count" -gt 1 ]; then
    SPF_FETCH_STATUS="duplicate"
  else
    SPF_FETCH_STATUS="ok"
    SPF_FETCH_RECORD="$records"
  fi
}

spf_walk() {
  local record="$1"
  local origin="$2"
  local term norm target valid
  local redirect=""
  local redirect_count=0
  local saw_all=0
  local saved_all saved_redirect included_all

  case " ${SPF_STACK} " in
    *" ${origin} "*)
      spf_note_error "SPF include/redirect loop at ${origin}"
      return 0
      ;;
  esac
  SPF_STACK="${SPF_STACK} ${origin}"

  while IFS= read -r term; do
    [ -n "$term" ] || continue
    norm="$(spf_normalize "$term")"
    case "$norm" in
      v=spf1) continue ;;
      all)
        if [ "$saw_all" -eq 0 ]; then
          case "$(tolower "$term")" in
            -all) SPF_ALL="-all" ;;
            '~all') SPF_ALL="~all" ;;
            '?all') SPF_ALL="?all" ;;
            +all | all) SPF_ALL="+all" ;;
            *)
              spf_note_error "Unrecognized SPF term: ${term}"
              ;;
          esac
          saw_all=1
        fi
        break
        ;;
      ptr | ptr:*)
        SPF_PTR=1
        SPF_LOOKUPS=$((SPF_LOOKUPS + 1))
        ;;
      a | a:* | a/* | mx | mx:* | mx/* | exists:*)
        SPF_LOOKUPS=$((SPF_LOOKUPS + 1))
        ;;
      ip4:* | ip6:* | exp=*)
        ;;
      include:*)
        SPF_LOOKUPS=$((SPF_LOOKUPS + 1))
        target="${norm#include:}"
        target="${target%.}"
        is_spf_target "$target"
        valid=$?
        if [ "$valid" -eq 2 ]; then
          spf_note_warn "SPF include uses a macro this checker does not expand: ${target}"
          continue
        elif [ "$valid" -ne 0 ]; then
          spf_note_error "SPF include target is not a valid domain: ${target}"
          continue
        fi
        if [ "$SPF_LOOKUPS" -gt 10 ]; then
          continue
        fi
        spf_fetch_record "$target"
        case "$SPF_FETCH_STATUS" in
          dns) spf_note_dns "Could not follow SPF include:${target} — ${DNS_STATUS#error:}" ;;
          missing) spf_note_error "SPF include:${target} has no SPF record" ;;
          duplicate) spf_note_error "SPF include:${target} publishes more than one SPF record" ;;
          ok)
            # An include does not supply the parent's default result (RFC 7208 section 4.6.2 / 5.2).
            saved_all="$SPF_ALL"
            saved_redirect="$SPF_REDIRECT"
            spf_walk "$SPF_FETCH_RECORD" "$target"
            included_all="$SPF_ALL"
            SPF_ALL="$saved_all"
            SPF_REDIRECT="$saved_redirect"
            if [ "$included_all" = "+all" ]; then
              spf_note_warn "Included SPF record at ${target} uses +all; that authorizes senders matched by the include, but it is not the parent record's default policy"
            fi
            ;;
        esac
        ;;
      redirect=*)
        redirect_count=$((redirect_count + 1))
        redirect="${norm#redirect=}"
        redirect="${redirect%.}"
        ;;
      *)
        spf_note_error "Unrecognized SPF term: ${term}"
        ;;
    esac
  done < <(spf_terms "$record")

  if [ "$redirect_count" -gt 1 ]; then
    spf_note_error "SPF record at ${origin} has more than one redirect= modifier"
  elif [ "$saw_all" -eq 0 ] && [ -n "$redirect" ]; then
    SPF_REDIRECT="$redirect"
    SPF_LOOKUPS=$((SPF_LOOKUPS + 1))
    is_spf_target "$redirect"
    valid=$?
    if [ "$valid" -eq 2 ]; then
      spf_note_warn "SPF redirect uses a macro this checker does not expand: ${redirect}"
    elif [ "$valid" -ne 0 ]; then
      spf_note_error "SPF redirect target is not a valid domain: ${redirect}"
    elif [ "$SPF_LOOKUPS" -le 10 ]; then
      spf_fetch_record "$redirect"
      case "$SPF_FETCH_STATUS" in
        dns) spf_note_dns "Could not follow SPF redirect=${redirect} — ${DNS_STATUS#error:}" ;;
        missing) spf_note_error "SPF redirect=${redirect} has no SPF record" ;;
        duplicate) spf_note_error "SPF redirect=${redirect} publishes more than one SPF record" ;;
        ok) spf_walk "$SPF_FETCH_RECORD" "$redirect" ;;
      esac
    fi
  fi
  spf_pop "$origin"
}

check_mx() {
  SECTION="MX records"
  say "MX records (where mail for this domain is delivered)"
  dns_query MX "$DOMAIN"
  case "$DNS_STATUS" in
    error:*) dns_error_warn "MX records" ;;
    nxdomain) fail "Domain ${DOMAIN} does not exist in DNS (NXDOMAIN) — check the spelling" ;;
    nodata)
      local implicit=0
      local addr_error=""
      dns_query A "$DOMAIN"
      case "$DNS_STATUS" in
        ok) implicit=1 ;;
        error:*) addr_error="$DNS_STATUS" ;;
      esac
      if [ "$implicit" -eq 0 ] && [ -z "$addr_error" ]; then
        dns_query AAAA "$DOMAIN"
        case "$DNS_STATUS" in
          ok) implicit=1 ;;
          error:*) addr_error="$DNS_STATUS" ;;
        esac
      fi
      if [ "$implicit" -eq 1 ]; then
        warn "No MX records, but the domain has an address record. Receivers may fall back to that address as an implicit MX; publish explicit MX records if the domain receives mail"
      elif [ -n "$addr_error" ]; then
        DNS_STATUS="$addr_error"
        dns_error_warn "implicit MX address records"
      else
        fail "No MX records and no address record — this domain cannot receive mail. If it should, publish the mail provider MX records; if it never sends or receives mail, publish a null MX (0 .) and a strict SPF/DMARC policy"
      fi
      ;;
    ok)
      local mx_list
      mx_list="$(printf '%s\n' "$DNS_RECORDS" | tr '\n' ';' | sed 's/;$//;s/;/; /g')"
      if printf '%s\n' "$DNS_RECORDS" | grep -qE '^0 \.$'; then
        warn "Null MX (0 .) — this domain declares it accepts no mail. Correct for a no-mail domain; wrong if anyone expects email here"
      else
        ok "MX records present: ${mx_list}"
      fi
      ;;
  esac
  say ""
}

check_spf() {
  SECTION="SPF"
  say "SPF (which servers may send mail as this domain)"
  spf_fetch_record "$DOMAIN"
  case "$SPF_FETCH_STATUS" in
    dns)
      dns_error_warn "SPF"
      say ""
      return 0
      ;;
    missing)
      if [ "$DNS_STATUS" = "nxdomain" ]; then
        fail "Domain does not exist (NXDOMAIN) — no SPF possible"
      else
        fail "No SPF record (v=spf1 ...) at ${DOMAIN} — receivers cannot verify senders, so spoofed mail is harder to spot and real mail is more likely to land in spam"
      fi
      say ""
      return 0
      ;;
    duplicate)
      local spf_records spf_count
      spf_records="$(printf '%s\n' "$DNS_RECORDS" | grep -iE '^v=spf1([[:space:]]|$)' || true)"
      spf_count="$(printf '%s\n' "$spf_records" | grep -c . || true)"
      fail "${spf_count} SPF records found — SPF allows exactly one; receivers may treat this as a permanent error (permerror). Merge them into a single record"
      while IFS= read -r record; do
        [ -n "$record" ] && info "$record"
      done <<<"$spf_records"
      say ""
      return 0
      ;;
  esac

  local spf err
  spf="$SPF_FETCH_RECORD"
  info "SPF: ${spf}"
  SPF_LOOKUPS=0
  SPF_PTR=0
  SPF_ALL=""
  SPF_REDIRECT=""
  SPF_STACK=""
  SPF_HARD_ERRORS=()
  SPF_DNS_ERRORS=()
  SPF_WARNINGS=()
  spf_walk "$spf" "$DOMAIN"

  if [ "${#SPF_HARD_ERRORS[@]}" -gt 0 ]; then
    for err in "${SPF_HARD_ERRORS[@]}"; do
      fail "$err"
    done
  fi
  if [ "${#SPF_DNS_ERRORS[@]}" -gt 0 ]; then
    for err in "${SPF_DNS_ERRORS[@]}"; do
      warn "$err"
    done
  fi
  if [ "${#SPF_WARNINGS[@]}" -gt 0 ]; then
    for err in "${SPF_WARNINGS[@]}"; do
      warn "$err"
    done
  fi

  if [ "$SPF_LOOKUPS" -gt 10 ]; then
    fail "SPF needs ${SPF_LOOKUPS} DNS lookups (include/a/mx/ptr/exists/redirect, including nested lookups) — over the 10-lookup limit, receivers return permerror and SPF effectively breaks"
  fi

  if [ "${#SPF_HARD_ERRORS[@]}" -eq 0 ] && [ "${#SPF_DNS_ERRORS[@]}" -eq 0 ]; then
    case "$SPF_ALL" in
      "+all") fail "SPF uses +all — that authorizes every server on the internet to send as this domain. Remove it; end with -all (or ~all while testing)" ;;
      "?all") warn "SPF uses ?all (neutral) — it tells receivers nothing. Move to ~all, then -all once every legitimate sender is listed" ;;
      "~all") ok "SPF present, ends in ~all (softfail) — reasonable while rolling out; move to -all once DMARC reports show no legitimate sender is missing" ;;
      "-all") ok "SPF present, ends in -all (hard fail for unlisted senders) — the strict, finished state" ;;
      "")
        if [ -n "$SPF_REDIRECT" ]; then
          warn "SPF has no 'all' mechanism and relies on redirect=${SPF_REDIRECT}, but that redirect did not yield a usable policy"
        else
          warn "SPF present but has no 'all' mechanism — add -all (or ~all while testing) so unlisted senders get a clear answer"
        fi
        ;;
    esac
  fi
  if [ "$SPF_PTR" -eq 1 ]; then
    warn "SPF uses the deprecated ptr mechanism — slow and unreliable; replace it with include/a/mx"
  fi
  if [ "$SPF_LOOKUPS" -ge 8 ] && [ "$SPF_LOOKUPS" -le 10 ]; then
    info "SPF DNS lookups: ${SPF_LOOKUPS} of the 10 allowed — little headroom for adding senders"
  fi
  say ""
}

dkim_tag() {
  local record="$1"
  local want="$2"
  local part key value
  local IFS=';'
  for part in $record; do
    key="$(printf '%s' "$part" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
    case "$key" in
      *=*)
        value="${key#*=}"
        key="${key%%=*}"
        key="$(printf '%s' "$key" | sed 's/[[:space:]]*$//')"
        value="$(printf '%s' "$value" | sed 's/^[[:space:]]*//')"
        if [ "$(tolower "$key")" = "$want" ]; then
          printf '%s' "$value"
          return 0
        fi
        ;;
    esac
  done
  return 1
}

dkim_has_duplicate_tags() {
  local record="$1"
  local part key
  local seen=" "
  local IFS=';'
  for part in $record; do
    part="$(printf '%s' "$part" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
    [ -n "$part" ] || continue
    case "$part" in
      *=*)
        key="$(tolower "$(printf '%s' "${part%%=*}" | sed 's/[[:space:]]*$//')")"
        case "$seen" in
          *" ${key} "*) return 0 ;;
        esac
        seen="${seen}${key} "
        ;;
    esac
  done
  return 1
}

check_one_dkim() {
  local sel="$1"
  local named="$2"
  local rec key_type key_value testing verdict bits
  dns_query TXT "${sel}._domainkey.${DOMAIN}"
  case "$DNS_STATUS" in
    error:*)
      warn "Could not check DKIM selector ${sel} — ${DNS_STATUS#error:}"
      DKIM_ERRORS=$((DKIM_ERRORS + 1))
      return 0
      ;;
    nxdomain | nodata)
      if [ "$named" -eq 1 ]; then
        fail "Named DKIM selector ${sel} has no TXT record at ${sel}._domainkey.${DOMAIN}"
      fi
      return 0
      ;;
  esac

  local dkim_count
  dkim_count="$(printf '%s\n' "$DNS_RECORDS" | grep -c . || true)"
  case "$dkim_count" in '' | *[!0-9]*) dkim_count=0 ;; esac
  if [ "$dkim_count" -gt 1 ]; then
    fail "DKIM selector ${sel} has ${dkim_count} TXT records; RFC 6376 requires exactly one"
    return 0
  fi

  rec="$(printf '%s\n' "$DNS_RECORDS" | head -n1)"
  if ! printf '%s' "$rec" | grep -qiE '(^|;)[[:space:]]*v=|(^|;)[[:space:]]*[pk]='; then
    if [ "$named" -eq 1 ]; then
      fail "Named DKIM selector ${sel} has a TXT record that is not a DKIM key"
    fi
    return 0
  fi

  if dkim_has_duplicate_tags "$rec"; then
    fail "DKIM selector ${sel} repeats a tag; the result is undefined"
    return 0
  fi
  if dkim_tag "$rec" v >/dev/null; then
    if [ "$(dkim_tag "$rec" v)" != "DKIM1" ]; then
      fail "DKIM selector ${sel} has version $(dkim_tag "$rec" v), not DKIM1"
      return 0
    fi
  fi

  if ! dkim_tag "$rec" p >/dev/null; then
    warn "DKIM selector ${sel} has no p= tag — that is not a revoked key; the record is incomplete"
    return 0
  fi
  key_value="$(dkim_tag "$rec" p || true)"
  key_type="$(dkim_tag "$rec" k || true)"
  key_type="$(tolower "${key_type:-rsa}")"
  testing="$(dkim_tag "$rec" t || true)"

  if [ -z "$key_value" ]; then
    warn "DKIM selector ${sel} has an empty p= (revoked key) — fine if retired deliberately; remove stale selectors to avoid confusion"
    DKIM_REVOKED=$((DKIM_REVOKED + 1))
    return 0
  fi

  verdict="$(python3 "${CHECKER_ROOT}/lib/dkim_key.py" "$key_type" "$key_value")"
  case "$verdict" in
    ok\ *)
      bits="${verdict#ok }"
      DKIM_FOUND=$((DKIM_FOUND + 1))
      ok "DKIM public key found under selector ${sel} (${key_type}, ${bits}-bit)"
      if [ "$key_type" = "rsa" ] && [ "$bits" -lt 2048 ]; then
        warn "DKIM selector ${sel} uses a ${bits}-bit RSA key — rotate to 2048-bit keys in the mail provider"
      fi
      ;;
    short)
      DKIM_FOUND=$((DKIM_FOUND + 1))
      warn "DKIM selector ${sel} uses an RSA key shorter than 1024 bits"
      ;;
    *)
      warn "DKIM selector ${sel} publishes a ${key_type} key that could not be decoded"
      ;;
  esac
  case ":${testing}:" in
    *:y:*)
      warn "DKIM selector ${sel} is in testing mode (t=y) — receivers are asked not to treat a failed signature as a hard failure"
      ;;
  esac
}

check_dkim() {
  SECTION="DKIM"
  say "DKIM (cryptographic signature on outgoing mail)"
  info "Selectors cannot be listed from DNS; trying common names. A miss here is not proof DKIM is absent."

  local sel tried="" 
  local named
  DKIM_FOUND=0
  DKIM_REVOKED=0
  DKIM_ERRORS=0

  for sel in "${DEFAULT_DKIM_SELECTORS[@]}"; do
    case " ${tried} " in
      *" ${sel} "*) continue ;;
    esac
    tried="${tried} ${sel}"
    named=0
    if [ "${#CUSTOM_SELECTORS[@]}" -gt 0 ]; then
      for custom in "${CUSTOM_SELECTORS[@]}"; do
        if [ "$(tolower "$custom")" = "$sel" ]; then
          named=1
        fi
      done
    fi
    check_one_dkim "$sel" "$named"
  done

  if [ "${#CUSTOM_SELECTORS[@]}" -gt 0 ]; then
    for sel in "${CUSTOM_SELECTORS[@]}"; do
      sel="$(tolower "$sel")"
      case " ${tried} " in
        *" ${sel} "*) continue ;;
      esac
      tried="${tried} ${sel}"
      check_one_dkim "$sel" 1
    done
  fi

  if [ "$DKIM_FOUND" -eq 0 ] && [ "$DKIM_REVOKED" -gt 0 ]; then
    warn "Every DKIM key found under the selectors tried is revoked — publish a current key or remove the stale selectors"
  elif [ "$DKIM_FOUND" -eq 0 ] && [ "$DKIM_ERRORS" -eq 0 ] && [ "${#CUSTOM_SELECTORS[@]}" -eq 0 ]; then
    warn "No DKIM key found under the common selectors tried (${tried# }). DKIM may still exist under a provider-specific selector — get it from the provider console or a sent message DKIM-Signature s= value, then re-run with --dkim-selector"
  fi
  say ""
}

dmarc_records_at() {
  local name="$1"
  dns_query TXT "_dmarc.${name}"
  DMARC_LOOKUP_STATUS="$DNS_STATUS"
  DMARC_LOOKUP_RECORDS=""
  if [ "$DNS_STATUS" = "ok" ]; then
    DMARC_LOOKUP_RECORDS="$(printf '%s\n' "$DNS_RECORDS" | grep -E '^[[:space:]]*v[[:space:]]*=[[:space:]]*DMARC1([[:space:]]*;|[[:space:]]*$)' || true)"
  fi
}

dmarc_parse_tags() {
  local record="$1"
  local part key value
  DMARC_TAGS_V=""
  DMARC_TAGS_P=""
  DMARC_TAGS_SP=""
  DMARC_TAGS_NP=""
  DMARC_TAGS_RUA=""
  DMARC_TAGS_PCT=""
  DMARC_TAGS_T=""
  DMARC_TAGS_P_SET=0
  DMARC_TAGS_SP_SET=0
  DMARC_TAGS_NP_SET=0
  DMARC_TAGS_PCT_SET=0
  DMARC_TAGS_T_SET=0
  DMARC_TAG_ERRORS=()
  local seen=" "
  local IFS=';'
  for part in $record; do
    part="$(printf '%s' "$part" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
    [ -n "$part" ] || continue
    case "$part" in
      *=*)
        key="${part%%=*}"
        value="${part#*=}"
        key="$(tolower "$(printf '%s' "$key" | sed 's/[[:space:]]*$//')")"
        value="$(printf '%s' "$value" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
        case "$seen" in
          *" ${key} "*) DMARC_TAG_ERRORS+=("DMARC tag ${key} is repeated") ;;
        esac
        seen="${seen}${key} "
        if [ -z "$value" ]; then
          DMARC_TAG_ERRORS+=("DMARC tag ${key}= is empty")
        fi
        case "$key" in
          v) DMARC_TAGS_V="$value" ;;
          p) DMARC_TAGS_P="$value"; DMARC_TAGS_P_SET=1 ;;
          sp) DMARC_TAGS_SP="$value"; DMARC_TAGS_SP_SET=1 ;;
          np) DMARC_TAGS_NP="$value"; DMARC_TAGS_NP_SET=1 ;;
          rua) DMARC_TAGS_RUA="$value" ;;
          pct) DMARC_TAGS_PCT="$value"; DMARC_TAGS_PCT_SET=1 ;;
          t) DMARC_TAGS_T="$value"; DMARC_TAGS_T_SET=1 ;;
        esac
        ;;
    esac
  done
}

valid_dmarc_policy() {
  case "$1" in
    none | quarantine | reject) return 0 ;;
    *) return 1 ;;
  esac
}

valid_rua() {
  local list="$1"
  local uri addr
  local IFS=','
  [ -n "$list" ] || return 1
  case "$list" in
    ,* | *, | *,,*) return 1 ;;
  esac
  for uri in $list; do
    uri="$(printf '%s' "$uri" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
    case "$uri" in
      mailto:*)
        addr="${uri#mailto:}"
        addr="${addr%%\?*}"
        addr="${addr%%!*}"
        [[ "$addr" =~ ^[^@[:space:]]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$ ]] || return 1
        ;;
      https://?*)
        local host="${uri#https://}"
        host="${host%%/*}"
        [[ "$host" =~ ^[A-Za-z0-9.-]+\.[A-Za-z]{2,}$ ]] || return 1
        ;;
      *) return 1 ;;
    esac
  done
  return 0
}

parent_domain() {
  local name="$1"
  if [[ "$name" == *.* ]]; then
    printf '%s' "${name#*.}"
  fi
}

check_dmarc() {
  SECTION="DMARC policy"
  say "DMARC (what receivers should do with mail that fails SPF/DKIM)"

  local current="$DOMAIN"
  local record="" source="" inherited=0
  local queries=0
  local count labels

  dmarc_records_at "$current"
  if [[ "$DMARC_LOOKUP_STATUS" == error:* ]]; then
    dns_error_warn "DMARC"
    say ""
    return 0
  fi
  count="$(printf '%s\n' "$DMARC_LOOKUP_RECORDS" | grep -c . || true)"
  case "$count" in '' | *[!0-9]*) count=0 ;; esac
  if [ "$count" -gt 1 ]; then
    fail "${count} DMARC records at _dmarc.${DOMAIN} — exactly one is allowed; receivers may ignore all of them. Keep one"
    say ""
    return 0
  elif [ "$count" -eq 1 ]; then
    record="$DMARC_LOOKUP_RECORDS"
    source="$DOMAIN"
  else
    # RFC 9989 DNS tree walk, bounded to 8 queries.
    labels="$(awk -F. '{ print NF }' <<<"$DOMAIN")"
    if [ "$labels" -gt 8 ]; then
      current="$(printf '%s' "$DOMAIN" | awk -F. '{ out=$NF; for (i=NF-1; i>=NF-6; i--) out=$(i) "." out; print out }')"
    else
      current="$(parent_domain "$DOMAIN")"
    fi
    while [ -n "$current" ] && [ "$queries" -lt 7 ]; do
      queries=$((queries + 1))
      dmarc_records_at "$current"
      if [[ "$DMARC_LOOKUP_STATUS" == error:* ]]; then
        dns_error_warn "DMARC"
        say ""
        return 0
      fi
      count="$(printf '%s\n' "$DMARC_LOOKUP_RECORDS" | grep -c . || true)"
      case "$count" in '' | *[!0-9]*) count=0 ;; esac
      if [ "$count" -gt 1 ]; then
        fail "${count} DMARC records at _dmarc.${current} — exactly one is allowed; receivers may ignore all of them"
        say ""
        return 0
      elif [ "$count" -eq 1 ]; then
        record="$DMARC_LOOKUP_RECORDS"
        source="$current"
        inherited=1
        break
      fi
      current="$(parent_domain "$current")"
    done
  fi

  if [ -z "$record" ]; then
    fail "No DMARC record at _dmarc.${DOMAIN} or its parent domains — receivers get no instruction for spoofed mail and you get no reports. Start with p=none and rua reporting, then tighten"
    say ""
    return 0
  fi

  info "DMARC: ${record}"
  dmarc_parse_tags "$record"
  if [ "$DMARC_TAGS_V" != "DMARC1" ]; then
    fail "DMARC version tag is '${DMARC_TAGS_V}', not DMARC1 — receivers will ignore the record"
    say ""
    return 0
  fi

  local policy
  if [ "$DMARC_TAGS_P_SET" -eq 0 ]; then
    policy="none"
    warn "DMARC record has no p= tag — RFC 9989 treats a missing p as p=none"
  elif ! valid_dmarc_policy "$DMARC_TAGS_P"; then
    fail "DMARC policy p=${DMARC_TAGS_P} is not a standard value (none/quarantine/reject)"
    policy=""
  else
    policy="$DMARC_TAGS_P"
  fi

  local tag_error
  if [ "${#DMARC_TAG_ERRORS[@]}" -gt 0 ]; then
    for tag_error in "${DMARC_TAG_ERRORS[@]}"; do
      fail "$tag_error"
    done
  fi
  if [ "$DMARC_TAGS_SP_SET" -eq 1 ] && ! valid_dmarc_policy "$DMARC_TAGS_SP"; then
    fail "DMARC subdomain policy sp=${DMARC_TAGS_SP} is not a standard value (none/quarantine/reject)"
  fi
  if [ "$DMARC_TAGS_NP_SET" -eq 1 ] && ! valid_dmarc_policy "$DMARC_TAGS_NP"; then
    fail "DMARC non-existent-subdomain policy np=${DMARC_TAGS_NP} is not a standard value (none/quarantine/reject)"
  fi

  if [ "$inherited" -eq 1 ]; then
    if [ -n "$DMARC_TAGS_SP" ] && valid_dmarc_policy "$DMARC_TAGS_SP"; then
      policy="$DMARC_TAGS_SP"
    fi
    info "No DMARC record at _dmarc.${DOMAIN}; using the policy inherited from ${source}"
  fi

  local inherited_note=""
  if [ "$inherited" -eq 1 ]; then
    inherited_note=" (inherited from ${source})"
  fi
  if [ -n "$policy" ]; then
    case "$policy" in
      reject) ok "DMARC policy reject${inherited_note} — spoofed mail that fails alignment should be rejected" ;;
      quarantine) ok "DMARC policy quarantine${inherited_note} — failing mail should go to spam/junk" ;;
      none) warn "DMARC policy none${inherited_note} — monitoring only: spoofed mail is still delivered" ;;
    esac
  fi

  # SECTION is read by record() in lib/common.sh.
  # shellcheck disable=SC2034
  SECTION="DMARC reporting"
  if [ -n "$DMARC_TAGS_RUA" ]; then
    if valid_rua "$DMARC_TAGS_RUA"; then
      ok "Aggregate reports (rua) go to: ${DMARC_TAGS_RUA} — make sure someone actually reads them"
      case "$DMARC_TAGS_RUA" in
        *'!'*) warn "DMARC rua uses the legacy RFC 7489 mailto size limit; RFC 9989 removed that syntax" ;;
      esac
    else
      fail "DMARC rua=${DMARC_TAGS_RUA} is not a mailto: or https: reporting URI"
    fi
  else
    warn "No rua reporting address — there is no visibility into who sends as this domain or what is failing. Add rua=mailto:dmarc@${DOMAIN} or a DMARC report service"
  fi

  if [ "$DMARC_TAGS_PCT_SET" -eq 1 ]; then
    if [[ "$DMARC_TAGS_PCT" =~ ^[0-9]{1,3}$ ]] && [ "$DMARC_TAGS_PCT" -le 100 ]; then
      warn "DMARC pct=${DMARC_TAGS_PCT} is a legacy RFC 7489 tag; RFC 9989 replaces it with t=y or t=n"
    else
      fail "DMARC pct=${DMARC_TAGS_PCT} is not an integer from 0 to 100"
    fi
  fi
  if [ "$DMARC_TAGS_T_SET" -eq 1 ]; then
    case "$DMARC_TAGS_T" in
      y) warn "DMARC t=y — testing mode: receivers are asked to apply a policy one level below p/sp" ;;
      n) info "DMARC t=n — apply the published policy" ;;
      *) fail "DMARC t=${DMARC_TAGS_T} is not y or n" ;;
    esac
  fi
  if [ "$inherited" -eq 0 ]; then
    if [ -n "$DMARC_TAGS_SP" ] && valid_dmarc_policy "$DMARC_TAGS_SP"; then
      info "Subdomain policy sp=${DMARC_TAGS_SP}"
    else
      info "No valid sp= tag — subdomains inherit the p= policy above"
    fi
  fi
  say ""
}
