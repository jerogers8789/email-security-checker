# shellcheck shell=bash
# SPF, DKIM, and DMARC checks. MX is reported as context for the domain.

DEFAULT_DKIM_SELECTORS="google selector1 selector2 default k1 s1 s2"

check_mx() {
  SECTION="MX records"
  say "MX records (where mail for this domain is delivered)"
  dns_query MX "$DOMAIN"
  case "$DNS_STATUS" in
    error:*) dns_error_warn "MX records" ;;
    nxdomain) fail "Domain ${DOMAIN} does not exist in DNS (NXDOMAIN) — check the spelling" ;;
    nodata)
      fail "No MX records — this domain cannot receive mail. If it should, publish the mail provider MX records; if it never sends or receives mail, publish a null MX (0 .) and a strict SPF/DMARC policy"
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

spf_lookup_count() {
  # Count DNS-querying mechanisms, following include: and redirect= up to the RFC 7208 limit.
  local record="$1"
  local depth="$2"
  local visited="$3"
  local count=0
  local mech target nested

  if [ "$depth" -gt 10 ]; then
    printf '%s' "$count"
    return 0
  fi

  for mech in $record; do
    case "$mech" in
      include:*)
        count=$((count + 1))
        target="${mech#include:}"
        target="$(tolower "${target%.}")"
        case " ${visited} " in
          *" ${target} "*) continue ;;
        esac
        dns_query TXT "$target"
        if [ "$DNS_STATUS" = "ok" ]; then
          nested="$(printf '%s\n' "$DNS_RECORDS" | grep -iE '^v=spf1([[:space:]]|$)' | head -n1 || true)"
          if [ -n "$nested" ]; then
            count=$((count + $(spf_lookup_count "$nested" $((depth + 1)) "${visited} ${target}")))
          fi
        fi
        ;;
      redirect=*)
        count=$((count + 1))
        target="${mech#redirect=}"
        target="$(tolower "${target%.}")"
        case " ${visited} " in
          *" ${target} "*) continue ;;
        esac
        dns_query TXT "$target"
        if [ "$DNS_STATUS" = "ok" ]; then
          nested="$(printf '%s\n' "$DNS_RECORDS" | grep -iE '^v=spf1([[:space:]]|$)' | head -n1 || true)"
          if [ -n "$nested" ]; then
            count=$((count + $(spf_lookup_count "$nested" $((depth + 1)) "${visited} ${target}")))
          fi
        fi
        ;;
      exists:* | a | a:* | a/* | mx | mx:* | mx/* | ptr | ptr:*)
        count=$((count + 1))
        ;;
    esac
  done
  printf '%s' "$count"
}

check_spf() {
  SECTION="SPF"
  say "SPF (which servers may send mail as this domain)"
  dns_query TXT "$DOMAIN"
  case "$DNS_STATUS" in
    error:*)
      dns_error_warn "SPF"
      say ""
      return 0
      ;;
    nxdomain)
      fail "Domain does not exist (NXDOMAIN) — no SPF possible"
      say ""
      return 0
      ;;
  esac

  local spf_records spf_count spf lookups ptr all_mech mech
  spf_records="$(printf '%s\n' "$DNS_RECORDS" | grep -iE '^v=spf1([[:space:]]|$)' || true)"
  spf_count="$(printf '%s\n' "$spf_records" | grep -c . || true)"
  case "$spf_count" in
    '' | *[!0-9]*) spf_count=0 ;;
  esac

  if [ "$spf_count" -eq 0 ]; then
    fail "No SPF record (v=spf1 ...) at ${DOMAIN} — receivers cannot verify senders, so spoofed mail is harder to spot and real mail is more likely to land in spam"
  elif [ "$spf_count" -gt 1 ]; then
    fail "${spf_count} SPF records found — SPF allows exactly one; receivers may treat this as a permanent error (permerror). Merge them into a single record"
    printf '%s\n' "$spf_records" | while IFS= read -r record; do
      info "$record"
    done
  else
    spf="$spf_records"
    info "SPF: ${spf}"
    ptr=0
    all_mech=""
    for mech in $spf; do
      case "$mech" in
        v=spf1) ;;
        +all | all) all_mech="+all" ;;
        -all) all_mech="-all" ;;
        '~all') all_mech="~all" ;;
        '?all') all_mech="?all" ;;
        ptr | ptr:*) ptr=1 ;;
      esac
    done
    lookups="$(spf_lookup_count "$spf" 0 "$DOMAIN")"
    case "$all_mech" in
      "+all") fail "SPF ends in +all — that authorizes every server on the internet to send as this domain. Remove it; end with -all (or ~all while testing)" ;;
      "?all") warn "SPF ends in ?all (neutral) — it tells receivers nothing. Move to ~all, then -all once every legitimate sender is listed" ;;
      "~all") ok "SPF present, ends in ~all (softfail) — reasonable while rolling out; move to -all once DMARC reports show no legitimate sender is missing" ;;
      "-all") ok "SPF present, ends in -all (hard fail for unlisted senders) — the strict, finished state" ;;
      "") warn "SPF present but has no 'all' mechanism — add -all (or ~all while testing) so unlisted senders get a clear answer" ;;
    esac
    if [ "$ptr" -eq 1 ]; then
      warn "SPF uses the deprecated ptr mechanism — slow and unreliable; replace it with include/a/mx"
    fi
    if [ "$lookups" -gt 10 ]; then
      warn "SPF needs about ${lookups} DNS lookups (include/a/mx/exists/redirect, including nested includes) — over the 10-lookup limit, receivers return permerror and SPF effectively breaks. Flatten or remove unused senders"
    elif [ "$lookups" -ge 8 ]; then
      info "SPF DNS lookups: about ${lookups} of the 10 allowed — little headroom for adding senders"
    fi
  fi
  say ""
}

check_dkim() {
  SECTION="DKIM"
  say "DKIM (cryptographic signature on outgoing mail)"
  local extra_note=""
  if [ "${#CUSTOM_SELECTORS[@]}" -gt 0 ]; then
    extra_note=" plus your --dkim-selector"
  fi
  info "Selectors cannot be listed from DNS; trying common names${extra_note}. A miss here is not proof DKIM is absent."

  local sel rec pval tried="" found="" revoked="" short="" errors=0 tried_count=0
  local selectors=()
  # shellcheck disable=SC2206
  selectors=($DEFAULT_DKIM_SELECTORS)
  if [ "${#CUSTOM_SELECTORS[@]}" -gt 0 ]; then
    selectors+=("${CUSTOM_SELECTORS[@]}")
  fi
  for sel in "${selectors[@]}"; do
    case " ${tried} " in
      *" ${sel} "*) continue ;;
    esac
    tried="${tried} ${sel}"
    tried_count=$((tried_count + 1))
    dns_query TXT "${sel}._domainkey.${DOMAIN}"
    case "$DNS_STATUS" in
      error:*) errors=$((errors + 1)) ;;
      ok)
        rec="$(printf '%s\n' "$DNS_RECORDS" | grep -iE '(^|;)[[:space:]]*v=DKIM1|(^|;)[[:space:]]*p=' | head -n1 || true)"
        [ -n "$rec" ] || continue
        pval="$(printf '%s' "$rec" | tr -d ' ' | sed -n 's/.*p=\([^;]*\).*/\1/p')"
        if [ -z "$pval" ]; then
          revoked="${revoked} ${sel}"
        else
          found="${found} ${sel}"
          # Base64 length approximates key size: ~216 chars is 1024-bit, ~392 is 2048-bit.
          if [ "${#pval}" -lt 300 ]; then
            short="${short} ${sel}"
          fi
        fi
        ;;
    esac
  done

  if [ -n "$found" ]; then
    ok "DKIM public key(s) found under selector(s):${found} — outgoing mail can be signed and verified"
    if [ -n "$short" ]; then
      warn "DKIM key(s) look short (probably 1024-bit) under selector(s):${short} — rotate to 2048-bit keys in the mail provider"
    fi
    if [ -n "$revoked" ]; then
      warn "DKIM selector(s) with an empty p= (revoked key):${revoked} — fine if retired deliberately; remove stale selectors to avoid confusion"
    fi
  elif [ "$errors" -gt 0 ] && [ "$errors" -eq "$tried_count" ]; then
    warn "Could not check DKIM — every selector query failed at the resolver. Retry, or use --server 8.8.8.8"
  elif [ "${#CUSTOM_SELECTORS[@]}" -gt 0 ]; then
    fail "No DKIM key found under your selector(s) ${CUSTOM_SELECTORS[*]} (also tried:${tried}) — if that selector came from the provider, DKIM signing is not set up or DNS has not propagated"
  else
    warn "No DKIM key found under the common selectors tried (${tried# }). DKIM may still exist under a provider-specific selector — get it from the provider console or a sent message DKIM-Signature s= value, then re-run with --dkim-selector. If there is none, enable DKIM signing: unsigned mail increasingly lands in spam"
  fi
  say ""
}

dmarc_tag() {
  local record="$1"
  local key="$2"
  printf '%s' "$record" | tr ';' '\n' | sed -n "s/^[[:space:]]*${key}=//p" | head -n1 | sed 's/^[[:space:]]*//;s/[[:space:]]*$//'
}

check_dmarc() {
  SECTION="DMARC policy"
  say "DMARC (what receivers should do with mail that fails SPF/DKIM)"
  dns_query TXT "_dmarc.${DOMAIN}"
  case "$DNS_STATUS" in
    error:*)
      dns_error_warn "DMARC"
      say ""
      return 0
      ;;
    nxdomain | nodata)
      fail "No DMARC record at _dmarc.${DOMAIN} — receivers get no instruction for spoofed mail and you get no reports. Start with p=none and rua reporting, then tighten"
      say ""
      return 0
      ;;
  esac

  local records count record policy pct rua sp
  records="$(printf '%s\n' "$DNS_RECORDS" | grep -iE '^v=DMARC1' || true)"
  count="$(printf '%s\n' "$records" | grep -c . || true)"
  case "$count" in
    '' | *[!0-9]*) count=0 ;;
  esac

  if [ "$count" -eq 0 ]; then
    fail "A TXT record exists at _dmarc.${DOMAIN} but it is not a DMARC record (no v=DMARC1) — receivers will ignore it"
  elif [ "$count" -gt 1 ]; then
    fail "${count} DMARC records at _dmarc.${DOMAIN} — exactly one is allowed; receivers may ignore all of them. Keep one"
  else
    record="$records"
    info "DMARC: ${record}"
    policy="$(dmarc_tag "$record" p)"
    pct="$(dmarc_tag "$record" pct)"
    rua="$(dmarc_tag "$record" rua)"
    sp="$(dmarc_tag "$record" sp)"
    case "$policy" in
      reject) ok "DMARC policy p=reject — spoofed mail that fails alignment should be rejected. This is the finished state" ;;
      quarantine) ok "DMARC policy p=quarantine — failing mail should go to spam/junk. Good; move to p=reject once reports are clean" ;;
      none) warn "DMARC policy p=none — monitoring only: spoofed mail is still delivered. Read the rua reports, fix legitimate senders, then move to quarantine, then reject" ;;
      "") fail "DMARC record has no p= policy tag — receivers will ignore it" ;;
      *) warn "DMARC policy p=${policy} is not a standard value (none/quarantine/reject) — check the record" ;;
    esac
    SECTION="DMARC reporting"
    if [ -n "$rua" ]; then
      ok "Aggregate reports (rua) go to: ${rua} — make sure someone actually reads them"
    else
      warn "No rua reporting address — there is no visibility into who sends as this domain or what is failing. Add rua=mailto:dmarc@${DOMAIN} or a DMARC report service"
    fi
    if [ -n "$pct" ] && [ "$pct" != "100" ]; then
      warn "DMARC pct=${pct} — policy applies to only ${pct}% of failing mail (a rollout step). Raise to 100 as confidence grows"
    fi
    if [ -n "$sp" ]; then
      info "Subdomain policy sp=${sp}"
    else
      info "No sp= tag — subdomains inherit the p= policy above"
    fi
  fi
  say ""
}
