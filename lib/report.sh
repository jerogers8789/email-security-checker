# shellcheck shell=bash
# Score, text summary, JSON, and optional Markdown report.

compute_score() {
  local total
  total=$((PASS_COUNT + WARN_COUNT + FAIL_COUNT))
  if [ "$total" -gt 0 ]; then
    SCORE=$(((PASS_COUNT * 100 + WARN_COUNT * 50) / total))
  else
    SCORE=0
  fi
  SCORE_RAW=$SCORE
  SCORE_CAP=100
  if [ "$FAIL_COUNT" -gt 0 ]; then
    SCORE_CAP=69
    if [ "$SCORE" -gt "$SCORE_CAP" ]; then
      SCORE=$SCORE_CAP
    fi
  fi

  if [ "$FAIL_COUNT" -gt 0 ]; then
    RESULT="action-needed"
    RESULT_TEXT="Action needed — fix the FAIL items first, then work the warnings."
  elif [ "$DNS_ERRORS" -gt 0 ]; then
    RESULT="inconclusive"
    RESULT_TEXT="Inconclusive — one or more DNS queries failed, so the result is not a clean bill of health. Retry, or query a public resolver with --server 8.8.8.8."
  elif [ "$WARN_COUNT" -gt 0 ]; then
    RESULT="mostly-good"
    RESULT_TEXT="Mostly good — no failures; review the warnings."
  else
    RESULT="good"
    RESULT_TEXT="Good — all checks passed."
  fi

  if [ "$SCORE" -lt "$SCORE_RAW" ]; then
    RESULT_TEXT="${RESULT_TEXT} Score capped at ${SCORE_CAP} (raw score ${SCORE_RAW}) until the FAIL items are fixed."
  fi
  if [ "$DNS_ERRORS" -gt 0 ] && [ "$RESULT" != "inconclusive" ]; then
    RESULT_TEXT="${RESULT_TEXT} (${DNS_ERRORS} DNS query failure(s) at the resolver — treat this score as provisional.)"
  fi
  TOTAL=$total
}

score_cap_note() {
  if [ "${SCORE:-0}" -lt "${SCORE_RAW:-0}" ]; then
    printf ' (capped at %d because FAIL items are present; raw score %d)' "$SCORE_CAP" "$SCORE_RAW"
  fi
}

write_report() {
  local path="$1"
  local check status rest section detail icon
  [ -n "$path" ] || return 0
  if [ "${FORCE_REPORT:-0}" != "1" ]; then
    if [ -L "$path" ] || [ -e "$path" ]; then
      echo "ERROR: report already exists: ${path} (pass --force to overwrite)" >&2
      exit 2
    fi
    set -C
    if ! : >"$path"; then
      set +C
      echo "ERROR: could not create report: ${path}" >&2
      exit 2
    fi
    set +C
  fi
  {
    printf '# Email security check — %s\n\n' "$DOMAIN"
    printf -- '- **Date:** %s\n' "$DATE_V"
    printf -- '- **Score:** %s / 100%s  (%s passed, %s warnings, %s failed)\n' \
      "$SCORE" "$(score_cap_note)" "$PASS_COUNT" "$WARN_COUNT" "$FAIL_COUNT"
    printf -- '- **Result:** %s\n\n' "$RESULT_TEXT"
    printf '| Status | Check | Detail |\n'
    printf '| --- | --- | --- |\n'
    for check in "${CHECKS[@]:-}"; do
      [ -n "$check" ] || continue
      status="${check%%|*}"
      rest="${check#*|}"
      section="${rest%%|*}"
      detail="${rest#*|}"
      case "$status" in
        PASS) icon="PASS" ;;
        WARN) icon="WARN" ;;
        *) icon="FAIL" ;;
      esac
      printf '| %s | %s | %s |\n' "$icon" "$section" "$(printf '%s' "$detail" | sed 's/|/\\|/g')"
    done
    printf '\n_Read-only DNS check (email-security-checker). Score: PASS = 1, WARN = 0.5, FAIL = 0, then any FAIL caps the score at 69. DKIM selectors cannot be enumerated from DNS, so a miss means the selectors tried did not publish a key. This reads published DNS only — it does not send mail or verify a real message._\n'
  } >"$path" || {
    echo "ERROR: could not write report: ${path}" >&2
    exit 2
  }
}

write_json() {
  local first=1 check status rest section detail
  local doh_json="false"
  if [ "${DOH_USED:-0}" -eq 1 ]; then
    doh_json="true"
  fi
  printf '{\n  "tool": "email-security-checker",\n  "domain": "%s",\n  "date": "%s",\n  "result": "%s",\n  "score": %d,\n  "score_raw": %d,\n  "score_cap": %d,\n  "dns_errors": %d,\n  "doh_fallback": %s,\n' \
    "$(json_escape "$DOMAIN")" "$(json_escape "$DATE_V")" "$RESULT" "$SCORE" "$SCORE_RAW" "$SCORE_CAP" "$DNS_ERRORS" "$doh_json"
  printf '  "summary": {"pass": %d, "warn": %d, "fail": %d, "total": %d},\n  "checks": [\n' \
    "$PASS_COUNT" "$WARN_COUNT" "$FAIL_COUNT" "$TOTAL"
  for check in "${CHECKS[@]:-}"; do
    [ -n "$check" ] || continue
    status="${check%%|*}"
    rest="${check#*|}"
    section="${rest%%|*}"
    detail="${rest#*|}"
    if [ "$first" -eq 1 ]; then
      first=0
    else
      printf ',\n'
    fi
    printf '    {"status": "%s", "check": "%s", "detail": "%s"}' \
      "$status" "$(json_escape "$section")" "$(json_escape "$detail")"
  done
  printf '\n  ]\n}\n'
}

finish_report() {
  compute_score
  if [ -n "$REPORT" ]; then
    write_report "$REPORT"
  fi
  if [ "$FORMAT" = "json" ]; then
    write_json
  else
    say ""
    say "Summary: ${PASS_COUNT} passed, ${WARN_COUNT} warnings, ${FAIL_COUNT} failed — score ${SCORE}/100$(score_cap_note)"
    say "Result: ${RESULT_TEXT}"
    if [ "${DOH_USED:-0}" -eq 1 ]; then
      say "DNS-over-HTTPS fallback: one or more answers came from dns.google because the system resolver returned an empty response."
    fi
    if [ -n "$REPORT" ]; then
      say "Report written to ${REPORT}"
    fi
  fi
}
