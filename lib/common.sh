# shellcheck shell=bash
# Shared helpers for email-security-checker.

# CHECKER_VERSION and DNS_ERRORS are read by the CLI and report writer.
# shellcheck disable=SC2034
CHECKER_VERSION="1.1.1"

PASS_COUNT=0
WARN_COUNT=0
FAIL_COUNT=0
# shellcheck disable=SC2034
DNS_ERRORS=0
CHECKS=()
SECTION=""
FORMAT="text"

have() { command -v "$1" >/dev/null 2>&1; }

sanitize() {
  # Drop control characters so DNS text cannot rewrite the terminal.
  printf '%s' "$1" | tr -d '\000-\010\013\014\016-\037\177'
}

say() {
  if [ "$FORMAT" = "text" ]; then
    printf '%s\n' "$(sanitize "$*")"
  fi
  return 0
}

info() {
  if [ "$FORMAT" = "text" ]; then
    printf '         %s\n' "$(sanitize "$1")"
  fi
  return 0
}

record() {
  local status="$1"
  local detail
  detail="$(sanitize "$2")"
  detail="${detail//|//}"
  CHECKS+=("${status}|${SECTION}|${detail}")
}

ok() {
  PASS_COUNT=$((PASS_COUNT + 1))
  record PASS "$1"
  say "  [PASS] $1"
}

warn() {
  WARN_COUNT=$((WARN_COUNT + 1))
  record WARN "$1"
  say "  [WARN] $1"
}

fail() {
  FAIL_COUNT=$((FAIL_COUNT + 1))
  record FAIL "$1"
  say "  [FAIL] $1"
}

json_escape() {
  local s out="" i c
  s="$(sanitize "$1")"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  for ((i = 0; i < ${#s}; i++)); do
    c="${s:i:1}"
    case "$c" in
      $'\n' | $'\t' | $'\r') out+=" " ;;
      [$'\x01'-$'\x08'$'\x0b'$'\x0c'$'\x0e'-$'\x1f'])
        printf -v c '\\u%04x' "'$c"
        out+="$c"
        ;;
      *) out+="$c" ;;
    esac
  done
  printf '%s' "$out"
}

tolower() {
  printf '%s' "$1" | tr '[:upper:]' '[:lower:]'
}

is_domain() {
  local value="$1"
  local label
  local -a labels
  [[ "$value" != *$'\n'* && "$value" != *$'\r'* ]] || return 1
  [[ ${#value} -ge 1 && ${#value} -le 253 ]] || return 1
  [[ "$value" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$ ]] || return 1
  IFS=. read -r -a labels <<<"$value"
  for label in "${labels[@]}"; do
    [[ ${#label} -le 63 ]] || return 1
  done
  return 0
}

is_selector() {
  local value="$1"
  [[ "$value" != *$'\n'* && "$value" != *$'\r'* ]] || return 1
  [[ ${#value} -ge 1 && ${#value} -le 253 ]] || return 1
  [[ "$value" =~ ^[A-Za-z0-9]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?)*$ ]]
}

is_dns_name() {
  local value="$1"
  [[ "$value" != *$'\n'* && "$value" != *$'\r'* ]] || return 1
  [[ ${#value} -ge 1 && ${#value} -le 253 ]] || return 1
  [[ "$value" =~ ^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)+$ ]]
}

is_spf_target() {
  local value="$1"
  # Macros are legal in SPF but this checker does not expand them.
  [[ "$value" == *'%'* ]] && return 2
  is_dns_name "$value"
}
