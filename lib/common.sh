# shellcheck shell=bash
# Shared helpers for email-security-checker.
# CHECKER_VERSION, SECTION, and DNS_ERRORS are used by the CLI and libraries.

CHECKER_VERSION="1.0.0"

PASS_COUNT=0
WARN_COUNT=0
FAIL_COUNT=0
DNS_ERRORS=0
CHECKS=()
SECTION=""
FORMAT="text"

have() { command -v "$1" >/dev/null 2>&1; }

say() {
  if [ "$FORMAT" = "text" ]; then
    printf '%s\n' "$*"
  fi
  return 0
}

info() {
  if [ "$FORMAT" = "text" ]; then
    printf '         %s\n' "$1"
  fi
  return 0
}

record() {
  local status="$1"
  local detail="$2"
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
  local s="$1" out="" i c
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
  printf '%s' "$1" | grep -qE '^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$'
}

is_selector() {
  printf '%s' "$1" | grep -qE '^[A-Za-z0-9]([A-Za-z0-9_-]*[A-Za-z0-9])?$'
}
