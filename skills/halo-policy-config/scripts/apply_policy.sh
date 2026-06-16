#!/usr/bin/env bash
# Halo policy CRUD — bash/curl wrapper for the Halo administrative API.
# Equivalent to apply_policy.py for environments without Python.
#
# Usage:
#   apply_policy.sh <schema> <policyName> [bodyFile] [--mode MODE] [--dry-run]
#
# Schemas: syncapiv1 | icapv1 | xmlvalidationv1
# Modes:   create (default) | update | reset | get | delete
#
# Env:
#   HALO_BASE_URL    required, e.g. https://halo.customer.example.com
#   HALO_TOKEN       Bearer JWT (preferred)
#   HALO_BASIC_AUTH  Alternative: "user:pass"
#
# The script auto-detects whether the deployment uses schema-prefixed routes
# (/api/v1/schemas/{schema}/policies/{name}) or flat routes
# (/api/v1/{policies|profiles|xml-policies}/{name}).
#
# Mutating the `default` policy is permitted but should be guarded at the
# agent/SKILL.md layer: it is the deployment-wide fallback used by every CDR
# consumer that does not pass a `policyName=` query parameter, so a careless
# reset will affect more than the current caller. See SKILL.md for the
# expected confirmation flow before issuing update / delete / reset on it.
#
# Requires: bash 4+, curl, base64. jq is recommended for pretty-printed GET
# output but optional — falls back to raw response on stdout.

set -euo pipefail

# Load .env from CWD if present, then .claude/.env as a fallback
# (does not override already-set env vars). Simple KEY=VALUE lines;
# `#` starts a comment; surrounding quotes are stripped.
#
# Runs unconditionally on every invocation. If you don't want auto-loading in
# this environment, don't put a `.env` in CWD or `.claude/`.
for _envfile in .env .claude/.env; do
  [[ -f "$_envfile" ]] || continue
  while IFS= read -r _line || [[ -n "${_line:-}" ]]; do
    _line="${_line%$'\r'}"
    _line="${_line#"${_line%%[![:space:]]*}"}"
    case "$_line" in ''|\#*) continue ;; esac
    [[ "$_line" != *=* ]] && continue
    _k="${_line%%=*}"; _v="${_line#*=}"
    _k="${_k%"${_k##*[![:space:]]}"}"
    [[ ! "$_k" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] && continue
    _v="${_v#"${_v%%[![:space:]]*}"}"
    if [[ "$_v" =~ ^\".*\"$ || "$_v" =~ ^\'.*\'$ ]]; then
      _v="${_v:1:${#_v}-2}"
    fi
    [[ -z "${!_k:-}" ]] && export "$_k=$_v"
  done < "$_envfile"
done
unset _envfile _line _k _v 2>/dev/null || true

die() { echo "apply_policy: $1" >&2; exit "${2:-1}"; }

# Validate URL scheme and destination address before making outbound requests.
# Mirrors the logic in apply_policy.py's _assert_safe_url. Hostnames pass
# through here; DNS resolution happens at request time and is not re-checked
# (DNS rebinding is a known limitation in the bash runtime). (CWE-918, CWE-939)
#
# Opt-outs (set in the environment):
#   HALO_ALLOW_HTTP=1               permit http:// URLs
#   HALO_ALLOW_PRIVATE_NETWORKS=1   permit RFC1918/loopback (on-prem Halo)
#   HALO_ALLOW_REDIRECTS=1          follow 30x redirects (load balancers, vanity URLs)
#
# Cloud IMDS (169.254.169.254) is ALWAYS blocked regardless of any flag.
_assert_safe_url() {
  local url="$1"
  local scheme host
  scheme=$(printf '%s' "$url" | sed 's|:.*||')
  if [ "${HALO_ALLOW_HTTP:-0}" != "1" ] && [ "$scheme" != "https" ]; then
    die "URL scheme must be https (set HALO_ALLOW_HTTP=1 to permit http): $url"
  fi
  if [ "$scheme" != "http" ] && [ "$scheme" != "https" ]; then
    die "URL scheme must be http or https: $url"
  fi
  # Extract host, stripping port and path
  host=$(printf '%s' "$url" | sed 's|.*://||; s|/.*||; s|:.*||')
  # Always block cloud IMDS regardless of any flag
  case "$host" in
    169.254.169.254)
      die "URL targets cloud metadata service (IMDS) — always blocked: $url" ;;
  esac
  if [ "${HALO_ALLOW_PRIVATE_NETWORKS:-0}" != "1" ]; then
    if [[ "$host" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]]; then
      local a=${BASH_REMATCH[1]} b=${BASH_REMATCH[2]}
      case "$a" in
        127) die "URL targets private/reserved address (set HALO_ALLOW_PRIVATE_NETWORKS=1 for on-prem): $url" ;;
        10)  die "URL targets private/reserved address (set HALO_ALLOW_PRIVATE_NETWORKS=1 for on-prem): $url" ;;
        169) [[ $b -eq 254 ]] && die "URL targets private/reserved address (set HALO_ALLOW_PRIVATE_NETWORKS=1 for on-prem): $url" ;;
        192) [[ $b -eq 168 ]] && die "URL targets private/reserved address (set HALO_ALLOW_PRIVATE_NETWORKS=1 for on-prem): $url" ;;
        172) (( b >= 16 && b <= 31 )) && die "URL targets private/reserved address (set HALO_ALLOW_PRIVATE_NETWORKS=1 for on-prem): $url" ;;
        100) (( b >= 64 && b <= 127 )) && die "URL targets private/reserved address (set HALO_ALLOW_PRIVATE_NETWORKS=1 for on-prem): $url" ;;
      esac
    fi
    if [[ "$host" =~ ^\[(.+)\]$ ]]; then
      local addr="${BASH_REMATCH[1],,}"
      [[ "$addr" == "::1" ]]               && die "URL targets private/reserved address (set HALO_ALLOW_PRIVATE_NETWORKS=1 for on-prem): $url"
      [[ "$addr" == fe80:* ]]              && die "URL targets private/reserved address (set HALO_ALLOW_PRIVATE_NETWORKS=1 for on-prem): $url"
      [[ "$addr" =~ ^f[cd][0-9a-f]{2}: ]] && die "URL targets private/reserved address (set HALO_ALLOW_PRIVATE_NETWORKS=1 for on-prem): $url"
    fi
  fi
}

usage() {
  # Print the script's whole header comment block (everything from the line
  # after the shebang up to the first non-comment line). Avoids the
  # truncation that hard-coded line ranges suffer when the header is edited.
  awk 'NR==1 && /^#!/ {next} /^#/ {print; next} {exit}' "$0" >&2
  exit 2
}

# --- arg parsing ---
[[ $# -ge 2 ]] || usage
SCHEMA="$1"; POLICY="$2"; shift 2
BODY_FILE=""
MODE="create"
DRY=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode)      MODE="$2"; shift 2 ;;
    --mode=*)    MODE="${1#*=}"; shift ;;
    --dry-run)   DRY=1; shift ;;
    -*)          die "unknown option: $1" 2 ;;
    *)
      [[ -z "$BODY_FILE" ]] || die "too many positional arguments" 2
      BODY_FILE="$1"; shift
      ;;
  esac
done

case "$SCHEMA" in syncapiv1|icapv1|xmlvalidationv1) ;; *) die "schema must be syncapiv1|icapv1|xmlvalidationv1" 2 ;; esac
case "$MODE"   in create|update|reset|get|delete) ;;  *) die "mode must be create|update|reset|get|delete" 2 ;; esac
case "$SCHEMA" in
  syncapiv1)       FLAT_PATH="policies" ;;
  icapv1)          FLAT_PATH="profiles" ;;
  xmlvalidationv1) FLAT_PATH="xml-policies" ;;
esac

if [[ "$MODE" == "create" || "$MODE" == "update" ]]; then
  [[ -n "$BODY_FILE" ]] || die "bodyFile is required for $MODE"
  [[ -f "$BODY_FILE" ]] || die "cannot read body file: $BODY_FILE"
  # JSON sanity check — best-effort with jq when available.
  if command -v jq >/dev/null; then
    jq empty < "$BODY_FILE" >/dev/null 2>&1 || die "body file $BODY_FILE is not valid JSON"
  fi
fi

[[ -n "${HALO_BASE_URL:-}" ]] || die "HALO_BASE_URL not set — see references/auth.md"
BASE="${HALO_BASE_URL%/}"
_assert_safe_url "$BASE"

# --- auth (in @-file so credentials never appear in process listings) ---
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
HDR_AUTH="$TMP/auth.hdr"
umask 077
if [[ -n "${HALO_TOKEN:-}" ]]; then
  printf 'Authorization: Bearer %s\n' "$HALO_TOKEN" > "$HDR_AUTH"
  REDACTED_AUTH="Bearer <redacted>"
elif [[ -n "${HALO_BASIC_AUTH:-}" ]]; then
  encoded=$(printf '%s' "$HALO_BASIC_AUTH" | base64 | tr -d '\n')
  printf 'Authorization: Basic %s\n' "$encoded" > "$HDR_AUTH"
  REDACTED_AUTH="Basic <redacted>"
else
  die "no credentials: set HALO_TOKEN or HALO_BASIC_AUTH"
fi

urlencode() {
  local s="$1" out="" c
  for (( i = 0; i < ${#s}; i++ )); do
    c="${s:i:1}"
    case "$c" in
      [a-zA-Z0-9._~-]) out+="$c" ;;
      *)               out+=$(printf '%%%02X' "'$c") ;;
    esac
  done
  printf '%s' "$out"
}

# Follow 30x redirects only when explicitly enabled. By default the SSRF guard
# runs once on the base URL, so following redirects could route credentials to
# an attacker-chosen host. (CWE-918)
CURL_REDIRECT_FLAG=""
if [ "${HALO_ALLOW_REDIRECTS:-0}" = "1" ]; then
  CURL_REDIRECT_FLAG="-L"
fi

# --- routing detection: schema-prefixed vs flat ---
detect_routing() {
  local code
  code=$(curl -sS $CURL_REDIRECT_FLAG -o /dev/null -w '%{http_code}' --max-time 15 \
              -H @"$HDR_AUTH" "$BASE/api/v1/schemas" 2>/dev/null || echo 000)
  if [[ "$code" == "200" ]]; then
    echo "schema"
  else
    echo "flat"
  fi
}
ROUTING=$(detect_routing)
ENC_POLICY=$(urlencode "$POLICY")
if [[ "$ROUTING" == "schema" ]]; then
  URL="$BASE/api/v1/schemas/$SCHEMA/policies/$ENC_POLICY"
else
  URL="$BASE/api/v1/$FLAT_PATH/$ENC_POLICY"
fi
echo "[apply_policy] routing=$ROUTING schema=$SCHEMA policy=$POLICY mode=$MODE" >&2

case "$MODE" in
  get)    HTTP_METHOD="GET";    FINAL_URL="$URL"; HAS_BODY=0 ;;
  delete) HTTP_METHOD="DELETE"; FINAL_URL="$URL"; HAS_BODY=0 ;;
  reset)  HTTP_METHOD="PUT";    FINAL_URL="$URL/reset"; HAS_BODY=0 ;;
  create) HTTP_METHOD="POST";   FINAL_URL="$URL"; HAS_BODY=1 ;;
  update) HTTP_METHOD="PUT";    FINAL_URL="$URL"; HAS_BODY=1 ;;
esac

if (( DRY )); then
  echo "[dry-run] $HTTP_METHOD $FINAL_URL" >&2
  echo "[dry-run] Authorization: $REDACTED_AUTH" >&2
  if (( HAS_BODY )); then
    echo "[dry-run] body:" >&2
    if command -v jq >/dev/null; then
      jq . < "$BODY_FILE"
    else
      cat "$BODY_FILE"
    fi
  fi
  exit 0
fi

BODY_FILE_OUT="$TMP/resp"
CURL_ARGS=(
  -sS -o "$BODY_FILE_OUT" -w '%{http_code}'
  --max-time 30
  -X "$HTTP_METHOD" "$FINAL_URL"
  -H @"$HDR_AUTH"
)
if [ -n "$CURL_REDIRECT_FLAG" ]; then
  CURL_ARGS+=("$CURL_REDIRECT_FLAG")
fi
if (( HAS_BODY )); then
  CURL_ARGS+=(-H "Content-Type: application/json" --data-binary "@$BODY_FILE")
fi

STATUS=$(curl "${CURL_ARGS[@]}") || die "network error"

if (( STATUS >= 200 && STATUS < 300 )); then
  case "$MODE" in
    get)
      if command -v jq >/dev/null; then
        jq . < "$BODY_FILE_OUT"
      else
        cat "$BODY_FILE_OUT"
      fi
      ;;
    delete|reset)
      echo "$HTTP_METHOD $FINAL_URL -> $STATUS" >&2
      ;;
    *)
      echo "$HTTP_METHOD $FINAL_URL -> $STATUS" >&2
      if [[ -s "$BODY_FILE_OUT" ]]; then
        if command -v jq >/dev/null; then
          jq . < "$BODY_FILE_OUT"
        else
          cat "$BODY_FILE_OUT"
        fi
      fi
      ;;
  esac
  exit 0
fi

echo "HTTP $STATUS on $HTTP_METHOD $FINAL_URL" >&2
cat "$BODY_FILE_OUT" >&2
echo >&2
exit 1
