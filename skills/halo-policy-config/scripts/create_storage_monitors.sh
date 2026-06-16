#!/usr/bin/env bash
# Bulk-create Halo storage monitors from a CSV — bash/curl wrapper.
# Equivalent to create_storage_monitors.py for environments without Python.
#
# Usage:
#   create_storage_monitors.sh <csvFile> [--dry-run]
#
# CSV format (header row required):
#   provider,resourceId,policyName,rootId
#   sharepoint,b!abc123...,strict-finance,site-id-here
#   onedrive,user-graph-object-id,balanced,
#   outlook,user-graph-object-id,strict-finance,tenant-id-here
#
# Env: HALO_BASE_URL, HALO_TOKEN (or HALO_BASIC_AUTH)
#
# Requires: bash 4+, curl, base64, jq. jq is required (for safe JSON
# construction and parsing of the response).
#
# Note: the CSV reader splits on commas only — it does NOT handle quoted
# fields containing commas. resourceId/rootId tokens from Microsoft Graph
# never contain commas in practice, so this is rarely an issue.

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

die() { echo "create_storage_monitors: $1" >&2; exit "${2:-1}"; }
usage() {
  # Print the script's whole header comment block (everything from the line
  # after the shebang up to the first non-comment line). Avoids the
  # truncation that hard-coded line ranges suffer when the header is edited.
  awk 'NR==1 && /^#!/ {next} /^#/ {print; next} {exit}' "$0" >&2
  exit 2
}

# Validate URL scheme and destination address before making outbound requests.
# Mirrors the logic in create_storage_monitors.py's _assert_safe_url. Hostnames
# pass through here; DNS resolution happens at request time and is not
# re-checked (DNS rebinding is a known limitation in the bash runtime).
# (CWE-918, CWE-939)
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

[[ $# -ge 1 ]] || usage
CSV=""
DRY=0
for a in "$@"; do
  case "$a" in
    --dry-run) DRY=1 ;;
    -*)        die "unknown option: $a" 2 ;;
    *)         [[ -z "$CSV" ]] || die "too many positional arguments" 2; CSV="$a" ;;
  esac
done
[[ -n "$CSV" ]] || usage
[[ -f "$CSV" ]] || die "cannot read CSV: $CSV"

command -v jq >/dev/null || die "jq is required (for safe JSON construction)"
[[ -n "${HALO_BASE_URL:-}" ]] || die "HALO_BASE_URL not set — see references/auth.md"
BASE="${HALO_BASE_URL%/}"
_assert_safe_url "$BASE"

# Follow 30x redirects only when explicitly enabled. By default the SSRF guard
# runs once on the base URL, so following redirects could route credentials to
# an attacker-chosen host. (CWE-918)
CURL_REDIRECT_FLAG=""
if [ "${HALO_ALLOW_REDIRECTS:-0}" = "1" ]; then
  CURL_REDIRECT_FLAG="-L"
fi

declare -A PROVIDER_ROUTE=(
  [sharepoint]="api/sharepoint/v1.0/monitors"
  [onedrive]="api/onedrive/v1.0/monitors"
  # Outlook controller uses a capital O in its route attribute.
  [outlook]="api/Outlook/v1.0/monitors"
)

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
HDR_AUTH="$TMP/auth.hdr"
umask 077
if [[ -n "${HALO_TOKEN:-}" ]]; then
  printf 'Authorization: Bearer %s\n' "$HALO_TOKEN" > "$HDR_AUTH"
elif [[ -n "${HALO_BASIC_AUTH:-}" ]]; then
  encoded=$(printf '%s' "$HALO_BASIC_AUTH" | base64 | tr -d '\n')
  printf 'Authorization: Basic %s\n' "$encoded" > "$HDR_AUTH"
else
  die "no credentials: set HALO_TOKEN or HALO_BASIC_AUTH"
fi

# --- parse CSV: header validation + per-row grouping by (provider|rootId) ---
declare -A GROUP_FILE   # "provider|rootId" -> path to newline-delimited JSON
declare -a GROUP_KEYS   # preserves insertion order for deterministic output

read_csv() {
  local line headers IFS_ORIG="$IFS" lineno=0
  while IFS= read -r line || [[ -n "$line" ]]; do
    lineno=$((lineno + 1))
    # Strip CRLF
    line="${line%$'\r'}"
    [[ -z "$line" ]] && continue
    if (( lineno == 1 )); then
      headers="$line"
      [[ "$headers" == "provider,resourceId,policyName,rootId" ]] \
        || die "CSV header must be exactly: provider,resourceId,policyName,rootId (got: $headers)"
      continue
    fi
    IFS=',' read -r provider resourceId policyName rootId <<< "$line"
    IFS="$IFS_ORIG"
    provider="${provider// /}"; provider="${provider,,}"
    resourceId="${resourceId# }"; resourceId="${resourceId% }"
    policyName="${policyName# }"; policyName="${policyName% }"
    rootId="${rootId# }"; rootId="${rootId% }"
    [[ -n "$provider" ]] || die "row $lineno: empty provider"
    [[ -n "${PROVIDER_ROUTE[$provider]:-}" ]] \
      || die "row $lineno: unknown provider: $provider"
    [[ -n "$resourceId" ]] || die "row $lineno: empty resourceId"
    [[ -n "$policyName" ]] || policyName="default"

    local key="$provider|$rootId"
    if [[ -z "${GROUP_FILE[$key]:-}" ]]; then
      GROUP_FILE[$key]="$TMP/group-$lineno.ndjson"
      : > "${GROUP_FILE[$key]}"
      GROUP_KEYS+=("$key")
    fi
    jq -nc --arg rid "$resourceId" --arg pol "$policyName" \
       '{resourceId:$rid, policyName:$pol}' >> "${GROUP_FILE[$key]}"
  done < "$CSV"
}

read_csv

FAIL=0
for key in "${GROUP_KEYS[@]}"; do
  provider="${key%%|*}"
  rootId="${key#*|}"
  ndjson="${GROUP_FILE[$key]}"
  count=$(wc -l < "$ndjson" | tr -d ' ')
  url="$BASE/${PROVIDER_ROUTE[$provider]}"

  body="$TMP/body-$provider-$rootId.json"
  if [[ -n "$rootId" ]]; then
    jq -s --arg rootId "$rootId" '{rootId:$rootId, monitors:.}' < "$ndjson" > "$body"
  else
    jq -s '{monitors:.}' < "$ndjson" > "$body"
  fi

  echo "" >&2
  echo "[$provider] $count monitor(s) -> $url" >&2
  if (( DRY )); then
    jq . < "$body"
    continue
  fi

  resp_body="$TMP/resp-$provider-$rootId"
  status=$(curl -sS $CURL_REDIRECT_FLAG -o "$resp_body" -w '%{http_code}' --max-time 30 \
                -X POST "$url" \
                -H @"$HDR_AUTH" \
                -H "Content-Type: application/json" \
                --data-binary "@$body") || status=000

  if (( status >= 200 && status < 300 )); then
    echo "  ok ($status)" >&2
  else
    FAIL=$((FAIL + 1))
    payload="(empty response)"
    [[ -s "$resp_body" ]] && payload=$(cat "$resp_body")
    echo "  FAILED ($status): $payload" >&2
  fi
done

if (( FAIL > 0 )); then
  echo "" >&2
  echo "$FAIL group(s) failed." >&2
  exit 1
fi
