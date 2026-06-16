#!/usr/bin/env bash
# Halo CDR API — curl recipes.
# Source this file or copy individual blocks. All require:
#   HALO_BASE_URL    (e.g. https://halo.customer.example.com)
#   HALO_TOKEN       (Bearer token)

set -euo pipefail
: "${HALO_BASE_URL:?set HALO_BASE_URL}"
: "${HALO_TOKEN:?set HALO_TOKEN}"

# Validate URL scheme and destination address before making outbound requests.
# Adapt freely for your own code. (CWE-918, CWE-939)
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
    echo "URL scheme must be https (set HALO_ALLOW_HTTP=1 to permit http): $url" >&2; exit 1
  fi
  if [ "$scheme" != "http" ] && [ "$scheme" != "https" ]; then
    echo "URL scheme must be http or https: $url" >&2; exit 1
  fi
  # Extract host, stripping port and path
  host=$(printf '%s' "$url" | sed 's|.*://||; s|/.*||; s|:.*||')
  # Always block cloud IMDS regardless of any flag
  case "$host" in
    169.254.169.254)
      echo "URL targets cloud metadata service (IMDS) — always blocked: $url" >&2; exit 1 ;;
  esac
  if [ "${HALO_ALLOW_PRIVATE_NETWORKS:-0}" != "1" ]; then
    if [[ "$host" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]]; then
      local a=${BASH_REMATCH[1]} b=${BASH_REMATCH[2]}
      case "$a" in
        127) echo "URL targets private/reserved address (set HALO_ALLOW_PRIVATE_NETWORKS=1 for on-prem): $url" >&2; exit 1 ;;
        10)  echo "URL targets private/reserved address (set HALO_ALLOW_PRIVATE_NETWORKS=1 for on-prem): $url" >&2; exit 1 ;;
        169) [[ $b -eq 254 ]] && { echo "URL targets private/reserved address (set HALO_ALLOW_PRIVATE_NETWORKS=1 for on-prem): $url" >&2; exit 1; } ;;
        192) [[ $b -eq 168 ]] && { echo "URL targets private/reserved address (set HALO_ALLOW_PRIVATE_NETWORKS=1 for on-prem): $url" >&2; exit 1; } ;;
        172) (( b >= 16 && b <= 31 )) && { echo "URL targets private/reserved address (set HALO_ALLOW_PRIVATE_NETWORKS=1 for on-prem): $url" >&2; exit 1; } ;;
        100) (( b >= 64 && b <= 127 )) && { echo "URL targets private/reserved address (set HALO_ALLOW_PRIVATE_NETWORKS=1 for on-prem): $url" >&2; exit 1; } ;;
      esac
    fi
  fi
}
_assert_safe_url "$HALO_BASE_URL"

# Follow 30x redirects only when explicitly enabled. By default the SSRF guard
# runs once on HALO_BASE_URL, so following redirects could route credentials to
# an attacker-chosen host. (CWE-918)
CURL_REDIRECT_FLAG=""
if [ "${HALO_ALLOW_REDIRECTS:-0}" = "1" ]; then
  CURL_REDIRECT_FLAG="-L"
fi

# A correlation id you'd reuse across related calls.
SESSION_ID="${SESSION_ID:-$(uuidgen | tr A-Z a-z)}"

# ---------------------------------------------------------------------------
# Sync v3 — multipart rebuild
# Returns 201 (full) or 206 (partial). Body is a zip (rebuilt + report).
# ---------------------------------------------------------------------------
sync_rebuild_file() {
  local in="$1" out="$2" policy="${3:-default}"
  curl $CURL_REDIRECT_FLAG -fS --output "$out" --write-out "status=%{http_code}\n" \
    -X POST "$HALO_BASE_URL/api/v3/cdr-file?policyName=${policy}&format=XML" \
    -H "Authorization: Bearer $HALO_TOKEN" \
    -H "x-session-id: $SESSION_ID" \
    -H "x-source-product: halo-skill-template" \
    -F "file=@${in}"
}

# ---------------------------------------------------------------------------
# Sync v3 — base64 rebuild
# Body and response are JSON.
# ---------------------------------------------------------------------------
sync_rebuild_base64() {
  local in="$1" out_json="$2" policy="${3:-default}"
  # macOS: use `base64 -i "$in"`. Linux: `base64 -w0`.
  local b64
  if base64 --help 2>&1 | grep -q -- '-w'; then
    b64=$(base64 -w0 "$in")
  else
    b64=$(base64 -i "$in" | tr -d '\n')
  fi
  # Build the JSON body with jq — handles filenames containing quotes or
  # backslashes safely. A naive `printf '{"...":"%s"}' "$name"` would inject
  # those characters verbatim and produce invalid JSON.
  local payload
  payload=$(jq -n --arg b64 "$b64" --arg name "$(basename "$in")" \
    '{base64:$b64, fileName:$name}')
  curl $CURL_REDIRECT_FLAG -fS --output "$out_json" \
    -X POST "$HALO_BASE_URL/api/v3/cdr?policyName=${policy}" \
    -H "Authorization: Bearer $HALO_TOKEN" \
    -H "Content-Type: application/json" \
    -H "x-session-id: $SESSION_ID" \
    -d "$payload"
}

# ---------------------------------------------------------------------------
# Async submit
# ---------------------------------------------------------------------------
async_submit() {
  local in="$1" policy="${2:-default}"
  curl $CURL_REDIRECT_FLAG -fS -X POST "$HALO_BASE_URL/api/v1/cdr-file-async?policyName=${policy}&format=XML" \
    -H "Authorization: Bearer $HALO_TOKEN" \
    -H "x-session-id: $SESSION_ID" \
    -F "file=@${in}"
}
# Returns: {"transactionId":"..."}

# ---------------------------------------------------------------------------
# Async poll (returns 204 while processing, 200/206 when done, 410 if expired)
# ---------------------------------------------------------------------------
async_poll() {
  local txid="$1" out="$2"
  # Validate txid is UUID-shaped before embedding in the URL path.
  if [[ ! "$txid" =~ ^[0-9a-fA-F-]{32,36}$ ]]; then
    echo "halo: unexpected transactionId format: $txid" >&2
    return 1
  fi
  curl $CURL_REDIRECT_FLAG -sS --output "$out" --write-out "%{http_code}\n" \
    -X GET "$HALO_BASE_URL/api/v1/cdr-file-async/${txid}" \
    -H "Authorization: Bearer $HALO_TOKEN"
}

async_wait() {
  local in="$1" out="$2" policy="${3:-default}"
  local txid status
  txid=$(async_submit "$in" "$policy" | sed -n 's/.*"transactionId":"\([0-9a-fA-F-]*\)".*/\1/p')
  echo "submitted txid=$txid" >&2
  for delay in 0.25 0.5 1 2 4 5 5 5 5 5 5 5 5 5 5; do
    status=$(async_poll "$txid" "$out")
    case "$status" in
      200|206) echo "done status=$status -> $out" >&2; return 0 ;;
      204)     sleep "$delay" ;;
      *)       echo "poll failed status=$status" >&2; cat "$out" >&2; return 1 ;;
    esac
  done
  echo "timeout waiting for $txid" >&2
  return 1
}

# ---------------------------------------------------------------------------
# XML validation
# ---------------------------------------------------------------------------
validate_xml() {
  local xml="$1" xsd="$2" policy="${3:-default}"
  curl $CURL_REDIRECT_FLAG -sS --write-out "\nstatus=%{http_code}\n" \
    -X POST "$HALO_BASE_URL/api/v1/validate-xml?policyName=${policy}" \
    -H "Authorization: Bearer $HALO_TOKEN" \
    -H "x-session-id: $SESSION_ID" \
    -F "file=@${xml};type=application/xml" \
    -F "schema=@${xsd};type=application/xml"
}

# ---------------------------------------------------------------------------
# File-type detection (V2, useful as preflight)
# ---------------------------------------------------------------------------
detect_file_type() {
  local in="$1"
  curl $CURL_REDIRECT_FLAG -fsS -X POST "$HALO_BASE_URL/api/FileTypeDetection/file" \
    -H "Authorization: Bearer $HALO_TOKEN" \
    -F "file=@${in}"
}

# ---------------------------------------------------------------------------
# Discover available policy schemas (admin / debugging)
# ---------------------------------------------------------------------------
list_schemas() {
  curl $CURL_REDIRECT_FLAG -fsS "$HALO_BASE_URL/api/v1/schemas" \
    -H "Authorization: Bearer $HALO_TOKEN"
}

# Examples:
#   sync_rebuild_file      ./invoice.docx ./rebuilt.zip strict-finance
#   async_wait             ./big.pdf      ./rebuilt.zip default
#   validate_xml           ./doc.xml      ./schema.xsd  default
#   detect_file_type       ./mystery.bin
