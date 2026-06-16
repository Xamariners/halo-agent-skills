#!/usr/bin/env bash
# Halo CDR — bash/curl wrapper for the synchronous v3 CDR API.
# Equivalent to halo_cdr.py for environments without Python.
#
# Usage:
#   halo_cdr.sh {binary|base64} <input> <output-dir> [policy.json] [--policy-name NAME] [--accept-partial]
#
# Env:
#   HALO_BASE_URL    required, e.g. https://halo.customer.example.com
#   HALO_TOKEN       Bearer JWT (preferred)
#   HALO_BASIC_AUTH  Alternative: "user:pass"
#   HALO_QUERY       Extra query string (e.g. "response-content=noAnalysisReport")
#   HALO_MAX_RETRY_AFTER        cap (s) on a server Retry-After    (default 60)
#   HALO_MAX_OUTPUT_BYTES       cap on rebuilt / zip-entry size    (default 256 MiB)
#   HALO_MAX_ZIP_ENTRIES        cap on entries in a zip response   (default 10000)
#   HALO_MAX_COMPRESSION_RATIO  per-entry uncompressed:compressed  (default 200)
#
# Exit codes: 0 success; 3 partial rebuild (206, unless --accept-partial); 1 otherwise.
#
# Output layout — <output-dir> is a directory the wrapper writes into using the
# input file's basename:
#   <output-dir>/<input-basename>             rebuilt bytes (see note for 7z/rar)
#   <output-dir>/<input-basename>.report.xml  analysis report (single-file input)
#   <output-dir>/<input-basename>.report.zip  analysis report (archive input —
#                                             zip of per-file reports + manifest)
#
# 7z and rar inputs are rebuilt as zip by Halo (recompression licensing
# constraint), so the rebuilt-bytes file gets a `.zip` suffix:
#   sample.7z  -> <output-dir>/sample.7z.zip
#   sample.rar -> <output-dir>/sample.rar.zip
# The report filename keeps the original input basename either way.
#
# Special: if <output-dir> is /dev/null, nul, or NUL, the wrapper discards
# output. Useful for verdict-only runs.
#
# Requires: bash 4+, curl, base64, od.
#   binary mode also needs unzip when the deployment returns a zip body.
#   base64 mode also needs jq (for safe JSON construction and parsing).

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

die() { echo "halo-protect: $1" >&2; exit "${2:-1}"; }

# Bounds on attacker-controllable response data, mirroring halo_cdr.py. All
# overridable via env. They guard against decompression bombs (CWE-409),
# oversized output, and a hostile Retry-After parking the client (DoS).
_env_int() {
  # _env_int VARNAME DEFAULT — echo a positive int from the named env var, or
  # the default if it is unset/blank/non-numeric/<1.
  local v="${!1:-}"
  if [[ "$v" =~ ^[0-9]+$ ]] && (( 10#$v >= 1 )); then printf '%s' "$((10#$v))"; else printf '%s' "$2"; fi
}
MAX_RETRY_AFTER=$(_env_int HALO_MAX_RETRY_AFTER 60)
MAX_OUTPUT_BYTES=$(_env_int HALO_MAX_OUTPUT_BYTES $((256 * 1024 * 1024)))
MAX_ZIP_ENTRIES=$(_env_int HALO_MAX_ZIP_ENTRIES 10000)
MAX_COMPRESSION_RATIO=$(_env_int HALO_MAX_COMPRESSION_RATIO 200)
EXIT_PARTIAL=3   # distinct exit code: 206 rebuilt-with-caveats, output written

# A trustworthy clean rebuild is signalled by these X-Processing-Status values
# (space-padded for whole-word matching); anything else (Failed/Error) means the
# bytes must NOT be written as a clean file.
SUCCESS_STATUSES=" rebuilt allowed "

# Strip control chars (except tab/newline) from attacker-controllable text
# before it reaches the operator's terminal, so a hostile server can't inject
# ANSI escapes to hijack the terminal or flood the logs. (CWE-117)
sanitise() { LC_ALL=C tr -d '\000-\010\013-\037\177'; }

# Validate URL scheme and destination address before making outbound requests.
# Mirrors the logic in halo_cdr.py's _assert_safe_url. Hostnames pass through
# here; DNS resolution happens at request time and is not re-checked (DNS
# rebinding is a known limitation in the bash runtime; for stronger guarantees
# use the Python wrapper). (CWE-918, CWE-939)
#
# Opt-outs (set in the environment):
#   HALO_ALLOW_HTTP=1               permit http:// URLs
#   HALO_ALLOW_PRIVATE_NETWORKS=1   permit RFC1918/loopback (on-prem Halo)
#   HALO_ALLOW_REDIRECTS=1          follow 30x redirects (load balancers, vanity URLs)
#
# Cloud IMDS (169.254.169.254) is ALWAYS blocked regardless of any flag.
_die_private() {
  die "URL targets private/reserved address (set HALO_ALLOW_PRIVATE_NETWORKS=1 for on-prem): $1"
}

# Die if a dotted-quad IPv4 address is in a blocked private/reserved range.
# Shared by the literal-IPv4 path and the IPv4-mapped-IPv6 path. (CWE-939)
_check_v4_private() {
  local quad="$1" url="$2"
  [[ "$quad" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 0
  local a=${BASH_REMATCH[1]} b=${BASH_REMATCH[2]}
  case "$a" in
    0|10|127) _die_private "$url" ;;
    169) (( b == 254 )) && _die_private "$url" ;;
    192) (( b == 168 )) && _die_private "$url" ;;
    172) (( b >= 16 && b <= 31 )) && _die_private "$url" ;;
    100) (( b >= 64 && b <= 127 )) && _die_private "$url" ;;
  esac
}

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
  # Extract host: drop scheme, path, and any userinfo. A bracketed IPv6 literal
  # keeps its inner colons (only a trailing :port is dropped); a hostname or
  # IPv4 literal has its :port stripped. (The naive `s|:.*||` of old mangled
  # bracketed IPv6 down to `[`, so the v6 checks below never ran.)
  host=$(printf '%s' "$url" | sed 's|.*://||; s|/.*||')
  host="${host##*@}"
  if [[ "$host" == \[* ]]; then
    host="${host%%\]*}]"
  else
    host="${host%%:*}"
  fi
  # Always block cloud IMDS regardless of any flag
  case "$host" in
    169.254.169.254)
      die "URL targets cloud metadata service (IMDS) — always blocked: $url" ;;
  esac
  if [ "${HALO_ALLOW_PRIVATE_NETWORKS:-0}" != "1" ]; then
    if [[ "$host" =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ ]]; then
      _check_v4_private "$host" "$url"
    fi
    if [[ "$host" =~ ^\[(.+)\]$ ]]; then
      local addr="${BASH_REMATCH[1],,}"
      [[ "$addr" == "::1" ]]               && _die_private "$url"
      [[ "$addr" == fe80:* ]]              && _die_private "$url"
      [[ "$addr" =~ ^f[cd][0-9a-f]{2}: ]]  && _die_private "$url"
      # IPv4-mapped IPv6 (::ffff:A.B.C.D, or ::ffff:0:A.B.C.D) — decode to the
      # embedded IPv4 and apply the v4 reserved-range checks so loopback /
      # RFC1918 can't slip through the bracketed form. (CWE-939)
      if [[ "$addr" =~ ^::ffff:(0:)?([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})$ ]]; then
        _check_v4_private "${BASH_REMATCH[2]}" "$url"
      fi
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

[[ $# -ge 3 ]] || usage
MODE="$1"; INPUT="$2"; OUTDIR="$3"
shift 3
POLICY_FILE=""
POLICY_NAME=""
ACCEPT_PARTIAL=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --policy-name)   POLICY_NAME="$2"; shift 2 ;;
    --policy-name=*) POLICY_NAME="${1#*=}"; shift ;;
    --accept-partial) ACCEPT_PARTIAL=1; shift ;;
    -*)              die "unknown option: $1" ;;
    *)
      [[ -z "$POLICY_FILE" ]] || die "too many positional arguments"
      POLICY_FILE="$1"; shift
      ;;
  esac
done

case "$MODE" in binary|base64) ;; *) die "mode must be binary|base64" ;; esac
[[ -f "$INPUT" ]] || die "cannot read input: $INPUT"
[[ -z "$POLICY_FILE" || -f "$POLICY_FILE" ]] || die "cannot read policy file: $POLICY_FILE"
[[ -z "$POLICY_FILE" || -z "$POLICY_NAME" ]] \
  || die "--policy-name and inline policy.json are mutually exclusive; pick one"
[[ -n "${HALO_BASE_URL:-}" ]] || die "HALO_BASE_URL not set — see references/auth.md"

# Auth header. Build it into a curl @-file rather than passing on the command
# line so the token never appears in process listings or shell history.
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

BASE="${HALO_BASE_URL%/}"
_assert_safe_url "$BASE"

# Query string assembly
urlencode() {
  # POSIX-ish %-encoding for path-segment use. Safe enough for policy names.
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
QPARTS=()
[[ -n "$POLICY_NAME" ]] && QPARTS+=("policyName=$(urlencode "$POLICY_NAME")")
[[ -n "${HALO_QUERY:-}" ]] && QPARTS+=("$HALO_QUERY")
QS=""
for q in "${QPARTS[@]:-}"; do [[ -n "$q" ]] && QS="${QS:+$QS&}$q"; done

# Output resolution
basename=$(basename "$INPUT")
# Halo rewraps .7z and .rar inputs as .zip on output (recompression licensing
# constraint). The response zip names both the `clean/` and `report/` entries
# by this OUTPUT filename, and we write the rebuilt bytes to disk under the
# same name. All other formats round-trip unchanged. See references/api.md.
out_basename="$basename"
case "${basename,,}" in
  *.7z|*.rar) out_basename="${basename}.zip" ;;
esac
DISCARD=0
if [[ "$OUTDIR" == "/dev/null" || "$OUTDIR" == "nul" || "$OUTDIR" == "NUL" ]]; then
  DISCARD=1
  OUT_FILE="/dev/null"; OUT_REPORT="/dev/null"; OUT_REPORT_ALT="/dev/null"; OUT_REPORT_JSON="/dev/null"
else
  mkdir -p "$OUTDIR"
  # Resolve to absolute so any '../' traversal is collapsed and the
  # confirmation prompt the agent shows the user reflects the real
  # destination. (CWE-22)
  OUTDIR=$(cd "$OUTDIR" && pwd -P)
  OUT_FILE="$OUTDIR/$out_basename"
  OUT_REPORT="$OUTDIR/$basename.report.xml"
  # Archive inputs return their report as a nested zip — written with a
  # .report.zip suffix to avoid clashing with the rebuilt <basename>.
  OUT_REPORT_ALT="$OUTDIR/$basename.report.zip"
  # Report-only response with a JSON body (response-content=noRebuiltFile).
  OUT_REPORT_JSON="$OUTDIR/$basename.report.json"
fi

HEADERS_FILE="$TMP/headers"
BODY_FILE="$TMP/body"

header_value() {
  # Print the value of the first matching response header, case-insensitive.
  local key="$1"
  awk -v IGNORECASE=1 -v k="^${key}:" '$0 ~ k { sub(/^[^:]*:[ ]*/, ""); sub(/\r$/, ""); print; exit }' "$HEADERS_FILE"
}

echo_headers() {
  local label v
  # Halo emits these with the X-prefix; legacy deployments drop it. The
  # file-type header is X-Filetype (no hyphen) — x-file-type is a legacy spelling.
  for pair in \
    "processing-status x-processing-status:processing-status" \
    "processing-id    x-processing-id:processing-id" \
    "applied-policy   x-applied-policy:applied-policy" \
    "file-type        x-filetype:filetype:x-file-type:file-type"
  do
    label=${pair%% *}
    variants=${pair##* }
    for v_name in ${variants//:/ }; do
      v=$(header_value "$v_name")
      if [[ -n "$v" ]]; then
        echo "$label: $v" >&2
        break
      fi
    done
  done
}

dump_error() {
  echo "halo-protect: request failed with HTTP $1" >&2
  # The body is attacker-controllable; strip control chars before it reaches
  # the terminal so a hostile server can't inject ANSI escapes. (CWE-117)
  sanitise < "$BODY_FILE" >&2
  echo >&2
}

# Apply the verdict gate and the 206 partial-rebuild policy once the response
# body has been handled. Mirrors halo_cdr.py's tail logic for both modes.
finish_2xx() {
  # finish_2xx STATUS VERDICT VERDICT_FAILED FAILURE_MSG
  local status_code="$1" verdict="$2" verdict_failed="$3" failure_msg="$4"
  if (( verdict_failed )); then
    die "Halo processing-status is '$verdict': the file was NOT successfully rebuilt — refusing to present output as clean"
  fi
  [[ -n "$failure_msg" ]] && die "$failure_msg"
  if [[ "$status_code" == "206" ]]; then
    if (( ACCEPT_PARTIAL )); then
      echo "halo-protect: partial content (206) — file rebuilt with caveats; accepted via --accept-partial" >&2
      return 0
    fi
    echo "halo-protect: partial content (206) — file rebuilt with caveats. Output written; inspect the analysis report. Pass --accept-partial to treat this as success (exit 0)." >&2
    exit "$EXIT_PARTIAL"
  fi
  return 0
}

# Extract a zip entry to a destination, refusing decompression bombs: an entry
# that is enormous uncompressed or wildly over-compressed is hostile, not a real
# rebuild. Sizes come from `unzip -v` (col 1 = uncompressed, col 3 = compressed).
# (CWE-409)
_zip_extract() {
  local entry="$1" dest="$2" length comp ratio
  read -r length comp < <(unzip -v "$BODY_FILE" "$entry" 2>/dev/null \
    | awk -v n="$entry" '$1 ~ /^[0-9]+$/ && $NF==n {print $1, $3; exit}') || true
  if [[ "$length" =~ ^[0-9]+$ ]]; then
    (( length > MAX_OUTPUT_BYTES )) \
      && die "refusing zip entry '$entry': uncompressed size $length exceeds cap $MAX_OUTPUT_BYTES (set HALO_MAX_OUTPUT_BYTES to override)"
    [[ "$comp" =~ ^[0-9]+$ ]] && (( comp >= 1 )) || comp=1
    ratio=$(( length / comp ))
    (( ratio > MAX_COMPRESSION_RATIO )) \
      && die "refusing zip entry '$entry': compression ratio ${ratio}:1 exceeds cap ${MAX_COMPRESSION_RATIO}:1 (possible decompression bomb)"
  fi
  unzip -p "$BODY_FILE" "$entry" > "$dest"
}

# Follow 30x redirects only when explicitly enabled. By default the SSRF guard
# runs once on the base URL, so following redirects could route credentials to
# an attacker-chosen host. (CWE-918)
CURL_REDIRECT_FLAG=""
if [ "${HALO_ALLOW_REDIRECTS:-0}" = "1" ]; then
  CURL_REDIRECT_FLAG="-L"
fi

# Resilient curl invocation. Retries on transient failures and 429/5xx.
do_request() {
  local url="$1"; shift
  local attempt=1 status max=3 retry_after delay
  while :; do
    : > "$HEADERS_FILE"; : > "$BODY_FILE"
    status=$(curl -sS $CURL_REDIRECT_FLAG -o "$BODY_FILE" -D "$HEADERS_FILE" -w '%{http_code}' \
                  --max-time 120 \
                  -X POST "$url" \
                  -H @"$HDR_AUTH" \
                  -H "User-Agent: halo-protect-skill/1.0" \
                  "$@") || status=000
    case "$status" in
      201|206) return 0 ;;
      429|5*)
        if (( attempt < max )); then
          retry_after=$(header_value "retry-after")
          if [[ "$retry_after" =~ ^[0-9]+$ ]]; then
            delay="$retry_after"
          else
            delay=$((1 << (attempt - 1)))
          fi
          # Retry-After is server-controlled: cap it so a hostile or broken
          # server can't park the client indefinitely (DoS).
          if (( delay > MAX_RETRY_AFTER )); then
            echo "halo-protect: capping Retry-After ${delay}s to ${MAX_RETRY_AFTER}s" >&2
            delay="$MAX_RETRY_AFTER"
          fi
          echo "halo-protect: got $status, retrying ($((attempt+1))/$max) after ${delay}s" >&2
          sleep "$delay"
          attempt=$((attempt + 1))
          continue
        fi
        dump_error "$status"; exit 1 ;;
      *)
        dump_error "$status"; exit 1 ;;
    esac
  done
}

call_binary() {
  local url="$BASE/api/v3/cdr-file"
  [[ -n "$QS" ]] && url="$url?$QS"

  local curl_args=(
    -H "Accept: application/octet-stream"
    -F "file=@${INPUT};type=application/octet-stream;filename=${basename}"
  )
  if [[ -n "$POLICY_FILE" ]]; then
    # Send the policy JSON as a multipart text field (matches halo_cdr.py).
    curl_args+=(-F "ContentManagementPolicy=<${POLICY_FILE}")
  fi

  do_request "$url" "${curl_args[@]}"

  local status_code verdict verdict_failed=0 write_clean=1
  status_code=$(awk 'NR==1 {print $2; exit}' "$HEADERS_FILE")

  # Verdict gating: a trustworthy clean rebuild is signalled by
  # X-Processing-Status. Failed/Error means the bytes are NOT a clean rebuild —
  # save the report so the operator can see why, but never write the body as a
  # clean file, and fail at the end (in finish_2xx).
  verdict=$(header_value "x-processing-status")
  [[ -z "$verdict" ]] && verdict=$(header_value "processing-status")
  if [[ -n "$verdict" ]]; then
    case "$SUCCESS_STATUSES" in
      *" ${verdict,,} "*) ;;
      *) verdict_failed=1; write_clean=0 ;;
    esac
  fi

  local failure_msg=""

  # Verdict-only response: both response-content suppressors set, server
  # returned 2xx with no body. Caller wants the headers (e.g. X-Filetype for
  # file-type detection) — writing a 0-byte file would be misleading.
  if [[ ! -s "$BODY_FILE" ]]; then
    echo "halo-protect: verdict-only response (no body) — file-type is in the response headers" >&2
  else
    # Detect zip-wrapped responses and extract clean/ + report/ entries. Report
    # entry shape depends on input: single-file inputs produce
    # `report/<basename>.report.xml`; archive inputs produce `report/<basename>`,
    # itself a zip of per-file reports + manifest.
    local magic
    magic=$(od -An -N4 -tx1 < "$BODY_FILE" | tr -d ' \n')
    if [[ "$magic" == "504b0304" ]]; then
      command -v unzip >/dev/null || die "response is zip-wrapped but unzip is not installed"
      # Halo names the entries by the OUTPUT filename — adds `.zip` for 7z/rar
      # inputs, unchanged otherwise.
      local clean_entry="clean/$out_basename"
      local report_xml_entry="report/$out_basename.report.xml"
      local report_zip_entry="report/$out_basename"
      local entries report_entry="" report_dest="" n_entries
      entries=$(unzip -l "$BODY_FILE" 2>/dev/null | awk '{print $NF}')
      # Cap the number of entries (a zip of millions of files is hostile, not a
      # real rebuild). Count data rows between the two dashed separator lines.
      n_entries=$(unzip -l "$BODY_FILE" 2>/dev/null \
        | awk '/^-----/{f++} f==1 && $1 ~ /^[0-9]+$/ {c++} END{print c+0}')
      (( n_entries > MAX_ZIP_ENTRIES )) \
        && die "refusing zip response: $n_entries entries exceeds cap $MAX_ZIP_ENTRIES (set HALO_MAX_ZIP_ENTRIES to override)"
      if grep -Fxq "$report_xml_entry" <<< "$entries"; then
        report_entry="$report_xml_entry"; report_dest="$OUT_REPORT"
      elif grep -Fxq "$report_zip_entry" <<< "$entries"; then
        report_entry="$report_zip_entry"; report_dest="$OUT_REPORT_ALT"
      fi
      if grep -Fxq "$clean_entry" <<< "$entries"; then
        if (( ! DISCARD )); then
          if (( write_clean )); then
            _zip_extract "$clean_entry" "$OUT_FILE"
            if [[ "$out_basename" != "$basename" ]]; then
              echo "halo-protect: '$basename' (7z/rar) was rebuilt as a zip; saved to $OUT_FILE" >&2
            fi
          fi
          [[ -n "$report_entry" ]] && _zip_extract "$report_entry" "$report_dest"
        fi
      elif [[ -n "$report_entry" ]]; then
        # No rebuilt file but a report is present — full failure. Save the
        # report so the user has Halo's explanation; signal failure below.
        if (( ! DISCARD )); then
          _zip_extract "$report_entry" "$report_dest"
          failure_msg="no rebuilt file in response; analysis report saved to $report_dest"
        else
          failure_msg="no rebuilt file in response; analysis report present but output discarded"
        fi
      else
        die "zip response missing $clean_entry and any report"
      fi
    else
      # Non-zip response: classify as XML report / JSON report / raw rebuilt
      # file. Content-Type is the primary signal; first-bytes sniff is the
      # fallback for servers that mislabel (e.g. application/octet-stream for
      # an XML report when HALO_QUERY=response-content=noRebuiltFile is set).
      local ct first4 kind="binary"
      ct=$(header_value "Content-Type" | tr '[:upper:]' '[:lower:]')
      first4=$(head -c 4 "$BODY_FILE" 2>/dev/null || true)
      if [[ "$ct" == *xml* || "$first4" == "<?xm" ]]; then
        kind="xml"
      elif [[ "$ct" == *json* || "${first4:0:1}" == "{" || "${first4:0:1}" == "[" ]]; then
        kind="json"
      fi

      if [[ "$kind" == "xml" ]]; then
        if (( ! DISCARD )); then
          cp "$BODY_FILE" "$OUT_REPORT"
          echo "halo-protect: report-only response saved to $OUT_REPORT" >&2
        fi
      elif [[ "$kind" == "json" ]]; then
        if (( ! DISCARD )); then
          cp "$BODY_FILE" "$OUT_REPORT_JSON"
          echo "halo-protect: report-only response saved to $OUT_REPORT_JSON" >&2
        fi
      else
        local body_size
        body_size=$(wc -c < "$BODY_FILE")
        (( body_size > MAX_OUTPUT_BYTES )) \
          && die "refusing response body: $body_size bytes exceeds cap $MAX_OUTPUT_BYTES (set HALO_MAX_OUTPUT_BYTES to override)"
        if (( ! DISCARD && write_clean )); then
          cp "$BODY_FILE" "$OUT_FILE"
        fi
      fi
    fi
  fi
  echo_headers
  finish_2xx "$status_code" "$verdict" "$verdict_failed" "$failure_msg"
}

call_base64() {
  command -v jq >/dev/null || die "base64 mode requires jq (for JSON construction/parsing)"
  local url="$BASE/api/v3/cdr"
  [[ -n "$QS" ]] && url="$url?$QS"

  local b64_file="$TMP/payload.b64"
  local payload="$TMP/payload.json"
  base64 < "$INPUT" | tr -d '\n' > "$b64_file"

  if [[ -n "$POLICY_FILE" ]]; then
    jq -n --rawfile b64 "$b64_file" --arg name "$basename" --slurpfile policy "$POLICY_FILE" \
       '{base64:$b64, fileName:$name, password:null, contentManagementPolicyDetail:$policy[0]}' \
       > "$payload"
  else
    jq -n --rawfile b64 "$b64_file" --arg name "$basename" \
       '{base64:$b64, fileName:$name, password:null}' > "$payload"
  fi

  do_request "$url" \
    -H "Accept: application/json" \
    -H "Content-Type: application/json" \
    --data-binary "@$payload"

  local status_code rebuilt report report_ct pstatus pid ftype
  local verdict verdict_failed=0 write_clean=1
  status_code=$(awk 'NR==1 {print $2; exit}' "$HEADERS_FILE")
  rebuilt=$(jq -r '.rebuiltFile.content // empty' "$BODY_FILE")
  report=$(jq -r '.analysisReport.content // empty' "$BODY_FILE")
  # Server tells us the report's content type explicitly — use it to pick
  # .report.xml vs .report.json. Defaults to xml.
  report_ct=$(jq -r '.analysisReport.contentType // empty' "$BODY_FILE" | tr '[:upper:]' '[:lower:]')
  pstatus=$(jq -r '.processingStatus // "unknown"' "$BODY_FILE")
  pid=$(jq -r '.processingId // "?"' "$BODY_FILE")
  ftype=$(jq -r '.fileType // empty' "$BODY_FILE")

  # Verdict gating (see call_binary): Failed/Error means the bytes are not a
  # trustworthy clean rebuild — keep the report, drop the rebuilt file, fail.
  verdict=$(jq -r '.processingStatus // empty' "$BODY_FILE")
  if [[ -n "$verdict" ]]; then
    case "$SUCCESS_STATUSES" in
      *" ${verdict,,} "*) ;;
      *) verdict_failed=1; write_clean=0 ;;
    esac
  fi

  if (( ! DISCARD )); then
    if [[ -n "$rebuilt" && $write_clean -eq 1 ]]; then
      printf '%s' "$rebuilt" | base64 -d > "$TMP/rebuilt.bin"
      local osz; osz=$(wc -c < "$TMP/rebuilt.bin")
      (( osz > MAX_OUTPUT_BYTES )) \
        && die "refusing rebuilt file: $osz bytes exceeds cap $MAX_OUTPUT_BYTES (set HALO_MAX_OUTPUT_BYTES to override)"
      cp "$TMP/rebuilt.bin" "$OUT_FILE"
    fi
    if [[ -n "$report" ]]; then
      local report_dest
      if [[ "$report_ct" == *json* ]]; then
        report_dest="$OUT_REPORT_JSON"
      else
        report_dest="$OUT_REPORT"
      fi
      printf '%s' "$report" | base64 -d > "$report_dest"
      if [[ -z "$rebuilt" ]]; then
        echo "halo-protect: report-only response saved to $report_dest" >&2
      fi
    fi
  fi
  if [[ -z "$rebuilt" && -z "$report" ]]; then
    # Verdict-only: caller requested both suppressors (file-type detection).
    echo "halo-protect: verdict-only response (no body) — file-type is in the response headers" >&2
  fi
  echo "halo-protect: processingId=$pid status=$pstatus" >&2
  [[ -n "$ftype" ]] && echo "file-type: $ftype" >&2
  echo_headers
  finish_2xx "$status_code" "$verdict" "$verdict_failed" ""
  return 0
}

if [[ "$MODE" == "binary" ]]; then
  call_binary
else
  call_base64
fi
