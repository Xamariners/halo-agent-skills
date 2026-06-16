"""
Clean a file with Glasswall Halo's synchronous v3 CDR API.

Usage:
    python halo_cdr.py {binary|base64} <input> <output-dir> [policy.json] [options]

Modes:
    binary    POST multipart to /api/v3/cdr-file (recommended)
    base64    POST JSON with base64-encoded file to /api/v3/cdr

Options:
    --policy-name NAME   Use a server-side policy by name (sets ?policyName=)
                         Mutually exclusive with the [policy.json] positional.

Env:
    HALO_BASE_URL    e.g. https://halo.customer.example.com   (required)
    HALO_TOKEN       Bearer JWT (preferred)
    HALO_BASIC_AUTH  Alternative: "user:pass" — used if HALO_TOKEN not set
    HALO_QUERY       Extra query string (e.g. "response-content=noAnalysisReport")

Output layout — <output-dir> is a directory the wrapper writes into using the
input file's basename:
    <output-dir>/<input-basename>             rebuilt bytes (see note for 7z/rar)
    <output-dir>/<input-basename>.report.xml  analysis report (single-file input)
    <output-dir>/<input-basename>.report.zip  analysis report (archive input — a
                                              zip of per-file reports + manifest)

7z and rar inputs are rebuilt as zip by Halo (recompression licensing
constraint), so the rebuilt-bytes file is saved with a `.zip` suffix:
    sample.7z  -> <output-dir>/sample.7z.zip
    sample.rar -> <output-dir>/sample.rar.zip
The report filename keeps the original input basename either way.

Special: if <output-dir> is /dev/null (POSIX) or nul/NUL (Windows), the
wrapper discards output. Useful for verdict-only runs.

The wrapper is single-file. For batches, call it in a loop with the same
<output-dir>; each invocation writes its results under the input's basename so
runs don't interleave.

Dependencies:
    requests   pip install -r requirements.txt
"""

import argparse
import base64
import io
import ipaddress
import json
import os
import re
import socket
import sys
import time
import zipfile
from pathlib import Path
from urllib.parse import quote, urlsplit

import requests  # pip install requests
import requests.adapters


def _load_dotenv():
    """Load .env from CWD if present, then `.claude/.env` as a fallback.

    Runs unconditionally on every invocation. If you don't want auto-loading
    in this environment, don't put a `.env` in CWD or `.claude/`.

    Simple KEY=VALUE lines; `#` starts a comment; surrounding quotes are
    stripped. Keys must match `^[A-Za-z_][A-Za-z0-9_]*$` (matches the JS/.NET
    /bash loaders). Does not override variables already set in the process env
    — so settings.local.json, shell exports, and CI secrets still win.
    """
    key_re = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
    for path in (".env", os.path.join(".claude", ".env")):
        if not os.path.isfile(path):
            continue
        with open(path, encoding="utf-8-sig") as fh:
            for raw in fh:
                line = raw.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, _, v = line.partition("=")
                k = k.strip()
                if not key_re.fullmatch(k):
                    continue
                v = v.strip()
                if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
                    v = v[1:-1]
                os.environ.setdefault(k, v)


_load_dotenv()



HTTP_TIMEOUT = 120
MAX_ATTEMPTS = 3
ZIP_MAGIC = b"PK\x03\x04"
NULL_PATHS = {"/dev/null", "nul", "NUL", os.devnull}
USER_AGENT = "halo-protect-skill/1.0"

# A successful rebuild is signalled by the X-Processing-Status header. Anything
# else (Failed / Error) means the bytes are NOT a trustworthy clean rebuild, and
# HTTP 206 means "rebuilt with caveats" — neither may be presented as a clean
# success. (Values observed from Halo: Rebuilt / Allowed / Failed / Error.)
SUCCESS_STATUSES = frozenset({"rebuilt", "allowed"})
EXIT_PARTIAL = 3  # distinct exit code: rebuilt-with-caveats (206), output written

# Bounds on attacker-controllable response data. All overridable via env.
def _env_int(name, default):
    try:
        return max(1, int(os.environ.get(name, "").strip()))
    except (TypeError, ValueError):
        return default

MAX_RETRY_AFTER = _env_int("HALO_MAX_RETRY_AFTER", 60)            # seconds
MAX_OUTPUT_BYTES = _env_int("HALO_MAX_OUTPUT_BYTES", 256 * 1024 * 1024)
MAX_ZIP_ENTRIES = _env_int("HALO_MAX_ZIP_ENTRIES", 10_000)
MAX_COMPRESSION_RATIO = _env_int("HALO_MAX_COMPRESSION_RATIO", 200)


def _sanitise(text, limit=4000):
    """Strip control characters (except newline/tab) and truncate. Response
    bodies and header values are attacker-controllable; echoing them raw lets a
    hostile server inject ANSI escapes to hijack the operator's terminal or
    flood the logs (CWE-117)."""
    if text is None:
        return ""
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    cleaned = "".join(
        ch if ch in ("\n", "\t") or ord(ch) >= 0x20 and ord(ch) != 0x7F
        else "�"
        for ch in text
    )
    if len(cleaned) > limit:
        cleaned = cleaned[:limit] + f"… [truncated, {len(text)} chars total]"
    return cleaned

# Cloud metadata service endpoints — ALWAYS blocked regardless of any opt-out flag.
# These are never legitimate Halo endpoints and an attacker-supplied URL pointing
# at them would exfiltrate live credentials. (CWE-918, CWE-939)
_ALWAYS_BLOCKED = [
    ipaddress.ip_network("169.254.169.254/32"),  # AWS/Azure/GCP IMDSv1 & v2
    ipaddress.ip_network("fd00:ec2::/32"),        # AWS IMDSv2 IPv6
    ipaddress.ip_network("168.63.129.16/32"),     # Azure Wireserver (special-routed)
]

# Private/reserved ranges blocked by default. Set HALO_ALLOW_PRIVATE_NETWORKS=1
# to permit these (e.g. for on-prem Halo deployments on RFC1918 addresses).
_PRIVATE_NETS = [
    ipaddress.ip_network("0.0.0.0/8"),        # "this host" / 0.0.0.0 (routes to localhost)
    ipaddress.ip_network("127.0.0.0/8"),     # loopback
    ipaddress.ip_network("::1/128"),          # IPv6 loopback
    ipaddress.ip_network("10.0.0.0/8"),       # RFC1918
    ipaddress.ip_network("172.16.0.0/12"),    # RFC1918
    ipaddress.ip_network("192.168.0.0/16"),   # RFC1918
    ipaddress.ip_network("169.254.0.0/16"),   # link-local (excl. IMDS handled above)
    ipaddress.ip_network("100.64.0.0/10"),    # RFC6598 shared address
    ipaddress.ip_network("fc00::/7"),         # IPv6 ULA
    ipaddress.ip_network("fe80::/10"),        # IPv6 link-local
]


def _canon_addr(addr):
    """Collapse IPv4-mapped IPv6 (::ffff:127.0.0.1) to its IPv4 form so the
    deny-lists, which are mostly IPv4, catch it. Other addresses pass through."""
    mapped = getattr(addr, "ipv4_mapped", None)
    return mapped if mapped is not None else addr


def die(msg, exit_code=1):
    print(f"halo-protect: {msg}", file=sys.stderr)
    sys.exit(exit_code)


def _assert_safe_url(url):
    """Reject unsafe URLs based on scheme and destination address.

    By default enforces HTTPS-only and blocks RFC1918/loopback/link-local
    addresses to prevent credential leakage via SSRF (CWE-918, CWE-939).

    Opt-outs (set in the environment):
      HALO_ALLOW_HTTP=1               permit http:// URLs (dev / TLS-terminating proxy)
      HALO_ALLOW_PRIVATE_NETWORKS=1   permit RFC1918/loopback addresses (on-prem Halo)
      HALO_ALLOW_REDIRECTS=1          follow 30x redirects (load balancers, vanity URLs)

    Cloud IMDS (169.254.169.254, fd00:ec2::/32) is ALWAYS blocked regardless
    of any flag — it is never a legitimate Halo endpoint.

    Hostnames pass through the literal-IP check; the _SafeAdapter below
    re-validates the resolved IP at connect time, which closes DNS rebinding
    and 30x-redirect bypasses.
    """
    allow_http = os.environ.get("HALO_ALLOW_HTTP", "").strip() == "1"
    allow_private = os.environ.get("HALO_ALLOW_PRIVATE_NETWORKS", "").strip() == "1"
    parsed = urlsplit(url)
    if not allow_http and parsed.scheme != "https":
        die(f"URL scheme must be https (set HALO_ALLOW_HTTP=1 to permit http): {url}")
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        die(f"URL scheme must be http or https with a host: {url}")
    host = parsed.hostname or ""  # strips brackets from IPv6 literals
    try:
        addr = _canon_addr(ipaddress.ip_address(host))
    except ValueError:
        return  # hostname — re-checked at connect time by _SafeAdapter
    for net in _ALWAYS_BLOCKED:
        if addr in net:
            die(f"URL resolves to a blocked address (cloud metadata service): {url}")
    if not allow_private:
        for net in _PRIVATE_NETS:
            if addr in net:
                die(f"URL resolves to a private/reserved address "
                    f"(set HALO_ALLOW_PRIVATE_NETWORKS=1 for on-prem deployments): {url}")


class _SafeAdapter(requests.adapters.HTTPAdapter):
    """HTTPAdapter that re-validates every request before connecting.

    Solves two SSRF variants the simple base-URL check misses:
      - DNS rebinding: hostnames whose resolved IP lies in a blocked range.
      - Redirect bypass: 30x targets that point at private endpoints.

    The pre-connect URL check runs on *each* request (including redirects
    requests would otherwise auto-follow). DNS is resolved here and the
    resolved IPs are checked against _ALWAYS_BLOCKED unconditionally and
    against _PRIVATE_NETS unless HALO_ALLOW_PRIVATE_NETWORKS=1.
    """

    def send(self, request, **kwargs):
        _assert_safe_url(request.url)
        allow_private = os.environ.get("HALO_ALLOW_PRIVATE_NETWORKS", "").strip() == "1"
        parts = urlsplit(request.url)
        host = parts.hostname or ""
        port = parts.port or (443 if parts.scheme == "https" else 80)
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except socket.gaierror as e:
            raise requests.exceptions.ConnectionError(f"DNS error for {host}: {e}")
        for fam, _t, _p, _c, sa in infos:
            try:
                addr = _canon_addr(ipaddress.ip_address(sa[0]))
            except ValueError:
                continue
            for net in _ALWAYS_BLOCKED:
                if addr in net:
                    raise requests.exceptions.InvalidURL(
                        f"refusing {host} → {addr}: cloud metadata service (always blocked)"
                    )
            if not allow_private:
                for net in _PRIVATE_NETS:
                    if addr in net:
                        raise requests.exceptions.InvalidURL(
                            f"refusing {host} → {addr}: target in private/reserved range "
                            f"(set HALO_ALLOW_PRIVATE_NETWORKS=1 for on-prem deployments)"
                        )
        return super().send(request, **kwargs)


def _make_session():
    s = requests.Session()
    adapter = _SafeAdapter()
    s.mount("https://", adapter)
    s.mount("http://", adapter)  # http:// is rejected up-front by _assert_safe_url
    return s


_session = _make_session()


def auth_header():
    token = os.environ.get("HALO_TOKEN")
    if token:
        return {"Authorization": f"Bearer {token}"}
    basic = os.environ.get("HALO_BASIC_AUTH")
    if basic:
        return {"Authorization": "Basic " + base64.b64encode(basic.encode()).decode()}
    die("no credentials: set HALO_TOKEN or HALO_BASIC_AUTH")


def halo_header(headers, *names):
    """Return the first matching header value, trying multiple name variants.

    Halo emits the response headers with the `X-` prefix in both sync v3 and
    async v1. Some legacy deployments drop the prefix; some flatten the
    file-type header to `X-Filetype` (no hyphen). Try each name in order,
    case-insensitively.
    """
    lower = {k.lower(): v for k, v in headers.items()}
    for name in names:
        if name.lower() in lower:
            return lower[name.lower()]
    return None


def build_url(path, policy_name=None):
    base = os.environ.get("HALO_BASE_URL")
    if not base:
        die("HALO_BASE_URL not set — see references/auth.md")
    base = base.rstrip("/")
    _assert_safe_url(base)
    query_parts = []
    if policy_name:
        query_parts.append("policyName=" + quote(policy_name, safe=""))
    extra = os.environ.get("HALO_QUERY", "")
    if extra:
        query_parts.append(extra)
    query = "&".join(query_parts)
    return f"{base}{path}" + (f"?{query}" if query else "")


def _output_basename(input_basename):
    """Halo rewraps .7z and .rar inputs as .zip on output (recompression
    licensing constraint). The response zip names both the `clean/` and
    `report/` entries by this output filename, and we write the rebuilt
    bytes to disk under the same name. All other formats round-trip
    unchanged. See `references/api.md` for the per-format mapping.
    """
    lower = input_basename.lower()
    if lower.endswith(".7z") or lower.endswith(".rar"):
        return input_basename + ".zip"
    return input_basename


def resolve_output(output_dir, input_path):
    """Return (file_path, report_path) for writing rebuilt + report.

    output_dir is a directory; the rebuilt file is written inside it using the
    *output* basename (`_output_basename` of the input filename — i.e. with a
    `.zip` suffix appended for 7z/rar inputs, unchanged otherwise). The report
    file path keeps the input basename so it stays predictable across all
    formats. If output_dir matches a null path sentinel, the wrapper discards
    output.
    """
    if output_dir in NULL_PATHS:
        return os.devnull, os.devnull
    # Resolve before mkdir so any '../' traversal sequences are collapsed into
    # the real absolute path. This makes the destination transparent in the
    # confirmation prompt the agent shows the user. (CWE-22)
    out_dir = Path(output_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    basename = Path(input_path).name
    out_basename = _output_basename(basename)
    return str(out_dir / out_basename), str(out_dir / f"{basename}.report.xml")


def write_bytes(path, data):
    if path == os.devnull:
        return
    with open(path, "wb") as f:
        f.write(data)


def echo_headers(headers):
    """Surface the response headers users care about. Halo emits these with the
    `X-` prefix; legacy deployments drop it. The file-type header is `X-Filetype`
    (no hyphen between File and type) — `x-file-type` is a legacy spelling."""
    for label, variants in (
        ("processing-status", ("x-processing-status", "processing-status")),
        ("processing-id",     ("x-processing-id",     "processing-id")),
        ("applied-policy",    ("x-applied-policy",    "applied-policy")),
        ("file-type",         ("x-filetype",          "filetype", "x-file-type", "file-type")),
    ):
        v = halo_header(headers, *variants)
        if v is not None:
            print(f"{label}: {_sanitise(v, limit=256)}", file=sys.stderr)


def should_retry(status):
    return status == 429 or 500 <= status < 600


def sleep_for(attempt, retry_after):
    try:
        delay = int(retry_after)
    except (TypeError, ValueError):
        delay = 2 ** (attempt - 1)
    # Retry-After is server-controlled: cap it so a hostile or broken server
    # can't park the client indefinitely (DoS).
    if delay > MAX_RETRY_AFTER:
        print(f"halo-protect: capping Retry-After {delay}s to {MAX_RETRY_AFTER}s",
              file=sys.stderr)
        delay = MAX_RETRY_AFTER
    time.sleep(max(0, delay))


def dump_error(status, resp_text):
    print(f"halo-protect: request failed with HTTP {status}", file=sys.stderr)
    try:
        # Re-serialising parsed JSON neutralises embedded control chars, but a
        # body that isn't valid JSON falls through to the raw branch — sanitise
        # there so a hostile server can't inject terminal escapes.
        print(json.dumps(json.loads(resp_text), indent=2), file=sys.stderr)
    except (ValueError, TypeError):
        print(_sanitise(resp_text), file=sys.stderr)


def _alt_report_path(out_report):
    """Output path for the archive-input report (itself a zip of per-file
    reports). `<out>/<base>.report.xml` -> `<out>/<base>.report.zip`."""
    if out_report == os.devnull:
        return out_report
    if out_report.endswith(".report.xml"):
        return out_report[: -len(".report.xml")] + ".report.zip"
    return out_report + ".zip"


def _json_report_path(out_report):
    """`<out>/<base>.report.xml` -> `<out>/<base>.report.json`."""
    if out_report == os.devnull:
        return out_report
    if out_report.endswith(".report.xml"):
        return out_report[: -len(".report.xml")] + ".report.json"
    return out_report + ".json"


def _classify_body(content_type, body):
    """Classify a binary-mode response body as zip / xml / json / binary.

    Content-Type is the primary signal; first-bytes sniff is the fallback for
    servers that mislabel (e.g. send application/octet-stream for an XML
    report when HALO_QUERY=response-content=noRebuiltFile is set).
    """
    if body[:4] == ZIP_MAGIC:
        return "zip"
    ct = (content_type or "").lower()
    stripped = body.lstrip()
    first = stripped[:1]
    if "xml" in ct or stripped[:4] == b"<?xm":
        return "xml"
    if "json" in ct or first in (b"{", b"["):
        return "json"
    return "binary"


def _zip_read(zf, name):
    """Read a zip entry, refusing decompression bombs. Halo's rebuilt output is
    bounded; an entry that is enormous uncompressed or wildly over-compressed is
    hostile, not a real rebuild."""
    info = zf.getinfo(name)
    if info.file_size > MAX_OUTPUT_BYTES:
        die(f"refusing zip entry {name!r}: uncompressed size {info.file_size} "
            f"exceeds cap {MAX_OUTPUT_BYTES} (set HALO_MAX_OUTPUT_BYTES to override)")
    ratio = info.file_size / max(info.compress_size, 1)
    if ratio > MAX_COMPRESSION_RATIO:
        die(f"refusing zip entry {name!r}: compression ratio {ratio:.0f}:1 "
            f"exceeds cap {MAX_COMPRESSION_RATIO}:1 (possible decompression bomb)")
    return zf.read(name)


def handle_binary_response(body, input_path, out_file, out_report,
                           content_type=None, write_clean=True):
    """Process a 201/206 response body. Returns a diagnostic message string
    when Halo produced no rebuilt file (full failure with report-only
    response); returns None on success. Raises via die() on malformed responses.

    write_clean=False suppresses writing the rebuilt file itself (used when the
    verdict header says the rebuild failed): the report is still saved so the
    operator can see why, but the untrusted bytes are not presented as clean.
    """
    if not body:
        # Verdict-only response: both response-content suppressors set, server
        # returned 2xx with no body. Caller wants the headers (e.g. X-Filetype
        # for file-type detection) — writing a 0-byte file would be misleading.
        print("halo-protect: verdict-only response (no body) — file-type is in the response headers", file=sys.stderr)
        return None

    kind = _classify_body(content_type, body)

    if kind == "xml":
        write_bytes(out_report, body)
        if out_report != os.devnull:
            print(f"halo-protect: report-only response saved to {out_report}", file=sys.stderr)
        return None

    if kind == "json":
        out_report_json = _json_report_path(out_report)
        write_bytes(out_report_json, body)
        if out_report_json != os.devnull:
            print(f"halo-protect: report-only response saved to {out_report_json}", file=sys.stderr)
        return None

    if kind == "binary":
        if len(body) > MAX_OUTPUT_BYTES:
            die(f"refusing response body: {len(body)} bytes exceeds cap "
                f"{MAX_OUTPUT_BYTES} (set HALO_MAX_OUTPUT_BYTES to override)")
        if write_clean:
            write_bytes(out_file, body)
        return None

    ename = os.path.basename(input_path)
    # Halo names the entries by the OUTPUT filename — for 7z/rar inputs that
    # adds a `.zip` suffix (see `_output_basename`). For all other formats the
    # output name equals the input name.
    out_ename = _output_basename(ename)
    with zipfile.ZipFile(io.BytesIO(body)) as zf:
        names = zf.namelist()
        if len(names) > MAX_ZIP_ENTRIES:
            die(f"refusing zip response: {len(names)} entries exceeds cap "
                f"{MAX_ZIP_ENTRIES} (set HALO_MAX_ZIP_ENTRIES to override)")
        clean_name = f"clean/{out_ename}"
        # Report entry shape depends on input. Single-file inputs produce
        # `report/<basename>.report.xml`; archive inputs produce
        # `report/<output_basename>` — itself a zip of per-file reports + manifest.
        report_xml = f"report/{out_ename}.report.xml"
        report_zip = f"report/{out_ename}"
        if report_xml in names:
            report_entry, report_dest = report_xml, out_report
        elif report_zip in names:
            report_entry, report_dest = report_zip, _alt_report_path(out_report)
        else:
            report_entry, report_dest = None, None

        if clean_name in names:
            if write_clean:
                write_bytes(out_file, _zip_read(zf, clean_name))
                if out_ename != ename:
                    print(
                        f"halo-protect: {ename!r} (7z/rar) was rebuilt as a zip; saved to {out_file}",
                        file=sys.stderr,
                    )
            if report_entry:
                write_bytes(report_dest, _zip_read(zf, report_entry))
            return None
        if report_entry:
            write_bytes(report_dest, _zip_read(zf, report_entry))
            if report_dest == os.devnull:
                return "no rebuilt file in response; analysis report present but output discarded"
            return f"no rebuilt file in response; analysis report saved to {report_dest}"
        # Some deployments return the archive's analysis bundle as the entire
        # zip body (per-file `.report.xml` entries + `manifest.cdr-json` at the
        # top level, with no wrapping `report/` directory). Save the whole zip
        # as `<basename>.report.zip` in that case.
        if "manifest.cdr-json" in names or any(n.endswith(".report.xml") for n in names):
            report_dest = _alt_report_path(out_report)
            write_bytes(report_dest, body)
            if report_dest == os.devnull:
                return "analysis report present but output discarded"
            return f"no rebuilt file in response; analysis bundle saved to {report_dest}"
        die(f"zip response missing {clean_name} and any report; got: {names}")


def load_policy_file(policy_path):
    """Read and JSON-validate an inline policy file. Returns the raw text."""
    try:
        with open(policy_path) as f:
            policy_text = f.read()
        json.loads(policy_text)  # validate
        return policy_text
    except (ValueError, OSError) as e:
        die(f"policy file {policy_path!r} is not valid JSON: {e}")


def call_binary(input_path, output_dir, policy_name, policy_path, accept_partial=False):
    out_file, out_report = resolve_output(output_dir, input_path)
    url = build_url("/api/v3/cdr-file", policy_name=policy_name)
    headers = {
        **auth_header(),
        "Accept": "application/octet-stream",
        "User-Agent": USER_AGENT,
    }

    data = {}
    if policy_path:
        data["ContentManagementPolicy"] = load_policy_file(policy_path)

    allow_redirects = os.environ.get("HALO_ALLOW_REDIRECTS", "").strip() == "1"

    for attempt in range(1, MAX_ATTEMPTS + 1):
        try:
            # Stream the upload: pass the open file handle to requests rather
            # than reading the full content into memory first. requests will
            # read from the handle lazily as the multipart body is generated.
            with open(input_path, "rb") as fh:
                files = {
                    "file": (
                        os.path.basename(input_path),
                        fh,
                        "application/octet-stream",
                    ),
                }
                resp = _session.post(
                    url, headers=headers, files=files, data=data, timeout=HTTP_TIMEOUT,
                    allow_redirects=allow_redirects,
                )
        except requests.RequestException as e:
            if attempt < MAX_ATTEMPTS:
                print(f"halo-protect: network error, retrying ({attempt+1}/{MAX_ATTEMPTS}): {e}", file=sys.stderr)
                time.sleep(2 ** (attempt - 1))
                continue
            die(f"network error after {MAX_ATTEMPTS} attempts: {e}")

        if resp.status_code in (201, 206):
            verdict = halo_header(resp.headers, "x-processing-status", "processing-status")
            verdict_failed = verdict is not None and verdict.lower() not in SUCCESS_STATUSES
            partial = resp.status_code == 206

            # On a failed verdict the body is not a trustworthy rebuild — save
            # the report (so the operator can see why) but do not write the
            # bytes as a clean file.
            failure_msg = handle_binary_response(
                resp.content, input_path, out_file, out_report,
                content_type=resp.headers.get("Content-Type"),
                write_clean=not verdict_failed,
            )
            echo_headers(resp.headers)

            if verdict_failed:
                die(f"Halo processing-status is {verdict!r}: the file was NOT "
                    f"successfully rebuilt — refusing to present output as clean")
            if failure_msg:
                die(failure_msg)
            if partial:
                if accept_partial:
                    print("halo-protect: partial content (206) — file rebuilt with "
                          "caveats; accepted via --accept-partial", file=sys.stderr)
                    return
                print("halo-protect: partial content (206) — file rebuilt with "
                      "caveats. Output written; inspect the analysis report. Pass "
                      "--accept-partial to treat this as success (exit 0).",
                      file=sys.stderr)
                sys.exit(EXIT_PARTIAL)
            return

        if should_retry(resp.status_code) and attempt < MAX_ATTEMPTS:
            print(f"halo-protect: got {resp.status_code}, retrying ({attempt+1}/{MAX_ATTEMPTS})", file=sys.stderr)
            sleep_for(attempt, resp.headers.get("Retry-After"))
            continue

        dump_error(resp.status_code, resp.text)
        sys.exit(1)


def call_base64(input_path, output_dir, policy_name, policy_path, accept_partial=False):
    with open(input_path, "rb") as f:
        encoded = base64.b64encode(f.read()).decode()
    payload = {
        "base64": encoded,
        "fileName": os.path.basename(input_path),
        "password": None,
    }
    if policy_path:
        try:
            with open(policy_path) as f:
                payload["contentManagementPolicyDetail"] = json.load(f)
        except (ValueError, OSError) as e:
            die(f"policy file {policy_path!r} is not valid JSON: {e}")

    out_file, out_report = resolve_output(output_dir, input_path)
    url = build_url("/api/v3/cdr", policy_name=policy_name)
    headers = {
        **auth_header(),
        "Accept": "application/json",
        "Content-Type": "application/json",
        "User-Agent": USER_AGENT,
    }

    allow_redirects = os.environ.get("HALO_ALLOW_REDIRECTS", "").strip() == "1"

    for attempt in range(1, MAX_ATTEMPTS + 1):
        try:
            resp = _session.post(
                url, headers=headers, json=payload, timeout=HTTP_TIMEOUT,
                allow_redirects=allow_redirects,
            )
        except requests.RequestException as e:
            if attempt < MAX_ATTEMPTS:
                print(f"halo-protect: network error, retrying ({attempt+1}/{MAX_ATTEMPTS}): {e}", file=sys.stderr)
                time.sleep(2 ** (attempt - 1))
                continue
            die(f"network error after {MAX_ATTEMPTS} attempts: {e}")

        if resp.status_code in (201, 206):
            try:
                data = resp.json()
            except ValueError as e:
                die(f"server returned malformed JSON on success ({resp.status_code}): {e}")
            rebuilt_obj = data.get("rebuiltFile") or {}
            rebuilt = rebuilt_obj.get("content")
            report_obj = data.get("analysisReport") or {}
            report = report_obj.get("content")
            # Server tells us the report's content type explicitly — use it
            # to pick `.report.xml` vs `.report.json`. Defaults to xml.
            report_ct = (report_obj.get("contentType") or "").lower()
            file_type = data.get("fileType")

            verdict = data.get("processingStatus")
            verdict_failed = verdict is not None and str(verdict).lower() not in SUCCESS_STATUSES
            partial = resp.status_code == 206

            # On a failed verdict, save the report but do not write the rebuilt
            # bytes as a clean file (see call_binary for the rationale).
            if rebuilt and not verdict_failed:
                decoded = base64.b64decode(rebuilt)
                if len(decoded) > MAX_OUTPUT_BYTES:
                    die(f"refusing rebuilt file: {len(decoded)} bytes exceeds cap "
                        f"{MAX_OUTPUT_BYTES} (set HALO_MAX_OUTPUT_BYTES to override)")
                write_bytes(out_file, decoded)
            if report:
                report_dest = _json_report_path(out_report) if "json" in report_ct else out_report
                write_bytes(report_dest, base64.b64decode(report))
                if not rebuilt and report_dest != os.devnull:
                    print(f"halo-protect: report-only response saved to {report_dest}", file=sys.stderr)
            if not rebuilt and not report:
                # Verdict-only: caller requested both suppressors (file-type detection).
                print("halo-protect: verdict-only response (no body) — file-type is in the response headers", file=sys.stderr)

            print(
                f"halo-protect: processingId={_sanitise(str(data.get('processingId', '?')), 128)} "
                f"status={_sanitise(str(verdict or 'unknown'), 64)}",
                file=sys.stderr,
            )
            if file_type:
                print(f"file-type: {_sanitise(str(file_type), 64)}", file=sys.stderr)

            if verdict_failed:
                die(f"Halo processing-status is {verdict!r}: the file was NOT "
                    f"successfully rebuilt — refusing to present output as clean")
            if partial:
                if accept_partial:
                    print("halo-protect: partial content (206) — file rebuilt with "
                          "caveats; accepted via --accept-partial", file=sys.stderr)
                    return
                print("halo-protect: partial content (206) — file rebuilt with "
                      "caveats. Output written; inspect the analysis report. Pass "
                      "--accept-partial to treat this as success (exit 0).",
                      file=sys.stderr)
                sys.exit(EXIT_PARTIAL)
            return

        if should_retry(resp.status_code) and attempt < MAX_ATTEMPTS:
            print(f"halo-protect: got {resp.status_code}, retrying ({attempt+1}/{MAX_ATTEMPTS})", file=sys.stderr)
            sleep_for(attempt, resp.headers.get("Retry-After"))
            continue

        dump_error(resp.status_code, resp.text)
        sys.exit(1)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    p.add_argument("mode", choices=["binary", "base64"])
    p.add_argument("input", help="Path to the input file to clean")
    p.add_argument("output_dir", help="Output directory (or /dev/null|nul to discard)")
    p.add_argument("policy", nargs="?", help="Optional path to inline policy JSON")
    p.add_argument("--policy-name", dest="policy_name",
                   help="Server-side policy name; sent as ?policyName=... "
                        "(mutually exclusive with the policy JSON positional)")
    p.add_argument("--accept-partial", action="store_true",
                   help="Treat a 206 partial rebuild (file rebuilt with caveats) "
                        "as success (exit 0). Default: exit 3 so automation can "
                        "tell a partial rebuild apart from a clean one.")
    args = p.parse_args()

    if not os.path.isfile(args.input):
        die(f"cannot read input: {args.input}")
    if args.policy and not os.path.isfile(args.policy):
        die(f"cannot read policy file: {args.policy}")
    if args.policy and args.policy_name:
        die("--policy-name and inline policy.json are mutually exclusive; pick one")

    if args.mode == "binary":
        call_binary(args.input, args.output_dir, args.policy_name, args.policy,
                    accept_partial=args.accept_partial)
    else:
        call_base64(args.input, args.output_dir, args.policy_name, args.policy,
                    accept_partial=args.accept_partial)


if __name__ == "__main__":
    main()
