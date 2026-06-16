"""
Create or update a Halo policy from a JSON body file.

Usage:
    python apply_policy.py <schema> <policyName> <bodyFile> [--mode create|update|reset|get|delete] [--dry-run]

Schemas:
    syncapiv1         engine policies (sync/async CDR, storage monitors)
    icapv1            ICAP profiles
    xmlvalidationv1   XML validation policies

Env vars:
    HALO_BASE_URL    e.g. https://halo.customer.example.com
    HALO_TOKEN       Bearer token
    HALO_BASIC_AUTH  Optional, "user:pass" - used if HALO_TOKEN not set

Dependencies:
    requests   pip install requests

The script auto-detects whether the deployment uses schema-prefixed routes
(/api/v1/schemas/{schema}/policies/{name}) or flat routes
(/api/v1/policies, /api/v1/profiles, /api/v1/xml-policies) and uses whichever
is live.
"""

import argparse
import base64
import ipaddress
import json
import os
import re
import socket
import sys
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


SCHEMA_TO_FLAT_PATH = {
    "syncapiv1": "policies",
    "icapv1": "profiles",
    "xmlvalidationv1": "xml-policies",
}

HTTP_TIMEOUT = 30

# Cloud metadata service endpoints — ALWAYS blocked regardless of any opt-out flag.
# These are never legitimate Halo endpoints. (CWE-918, CWE-939)
_ALWAYS_BLOCKED = [
    ipaddress.ip_network("169.254.169.254/32"),  # AWS/Azure/GCP IMDSv1 & v2
    ipaddress.ip_network("fd00:ec2::/32"),        # AWS IMDSv2 IPv6
]

# Private/reserved ranges blocked by default. Set HALO_ALLOW_PRIVATE_NETWORKS=1
# to permit these (e.g. for on-prem Halo deployments on RFC1918 addresses).
_PRIVATE_NETS = [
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

    Hostnames pass through the literal-IP check; _SafeAdapter below
    re-validates the resolved IP at connect time, which closes DNS rebinding
    and 30x-redirect bypasses.
    """
    allow_http = os.environ.get("HALO_ALLOW_HTTP", "").strip() == "1"
    allow_private = os.environ.get("HALO_ALLOW_PRIVATE_NETWORKS", "").strip() == "1"
    parts = urlsplit(url)
    if not allow_http and parts.scheme != "https":
        sys.exit(f"URL scheme must be https (set HALO_ALLOW_HTTP=1 to permit http): {url}")
    if parts.scheme not in ("http", "https") or not parts.netloc:
        sys.exit(f"URL scheme must be http or https with a host: {url}")
    host = parts.hostname or ""
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return  # hostname — re-checked at connect time by _SafeAdapter
    for net in _ALWAYS_BLOCKED:
        if addr in net:
            sys.exit(f"URL resolves to a blocked address (cloud metadata service): {url}")
    if not allow_private:
        for net in _PRIVATE_NETS:
            if addr in net:
                sys.exit(f"URL resolves to a private/reserved address "
                         f"(set HALO_ALLOW_PRIVATE_NETWORKS=1 for on-prem deployments): {url}")


class _SafeAdapter(requests.adapters.HTTPAdapter):
    """HTTPAdapter that re-validates every request before connecting.

    Catches DNS rebinding (hostnames resolving to private IPs) and 30x
    redirect bypasses (targets pointing at internal endpoints).

    _ALWAYS_BLOCKED is checked unconditionally; _PRIVATE_NETS is checked
    unless HALO_ALLOW_PRIVATE_NETWORKS=1.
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
                addr = ipaddress.ip_address(sa[0])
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
    sys.exit("Error: set HALO_TOKEN or HALO_BASIC_AUTH in your environment.")


def base_url():
    url = os.environ.get("HALO_BASE_URL")
    if not url:
        sys.exit("Error: set HALO_BASE_URL in your environment.")
    url = url.rstrip("/")
    _assert_safe_url(url)
    return url


def http(method, url, body=None, expect_json=True):
    _assert_safe_url(url)
    headers = dict(auth_header())
    if body is not None:
        headers["Content-Type"] = "application/json"
    allow_redirects = os.environ.get("HALO_ALLOW_REDIRECTS", "").strip() == "1"
    try:
        resp = _session.request(
            method, url, headers=headers, json=body, timeout=HTTP_TIMEOUT,
            allow_redirects=allow_redirects,
        )
    except requests.RequestException as e:
        sys.exit(f"Network error: {e}")
    if not resp.ok:
        sys.exit(f"HTTP {resp.status_code} on {method} {url}\n{resp.text}")
    if not expect_json or not resp.content:
        return resp.status_code, None
    return resp.status_code, resp.json()


def detect_routing(base):
    """Return 'schema' if /api/v1/schemas works, else 'flat'."""
    url = base + "/api/v1/schemas"
    _assert_safe_url(url)
    allow_redirects = os.environ.get("HALO_ALLOW_REDIRECTS", "").strip() == "1"
    try:
        resp = _session.get(url, headers=auth_header(), timeout=HTTP_TIMEOUT, allow_redirects=allow_redirects)
    except requests.RequestException:
        return "flat"
    if resp.status_code == 200:
        return "schema"
    return "flat"


def policy_url(base, routing, schema, policy_name, suffix=""):
    # URL-encode policy name — names can contain spaces or characters
    # that would otherwise be interpreted as path separators or query
    # delimiters.
    encoded = quote(policy_name, safe="")
    if routing == "schema":
        return f"{base}/api/v1/schemas/{schema}/policies/{encoded}{suffix}"
    flat = SCHEMA_TO_FLAT_PATH.get(schema)
    if not flat:
        sys.exit(f"No flat-route mapping for schema '{schema}'. Use schema-prefixed routing.")
    return f"{base}/api/v1/{flat}/{encoded}{suffix}"


def _redacted_auth_for_display():
    """Return the Authorization header with credential redacted for dry-run output."""
    if os.environ.get("HALO_TOKEN"):
        return "Bearer <redacted>"
    if os.environ.get("HALO_BASIC_AUTH"):
        return "Basic <redacted>"
    return "<no credentials configured>"


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    p.add_argument("schema", choices=sorted(SCHEMA_TO_FLAT_PATH.keys()))
    p.add_argument("policyName")
    p.add_argument("bodyFile", nargs="?", help="Path to JSON body. Required for create/update.")
    p.add_argument("--mode", choices=["create", "update", "reset", "get", "delete"], default="create")
    p.add_argument("--dry-run", action="store_true",
                   help="Print the request without sending it.")
    args = p.parse_args()

    base = base_url()
    routing = detect_routing(base)
    print(f"[apply_policy] routing={routing} schema={args.schema} policy={args.policyName} mode={args.mode}", file=sys.stderr)

    url = policy_url(base, routing, args.schema, args.policyName)

    # Determine method + body + final URL based on mode
    if args.mode == "get":
        method, body, final_url = "GET", None, url
    elif args.mode == "delete":
        method, body, final_url = "DELETE", None, url
    elif args.mode == "reset":
        method, body, final_url = "PUT", None, url + "/reset"
    else:
        if not args.bodyFile:
            sys.exit("bodyFile is required for create/update.")
        try:
            body = json.loads(Path(args.bodyFile).read_text())
        except (ValueError, OSError) as e:
            sys.exit(f"body file {args.bodyFile!r} is not valid JSON: {e}")
        method, final_url = ("POST" if args.mode == "create" else "PUT"), url

    if args.dry_run:
        print(f"[dry-run] {method} {final_url}", file=sys.stderr)
        print(f"[dry-run] Authorization: {_redacted_auth_for_display()}", file=sys.stderr)
        if body is not None:
            print("[dry-run] body:", file=sys.stderr)
            print(json.dumps(body, indent=2))
        return

    if method == "GET":
        status, payload = http("GET", final_url)
        print(json.dumps(payload, indent=2))
        return

    if method == "DELETE":
        status, _ = http("DELETE", final_url, expect_json=False)
        print(f"DELETE {final_url} -> {status}", file=sys.stderr)
        return

    status, payload = http(method, final_url, body=body)
    print(f"{method} {final_url} -> {status}", file=sys.stderr)
    if payload:
        print(json.dumps(payload, indent=2))


if __name__ == "__main__":
    main()
