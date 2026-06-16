"""
Bulk-create Halo storage monitors from a CSV.

CSV format (header row required):
    provider,resourceId,policyName,rootId
    sharepoint,b!abc123...,strict-finance,site-id-here
    onedrive,user-graph-object-id,balanced,
    outlook,user-graph-object-id,strict-finance,tenant-id-here

provider     one of: sharepoint, onedrive, outlook
resourceId   for sharepoint -> driveId, for onedrive/outlook -> Graph user object id
policyName   the engine policy to bind (must already exist; see apply_policy.py)
rootId       sharepoint -> siteId, outlook -> tenantId, onedrive -> usually empty

The script groups rows by (provider, rootId) and POSTs each group to the
provider's bulk monitors endpoint. Errors are reported per-group; one failed
group does not stop the others.

Env vars:
    HALO_BASE_URL, HALO_TOKEN (or HALO_BASIC_AUTH)

Dependencies:
    requests   pip install requests
"""

import argparse
import base64
import csv
import ipaddress
import json
import os
import re
import socket
import sys
from collections import defaultdict
from urllib.parse import urlsplit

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


PROVIDER_ROUTE = {
    "sharepoint": "api/sharepoint/v1.0/monitors",
    "onedrive":   "api/onedrive/v1.0/monitors",
    # The Outlook controller uses a capital O in its route attribute.
    "outlook":    "api/Outlook/v1.0/monitors",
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
    sys.exit("Error: set HALO_TOKEN or HALO_BASIC_AUTH.")


def base_url():
    url = os.environ.get("HALO_BASE_URL")
    if not url:
        sys.exit("Error: set HALO_BASE_URL.")
    url = url.rstrip("/")
    _assert_safe_url(url)
    return url


def post(url, body):
    _assert_safe_url(url)
    headers = dict(auth_header())
    headers["Content-Type"] = "application/json"
    allow_redirects = os.environ.get("HALO_ALLOW_REDIRECTS", "").strip() == "1"
    try:
        resp = _session.post(
            url, headers=headers, json=body, timeout=HTTP_TIMEOUT,
            allow_redirects=allow_redirects,
        )
    except requests.RequestException as e:
        return 0, f"network error: {e}"
    payload = None
    if resp.content:
        try:
            payload = resp.json()
        except ValueError:
            payload = resp.text
    return resp.status_code, payload


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    p.add_argument("csvFile", help="Path to monitors CSV")
    p.add_argument("--dry-run", action="store_true", help="Print bodies without sending")
    args = p.parse_args()

    groups = defaultdict(list)
    with open(args.csvFile, newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            provider = row["provider"].strip().lower()
            if provider not in PROVIDER_ROUTE:
                sys.exit(f"Unknown provider: {provider!r} on row {reader.line_num}")
            key = (provider, row.get("rootId", "").strip() or None)
            groups[key].append({
                "resourceId": row["resourceId"].strip(),
                "policyName": (row.get("policyName", "").strip() or "default"),
            })

    base = base_url()
    fail = 0
    for (provider, root_id), monitors in groups.items():
        url = f"{base}/{PROVIDER_ROUTE[provider]}"
        body = {"monitors": monitors}
        if root_id:
            body["rootId"] = root_id
        print(f"\n[{provider}] {len(monitors)} monitor(s) -> {url}", file=sys.stderr)
        if args.dry_run:
            print(json.dumps(body, indent=2))
            continue
        status, payload = post(url, body)
        if 200 <= status < 300:
            print(f"  ok ({status})", file=sys.stderr)
        else:
            fail += 1
            print(f"  FAILED ({status}): {payload}", file=sys.stderr)

    if fail:
        sys.exit(f"\n{fail} group(s) failed.")


if __name__ == "__main__":
    main()
