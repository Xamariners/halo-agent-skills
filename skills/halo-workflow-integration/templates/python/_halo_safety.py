"""Shared HTTP-safety helpers for the Halo Python integration templates.

These mirror the hardening in the canonical `halo-protect` wrapper so the
copy-paste templates are not a soft underbelly:

  * SSRF allow-list (cloud IMDS + Azure Wireserver ALWAYS blocked; RFC1918 /
    loopback / link-local blocked by default), re-validated on *every* request
    and every redirect hop — closing DNS-rebinding and open-redirect bypasses.
  * HTTPS enforced by default. Opt-outs via env (see below).
  * Server-controlled `Retry-After` is capped; response bodies are size-capped.
  * Anything echoed from the server is stripped of control/ANSI chars (CWE-117).

Opt-outs (set in the environment):
    HALO_ALLOW_HTTP=1               permit http:// (dev / TLS-terminating proxy)
    HALO_ALLOW_PRIVATE_NETWORKS=1   permit RFC1918/loopback (on-prem Halo)
    HALO_ALLOW_REDIRECTS=1          follow 30x redirects (re-validated each hop)
    HALO_MAX_RETRY_AFTER            cap (seconds) on Retry-After (default 60)
    HALO_MAX_OUTPUT_BYTES           cap on response/output size (default 256 MiB)

Prefer importing this alongside a template. If your deployment needs a single
standalone script, inline these functions into it.
"""

import ipaddress
import os
import socket
import sys
from urllib.parse import urlsplit

import requests
import requests.adapters

# Cloud metadata / special-routed endpoints — ALWAYS blocked, no opt-out.
_ALWAYS_BLOCKED = [
    ipaddress.ip_network("169.254.169.254/32"),  # AWS/Azure/GCP IMDS
    ipaddress.ip_network("fd00:ec2::/32"),        # AWS IMDSv2 IPv6
    ipaddress.ip_network("168.63.129.16/32"),     # Azure Wireserver
]
_PRIVATE_NETS = [ipaddress.ip_network(c) for c in (
    "0.0.0.0/8", "127.0.0.0/8", "::1/128",
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "169.254.0.0/16", "100.64.0.0/10",
    "fc00::/7", "fe80::/10",
)]

SUCCESS_STATUSES = frozenset({"rebuilt", "allowed"})
EXIT_PARTIAL = 3


def _env_int(name, default):
    try:
        return max(1, int(os.environ.get(name, "").strip()))
    except (TypeError, ValueError):
        return default


MAX_RETRY_AFTER = _env_int("HALO_MAX_RETRY_AFTER", 60)
MAX_OUTPUT_BYTES = _env_int("HALO_MAX_OUTPUT_BYTES", 256 * 1024 * 1024)


def _canon_addr(addr):
    """Collapse IPv4-mapped IPv6 (::ffff:127.0.0.1) to IPv4 so the deny-lists
    catch it."""
    mapped = getattr(addr, "ipv4_mapped", None)
    return mapped if mapped is not None else addr


def assert_safe_url(url: str) -> None:
    allow_http = os.environ.get("HALO_ALLOW_HTTP", "").strip() == "1"
    allow_private = os.environ.get("HALO_ALLOW_PRIVATE_NETWORKS", "").strip() == "1"
    parts = urlsplit(url)
    if not allow_http and parts.scheme != "https":
        sys.exit(f"URL scheme must be https (set HALO_ALLOW_HTTP=1 to permit http): {url}")
    if parts.scheme not in ("http", "https") or not parts.netloc:
        sys.exit(f"URL scheme must be http or https with a host: {url}")
    try:
        addr = _canon_addr(ipaddress.ip_address(parts.hostname or ""))
    except ValueError:
        return  # hostname; re-checked at connect time by SafeAdapter
    for net in _ALWAYS_BLOCKED:
        if addr in net:
            sys.exit(f"URL resolves to a blocked address (cloud metadata service): {url}")
    if not allow_private:
        for net in _PRIVATE_NETS:
            if addr in net:
                sys.exit("URL resolves to a private/reserved address "
                         f"(set HALO_ALLOW_PRIVATE_NETWORKS=1 for on-prem deployments): {url}")


class SafeAdapter(requests.adapters.HTTPAdapter):
    """Re-validate scheme + resolved IP before every connect, including the
    targets of any auto-followed redirect. Closes DNS-rebinding and redirect
    SSRF bypasses that a one-shot base-URL check misses."""

    def send(self, request, **kwargs):
        assert_safe_url(request.url)
        allow_private = os.environ.get("HALO_ALLOW_PRIVATE_NETWORKS", "").strip() == "1"
        parts = urlsplit(request.url)
        host = parts.hostname or ""
        port = parts.port or (443 if parts.scheme == "https" else 80)
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except socket.gaierror as e:
            raise requests.exceptions.ConnectionError(f"DNS error for {host}: {e}")
        for *_head, sa in infos:
            try:
                addr = _canon_addr(ipaddress.ip_address(sa[0]))
            except ValueError:
                continue
            for net in _ALWAYS_BLOCKED:
                if addr in net:
                    raise requests.exceptions.InvalidURL(
                        f"refusing {host} → {addr}: cloud metadata service (always blocked)")
            if not allow_private:
                for net in _PRIVATE_NETS:
                    if addr in net:
                        raise requests.exceptions.InvalidURL(
                            f"refusing {host} → {addr}: target in private/reserved range "
                            f"(set HALO_ALLOW_PRIVATE_NETWORKS=1 for on-prem deployments)")
        return super().send(request, **kwargs)


def make_session() -> requests.Session:
    s = requests.Session()
    adapter = SafeAdapter()
    s.mount("https://", adapter)
    s.mount("http://", adapter)
    return s


def allow_redirects() -> bool:
    return os.environ.get("HALO_ALLOW_REDIRECTS", "").strip() == "1"


def cap_retry_after(value, fallback=2) -> int:
    try:
        delay = int(value)
    except (TypeError, ValueError):
        delay = fallback
    return max(0, min(delay, MAX_RETRY_AFTER))


def sanitise(text, limit=2000) -> str:
    """Strip control/ANSI chars (except newline/tab) and truncate."""
    if text is None:
        return ""
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    cleaned = "".join(
        ch if ch in ("\n", "\t") or (0x20 <= ord(ch) != 0x7F) else "�"
        for ch in text
    )
    return cleaned if len(cleaned) <= limit else cleaned[:limit] + "… [truncated]"


def check_output_size(nbytes: int, what: str = "response body") -> None:
    if nbytes > MAX_OUTPUT_BYTES:
        sys.exit(f"refusing {what}: {nbytes} bytes exceeds cap {MAX_OUTPUT_BYTES} "
                 f"(set HALO_MAX_OUTPUT_BYTES to override)")


def classify_verdict(status_code: int, processing_status) -> str:
    """Return 'failed' | 'partial' | 'ok' for a CDR response. A 206, or a
    processing-status outside the success set, means the bytes are NOT a clean
    rebuild and must not be presented as one."""
    if processing_status is not None and str(processing_status).lower() not in SUCCESS_STATUSES:
        return "failed"
    if status_code == 206:
        return "partial"
    return "ok"
