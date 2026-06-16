"""
Submit a file to Halo's async CDR API, then poll until the rebuilt result is
ready. Handles 204 (still processing), 200 (done), 206 (done with issues),
410 (expired), and back-off.

Usage:
    python async_rebuild.py <input_file> <output_zip> [--policy default] [--max-wait 300]

Env:
    HALO_BASE_URL, HALO_TOKEN
"""

import argparse
import os
import sys
import time
import uuid
from pathlib import Path
from urllib.parse import quote

import requests  # pip install requests

# SSRF guard, redirect re-validation, Retry-After / size caps, and verdict
# handling live in _halo_safety (mirrors the canonical halo-protect wrapper).
from _halo_safety import (
    EXIT_PARTIAL, assert_safe_url, allow_redirects, cap_retry_after,
    check_output_size, classify_verdict, make_session, sanitise,
)

POLL_DELAYS = [0.25, 0.5, 1.0, 2.0, 4.0, 5.0]

_session = make_session()


def base_url() -> str:
    url = os.environ.get("HALO_BASE_URL")
    if not url:
        sys.exit("Set HALO_BASE_URL.")
    url = url.rstrip("/")
    assert_safe_url(url)
    return url


def auth_header() -> dict:
    t = os.environ.get("HALO_TOKEN")
    if not t:
        sys.exit("Set HALO_TOKEN.")
    return {"Authorization": f"Bearer {t}"}


def submit(input_path: Path, policy: str, session_id: str) -> str:
    """POST /api/v1/cdr-file-async, return transactionId."""
    with input_path.open("rb") as fh:
        r = _session.post(
            f"{base_url()}/api/v1/cdr-file-async",
            params={"policyName": policy, "format": "XML"},
            headers={
                **auth_header(),
                "x-session-id": session_id,
                "x-source-product": "halo-skill-template",
            },
            files={"file": (input_path.name, fh, "application/octet-stream")},
            timeout=120,
            allow_redirects=allow_redirects(),
        )
    if r.status_code != 202:
        sys.exit(f"submit failed: {r.status_code} {sanitise(r.text, 500)}")
    return r.json()["transactionId"]


def poll(transaction_id: str, max_wait_s: float) -> requests.Response:
    """GET /api/v1/cdr-file-async/{id} until done or timeout."""
    url = f"{base_url()}/api/v1/cdr-file-async/{quote(transaction_id, safe='')}"
    headers = auth_header()
    deadline = time.monotonic() + max_wait_s
    i = 0
    while True:
        r = _session.get(url, headers=headers, timeout=30, allow_redirects=allow_redirects())
        if r.status_code in (200, 206):
            return r
        if r.status_code == 204:
            if time.monotonic() >= deadline:
                sys.exit(f"timed out waiting for transaction {transaction_id}")
            time.sleep(POLL_DELAYS[min(i, len(POLL_DELAYS) - 1)])
            i += 1
            continue
        if r.status_code == 410:
            sys.exit(f"transaction {transaction_id} expired before retrieval")
        if r.status_code == 404:
            sys.exit(f"transaction {transaction_id} not found")
        if r.status_code == 429:
            if time.monotonic() >= deadline:
                sys.exit(f"timed out waiting for transaction {transaction_id}")
            time.sleep(cap_retry_after(r.headers.get("Retry-After"), 2))
            continue
        if 500 <= r.status_code < 600:
            if time.monotonic() >= deadline:
                sys.exit(f"timed out waiting for transaction {transaction_id}")
            time.sleep(2)
            continue
        sys.exit(f"unexpected poll status {r.status_code}: {sanitise(r.text, 500)}")


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    p.add_argument("input")
    p.add_argument("output")
    p.add_argument("--policy", default="default")
    p.add_argument("--max-wait", type=float, default=300.0)
    p.add_argument("--accept-partial", action="store_true",
                   help="Treat a 206 partial rebuild as success (exit 0). "
                        "Default: exit 3 so automation can tell it apart.")
    args = p.parse_args()

    inp = Path(args.input)
    if not inp.is_file():
        sys.exit(f"No such file: {inp}")
    out = Path(args.output)

    sid = str(uuid.uuid4())
    print(f"[async_rebuild] session={sid} policy={args.policy} file={inp.name}", file=sys.stderr)

    tx = submit(inp, args.policy, sid)
    print(f"  submitted, transactionId={sanitise(tx, 128)}", file=sys.stderr)

    r = poll(tx, args.max_wait)
    verdict = classify_verdict(r.status_code, r.headers.get("x-processing-status"))
    print(
        f"  -> {r.status_code} processing-status={sanitise(r.headers.get('x-processing-status'), 64)} "
        f"file-type={sanitise(r.headers.get('x-filetype'), 64)}",
        file=sys.stderr,
    )

    if verdict == "failed":
        sys.exit(f"  Halo verdict is {r.headers.get('x-processing-status')!r}: "
                 f"file was NOT rebuilt; refusing to write output as clean.")

    check_output_size(len(r.content), "rebuilt file")
    out.write_bytes(r.content)
    print(f"  saved {len(r.content):,} bytes to {out}", file=sys.stderr)

    if verdict == "partial":
        print("  NOTE: partial rebuild (206) — check the analysis report.", file=sys.stderr)
        if not args.accept_partial:
            sys.exit(EXIT_PARTIAL)


if __name__ == "__main__":
    main()
