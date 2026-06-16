"""
Submit one file to Halo's synchronous CDR API and save the rebuilt result.

Usage:
    python sync_rebuild.py <input_file> <output_zip> [--policy default]

Env:
    HALO_BASE_URL   e.g. https://halo.customer.example.com
    HALO_TOKEN      Bearer token

The response from /api/v3/cdr-file is a zip containing the rebuilt file plus
the analysis report. Treat 201 (full success) and 206 (partial success) as
success — the analysis report explains any deviations.
"""

import argparse
import os
import sys
import time
import uuid
from pathlib import Path

import requests  # pip install requests

# SSRF guard, redirect re-validation, Retry-After / size caps, and verdict
# handling live in _halo_safety (mirrors the canonical halo-protect wrapper).
from _halo_safety import (
    EXIT_PARTIAL, assert_safe_url, allow_redirects, cap_retry_after,
    check_output_size, classify_verdict, make_session, sanitise,
)

_session = make_session()


def base_url() -> str:
    url = os.environ.get("HALO_BASE_URL")
    if not url:
        sys.exit("Set HALO_BASE_URL.")
    url = url.rstrip("/")
    assert_safe_url(url)
    return url


def token() -> str:
    t = os.environ.get("HALO_TOKEN")
    if not t:
        sys.exit("Set HALO_TOKEN.")
    return t


def rebuild(input_path: Path, policy: str, session_id: str) -> requests.Response:
    """POST the file to /api/v3/cdr-file. Returns response on 201/206, else raises."""
    # The shared session re-validates the SSRF allow-list on every request and
    # every redirect hop, so following redirects (HALO_ALLOW_REDIRECTS=1) can't
    # be used to bounce the bearer token to an internal address.
    last_exc: Exception | None = None
    for attempt in range(3):
        try:
            with input_path.open("rb") as fh:
                r = _session.post(
                    f"{base_url()}/api/v3/cdr-file",
                    params={"policyName": policy, "format": "XML"},
                    headers={
                        "Authorization": f"Bearer {token()}",
                        "x-session-id": session_id,
                        "x-source-product": "halo-skill-template",
                    },
                    files={"file": (input_path.name, fh, "application/octet-stream")},
                    timeout=120,
                    allow_redirects=allow_redirects(),
                )
        except requests.RequestException as e:
            last_exc = e
            time.sleep(2 ** attempt)
            continue

        if r.status_code in (201, 206):
            return r
        if r.status_code == 429:
            time.sleep(cap_retry_after(r.headers.get("Retry-After"), 2 ** attempt))
            continue
        if 500 <= r.status_code < 600:
            time.sleep(2 ** attempt)
            continue
        # 400 / 401 / 403 / 404 / 415 — don't retry
        sys.exit(
            f"Halo returned {r.status_code} (processing-id="
            f"{sanitise(r.headers.get('x-processing-id'), 128)}): {sanitise(r.text, 500)}"
        )

    if last_exc:
        raise last_exc
    sys.exit("Halo failed after 3 attempts.")


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    p.add_argument("input")
    p.add_argument("output")
    p.add_argument("--policy", default="default")
    p.add_argument("--accept-partial", action="store_true",
                   help="Treat a 206 partial rebuild as success (exit 0). "
                        "Default: exit 3 so automation can tell it apart.")
    args = p.parse_args()

    inp = Path(args.input)
    if not inp.is_file():
        sys.exit(f"No such file: {inp}")
    out = Path(args.output)

    sid = str(uuid.uuid4())
    print(f"[sync_rebuild] session={sid} policy={args.policy} file={inp.name}", file=sys.stderr)
    r = rebuild(inp, args.policy, sid)

    verdict = classify_verdict(r.status_code, r.headers.get("x-processing-status"))
    print(
        f"  -> {r.status_code} processing-status={sanitise(r.headers.get('x-processing-status'), 64)} "
        f"file-type={sanitise(r.headers.get('x-filetype'), 64)} "
        f"file-id={sanitise(r.headers.get('x-file-id'), 64)}",
        file=sys.stderr,
    )

    if verdict == "failed":
        # NOT a clean rebuild — don't present the bytes as cleaned output.
        sys.exit(f"  Halo verdict is {r.headers.get('x-processing-status')!r}: "
                 f"file was NOT rebuilt; refusing to write output as clean.")

    check_output_size(len(r.content), "rebuilt file")
    out.write_bytes(r.content)
    print(f"  saved {len(r.content):,} bytes to {out}", file=sys.stderr)

    if verdict == "partial":
        msg = "  NOTE: partial rebuild (206) — check the analysis report inside the zip."
        print(msg, file=sys.stderr)
        if not args.accept_partial:
            sys.exit(EXIT_PARTIAL)


if __name__ == "__main__":
    main()
