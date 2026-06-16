"""
Validate an XML document against an XSD schema using a Halo XML policy.

Usage:
    python validate_xml.py <xml_file> <xsd_file> [--policy default]

Env:
    HALO_BASE_URL, HALO_TOKEN

Exit code:
    0 = valid
    1 = invalid (errors printed to stdout as JSON)
    other = transport / auth error
"""

import argparse
import json
import os
import sys
import uuid
from pathlib import Path

import requests  # pip install requests

# SSRF guard + redirect re-validation + output sanitisation live in
# _halo_safety (mirrors the canonical halo-protect wrapper).
from _halo_safety import allow_redirects, assert_safe_url, make_session, sanitise

_session = make_session()


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    p.add_argument("xml")
    p.add_argument("xsd")
    p.add_argument("--policy", default="default")
    args = p.parse_args()

    base = os.environ.get("HALO_BASE_URL", "").rstrip("/") or sys.exit("Set HALO_BASE_URL.")
    assert_safe_url(base)
    token = os.environ.get("HALO_TOKEN") or sys.exit("Set HALO_TOKEN.")

    xml_bytes = Path(args.xml).read_bytes()
    xsd_bytes = Path(args.xsd).read_bytes()

    r = _session.post(
        f"{base}/api/v1/validate-xml",
        params={"policyName": args.policy},
        headers={
            "Authorization": f"Bearer {token}",
            "x-session-id": str(uuid.uuid4()),
        },
        files={
            "file":   (Path(args.xml).name, xml_bytes, "application/xml"),
            "schema": (Path(args.xsd).name, xsd_bytes, "application/xml"),
        },
        timeout=30,
        allow_redirects=allow_redirects(),
    )

    if r.status_code == 200:
        print(json.dumps({"valid": True}))
        return
    if r.status_code == 400:
        try:
            body = r.json()
            errors = body.get("errors", [])
            code = body.get("code")
        except ValueError:
            errors = [sanitise(r.text)]
            code = None
        print(json.dumps({"valid": False, "errors": errors, "code": code}, indent=2))
        sys.exit(1)
    sys.exit(f"validate-xml failed: {r.status_code} {sanitise(r.text, 500)}")


if __name__ == "__main__":
    main()
