# XML validation API

Validate an XML document against a schema using a Halo XML policy. Schema-driven validation plus Halo's policy controls (blocked tags, encoding allow-list, doctype-in-CDATA, …).

Base path: `{HALO_BASE_URL}/api/v1`

## Endpoint

| Method | Path |
|---|---|
| `POST` | `/api/v1/validate-xml` |

## Request

Multipart form-data:

```http
POST /api/v1/validate-xml?policyName=default HTTP/1.1
Authorization: Bearer <token>
x-session-id: 8f3c...
Content-Type: multipart/form-data; boundary=...

--...
Content-Disposition: form-data; name="file"

<the xml document content as text>
--...
Content-Disposition: form-data; name="schema"

<the xsd schema content as text>
--...
Content-Disposition: form-data; name="policy"

<optional inline policy json>
--...--
```

**Form fields:**
- `file` (required, string) — XML content as text
- `schema` (required, string) — XSD schema as text
- `policy` (optional, string) — inline policy JSON. Mutually exclusive with `policyName` query param. Prefer `policyName`.

**Query parameters:**
- `policyName` (string) — name of an XML validation policy (schema `xmlvalidationv1`). If omitted, Halo's default XML policy applies.

**Headers:**
- `x-session-id` — recommended

## Response

**200 OK** — file passed validation. Body is empty (or a small confirmation object, deployment-dependent).

**400 Bad Request** — file failed validation. The validate-xml controller uses the flat-string + top-level-code error shape: `errors` is a list of strings, and the numeric code (when present) is a sibling field. This differs from the CDR endpoints' structured shape; see `error-handling.md` for the full set.

```json
{
  "errors": [
    "Blocked tag /XInclude:include encountered",
    "Encoding 'windows-1252' not in allow-list"
  ],
  "code": 4001
}
```

**429** — rate limited.

## Choosing the right policy

Validation behaviour is governed by the chosen `policyName` — same policy structure as documented in the policy-config skill (`xml-validation-policy.md`):

- `BlockedTags` — XPath-like paths Halo will reject
- `AllowedEncodings` — IANA encoding names
- `AllowEmptyEncoding` — whether `<?xml version="1.0"?>` without `encoding=` is OK
- `AllowDoctypeInCData` — whether `<!DOCTYPE` inside CDATA is permitted
- `EnableWarningHandling` — whether non-fatal warnings appear in the response

Strict deployments typically run a hand-tuned policy; pass-through deployments use Halo's `default`.

## Code shape

The validate-xml call is the simplest of all Halo APIs to integrate:

```python
import os, requests, uuid

BASE = os.environ["HALO_BASE_URL"]
TOKEN = os.environ["HALO_TOKEN"]

def validate_xml(xml_bytes: bytes, xsd_bytes: bytes, policy_name: str = "default") -> dict:
    r = requests.post(
        f"{BASE}/api/v1/validate-xml",
        params={"policyName": policy_name},
        headers={
            "Authorization": f"Bearer {TOKEN}",
            "x-session-id":  str(uuid.uuid4()),
        },
        files={
            "file":   ("doc.xml",   xml_bytes,  "application/xml"),
            "schema": ("schema.xsd", xsd_bytes,  "application/xml"),
        },
        timeout=30,
    )
    if r.status_code == 200:
        return {"valid": True}
    if r.status_code == 400:
        body = r.json()
        return {"valid": False, "errors": body.get("errors", []), "code": body.get("code")}
    r.raise_for_status()
```

Note: `schema` field expects schema **content**, not a filename. If your XSD is on disk, read it first.

## Common gotchas

- Sending the XML as binary (`application/octet-stream`) — works, but `application/xml` is more accurate for the form part's Content-Type
- Encoding mismatch — if your XML declares `encoding="utf-8"` but you've actually written it as utf-16, the validator will reject. Match declaration to actual bytes.
- Forgetting the schema — `schema` is required even for well-formedness checks; pass an empty/permissive XSD if you don't have one. Most deployments expect a real XSD; check with the user.
