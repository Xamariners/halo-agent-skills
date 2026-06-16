# XML validation policies

XML validation policies control Halo's XML validation API. Schema name is **`xmlvalidationv1`**.

XML policies are smaller and simpler than engine/ICAP policies — five flat fields, no nested per-format sections.

## Routes

**Schema-prefixed:**

| Method | Path |
|---|---|
| `GET` | `/api/v1/schemas/xmlvalidationv1/policies` |
| `GET/POST/PUT/DELETE` | `/api/v1/schemas/xmlvalidationv1/policies/{policyName}` |
| `PUT` | `/api/v1/schemas/xmlvalidationv1/policies/{policyName}/reset` |

**Flat (api.docs.glasswall.com/xml-validation-policy-v1):**

| Method | Path |
|---|---|
| `GET` | `/api/v1/xml-policies` |
| `GET/POST/PUT/DELETE` | `/api/v1/xml-policies/{policyName}` |
| `PUT` | `/api/v1/xml-policies/{policyName}/reset` |

## Body shape

```json
{
  "status": "enabled",
  "policySettings": {
    "enableWarningHandling": false,
    "blockedTags": ["/XInclude:include", "/XSL/Transform:stylesheet"],
    "allowedEncodings": ["utf-8", "utf-16", "iso-8859-1"],
    "allowEmptyEncoding": true,
    "allowDoctypeInCData": false
  }
}
```

Halo serialises every key in camelCase. Request binding is case-insensitive so a PascalCase body will be accepted, but responses always come back camelCase, so match the canonical shape above.

All five `policySettings` fields are required.

### `enableWarningHandling` (bool, default `false`)

When `true`, the validator surfaces non-fatal warnings (deprecated constructs, ambiguous encodings) in the response. Customers doing strict compliance review usually turn this on. Most operational deployments leave it off.

### `blockedTags` (string[], default `["/XInclude:include", "/XSL/Transform:stylesheet"]`)

Each entry is an XPath-like path naming a tag to reject. The format is `/{namespace-or-prefix}:{localname}`. Halo's defaults block:

- `/XInclude:include` — XInclude expansion (can fetch external content)
- `/XSL/Transform:stylesheet` — XSL stylesheets (can transform document into anything)

To block additional risky constructs, append paths. Examples:

- `/XSL/Transform:include` — XSL imports
- `/{ds}:Signature` — block signed documents (rare)

To intentionally permit one of the defaults, send a shorter array — but document why with the user before doing so.

### `allowedEncodings` (string[], default `["utf-8", "utf-16", "iso-8859-1"]`)

Whitelist of accepted XML declaration encodings. Files declaring an encoding outside this list are rejected. Add or remove per the user's environment — e.g. add `"windows-1252"` for legacy Windows-origin content, remove `"iso-8859-1"` for utf-only environments.

### `allowEmptyEncoding` (bool, default `true`)

`true` accepts XML declarations with no `encoding=` attribute (Halo treats them as utf-8 per spec). `false` requires the declaration to specify an encoding.

### `allowDoctypeInCData` (bool, default `false`)

`true` permits `<!DOCTYPE` constructs inside CDATA sections. `false` (default) rejects them — DOCTYPE in CDATA is unusual and a common XXE-adjacent attack vector.

## Quick recipes

**Maximum strictness** (compliance-oriented):

```json
{
  "enableWarningHandling": true,
  "blockedTags": [
    "/XInclude:include",
    "/XSL/Transform:stylesheet",
    "/XSL/Transform:include",
    "/XSL/Transform:import"
  ],
  "allowedEncodings": ["utf-8"],
  "allowEmptyEncoding": false,
  "allowDoctypeInCData": false
}
```

**Permissive defaults** (legacy-XML-heavy environment):

```json
{
  "enableWarningHandling": false,
  "blockedTags": ["/XInclude:include", "/XSL/Transform:stylesheet"],
  "allowedEncodings": ["utf-8", "utf-16", "iso-8859-1", "windows-1252"],
  "allowEmptyEncoding": true,
  "allowDoctypeInCData": false
}
```

See `examples/xml-policy-default.json`.

## Using the policy

Once created, the policy is referenced by name on validation calls: `POST /api/v1/validate-xml?policyName={policyName}`. The XML validation API itself is in the workflow-integration skill, not here — this skill only handles policy CRUD.

## Errors

Same status codes as other policies. The most common 400 is putting an invalid encoding string in `allowedEncodings` — Halo expects IANA-registered names, not aliases.
