# Engine policies (sync/async CDR)

Engine policies control how Halo's CDR pipeline treats content during file rebuilds. They're the policies referenced by:

- The synchronous CDR API (`POST /api/v3/cdr-file`, `POST /api/v3/cdr`)
- The asynchronous CDR API (`POST /api/v1/cdr-file-async`, `POST /api/v1/cdr-async`)
- Storage monitors (each monitor binds one engine policy)

The schema name for engine policies is **`syncapiv1`**.

## Policy naming

Halo enforces a strict naming rule on policies: **letters and numbers only — no hyphens, underscores, spaces, or punctuation.** Sending a name like `finance-strict` returns:

```
HTTP 400
["Policy name should only contain letters and numbers"]
```

Pick alphanumeric names — e.g. `financeStrict`, `balanced2025`, `noMacrosV2`. The same rule applies to all schemas (engine, ICAP, XML validation).

**Halo also lowercases the stored name.** Send `financeStrict`, Halo returns `financestrict` on the create response and every subsequent GET. Case doesn't matter on path lookup either — `GET /api/v1/policies/financeStrict` and `GET /api/v1/policies/financestrict` both work. Pick names that read fine in lowercase; mixed-case names get folded.

## Routes

Halo exposes the policy management API. Two route conventions exist depending on deployment:

**Schema-prefixed:**

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/v1/schemas` | List all schemas (`syncapiv1`, `icapv1`, `xmlvalidationv1`, …) |
| `GET` | `/api/v1/schemas/syncapiv1/policies` | List engine policies |
| `GET` | `/api/v1/schemas/syncapiv1/policies/{policyName}` | Read one policy |
| `POST` | `/api/v1/schemas/syncapiv1/policies/{policyName}` | Create |
| `PUT` | `/api/v1/schemas/syncapiv1/policies/{policyName}` | Update |
| `DELETE` | `/api/v1/schemas/syncapiv1/policies/{policyName}` | Delete |
| `PUT` | `/api/v1/schemas/syncapiv1/policies/{policyName}/reset` | Reset to schema defaults |
| `GET` | `/api/v1/schemas/syncapiv1/policy-spec` | Fetch the JSON Schema spec |
| `POST` | `/api/v1/schemas/syncapiv1/policies/{policyName}/lock` | Lock |
| `DELETE` | `/api/v1/schemas/syncapiv1/policies/{policyName}/unlock/{lockId}` | Unlock |

**Flat (public Redoc docs at api.docs.glasswall.com/policy):**

| Method | Path |
|---|---|
| `GET` | `/api/v1/policies` |
| `GET/POST/PUT/DELETE` | `/api/v1/policies/{policyName}` |
| `PUT` | `/api/v1/policies/{policyName}/reset` |

If `GET /api/v1/schemas` returns 200 with a list, use schema-prefixed paths. If it 404s, use flat paths. The `apply_policy` helper in `scripts/` (Python, bash, Node, and .NET variants) auto-detects.

## Request body — `WritePolicyBody`

```json
{
  "status": "enabled",
  "policySettings": {
    "contentManagementFlags": {
      "pdfContentManagement":   { ... },
      "wordContentManagement":  { ... },
      "excelContentManagement": { ... },
      "powerPointContentManagement": { ... },
      "archiveConfig": { ... },
      "svgConfig":     { ... },
      "webpConfig":    { ... },
      "tiffConfig":    { ... }
    },
    "pdfSettings": { ... }
  }
}
```

Halo serialises everything in this shape as camelCase — keys, leaf flag names, and string values for `status` (`"enabled"` / `"disabled"`). Request binding is case-insensitive so a body using PascalCase will be accepted, but the response will come back lowercase regardless, so match the canonical shape above.

- `status` — `"enabled"` or `"disabled"`. Disabled policies can't be selected by CDR requests.
- `policySettings` — the actual policy. Must conform to the `syncapiv1` JSON Schema. **All eight `contentManagementFlags` sections are required**. All required fields within each section must be present. See `content-management-flags.md` for the full per-format flag list.
- `schemaReferences` — optional, omit unless the user is explicitly chaining policies.
- `pdfSettings` — optional sibling of `contentManagementFlags`, used by the PDF Conform feature. Halo's `default` policy carries it with three fields: `irregularPdfProcessing` (`"none"` by default), `headerLabel` (an opaque deployment-issued string used to stamp processed PDFs), `addCautiousOnlyHeaderLabel` (boolean — apply the header only to cautiously rebuilt files). Omit the whole section unless the user is tuning Conform behaviour.

## Switch values

Every leaf flag in `contentManagementFlags` is a content-management switch with three valid values:

| Value | Numeric | Meaning |
|---|---|---|
| `"allow"` | `0` | Pass through unchanged |
| `"sanitise"` | `1` (default) | Remove the risky bits, keep the document |
| `"disallow"` | `2` | Reject any file containing this content type |

Use the string form. Don't mix strings and numerics in one body.

## Quick recipes

**Block all macros and embedded files** (a common "strict" ask):

In `wordContentManagement`, `excelContentManagement`, `powerPointContentManagement`:
```json
{ "macros": "disallow", "embeddedFiles": "disallow" }
```

**Strip metadata from PDFs** (privacy-leaning policy):

In `pdfContentManagement`:
```json
{ "metadata": "sanitise" }
```

**Block JavaScript in PDFs** (typical):
```json
{ "javascript": "disallow" }
```

See `examples/engine-policy-strict.json` and `examples/engine-policy-balanced.json` for full bodies.

## Response

`POST` returns 201 with a write summary (no `policySettings` echo — just identity, version, and the resolved location):

```json
{
  "schemaName": "syncapiv1",
  "policyName": "qateststrict",
  "policyIdentity": "11111111-2222-3333-4444-555555555555",
  "policyVersion": 1,
  "isDefaultPolicy": false,
  "policyLocation": "api/v1/schemas/syncapiv1/policies/qateststrict",
  "locks": {},
  "status": "enabled"
}
```

`PUT` returns 200 with the same shape. To inspect the saved flags, do a follow-up `GET` — that returns the full policy including `policySettings`.

`GET /api/v1/schemas/syncapiv1/policies` returns a `PolicySummary[]`:

```json
[
  { "policyName": "default", "isDefaultPolicy": true,  "locks": {} },
  { "policyName": "strict",  "isDefaultPolicy": false, "locks": {} }
]
```

## Errors

| Code | Cause |
|---|---|
| 400 | Body fails JSON Schema validation. Response includes which property failed. |
| 403 | Authenticated but principal lacks the policy-write role. Re-issue token with `PolicyAdmin` (or whatever the deployment names it). |
| 404 | Schema or policy not found. Check `GET /api/v1/schemas` first. |
| 409 | Policy is locked. Unlock first via `DELETE .../unlock/{lockId}`. |

## Locks

Policies can be locked to prevent accidental edits. A lock has a locker ID, reason, and lock ID. `POST .../{policyName}/lock` body:

```json
{ "locker": "alice@example.com", "reason": "Compliance freeze 2026-Q2" }
```

Always confirm with the user before unlocking — there's usually a process reason a lock exists.
