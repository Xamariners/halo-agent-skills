# ICAP profiles

ICAP profiles control how Halo's ICAP server handles inbound files keyed by MIME type. An ICAP profile binds:

- A reference to an engine policy (the `contentManagementPolicy` field — Halo applies that policy when a file is processed)
- A default action for unlisted MIME types (`processingRulesDefault`)
- Per-MIME-type processing rules (`processingRules`)

Schema name for ICAP profiles is **`icapv1`**.

## Routes

**Schema-prefixed:**

| Method | Path |
|---|---|
| `GET` | `/api/v1/schemas/icapv1/policies` |
| `GET/POST/PUT/DELETE` | `/api/v1/schemas/icapv1/policies/{profileName}` |
| `PUT` | `/api/v1/schemas/icapv1/policies/{profileName}/reset` |

**Flat (api.docs.glasswall.com/profile-v1):**

| Method | Path |
|---|---|
| `GET` | `/api/v1/profiles` |
| `GET/POST/PUT/DELETE` | `/api/v1/profiles/{profileName}` |
| `PUT` | `/api/v1/profiles/{profileName}/reset` |

`profileName` and `policyName` refer to the same path slot — Halo's ICAP docs call them "profiles" but the underlying policy management API uses "policies". Same thing.

## Body shape

```json
{
  "status": "enabled",
  "policySettings": {
    "contentManagementPolicy": null,
    "processingRulesDefault": "bypass",
    "processingRules": {
      "application/pdf": "process",
      "application/msword": "process",
      "image/png": "process",
      "text/plain": "bypass"
    }
  }
}
```

Halo serialises this body in camelCase (`status`, `policySettings`). Request binding is case-insensitive so a PascalCase body will be accepted, but responses always come back camelCase, so match the canonical shape above.

### `contentManagementPolicy`

**Always `null`** in the body. This field is read-only and resolved by Halo at runtime — it points to the engine policy this ICAP profile uses. To change which engine policy an ICAP profile uses, you configure that elsewhere (Halo portal or deployment config); it is not settable through this endpoint.

### `processingRulesDefault`

What Halo does for any MIME type **not** listed in `processingRules`. One of:

- `"block"` — reject the request, return ICAP 403
- `"bypass"` — pass through unmodified (default; safe baseline)
- `"process"` — run CDR

`"bypass"` is the recommended default — it means Halo only acts on MIME types you explicitly opt-in.

### `processingRules`

Map from MIME type → switch. Two switch shapes exist:

**Standard switch** — accepts `"block"`, `"process"`, `"bypass"` (default `"process"`):
- `application/msword`, `application/vnd.openxmlformats-officedocument.wordprocessingml.document`
- `application/vnd.ms-excel`, `application/vnd.openxmlformats-officedocument.spreadsheetml.sheet`
- `application/vnd.ms-powerpoint`, `application/vnd.openxmlformats-officedocument.presentationml.presentation`
- `application/pdf`
- `image/jpeg`, `image/png`, `image/gif`, `image/tiff`, `image/bmp`, `image/svg+xml`, `image/webp`
- `application/x-emf`, `application/x-wmf`
- `audio/wav`, `audio/mpeg`, `audio/mp4`
- `application/x-bzip2`, `application/gzip`, `application/x-rar-compressed`, `application/x-tar`, `application/x-xz`, `application/zip`, `application/x-7z-compressed`

**Bypass-only switch** — accepts only `"block"` or `"bypass"` (no `"process"` — Halo's CDR pipeline does not touch these):
- `text/plain`, `text/html`, `text/css`, `text/javascript`
- `application/json`, `application/xml`
- `application/octet-stream`, `application/x-msdownload`

Setting `"process"` on a bypass-only MIME type is a 400.

## Common ICAP profile patterns

**Office-only sanitisation** — process Office formats, bypass everything else:

```json
{
  "processingRulesDefault": "bypass",
  "processingRules": {
    "application/msword": "process",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": "process",
    "application/vnd.ms-excel": "process",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": "process",
    "application/vnd.ms-powerpoint": "process",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation": "process",
    "application/pdf": "process"
  }
}
```

**Block executables, process Office, bypass plaintext** — typical web-proxy ICAP setup:

```json
{
  "processingRulesDefault": "process",
  "processingRules": {
    "application/x-msdownload": "block",
    "application/octet-stream": "block",
    "text/plain": "bypass",
    "text/html": "bypass",
    "text/css": "bypass",
    "text/javascript": "bypass"
  }
}
```

See `examples/icap-profile-default.json` for a fuller example.

## Errors

Same as engine policies (400 schema, 403 default-mutation, 404 not found, 409 locked).

The most common 400 cause is using `"process"` on a bypass-only MIME type. Read the response body — Halo names the offending property.
