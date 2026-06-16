# Synchronous CDR API (v3)

The default API for new integrations. One request, one response — Halo rebuilds the file inline and returns it. Use for files up to a few MB; for larger or higher-volume workloads, switch to async (`references/async-cdr-api.md`).

Base path: `{HALO_BASE_URL}/api/v3`

## Endpoints

| Method | Path | Input | Output |
|---|---|---|---|
| `POST` | `/api/v3/cdr-file` | multipart file | rebuilt binary (zip) |
| `POST` | `/api/v3/cdr` | JSON with base64 file | JSON with base64 rebuilt zip |
| `POST` | `/api/v3/export-file` | multipart file | zip with SISL/XML export |
| `POST` | `/api/v3/export` | JSON base64 | JSON base64 zip |
| `POST` | `/api/v3/import-file` | multipart SISL/XML zip | rebuilt binary |
| `POST` | `/api/v3/import` | JSON base64 zip | JSON base64 binary |

For day-to-day "clean this file" use cases you only need `/cdr-file` or `/cdr`. Export/import are advanced (round-tripping into Halo's intermediate representation).

## `/api/v3/cdr-file` — multipart rebuild

**Request:**

```http
POST /api/v3/cdr-file?policyName=default&format=XML HTTP/1.1
Authorization: Bearer <token>
x-session-id: 8f3c0a82-...
x-source-product: my-app
Content-Type: multipart/form-data; boundary=...

--...
Content-Disposition: form-data; name="file"; filename="invoice.docx"
Content-Type: application/octet-stream

<bytes>
--...--
```

**Form fields:**
- `file` (required) — the file to rebuild
- `ContentManagementPolicy` (optional, string) — inline JSON policy. Mutually exclusive with `policyName` query param. Prefer `policyName`.

**Query parameters:**
- `policyName` (string) — name of an engine policy on this Halo. If omitted, Halo uses the deployment's effective default.
- `format` (string) — `XML` (default) or `JSON`. Controls the report format inside the returned zip.
- `response-content` (string) — comma-separated negations to slim the response. `noAnalysisReport` skips the analysis report; `noRebuiltFile` skips the rebuilt file. Useful when you only want one or the other.
- `return-executable-file` (bool, default `false`) — allow rebuilt content where the file type is an executable. Almost never set to `true`.
- `pdf-conform` (bool, optional) — apply the PDF Conform pass.

**Headers:**
- `x-session-id` (recommended) — your correlation ID. Halo logs it; you should too. Generate a UUID if you don't have a natural ID.
- `x-transaction-id` (optional) — alternative correlation ID for systems that distinguish transaction from session.
- `x-source-product` (optional) — name your app for Halo's logs. Defaults to a generic value.
- `x-applied-policy` (optional) — passthrough header recorded for audit; doesn't change processing.
- `password` (optional, header) — password for protected archive inputs.

**Response — 201 Created:**

```http
HTTP/1.1 201 Created
Content-Type: application/octet-stream
x-processing-status: rebuilt
x-filetype: docx
x-file-id: 3b1f...
x-processing-id: 9a4c...
x-applied-policy: default
x-file-size: 143216

<rebuilt zip bytes>
```

Header names: Halo emits these with the `X-` prefix. The file-type header is `X-Filetype` (no hyphen between File and type). HTTP header names are case-insensitive — match on lowercase. Legacy deployments may drop the `X-` prefix on `processing-status` / `processing-id`; robust code falls back to the no-prefix spellings.

The zip body contains the rebuilt file plus the analysis report (XML or JSON per `format`).

**Response — 206 Partial Content:** Halo could rebuild some but not all content. The zip still contains what was rebuilt, and the analysis report explains why parts were dropped. **Do not treat as failure unless the user has explicitly asked for strict mode.**

**Response — 4xx/5xx:** see `error-handling.md`.

## `/api/v3/cdr` — base64 rebuild

Same semantics as `/cdr-file` but JSON-in / JSON-out. Use when multipart is awkward (e.g. webhook gateways that strip multipart, or when you're already in a JSON-only pipeline).

**Request:**

```http
POST /api/v3/cdr?policyName=default HTTP/1.1
Authorization: Bearer <token>
x-session-id: 8f3c...
Content-Type: application/json

{
  "base64": "JVBERi0xLjQKJ...",
  "fileName": "invoice.pdf",
  "password": "optional-archive-password",
  "contentManagementPolicyDetail": null
}
```

Halo accepts either lowercase or Title-cased request keys (case-insensitive model binding), but the canonical shape is lowercase as shown — match it for consistency with the response.

`contentManagementPolicyDetail` is an optional inline policy body (same shape as in the policy management API). Setting `policyName` in the query string is the supported pattern; inline policy is for advanced use.

**Response — 201:**

```json
{
  "errorReason": null,
  "processingId": "9a4c...",
  "processingStatus": "rebuilt",
  "fileType": "pdf",
  "fileId": "3b1f...",
  "analysisReport": {
    "content": "<base64 XML>",
    "contentType": "application/xml",
    "contentEncoding": "base64"
  },
  "rebuiltFile": {
    "content": "<base64 bytes>",
    "contentType": "application/octet-stream",
    "contentEncoding": "base64"
  }
}
```

`analysisReport` and `rebuiltFile` are nested objects with `content` (base64 string), `contentType`, and `contentEncoding`. Either field is `null` when its corresponding `response-content` suppression is set.

## Picking sync v3 over sync v2

V2 endpoints (`/api/Analyse/file`, `/api/Rebuild/file`, `/api/Composite/file`, `/api/FileTypeDetection/file`) still work but are legacy. They lack the v3 enhancements:

- v2 returns 200 for partial success; v3 distinguishes 201 (full) from 206 (partial)
- v3 has unified header semantics (`x-filetype`, `x-processing-id`)
- v3 has the `response-content` slimming option

Use v3 unless there's existing v2 code that isn't ready to migrate.

## Errors

See `error-handling.md`. The most common in sync code:

- 400 — bad multipart, missing `file` field, or an inline policy body that fails schema validation
- 401 — token issue
- 415 — wrong Content-Type on the request
- 429 — rate limit; back off
- 500 with `errorCode` — Halo server-side error; the response includes a Glasswall error code

## Limits

- Default request size limit varies by deployment; sync endpoints commonly cap at ~100 MB. For larger files, use async.
- Import endpoints have a higher cap (3 GB observed in code).
- Concurrency: deployments are typically sized for tens to low-hundreds of concurrent rebuilds. If you need more, async with a queue is the right model.
