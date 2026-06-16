# Asynchronous CDR API (v1)

Submit-and-poll model. Same CDR engine as the sync API — the difference is in caller plumbing, not Halo capability. Use when the calling code can't sit on an open HTTP connection during processing (serverless functions with timeout limits, message-driven workers, callers that need to decouple submission from result retrieval). Large files and high throughput tend to push toward async because long connections become impractical, but that's a downstream consequence of those constraints, not a Halo limitation of the sync API.

Base path: `{HALO_BASE_URL}/api/v1`

## Two-step flow

```
1. POST  /api/v1/cdr-file-async   (submit binary)        -> 202 + { transactionId }
                  or
   POST  /api/v1/cdr-async        (submit base64)        -> 202 + { transactionId }

2. GET   /api/v1/cdr-file-async/{transactionId}   (poll) -> 204 still going
                                                        -> 200 done, body = rebuilt binary/zip
                                                        -> 206 done with issues
                                                        -> 410 expired
```

## Step 1 — submit

### `POST /api/v1/cdr-file-async` (multipart)

Same form-data and query-param shape as sync `POST /api/v3/cdr-file`. Fields:

- Form: `file` (required), `ContentManagementPolicy` (optional inline policy)
- Query: `policyName`, `format`, `response-content`, `return-executable-file`, `pdf-conform`

Request headers:

- `x-session-id` (recommended) — your correlation ID. Halo logs it; you should too. Generate a UUID if you don't have a natural ID.
- `x-transaction-id` (optional) — alternative correlation ID for systems that distinguish transaction from session.
- `x-source-product` (optional) — name your app for Halo's logs. Defaults to a generic value.
- `x-applied-policy` (optional) — passthrough header recorded for audit; doesn't change processing. Policy selection is via the `policyName` query parameter.
- `password` (optional) — password for protected archive inputs.

**Response — 202 Accepted:**

```json
{ "transactionId": "9f3c0a82-..." }
```

Save the `transactionId`. That's your handle for polling.

### `POST /api/v1/cdr-async` (base64)

```http
POST /api/v1/cdr-async?policyName=default HTTP/1.1
Authorization: Bearer <token>
x-session-id: ...
Content-Type: application/json

{
  "base64": "JVBERi0...",
  "fileName": "invoice.pdf",
  "contentManagementPolicyDetail": null
}
```

Halo's request binding is case-insensitive, so a PascalCase body (`Base64`, `FileName`, `ContentManagementPolicyDetail`) will also be accepted — but the canonical shape is camelCase to match the sync v3 API.

Returns the same `{ transactionId }`.

## Step 2 — poll

### `GET /api/v1/cdr-file-async/{transactionId}`

Returns the rebuilt file as **binary** when complete.

**Response code matrix:**

| Code | Meaning | What to do |
|---|---|---|
| 204 No Content | Still processing | Wait, then poll again |
| 200 OK | Done — body is the rebuilt binary | Save and continue |
| 206 Partial Content | Done with issues — body is partial output | Save and inspect headers/report |
| 404 Not Found | `transactionId` unknown — wrong ID, or already retrieved (one-shot) | Surface error; don't retry |
| 410 Gone | Result expired — transaction completed but result was reaped | Resubmit if needed |

**Response headers** (when 200/206):

```
x-transaction-id: 9f3c...
x-session-id: 8f3c...
x-processing-status: rebuilt | partial | failed
x-filetype: docx
x-file-id: 3b1f...
```

### `GET /api/v1/cdr-async/{transactionId}`

Same code matrix, but returns base64 in JSON when complete:

```json
{
  "base64": "UEsDBBQAAAA...",
  "fileTypeName": "pdf",
  "processingStatus": "rebuilt"
}
```

Match this to the submit form: if you submitted via `/cdr-file-async` (binary), poll `/cdr-file-async/{id}` (binary). If you submitted via `/cdr-async` (base64), poll `/cdr-async/{id}` (base64). They're separate paths, not interchangeable.

## Polling cadence

- Start with a short delay (250 ms) for first poll — small files often finish fast.
- Exponential back-off after that: 500 ms, 1 s, 2 s, 4 s, capped at 5 s.
- Total ceiling — most rebuilds complete within 30 s; allow 5 minutes before giving up on a stuck transaction.

The async endpoints are designed for cheap polling — Halo holds results until you fetch them or until the deployment's retention window expires (typically minutes to hours).

## Result is one-shot

A successful `GET` consumes the result. If you need to retrieve it twice, save it on your side. A repeated `GET` after the first 200 returns 404 (or, depending on deployment, 410).

## When async is the right choice

The defining question is whether the **caller** can hold an HTTP connection open from submit to result. If yes, sync is simpler; if no, async is the only option.

- **Caller is a Lambda / Azure Function / Cloud Run service** with execution-time or connection-time limits that may expire before Halo finishes.
- **Caller is a message-driven worker** that pulls from a queue and shouldn't hold a connection between job pickup and result.
- **You want to decouple ingestion from processing** — separate "submit" pool from "poll" pool, retry independently.
- **High throughput** where the submit rate exceeds the rate at which you can hold simultaneous long-lived connections — long polls would consume the connection pool first.
- **Large files** where holding a connection through processing is impractical — a side-effect of "processing takes a while", not because Halo handles them differently. Halo's sync API accepts large files too; you just need to keep the connection open.

## When sync is the right choice

The mirror: when the caller can hold the connection comfortably.

- **One-off API consumers** (scripts, demos, CLI tools).
- **Interactive tools** where a person is waiting on the result anyway.
- **Files small enough to clear in seconds** — connection isn't going anywhere.
- **You want simpler code** — one round trip instead of two and no polling loop.

Both routes hit the same CDR engine, so the rebuild quality, policy semantics, and analysis report are identical. The choice is entirely about caller plumbing.

See `templates/python/async_rebuild.py` and `templates/javascript/async_rebuild.js` for working submit+poll loops with backoff.
