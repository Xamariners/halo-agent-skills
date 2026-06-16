# Halo Protect — error codes

Error body shape for 4xx / 5xx responses on the CDR endpoints (`/api/v3/cdr-file`, `/api/v3/cdr`, async variants):

```json
{
  "errors": [
    { "errorCode": 4001, "errorDescription": "The request body was invalid" }
  ]
}
```

Lowercase outer `errors`; per-error fields `errorCode` / `errorDescription`. (Other Halo controllers use different shapes — validate-xml and ICAP use `{"errors":[<strings>], "code": N}`; policy management returns a bare string array. See `halo-workflow-integration/references/error-handling.md` for the full set.)

Always quote `processingId` (from the `x-processing-id` response header, or the `processingId` JSON field) in any support escalation.

## 4xx — client

| Code | Description | Recommended user-facing action |
|---|---|---|
| 4001 | Invalid request body | Check multipart fields / JSON shape. Inline policy is often malformed. |
| 4002 | File contains no data | Verify the input path; file may be zero bytes. |
| 4003 | Unable to parse base64 | Re-encode the file; ensure no newlines mangled it. |
| 4004 | Invalid policy | Validate policy JSON against the schema in `api.md`. |
| 4005 | Failed archive unpack | Archive corrupt or password-protected — supply `password` header. |
| 4006 | Failed archive repack | A file inside the archive could not be rebuilt; inspect the analysis report. |
| 4007 | Incorrect password or unsupported format | Provide the correct base64-encoded password, or confirm format support. |
| 4010 | Executable file not allowed | Set `return-executable-file=true` on the query string if policy permits. |
| 4029 | Too many requests | Back off (see 429 handling below). |

## 5xx — server

| Code | Description | Recommended action |
|---|---|---|
| 5001 | Server timeout | Retry up to 3 times with backoff. |
| 5003 | File-type detection failed | Try again with explicit `fileName`; may be unsupported type. |
| 5004 | Rebuild failed | Check analysis report (if returned) for the blocking issue. |
| 5006 | Analysis report generation failed | Retry; if persistent, escalate with `processingId`. |
| 5012 | No active license | Deployment-level issue — contact the account owner. |

## Retry policy

| Condition | Retry? |
|---|---|
| 401, 403, 400, 4001–4010 | No — deterministic |
| 429 / 4029 | Yes; honour `Retry-After`; max 3 attempts |
| 500, 5001, 5003, 5004, 5006 | Yes; exponential backoff; max 3 attempts |
| 5012 | No — credentialing issue |
| Network / DNS / TLS error | One retry, then surface |

## 206 Partial Content

Halo returns 206 when the file was processed but **some content could not be rebuilt**. The body is still the rebuilt file; the analysis report names what was dropped. Treat as success; surface the report to the user so they can decide whether to use the rebuilt file as-is.

For strict / regulated workflows, a deliberate decision to fail closed on 206 is reasonable — but make that an explicit user choice, not a default.
