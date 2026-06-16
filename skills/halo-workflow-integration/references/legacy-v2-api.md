# Legacy V2 API

The V2 controllers predate v3 and are still supported. Use only when the user has existing v2 code or has explicitly asked for v2.

Base path: `{HALO_BASE_URL}/api`

## Endpoints

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/api/Analyse/file` | Analyse-only (no rebuild), multipart |
| `POST` | `/api/Analyse/base64` | Analyse-only, base64 |
| `POST` | `/api/Rebuild/file` | Rebuild, multipart |
| `POST` | `/api/Rebuild/base64` | Rebuild, base64 |
| `POST` | `/api/Rebuild/archivefile` | Archive rebuild (zip/7z/rar/tar/gz) |
| `POST` | `/api/Rebuild/protectedZipfile` | Password-protected zip |
| `POST` | `/api/Composite/file` | Analyse + rebuild combined |
| `POST` | `/api/Composite/base64` | Composite base64 |
| `POST` | `/api/FileTypeDetection/file` | File-type detection only |
| `POST` | `/api/FileTypeDetection/base64` | File-type detection, base64 |

Note: route paths in V2 are **case-sensitive** (`Analyse`, `Rebuild`, `Composite`, `FileTypeDetection`) — capital first letters.

## Request shape (`/api/Rebuild/file`)

Multipart, similar to v3 but the form fields differ:

- `file` (required) — the file
- `contentManagementFlagJson` (optional, string) — inline JSON policy
- `format` (optional, string) — `XML` or `JSON` for the report

Headers:
- `x-session-id` — recommended

Query:
- `return-executable-file` (bool) — same semantics as v3

## Response

V2 returns 200 OK on both full and partial success — there's no 206 distinction. The body is the rebuilt content (binary for `/file`, JSON-with-base64 for `/base64`).

## File-type detection

`POST /api/FileTypeDetection/file` is useful as a free preflight:

```json
{ "FileTypeName": "pdf", "FileSize": 482103 }
```

If the detected type is one your application doesn't accept, skip the rebuild entirely. This costs Halo less than a full rebuild.

## When to migrate

Code running on v2 should plan a migration to v3 because:

- v3 distinguishes 201 (full success) from 206 (partial) — better signal
- v3 has unified header semantics across endpoints
- v3 supports `response-content` to slim responses
- v2 may be deprecated in future Halo versions

The migration is mostly path renames (`/api/Rebuild/file` → `/api/v3/cdr-file`) and a tweak to handle 206. Form-field names also change (`contentManagementFlagJson` → `ContentManagementPolicy`). It's not a redesign.
