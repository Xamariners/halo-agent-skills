# Language portability guide

The HTTP contract is the contract. Once you understand the request/response shapes from `sync-cdr-api.md` / `async-cdr-api.md`, you can write Halo integrations in any language. This file collects the per-language gotchas so generated code works first time.

## Universal checklist

Before you start writing in any language, confirm:

- [ ] The base URL is parameterised (env var, config file, constructor arg)
- [ ] Auth header is parameterised (env var or secrets fetch)
- [ ] Multipart vs base64 picked based on input shape
- [ ] Status codes 200/201/206 are all handled as success (with 206 maybe surfaced)
- [ ] 401 retry-with-refresh is wired
- [ ] 429 honours `Retry-After`
- [ ] A `x-session-id` header is set (UUID)
- [ ] `processing-id` is logged on any non-2xx response

## Python

Use `requests` for clarity, `httpx` if the user wants async, `urllib.request` if they want zero deps.

```python
# multipart
import requests
files = {"file": (path.name, path.open("rb"), "application/octet-stream")}
r = requests.post(f"{BASE}/api/v3/cdr-file",
                  params={"policyName": "default"},
                  headers={"Authorization": f"Bearer {TOKEN}",
                           "x-session-id": str(uuid.uuid4())},
                  files=files,
                  timeout=120)

# base64
import base64, json
body = {"base64": base64.b64encode(path.read_bytes()).decode(),
        "fileName": path.name}
r = requests.post(f"{BASE}/api/v3/cdr",
                  params={"policyName": "default"},
                  headers={"Authorization": f"Bearer {TOKEN}",
                           "x-session-id": str(uuid.uuid4()),
                           "Content-Type": "application/json"},
                  json=body, timeout=120)
```

Gotchas:
- `requests` sets the multipart boundary; don't manually set `Content-Type: multipart/form-data`.
- For large files use `data={...}, files={...}` with file-handle streams; don't `.read()` into memory.

## JavaScript / Node

Node 18+ has `fetch`, `FormData`, and `Blob` built in.

```javascript
import { readFile } from "node:fs/promises";
import { randomUUID } from "node:crypto";

const data = await readFile(path);
const fd = new FormData();
fd.append("file", new Blob([data]), filename);

const r = await fetch(`${BASE}/api/v3/cdr-file?policyName=default`, {
  method: "POST",
  headers: {
    "Authorization": `Bearer ${TOKEN}`,
    "x-session-id":  randomUUID(),
    // do NOT set Content-Type — fetch sets it with the boundary
  },
  body: fd,
});
const buf = Buffer.from(await r.arrayBuffer());
```

Gotchas:
- Don't set `Content-Type` manually on a `FormData` request — fetch needs to add the multipart boundary.
- For Node < 18 use `node-fetch` and `form-data`.
- Browsers: same `FormData` API; the user's auth token must come from a same-origin token endpoint or a session cookie.

## C# / .NET

```csharp
using var http = new HttpClient { BaseAddress = new Uri(baseUrl) };
http.DefaultRequestHeaders.Authorization =
    new AuthenticationHeaderValue("Bearer", token);

using var form = new MultipartFormDataContent();
using var fileStream = File.OpenRead(path);
var fileContent = new StreamContent(fileStream);
fileContent.Headers.ContentType = MediaTypeHeaderValue.Parse("application/octet-stream");
form.Add(fileContent, "file", Path.GetFileName(path));

http.DefaultRequestHeaders.Add("x-session-id", Guid.NewGuid().ToString());
var resp = await http.PostAsync($"api/v3/cdr-file?policyName={policy}", form);
resp.EnsureSuccessStatusCode();
var bytes = await resp.Content.ReadAsByteArrayAsync();
```

Gotchas:
- Reuse `HttpClient` across requests — don't `new HttpClient()` per call.
- For large uploads, set `HttpClient.Timeout` higher than the default 100 s.

## Go

```go
import (
    "bytes"
    "context"
    "io"
    "mime/multipart"
    "net/http"
    "os"
)

f, _ := os.Open(path)
defer f.Close()

var buf bytes.Buffer
mw := multipart.NewWriter(&buf)
fw, _ := mw.CreateFormFile("file", filepath.Base(path))
io.Copy(fw, f)
mw.Close()

req, _ := http.NewRequestWithContext(ctx, "POST",
    base+"/api/v3/cdr-file?policyName=default", &buf)
req.Header.Set("Authorization", "Bearer "+token)
req.Header.Set("Content-Type", mw.FormDataContentType())
req.Header.Set("x-session-id", uuid.NewString())

resp, _ := http.DefaultClient.Do(req)
defer resp.Body.Close()
```

Gotchas:
- `multipart.Writer` buffers the whole body in memory unless you stream via `io.Pipe`. For large files, prefer the pipe pattern.

## Rust

`reqwest` with the `multipart` feature:

```rust
use reqwest::multipart::{Form, Part};

let bytes = tokio::fs::read(&path).await?;
let part = Part::bytes(bytes).file_name(filename);
let form = Form::new().part("file", part);

let resp = reqwest::Client::new()
    .post(format!("{base}/api/v3/cdr-file"))
    .query(&[("policyName", "default")])
    .bearer_auth(&token)
    .header("x-session-id", uuid::Uuid::new_v4().to_string())
    .multipart(form)
    .send()
    .await?;
```

Gotchas:
- Cargo features matter — `reqwest` needs `multipart` and probably `json`.

## curl

```bash
curl -fsSL -X POST "$HALO_BASE_URL/api/v3/cdr-file?policyName=default" \
  -H "Authorization: Bearer $HALO_TOKEN" \
  -H "x-session-id: $(uuidgen)" \
  -F "file=@./invoice.pdf" \
  --output rebuilt.zip
```

For base64 endpoints:

```bash
B64=$(base64 -w0 invoice.pdf)
curl -fsSL -X POST "$HALO_BASE_URL/api/v3/cdr?policyName=default" \
  -H "Authorization: Bearer $HALO_TOKEN" \
  -H "Content-Type: application/json" \
  -H "x-session-id: $(uuidgen)" \
  -d "{\"base64\":\"$B64\",\"fileName\":\"invoice.pdf\"}" \
  -o response.json
```

Gotchas:
- `-F file=@path` reads from disk and sets Content-Type from the filename. Override with `-F "file=@path;type=application/pdf"` if needed.
- macOS `base64` doesn't support `-w0` — use `base64 -i invoice.pdf` instead.
- `-f` makes curl exit non-zero on HTTP errors. Combine with `-S` to still print the error.

## Languages not listed

The pattern is the same:
1. Set `Authorization: Bearer <token>` header
2. Multipart with field name `file` (and optionally `ContentManagementPolicy`), or JSON `{"base64":..., "fileName":...}`
3. Set `policyName` as a query parameter
4. Add `x-session-id` for traceability
5. Honour 200/201/206 as success, retry on 401/429/5xx, surface 4xx-non-401 to caller

If you can issue an HTTP request in the language, you can call Halo. The reference docs in this skill describe everything you need.

## Choosing between sync and async in code

A simple rule:

```
if file_size < 10MB and caller_is_interactive:
    use_sync()         # /api/v3/cdr-file
else:
    use_async()        # POST /api/v1/cdr-file-async  +  poll
```

Not a hard rule — adjust based on the user's traffic profile.
