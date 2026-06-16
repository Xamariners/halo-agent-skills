# Halo Synchronous v3 CDR API — reference

Source: [api.docs.glasswall.com](https://api.docs.glasswall.com/) and [docs.glasswall.com/halo](https://docs.glasswall.com/halo/about-glasswall-halo).

## Endpoints

| Purpose | Method | Path |
|---|---|---|
| Clean binary file (multipart) | `POST` | `${HALO_BASE_URL}/api/v3/cdr-file` |
| Clean base64-encoded file (JSON) | `POST` | `${HALO_BASE_URL}/api/v3/cdr` |
| Export binary | `POST` | `${HALO_BASE_URL}/api/v3/export-file` |
| Export base64 | `POST` | `${HALO_BASE_URL}/api/v3/export` |
| Import binary | `POST` | `${HALO_BASE_URL}/api/v3/import-file` |
| Import base64 | `POST` | `${HALO_BASE_URL}/api/v3/import` |

This skill wraps the two CDR endpoints. Export/import are advanced (round-tripping into Halo's intermediate representation) and out of scope here.

## Shared query parameters

| Param | Type | Notes |
|---|---|---|
| `policyName` | string | Use a server-side policy by name; mutually exclusive with inline policy body. |
| `response-content` | string | Comma-separated: `noAnalysisReport`, `noRebuiltFile`. |
| `generate-hash-types` | string | e.g. `SHA256,SHA1,MD5`; hashes appear in response headers. |
| `format` | string | `XML` (default) or `JSON` — format of the analysis report. |
| `return-executable-file` | bool | Allow rebuilt executables to return. Default `false`. |

## Binary endpoint — `POST /api/v3/cdr-file`

### Headers

| Header | Value |
|---|---|
| `Authorization` | `Bearer ${HALO_TOKEN}` or `Basic <base64(user:pass)>` |
| `Content-Type` | `multipart/form-data` (the HTTP client sets the boundary) |
| `Accept` | `application/octet-stream` |
| `x-session-id` | optional, correlation ID for tracing |
| `password` | optional, base64-encoded password for encrypted archives |

### Body — multipart form

- `file` (required) — binary bytes.
- `ContentManagementPolicy` (optional) — JSON string with the inline policy. Mutually exclusive with `?policyName=...`.

### Response — 201 Created (or 206 Partial Content)

Body is the rebuilt file bytes. Some deployments wrap the response in a zip archive; others return raw bytes. The wrapper auto-detects via the response's magic bytes (`PK\x03\x04` = zip) and extracts transparently.

When the response is zip-wrapped, the entry shape depends on the input:

| Input | `clean/` entry | `report/` entry |
|---|---|---|
| Single file (e.g. `invoice.pdf`) | `clean/invoice.pdf` — rebuilt bytes | `report/invoice.pdf.report.xml` — analysis report (XML by default; JSON if `format=JSON`) |
| Archive (e.g. `bundle.zip`) | `clean/bundle.zip` — rebuilt archive | `report/bundle.zip` — **itself a zip** containing one `<name>.report.xml` per file in the archive plus a `manifest.cdr-json` summary |

The wrapper writes the report under `<basename>.report.xml` for single-file inputs and `<basename>.report.zip` for archive inputs (preserving the nested-zip shape — open it to inspect per-file reports).

Key response headers:

| Header | Meaning |
|---|---|
| `x-processing-id` | UUID — quote in any support escalation |
| `x-processing-status` | `Rebuilt` \| `Failed` \| `Error` \| `Allowed` |
| `x-applied-policy` | Name or hash of the policy used (`service-dynamic` when an inline policy was sent) |
| `x-filetype` | Detected file type (e.g. `pdf`, `docx`). Note no hyphen between `file` and `type`. |
| `x-file-id` | UUID assigned to the rebuilt file |
| `x-file-size` | Rebuilt file size in bytes |
| `x-hash-{algo}-input` / `x-hash-{algo}-output` | Hashes if `generate-hash-types` was set |

HTTP header names are case-insensitive. Halo emits the `X-` prefix on these headers; some legacy deployments drop the prefix on `processing-status` / `processing-id` — the wrapper handles either spelling and the legacy `x-file-type` (with hyphen).

## Base64 endpoint — `POST /api/v3/cdr`

### Headers

| Header | Value |
|---|---|
| `Authorization` | `Bearer ${HALO_TOKEN}` or `Basic <base64(user:pass)>` |
| `Content-Type` | `application/json` |
| `Accept` | `application/json` |

### Request body

```json
{
  "base64": "<base64 of file bytes>",
  "fileName": "example.pdf",
  "password": null,
  "contentManagementPolicyDetail": { /* optional inline policy */ }
}
```

### Response — 201 (or 206)

```json
{
  "errorReason": null,
  "processingId": "uuid",
  "processingStatus": "rebuilt",
  "fileType": "pdf",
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

`analysisReport` and/or `rebuiltFile` are `null` when the corresponding `response-content` suppression is set.

## Content management policy schema (inline)

Flag values: `"allow"` | `"sanitise"` | `"disallow"`.

```json
{
  "contentManagementFlags": {
    "pdfContentManagement": {
      "acroform": "sanitise",
      "actionsAll": "sanitise",
      "digitalSignatures": "sanitise",
      "embeddedFiles": "sanitise",
      "embeddedImages": "sanitise",
      "externalHyperlinks": "sanitise",
      "internalHyperlinks": "sanitise",
      "javascript": "sanitise",
      "metadata": "sanitise",
      "retainExportedStreams": "sanitise",
      "valueOutsideReasonableLimits": "sanitise"
    },
    "wordContentManagement": {
      "dynamicDataExchange": "sanitise",
      "embeddedFiles": "sanitise",
      "embeddedImages": "sanitise",
      "externalHyperlinks": "sanitise",
      "hiddenData": "sanitise",
      "internalHyperlinks": "sanitise",
      "macros": "sanitise",
      "metadata": "sanitise",
      "reviewComments": "sanitise",
      "trackedChanges": "sanitise"
    },
    "excelContentManagement": {
      "connections": "sanitise",
      "dynamicDataExchange": "sanitise",
      "embeddedFiles": "sanitise",
      "embeddedImages": "sanitise",
      "externalHyperlinks": "sanitise",
      "hiddenData": "sanitise",
      "internalHyperlinks": "sanitise",
      "macros": "sanitise",
      "metadata": "sanitise",
      "reviewComments": "sanitise",
      "trackedChanges": "sanitise"
    },
    "powerPointContentManagement": {
      "embeddedFiles": "sanitise",
      "embeddedImages": "sanitise",
      "externalHyperlinks": "sanitise",
      "hiddenData": "sanitise",
      "internalHyperlinks": "sanitise",
      "macros": "sanitise",
      "metadata": "sanitise",
      "reviewComments": "sanitise",
      "slideNotes": "sanitise"
    },
    "tiffConfig":  { "geoTiff": "sanitise", "nonstandardSections": "sanitise" },
    "svgConfig":   { "hyperlinks": "sanitise", "foreignObjects": "sanitise", "scripts": "sanitise" },
    "webpConfig":  { "metadata": "sanitise" },
    "archiveConfig": {
      "bmp": "sanitise", "doc": "sanitise", "docx": "sanitise", "emf": "sanitise",
      "gif": "sanitise", "jpg": "sanitise", "wav": "sanitise", "elf": "sanitise",
      "pe":  "sanitise", "mp4": "sanitise", "mpg": "sanitise", "pdf": "sanitise",
      "png": "sanitise", "ppt": "sanitise", "pptx": "sanitise", "tif": "sanitise",
      "wmf": "sanitise", "xls": "sanitise", "xlsx": "sanitise", "mp3": "sanitise",
      "coff": "sanitise", "macho": "sanitise", "svg": "sanitise", "webp": "sanitise",
      "unknown": "sanitise"
    }
  }
}
```

For the canonical schema served live by the deployment, use `GET /api/v1/schemas/syncapiv1/policy-spec` (the schema is identical to the engine policy schema documented in the `halo-policy-config` skill). Pass an inline policy via:

- Binary endpoint: form field `ContentManagementPolicy=<json string>`.
- Base64 endpoint: JSON field `contentManagementPolicyDetail`.

## Status codes

| Code | Meaning | Action |
|---|---|---|
| 201 | Success, rebuilt | Return file |
| 206 | Partial content | Return file; flag to user — see `errors.md` |
| 400 | Bad request | Inspect `errors[]` (lowercase) — see `errors.md` for shape; do not retry |
| 401 | Unauthorized | Re-auth; do not retry |
| 403 | Forbidden | Check role/scope; do not retry |
| 429 | Rate limited | Honour `Retry-After`; max 3 attempts |
| 5xx | Server error | Up to 3 retries with exponential backoff |

## Analysis report structure

Halo returns an analysis report alongside the rebuilt file (XML by default; JSON if `format=JSON` query param is set). The report explains what the engine did during rebuild — the source of truth when a user asks "what got removed?"

For single-file inputs the wrapper saves it as `<output>/<basename>.report.xml`. For archive inputs the report is a nested zip and the wrapper saves it as `<output>/<basename>.report.zip` — unzip it to find one `<name>.report.xml` per file plus a `manifest.cdr-json` index. To suppress the report entirely, set `HALO_QUERY=response-content=noAnalysisReport`.

> **Schema varies by Halo version.** The structure below is one representative shape. Older or newer deployments may use different element names, layouts, or namespaces — examples seen in the wild include `<gw:GWallInfo xmlns:gw="http://glasswall.com/namespace">` instead of `.../namespace/wallinfo`, `<gw:ContentGroup>` blocks (each with their own `ContentItems` + `SanitisationItems` + `RemedyItems` + `IssueItems` + `AllowedItems` counts) instead of a flat `ContentItems` list, `<gw:TechnicalDescription>` + `<gw:InstanceCount>` on each item instead of `<gw:Name>` + `<gw:Action>` + `<gw:Count>`, and verdict communicated only via the `processing-status` HTTP header (no `<gw:ProcessingStatus>` element). Treat the description below as a guide to the *kind* of data the report contains, not a literal schema. When parsing a real report, inspect what's actually there before assuming any particular element exists.

### XML shape

The report namespace is `http://glasswall.com/namespace` and the canonical schema is `gwallInfo.xsd`. Every report follows this structure:

```xml
<gw:GWallInfo xmlns:gw="http://glasswall.com/namespace"
              xsi:schemaLocation="http://glasswall.com/namespace/gwallInfo.xsd">
  <gw:DocumentStatistics>
    <gw:DocumentSummary>
      <gw:TotalSizeInBytes>143216</gw:TotalSizeInBytes>
      <gw:FileType>pdf</gw:FileType>
      <gw:Version>PDF-1.5</gw:Version>
      <gw:FileTypeDetectionMethod>signature match</gw:FileTypeDetectionMethod>
      <gw:InputSHA256>...</gw:InputSHA256>
      <gw:OutputSHA256>...</gw:OutputSHA256>           <!-- omitted when rebuild produced no file -->
      <gw:ProcessingTimeMilliseconds>91</gw:ProcessingTimeMilliseconds>
      <gw:ComplexityLevel>4.02</gw:ComplexityLevel>
    </gw:DocumentSummary>

    <gw:ContentManagementPolicy>
      <gw:Camera cameraName="pdfConfig">
        <gw:ContentSwitch>
          <gw:ContentName>javascript</gw:ContentName>
          <gw:ContentValue>sanitise</gw:ContentValue>
        </gw:ContentSwitch>
        <!-- one ContentSwitch per flag in the applied policy -->
      </gw:Camera>
      <!-- one Camera per file-type config (pdfConfig, wordConfig, xlsConfig, etc.) -->
    </gw:ContentManagementPolicy>

    <gw:ContentGroups groupCount="N">
      <gw:ContentGroup engine="rebuild">                <!-- 'rebuild' for normal flow; 'editor' when Halo couldn't run the rebuild engine -->
        <gw:BriefDescription>PDF document has Basic Object Structure instances</gw:BriefDescription>
        <gw:ContentItems itemCount="14">                <!-- raw content inventory -->
          <gw:ContentItem>
            <gw:TechnicalDescription>...</gw:TechnicalDescription>
            <gw:InstanceCount>14</gw:InstanceCount>
            <gw:TotalSizeInBytes>...</gw:TotalSizeInBytes>
          </gw:ContentItem>
          <!-- ... -->
        </gw:ContentItems>
        <gw:SanitisationItems itemCount="0" />          <!-- items the policy sanitised -->
        <gw:RemedyItems       itemCount="0" />          <!-- items Halo repaired -->
        <gw:IssueItems        itemCount="0" />          <!-- items Halo could not rebuild -->
        <gw:AllowedItems      itemCount="0" />          <!-- items kept verbatim by policy -->
      </gw:ContentGroup>
      <!-- one ContentGroup per logical section of the input -->
    </gw:ContentGroups>

    <gw:ExtractedItems itemCount="0" />                  <!-- embedded files Halo pulled out -->
  </gw:DocumentStatistics>
</gw:GWallInfo>
```

The four `*Items` collections under each `ContentGroup` always exist (self-closing when `itemCount="0"`). When non-empty, each item carries a `TechnicalDescription`, a numeric identifier, and an `InstanceCount`:

```xml
<gw:IssueItems itemCount="1">
  <gw:IssueItem>
    <gw:TechnicalDescription>Unable to determine file type</gw:TechnicalDescription>
    <gw:IssueId>7</gw:IssueId>
    <gw:InstanceCount>1</gw:InstanceCount>
  </gw:IssueItem>
</gw:IssueItems>
```

`SanitisationItem`, `RemedyItem`, and `AllowedItem` follow the same `TechnicalDescription` + id + `InstanceCount` pattern (the id field is named after the collection: `SanitisationId`, `RemedyId`, `AllowedId`).

> **There is no top-level `<gw:ProcessingStatus>` element.** The overall verdict comes from the HTTP `X-Processing-Status` response header (`Rebuilt` / `Failed` / `Error` / `Allowed`) — not from the XML.

### What to extract when summarising

When the user asks what was sanitised, walk the report like this:

1. **Verdict** — read `X-Processing-Status` from the response headers (the wrapper echoes it as `processing-status`). The XML doesn't carry the overall verdict.
2. **For each `<gw:ContentGroup>`** — its `engine` attribute (`rebuild` is the normal path) and `<gw:BriefDescription>` say which section of the file this group covers.
3. **Per-category breakdown** — inside each group, the four sibling collections tell you what happened:
   - `<gw:SanitisationItems>` — content the policy removed or neutralised
   - `<gw:RemedyItems>` — items Halo repaired to make the file conformant
   - `<gw:IssueItems>` — items Halo could not rebuild (the 206 reason)
   - `<gw:AllowedItems>` — content kept verbatim because the policy permitted it
   
   Use the `itemCount` attribute to skip empty collections. For non-zero collections, iterate the child items and read `TechnicalDescription` + `InstanceCount`.
4. **`<gw:DocumentSummary>`** — file type, version, size, processing time, complexity, and input/output SHA-256 (output hash omitted on full failures). Useful header context.
5. **`<gw:ExtractedItems>`** — embedded files Halo extracted (e.g. archive members, embedded objects). The wrapper writes these alongside the rebuilt file when present.

### Archive inputs

**Authoritative source: [Halo's archive support documentation](https://docs.glasswall.com/halo/glasswall-halo-archive-support).** Snapshot of the support matrix and limits below, taken 2026-05-18 — when the result surprises the user, cross-check the live page first.

**Supported input formats** — Zip (including bzip2-compressed entries), Tar, GZip, 7-Zip, Rar. Only Zip supports password-protected inputs.

**Per-format output mapping:**

| Input format | Example | Output format | Example output filename |
|---|---|---|---|
| Zip | `file.zip` | Zip | `file.zip` |
| Tar | `file.tar` | Tar | `file.tar` |
| GZip | `file.gz` | GZip | `file.gz` |
| 7-Zip | `file.7z` | Zip | `file.7z.zip` |
| Rar | `file.rar` | Zip | `file.rar.zip` |

7-Zip and Rar inputs are repackaged as Zip on the way out — Halo can't recompress to those formats due to licensing restrictions. The original file structure and content are preserved inside the resulting Zip. **Surface this to the user when they hand you a `.7z` or `.rar`**: the rebuilt archive will be a `.zip` regardless of what they uploaded, and they may need to update downstream consumers expecting the original format.

**Limits Halo enforces:**

- **500 files** per archive (total across all nesting levels)
- **500 MB** total uncompressed size
- **50** nested archives
- **5** levels of nesting depth — files beyond this aren't processed and are replaced with explanatory `.txt` files

**Per-file failure handling.** When Halo can't process a file inside an archive, it substitutes that file with a `.txt` file at the same path containing a short explanation: typical messages are `"unable to rebuild file"`, `"unsupported file type"`, `"file disallowed"`. If a user opens their rebuilt archive and finds `.txt` placeholders where they had PDFs or Office documents, this is the explanation — point them at the corresponding `manifest.cdr-json` entry under `failed[]` / `errored[]` (see report shape below) for the per-file reason rather than guessing.

When the input is an archive, the wrapper writes `<basename>.report.zip` instead of `<basename>.report.xml`. Inside that zip:

- One `<name>.report.xml` per file the engine processed (same shape as above).
- `manifest.cdr-json` — a JSON index summarising the archive-level verdict:

```json
{
  "rebuilt":  [{"fileId": "...", "filename": "/test3.pdf", "fileReputation": {...}, "conform": {...}}],
  "failed":   [{"fileId": "...", "filename": "/data.txt",  "reason": "File type is not supported", ...}],
  "errored":  [],
  "allowed":  []
}
```

The four top-level buckets sum to the input file count. `failed[*].reason` is the human-readable explanation for that file. Prefer the manifest over walking every nested XML report when summarising an archive — it's the engine's own roll-up.

### JSON variant

If `format=JSON` was used on the query string, the report has the same structure but with JSON keys (camelCase) instead of XML elements. The semantics are identical.
