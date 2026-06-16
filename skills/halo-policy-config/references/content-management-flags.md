# Content management flags — full reference

This is the authoritative list of every flag inside `policySettings.contentManagementFlags` for engine policies (schema `syncapiv1`). The canonical schema can be retrieved live from any Halo deployment via `GET /api/v1/schemas/syncapiv1/policy-spec`.

Every flag is a content-management switch: `"allow"` | `"sanitise"` | `"disallow"`. All flags listed under "Required" **must** be present in a valid policy body — Halo rejects bodies missing required fields with 400.

Halo serialises every key in camelCase — both grouping names (`pdfContentManagement`, `svgConfig`) and leaf flag names (`acroform`, `embeddedFiles`, `slideNotes`). Request binding is case-insensitive so a body using PascalCase will be accepted, but responses always come back lowercase, so match the canonical shape below.

## `pdfContentManagement`

**All required:**
- `acroform` — interactive form fields
- `actionsAll` — all action triggers (link, sound, launch, JavaScript, …)
- `embeddedFiles` — files attached inside the PDF
- `embeddedImages` — embedded raster images
- `externalHyperlinks` — links to external URLs
- `internalHyperlinks` — links within the document
- `javascript` — JS code blocks in the PDF
- `metadata` — author, title, custom metadata
- `digitalSignatures` — signed regions
- `valueOutsideReasonableLimits` — values outside expected ranges (often used for fuzzing protection)
- `retainExportedStreams` — controls whether streams are retained on export

## `wordContentManagement`

**Required:** `dynamicDataExchange`, `embeddedFiles`, `embeddedImages`, `externalHyperlinks`, `internalHyperlinks`, `macros`, `metadata`, `reviewComments`

**Optional (and in the deployment default — usually worth setting):** `fieldCodeComments`, `hiddenData`, `trackedChanges`, `headersFooters`, `webVideoExtension`, `docVariables`

`hiddenData` uses the hidden-data switch which has the same allow/sanitise/disallow values.

## `excelContentManagement`

**Required:** `dynamicDataExchange`, `embeddedFiles`, `embeddedImages`, `externalHyperlinks`, `internalHyperlinks`, `macros`, `metadata`, `reviewComments`

**Optional (and in the deployment default):** `hiddenData`, `connections` (external data connections), `trackedChanges`

## `powerPointContentManagement`

**Required:** `embeddedFiles`, `embeddedImages`, `externalHyperlinks`, `internalHyperlinks`, `macros`, `metadata`, `reviewComments`

**Optional (and in the deployment default):** `hiddenData`, `slideNotes`

## `svgConfig`

**All required:** `foreignObjects`, `hyperlinks`, `scripts`

## `webpConfig`

**Required:** `metadata`

## `tiffConfig`

**Required:** `geoTiff`

**Optional (and in the deployment default):** `nonstandardSections`

## `archiveConfig`

Controls per-format treatment of files **inside** archives (zip, 7z, rar, tar, gz). Every key below is required, value is a switch.

```
bmp, doc, docx, emf, gif, jpg, wav, elf, pe, mp4, mpg, pdf, png, ppt, pptx,
tif, wmf, xls, xlsx, mp3, coff, macho, svg, webp, unknown
```

`unknown` controls behaviour for anything Halo can't classify — typically `"disallow"` for strict policies, `"sanitise"` is rarely meaningful since unknown formats can't be sanitised, and `"allow"` passes them through verbatim.

`elf`, `pe`, `coff`, `macho` are executable formats — almost always `"disallow"` outside specialist deployments.

## `pdfSettings` (PDF/A conform)

Optional sibling of `contentManagementFlags`. Used by the PDF Conform feature when `pdf-conform=true` is passed on a CDR request. Halo's `default` policy carries three fields:

- `irregularPdfProcessing` — defaults to `"none"`; controls how Halo handles structurally irregular PDFs.
- `headerLabel` — opaque deployment-issued string used to stamp processed PDFs.
- `addCautiousOnlyHeaderLabel` — boolean; apply `headerLabel` only to files rebuilt with caveats (206).

Most policies omit this section. The full schema lives in `conform-policy.schema.json` — fetch from the deployment via `GET /api/v1/schemas/syncapiv1/policy-spec` if the user wants to tune Conform behaviour.

## A note on "optional"

The "optional" flags above (`hiddenData`, `slideNotes`, `trackedChanges`, etc.) are optional in the sense that the schema validator doesn't reject a body that omits them. But the deployment's `default` policy uses every one of them, so for any policy that aims to be more than a minimal toy you usually want to set them explicitly. Omitting an optional flag means Halo applies the schema default for that flag — which may or may not be what you want.

## Validation rule of thumb

If you're constructing a policy body from scratch and aren't sure what to set a flag to, default to `"sanitise"` — that matches Halo's schema default and is the safe-but-usable choice. Reserve `"disallow"` for content the user has explicitly named as unacceptable. `"allow"` should only be used after the user has confirmed they understand the risk.
