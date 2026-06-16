// Submit one file to Halo's synchronous CDR API and save the rebuilt result.
//
// Usage:
//   node sync_rebuild.js <input_file> <output_zip> [policyName] [--accept-partial]
//
// Env:
//   HALO_BASE_URL, HALO_TOKEN
//
// Exit codes:
//   0  clean rebuild
//   3  rebuilt with caveats (206) — pass --accept-partial to treat as success
//   1  any other failure
//
// Requires Node 18+ for built-in fetch / FormData / Blob.

import { readFile, writeFile } from "node:fs/promises";
import { basename } from "node:path";
import { randomUUID } from "node:crypto";

// SSRF guard, redirect re-validation, Retry-After + size caps, verdict
// classification and output sanitisation all live in the shared module
// (mirrors the canonical halo-protect wrapper).
import {
  EXIT_PARTIAL, assertSafeUrl, capRetryAfter, checkOutputSize,
  classifyVerdict, fetchSafe, sanitise,
} from "./_halo_safety.mjs";

process.on("unhandledRejection", (e) => {
  console.error(`[sync_rebuild] ${e instanceof Error ? e.message : e}`);
  process.exit(1);
});

const BASE = process.env.HALO_BASE_URL?.replace(/\/$/, "");
const TOKEN = process.env.HALO_TOKEN;
if (!BASE || !TOKEN) {
  console.error("Set HALO_BASE_URL and HALO_TOKEN.");
  process.exit(2);
}
assertSafeUrl(BASE);

// Lightweight arg parser: positional input, output, [policy] + --accept-partial flag.
const argv = process.argv.slice(2);
let acceptPartial = false;
const pos = [];
for (const a of argv) {
  if (a === "--accept-partial") acceptPartial = true;
  else pos.push(a);
}
const [inputPath, outputPath, policyArg] = pos;
if (!inputPath || !outputPath) {
  console.error("Usage: node sync_rebuild.js <input_file> <output_zip> [policy] [--accept-partial]");
  process.exit(2);
}
const policyName = policyArg ?? "default";

const data = await readFile(inputPath);
const fd = new FormData();
fd.append("file", new Blob([data]), basename(inputPath));

const url = `${BASE}/api/v3/cdr-file?policyName=${encodeURIComponent(policyName)}&format=XML`;

const sleep = (ms) => new Promise((res) => setTimeout(res, ms));

async function postWithRetry() {
  for (let attempt = 0; attempt < 3; attempt++) {
    let r;
    try {
      r = await fetchSafe(url, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${TOKEN}`,
          "x-session-id": randomUUID(),
          "x-source-product": "halo-skill-template",
          // do NOT set Content-Type — fetch sets it with the multipart boundary
        },
        body: fd,
      });
    } catch (e) {
      if (attempt < 2) { await sleep(1000 * 2 ** attempt); continue; }
      throw e;
    }

    if (r.status === 201 || r.status === 206) return r;
    if (r.status === 429 || (r.status >= 500 && r.status < 600)) {
      if (attempt < 2) {
        await sleep(1000 * capRetryAfter(r.headers.get("retry-after"), 2 ** attempt));
        continue;
      }
    }
    const body = await r.text();
    throw new Error(
      `Halo returned ${r.status} (processing-id=${sanitise(r.headers.get("x-processing-id"), 128)}): ${sanitise(body, 500)}`
    );
  }
  throw new Error("Halo failed after 3 attempts.");
}

const r = await postWithRetry();
const verdict = classifyVerdict(r.status, r.headers.get("x-processing-status"));
const buf = Buffer.from(await r.arrayBuffer());

console.error(
  `[sync_rebuild] ${r.status} processing-status=${sanitise(r.headers.get("x-processing-status"), 64)} ` +
  `file-type=${sanitise(r.headers.get("x-filetype"), 64)} file-id=${sanitise(r.headers.get("x-file-id"), 64)}`
);

if (verdict === "failed") {
  console.error(`[sync_rebuild] Halo verdict is ${r.headers.get("x-processing-status")}: ` +
    "file was NOT rebuilt; refusing to write output as clean.");
  process.exit(1);
}

checkOutputSize(buf.length, "rebuilt file");
await writeFile(outputPath, buf);
console.error(`[sync_rebuild] saved ${buf.length} bytes -> ${outputPath}`);

if (verdict === "partial") {
  console.error("[sync_rebuild] NOTE: partial rebuild (206) — check the analysis report inside the zip.");
  if (!acceptPartial) process.exit(EXIT_PARTIAL);
}
