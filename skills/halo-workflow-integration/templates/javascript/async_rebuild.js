// Submit a file to Halo's async CDR API, then poll for the rebuilt result.
//
// Usage:
//   node async_rebuild.js <input_file> <output_zip> [policy] [maxWaitSeconds] [--accept-partial]
//
// Env:
//   HALO_BASE_URL, HALO_TOKEN
//
// Exit codes:
//   0  clean rebuild
//   3  rebuilt with caveats (206) — pass --accept-partial to treat as success
//   1  any other failure
//
// Node 18+.

import { readFile, writeFile } from "node:fs/promises";
import { basename } from "node:path";
import { randomUUID } from "node:crypto";

import {
  EXIT_PARTIAL, assertSafeUrl, capRetryAfter, checkOutputSize,
  classifyVerdict, fetchSafe, sanitise,
} from "./_halo_safety.mjs";

process.on("unhandledRejection", (e) => {
  console.error(`[async_rebuild] ${e instanceof Error ? e.message : e}`);
  process.exit(1);
});

const BASE = process.env.HALO_BASE_URL?.replace(/\/$/, "");
const TOKEN = process.env.HALO_TOKEN;
if (!BASE || !TOKEN) {
  console.error("Set HALO_BASE_URL and HALO_TOKEN.");
  process.exit(2);
}
assertSafeUrl(BASE);

const argv = process.argv.slice(2);
let acceptPartial = false;
const pos = [];
for (const a of argv) {
  if (a === "--accept-partial") acceptPartial = true;
  else pos.push(a);
}
const [inputPath, outputPath, policyArg, maxWaitArg] = pos;
if (!inputPath || !outputPath) {
  console.error("Usage: node async_rebuild.js <input_file> <output_zip> [policy] [maxWaitSeconds] [--accept-partial]");
  process.exit(2);
}
const policyName = policyArg ?? "default";
// Parse maxWaitSeconds defensively — Number(undefined) is NaN and Date.now() >= NaN
// is always false, which would poll forever. Coerce only when the arg is numeric.
const maxWaitSeconds = (() => {
  if (maxWaitArg === undefined) return 300;
  const n = Number(maxWaitArg);
  if (!Number.isFinite(n) || n <= 0) {
    console.error(`Bad maxWaitSeconds: ${JSON.stringify(maxWaitArg)}`);
    process.exit(2);
  }
  return n;
})();

const POLL_DELAYS_MS = [250, 500, 1000, 2000, 4000, 5000];
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// fetch with a per-call timeout so a stuck server can't hang us past maxWait.
async function fetchWithTimeout(url, init, ms) {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), ms);
  try { return await fetchSafe(url, { ...init, signal: ctl.signal }); }
  finally { clearTimeout(t); }
}

async function submit() {
  const data = await readFile(inputPath);
  const fd = new FormData();
  fd.append("file", new Blob([data]), basename(inputPath));
  const r = await fetchWithTimeout(
    `${BASE}/api/v1/cdr-file-async?policyName=${encodeURIComponent(policyName)}&format=XML`,
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${TOKEN}`,
        "x-session-id": randomUUID(),
        "x-source-product": "halo-skill-template",
      },
      body: fd,
    },
    120_000,
  );
  if (r.status !== 202) {
    throw new Error(`submit failed: ${r.status} ${sanitise(await r.text(), 500)}`);
  }
  const { transactionId } = await r.json();
  return transactionId;
}

async function poll(transactionId) {
  const url = `${BASE}/api/v1/cdr-file-async/${encodeURIComponent(transactionId)}`;
  const headers = { Authorization: `Bearer ${TOKEN}` };
  const deadline = Date.now() + maxWaitSeconds * 1000;
  let i = 0;
  while (true) {
    if (Date.now() >= deadline) {
      throw new Error(`timed out waiting for transaction ${sanitise(transactionId, 128)}`);
    }
    const r = await fetchWithTimeout(url, { headers }, 30_000);
    if (r.status === 200 || r.status === 206) return r;
    if (r.status === 204) {
      await sleep(POLL_DELAYS_MS[Math.min(i, POLL_DELAYS_MS.length - 1)]);
      i++;
      continue;
    }
    if (r.status === 410) throw new Error(`transaction ${sanitise(transactionId, 128)} expired`);
    if (r.status === 404) throw new Error(`transaction ${sanitise(transactionId, 128)} not found`);
    if (r.status === 429) {
      await sleep(1000 * capRetryAfter(r.headers.get("retry-after"), 2));
      continue;
    }
    if (r.status >= 500 && r.status < 600) {
      await sleep(2000);
      continue;
    }
    throw new Error(`unexpected poll status ${r.status}: ${sanitise(await r.text(), 500)}`);
  }
}

const tx = await submit();
console.error(`[async_rebuild] submitted, transactionId=${sanitise(tx, 128)}`);

const r = await poll(tx);
const verdict = classifyVerdict(r.status, r.headers.get("x-processing-status"));
const buf = Buffer.from(await r.arrayBuffer());

console.error(
  `[async_rebuild] ${r.status} processing-status=${sanitise(r.headers.get("x-processing-status"), 64)} ` +
  `file-type=${sanitise(r.headers.get("x-filetype"), 64)}`
);

if (verdict === "failed") {
  console.error(`[async_rebuild] Halo verdict is ${r.headers.get("x-processing-status")}: ` +
    "file was NOT rebuilt; refusing to write output as clean.");
  process.exit(1);
}

checkOutputSize(buf.length, "rebuilt file");
await writeFile(outputPath, buf);
console.error(`[async_rebuild] saved ${buf.length} bytes -> ${outputPath}`);

if (verdict === "partial") {
  console.error("[async_rebuild] NOTE: partial rebuild (206) — check the analysis report.");
  if (!acceptPartial) process.exit(EXIT_PARTIAL);
}
