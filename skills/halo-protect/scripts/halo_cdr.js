#!/usr/bin/env node
// Halo CDR — Node wrapper for the synchronous v3 CDR API.
// Equivalent to halo_cdr.py for environments without Python.
//
// Usage:
//   node halo_cdr.js {binary|base64} <input> <output-dir> [policy.json] [--policy-name NAME]
//
// Env:
//   HALO_BASE_URL    required, e.g. https://halo.customer.example.com
//   HALO_TOKEN       Bearer JWT (preferred)
//   HALO_BASIC_AUTH  Alternative: "user:pass"
//   HALO_QUERY       Extra query string (e.g. "response-content=noAnalysisReport")
//
// Output layout — <output-dir> is a directory the wrapper writes into using
// the input file's basename:
//   <output-dir>/<input-basename>             rebuilt bytes (see note for 7z/rar)
//   <output-dir>/<input-basename>.report.xml  analysis report (single-file input)
//   <output-dir>/<input-basename>.report.zip  analysis report (archive input —
//                                             a zip of per-file reports + manifest)
//
// 7z and rar inputs are rebuilt as zip by Halo (recompression licensing
// constraint), so the rebuilt-bytes file gets a `.zip` suffix:
//   sample.7z  -> <output-dir>/sample.7z.zip
//   sample.rar -> <output-dir>/sample.rar.zip
// The report filename keeps the original input basename either way.
//
// Special: if <output-dir> is /dev/null, nul, or NUL, the wrapper discards
// output. Useful for verdict-only runs.
//
// Requires Node 18+ for built-in fetch / FormData / Blob. No npm packages.

import { readFile, writeFile, mkdir } from "node:fs/promises";
import { existsSync, readFileSync } from "node:fs";
import { basename, resolve as resolvePath } from "node:path";
import { argv, env, exit } from "node:process";
import { Buffer } from "node:buffer";
import { inflateRaw as inflateRawCb } from "node:zlib";
import { promisify } from "node:util";
import net from "node:net";
import { lookup } from "node:dns/promises";

const inflateRaw = promisify(inflateRawCb);

// Surface unhandled rejections as a clean one-line error instead of leaking
// Node's default stack trace (absolute paths, possibly in-scope tokens).
process.on("unhandledRejection", (e) => {
  console.error(`halo-protect: ${e instanceof Error ? e.message : e}`);
  exit(1);
});

// Load .env from CWD if present, then .claude/.env as a fallback. Does not
// override variables already set in the process env, so settings.local.json,
// shell exports, and CI secrets still win.
//
// Runs unconditionally on every invocation. If you don't want auto-loading in
// this environment, don't put a `.env` in CWD or `.claude/`.
function _loadDotenv() {
  for (const path of [".env", ".claude/.env"]) {
    if (!existsSync(path)) continue;
    const text = readFileSync(path, "utf8").replace(/^﻿/, "");
    for (const raw of text.split(/\r?\n/)) {
      const line = raw.replace(/^\s+/, "");
      if (!line || line.startsWith("#")) continue;
      const eq = line.indexOf("=");
      if (eq <= 0) continue;
      const k = line.slice(0, eq).replace(/\s+$/, "");
      if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(k)) continue;
      let v = line.slice(eq + 1).replace(/^\s+/, "");
      if (v.length >= 2 &&
          ((v[0] === '"' && v[v.length - 1] === '"') ||
           (v[0] === "'" && v[v.length - 1] === "'"))) {
        v = v.slice(1, -1);
      }
      if (env[k] === undefined) env[k] = v;
    }
  }
}
_loadDotenv();

const NULL_PATHS = new Set(["/dev/null", "nul", "NUL"]);
const ZIP_MAGIC = Buffer.from([0x50, 0x4b, 0x03, 0x04]);
const USER_AGENT = "halo-protect-skill/1.0";
const HTTP_TIMEOUT_MS = 120_000;
const MAX_ATTEMPTS = 3;
const MAX_REDIRECTS = 5;

// A successful rebuild is signalled by the X-Processing-Status header.
// Anything else (Failed/Error) means the bytes are NOT a clean rebuild, and a
// 206 means "rebuilt with caveats" — neither may be presented as clean success.
const SUCCESS_STATUSES = new Set(["rebuilt", "allowed"]);
const EXIT_PARTIAL = 3;

// Bounds on attacker-controllable response data (env-overridable).
function envInt(name, dflt) {
  const n = parseInt((env[name] ?? "").trim(), 10);
  return Number.isFinite(n) && n > 0 ? n : dflt;
}
const MAX_RETRY_AFTER = envInt("HALO_MAX_RETRY_AFTER", 60);          // seconds
const MAX_OUTPUT_BYTES = envInt("HALO_MAX_OUTPUT_BYTES", 256 * 1024 * 1024);
const MAX_ZIP_ENTRIES = envInt("HALO_MAX_ZIP_ENTRIES", 10_000);
const MAX_COMPRESSION_RATIO = envInt("HALO_MAX_COMPRESSION_RATIO", 200);

function die(msg, code = 1) {
  console.error(`halo-protect: ${sanitise(msg)}`);
  exit(code);
}

// Strip control/ANSI chars (except newline/tab) and truncate. Response bodies
// and header values are attacker-controllable; echoing them raw lets a hostile
// server inject terminal escapes or flood the logs (CWE-117).
function sanitise(text, limit = 4000) {
  if (text == null) return "";
  // Drop C0/C1 control chars and DEL, keep tab (9) and newline (10).
  let s = Array.from(String(text), (ch) => {
    const c = ch.codePointAt(0);
    return (c === 9 || c === 10 || (c >= 0x20 && c !== 0x7f)) ? ch : "�";
  }).join("");
  if (s.length > limit) s = s.slice(0, limit) + "… [truncated]";
  return s;
}

// Validate URL scheme and destination address before making outbound requests.
// Mirrors halo_cdr.py. The literal-IP checks run here; hostnames are resolved
// and re-checked at connect time by assertResolvedSafe (closing DNS-rebinding),
// and every redirect target is re-validated in postWithRetry. (CWE-918, CWE-939)
//
// Opt-outs (set in the environment):
//   HALO_ALLOW_HTTP=1               permit http:// URLs
//   HALO_ALLOW_PRIVATE_NETWORKS=1   permit RFC1918/loopback (on-prem Halo)
//   HALO_ALLOW_REDIRECTS=1          follow 30x redirects (re-validated each hop)
//
// Cloud IMDS / Azure Wireserver are ALWAYS blocked regardless of any flag.

// Returns a refusal reason for an IP literal, or null if allowed. Handles
// IPv4-mapped IPv6 (::ffff:127.0.0.1) by checking the embedded IPv4.
function ipRefusal(ipRaw, allowPrivate) {
  let ip = ipRaw.toLowerCase();
  const mapped = ip.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (mapped) ip = mapped[1];
  const fam = net.isIP(ip);
  if (fam === 4) {
    const [a, b] = ip.split(".").map(Number);
    if (a === 169 && b === 254 && ip === "169.254.169.254") return "cloud metadata service (IMDS) — always blocked";
    if (ip === "168.63.129.16") return "Azure Wireserver — always blocked";
    if (!allowPrivate) {
      if (a === 0) return "private/reserved (0.0.0.0/8)";
      if (a === 127) return "private/reserved (loopback)";
      if (a === 10) return "private/reserved (RFC1918)";
      if (a === 172 && b >= 16 && b <= 31) return "private/reserved (RFC1918)";
      if (a === 192 && b === 168) return "private/reserved (RFC1918)";
      if (a === 169 && b === 254) return "private/reserved (link-local)";
      if (a === 100 && b >= 64 && b <= 127) return "private/reserved (RFC6598)";
    }
  } else if (fam === 6) {
    if (ip === "fd00:ec2::" || ip.startsWith("fd00:ec2:")) return "cloud metadata service (IMDS IPv6) — always blocked";
    if (!allowPrivate) {
      if (ip === "::1") return "private/reserved (IPv6 loopback)";
      if (ip.startsWith("fe80:")) return "private/reserved (IPv6 link-local)";
      if (/^f[cd][0-9a-f]{2}:/.test(ip)) return "private/reserved (IPv6 ULA)";
    }
  }
  return null;
}

function assertSafeUrl(url) {
  const allowHttp = env.HALO_ALLOW_HTTP === "1";
  const allowPrivate = env.HALO_ALLOW_PRIVATE_NETWORKS === "1";
  let u;
  try { u = new URL(url); } catch { die(`refusing unsafe URL: ${url}`); }
  if (!allowHttp && u.protocol !== "https:") {
    die(`URL scheme must be https (set HALO_ALLOW_HTTP=1 to permit http): ${url}`);
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") {
    die(`URL scheme must be http or https: ${url}`);
  }
  const host = u.hostname.replace(/^\[|\]$/g, "");
  if (net.isIP(host)) {
    const reason = ipRefusal(host, allowPrivate);
    if (reason) {
      die(`URL targets ${reason}` +
          (reason.includes("always") ? `: ${url}`
           : ` (set HALO_ALLOW_PRIVATE_NETWORKS=1 for on-prem): ${url}`));
    }
  }
}

// Resolve a hostname and re-check every resolved IP before connecting. Closes
// DNS-rebinding and the hex/integer/shorthand-IPv4 forms that net.isIP rejects
// but DNS still resolves. There's an unavoidable resolve→connect TOCTOU window
// in the Node runtime, but this catches the static cases the literal check misses.
async function assertResolvedSafe(url) {
  const allowPrivate = env.HALO_ALLOW_PRIVATE_NETWORKS === "1";
  const host = new URL(url).hostname.replace(/^\[|\]$/g, "");
  if (net.isIP(host)) return; // already checked as a literal
  let addrs;
  try { addrs = await lookup(host, { all: true }); }
  catch (e) { die(`DNS error for ${host}: ${e.message}`); }
  for (const { address } of addrs) {
    const reason = ipRefusal(address, allowPrivate);
    if (reason) die(`refusing ${host} → ${address}: ${reason}`);
  }
}

function parseArgs() {
  const positional = [];
  let policyName = null;
  let acceptPartial = false;
  const a = argv.slice(2);
  for (let i = 0; i < a.length; i++) {
    if (a[i] === "--policy-name" && i + 1 < a.length) policyName = a[++i];
    else if (a[i].startsWith("--policy-name=")) policyName = a[i].slice("--policy-name=".length);
    else if (a[i] === "--accept-partial") acceptPartial = true;
    else if (a[i].startsWith("-")) die(`unknown option: ${a[i]}`, 2);
    else positional.push(a[i]);
  }
  if (positional.length < 3 || positional.length > 4) {
    die("usage: node halo_cdr.js {binary|base64} <input> <output-dir> [policy.json] [--policy-name NAME] [--accept-partial]", 2);
  }
  const [mode, input, outDir, policyFile = null] = positional;
  if (mode !== "binary" && mode !== "base64") die("mode must be binary|base64", 2);
  if (policyFile && policyName) die("--policy-name and inline policy.json are mutually exclusive; pick one", 2);
  return { mode, input, outDir, policyFile, policyName, acceptPartial };
}

function authHeader() {
  if (env.HALO_TOKEN) return { Authorization: `Bearer ${env.HALO_TOKEN}` };
  if (env.HALO_BASIC_AUTH) {
    return { Authorization: "Basic " + Buffer.from(env.HALO_BASIC_AUTH, "utf8").toString("base64") };
  }
  die("no credentials: set HALO_TOKEN or HALO_BASIC_AUTH");
}

function buildUrl(path, policyName) {
  const base = env.HALO_BASE_URL;
  if (!base) die("HALO_BASE_URL not set — see references/auth.md");
  const trimmed = base.replace(/\/$/, "");
  assertSafeUrl(trimmed);
  const parts = [];
  if (policyName) parts.push(`policyName=${encodeURIComponent(policyName)}`);
  if (env.HALO_QUERY) parts.push(env.HALO_QUERY);
  return parts.length ? `${trimmed}${path}?${parts.join("&")}` : `${trimmed}${path}`;
}

// Halo rewraps .7z and .rar inputs as .zip on output (recompression licensing
// constraint). The response zip names both the `clean/` and `report/` entries
// by this output filename, and we write the rebuilt bytes to disk under the
// same name. All other formats round-trip unchanged. See references/api.md.
function outputBasename(inputBasename) {
  const lower = inputBasename.toLowerCase();
  if (lower.endsWith(".7z") || lower.endsWith(".rar")) return inputBasename + ".zip";
  return inputBasename;
}

async function resolveOutput(outDir, inputPath) {
  if (NULL_PATHS.has(outDir)) return { discard: true, file: null, report: null, reportAlt: null, reportJson: null, renamed: false };
  await mkdir(outDir, { recursive: true });
  // Resolve to absolute so any '../' traversal is collapsed and the
  // confirmation prompt reflects the real destination. (CWE-22)
  const absDir = resolvePath(outDir);
  const name = basename(inputPath);
  const outName = outputBasename(name);
  return {
    discard: false,
    file: `${absDir}/${outName}`,
    report: `${absDir}/${name}.report.xml`,
    // Archive inputs return their report as a nested zip — written with a
    // `.report.zip` suffix to avoid clashing with the rebuilt `<basename>`.
    reportAlt: `${absDir}/${name}.report.zip`,
    // Report-only response with a JSON body (response-content=noRebuiltFile).
    reportJson: `${absDir}/${name}.report.json`,
    // True iff the on-disk name differs from the input basename (7z/rar case).
    renamed: outName !== name,
  };
}

function pickHeader(headers, ...names) {
  for (const n of names) {
    const v = headers.get(n);
    if (v != null) return v;
  }
  return null;
}

// Halo emits these with the X-prefix; legacy deployments drop it. The
// file-type header is X-Filetype (no hyphen) — x-file-type is a legacy spelling.
function echoHeaders(headers) {
  const groups = [
    ["processing-status", ["x-processing-status", "processing-status"]],
    ["processing-id",     ["x-processing-id",     "processing-id"]],
    ["applied-policy",    ["x-applied-policy",    "applied-policy"]],
    ["file-type",         ["x-filetype", "filetype", "x-file-type", "file-type"]],
  ];
  for (const [label, variants] of groups) {
    const v = pickHeader(headers, ...variants);
    if (v != null) console.error(`${label}: ${sanitise(v, 256)}`);
  }
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// 'rebuilt'/'allowed' = clean; '206' or any other status = not clean.
function classifyVerdict(status, processingStatus) {
  if (processingStatus != null && !SUCCESS_STATUSES.has(String(processingStatus).toLowerCase())) return "failed";
  if (status === 206) return "partial";
  return "ok";
}

// fetch with manual redirect handling: re-validate every hop against the SSRF
// allow-list and strip the Authorization header on any cross-origin redirect so
// the bearer token can't be bounced to an attacker-chosen host. (CWE-918)
async function fetchSafe(url, init) {
  const allowRedirects = env.HALO_ALLOW_REDIRECTS === "1";
  const origin0 = new URL(url).origin;
  let currentUrl = url;
  let headers = { ...init.headers };
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    assertSafeUrl(currentUrl);
    await assertResolvedSafe(currentUrl);
    const controller = new AbortController();
    const t = setTimeout(() => controller.abort(), HTTP_TIMEOUT_MS);
    let resp;
    try {
      resp = await fetch(currentUrl, { ...init, headers, signal: controller.signal, redirect: "manual" });
    } finally {
      clearTimeout(t);
    }
    if (resp.status >= 300 && resp.status < 400 && resp.status !== 304) {
      const loc = resp.headers.get("location");
      if (!loc) return resp;
      if (!allowRedirects) {
        die(`refusing to follow ${resp.status} redirect (set HALO_ALLOW_REDIRECTS=1 to allow): ${currentUrl}`);
      }
      const next = new URL(loc, currentUrl).toString();
      if (new URL(next).origin !== origin0) {
        headers = { ...headers };
        delete headers.Authorization;  // never forward the token cross-origin
      }
      currentUrl = next;
      continue;
    }
    return resp;
  }
  die(`too many redirects (>${MAX_REDIRECTS})`);
}

async function postWithRetry(url, init) {
  for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
    let resp;
    try {
      resp = await fetchSafe(url, init);
    } catch (e) {
      if (attempt < MAX_ATTEMPTS) {
        console.error(`halo-protect: network error, retrying (${attempt + 1}/${MAX_ATTEMPTS}): ${e.message}`);
        await sleep(1000 * 2 ** (attempt - 1));
        continue;
      }
      die(`network error after ${MAX_ATTEMPTS} attempts: ${e.message}`);
    }

    if (resp.status === 201 || resp.status === 206) return resp;
    if (resp.status === 429 || (resp.status >= 500 && resp.status < 600)) {
      if (attempt < MAX_ATTEMPTS) {
        const ra = parseInt(resp.headers.get("retry-after") ?? "", 10);
        // Cap the server-controlled Retry-After so a hostile/broken server
        // can't park the client indefinitely (DoS).
        const capped = Number.isFinite(ra) ? Math.min(ra, MAX_RETRY_AFTER) : 2 ** (attempt - 1);
        if (Number.isFinite(ra) && ra > MAX_RETRY_AFTER) {
          console.error(`halo-protect: capping Retry-After ${ra}s to ${MAX_RETRY_AFTER}s`);
        }
        console.error(`halo-protect: got ${resp.status}, retrying (${attempt + 1}/${MAX_ATTEMPTS})`);
        await sleep(1000 * capped);
        continue;
      }
    }
    const body = await resp.text();
    console.error(`halo-protect: request failed with HTTP ${resp.status}`);
    console.error(sanitise(body));
    exit(1);
  }
  exit(1);
}

function isZip(buf) {
  return buf.length >= 4 && buf.subarray(0, 4).equals(ZIP_MAGIC);
}

// Classify a binary-mode response body as zip / xml / json / binary. Mirrors
// halo_cdr.py's _classify_body. Content-Type is the primary signal; first-bytes
// sniff is the fallback for servers that mislabel (e.g. application/octet-stream
// for an XML report when HALO_QUERY=response-content=noRebuiltFile is set).
function classifyBody(contentType, buf) {
  if (isZip(buf)) return "zip";
  const ct = (contentType || "").toLowerCase();
  const first4 = buf.subarray(0, 4).toString("utf8");
  // Skip ASCII whitespace before looking for { or [ — some servers emit a
  // BOM or leading newline before JSON.
  let i = 0;
  while (i < buf.length && (buf[i] === 0x20 || buf[i] === 0x09 || buf[i] === 0x0a || buf[i] === 0x0d)) i++;
  const firstNonSpace = i < buf.length ? buf[i] : 0;
  if (ct.includes("xml") || first4 === "<?xm") return "xml";
  if (ct.includes("json") || firstNonSpace === 0x7b /* { */ || firstNonSpace === 0x5b /* [ */) return "json";
  return "binary";
}

// Minimal zip reader: extracts named entries via central-directory scan.
// Supports stored (method 0) and deflate (method 8) — what Halo emits.
// Avoids a runtime dependency on a third-party zip library.
async function extractZipEntries(buf, wanted) {
  const EOCD_MAGIC = 0x06054b50;
  const CD_MAGIC   = 0x02014b50;
  const LF_MAGIC   = 0x04034b50;

  // Walk back from end to locate End-of-Central-Directory (max 65557 bytes).
  let eocd = -1;
  const lower = Math.max(0, buf.length - 65557);
  for (let i = buf.length - 22; i >= lower; i--) {
    if (buf.readUInt32LE(i) === EOCD_MAGIC) { eocd = i; break; }
  }
  if (eocd < 0) throw new Error("not a valid zip (no EOCD record)");

  const cdEntries = buf.readUInt16LE(eocd + 10);
  const cdOffset  = buf.readUInt32LE(eocd + 16);
  if (cdEntries > MAX_ZIP_ENTRIES) {
    throw new Error(`zip has ${cdEntries} entries, exceeds cap ${MAX_ZIP_ENTRIES}`);
  }

  // All header offsets/sizes below come from untrusted bytes — bounds-check
  // every read against buf.length before slicing or allocating, and refuse
  // entries that are oversized or wildly over-compressed (decompression bomb).
  const need = (off, n) => {
    if (off < 0 || off + n > buf.length) throw new Error("zip header out of bounds");
  };

  const wantedSet = new Set(wanted);
  const result = {};
  let p = cdOffset;
  for (let i = 0; i < cdEntries; i++) {
    need(p, 46);
    if (buf.readUInt32LE(p) !== CD_MAGIC) throw new Error("bad central directory entry");
    const method      = buf.readUInt16LE(p + 10);
    const compSize    = buf.readUInt32LE(p + 20);
    const uncompSize  = buf.readUInt32LE(p + 24);
    const nameLen     = buf.readUInt16LE(p + 28);
    const extraLen    = buf.readUInt16LE(p + 30);
    const commentLen  = buf.readUInt16LE(p + 32);
    const localHeader = buf.readUInt32LE(p + 42);
    need(p + 46, nameLen);
    const name = buf.slice(p + 46, p + 46 + nameLen).toString("utf8");
    p += 46 + nameLen + extraLen + commentLen;
    if (!wantedSet.has(name)) continue;

    if (uncompSize > MAX_OUTPUT_BYTES) {
      throw new Error(`zip entry ${name} uncompressed size ${uncompSize} exceeds cap ${MAX_OUTPUT_BYTES}`);
    }
    if (uncompSize / Math.max(compSize, 1) > MAX_COMPRESSION_RATIO) {
      throw new Error(`zip entry ${name} compression ratio exceeds ${MAX_COMPRESSION_RATIO}:1 (possible bomb)`);
    }

    need(localHeader, 30);
    if (buf.readUInt32LE(localHeader) !== LF_MAGIC) throw new Error("bad local header");
    const localNameLen  = buf.readUInt16LE(localHeader + 26);
    const localExtraLen = buf.readUInt16LE(localHeader + 28);
    const dataStart = localHeader + 30 + localNameLen + localExtraLen;
    need(dataStart, compSize);
    const compressed = buf.slice(dataStart, dataStart + compSize);

    let out;
    if (method === 0) out = compressed;
    else if (method === 8) out = await inflateRaw(compressed);
    else throw new Error(`unsupported zip method ${method} for ${name}`);
    if (out.length !== uncompSize) throw new Error(`size mismatch for ${name}`);
    result[name] = out;
  }
  return result;
}

async function callBinary({ input, outDir, policyName, policyFile, acceptPartial }) {
  const target = await resolveOutput(outDir, input);
  const url = buildUrl("/api/v3/cdr-file", policyName);

  const fileData = await readFile(input);
  const fd = new FormData();
  fd.append("file", new Blob([fileData], { type: "application/octet-stream" }), basename(input));
  if (policyFile) {
    const policyText = await readFile(policyFile, "utf8");
    try { JSON.parse(policyText); }
    catch (e) { die(`policy file ${policyFile}: ${e.message}`); }
    fd.append("ContentManagementPolicy", policyText);
  }

  const resp = await postWithRetry(url, {
    method: "POST",
    headers: { ...authHeader(), Accept: "application/octet-stream", "User-Agent": USER_AGENT },
    body: fd,
  });

  const verdict = classifyVerdict(resp.status, pickHeader(resp.headers, "x-processing-status", "processing-status"));
  const buf = Buffer.from(await resp.arrayBuffer());
  if (buf.length > MAX_OUTPUT_BYTES) {
    die(`refusing response body: ${buf.length} bytes exceeds cap ${MAX_OUTPUT_BYTES} (set HALO_MAX_OUTPUT_BYTES to override)`);
  }
  // A failed verdict means the bytes are NOT a clean rebuild — save the report
  // but never write them as the cleaned file.
  const writeClean = verdict !== "failed";

  // Verdict-only response: both response-content suppressors set, server
  // returned 2xx with no body. Caller wants the headers (e.g. X-Filetype for
  // file-type detection) — writing a 0-byte file would be misleading.
  if (buf.length === 0) {
    echoHeaders(resp.headers);
    console.error("halo-protect: verdict-only response (no body) — file-type is in the response headers");
    finishVerdict(verdict, acceptPartial);
    return;
  }

  let failureMsg = null;
  const kind = classifyBody(resp.headers.get("content-type"), buf);
  if (kind === "xml") {
    if (!target.discard) {
      await writeFile(target.report, buf);
      console.error(`halo-protect: report-only response saved to ${target.report}`);
    }
  } else if (kind === "json") {
    if (!target.discard) {
      await writeFile(target.reportJson, buf);
      console.error(`halo-protect: report-only response saved to ${target.reportJson}`);
    }
  } else if (kind === "zip") {
    const name = basename(input);
    // Halo names entries by the OUTPUT filename — adds `.zip` for 7z/rar
    // inputs, unchanged otherwise.
    const outName = outputBasename(name);
    // Report entry shape depends on input. Single-file inputs produce
    // `report/<basename>.report.xml`; archive inputs produce
    // `report/<output_basename>` — itself a zip of per-file reports + manifest.
    const reportXmlEntry = `report/${outName}.report.xml`;
    const reportZipEntry = `report/${outName}`;
    const wanted = [`clean/${outName}`, reportXmlEntry, reportZipEntry];
    const entries = await extractZipEntries(buf, wanted);
    const rebuilt = entries[`clean/${outName}`];
    const reportBytes = entries[reportXmlEntry] ?? entries[reportZipEntry];
    const reportDest = entries[reportXmlEntry] ? target.report : target.reportAlt;

    if (rebuilt) {
      if (!target.discard) {
        if (writeClean) {
          await writeFile(target.file, rebuilt);
          if (target.renamed) {
            console.error(`halo-protect: '${name}' (7z/rar) was rebuilt as a zip; saved to ${target.file}`);
          }
        }
        if (reportBytes) await writeFile(reportDest, reportBytes);
      }
    } else if (reportBytes) {
      if (!target.discard) await writeFile(reportDest, reportBytes);
      failureMsg = target.discard
        ? "no rebuilt file in response; analysis report present but output discarded"
        : `no rebuilt file in response; analysis report saved to ${reportDest}`;
    } else {
      die(`zip response missing clean/${outName} and any report`);
    }
  } else if (kind === "binary" && writeClean && !target.discard) {
    await writeFile(target.file, buf);
  }

  echoHeaders(resp.headers);
  if (failureMsg) die(failureMsg);
  finishVerdict(verdict, acceptPartial);
}

// Translate the verdict into an exit decision shared by both modes.
function finishVerdict(verdict, acceptPartial) {
  if (verdict === "failed") {
    die("Halo processing-status is not a clean rebuild (Failed/Error): " +
        "refusing to present output as clean");
  }
  if (verdict === "partial") {
    console.error("halo-protect: partial content (206) — file rebuilt with caveats. " +
      "Output written; inspect the analysis report. Pass --accept-partial to treat as success.");
    if (!acceptPartial) exit(EXIT_PARTIAL);
  }
}

async function callBase64({ input, outDir, policyName, policyFile, acceptPartial }) {
  const target = await resolveOutput(outDir, input);
  const url = buildUrl("/api/v3/cdr", policyName);

  const fileBytes = await readFile(input);
  const payload = {
    base64: fileBytes.toString("base64"),
    fileName: basename(input),
    password: null,
  };
  if (policyFile) {
    const policyText = await readFile(policyFile, "utf8");
    try { payload.contentManagementPolicyDetail = JSON.parse(policyText); }
    catch (e) { die(`policy file ${policyFile}: ${e.message}`); }
  }

  const resp = await postWithRetry(url, {
    method: "POST",
    headers: {
      ...authHeader(),
      Accept: "application/json",
      "Content-Type": "application/json",
      "User-Agent": USER_AGENT,
    },
    body: JSON.stringify(payload),
  });

  let data;
  try { data = await resp.json(); }
  catch (e) { die(`server returned malformed JSON on success (${resp.status}): ${e.message}`); }

  const rebuilt = data?.rebuiltFile?.content;
  const reportContent = data?.analysisReport?.content;
  // Server tells us the report's content type explicitly — use it to pick
  // .report.xml vs .report.json. Defaults to xml.
  const reportCt = (data?.analysisReport?.contentType ?? "").toLowerCase();
  const fileType = data?.fileType;
  const verdict = classifyVerdict(resp.status, data?.processingStatus);
  const writeClean = verdict !== "failed";

  if (!target.discard) {
    if (rebuilt && writeClean) {
      const decoded = Buffer.from(rebuilt, "base64");
      if (decoded.length > MAX_OUTPUT_BYTES) {
        die(`refusing rebuilt file: ${decoded.length} bytes exceeds cap ${MAX_OUTPUT_BYTES} (set HALO_MAX_OUTPUT_BYTES to override)`);
      }
      await writeFile(target.file, decoded);
    }
    if (reportContent) {
      const reportDest = reportCt.includes("json") ? target.reportJson : target.report;
      await writeFile(reportDest, Buffer.from(reportContent, "base64"));
      if (!rebuilt) console.error(`halo-protect: report-only response saved to ${reportDest}`);
    }
  }
  if (!rebuilt && !reportContent) {
    // Verdict-only: caller requested both suppressors (file-type detection).
    console.error("halo-protect: verdict-only response (no body) — file-type is in the response headers");
  }
  console.error(
    `halo-protect: processingId=${sanitise(String(data?.processingId ?? "?"), 128)} ` +
    `status=${sanitise(String(data?.processingStatus ?? "unknown"), 64)}`,
  );
  if (fileType) console.error(`file-type: ${sanitise(String(fileType), 64)}`);
  echoHeaders(resp.headers);
  finishVerdict(verdict, acceptPartial);
}

const args = parseArgs();
try {
  await readFile(args.input); // existence check (rejects directories cleanly too)
} catch (e) {
  die(`cannot read input: ${args.input} (${e.message})`);
}
if (args.policyFile) {
  try { await readFile(args.policyFile); }
  catch (e) { die(`cannot read policy file: ${args.policyFile} (${e.message})`); }
}

if (args.mode === "binary") await callBinary(args);
else                        await callBase64(args);
