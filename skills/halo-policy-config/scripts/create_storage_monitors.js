#!/usr/bin/env node
// Bulk-create Halo storage monitors from a CSV — Node wrapper.
// Equivalent to create_storage_monitors.py for environments without Python.
//
// Usage:
//   node create_storage_monitors.js <csvFile> [--dry-run]
//
// CSV format (header row required):
//   provider,resourceId,policyName,rootId
//   sharepoint,b!abc123...,strict-finance,site-id-here
//   onedrive,user-graph-object-id,balanced,
//   outlook,user-graph-object-id,strict-finance,tenant-id-here
//
// Env: HALO_BASE_URL, HALO_TOKEN (or HALO_BASIC_AUTH)
//
// Requires Node 18+ for built-in fetch. No npm packages.

import { readFile } from "node:fs/promises";
import { existsSync, readFileSync } from "node:fs";
import { argv, env, exit } from "node:process";
import { Buffer } from "node:buffer";
import net from "node:net";

// Load .env from CWD if present, then .claude/.env as a fallback. Does not
// override variables already set in the process env, so settings.local.json,
// shell exports, and CI secrets still win.
//
// Runs unconditionally on every invocation. If you don't want auto-loading in
// this environment, don't put a `.env` in CWD or `.claude/`.
function _loadDotenv() {
  for (const path of [".env", ".claude/.env"]) {
    if (!existsSync(path)) continue;
    const text = readFileSync(path, "utf8").replace(/^\uFEFF/, "");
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

const PROVIDER_ROUTE = {
  sharepoint: "api/sharepoint/v1.0/monitors",
  onedrive:   "api/onedrive/v1.0/monitors",
  // Outlook controller uses a capital O in its route attribute.
  outlook:    "api/Outlook/v1.0/monitors",
};
const HTTP_TIMEOUT_MS = 30_000;
const EXPECTED_HEADER = "provider,resourceId,policyName,rootId";
// redirect: 'error' refuses 30x responses; the SSRF guard runs on the base URL
// but is not re-applied to redirect targets, so following them could route
// credentials to an attacker-chosen host. (CWE-918)
// Set HALO_ALLOW_REDIRECTS=1 to opt in (e.g. behind load balancers, vanity URLs).
const REDIRECT_MODE = env.HALO_ALLOW_REDIRECTS === "1" ? "follow" : "error";

function die(msg, code = 1) {
  console.error(`create_storage_monitors: ${msg}`);
  exit(code);
}

// Validate URL scheme and destination address before making outbound requests.
// Mirrors create_storage_monitors.py's _assert_safe_url. Hostnames pass
// through here; DNS resolution happens inside fetch and is not re-checked
// (DNS rebinding is a known limitation in the Node runtime). (CWE-918, CWE-939)
//
// Opt-outs (set in the environment):
//   HALO_ALLOW_HTTP=1               permit http:// URLs
//   HALO_ALLOW_PRIVATE_NETWORKS=1   permit RFC1918/loopback (on-prem Halo)
//   HALO_ALLOW_REDIRECTS=1          follow 30x redirects (load balancers, vanity URLs)
//
// Cloud IMDS (169.254.169.254) is ALWAYS blocked regardless of any flag.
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
  // Cloud IMDS — always blocked
  if (host === "169.254.169.254") {
    die(`URL targets cloud metadata service (IMDS) — always blocked: ${url}`);
  }
  if (!allowPrivate) {
    const fam = net.isIP(host);
    if (fam === 4) {
      const [a, b] = host.split(".").map(Number);
      if (a === 127) die(`URL targets private/reserved address (set HALO_ALLOW_PRIVATE_NETWORKS=1 for on-prem): ${url}`);
      if (a === 10)  die(`URL targets private/reserved address (set HALO_ALLOW_PRIVATE_NETWORKS=1 for on-prem): ${url}`);
      if (a === 172 && b >= 16 && b <= 31)  die(`URL targets private/reserved address (set HALO_ALLOW_PRIVATE_NETWORKS=1 for on-prem): ${url}`);
      if (a === 192 && b === 168) die(`URL targets private/reserved address (set HALO_ALLOW_PRIVATE_NETWORKS=1 for on-prem): ${url}`);
      if (a === 169 && b === 254) die(`URL targets private/reserved address (set HALO_ALLOW_PRIVATE_NETWORKS=1 for on-prem): ${url}`);
      if (a === 100 && b >= 64 && b <= 127) die(`URL targets private/reserved address (set HALO_ALLOW_PRIVATE_NETWORKS=1 for on-prem): ${url}`);
    } else if (fam === 6) {
      const lower = host.toLowerCase();
      if (lower === "::1")              die(`URL targets private/reserved address (set HALO_ALLOW_PRIVATE_NETWORKS=1 for on-prem): ${url}`);
      if (lower.startsWith("fe80:"))    die(`URL targets private/reserved address (set HALO_ALLOW_PRIVATE_NETWORKS=1 for on-prem): ${url}`);
      if (/^f[cd][0-9a-f]{2}:/.test(lower)) die(`URL targets private/reserved address (set HALO_ALLOW_PRIVATE_NETWORKS=1 for on-prem): ${url}`);
    }
  }
}

function parseArgs() {
  let csv = null;
  let dryRun = false;
  for (const a of argv.slice(2)) {
    if (a === "--dry-run") dryRun = true;
    else if (a.startsWith("-")) die(`unknown option: ${a}`, 2);
    else if (csv == null) csv = a;
    else die("too many positional arguments", 2);
  }
  if (!csv) die("usage: node create_storage_monitors.js <csvFile> [--dry-run]", 2);
  return { csv, dryRun };
}

function authHeader() {
  if (env.HALO_TOKEN) return { Authorization: `Bearer ${env.HALO_TOKEN}` };
  if (env.HALO_BASIC_AUTH) {
    return { Authorization: "Basic " + Buffer.from(env.HALO_BASIC_AUTH, "utf8").toString("base64") };
  }
  die("no credentials: set HALO_TOKEN or HALO_BASIC_AUTH");
}

function baseUrl() {
  const u = env.HALO_BASE_URL;
  if (!u) die("HALO_BASE_URL not set — see references/auth.md");
  const trimmed = u.replace(/\/$/, "");
  assertSafeUrl(trimmed);
  return trimmed;
}

// Minimal RFC-4180-ish CSV row reader. Handles double-quoted fields with
// embedded commas and "" escape. Sufficient for Graph IDs which usually
// contain neither, but defensive against quoted values appearing later.
function parseCsvRow(line) {
  const out = [];
  let i = 0;
  while (i <= line.length) {
    let field = "";
    if (line[i] === "\"") {
      i++;
      while (i < line.length) {
        if (line[i] === "\"") {
          if (line[i + 1] === "\"") { field += "\""; i += 2; }
          else { i++; break; }
        } else {
          field += line[i++];
        }
      }
    } else {
      while (i < line.length && line[i] !== ",") field += line[i++];
    }
    out.push(field);
    if (line[i] === ",") { i++; continue; }
    break;
  }
  return out;
}

async function readCsvGroups(path) {
  let text;
  try { text = await readFile(path, "utf8"); }
  catch (e) { die(`cannot read CSV: ${path} (${e.message})`); }

  const lines = text.split(/\r?\n/).filter((l) => l.length > 0);
  if (lines.length === 0) die("CSV is empty");

  const header = lines[0];
  if (header !== EXPECTED_HEADER)
    die(`CSV header must be exactly: ${EXPECTED_HEADER} (got: ${header})`);

  const groups = new Map(); // key "provider|rootId" -> { provider, rootId, monitors: [] }
  for (let i = 1; i < lines.length; i++) {
    const cells = parseCsvRow(lines[i]).map((s) => s.trim());
    if (cells.length < 4) die(`row ${i + 1}: expected 4 columns, got ${cells.length}`);
    const provider = cells[0].toLowerCase();
    const resourceId = cells[1];
    const policyName = cells[2] || "default";
    const rootId = cells[3];
    if (!(provider in PROVIDER_ROUTE)) die(`row ${i + 1}: unknown provider: ${provider}`);
    if (!resourceId) die(`row ${i + 1}: empty resourceId`);
    const key = `${provider}|${rootId}`;
    if (!groups.has(key)) groups.set(key, { provider, rootId, monitors: [] });
    groups.get(key).monitors.push({ resourceId, policyName });
  }
  return groups;
}

async function withTimeout(promiseFactory) {
  const controller = new AbortController();
  const t = setTimeout(() => controller.abort(), HTTP_TIMEOUT_MS);
  try { return await promiseFactory(controller.signal); }
  finally { clearTimeout(t); }
}

async function main() {
  const { csv, dryRun } = parseArgs();
  const auth = authHeader();
  const base = baseUrl();
  const groups = await readCsvGroups(csv);

  let fail = 0;
  for (const { provider, rootId, monitors } of groups.values()) {
    const url = `${base}/${PROVIDER_ROUTE[provider]}`;
    const body = rootId
      ? { rootId, monitors }
      : { monitors };

    console.error("");
    console.error(`[${provider}] ${monitors.length} monitor(s) -> ${url}`);
    if (dryRun) {
      console.log(JSON.stringify(body, null, 2));
      continue;
    }

    let resp;
    try {
      resp = await withTimeout((signal) =>
        fetch(url, {
          method: "POST",
          headers: { ...auth, "Content-Type": "application/json" },
          body: JSON.stringify(body),
          signal,
          redirect: REDIRECT_MODE,
        }),
      );
    } catch (e) {
      fail++;
      console.error(`  FAILED (network): ${e.message}`);
      continue;
    }

    if (resp.ok) {
      console.error(`  ok (${resp.status})`);
    } else {
      fail++;
      let payload = await resp.text();
      try { payload = JSON.stringify(JSON.parse(payload)); } catch { /* leave as text */ }
      console.error(`  FAILED (${resp.status}): ${payload}`);
    }
  }

  if (fail > 0) {
    console.error("");
    console.error(`${fail} group(s) failed.`);
    exit(1);
  }
}

await main();
