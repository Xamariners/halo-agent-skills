#!/usr/bin/env node
// Halo policy CRUD — Node wrapper for the Halo administrative API.
// Equivalent to apply_policy.py for environments without Python.
//
// Usage:
//   node apply_policy.js <schema> <policyName> [bodyFile] [--mode MODE] [--dry-run]
//
// Schemas: syncapiv1 | icapv1 | xmlvalidationv1
// Modes:   create (default) | update | reset | get | delete
//
// Env:
//   HALO_BASE_URL    required, e.g. https://halo.customer.example.com
//   HALO_TOKEN       Bearer JWT (preferred)
//   HALO_BASIC_AUTH  Alternative: "user:pass"
//
// Auto-detects schema-prefixed vs flat routing. Use --dry-run to preview the
// request.
//
// Mutating the `default` policy is permitted but should be guarded at the
// agent/SKILL.md layer — it is the deployment-wide fallback used by every CDR
// consumer that does not pass a `policyName=` query parameter.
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

const SCHEMAS = {
  syncapiv1: "policies",
  icapv1: "profiles",
  xmlvalidationv1: "xml-policies",
};
const MODES = new Set(["create", "update", "reset", "get", "delete"]);
const HTTP_TIMEOUT_MS = 30_000;
// redirect: 'error' refuses 30x responses; the SSRF guard runs on the base URL
// but is not re-applied to redirect targets, so following them could route
// credentials to an attacker-chosen host. (CWE-918)
// Set HALO_ALLOW_REDIRECTS=1 to opt in (e.g. behind load balancers, vanity URLs).
const REDIRECT_MODE = env.HALO_ALLOW_REDIRECTS === "1" ? "follow" : "error";

function die(msg, code = 1) {
  console.error(`apply_policy: ${msg}`);
  exit(code);
}

// Validate URL scheme and destination address before making outbound requests.
// Mirrors apply_policy.py's _assert_safe_url. Hostnames pass through here;
// DNS resolution happens inside fetch and is not re-checked (DNS rebinding is
// a known limitation in the Node runtime). (CWE-918, CWE-939)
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
  const positional = [];
  let mode = "create";
  let dryRun = false;
  const a = argv.slice(2);
  for (let i = 0; i < a.length; i++) {
    if (a[i] === "--mode" && i + 1 < a.length) mode = a[++i];
    else if (a[i].startsWith("--mode=")) mode = a[i].slice("--mode=".length);
    else if (a[i] === "--dry-run") dryRun = true;
    else if (a[i].startsWith("-")) die(`unknown option: ${a[i]}`, 2);
    else positional.push(a[i]);
  }
  if (positional.length < 2 || positional.length > 3) {
    die("usage: node apply_policy.js <schema> <policyName> [bodyFile] [--mode MODE] [--dry-run]", 2);
  }
  const [schema, policyName, bodyFile = null] = positional;
  if (!(schema in SCHEMAS)) die(`schema must be one of: ${Object.keys(SCHEMAS).join(", ")}`, 2);
  if (!MODES.has(mode)) die(`mode must be one of: ${[...MODES].join(", ")}`, 2);
  if ((mode === "create" || mode === "update") && !bodyFile) die(`bodyFile is required for ${mode}`, 2);
  return { schema, policyName, bodyFile, mode, dryRun };
}

function authHeader() {
  if (env.HALO_TOKEN) return { Authorization: `Bearer ${env.HALO_TOKEN}`, _redacted: "Bearer <redacted>" };
  if (env.HALO_BASIC_AUTH) {
    return {
      Authorization: "Basic " + Buffer.from(env.HALO_BASIC_AUTH, "utf8").toString("base64"),
      _redacted: "Basic <redacted>",
    };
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

async function withTimeout(promiseFactory) {
  const controller = new AbortController();
  const t = setTimeout(() => controller.abort(), HTTP_TIMEOUT_MS);
  try { return await promiseFactory(controller.signal); }
  finally { clearTimeout(t); }
}

async function detectRouting(base, auth) {
  try {
    const r = await withTimeout((signal) =>
      fetch(`${base}/api/v1/schemas`, { headers: { Authorization: auth.Authorization }, signal, redirect: REDIRECT_MODE }),
    );
    return r.status === 200 ? "schema" : "flat";
  } catch {
    return "flat";
  }
}

function policyUrl(base, routing, schema, policyName) {
  const enc = encodeURIComponent(policyName);
  if (routing === "schema") return `${base}/api/v1/schemas/${schema}/policies/${enc}`;
  return `${base}/api/v1/${SCHEMAS[schema]}/${enc}`;
}

async function main() {
  const { schema, policyName, bodyFile, mode, dryRun } = parseArgs();
  const auth = authHeader();
  const base = baseUrl();

  let body = null;
  if (mode === "create" || mode === "update") {
    let text;
    try { text = await readFile(bodyFile, "utf8"); }
    catch (e) { die(`cannot read body file ${bodyFile}: ${e.message}`); }
    try { body = JSON.parse(text); }
    catch (e) { die(`body file ${bodyFile} is not valid JSON: ${e.message}`); }
  }

  const routing = await detectRouting(base, auth);
  console.error(`[apply_policy] routing=${routing} schema=${schema} policy=${policyName} mode=${mode}`);
  const url = policyUrl(base, routing, schema, policyName);

  let method, finalUrl, hasBody = false;
  switch (mode) {
    case "get":    method = "GET";    finalUrl = url; break;
    case "delete": method = "DELETE"; finalUrl = url; break;
    case "reset":  method = "PUT";    finalUrl = `${url}/reset`; break;
    case "create": method = "POST";   finalUrl = url; hasBody = true; break;
    case "update": method = "PUT";    finalUrl = url; hasBody = true; break;
  }

  if (dryRun) {
    console.error(`[dry-run] ${method} ${finalUrl}`);
    console.error(`[dry-run] Authorization: ${auth._redacted}`);
    if (hasBody) {
      console.error("[dry-run] body:");
      console.log(JSON.stringify(body, null, 2));
    }
    return;
  }

  const headers = { Authorization: auth.Authorization };
  let bodyText;
  if (hasBody) {
    headers["Content-Type"] = "application/json";
    bodyText = JSON.stringify(body);
  }

  let resp;
  try {
    resp = await withTimeout((signal) =>
      fetch(finalUrl, { method, headers, body: bodyText, signal, redirect: REDIRECT_MODE }),
    );
  } catch (e) {
    die(`network error: ${e.message}`);
  }

  if (!resp.ok) {
    const txt = await resp.text();
    console.error(`HTTP ${resp.status} on ${method} ${finalUrl}`);
    console.error(txt);
    exit(1);
  }

  if (mode === "get") {
    const text = await resp.text();
    if (!text) return;
    try { console.log(JSON.stringify(JSON.parse(text), null, 2)); }
    catch { console.log(text); }
    return;
  }
  if (mode === "delete" || mode === "reset") {
    console.error(`${method} ${finalUrl} -> ${resp.status}`);
    return;
  }
  console.error(`${method} ${finalUrl} -> ${resp.status}`);
  const text = await resp.text();
  if (text) {
    try { console.log(JSON.stringify(JSON.parse(text), null, 2)); }
    catch { console.log(text); }
  }
}

await main();
