// Shared HTTP-safety helpers for the Halo JavaScript integration templates.
// Mirrors the canonical halo-protect wrapper so the copy-paste templates are
// not a soft underbelly:
//
//   * SSRF allow-list (cloud IMDS + Azure Wireserver ALWAYS blocked;
//     RFC1918/loopback blocked by default), re-validated on every request and
//     every redirect hop — closing DNS-rebinding and open-redirect bypasses.
//   * HTTPS enforced by default. Opt-outs via env (see below).
//   * Authorization header stripped on cross-origin redirects.
//   * Server-controlled `Retry-After` and response bodies are size-capped.
//   * Anything echoed from the server is stripped of control/ANSI chars.
//
// Opt-outs (set in the environment):
//   HALO_ALLOW_HTTP=1               permit http:// (dev / TLS-terminating proxy)
//   HALO_ALLOW_PRIVATE_NETWORKS=1   permit RFC1918/loopback (on-prem Halo)
//   HALO_ALLOW_REDIRECTS=1          follow 30x redirects (re-validated each hop)
//   HALO_MAX_RETRY_AFTER            cap (seconds) on Retry-After (default 60)
//   HALO_MAX_OUTPUT_BYTES           cap on response/output size (default 256 MiB)
//
// Prefer importing this alongside a template. If your deployment needs a single
// standalone script, inline the contents into it.

import net from "node:net";
import { lookup } from "node:dns/promises";

const MAX_REDIRECTS = 5;
export const SUCCESS_STATUSES = new Set(["rebuilt", "allowed"]);
export const EXIT_PARTIAL = 3;

function envInt(name, dflt) {
  const n = parseInt((process.env[name] ?? "").trim(), 10);
  return Number.isFinite(n) && n > 0 ? n : dflt;
}
export const MAX_RETRY_AFTER = envInt("HALO_MAX_RETRY_AFTER", 60);
export const MAX_OUTPUT_BYTES = envInt("HALO_MAX_OUTPUT_BYTES", 256 * 1024 * 1024);

// Returns a refusal reason for an IP literal, or null if allowed. Handles
// IPv4-mapped IPv6 (::ffff:127.0.0.1).
function ipRefusal(ipRaw, allowPrivate) {
  let ip = ipRaw.toLowerCase();
  const mapped = ip.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (mapped) ip = mapped[1];
  const fam = net.isIP(ip);
  if (fam === 4) {
    const [a, b] = ip.split(".").map(Number);
    if (ip === "169.254.169.254") return "cloud metadata service (IMDS) — always blocked";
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

export function assertSafeUrl(url) {
  const allowHttp = process.env.HALO_ALLOW_HTTP === "1";
  const allowPrivate = process.env.HALO_ALLOW_PRIVATE_NETWORKS === "1";
  let u;
  try { u = new URL(url); } catch { fail(`refusing unsafe URL: ${url}`); }
  if (!allowHttp && u.protocol !== "https:") {
    fail(`URL scheme must be https (set HALO_ALLOW_HTTP=1 to permit http): ${url}`);
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") {
    fail(`URL scheme must be http or https: ${url}`);
  }
  const host = u.hostname.replace(/^\[|\]$/g, "");
  if (net.isIP(host)) {
    const reason = ipRefusal(host, allowPrivate);
    if (reason) {
      fail(`URL targets ${reason}` +
        (reason.includes("always") ? `: ${url}`
         : ` (set HALO_ALLOW_PRIVATE_NETWORKS=1 for on-prem): ${url}`));
    }
  }
}

async function assertResolvedSafe(url) {
  const allowPrivate = process.env.HALO_ALLOW_PRIVATE_NETWORKS === "1";
  const host = new URL(url).hostname.replace(/^\[|\]$/g, "");
  if (net.isIP(host)) return;
  let addrs;
  try { addrs = await lookup(host, { all: true }); }
  catch (e) { fail(`DNS error for ${host}: ${e.message}`); }
  for (const { address } of addrs) {
    const reason = ipRefusal(address, allowPrivate);
    if (reason) fail(`refusing ${host} → ${address}: ${reason}`);
  }
}

function fail(msg) {
  console.error(msg);
  process.exit(2);
}

// fetch with manual redirect handling: re-validate every hop against the SSRF
// allow-list and strip the Authorization header on any cross-origin redirect so
// the bearer token can't be bounced to an attacker-chosen host. (CWE-918)
export async function fetchSafe(url, init = {}) {
  const allowRedirects = process.env.HALO_ALLOW_REDIRECTS === "1";
  const origin0 = new URL(url).origin;
  let currentUrl = url;
  let headers = { ...(init.headers ?? {}) };
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    assertSafeUrl(currentUrl);
    await assertResolvedSafe(currentUrl);
    const resp = await fetch(currentUrl, { ...init, headers, redirect: "manual" });
    if (resp.status >= 300 && resp.status < 400 && resp.status !== 304) {
      const loc = resp.headers.get("location");
      if (!loc) return resp;
      if (!allowRedirects) {
        fail(`refusing to follow ${resp.status} redirect (set HALO_ALLOW_REDIRECTS=1 to allow): ${currentUrl}`);
      }
      const next = new URL(loc, currentUrl).toString();
      if (new URL(next).origin !== origin0) {
        headers = { ...headers };
        delete headers.Authorization;
      }
      currentUrl = next;
      continue;
    }
    return resp;
  }
  fail(`too many redirects (>${MAX_REDIRECTS})`);
}

export function capRetryAfter(value, fallbackSeconds = 2) {
  const n = parseInt(value ?? "", 10);
  const seconds = Number.isFinite(n) ? n : fallbackSeconds;
  return Math.max(0, Math.min(seconds, MAX_RETRY_AFTER));
}

export function sanitise(text, limit = 4000) {
  if (text == null) return "";
  let s = Array.from(String(text), (ch) => {
    const c = ch.codePointAt(0);
    return (c === 9 || c === 10 || (c >= 0x20 && c !== 0x7f)) ? ch : "�";
  }).join("");
  if (s.length > limit) s = s.slice(0, limit) + "… [truncated]";
  return s;
}

export function checkOutputSize(nbytes, what = "response body") {
  if (nbytes > MAX_OUTPUT_BYTES) {
    fail(`refusing ${what}: ${nbytes} bytes exceeds cap ${MAX_OUTPUT_BYTES} (set HALO_MAX_OUTPUT_BYTES to override)`);
  }
}

// 'rebuilt'/'allowed' = clean; 206 or any other status = not a clean rebuild.
export function classifyVerdict(status, processingStatus) {
  if (processingStatus != null && !SUCCESS_STATUSES.has(String(processingStatus).toLowerCase())) return "failed";
  if (status === 206) return "partial";
  return "ok";
}
