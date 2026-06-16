# Authentication — Halo Protect

The Halo synchronous v3 API accepts either **HTTP Bearer** (preferred) or **HTTP Basic**. Pick whichever the deployment is configured for.

## Required env vars

| Name | Purpose |
|---|---|
| `HALO_BASE_URL` | Deployment base URL, e.g. `https://halo.customer.example.com`. No trailing slash. **Always required.** |
| `HALO_TOKEN` | Bearer token. Sent as `Authorization: Bearer ${HALO_TOKEN}`. |
| `HALO_BASIC_AUTH` | Alternative: `username:password`. Sent as `Authorization: Basic <base64(user:pass)>`. |

Set `HALO_TOKEN` **or** `HALO_BASIC_AUTH`. If both are set, Bearer is used.

## Setting credentials

Prefer environment variables, not inline arguments — argv is visible in process listings on shared hosts.

```powershell
# PowerShell
$env:HALO_BASE_URL = "https://halo.customer.example.com"
$env:HALO_TOKEN    = "<bearer-jwt>"
```

```bash
# bash
export HALO_BASE_URL="https://halo.customer.example.com"
export HALO_TOKEN="<bearer-jwt>"
```

## Bearer

Token format is JWT. Halo extracts the `appid` claim as the user/app identifier for tracing. Tokens are issued by the identity provider configured at deployment time (commonly Keycloak, Microsoft Entra ID, or AWS Cognito — varies by deployment).

Tokens expire. The wrapper does not refresh — on 401 it surfaces the error and exits. Re-issue and re-export, then re-run.

## Basic

Used for quick scripts and CI tasks. Halo extracts the username for logging. Avoid in long-lived integrations — Bearer is more auditable, and Basic transmits a base64-encoded password (trivially reversible). Halo enforces HTTPS, so the password is encrypted in transit, but the credential material itself is weaker.

## Obtaining credentials

Deployment-specific. Ask the Halo administrator for:

- The base URL.
- Either a bearer token (often OIDC client-credentials issued, short-lived) or a service-account username + password.

Common patterns are documented in the `halo-workflow-integration` skill's `references/auth.md`, including OIDC and Entra ID token-fetch endpoints.

## Failure modes

| Symptom | Cause |
|---|---|
| 401, no body | Header missing or malformed |
| 401, "invalid_token" / "expired" | Token expired; re-issue |
| 401, "audience mismatch" | Token issued for a different deployment |
| 403 with body | Authenticated but lacks the CDR role; ask the admin |
| 429 | Rate limited |

## What not to do

- Never paste the token or password into chat, logs, or examples. Never commit them.
- Don't pass credentials on the command line (visible in `ps`). The wrapper reads them from env vars.
- Don't reuse a production credential in a dev script that writes output to shared storage.

## SSRF protection flags

| Variable | Default | Purpose |
|---|---|---|
| `HALO_ALLOW_HTTP` | unset (HTTPS enforced) | Set to `1` to permit HTTP URLs — use in dev environments or behind TLS-terminating proxies |
| `HALO_ALLOW_PRIVATE_NETWORKS` | unset (private IPs blocked) | Set to `1` to allow RFC1918/loopback addresses — required for on-prem or local Halo deployments |
| `HALO_ALLOW_REDIRECTS` | unset (redirects blocked) | Set to `1` to re-enable redirect following — for deployments behind load balancers, vanity URLs, or HTTP→HTTPS upgraders |

Cloud IMDS endpoints (`169.254.169.254`, `fd00:ec2::`) are always blocked regardless of these flags.

## If you persist credentials to a file

For local convenience you may want to keep credentials in a dotenv-style file and source them per shell. If you do:

- **Lock the file's permissions.** POSIX: `chmod 600 halo.env`. Windows / NTFS: remove inherited ACLs and grant read access only to your user account. Default permissions on a typical home directory are often too permissive for shared machines.
- **Add it to `.gitignore`** (and any equivalent for your tooling) before you ever populate it. Easier to be careful up-front than to scrub history later.
- Keep the file out of cloud-synced folders (OneDrive/Dropbox/iCloud) unless you've verified the sync target encrypts at rest and is itself access-controlled to you only.
- Treat the file as you would any other secret — if it ends up in a backup, on a shared drive, or in `dotfiles` you publish, the token is compromised; rotate immediately.
