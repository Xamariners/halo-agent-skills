# Auth for workflow integrations

Halo's APIs (sync v3 CDR, async v1 CDR, XML validation, legacy v2) all accept **Bearer** or **Basic** auth. Pick whichever matches your deployment.

## Bearer

```
Authorization: Bearer <jwt>
```

Halo extracts the `appid` claim from the JWT for tracing/logging. Tokens come from the deployment's configured identity provider — Halo doesn't issue tokens itself; it validates them.

### Token-acquisition patterns

**OIDC client credentials (services calling Halo):**

```http
POST {idp_url}/realms/{realm}/protocol/openid-connect/token
Content-Type: application/x-www-form-urlencoded

grant_type=client_credentials&client_id=...&client_secret=...&scope=...
```

Returns `{ "access_token": "...", "expires_in": 3600 }`.

**Microsoft Entra ID:**

```http
POST https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token
Content-Type: application/x-www-form-urlencoded

grant_type=client_credentials&client_id=...&client_secret=...&scope={halo_app_id}/.default
```

**Static token:** some test deployments give long-lived tokens via the Halo portal. These are fine for prototypes, but production code should fetch fresh tokens.

### Refresh strategy

Tokens expire (commonly 1 hour). Three patterns work, in increasing complexity:

1. **Per-request fetch** — fetch a new token before every Halo call. Simple, slightly wasteful. Fine for low-volume code.
2. **Cache + refresh on 401** — keep the token, retry once on 401 with a fresh token. Works for most production code.
3. **Background refresh** — refresh the token a few minutes before expiry on a timer. Required for high-volume services to avoid latency spikes.

Generate code that matches the user's volume. Don't over-engineer for a prototype, don't under-engineer for a production pipeline.

## Basic

```
Authorization: Basic <base64(username:password)>
```

Useful for quick scripts and CI tasks. Halo extracts the username for logging. Avoid in long-lived services — Bearer is more auditable.

## Reading credentials safely

Generated code should read from environment variables or a secrets store. Never inline tokens in source. The patterns below try `HALO_TOKEN` (Bearer) first and fall back to `HALO_BASIC_AUTH` (`user:pass`) — matching the halo-protect wrappers, so the same env vars work across both skills.

```python
# Python
import os, base64
if os.environ.get("HALO_TOKEN"):
    AUTH = f"Bearer {os.environ['HALO_TOKEN']}"
elif os.environ.get("HALO_BASIC_AUTH"):
    AUTH = "Basic " + base64.b64encode(os.environ["HALO_BASIC_AUTH"].encode()).decode()
else:
    raise SystemExit("Set HALO_TOKEN or HALO_BASIC_AUTH.")
```

```javascript
// Node
const AUTH = process.env.HALO_TOKEN
  ? `Bearer ${process.env.HALO_TOKEN}`
  : process.env.HALO_BASIC_AUTH
    ? "Basic " + Buffer.from(process.env.HALO_BASIC_AUTH, "utf8").toString("base64")
    : (() => { throw new Error("Set HALO_TOKEN or HALO_BASIC_AUTH."); })();
```

```bash
# bash
if [[ -n "${HALO_TOKEN:-}" ]]; then
  AUTH="Bearer $HALO_TOKEN"
elif [[ -n "${HALO_BASIC_AUTH:-}" ]]; then
  AUTH="Basic $(printf '%s' "$HALO_BASIC_AUTH" | base64 -w0)"
else
  echo "Set HALO_TOKEN or HALO_BASIC_AUTH." >&2; exit 1
fi
```

```csharp
// C#
using System.Net.Http.Headers;
using System.Text;

var token = Environment.GetEnvironmentVariable("HALO_TOKEN");
var basic = Environment.GetEnvironmentVariable("HALO_BASIC_AUTH");
AuthenticationHeaderValue authHeader = !string.IsNullOrEmpty(token)
    ? new AuthenticationHeaderValue("Bearer", token)
    : !string.IsNullOrEmpty(basic)
        ? new AuthenticationHeaderValue("Basic",
            Convert.ToBase64String(Encoding.UTF8.GetBytes(basic)))
        : throw new InvalidOperationException("Set HALO_TOKEN or HALO_BASIC_AUTH.");
```

## Common failures

| Symptom | Likely cause |
|---|---|
| 401, no body | Header missing or malformed (e.g. `Bearer` without space, or `bearer` lowercase — Halo is case-insensitive but some proxies aren't) |
| 401, "invalid token" / "expired" | Token expired; refetch |
| 401, "audience mismatch" | Token issued for a different Halo deployment |
| 403 with response body | Authenticated but lacking the required role |
| 429 | Rate limited; back off and retry |

## Code-generation rule of thumb

If the user gives you a token directly without saying where it's from, assume it's a static bearer — generate code that reads it from env. If they say "we use Entra"/"Keycloak"/"Cognito", generate code that fetches a fresh token on demand using the matching IdP pattern.
