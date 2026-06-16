# Halo authentication

Halo accepts two auth schemes on every API. The user's deployment will have one configured — try Bearer first, fall back to Basic if the user provides username/password.

## Bearer (preferred)

```
Authorization: Bearer <token>
```

Token format is JWT. Halo extracts the `appid` claim as the user/app identifier. Tokens are issued by the identity provider configured at deployment time (commonly Keycloak, Microsoft Entra ID, or AWS Cognito — varies by deployment).

Where to get a token: ask the user. Common patterns:

- **Keycloak / OIDC** — `POST {idp_url}/realms/{realm}/protocol/openid-connect/token` with `grant_type=client_credentials` or `password`.
- **Entra ID** — `POST https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token` with the Halo app registration's client ID + secret.
- **Static** — some test deployments use a long-lived bearer issued by Halo's portal admin.

Do not script the token-fetch flow without confirming the IdP type. Ask first.

## Basic

```
Authorization: Basic <base64(username:password)>
```

Halo extracts the username portion as the user identifier. Use this for quick admin scripts when the deployment has Basic enabled. Avoid in long-lived integrations — Bearer is more auditable.

## Storing credentials in the user's environment

When the user asks you to "remember" credentials for a session, prefer environment variables over inline secrets:

```powershell
# PowerShell
$env:HALO_BASE_URL = "https://halo.customer.example.com"
$env:HALO_TOKEN = "<token>"
```

```bash
# bash
export HALO_BASE_URL="https://halo.customer.example.com"
export HALO_TOKEN="<token>"
```

The helper scripts under `scripts/` read these env vars by default. Never write secrets to files in the repo.

## Common auth failures

| Symptom | Likely cause |
|---|---|
| 401 with no body | No `Authorization` header, or header malformed |
| 401 with "invalid_token" | Expired bearer; refetch from IdP |
| 401 with "audience mismatch" | Token issued for a different Halo deployment / app reg |
| 403 with body present | Auth succeeded but the principal lacks the role for this action — check Halo portal API role mapping |
| 429 | Rate limited; back off and retry. Bearer-authed requests have higher limits than anonymous |

## Roles

Halo has API role mapping (see Halo deployment docs `Authentication > API roles to action mapping`). Policy mutation typically requires `PolicyAdmin` or equivalent; storage-monitor changes typically require `StorageMonitorAdmin`. If you get 403 on a write, the user's token has read-only scope.
