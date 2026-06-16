# Storage monitors (SharePoint, OneDrive, Outlook)

Storage monitors are Halo's automated ingestion: when a file is created or modified in a watched location, Halo applies a chosen engine policy and rebuilds it. Each monitor binds **one resource** (a SharePoint drive, a OneDrive user, an Outlook mailbox) to **one engine policy** (by `policyName`).

The defaults: monitors apply `policyName: "default"` if you don't specify one.

## Prerequisites

Halo's tenant connection to Microsoft Graph must already be set up — that's a one-time admin onboarding flow involving Entra ID app consent, not something this skill does. Confirm with `GET /api/graph/v1.0/tenant` first; if that 401s or 404s, the tenant isn't connected and the user needs to complete the setup in the Halo portal before any monitor calls will work.

## Routes per provider

The shape is similar across providers — a `/users` or `/sites` discovery endpoint, single-resource CRUD, and bulk CRUD over `/monitors`.

### SharePoint — `api/sharepoint/v1.0`

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/sites?skipToken=` | List SharePoint sites (paginated) |
| `GET` | `/sites/{siteId}/drives?skipToken=` | List drives (libraries) in a site |
| `POST` | `/sites/{siteId}/drives/{driveId}/monitors` | Create monitor for one drive |
| `PATCH` | `/sites/{siteId}/drives/{driveId}/monitors` | Update one monitor |
| `DELETE` | `/sites/{siteId}/drives/{driveId}/monitors` | Delete one monitor |
| `GET` | `/monitors?pageSize=&pageIndex=` | List all SharePoint monitors |
| `POST` | `/monitors` | Bulk create |
| `PATCH` | `/monitors` | Bulk patch |
| `DELETE` | `/monitors` | Bulk delete |
| `GET` | `/status` | Service status |

### OneDrive — `api/onedrive/v1.0`

| Method | Path |
|---|---|
| `GET` | `/users?search=&skipToken=` |
| `POST` | `/users/{userid}/monitors` |
| `PATCH` | `/users/{userid}/monitors` |
| `DELETE` | `/users/{userid}/monitors` |
| `GET` | `/monitors?pageSize=&pageIndex=` |
| `POST` | `/monitors` |
| `PATCH` | `/monitors` |
| `DELETE` | `/monitors` |
| `GET` | `/status` |

### Outlook — `api/Outlook/v1.0`

Note the capital `O` in `Outlook` — the route is case-sensitive.

| Method | Path |
|---|---|
| `GET` | `/users?search=&skipToken=` |
| `GET` | `/monitors?pageSize=&pageIndex=` |
| `POST` | `/monitors` |
| `PATCH` | `/monitors` |
| `DELETE` | `/monitors` |
| `GET` | `/status` |

Outlook does not have per-user single-resource endpoints — bulk only.

### Tenant — `api/graph/v1.0`

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/tenant` | Current tenant info |

## Single-monitor body — `MonitorStartParameters`

For `POST /sites/.../drives/.../monitors` and `POST /users/{userid}/monitors`. Body is optional; if omitted, the monitor uses `policyName: "default"`.

```json
{
  "policyName": "strict-finance"
}
```

That's the entire body. The resource (site/drive/user) is conveyed by the route, not the body.

## Bulk body — `CreateMonitorsRequest`

For `POST /api/{provider}/v1.0/monitors`. Shape:

```json
{
  "rootId": "<provider-specific-root-id>",
  "monitors": [
    { "resourceId": "<id>", "policyName": "strict-finance" },
    { "resourceId": "<id>", "policyName": "balanced" }
  ]
}
```

`rootId` is provider-specific:
- **SharePoint** — the `siteId` (drives belong to a site root)
- **OneDrive** — typically the tenant ID, or omitted depending on deployment
- **Outlook** — typically the tenant ID

When `rootId` is omitted, Halo applies a tenant-default root if the deployment supports it. If unsure, run a single-resource create first to confirm the deployment's expectations, then translate to bulk.

`PATCH` and `DELETE` bulk requests support `selectAll: true` to target every monitor in the provider. **Always confirm with the user before sending `selectAll: true`** — it can affect every monitored resource in one call, with no per-resource preview.

## Discovery flow (always do this first)

For SharePoint:

```
1. GET /api/sharepoint/v1.0/sites
   → pick siteId(s) the user means
2. GET /api/sharepoint/v1.0/sites/{siteId}/drives
   → pick driveId(s)
3. POST /api/sharepoint/v1.0/sites/{siteId}/drives/{driveId}/monitors
   body: { "policyName": "..." }
```

For OneDrive:

```
1. GET /api/onedrive/v1.0/users?search=alice
   → pick userid (the Graph user object id, not UPN)
2. POST /api/onedrive/v1.0/users/{userid}/monitors
   body: { "policyName": "..." }
```

For Outlook:

```
1. GET /api/Outlook/v1.0/users?search=alice
   → pick userid
2. POST /api/Outlook/v1.0/monitors
   body: { "rootId": "<tenantId>", "monitors": [{ "resourceId": "<userid>", "policyName": "..." }] }
```

## Rule of thumb for "set up monitors for everyone"

A typical worked example: "I want everything sanitised, except finance gets macros, and design doesn't sanitise images." The approach:

1. Create the engine policies first (use the engine-policy reference). One per group.
2. Discover users/drives via the `/users` or `/sites` endpoints.
3. Bulk-create monitors with `policyName` set per-resource based on the user's group rules.

The `create_storage_monitors` helper in `scripts/` (Python, bash, Node, and .NET variants) automates step 3 from a CSV of `provider,resourceId,policyName` rows.

## Pagination

`/users` and `/sites` use Graph-style `skipToken` — the response includes a `pageLinks` object with `next` if more pages exist. Loop until `next` is empty.

`/monitors` uses page-index style — `pageSize` (default 10, max usually 100) and `pageIndex` (1-based). The response includes total counts so you can iterate.

## Errors

| Code | Cause |
|---|---|
| 400 | Bad body — most often a missing `rootId` on bulk, or `policyName` referencing a non-existent policy |
| 401 | Token issue, or Graph consent expired — refresh via Halo portal admin |
| 404 | Tenant not connected, or resourceId doesn't exist in Graph |
| 409 | Monitor already exists for this resource — use `PATCH` to update |
| 429 | Graph throttling (Microsoft side, not Halo) — back off |
