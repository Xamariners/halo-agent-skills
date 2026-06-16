# Routing — schema-prefixed vs flat

The Halo policy management API has two visible route shapes. Which one a given deployment honours depends on the Halo version and its routing-layer configuration. Always discover before mutating.

## The two shapes

**Schema-prefixed:**

```
/api/v1/schemas/{schemaName}/policies/{policyName}
```

Where `schemaName` is one of:
- `syncapiv1` — engine policies (sync + async CDR)
- `icapv1` — ICAP profiles
- `xmlvalidationv1` — XML validation policies
- (others may exist — `GET /api/v1/schemas` returns the live list)

**Flat** (the form shown on api.docs.glasswall.com):

```
/api/v1/policies/{policyName}             # engine
/api/v1/profiles/{profileName}            # ICAP
/api/v1/xml-policies/{XMLPolicyName}      # XML
```

A given deployment may honour one shape, the other, or both via gateway routing.

## Detection

Before mutating, hit a discovery endpoint:

```
GET {base}/api/v1/schemas
```

- **200 + JSON list** → schema-prefixed routing is live; use it.
- **404** → fall back to flat routes.
- **401/403** → auth issue, not a routing issue. Fix the token first.

The `apply_policy` helper in `scripts/` (Python, bash, Node, and .NET variants) runs this detection automatically and adapts.

## What about storage monitors and CDR endpoints?

Storage monitors and the sync/async CDR APIs are not affected by this — they have their own controllers under `/api/sharepoint/...`, `/api/onedrive/...`, `/api/Outlook/...`, `/api/v3/cdr-file`, `/api/v1/cdr-async`, etc. The routing-shape choice only matters for the policy management API.

## If both routes 404

The deployment may be running a non-standard build, or the path base is unusual. Things to try:

1. Check if there's a path prefix — some Halo deployments mount the API under `/halo/api/...` behind a reverse proxy.
2. Hit `GET /api/health` or `/health` to confirm the service is reachable at all.
3. Ask the user to share the URL they normally use to view the Halo portal — the API likely lives at the same host with `/api/...` appended.
4. Last resort: open the user's Halo Swagger/Redoc page (URL will be deployment-specific, often `/swagger/index.html`) to see the actually-deployed routes.

Don't guess paths in production. Always confirm via discovery before writing.
