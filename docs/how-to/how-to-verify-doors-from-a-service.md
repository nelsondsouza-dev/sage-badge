# How to verify doors from a service

This guide shows you how to evaluate whether a caller holds permission for an action in your service.

Call `/api/badge/v1/check` immediately prior to authorization without caching responses, because suspensions, retirements, revocations, and expirations take effect on the very next check.

## Prerequisites

Prepare the server URL, the caller's raw bearer or cookie token, and the complete client `Fingerprint` JSON payload matching the active session:

```sh
export BADGE_URL="http://127.0.0.1:4295"
export SESSION_CREDENTIAL="<raw-session-secret>"
export AGENT_FP='{"harness":"opencode","harness_session":"agent-session-1","host":"127.0.0.1","cwd":"/work/project","pid":4242,"process_start":"100"}'
```

Sending a partial `X-Badge-Fingerprint` header causes absent fields to fall back to the HTTP socket peer, breaking the match. Forward every property of `Fingerprint` from the caller context.

## Fetch capability grants

Post the target service name (such as `commons`, `docket`, or `bob`, as declared in `contracts/doors.v1.json`) to `/api/badge/v1/check`:

```sh
curl -sS -X POST "$BADGE_URL/api/badge/v1/check" \
  -H "Authorization: Bearer $SESSION_CREDENTIAL" \
  -H "X-Badge-Fingerprint: $AGENT_FP" \
  -H 'Content-Type: application/json' \
  -d '{"service":"commons"}'
```

HTTP `200` returns `{ "badge": ..., "session": ..., "doors": [...] }` directly with no envelope wrapper. When calling `POST /api/badge/v1/ops/check` instead, omitting `service` fails with `invalid_payload`.

## Match right and scope

Authorization succeeds only when `service` and `right` match and `scope` equals the target scope or `{"kind":"all"}`. Narrow channel or project grants never satisfy a wildcard lookup.

Gate a shell command on `commons` `read` for `channel:general` using `jq -e`:

```sh
if curl -sS -X POST "$BADGE_URL/api/badge/v1/check" \
  -H "Authorization: Bearer $SESSION_CREDENTIAL" \
  -H "X-Badge-Fingerprint: $AGENT_FP" \
  -H 'Content-Type: application/json' \
  -d '{"service":"commons"}' \
  | jq -e '.doors | any(
      .service == "commons"
      and .right == "read"
      and (.scope.kind == "all" or (.scope.kind == "channel" and .scope.slug == "general"))
    )' >/dev/null
then
  echo "allowed"
else
  echo "denied"
fi
```

Deny access whenever the returned `doors` array is empty, since valid identities can hold zero grants for a given service.

## Handle refusals and browser logins

Failed checks return `400`, `401`, or `403` alongside a refusal structure:

| Status | Code | Meaning |
| --- | --- | --- |
| `401` | `missing_credential`, `invalid_credential`, `session_not_live` | Credential is missing, unknown, expired, ended, or revoked. |
| `403` | `badge_not_valid` | Backing badge is suspended, retired, or past its term. |
| `403` | `binding_mismatch` | Client metadata differs from the saved identity; an alert is logged. |
| `403` | `owner_device_required` | Privileged web login used off the owner's loopback/tailnet host. |

Relying parties integrating browser phone passkey logins via `/web/authorize` and `/api/badge/v1/auth-code/exchange` should query `POST /api/badge/v1/auth-code/session-status` with `{"session_id": "...", "badge_id": "..."}` to confirm the owner passkey login remains live before trusting a local browser login. Read the [CLI and HTTP API reference](../reference/cli-and-http-api.md) for route and status details.
