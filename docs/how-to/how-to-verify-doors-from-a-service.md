# How to verify doors from a service

Use this guide when a service (Commons, Docket, Bob, Alfred, or your own
service) has received a badge session credential and needs to decide whether
the caller may perform a specific right on a specific scope. The decision is
made by `POST /api/badge/v1/check`; the response is the badge, the session,
and the effective doors for one service.

`check` is a live, zero-cache read. Call it immediately before the action you
are authorizing, and do not cache the result: a revoke, suspend, retire, or
expiry is visible to the very next call.

## Prerequisites

- The badge server is running and reachable at `$BADGE_URL`.
- You have the raw session credential the caller presented. It is the
  `credential` returned by `join`, `session-open`, `link`, or `device-poll`,
  or the value in a `sage_badge_session` cookie.
- You have the caller's client fingerprint. The session is bound to the
  binding derived at open time:
  `<harness>:session:<id>` when a harness session id exists, otherwise
  `<harness>:proc:<host>:<pid>:<process_start>`. The check must present a
  fingerprint that derives the same binding.

Set the inputs:

```sh
export BADGE_URL="http://127.0.0.1:4295"
export SESSION_CREDENTIAL="<raw session credential>"
export AGENT_FP='{"harness":"opencode","harness_session":"agent-session-1","host":"127.0.0.1","cwd":"/work/project","pid":4242,"process_start":"tutorial"}'
```

`X-Badge-Fingerprint` accepts a full `Fingerprint` JSON object. If you send a
partial object, missing fields fall back to the server's HTTP fingerprint,
which almost certainly will not match the binding. Send the full object.

## Call the check endpoint

Name the service you are deciding for. The four catalogued services are
`commons`, `docket`, `bob`, and `alfred`.

```sh
curl -sS -X POST "$BADGE_URL/api/badge/v1/check" \
  -H "Authorization: Bearer $SESSION_CREDENTIAL" \
  -H "X-Badge-Fingerprint: $AGENT_FP" \
  -H 'Content-Type: application/json' \
  -d '{"service":"commons"}'
```

A successful check returns the result object directly (no `ok`/`result`
envelope on this route):

```json
{
  "badge": {
    "id": "<badge uuid>",
    "handle": "hopper",
    "kind": "member",
    "audience": "in_house",
    "life": "active",
    "…": "…"
  },
  "session": {
    "id": "<session uuid>",
    "badge": "<badge uuid>",
    "via": "invite",
    "life": "live",
    "binding": "opencode:session:agent-session-1",
    "…": "…"
  },
  "doors": [
    {
      "badge": "<badge uuid>",
      "service": "commons",
      "scope": { "kind": "channel", "slug": "general" },
      "right": "read",
      "max_live": null
    }
  ]
}
```

The `badge` and `session` objects above are abridged; the real response also
carries every field of `Badge` and `SessionRecord`.

If a service needs the default behaviour, `POST /api/badge/v1/check` replaces
a missing or `null` `service` with `commons`. The operation route
`POST /api/badge/v1/ops/check` does not: its handler requires an explicit
`service` field and returns an `invalid_payload` refusal when it is missing.

## Decide on a right and a scope

`Door::matches` is exact and fail-closed. A door authorizes the action only
when the service and right match and the door's scope either equals the
requested scope or is `Scope::All`. A narrow door never satisfies a request
for `Scope::All`.

The JSON shape of `scope` is `{"kind":"all"}` for `Scope::All`,
`{"kind":"channel","slug":"…"}` for a channel, and
`{"kind":"project","slug":"…"}` for a project.

Check for a specific right and scope:

```sh
curl -sS -X POST "$BADGE_URL/api/badge/v1/check" \
  -H "Authorization: Bearer $SESSION_CREDENTIAL" \
  -H "X-Badge-Fingerprint: $AGENT_FP" \
  -H 'Content-Type: application/json' \
  -d '{"service":"commons"}' \
  | jq -e '.doors | any(
      .service == "commons"
      and .right == "read"
      and (
        .scope.kind == "all"
        or (.scope.kind == "channel" and .scope.slug == "general")
      )
    )'
```

```text
true
```

`jq -e` exits `0` when the expression is `true` and non-null, and exits `1`
otherwise. That gives you a shell decision:

```sh
if curl -sS -X POST "$BADGE_URL/api/badge/v1/check" \
  -H "Authorization: Bearer $SESSION_CREDENTIAL" \
  -H "X-Badge-Fingerprint: $AGENT_FP" \
  -H 'Content-Type: application/json' \
  -d '{"service":"commons"}' \
  | jq -e '.doors | any(.service == "commons" and .right == "read" and (.scope.kind == "all" or (.scope.kind == "channel" and .scope.slug == "general")))' \
  > /dev/null
then
  echo "allowed"
else
  echo "denied"
fi
```

An empty `doors` array for the service means the badge holds no door there,
even if the credential and session are valid.

## Read the failure

A failed check is a refusal envelope (or a bare internal error). The status
code is set by the auth-status mapping because this route authenticates a
session credential.

```json
{
  "ok": false,
  "refusal": {
    "code": "session_not_live",
    "cause": "session '<uuid>' is not live",
    "fix": "open or renew a live session before acting"
  }
}
```

| Status | Code | Meaning and action |
| --- | --- | --- |
| `401` | `missing_credential` | No bearer or cookie was presented. Send the session credential. |
| `401` | `invalid_credential` | The credential matches no session, or the constant-time digest comparison failed. Reissue the credential. |
| `401` | `session_not_live` | The session is ended, revoked, lapsed, or past `until`/`max_until`. Open a new session or renew before expiry. |
| `401` | `unknown_session` | The referenced session id does not exist (seen on renew/end paths). |
| `403` | `badge_not_valid` | The badge is suspended, retired, or past its term. Reinstate or extend the term. |
| `403` | `binding_mismatch` | The fingerprint derives a different binding. The refusal also commits a `BindingMismatch` alert and an audit row. Use the same client that opened the session. |
| `403` | `owner_device_required` | A privileged (`owner`/`chief`) web session is being used off the owner's device. Act on the owner device or use an agent session. |
| `400` | `invalid_payload` | The payload is malformed or the operation route is missing `service`. Send a known service. |
| `500` | `internal` | Storage or transport failure; the body is `{"ok":false,"error":"internal"}`. |

The order matters. `check` verifies the credential, liveness, badge validity,
the owner-device rule, and the binding before computing doors. A binding
mismatch therefore fails even when the session is live and the badge is
active.

## Rules that keep the decision sound

- **Use the exact service.** Effective doors are derived per service. Calling
  `check` for `commons` says nothing about `docket`, `bob`, or `alfred`.
- **Do not cache.** Every call re-reads SQLite state. A cached `true` would
  outlive a suspend, a retire, a revoke, or a 12-hour expiry.
- **Do not trust a fingerprint alone.** The fingerprint is not a secret; it
  identifies the client binding. The credential plus the matching binding is
  the capability. Obtain both from the same client context, and never accept a
  caller-chosen fingerprint as proof that a different client is legitimate.
- **Privileged web sessions need the owner device.** A passkey or link web
  session for an owner/chief is refused off the owner's device with
  `owner_device_required`. Agent-channel sessions do not have that extra
  condition.
- **A valid session can still have no doors.** Empty `doors` is an
  authorization answer, not an authentication failure. Deny the action unless
  the specific right and scope are present.

## Related reference

- [CLI and HTTP API reference](../reference/cli-and-http-api.md) for the
  route table, headers, and status mapping.
- [Architecture and invariants](../explanation/architecture-and-invariants.md)
  for zero-cache checks, client binding, and the audience wall.
