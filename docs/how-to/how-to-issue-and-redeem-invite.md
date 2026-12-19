# How to issue and redeem an invite

Use this guide when an owner or chief needs to give a person or agent a badge
and a client-bound session without sharing an existing credential. You will
mint a one-time invite, hand the code to the joining client, redeem it with
`badge join`, and verify the result. The guide also covers withdrawal and the
refusal codes you are likely to see.

## Prerequisites

- The badge server is running. The default is `127.0.0.1:4295`.
- You hold an active owner or chief session credential. Invites cannot be
  minted from a launcher, member, worker, reviewer, visitor, or session badge.
- The joining client can reach the badge URL and run the `badge` binary.

Set the URL and the administrative credential for the examples:

```sh
export BADGE_URL="http://127.0.0.1:4295"
export OWNER_CREDENTIAL="<raw owner-or-chief session credential>"
```

The examples send `Origin: http://127.0.0.1:4295`. A present `Origin` or
`Referer` on a mutating request must be loopback or the owner's tailnet; if
you call from another client, send the matching origin instead of omitting it
silently.

## Mint a new-badge invite

A new-badge invite carries the badge fields and doors the joiner will receive.
The `code` in the response is the only time the raw invite code is available;
only its SHA-256 digest is stored.

```sh
curl -sS -X POST "$BADGE_URL/api/badge/v1/ops/invite-mint" \
  -H "Authorization: Bearer $OWNER_CREDENTIAL" \
  -H 'Origin: http://127.0.0.1:4295' \
  -H 'Content-Type: application/json' \
  -d '{
        "kind": "member",
        "handle": "hopper",
        "name": "Grace Hopper",
        "note": "member via invite",
        "audience": "in_house",
        "doors": [
          {
            "service": "commons",
            "scope": { "kind": "channel", "slug": "general" },
            "right": "read"
          }
        ],
        "limits": { "crew_limit": 0, "max_sessions": 1, "max_web_sessions": 1 },
        "ttl_ms": 600000
      }'
```

Expected success envelope:

```json
{"ok":true,"result":{"invite_id":"<uuid>","id":"<uuid>","code":"<64 lowercase hex characters>","expires_at":1800000600000}}
```

Capture the code immediately:

```sh
export CODE="<paste the code value here>"
```

`ttl_ms` is optional and defaults to `600000` (ten minutes). It must be
positive; `0` or a negative value is refused with `invalid_ttl`.

The offered doors are validated against `contracts/doors.v1.json` at mint
time: the right must exist, the badge kind must be inside the right's ceiling,
the audience wall must hold, `Scope::All` is owner/chief only, and `max_live`
is required exactly for rights that declare it. A guest badge may only carry
guest scopes (`guest` or `guest-*`); an in-house badge may only carry
non-guest scopes.

## Mint a new-session invite for an existing badge

Use a new-session invite when the badge already exists and you only need to
bind a session for a joining client. The target must not be owner or chief.

```sh
curl -sS -X POST "$BADGE_URL/api/badge/v1/ops/invite-mint" \
  -H "Authorization: Bearer $OWNER_CREDENTIAL" \
  -H 'Origin: http://127.0.0.1:4295' \
  -H 'Content-Type: application/json' \
  -d '{
        "badge_id": "<existing badge uuid>",
        "renew_length_ms": 3600000,
        "ttl_ms": 600000
      }'
```

The response has the same `invite_id`/`id`/`code`/`expires_at` shape. When
`renew_length_ms` is omitted it defaults to `MAX_SESSION_TTL_MS`
(`43_200_000`, twelve hours); a non-positive value falls back to one hour.
The 12-hour session cap still applies after redemption.

## Redeem the invite with `badge join`

Hand the code to the joining client. On that client, run:

```sh
export SAGE_BADGE_HOME="$HOME/.sage/badge"
export OPENCODE_SESSION_ID="invite-redeem-example"
mkdir -p ./project
./target/debug/badge join "$CODE" \
  --harness opencode \
  --project-dir ./project
```

The command redeems the code over HTTP, writes the raw session credential to
`$SAGE_BADGE_HOME/sessions/<session-id>` (directory `0700`, file `0600`), and
writes a project-local MCP config (`opencode.json` for OpenCode,
`.mcp.json` for Claude Code, `.codex/config.toml` for Codex,
`.gemini/settings.json` for Gemini). Expected output:

```text
Welcome!
Handle: @hopper
Name: Grace Hopper
Note: member via invite
Project: none
Doors:
- commons read on channel:general
Starter commands:
  badge whoami
  badge session-renew
  badge session-end
session file: /home/you/.sage/badge/sessions/<session-id>
mcp config: ./project/opencode.json
```

A new-badge invite redeems into an invite session with a one-hour renewal
length; the absolute cap is still twelve hours. A new-session invite uses the
`renew_length_ms` from the offer (or one hour when non-positive), capped at
twelve hours.

Keep the harness session environment variable set for later CLI calls. The
session is bound to the fingerprint derived at redemption
(`<harness>:session:<id>` when a harness session id exists, otherwise
`<harness>:proc:<host>:<pid>:<process_start>`). A later CLI process with no
stable harness id is a different binding and will be refused.

## Verify the joined session

```sh
./target/debug/badge op check \
  --session-file "$SAGE_BADGE_HOME"/sessions/* \
  --json '{"service":"commons"}'
```

The result contains `badge`, `session`, and the effective `doors` for
`commons`. The member in this example should show:

```text
"scope": { "kind": "channel", "slug": "general" },
"right": "read",
"max_live": null
```

If the check is refused, see
[Verify doors from a service](how-to-verify-doors-from-a-service.md) for the
status and refusal mapping.

## Withdraw an invite

Withdraw a still-minted invite before it is redeemed:

```sh
curl -sS -X POST "$BADGE_URL/api/badge/v1/ops/invite-withdraw" \
  -H "Authorization: Bearer $OWNER_CREDENTIAL" \
  -H 'Origin: http://127.0.0.1:4295' \
  -H 'Content-Type: application/json' \
  -d '{"invite_id":"<invite uuid>"}'
```

Expected:

```json
{"ok":true,"result":{"withdrawn":true,"invite_id":"<invite uuid>"}}
```

A withdrawn invite can no longer be redeemed; the invite state machine has no
edge from `withdrawn` back to `minted`.

## What the inviter must not do

- **Do not mint an owner or chief invite.** `invite_forbidden_for_privileged_kind`
  is returned for an owner/chief `kind` at mint time and for an owner/chief
  target badge on a new-session offer. Owner sessions open only via passkey on
  the owner's device; chief sessions open only via the chief's launcher.
- **Do not retry `invite-mint` with the same command id.** If you sent an
  `Idempotency-Key` header or `command_id` body field, a replay refuses with
  `command_already_applied` because the code was shown only once. Mint again
  with a fresh command id.
- **Do not assume a refused redemption consumes the invite.** Unknown,
  expired, already-redeemed, or withdrawn codes are refused before the state
  update; a channel-limit breach commits a `second_session` alert and also
  leaves a still-valid invite unspent.
- **Do not reuse a code.** Redemption moves `minted → redeemed` in the same
  transaction that inserts the badge/session. A second redemption refuses
  with `invalid_invite_transition` (or `invalid_invite` for an unknown code).

## Refusal reference for this workflow

| Code | Usually means | What to do |
| --- | --- | --- |
| `invalid_ttl` | `ttl_ms` was zero or negative | Pass a positive TTL in milliseconds. |
| `invite_forbidden_for_privileged_kind` | Offer or target is owner/chief | Use the owner passkey flow or the chief launcher instead. |
| `invalid_handle` | Offered handle is not 3–16 lowercase ASCII letters or is reserved | Change the handle or omit it to take one from the name pool. |
| `DoorRightNotInCatalogue` | Right is not in `contracts/doors.v1.json` for that service | Use a catalogued right. |
| `DoorsWithinCeiling` | Requested kind is outside the right's ceiling | Pick a right the kind can hold. |
| `GuestNeverInHouse` | Guest badge with a non-guest scope, or in-house badge with a guest scope | Align `audience` and `scope`. |
| `AllScopeOwnerChiefOnly` | Non-privileged badge asked for `Scope::All` | Use a channel or project scope. |
| `MaxLiveRequired` / `MaxLiveNotAllowed` | `max_live` presence does not match the right's contract | Supply a positive `max_live` exactly for `docket::claim`; omit it elsewhere. |
| `command_already_applied` | `invite-mint` replayed with the same command id | Mint with a fresh command id. |
| `invalid_invite` | Code does not match any stored invite hash | Recheck the code; ask for a fresh invite. |
| `invite_expired` | The invite's `until` has passed | Mint a fresh invite. |
| `invalid_invite_transition` | Invite is redeemed, withdrawn, or lapsed | Mint a fresh invite. |
| `duplicate_handle` | The offered handle is already in use at redemption | Mint an invite without that handle, or use a free one. |
| `pool_exhausted` | No free name-pool handle remains | Add a pool entry (`pool-add`) or offer an explicit handle. |
| `second_session` | Target already has a live session on the agent channel | End/revoke the old session or use `session-rejoin`. |
| `binding_mismatch` | Credential presented from a different client binding | Redeem and use the session from the same client. |
| `badge_not_valid` | Target badge is suspended, retired, or past its term | Reinstate or extend the term before redeeming. |

## Related reference

- [CLI and HTTP API reference](../reference/cli-and-http-api.md) for the full
  operation table and status mapping.
- [Architecture and invariants](../explanation/architecture-and-invariants.md)
  for why invites are single-use and why owner/chief cannot use them.
