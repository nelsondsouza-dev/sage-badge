# How to issue and redeem an invite

This guide shows you how to onboard a person or agent via a one-time invitation code without exposing long-lived credentials.

## Prerequisites

Export the target URL and an active `owner` or `chief` session secret before running commands (`badge` must be installed on the joining host):

```sh
export BADGE_URL="http://127.0.0.1:4295"
export OWNER_CREDENTIAL="<owner-or-chief-session-secret>"
```

Whenever your server listens on a non-default port or tailnet host, update `BADGE_URL` and keep the `Origin` header identical on every mutating call.

## Mint a new-badge invite

Post a `new_badge` offer to `invite-mint` when creating a fresh identity alongside its initial binding:

```sh
curl -sS -X POST "$BADGE_URL/api/badge/v1/ops/invite-mint" \
  -H "Authorization: Bearer $OWNER_CREDENTIAL" \
  -H "Origin: $BADGE_URL" \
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

Save the returned 64-character `code` immediately because SQLite stores only its SHA-256 digest. Leaving `ttl_ms` unset defaults to `600000` (10 minutes), while `0` or negative values fail with `invalid_ttl`.

Avoid replaying `invite-mint` with the same `Idempotency-Key` or `command_id`. Because plaintext codes are never persisted, replays return `command_already_applied`; supply a fresh command ID instead.

## Issue a session invite for an active badge

Omit `kind` and pass `badge_id` when opening a binding for an already-issued identity (`owner` and `chief` targets are rejected):

```sh
curl -sS -X POST "$BADGE_URL/api/badge/v1/ops/invite-mint" \
  -H "Authorization: Bearer $OWNER_CREDENTIAL" \
  -H "Origin: $BADGE_URL" \
  -H 'Content-Type: application/json' \
  -d '{
        "badge_id": "<existing-badge-uuid>",
        "renew_length_ms": 3600000,
        "ttl_ms": 600000
      }'
```

Omitting `renew_length_ms` defaults to `43200000` (12 hours, the hard session cap).

## Redeem on the client

Configure a stable harness session ID (or pass `--harness`) on the joining host and run `badge join`:

```sh
export OPENCODE_SESSION_ID="invite-redeem-example"
mkdir -p ./project
./target/debug/badge join "$CODE" \
  --url "$BADGE_URL" \
  --harness opencode \
  --project-dir ./project
```

Supported `--harness` values (or `SAGE_BADGE_HARNESS`) are `claude-code`, `codex`, `opencode`, and `gemini`. Redemption writes the secret into a `0600` file under `$SAGE_BADGE_HOME/sessions/` and generates the project-local MCP configuration (`opencode.json`, `.mcp.json`, `.codex/config.toml`, or `.gemini/settings.json`).

Running subsequent `badge op` calls from a different harness or without the same session variable fails with `binding_mismatch`.

## Verify granted capabilities

Check the new session file against a service:

```sh
./target/debug/badge op check \
  --url "$BADGE_URL" \
  --harness opencode \
  --session-file "${SAGE_BADGE_HOME:-$HOME/.sage/badge}"/sessions/<session-id> \
  --json '{"service":"commons"}'
```

Look up refusal codes in [How to verify doors from a service](how-to-verify-doors-from-a-service.md) if `check` rejects the request.

## Withdraw an offer

Submit `invite_id` to `invite-withdraw` before redemption to cancel an unused entry:

```sh
curl -sS -X POST "$BADGE_URL/api/badge/v1/ops/invite-withdraw" \
  -H "Authorization: Bearer $OWNER_CREDENTIAL" \
  -H "Origin: $BADGE_URL" \
  -H 'Content-Type: application/json' \
  -d '{"invite_id":"<invite-uuid>"}'
```

Withdrawn entries cannot return to `minted`, so later redemptions abort with a state transition error.

## Common failures

- `invite_forbidden_for_privileged_kind`: privileged kinds cannot be invited; use passkey login or a registered launcher.
- `DoorsWithinCeiling`: requested right exceeds the badge kind ceiling in `contracts/doors.v1.json`.
- `GuestNeverInHouse`: `guest` audience requires `guest` or `guest-*` scopes, whereas `in_house` requires non-guest scopes.
- `second_session`: the identity already holds a live binding on the same channel; end it or run `session-rejoin`.

Consult the [CLI and HTTP API reference](../reference/cli-and-http-api.md) for status codes and payload aliases.
