# sage-badge Architecture, Flow, and Audit

## Scope

This document summarizes the `sage-badge` repository at package version `0.1.0`.
It describes only behavior that is directly present in `src/`, `contracts/`,
`tests/`, `Cargo.toml`, and `SPEC.md`. The service is the standalone Badge
Office from ADR-0054: identity, doors, and client-bound sessions behind the
`badge` binary and the `/api/badge/v1` HTTP surface. No behavior is inferred
from outside documentation.

## Executive Summary

- The crate has one library target, `sage_badge` (`src/lib.rs`), and one binary
  target, `badge` (`src/bin/badge.rs`). The binary exits `0` on success, `1` for
  an actionable `BadgeError::Refused`, and `2` for usage or transport errors.
- A single operation table, `OP_SPECS` in `src/ops/mod.rs`, defines 36
  operations and their access classes: 6 `public`, 3 `launcher`, 12 `session`,
  and 15 `admin`.
- CLI, HTTP, and stdio MCP are transport adapters over the same operation
  table. Authentication presence is checked by `ops::dispatch` before any
  domain payload is parsed.
- SQLite is the durable store. Ten tables hold badges, doors, sessions,
  invites, launchers, device codes, pool additions, audit events, alerts, and
  the event stream, plus idempotency receipts.
- Secrets are minted as 32 random bytes in 64 lowercase hex characters. Only
  their SHA-256 hex digest is stored, and verification uses constant-time
  comparison through `subtle`.
- Sessions are client-bound by a fingerprint. The default agent limits are one
  live agent session and one live web session, and every session has a 12-hour
  absolute cap (`MAX_SESSION_TTL_MS = 43_200_000`).
- The HTTP server defaults to `127.0.0.1:4295`, validates `Host` and mutating
  `Origin`/`Referer` values, and adds a strict content security policy and
  related hardening headers to every response.

## Repository Map

| Path | Responsibility |
| --- | --- |
| `src/bin/badge.rs` | Binary entry point and exit-code mapping. |
| `src/cli.rs` | Clap CLI: `serve`, `init`, `join`, `mcp`, `ops`, `op`, and the external-subcommand fallback. |
| `src/lib.rs` | Library module list; forbids unsafe code and denies `clippy::unwrap_used`. |
| `src/ops/mod.rs` | Canonical `OP_SPECS` table, `OpAccess`, preflight authentication, dispatch, secret scrubbing. |
| `src/ops/handlers.rs` | Per-operation handlers and payload interpretation. |
| `src/ops/parse.rs` | Shared payload parsers for kinds, services, scopes, doors, limits, terms, fingerprints, and invites. |
| `src/server.rs` | Axum routes, security middleware, request authentication extraction, JSON/SSE envelopes. |
| `src/web.rs` | HTML rendering for the login page and owner/chief dashboard, with HTML escaping. |
| `src/mcp.rs` | Line-delimited JSON-RPC 2.0 stdio MCP server (`initialize`, `ping`, `tools/list`, `tools/call`). |
| `src/client.rs` | Loopback HTTP client and envelope decoding. |
| `src/store/schema.rs` | SQLite schema, WAL and foreign-key pragmas, file and directory modes. |
| `src/store/badges.rs` | Badge issuance, doors, transitions, limits, terms, stream, audit, alerts, receipts, cutover import. |
| `src/store/sessions.rs` | Session open, rejoin, renew, end, revoke, lapse, credential checks. |
| `src/store/invites.rs` | Invite mint, redeem, withdraw, lapse, and owner device-code flow. |
| `src/store/launchers.rs` | Named launcher registration, rotation, and verification. |
| `src/doors.rs` | Door catalogue loading, grant validation, defaults, and effective doors. |
| `src/machines.rs` | Badge, session, and invite state machines plus time-bound helpers. |
| `src/passkey.rs` | Tailnet/loopback owner-device verification and test verifier. |
| `src/pool.rs` | Embedded name pool, free-handle selection, and validated additions. |
| `src/sandbox.rs` | Landlock confinement policy and application helper for launched agents. |
| `src/token.rs` | Secret and invite/device-code minting, SHA-256 hashing, constant-time verification. |
| `src/secret.rs` | Non-serializing `Secret` wrapper and credential redaction. |
| `src/telemetry.rs` | Dotted telemetry attribute contract, scrubbed events, and operation spans. |
| `src/types.rs` | Domain types, limits, reserved handles, binding derivation, invariant checks. |
| `contracts/badge.v2.json` | Badge wire schema, version 2. |
| `contracts/doors.v1.json` | Service/right catalogue with ceilings, defaults, and parameters. |
| `contracts/name-pool.v1.json` | Embedded reserved handles and default pool entries. |
| `tests/e2e_security.rs` | End-to-end security and latency scenarios over a real store and loopback server. |

| Contract | Purpose |
| --- | --- |
| `contracts/doors.v1.json` | Four services: `commons`, `docket`, `bob`, `alfred`; rights include `read`, `post`, `file`, `claim`, `describe`, `decide`, `plan`, `review`, `administer`, `operate`, `settle`, `capture`. |
| `contracts/badge.v2.json` | Required badge fields include `schema_version`, `id`, `handle`, `name`, `note`, `kind`, `bearer`, `audience`, `project`, `manager`, `runtime`, `term`, `limits`, `created_by`, `requested_by`, `created_at`, and `life`. |
| `contracts/name-pool.v1.json` | `schema_version` 1, a reserved list of 20 handles, and selectable entries such as `archimedes`, `aristotle`, `babbage`, `boole`, and `brunel`. |

## Runtime Architecture

```mermaid
%%{init: {"theme": "base", "themeVariables": {"fontFamily": "Berkeley Mono, JetBrains Mono, IBM Plex Mono, ui-monospace, Consolas, monospace", "primaryColor": "#fafaf7", "primaryTextColor": "#1a1a1a", "primaryBorderColor": "#1a1a1a", "lineColor": "#3a3a3a", "secondaryColor": "#efefe7", "tertiaryColor": "#e2e2da"}}}%%
flowchart LR
  CLI[badge CLI] --> HTTP[HTTP server]
  CLI --> MCP[stdio MCP]
  MCP --> DISP[Operation dispatch]
  HTTP --> DISP
  HTTP --> WEB[Web dashboard]
  WEB --> DISP
  DISP --> PASS[Passkey verifier]
  DISP --> STORE[BadgeStore]
  STORE --> DB[(SQLite)]
  STORE --> DOORS[Door catalogue]
  STORE --> POOL[Name pool]
  STORE --> STREAM[Audit and stream]
```

The CLI reaches the service over HTTP through `BadgeClient`, except for
`serve`, local `init --db`, and `mcp`, which open a local `BadgeStore`. The MCP
server is a local stdio process that resolves tools from `op_specs()` and calls
`ops::dispatch` directly. HTTP requests go through the Axum router, which
extracts authentication into `CallerAuth` and then calls the same dispatch
function. The store owns the SQLite connection, the embedded door catalogue,
and the embedded name pool.

## End-To-End Request Or Workflow Flow

The sequence below shows the common `POST /api/badge/v1/ops/{name}` path,
including the pre-payload authentication check and the SQLite transaction.

```mermaid
%%{init: {"theme": "base", "themeVariables": {"fontFamily": "Berkeley Mono, JetBrains Mono, IBM Plex Mono, ui-monospace, Consolas, monospace", "primaryColor": "#fafaf7", "primaryTextColor": "#1a1a1a", "primaryBorderColor": "#1a1a1a", "lineColor": "#3a3a3a", "secondaryColor": "#efefe7", "tertiaryColor": "#e2e2da"}}}%%
sequenceDiagram
  participant C as CLI or service
  participant H as HTTP server
  participant D as Operation dispatch
  participant P as Passkey verifier
  participant S as BadgeStore
  participant Q as SQLite
  C->>H: POST /api/badge/v1/ops/{name}
  H->>H: Host and Origin guard, parse auth headers
  H->>D: dispatch(name, CallerAuth, input)
  D->>D: preflight_auth before payload parse
  D->>P: verify owner device when required
  D->>S: run the operation handler
  S->>Q: IMMEDIATE transaction in WAL mode
  Q-->>S: rows, receipt, or refusal
  S-->>D: result or BadgeError
  D-->>H: scrubbed JSON result or refusal
  H-->>C: {"ok":true,"result":...} with security headers
```

For an invite redemption, the same path calls `join`, which hashes the
presented code, resolves a `Minted` invite inside a read snapshot, re-checks and
updates it inside an `IMMEDIATE` transaction, inserts the badge and a live
invite session, appends `badge.issued` and `session.opened` stream events, and
returns the one-time session credential. For a service check, `check` requires
a session credential, hashes it, verifies constant-time, rejects non-live or
mis-bound sessions, and computes effective doors for the requested service.

## Primary Runtime Behavior

- **State machines.** `src/machines.rs` defines the accepted badge, session,
  and invite transitions. Badges move `none -> active`, then `active <->
  suspended`, and `active` or `suspended -> retired`. Sessions move `none ->
  live`, then `live -> ended`, `revoked`, or `lapsed`; renew keeps `live`.
  Invites move `none -> minted`, then `minted -> redeemed`, `withdrawn`, or
  `lapsed`.
- **Lazy expiry.** `check`, renewal, and invite redemption compare timestamps
  directly (`now < until`, `now < max_until`, `now < term`) instead of relying
  only on the sweeper. The public `sweep` operation retires ended terms and
  lapses expired sessions and invites, returning a `SweepReport` with
  `badges_retired`, `sessions_lapsed`, and `invites_lapsed`.
- **Client binding.** `Fingerprint::derive_binding` uses
  `<harness>:session:<id>` when a harness session id is available, otherwise
  `<harness>:proc:<host>:<pid>:<process_start>`. A credential presented with a
  different binding is refused and produces a `BindingMismatch` alert.
- **Session channels and limits.** `SessionVia::Passkey` and `Link` use the
  `web` channel; `Invite` and `Launcher` use the `agent` channel. Each channel
  is counted independently against `limits.max_web_sessions` or
  `limits.max_sessions`. Exceeding the limit records a `SecondSession` alert
  and a `session.second_session` stream event, then refuses.
- **Privileged web sessions.** A privileged (`owner` or `chief`) web session
  may only act while the owner-device verifier accepts the peer. Refusal code:
  `owner_device_required`.
- **Atomic rejoin.** `session-rejoin` ends the badge's live agent session and
  opens a replacement for the new fingerprint in one transaction, avoiding a
  spurious second-session refusal after a client crash.
- **Suspend and retire.** `badge-suspend` and `badge-retire` revoke all live
  sessions of the target badge in the same transaction.
- **Idempotency.** When an `Idempotency-Key` header or `command_id` body field
  is present, selected write operations save receipts keyed by
  `(command_id, op)`. Replays return the saved outcome where the handler checks
  for one; `invite-mint` deliberately refuses a replay because its code was
  shown only once.
- **Secrets.** `Secret` does not implement `Serialize` or `Deserialize` and
  renders as `Secret(<redacted>)`. Operation dispatch collects caller secrets
  (session, launcher, invite code, device code) and scrubs them from errors and
  telemetry. HTTP responses redact secret strings from refusal bodies.
- **Owner device flow.** `device-start` mints a device id and a 64-character
  user code with a 10-minute TTL. `device-approve` requires an owner session
  and a successful owner-device verification before it reads the user code.
  `device-poll` returns `pending` until approved, then returns the session and
  credential once; its default renew length is one hour.

## Contracts And Interfaces

### HTTP endpoints

| Method and path | Behavior |
| --- | --- |
| `GET /health` | Returns `{"ok":true}`. |
| `GET /api/badge/v1/ops` | Returns `{"ops":[...]}` from `OP_SPECS`, including name, access, `is_write`, and summary. |
| `POST /api/badge/v1/ops/{name}` | Dispatches one operation. Success: `{"ok":true,"result":...}`. Refusal: `{"ok":false,"refusal":{"code","cause","fix"}}`. Internal failure: `{"ok":false,"error":"internal"}`. |
| `POST /api/badge/v1/check` | Dispatches the `check` operation and defaults a missing or null `service` field to `commons`. |
| `GET /api/badge/v1/stream?after=<seq>&limit=<n>` | Requires a live session. Returns `{"events":[...],"next_seq":<last seq>}`, or event-stream text when `Accept` contains `text/event-stream`. |
| `GET /web` | Renders the dashboard for an owner/chief session, otherwise the login page. |
| `POST /web/login` | Accepts JSON or form input; signs in with a presented credential or an owner-device passkey ceremony, then sets a session cookie. |
| `POST /web/action` | Requires an owner/chief session; maps `approve`, `mint-invite`, `suspend`, or `reinstate` (and aliases) to operations and re-renders the dashboard. |

### Authentication and headers

| Input | Meaning |
| --- | --- |
| `Authorization: Bearer <secret>` | Session credential. |
| `Cookie: sage_badge_session=<secret>` | Session credential issued by `/web/login`; cookie flags are `HttpOnly; SameSite=Strict; Path=/`. |
| `X-Launcher-Secret: <secret>` | Launcher credential for launcher-class operations. |
| `Tailscale-User-Login: <login>` | Tailnet login compared to the configured owner login by the owner-device verifier. |
| `X-Badge-Fingerprint: <json>` | Client fingerprint; missing fields fall back to a server-side HTTP fingerprint. |
| `X-Passkey-Assertion: <json>` | Passkey assertion; the body may instead carry `passkey_assertion`, `assertion`, or flat `credential_id`/`challenge`/`signature`. |
| `Idempotency-Key: <id>` | Idempotency key; body fields `command_id` or `idempotency_key` are also accepted. |

### Security middleware

| Control | Observed behavior |
| --- | --- |
| Host allowlist | `localhost`, loopback IPv4/IPv6, IPv4 `100.64.0.0/10`, IPv6 `fd7a:115c:a1e0::/48`, and `*.ts.net` (non-empty label, no `/`). Other Host values get `403 invalid_host`. |
| Origin/Referer | Mutating methods (`POST`, `PUT`, `DELETE`) with a present Origin or Referer must pass `origin_allowed`. `http` origins must be loopback; `https` origins may be loopback, tailnet DNS, or tailnet IP. Failures are `cross_site_origin`. |
| Response headers | `Content-Security-Policy: default-src 'self'; script-src 'none'; style-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`. |
| Status mapping | `missing_credential`, `invalid_credential`, `bad_credential`, `session_not_live`, and `unknown_session` map to `401` on auth-status routes; listed payload errors map to `400`; other refusals map to `403`; internal errors map to `500`. |

### Stream contract

`read_stream(after, limit)` selects `event_stream` rows with `seq > after`,
ordered by `seq`, limited by `limit` (HTTP default `100`). Each event carries
`seq`, `at`, `kind`, `badge`, and `payload`. Consumers record the `seq` at claim
time so a stale suspend event cannot revoke a later reinstated claim. The SSE
form emits `id: <seq>`, `event: <kind>`, and `data: <event json>` records with
`Content-Type: text/event-stream` and `Cache-Control: no-cache`.

### Passkey, invite, session, and door rules

| Rule | Observed implementation |
| --- | --- |
| Owner-only passkey | `path_ok` allows `SessionVia::Passkey` only for `Kind::Owner` and only when `on_owner_device` is true. |
| Privileged paths | Owner/chief may not open `Invite` or `Link` sessions. Launchers may never launch an owner session. |
| Owner device check | Peer IP must be loopback or on the owner tailnet; the trimmed tailnet login must exactly match the trimmed expected login; when assertions are required, all three assertion fields must be non-empty and at least the minimum length. |
| Invite issuance | Only active privileged actors may mint. Owner/chief badge or session offers are refused. TTL must be positive; the default is `DEFAULT_INVITE_TTL_MS = 600_000`. |
| Invite redemption | The code is single-use and state must be `Minted`; expiry, withdrawal, or replay is refused without consuming a still-valid invite. Agent-channel session limits are checked. |
| Session cap | `compute_open_bounds` sets `max_until = now + 43_200_000` and clamps `until` to it. Renewal is refused at or after `until` or `max_until`. |
| Door ceilings | `DoorCatalogue::validate_grant` checks the right exists, the kind is in the right's ceiling, the audience wall holds, `Scope::All` is owner/chief only, and `max_live` is present exactly when the contract requires it. |
| Audience wall | A guest badge must use a guest scope (`channel:guest`, `channel:guest-*`, `project:guest`, `project:guest-*`) and an in-house badge must use a non-guest scope. |
| Effective doors | Owners receive every catalogue right on `Scope::All`; chiefs receive every right whose ceiling includes chief on `Scope::All`; all other kinds receive only explicit doors for the requested service. |
| Default doors | `default_doors` includes only rights whose `defaults` list contains the kind. `crew_request` uses it for the requester's project scope; direct badge issuance and invite offers use the doors explicitly supplied in their payloads. |

## Deployment/Operations/Observability

- **Serve.** `badge serve --bind <addr> --db <path> --owner-login <login>` opens
  the store, installs `TailnetPasskeyVerifier::new(owner_login, true)`, spawns
  the Axum server, prints `badge server listening on http://<addr>`, waits for
  Ctrl-C, and shuts down gracefully. The bind default is `127.0.0.1:4295`.
- **Database defaults.** `--db` falls back to `SAGE_BADGE_DB`, then
  `$SAGE_BADGE_HOME/badge.db` (default `~/.sage/badge/badge.db`). The parent
  directory is created with mode `0700`; the database file is set to `0600`.
  SQLite runs with WAL, `synchronous = FULL`, foreign keys on, and a 5000 ms
  busy timeout.
- **Local initialization.** `badge init --db <path> --handle <h> --name <n>`
  calls `init_owner` directly, refuses a second owner, and prints the badge as
  JSON. Without `--db`, it calls the public `badge-init` operation over HTTP.
- **Join.** `badge join <code> --harness <claude-code|codex|opencode|gemini>
  [--project-dir <dir>]` redeems the invite and writes the raw session
  credential to `<badge_home>/sessions/<session-id>` with directory mode `0700`
  and file mode `0600`, then writes a project-local MCP configuration:
  `.mcp.json` (Claude Code), `.codex/config.toml` (Codex), `opencode.json`
  (OpenCode), or `.gemini/settings.json` (Gemini). Entries configure the
  `badge`, `commons`, `docket`, and `bob` commands with `--session-file` and
  `SAGE_BADGE_URL`.
- **MCP.** `badge mcp --db <path> --session-file <path>` starts a stdio MCP
  server. `initialize` reports protocol version `2024-11-05` by default,
  `serverInfo.name = "sage-badge"`, and `tools` capability with
  `listChanged: false`. Public tools are always listed; session tools require
  a valid live session; admin tools require an owner or chief; launcher tools
  are never listed for the MCP caller.
- **Observability.** Telemetry uses the dotted attributes `gen_ai.agent.id`,
  `gen_ai.agent.name`, `sage.badge.session`, `sage.badge.op`,
  `sage.badge.outcome`, and `sage.trace_id`. `record_op_span` emits one scrubbed
  `tracing` event per dispatch, including refusals and unknown operations.
  `init_json_tracing` installs a JSON subscriber and is idempotent.
- **Audit and alerts.** Audit events record actor, session, operation, target,
  outcome, and optional command id. Alerts record the first and second
  fingerprints for binding mismatches and second sessions. Stream event kinds
  observed in code include `badge.issued`, `badge.suspended`, `badge.retired`,
  `badge.reinstated`, `badge.term_renewed`, `badge.limits_updated`,
  `session.opened`, `session.renewed`, `session.ended`, `session.revoked`,
  `session.lapsed`, `session.second_session`, `invite.minted`,
  `invite.withdrawn`, `invite.lapsed`, `door.granted`, `door.revoked`,
  `launcher.registered`, and `launcher.rotated`.

## Audit Findings

1. **Parity is structural, not duplicated.** `OP_SPECS` is the single source
   for CLI listing, HTTP listing, HTTP dispatch validation, and MCP tool
   listing, so names and access classes cannot drift between transports.
2. **Authentication ordering is deliberate.** `preflight_auth` runs before
   `handlers::dispatch_inner`, and `check` additionally requires a session
   credential even though its operation access is public.
3. **Privilege is checked in handlers, not only in access classes.**
   `badge-retire` is session-class but authorizes owner/chief or the requester
   of its own crew; `launcher-rotate` and `device-approve` perform owner-only
   checks inside their handlers.
4. **Secrets have a single return field.** Handlers expose raw material only
   as `credential`, `code`, or `user_code`, and dispatch scrubs known and
   payload-supplied secrets from errors and telemetry.
5. **Session correctness is transaction-oriented.** Open, rejoin, redeem,
   suspend, retire, renew, and revoke operate inside immediate SQLite
   transactions; alerts and refusals are committed where the code requires an
   alert to survive a refusal.
6. **The event stream is pull-based.** There is no long-lived subscription in
   the server: each request reads a bounded page after a caller-supplied `seq`.
   `next_seq` is the last returned event's sequence, or the input `after` when
   the page is empty.
7. **Host and origin checks are independent.** The Host guard applies to every
   request when a Host header is present; the Origin/Referer guard applies only
   to `POST`, `PUT`, and `DELETE`.
8. **No rate-limit middleware is present.** The router layers only
   `request_guard` and `security_headers`; the repository defines no throttling
   or rate-limit layer.
9. **Landlock is available but not wired into the CLI.** `src/sandbox.rs`
   implements `probe_landlock`, `apply_landlock`, and `SandboxPolicy`, but no
   module outside `src/sandbox.rs` calls them. The module documents that a
   launcher must apply confinement before executing an agent.
10. **Cutover import is store-only.** `BadgeStore::cutover_import` exists and
    refuses unless the store is empty and `commons_stopped` is true, but no
    entry in `OP_SPECS` or the CLI exposes it.
11. **The web dashboard is intentionally narrow.** `/web/action` maps only
    approve-device, mint-invite, suspend, and reinstate actions (plus aliases);
    it re-renders HTML rather than returning a JSON operation envelope.
12. **Dashboard access is owner/chief only.** `/web` and `/web/action` reject
    non-privileged sessions, and `/web/login` permits a link credential only
    for a non-privileged badge or a privileged badge already using a passkey
    session.

## Open Questions

- How is the first owner session expected to be created in a fresh deployment?
  `web/login` can open one through the owner-device passkey path, while
  `device-approve` itself requires an existing owner session.
- Which component is responsible for calling `apply_landlock` before launching
  an agent? The sandbox module defines the policy, but this repository contains
  no launcher call site.
- Should `cutover_import` be exposed as an operation, or is it intentionally a
  store-only migration hook for an external cutover tool?
- How should stream consumers handle gaps when `limit` is smaller than the
  available backlog? The server returns `next_seq` but does not loop or push.
- Is the documented Bob overlap window from `SPEC.md` enforced anywhere in
  this crate, or does it remain an operational procedure outside the service?
- Are additional security controls such as rate limiting expected at a reverse
  proxy, given that the server itself defines none?
