# sage-badge Knowledge Map

This map records what `sage-badge` (package `sage-badge` 0.1.0, edition 2021)
is, how its flows run, and the invariants that hold its design together. Every
statement below is observed in `src/`, `contracts/`, `tests/e2e_security.rs`,
`Cargo.toml`, or `SPEC.md`; nothing is inferred from outside documentation.
For prose orientation see the [architecture summary](sage-badge-summary.md);
for task and reference documentation see the [documentation index](../index.md).

## 1. Factual Knowledge

### Package, targets, and exit codes

| Fact | Observed value | Source |
| --- | --- | --- |
| Library target | `sage_badge` (`src/lib.rs`) | `Cargo.toml` |
| Binary target | `badge` (`src/bin/badge.rs`) | `Cargo.toml` |
| Service description | "The badge office: identity, doors, and client-bound sessions (ADR-0054)" | `Cargo.toml` |
| Binary exit `0` | success | `src/bin/badge.rs` |
| Binary exit `1` | actionable `BadgeError::Refused` (refusal JSON on stderr) | `src/bin/badge.rs` |
| Binary exit `2` | usage or transport error (`badge: …` on stderr) | `src/bin/badge.rs` |
| Default server bind | `127.0.0.1:4295` | `src/cli.rs` (`ServeArgs`) |
| Default CLI URL | `http://127.0.0.1:4295` (`--url` / `SAGE_BADGE_URL`) | `src/cli.rs` (`Cli`) |
| Default DB path | `SAGE_BADGE_DB`, else `$SAGE_BADGE_HOME/badge.db` (default `~/.sage/badge/badge.db`) | `src/cli.rs`, `src/join.rs` |

### The operation table (single source of truth)

`OP_SPECS` in `src/ops/mod.rs` defines 36 operations. The same table drives
the CLI `badge ops` listing, `GET /api/badge/v1/ops`, HTTP dispatch, and MCP
`tools/list`, so names and access classes cannot drift between transports.

| Access class (`OpAccess`) | Count | Operations |
| --- | --- | --- |
| `public` | 6 | `badge-init`, `join`, `check`, `device-start`, `device-poll`, `sweep` |
| `launcher` | 3 | `session-open`, `session-rejoin`, `launcher-crew-request` |
| `session` | 12 | `whoami`, `badge-show`, `badge-list`, `session-list`, `door-list`, `session-renew`, `session-end`, `crew-request`, `link`, `pool-free`, `device-approve`, `badge-retire` |
| `admin` | 15 | `badge-issue`, `door-grant`, `door-revoke`, `badge-suspend`, `badge-reinstate`, `term-renew`, `limits-set`, `invite-mint`, `invite-withdraw`, `session-revoke`, `launcher-register`, `launcher-rotate`, `audit`, `alerts`, `pool-add` |

Note the one deliberate mismatch between grouping and access class:
`badge-retire` is declared `session`-class (in the admin comment block of
`OP_SPECS`), and its handler authorizes owner/chief or the requester of its own
crew in the store (`src/store/badges.rs`, `retire_badge`).

### Core types and constants

| Item | Observed value | Source |
| --- | --- | --- |
| Badge kinds (`Kind`) | `owner`, `chief`, `manager`, `member`, `session`, `worker`, `reviewer`, `visitor` | `src/types.rs`, `contracts/badge.v2.json` |
| Time-boxed kinds | `worker`, `reviewer`, `visitor` (must carry `Term::Until`) | `src/types.rs` |
| Standing kinds | `owner`, `chief`, `manager`, `member`, `session` | `src/types.rs` |
| Privileged kinds | `owner`, `chief` (`is_privileged`) | `src/types.rs` |
| Crew kinds | `worker`, `reviewer` | `src/types.rs` |
| Bearers / audiences | `person`/`agent`; `in_house`/`guest` | `src/types.rs` |
| Session cap (`MAX_SESSION_TTL_MS`) | `43_200_000` ms (12 hours) | `src/types.rs` |
| Default invite TTL (`DEFAULT_INVITE_TTL_MS`) | `600_000` ms (10 minutes) | `src/types.rs` |
| Device-code TTL | `600_000` ms (`DEVICE_CODE_TTL_MS`) | `src/store/invites.rs` |
| Device-poll default renew | `3_600_000` ms (1 hour) | `src/ops/handlers.rs` |
| Secret size | 32 random bytes → 64 lowercase hex chars; stored as SHA-256 hex digest | `src/token.rs` |
| Default limits | `crew_limit 0`, `max_sessions 1`, `max_web_sessions 1` | `src/ops/parse.rs` |
| Owner init limits | `crew_limit u32::MAX`, `max_sessions 4`, `max_web_sessions 4` | `src/store/badges.rs` |
| Crew badge limits | `crew_limit 0`, `max_sessions 1`, `max_web_sessions 1` | `src/store/badges.rs` |

### Door catalogue (`contracts/doors.v1.json`)

Four services. Each right lists kind ceilings, kind defaults, and parameters.

| Service | Rights | Parameterized right |
| --- | --- | --- |
| `commons` | `read`, `post` | — |
| `docket` | `read`, `file`, `describe`, `decide`, `plan`, `claim`, `review`, `administer` | `claim` requires `max_live ≥ 1` |
| `bob` | `read`, `operate`, `settle` | — |
| `alfred` | `read`, `capture` | — |

Ceiling examples observed in the contract: `docket::decide` and
`docket::administer` are owner/chief only; `docket::claim` ceilings include
owner, chief, manager, member, session, worker; `bob::settle` is owner/chief
only. Default `max_live` bounds produced by `max_live_for` in `src/doors.rs`:
owner/chief `u32::MAX`, manager `4`, other kinds `1`.

### State machines (TLA+ conformance, `src/machines.rs`)

Badge edges: `none --issue--> active`; `active --suspend--> suspended`;
`suspended --reinstate--> active`; `active|suspended --retire--> retired`;
`active|suspended --term_end--> retired`.

Session edges: `none --open--> live`; `live --renew--> live`;
`live --end--> ended`; `live --revoke--> revoked`; `live --lapse--> lapsed`.

Invite edges: `none --mint--> minted`; `minted --redeem--> redeemed`;
`minted --withdraw--> withdrawn`; `minted --lapse--> lapsed`.

Sweeper `term_end` retires both `Active` and `Suspended` time-boxed badges
whose term has ended, with stream reason `"term ended"` (Finding #7).

### Durable store (SQLite, `src/store/schema.rs`)

Eleven tables created by `SCHEMA_SQL`: `badges`, `doors`, `sessions`,
`invites`, `launchers`, `device_codes`, `pool_extra`, `audit_events`,
`alerts`, `event_stream`, and `receipts` (idempotency, keyed by
`(command_id, op)`). File stores run WAL with `synchronous = FULL`, foreign
keys on, a 5000 ms busy timeout, parent directory mode `0700`, database file
mode `0600`.

### Event-stream kinds (observed in `src/store/`)

`badge.issued`, `badge.suspended`, `badge.reinstated`, `badge.retired`,
`badge.term_renewed`, `badge.limits_updated`, `session.opened`,
`session.renewed`, `session.ended`, `session.revoked`, `session.lapsed`,
`session.second_session`, `invite.minted`, `invite.withdrawn`,
`invite.lapsed`, `door.granted`, `door.revoked`, `launcher.registered`,
`launcher.rotated`, `device_code.approved`.

### HTTP surface (summary; full reference in `docs/reference/cli-and-http-api.md`)

| Route | Behavior |
| --- | --- |
| `GET /health` | `{"ok":true}` |
| `GET /api/badge/v1/ops` | `{"ops":[…]}` from `OP_SPECS` |
| `POST /api/badge/v1/ops/{name}` | `{ok:true,result}` envelope |
| `POST /api/badge/v1/check` | defaults missing/null `service` to `commons`; returns badge/session/doors unwrapped |
| `GET /api/badge/v1/stream?after=&limit=` | requires a live session; JSON page or SSE |
| `GET /web`, `POST /web/login`, `POST /web/action` | owner/chief dashboard |

### Repository map

| Path | Responsibility |
| --- | --- |
| `src/bin/badge.rs` | Binary entry point and exit-code mapping |
| `src/cli.rs` | Clap CLI: `serve`, `init`, `join`, `mcp`, `ops`, `op`, external-subcommand fallback |
| `src/lib.rs` | Library module list; `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used)]` |
| `src/ops/mod.rs` | `OP_SPECS`, `OpAccess`, preflight auth, dispatch, secret scrubbing |
| `src/ops/handlers.rs` | Per-operation handlers; authentication before payload parsing |
| `src/ops/parse.rs` | Liberal payload parsers (kinds, services, scopes, doors, limits, terms, fingerprints, invites) |
| `src/server.rs` | Axum routes, Host/Origin guard, security headers, auth extraction |
| `src/web.rs` | Login/dashboard HTML with `escape_html` on rendered data |
| `src/mcp.rs` | Line-delimited JSON-RPC 2.0 stdio MCP (`initialize`, `ping`, `tools/list`, `tools/call`) |
| `src/client.rs` | Loopback HTTP client and envelope decoding (`BadgeClient`) |
| `src/store/` | Schema plus badges/sessions/invites/launchers over SQLite transactions |
| `src/doors.rs` | Door catalogue loading, grant validation, effective doors |
| `src/machines.rs` | Badge/session/invite state machines and lazy-expiry helpers |
| `src/types.rs` | Domain types, limits, reserved handles, binding derivation, invariants |
| `src/passkey.rs` | Owner-device verifier (network + login + plausible assertion) and test verifier |
| `src/pool.rs` | Name pool: embedded entries, reserved handles, validated additions |
| `src/join.rs` | Harness adapters: fingerprints, `0600` session files, project-local MCP config |
| `src/sandbox.rs` | Landlock confinement policy (`probe_landlock`, `apply_landlock`) |
| `src/token.rs` | Secret minting, SHA-256 hashing, constant-time verification (`subtle`) |
| `src/secret.rs` | Non-serializing `Secret` wrapper; `redact_credentials` / `redact_json` |
| `src/telemetry.rs` | Dotted telemetry attributes; scrubbed spans; `init_json_tracing` |
| `contracts/` | `badge.v2.json`, `doors.v1.json`, `name-pool.v1.json` (embedded at build time) |
| `tests/e2e_security.rs` | End-to-end scenarios over a real store and loopback server |

## 2. Procedural Knowledge

### HTTP operation request

1. The `request_guard` middleware checks the `Host` header (loopback, tailnet
   IPv4/IPv6, or `*.ts.net`) and, for `POST`/`PUT`/`DELETE`, any present
   `Origin`/`Referer`.
2. The handler extracts `CallerAuth` (session bearer/cookie, launcher secret,
   fingerprint, peer, passkey assertion) and the optional command id
   (`Idempotency-Key` header or `command_id` body field).
3. `ops::dispatch` collects known secrets, then runs `preflight_auth`
   (credential presence by access class) **before** any payload parsing.
   `check` additionally requires a session credential despite being
   public-class.
4. The handler authenticates (`require_session` / `require_admin` /
   `require_owner` / launcher verification) and only then parses domain
   fields via `src/ops/parse.rs`.
5. The store runs the mutation inside an `IMMEDIATE` SQLite transaction,
   appending audit and stream rows in the same commit.
6. Dispatch scrubs secrets from errors; the server wraps success as
   `{"ok":true,"result":…}` and refusals as
   `{"ok":false,"refusal":{"code","cause","fix"}}` with security headers on
   every response.

### Service `check`

`check` (or `POST /api/badge/v1/check`) hashes the presented credential,
verifies it constant-time, rejects non-live sessions and invalid badges
(lazy expiry), enforces the owner-device rule for privileged web sessions,
compares the client binding (committing a `BindingMismatch` alert and audit
row before refusing), and returns effective doors for the requested service.
There is no caching: every call re-reads live state.

### Invite mint and redeem

Minting (admin): the actor must be an active owner/chief; owner/chief offers
are refused (`invite_forbidden_for_privileged_kind`); door specs are validated
against ceilings and the audience wall; TTL must be positive (default
`600_000` ms); the code is shown once in the `code` field and only its hash is
stored. Replaying `invite-mint` with the same command id refuses with
`command_already_applied` because the code cannot be shown twice.

Redeeming (`join`): the code is hashed and resolved in a read snapshot
(unknown code → `invalid_invite`; non-`Minted` life → the invite machine's
refusal; expired → `invite_expired`), then re-checked inside an `IMMEDIATE`
transaction that conditionally flips the invite to `redeemed`. A new-badge
offer inserts the badge (handle resolution: explicit handle, else pool) plus a
one-hour invite session; a new-session offer checks the target badge, path
policy, and agent-channel limit first — a limit breach commits a
`SecondSession` alert and refuses without consuming the invite. Stream events
`badge.issued` (new badge) and `session.opened` are appended in the same
transaction, and the raw credential is returned once in `credential`.

### CLI join (harness adapters, `src/join.rs`)

`badge join <code> --harness <h> [--project-dir <dir>]` collects a fingerprint
(stable harness session env var when set, else host/pid/process-start),
redeems over HTTP, writes the raw credential to
`$SAGE_BADGE_HOME/sessions/<session-id>` (directory `0700`, file `0600`, raw
bytes only), writes project-local MCP config (`.mcp.json`, `.codex/config.toml`,
`opencode.json`, or `.gemini/settings.json`) configuring the `badge`,
`commons`, `docket`, and `bob` commands with `--session-file` and
`SAGE_BADGE_URL` (never the raw credential, never user-scope paths), then
prints the welcome block and both file paths. Supported harnesses:
`claude-code`, `codex`, `opencode`, `gemini`.

### Owner CLI device flow (Finding #10)

`device-start` (public) mints a device id and a 64-hex user code with a
10-minute TTL, bound to the caller's fingerprint. `device-approve` requires an
owner session and a successful owner-device verification before the user code
is read. `device-poll` returns the pending shape until approval; the first
poll after approval mints the passkey session and credential and marks the
code `consumed`, and later polls keep returning the pending shape rather than
re-showing the credential. Polling from a different binding refuses with
`binding_mismatch`. Default renew length is one hour.

### Launcher sessions and atomic rejoin (Findings #2–#4)

Launchers are named credentials (32-byte secret, SHA-256 hash stored) scoped
to allowed kinds, registered by an active owner/chief and rotated only by the
active owner; owner is never an allowed kind. `session-open` verifies the
launcher against the target badge's kind before parsing the rest of the
payload. `session-rejoin` ends the badge's live agent session and opens the
replacement for the new fingerprint in one transaction, so a client crash
does not produce a spurious `second_session` refusal or alert.

### Crew requests

`crew-request` (session) and `launcher-crew-request` (launcher) create a
time-boxed worker/reviewer badge plus session. The requester must be an
active manager or session badge with a project and a non-zero, unexceeded
`crew_limit`; an active chief must exist to be credited as creator; doors come
from `default_doors` on the requester's project scope. Replay with the same
command id refuses (`command_already_applied`) because only the credential
hash is stored.

### Suspend, reinstate, retire (Finding #5)

`suspend_badge` and `retire_badge` revoke all `Live` sessions of the target in
the same transaction (`Live → Revoked`). Reinstate does not resurrect them.
The owner badge can never be suspended or retired (`OwnerNeverLockedOut`);
only the owner may suspend a chief (`forbidden_actor`); retire is additionally
blocked while the target manages active/suspended badges
(`badge_manages_active_badges`).

### Stream catch-up and the `seq` claim guard (Finding #6)

`GET /api/badge/v1/stream?after=<seq>&limit=<n>` requires a live session
(dispatched as `whoami`) and returns `{"events":[…],"next_seq":<last seq or
after>}` (HTTP default `limit` 100), or SSE records (`id`/`event`/`data`) when
`Accept` contains `text/event-stream`. Downstream consumers record the `seq`
of the last event they acted on at claim time, so a stale suspend event seen
later cannot revoke a claim made by a subsequently reinstated badge.

### Sweep

The public `sweep` operation lapses expired sessions and invites and retires
ended terms (from both `Active` and `Suspended`), returning a `SweepReport`
with `badges_retired`, `sessions_lapsed`, and `invites_lapsed`. Correctness
never depends on the sweeper: `check`, renew, and redeem compare timestamps
lazily on every call.

## 3. Conceptual Knowledge

sage-badge is an authorization office, not a user database. Three ideas carry
the design:

- **One operation table, many transports.** `OP_SPECS` is the only definition
  of operation names, access classes, and summaries. CLI, HTTP, and MCP are
  adapters that list and dispatch from it; authentication presence is enforced
  before payload parsing centrally in `ops::dispatch`, and finer privilege
  (admin, owner, self-or-privileged) is enforced in handlers and store checks.
- **Credentials are capabilities shown once.** Every secret (session,
  launcher, invite code, device code) is 32 random bytes rendered as 64 hex
  characters, stored only as a SHA-256 digest, compared constant-time, and
  returned exactly once in a single JSON field (`credential`, `code`, or
  `user_code`). The `Secret` type cannot serialize, renders as
  `Secret(<redacted>)`, and dispatch/server/telemetry scrubbing removes secret
  strings from errors and logs as defense in depth.
- **Sessions are client-bound and time-boxed.** A session is bound to a
  fingerprint-derived binding (harness session when available, else process
  identity). Presenting a credential from a different binding refuses and
  alerts. Two independent channels (`agent` for invite/launcher,
  `web` for passkey/link) are counted separately against per-badge limits,
  every session is capped at 12 hours (`now < until` and `now < max_until`),
  and expiry is lazy — validity is computed from timestamps on each call with
  zero cache, while the sweeper merely materializes the same transitions.

Privilege is path-based (Finding #1): owner web/CLI sessions open only via a
passkey ceremony on the owner's tailnet device; chief sessions open only via
its registered launcher; invites and links never offer owner/chief sessions;
launchers never launch owner. Doors are catalogue-validated grants (right
exists, kind within ceiling, audience wall holds, `Scope::All` owner/chief
only, `max_live` present exactly when required), and effective doors are
derived (owner: all rights on `Scope::All`; chief: ceiling rights on
`Scope::All`; everyone else: explicit rows for the service). The event stream
is the integration contract: monotonic `seq` values let downstream services
make claim-time decisions that stale events cannot undo.

```mermaid
%%{init: {"theme": "base", "themeVariables": {"fontFamily": "Berkeley Mono, JetBrains Mono, IBM Plex Mono, ui-monospace, Consolas, monospace", "primaryColor": "#fafaf7", "primaryTextColor": "#1a1a1a", "primaryBorderColor": "#1a1a1a", "lineColor": "#3a3a3a", "secondaryColor": "#efefe7", "tertiaryColor": "#e2e2da"}}}%%
flowchart LR
  CLI[Transports CLI HTTP MCP] --> DISP[Dispatch OP_SPECS preflight auth]
  DISP --> STORE[BadgeStore SQLite transactions]
  STORE --> BADGE[Badge identity and life]
  BADGE --> DOORS[Doors ceilings audience wall]
  BADGE --> SESS[Client-bound sessions]
  INV[One-time invites] --> BADGE
  INV --> SESS
  LAU[Scoped launchers] --> SESS
  PASS[Owner passkey device] --> SESS
  SESS --> STREAM[Event stream seq audit alerts]
  DOORS -.effective doors.-> SESS
```

The diagram has ten boxes: three of the session-opening paths (invite,
launcher, passkey) converge on client-bound sessions, while `link` opens a
session from an existing authenticated session; badges own doors; and every
mutation flows through the store into the sequenced stream that downstream
services consume. Deeper rationale is in
[architecture and invariants](../explanation/architecture-and-invariants.md).

## 4. Questions

- **First owner session.** In a fresh deployment, `web/login` can open the
  first owner session through the owner-device passkey path, while
  `device-approve` itself requires an existing owner session. Is that the
  intended bootstrap on every install, or should `badge init` also offer a
  one-time local credential?
- **Passkey verification boundary.** `src/passkey.rs` documents that it checks
  device binding and assertion plausibility (each field at least 8 bytes) but
  performs no cryptographic WebAuthn verification of the signature. Which
  component, if any, is expected to add cryptographic verification?
- **Landlock call site.** `src/sandbox.rs` implements `probe_landlock` and
  `apply_landlock` with a fail-closed policy, but no module outside
  `src/sandbox.rs` calls them. Which launcher is responsible for applying
  confinement before executing an agent?
- **Cutover import exposure.** `BadgeStore::cutover_import` refuses unless the
  store is empty and `commons_stopped` is true, but neither `OP_SPECS` nor the
  CLI exposes it. Is it intentionally a store-only hook for an external
  cutover tool?
- **Stream gaps.** When `limit` is smaller than the backlog, the server
  returns `next_seq` but neither loops nor pushes. Should consumers page
  until empty, and should gaps ever be signaled explicitly?
- **Bob overlap window.** `SPEC.md` Finding #9 documents an overlap window
  until Increment 6 during which chief suspends in both systems if needed.
  No code in this crate enforces it; is it purely an operational procedure?
- **Rate limiting.** The router layers only `request_guard` and
  `security_headers`; no throttling middleware exists in the crate. Is rate
  limiting expected at a reverse proxy or tailnetServe hop?
