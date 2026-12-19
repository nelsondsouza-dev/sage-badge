# CLI and HTTP API reference

Package `sage-badge` 0.1.0 (edition 2021). Library `sage_badge`, binary
`badge`. Service prefix: `/api/badge/v1`. Default address:
`127.0.0.1:4295`.

## Binary exit codes

| Code | Meaning | Source |
| --- | --- | --- |
| `0` | Success | `src/bin/badge.rs` |
| `1` | Actionable `BadgeError::Refused`; refusal JSON printed to stderr | `src/bin/badge.rs` |
| `2` | Usage or transport error; message prefixed `badge: ` on stderr | `src/bin/badge.rs`, Clap |

## CLI commands

Global option: `--url <url>` (global, env `SAGE_BADGE_URL`, default
`http://127.0.0.1:4295`).

| Command | Arguments | Behavior |
| --- | --- | --- |
| `badge serve` | `--bind <addr>` (default `127.0.0.1:4295`); `--db <path>` (env `SAGE_BADGE_DB`); `--owner-login <login>` (env `SAGE_BADGE_OWNER_LOGIN`) | Opens the local store, installs `TailnetPasskeyVerifier(owner_login, true)`, serves HTTP, prints `badge server listening on http://<addr>`, waits for Ctrl-C, shuts down gracefully. |
| `badge init` | `--handle <h>`; `--name <n>`; `--db <path>` (env `SAGE_BADGE_DB`) | With `--db`: local `init_owner`, prints `{"badge":…}`. Without `--db`: HTTP `badge-init` operation. |
| `badge join` | `<code>`; `--harness <claude-code\|codex\|opencode\|gemini>`; `--project-dir <dir>` (default: current directory) | Redeems over HTTP, writes session file and project-local MCP config, prints welcome + paths. |
| `badge mcp` | `--db <path>` (env `SAGE_BADGE_DB`); `--session-file <path>` (env `SAGE_BADGE_SESSION_FILE`) | Runs a local stdio MCP server over a local store with `StaticPasskeyVerifier(true)`. |
| `badge ops` | — | Prints one line per operation: name, access, `read`/`write`, summary. |
| `badge op` | `<name>`; `--json <payload>` (default `{}`); `--command-id <id>`; `--session-file <path>` (env `SAGE_BADGE_SESSION_FILE`) | Invokes one operation over HTTP; prints the result object as pretty JSON. |
| `badge <name>` | external-subcommand fallback; accepts `--json`, `--command-id`, `--session-file` (space or `=` form) | Equivalent to `badge op <name>`. |

Session file resolution: `--session-file` / `SAGE_BADGE_SESSION_FILE` is read
trimmed; an empty file is an error. `SAGE_BADGE_LAUNCHER_SECRET`, when
non-empty, is attached as the launcher credential; `TAILSCALE_USER_LOGIN`,
when non-empty, is attached as the tailnet login.

## `badge ops` output format

One line per `OP_SPECS` entry, formatted `name` left-padded to 22, space,
access to 9, space, mode to 5, space, summary:

```text
badge-init             public    write Initialize the owner badge on an empty store.
join                   public    write Redeem an invite code for a badge and session credential.
check                  public    read  Validate a session credential for a service and return effective doors.
```

## Environment variables

| Variable | Used by | Default / meaning |
| --- | --- | --- |
| `SAGE_BADGE_URL` | CLI global `--url` | `http://127.0.0.1:4295` |
| `SAGE_BADGE_DB` | `serve`, `init`, `mcp` | Store path; otherwise `$SAGE_BADGE_HOME/badge.db` |
| `SAGE_BADGE_HOME` | `join`, DB default | `~/.sage/badge`; session files under `sessions/` |
| `SAGE_BADGE_SESSION_FILE` | `mcp`, `op` | Path of a session credential file |
| `SAGE_BADGE_LAUNCHER_SECRET` | `op` | Launcher credential sent as `X-Launcher-Secret` |
| `SAGE_BADGE_OWNER_LOGIN` | `serve` | Expected tailnet owner login |
| `TAILSCALE_USER_LOGIN` | `op` | Sent as `Tailscale-User-Login` header |
| `CLAUDE_SESSION_ID`, `CLAUDE_CODE_SESSION_ID` | fingerprint | Claude Code stable client session id |
| `CODEX_SESSION_ID`, `CODEX_THREAD_ID` | fingerprint | Codex stable client session id |
| `OPENCODE_SESSION_ID` | fingerprint | OpenCode stable client session id |
| `GEMINI_SESSION_ID`, `ANTIGRAVITY_CONVERSATION_ID` | fingerprint | Gemini stable client session id |
| `HOSTNAME`, `HOST` | fingerprint | Host fallback (`localhost` when both absent/empty) |
| `SAGE_PROCESS_START` | fingerprint | Process-start override; else `/proc/self/stat` field 22, else `unknown` |

Harness detection for `op`/`mcp` fingerprints checks Claude Code variables,
then Codex, then Gemini, and defaults to OpenCode.

## Operation table (`OP_SPECS`)

Access classes: `public` = no credential required at dispatch (exception:
`check` still requires a session credential); `launcher` = launcher credential
required; `session` = session credential required; `admin` = owner or chief
session required (enforced in the handler after session authentication).

| Name | Access | Mode | Summary |
| --- | --- | --- | --- |
| `badge-init` | public | write | Initialize the owner badge on an empty store. |
| `join` | public | write | Redeem an invite code for a badge and session credential. |
| `check` | public | read | Validate a session credential for a service and return effective doors. |
| `device-start` | public | write | Start the owner CLI passkey device-code flow. |
| `device-poll` | public | write | Poll a pending owner CLI device-code approval. |
| `sweep` | public | write | Lapse expired sessions and invites and retire ended terms. |
| `session-open` | launcher | write | Open a launcher-bound agent session. Returns the credential once. |
| `session-rejoin` | launcher | write | Atomically replace a live agent session for a new client binding. |
| `launcher-crew-request` | launcher | write | Request a time-boxed crew badge and session by launcher credential. |
| `whoami` | session | read | Return the caller's badge, session, doors, and live sessions. |
| `badge-show` | session | read | Show one badge (self unless owner/chief). |
| `badge-list` | session | read | List badges (self unless owner/chief). |
| `session-list` | session | read | List sessions (self unless owner/chief). |
| `door-list` | session | read | List doors (self unless owner/chief). |
| `session-renew` | session | write | Renew the caller's session up to its maximum lifetime. |
| `session-end` | session | write | End the caller's session (or a target session as owner/chief). |
| `crew-request` | session | write | Request a time-boxed crew badge and session. |
| `link` | session | write | Mint a one-time web sign-in link/session (never owner/chief). |
| `pool-free` | session | read | List unused name-pool entries. |
| `device-approve` | session | write | Approve an owner CLI device code with an owner session and passkey. |
| `badge-issue` | admin | write | Issue a badge (admin only). |
| `door-grant` | admin | write | Grant a door to a badge (admin only). |
| `door-revoke` | admin | write | Revoke a door from a badge (admin only). |
| `badge-suspend` | admin | write | Suspend a badge and revoke its live sessions (admin only). |
| `badge-reinstate` | admin | write | Reinstate a suspended badge (admin only). |
| `badge-retire` | session | write | Retire a badge and revoke its live sessions (owner/chief, or requester for own crew). |
| `term-renew` | admin | write | Extend a time-boxed badge's term (admin only). |
| `limits-set` | admin | write | Set a badge's crew and session limits (admin only). |
| `invite-mint` | admin | write | Mint an invite (admin only). Returns the code once. |
| `invite-withdraw` | admin | write | Withdraw a minted invite (admin only). |
| `session-revoke` | admin | write | Revoke a session (admin only). |
| `launcher-register` | admin | write | Register a named launcher credential (admin only). Returns it once. |
| `launcher-rotate` | admin | write | Rotate a launcher credential (owner only). Returns it once. |
| `audit` | admin | read | Read audit events (admin only). |
| `alerts` | admin | read | Read session alerts (admin only). |
| `pool-add` | admin | write | Add an entry to the name pool (admin only). |

Counts: 6 `public`, 3 `launcher`, 12 `session`, 15 `admin`; 36 total.

## Per-operation payload requirements

Canonical keys are shown; the parsers in `src/ops/parse.rs` also accept the
aliases noted in `src/ops/handlers.rs` (camelCase twins, `id` for
`badge_id`/`session_id`/`invite_id` where listed there, and wrapper objects
under `req`, `request`, `input`, `payload`, `badge`, `issue`, `data` for
issue-style payloads).

| Operation | Required / notable fields | Result (success) |
| --- | --- | --- |
| `badge-init` | `handle`, `name` (non-empty strings) | `{badge}` |
| `join` | `code` (aliases `invite_code`, `credential`) | `{badge, session, credential}` |
| `check` | `service` (handler requires it on the op route; the `/check` route defaults missing/null to `commons`) | `{badge, session, doors}` |
| `device-start` | — | `{device_id, user_code, expires_at, status:"pending"}` |
| `device-poll` | `device_id`; optional `renew_length_ms` (default `3600000`, non-positive → 1 hour) | `{device_id, status:"pending", pending:true, approved:false, session:null, credential:null}` until approved, then once `{device_id, status:"approved", pending:false, approved:true, session, credential}`; later polls return the pending shape again because the code is `consumed` |
| `sweep` | — | `{badges_retired, sessions_lapsed, invites_lapsed}` |
| `session-open` | `badge_id`, `renew_length_ms`; optional `target_fingerprint` (else caller fingerprint) | `{badge_id, session, credential, launcher}` |
| `session-rejoin` | same as `session-open` | same as `session-open` |
| `launcher-crew-request` | `kind` (requester resolved from `requester_badge_id` aliases or the launcher-named badge handle); crew fields below | `{badge, session, credential}` |
| `whoami` | — | `{badge, session, sessions, doors}` |
| `badge-show` | optional `handle` or `badge_id` (self unless owner/chief) | `{badge}` |
| `badge-list` | optional `ids` (array) and/or `project` (self-filtered unless owner/chief) | `{badges}` |
| `session-list` | optional `badge_id`, `only_live` (default `false`) | `{sessions, badge_id}` |
| `door-list` | optional `badge_id` | `{doors, badge_id}` |
| `session-renew` | `renew_length_ms` (required) | `{session}` |
| `session-end` | optional `session_id` (own session unless owner/chief) | `{session}` |
| `crew-request` | `kind` (`worker`/`reviewer`), `until_ms`, `renew_length_ms`; optional `handle`, `name`, `note`, fingerprints | `{badge, session, credential}` |
| `link` | `service`; optional `renew_length_ms` (default `43200000`) | `{credential, code, session, expires_at, badge_id, service}` |
| `pool-free` | — | `{entries, free}` (same array twice) |
| `device-approve` | `user_code` (after owner session + owner-device verification) | `{device_id, approved:true, status:"approved"}` |
| `badge-issue` | `kind`; optional `handle`, `name`, `note`, `bearer`, `audience`, `project`, `manager`, `harness`, `model`, `term`, `limits`, `doors[]` | `{badge}` |
| `door-grant` | target (`badge_id` or `handle`) + `door`/`spec`/`grant` object, else flat `service`, `scope`, `right`, `max_live` | `{door, badge_id}` |
| `door-revoke` | target + `door`/`spec` object or flat `service`, `scope`, `right` | `{revoked:true, badge_id}` |
| `badge-suspend` | target; optional `reason` (default `"suspended"`) | `{badge}` |
| `badge-reinstate` | target | `{badge}` |
| `badge-retire` | target; optional `reason` (default `"retired"`) | `{badge}` |
| `term-renew` | target + `until_ms` (or `term`/`new_term` until object) | `{badge}` |
| `limits-set` | target + `limits` object (`crew_limit`, `max_sessions`, `max_web_sessions`) | `{badge}` |
| `invite-mint` | offer fields (new-badge or new-session form); optional `ttl_ms` (default `600000`) | `{invite_id, id, code, expires_at}` |
| `invite-withdraw` | `invite_id` | `{withdrawn:true, invite_id}` |
| `session-revoke` | `session_id` | `{session}` |
| `launcher-register` | `name`; optional `allowed_kinds` (default: chief, manager, member, session, worker, reviewer, visitor; owner never allowed) | `{name, launcher, credential}` |
| `launcher-rotate` | `name` (owner only, in handler) | `{name, launcher, credential}` |
| `audit` | optional `after_seq` (default `0`), `limit` (default `100`) | `{events, audit}` (same array twice) |
| `alerts` | optional `after_seq`, `limit` | `{alerts}` |
| `pool-add` | `handle`, `name`; optional `note` (default empty) | `{entry}` |

### Invite offer forms

New-badge (flat fields or `{"offer_type":"new_badge", …}`):
`kind`, optional `audience` (default `guest` for visitor, else `in_house`),
`project`, `manager`, `handle`, `name`, `note`, `doors`,
`limits` (default `{crew_limit:0, max_sessions:1, max_web_sessions:1}`),
`term` (default: standing for standing kinds, `now + 30 days` for
time-boxed kinds).

New-session: `badge_id` present with no `kind` (or `"offer_type":"new_session"`),
optional `renew_length_ms` (default `43200000`).

### Crew request forms

`crew-request` and `launcher-crew-request` share `parse_crew_req`:
`kind` (`worker` or `reviewer`), `until_ms`, `renew_length_ms`, optional
`handle`, `name`, `note`, `target_fingerprint`/`fingerprint`, `harness`,
`model`. Session form takes the requester from the caller session; launcher
form takes `requester_badge_id` aliases or the badge whose handle equals the
launcher name.

## HTTP routes

| Method and path | Request / response |
| --- | --- |
| `GET /health` | `200 {"ok":true}` |
| `GET /api/badge/v1/ops` | `200 {"ops":[OpSpec…]}` (name, access, `is_write`, summary) |
| `POST /api/badge/v1/ops/{name}` | JSON body. Success: `200 {"ok":true,"result":…}`. |
| `POST /api/badge/v1/check` | Missing/null `service` defaults to `commons`. Success: `200` result object directly (`{badge,session,doors}`), no envelope. |
| `GET /api/badge/v1/stream?after=<seq>&limit=<n>` | Requires a live session (`whoami` dispatch). JSON: `{"events":[…],"next_seq":<last seq or after>}`. With `Accept: text/event-stream`: SSE `id:`/`event:`/`data:` records, `Content-Type: text/event-stream`, `Cache-Control: no-cache`. Defaults: `after=0`, `limit=100`. |
| `GET /web` | Owner/chief session → dashboard HTML; otherwise login HTML (`200`, or login page with message). |
| `POST /web/login` | JSON or form. Presented credential (non-privileged, or privileged passkey session) or owner-device passkey ceremony → dashboard + `Set-Cookie: sage_badge_session=…; HttpOnly; SameSite=Strict; Path=/`. |
| `POST /web/action` | Owner/chief session required. Actions: `approve`/`approve-device`/`device-approve`, `mint`/`mint-invite`/`invite-mint`, `suspend`, `reinstate` (plus `approve_device`, `mint_invite` forms). Re-renders dashboard HTML. |

Empty request bodies are treated as `{}` on JSON routes. Invalid JSON on the
operation routes is an `invalid_payload` refusal.

## Authentication and request headers

| Header | Meaning | Source |
| --- | --- | --- |
| `Authorization: Bearer <secret>` | Session credential | `src/server.rs`, `src/client.rs` |
| `Cookie: sage_badge_session=<secret>` | Session credential from `/web/login` | `src/server.rs` |
| `X-Launcher-Secret: <secret>` | Launcher credential | `src/server.rs`, `src/client.rs` |
| `Tailscale-User-Login: <login>` | Tailnet login for the owner-device verifier | `src/passkey.rs` |
| `X-Badge-Fingerprint: <json>` | Client `Fingerprint`; missing fields fall back to server HTTP fingerprint | `src/server.rs`, `src/client.rs` |
| `X-Passkey-Assertion: <json>` | Passkey assertion (or body `passkey_assertion`/`assertion`/flat `credential_id`+`challenge`+`signature`) | `src/server.rs` |
| `Idempotency-Key: <id>` | Command id (or body `command_id`/`idempotency_key`) | `src/server.rs`, `src/client.rs` |

`BadgeClient` (`src/client.rs`) always sends `X-Badge-Fingerprint`, and
sends the session bearer, launcher secret, tailnet login, and idempotency key
only when configured. Its methods are `op(name, payload, command_id)`,
`check(service)`, and `stream(after_seq, limit)`.

## Envelopes and status mapping

Operation routes:

| Outcome | Body |
| --- | --- |
| Success | `{"ok":true,"result":…}` |
| Refusal | `{"ok":false,"refusal":{"code":…,"cause":…,"fix":…}}` |
| Internal failure | `500 {"ok":false,"error":"internal"}` |

Status mapping on operation routes (`operation_refusal_status`): codes
`invalid_payload`, `missing_field`, `unknown_operation`, `invalid_slug`,
`invalid_handle`, `invalid_ttl`, `invalid_until`, `invalid_limits`,
`invalid_name`, `invalid_note`, `invalid_crew_kind`, `invalid_launcher_name`
→ `400`; all other refusals → `403`.

Status mapping on auth routes (`/check`, `/stream`, web): codes
`missing_credential`, `invalid_credential`, `bad_credential`,
`session_not_live`, `unknown_session` → `401`; otherwise the operation-route
mapping above.

Server-side statuses outside dispatch: unexpected `Host` →
`403 invalid_host`; cross-site `Origin`/`Referer` on mutating methods →
`403 cross_site_origin`.

Every response carries: `Content-Security-Policy: default-src 'self';
script-src 'none'; style-src 'self'; object-src 'none'; base-uri 'none';
frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`,
`X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`.

## Host and origin rules

Host allowlist (when a `Host` header is present): `localhost`, loopback IPv4
(`127.0.0.1`), loopback IPv6 (`::1`), tailnet IPv4 `100.64.0.0/10`, tailnet
IPv6 `fd7a:115c:a1e0::/48`, and `*.ts.net` (non-empty label, no `/`). Other
values → `403 invalid_host`.

Mutating methods (`POST`, `PUT`, `DELETE`) only: a present `Origin` (checked
first) or `Referer` must pass `origin_allowed` — `http` origins must be
loopback; `https` origins may be loopback, tailnet DNS, or tailnet IP.
Failures → `403 cross_site_origin`.

## Domain wire shapes

Badge (`contracts/badge.v2.json`, `schema_version: 2`): required fields
`schema_version`, `id`, `handle`, `name`, `note`, `kind`, `bearer`,
`audience`, `project`, `manager`, `runtime`, `term`, `limits`, `created_by`,
`requested_by`, `created_at`, `life`.

| Field | Values / rules |
| --- | --- |
| `handle` | `^[a-z]{3,16}$`; reserved-list handling per `validate_handle` (privileged kinds may hold reserved handles) |
| `name` / `note` | 1–80 / 1–160 characters, non-empty after trim |
| `kind` | `owner`, `chief`, `manager`, `member`, `session`, `worker`, `reviewer`, `visitor` |
| `bearer` | `person`, `agent` |
| `audience` | `in_house`, `guest` (immutable after issue; visitor must be `guest`) |
| `term` | `{"kind":"standing"}` or `{"kind":"until","until":<ms>}` |
| `limits` | `crew_limit ≥ 0`, `max_sessions ≥ 1`, `max_web_sessions ≥ 0` |
| `life` | `active`, `suspended`, `retired` on the wire (`none` is the pre-issue machine state only) |

Door: `{badge, service, scope, right, max_live}`. Scope JSON:
`{"kind":"all"}`, `{"kind":"channel","slug":"<slug>"}`,
`{"kind":"project","slug":"<slug>"}`. A guest scope is `channel:guest`,
`channel:guest-*`, `project:guest`, or `project:guest-*`.

Session: `{id, badge, binding, fingerprint, via, opened_at, until, max_until,
launched_by, life}`. `via` ∈ `passkey`, `link`, `invite`, `launcher`;
channels: passkey/link → `web`, invite/launcher → `agent`.

Fingerprint: `{harness, harness_session|null, host, cwd, pid,
process_start}`. Binding derivation: `<harness>:session:<id>` when a
non-empty harness session exists, else
`<harness>:proc:<host>:<pid>:<process_start>`.

## Constants

| Constant | Value |
| --- | --- |
| `MAX_SESSION_TTL_MS` | `43200000` (12 h) |
| `DEFAULT_INVITE_TTL_MS` | `600000` (10 min) |
| Device-code TTL (`DEVICE_CODE_TTL_MS`) | `600000` (10 min) |
| `device-poll` default renew | `3600000` (1 h) |
| Secret bytes / hex length | 32 bytes / 64 hex chars |
| Stored digest | SHA-256, 64 lowercase hex chars |
| SQLite pragmas (file store) | `journal_mode=WAL`, `synchronous=FULL`, `foreign_keys=ON`, `busy_timeout=5000` |
| Store file modes (Unix) | parent dir `0700`, DB file `0600`; session dir `0700`, session file `0600` |

## Refusal codes (observed)

| Area | Codes |
| --- | --- |
| Dispatch / auth presence | `missing_credential`, `unknown_operation` |
| Payload | `invalid_payload` (covers missing fields and wrong types), `invalid_slug`, `invalid_handle` |
| Session authentication | `invalid_credential`, `session_not_live`, `badge_not_valid`, `binding_mismatch`, `owner_device_required`, `unknown_session`, `unknown_badge`, `second_session` |
| Session lifecycle | `invalid_renew_length`, `session_expired`, `session_past_max_until`, `session_bounds_overflow`, `invalid_session_transition`, `invalid_rejoin_path` |
| Badge / invite machines | `invalid_badge_transition`, `invalid_invite_transition` |
| Privileged paths | `passkey_requires_owner`, `passkey_requires_owner_device`, `link_forbidden_for_privileged_kind`, `link_requires_live_session`, `invite_forbidden_for_privileged_kind`, `launcher_forbidden_for_owner`, `link_forbidden` |
| Owner-device verifier | `owner_device_network_denied`, `owner_login_mismatch`, `passkey_assertion_required`, `owner_device_denied` (static verifier) |
| Invites / device codes | `invalid_invite`, `unknown_invite`, `invite_expired`, `invite_not_minted`, `invalid_ttl`, `invalid_device_code`, `device_code_not_pending`, `device_code_expired`, `unknown_device_code` |
| Lookups | `badge_not_found`, `door_not_found`, `unknown_launcher` |
| Badge invariants | `owner_not_person`, `owner_not_in_house`, `owner_not_standing`, `owner_has_project`, `owner_has_manager`, `chief_not_in_house`, `chief_not_standing`, `chief_has_project`, `chief_has_manager`, `visitor_not_guest`, `standing_not_standing`, `time_boxed_not_until`, `missing_project`, `missing_manager` |
| Badges / doors | `owner_already_initialized`, `owner_issue_forbidden`, `OwnerNeverLockedOut`, `duplicate_handle`, `duplicate_manager`, `badge_manages_active_badges`, `forbidden_actor`, `actor_not_privileged`, `actor_not_owner`, `badge_not_active`, `badge_not_time_boxed`, `invalid_until`, `DoorRightNotInCatalogue`, `DoorsWithinCeiling`, `GuestNeverInHouse`, `AllScopeOwnerChiefOnly`, `MaxLiveRequired`, `MaxLiveNotAllowed` |
| Names / limits / crew | `invalid_name`, `invalid_note`, `invalid_limits`, `invalid_crew_kind`, `crew_limit_zero`, `crew_limit_exceeded`, `no_active_chief`, `pool_exhausted`, `reserved_handle` |
| Launchers | `invalid_launcher_name`, `launcher_exists`, `invalid_launcher`, `empty_allowed_kinds` |
| Sandbox | `landlock_unavailable`, `landlock_failed` |
| Idempotency / misc | `command_already_applied`, `admin_required`, `owner_required`, `forbidden`, `unknown_harness`, `invalid_host`, `cross_site_origin`, `invalid_mcp_config`, `commons_not_stopped`, `cutover_store_not_empty`, `cutover_unknown_badge` |

`missing_field` appears in the server's status mapping but no refusal emits that
code: parser helpers emit `invalid_payload` with a `missing required field '…'`
cause. `OwnerOnlyFromOwnerDevice` appears only in `tests/e2e_security.rs` as an
accepted alternative code; the store-level refusal used by `check_credential`
is `owner_device_required`.

## Idempotency

When a command id is present (`Idempotency-Key` header, `command_id` body
field, CLI `--command-id`, or MCP `command_id`/`commandId`/`idempotency_key`/
`idempotencyKey`), handlers that check receipts save `(command_id, op)` rows
and return the saved outcome on replay. Exceptions that refuse replay with
`command_already_applied`: `invite-mint`, `launcher-register`,
`launcher-rotate`, and `crew-request` (including `launcher-crew-request`),
because the one-time secret cannot be re-shown.

## MCP (stdio)

Line-delimited JSON-RPC 2.0. Methods: `initialize`, `ping`, `tools/list`,
`tools/call`. `notifications/*` receive no response. Unknown methods return
JSON-RPC error `-32601`; invalid requests `-32600`; internal call failures
`-32603` (tool refusals are returned as `isError: true` tool results).

`initialize` defaults `protocolVersion` to `2024-11-05` (echoes the caller's
`protocolVersion` when non-empty), reports `serverInfo.name: "sage-badge"`,
`serverInfo.version` from the crate version (`0.1.0`), and
`capabilities.tools.listChanged: false`.

Tool visibility derives from `OP_SPECS`: `public` tools are always listed;
`session` tools require a valid live session; `admin` tools additionally
require an owner/chief session; `launcher` tools are never listed. Each tool
entry is `{name, description: summary, inputSchema: {type:"object",
properties:{}, additionalProperties:true}}`. `tools/call` accepts
`params.name` (or `params.tool`, or top-level `name`) and
`params.arguments` (or `input`/`args`/`payload`, default `{}`), then runs the
same `ops::dispatch`. Success returns `{content:[{type:"text",text:<json
string>}], structuredContent:<result>, isError:false}`; a refusal returns the
same shape with the refusal object and `isError:true`.

## Door catalogue summary

From `contracts/doors.v1.json` (schema version 1, embedded at build time):

| Service | Rights (ceilings abbreviated) |
| --- | --- |
| `commons` | `read`, `post` — all eight kinds |
| `docket` | `read` (all kinds); `file`, `describe` (all but visitor); `decide`, `administer` (owner/chief); `plan` (owner/chief/manager); `claim` (owner/chief/manager/member/session/worker; requires `max_live`); `review` (owner/chief/manager/member/reviewer) |
| `bob` | `read` (owner/chief/manager/member/session); `operate` (owner/chief/manager); `settle` (owner/chief) |
| `alfred` | `read` (all but visitor); `capture` (owner/chief/manager/member/session) |

Defaults (used by `default_doors` for crew requests): only rights whose
`defaults` list contains the kind. `docket::claim` defaults: owner, chief,
manager, worker. Default `max_live` when produced: owner/chief `u32::MAX`,
manager `4`, otherwise `1`.

## Store-only surface

`BadgeStore::cutover_import` is not exposed in `OP_SPECS` or the CLI. It
refuses with `commons_not_stopped` unless `commons_stopped == true`, and with
`cutover_store_not_empty` unless the badge store is completely empty.
