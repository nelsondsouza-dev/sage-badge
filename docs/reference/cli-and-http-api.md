# CLI and HTTP API reference

Package `sage-badge` 0.1.0 (edition 2021) provides the `sage_badge` library (`src/lib.rs`) and the `badge` executable (`src/bin/badge.rs`). Endpoints listen on `127.0.0.1:4295` by default under `/api/badge/v1`.

## Process exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success |
| `1` | Actionable refusal (`BadgeError::Refused`), printed as JSON on stderr |
| `2` | Usage or transport error (`badge: ...` on stderr, or Clap argument error) |

## Subcommands and global flags

Two global flags apply before or after any subcommand:

- `--url <URL>`: target badge server URL (env `SAGE_BADGE_URL`, default `http://127.0.0.1:4295`).
- `--harness <HARNESS>`: explicit client harness (`claude-code`, `codex`, `opencode`, or `gemini`; env `SAGE_BADGE_HARNESS`).

| Command | Arguments and options | Behavior |
| --- | --- | --- |
| `badge serve` | `--bind <BIND>` (`127.0.0.1:4295`), `--db <DB>`, `--owner-login <OWNER_LOGIN>`, `--owner-public-key <OWNER_PUBLIC_KEY>`, `--init-token <INIT_TOKEN>`, `--init-token-file <INIT_TOKEN_FILE>`, `--auth-callback <AUTH_CALLBACKS>` | Opens `BadgeStore`, registers optional owner passkey JSON and one-time setup token, serves HTTP until Ctrl-C. |
| `badge init` | `--handle <HANDLE>`, `--name <NAME>`, `--db <DB>` | With `--db`: initializes owner locally and prints `{"badge":...}`. Without `--db`: calls HTTP `badge-init` with `SAGE_BADGE_INIT_TOKEN`. |
| `badge join` | `<CODE>`, `--project-dir <PROJECT_DIR>` (default `.`) | Redeems invite over HTTP using the resolved `--harness`, writes `0600` session file under `$SAGE_BADGE_HOME/sessions/`, writes project-local MCP config. |
| `badge mcp` | `--db <DB>`, `--session-file <SESSION_FILE>`, `--owner-login <OWNER_LOGIN>`, `--owner-public-key <OWNER_PUBLIC_KEY>`, `--init-token <INIT_TOKEN>`, `--init-token-file <INIT_TOKEN_FILE>` | Runs line-delimited JSON-RPC 2.0 MCP server on stdio against the local store. |
| `badge cutover-import` | `--commons-db <COMMONS_DB>`, `--commons-stopped`, `--db <DB>` | Imports identities, grants, and name-pool entries from a stopped `commons.db` into an empty badge store. |
| `badge ops` | None | Prints all 37 `OP_SPECS` entries (name, access class, read/write, summary). |
| `badge op` | `<NAME>`, `--json <JSON>` (`{}`), `--command-id <COMMAND_ID>`, `--session-file <SESSION_FILE>` | Calls one operation over HTTP and prints pretty JSON. |
| `badge <NAME>` | External fallback accepting `--json`, `--command-id`, `--session-file`, `--harness` | Dispatches identically to `badge op <NAME>`. |

## Operation table (`OP_SPECS`)

Access classes define preflight gates: `public` skips credential preflight (except `check`, which authenticates a session), `launcher` requires `X-Launcher-Secret`, `session` requires a live session, and `admin` restricts execution to `owner` or `chief`.

| Name | Access | Mode | Summary |
| --- | --- | --- | --- |
| `badge-init` | `public` | `write` | Initialize the owner badge on an empty store. |
| `passkey-challenge` | `public` | `write` | Mint a single-use owner passkey challenge with a bounded TTL. |
| `join` | `public` | `write` | Redeem an invite code for a badge and session credential. |
| `check` | `public` | `read` | Validate a session credential for a service and return effective doors. |
| `device-start` | `public` | `write` | Start the owner CLI passkey device-code flow. |
| `device-poll` | `public` | `write` | Poll a pending owner CLI device-code approval. |
| `sweep` | `public` | `write` | Lapse expired sessions and invites and retire ended terms. |
| `session-open` | `launcher` | `write` | Open a launcher-bound agent session (returns credential once). |
| `session-rejoin` | `launcher` | `write` | Atomically replace a live agent session for a new client binding. |
| `launcher-crew-request` | `launcher` | `write` | Request a time-boxed crew badge and session by launcher credential. |
| `whoami` | `session` | `read` | Return the caller's badge, session, doors, and live sessions. |
| `badge-show` | `session` | `read` | Show one badge (self unless owner/chief). |
| `badge-list` | `session` | `read` | List badges (self unless owner/chief). |
| `session-list` | `session` | `read` | List sessions (self unless owner/chief). |
| `door-list` | `session` | `read` | List doors (self unless owner/chief). |
| `session-renew` | `session` | `write` | Renew the caller's session up to its maximum lifetime. |
| `session-end` | `session` | `write` | End the caller's session (or a target session as owner/chief). |
| `crew-request` | `session` | `write` | Request a time-boxed crew badge and session. |
| `link` | `session` | `write` | Mint a one-time web sign-in link/session (never owner/chief). |
| `pool-free` | `session` | `read` | List unused name-pool entries. |
| `device-approve` | `session` | `write` | Approve an owner CLI device code with an owner session and passkey. |
| `badge-issue` | `admin` | `write` | Issue a badge (admin only). |
| `door-grant` | `admin` | `write` | Grant a door to a badge (admin only). |
| `door-revoke` | `admin` | `write` | Revoke a door from a badge (admin only). |
| `badge-suspend` | `admin` | `write` | Suspend a badge and revoke its live sessions (admin only). |
| `badge-reinstate` | `admin` | `write` | Reinstate a suspended badge (admin only). |
| `badge-retire` | `session` | `write` | Retire a badge and revoke its live sessions (owner/chief, or requester for own crew). |
| `term-renew` | `admin` | `write` | Extend a time-boxed badge's term (admin only). |
| `limits-set` | `admin` | `write` | Set a badge's crew and session limits (admin only). |
| `invite-mint` | `admin` | `write` | Mint an invite (admin only, returning the code once). |
| `invite-withdraw` | `admin` | `write` | Withdraw a minted invite (admin only). |
| `session-revoke` | `admin` | `write` | Revoke a session (admin only). |
| `launcher-register` | `admin` | `write` | Register a named launcher credential (admin only, returning it once). |
| `launcher-rotate` | `admin` | `write` | Rotate a launcher credential (owner only, returning it once). |
| `audit` | `admin` | `read` | Read audit events (admin only). |
| `alerts` | `admin` | `read` | Read session alerts (admin only). |
| `pool-add` | `admin` | `write` | Add an entry to the name pool (admin only). |

Totals: 7 `public`, 3 `launcher`, 12 `session`, 15 `admin` (37 operations).

## Configuration variables

| Variable | Consumer | Default / behavior |
| --- | --- | --- |
| `SAGE_BADGE_URL` | Global `--url` | `http://127.0.0.1:4295` |
| `SAGE_BADGE_HARNESS` | Global `--harness` | `claude-code`, `codex`, `opencode`, or `gemini` |
| `SAGE_BADGE_HOME` | `join`, default paths | `~/.sage/badge` |
| `SAGE_BADGE_DB` | `serve`, `init`, `mcp`, `cutover-import` | `$SAGE_BADGE_HOME/badge.db` |
| `SAGE_BADGE_SESSION_FILE` | `mcp`, `op` | Path to raw session credential file (trimmed; empty fails) |
| `SAGE_BADGE_OWNER_LOGIN` | `serve`, `mcp` | Expected `Tailscale-User-Login` value for owner device checks |
| `SAGE_BADGE_OWNER_PUBLIC_KEY` | `serve`, `mcp` | JSON object `{"credential_id":"...","algorithm":"ed25519"\|"ecdsa_p256_sha256","public_key":"<hex>"}` |
| `SAGE_BADGE_INIT_TOKEN` | `serve`, `init`, `mcp` | One-time setup token gating HTTP `badge-init` |
| `SAGE_BADGE_INIT_TOKEN_FILE` | `serve`, `mcp` | Mode `0600` setup token file; fallback `$SAGE_BADGE_HOME/init.token` |
| `SAGE_BADGE_AUTH_CALLBACKS` | `serve` | Comma-separated exact `return_to` allowlist for `/web/authorize` |
| `SAGE_BADGE_LAUNCHER_SECRET` | `op` | Attached as `X-Launcher-Secret` |
| `TAILSCALE_USER_LOGIN` | `op` | Attached as `Tailscale-User-Login` |
| `CLAUDE_SESSION_ID`, `CLAUDE_CODE_SESSION_ID` | Fingerprint detection | Claude Code session binding |
| `CODEX_SESSION_ID`, `CODEX_THREAD_ID` | Fingerprint detection | Codex session binding |
| `OPENCODE_SESSION_ID` | Fingerprint detection | OpenCode session binding |
| `GEMINI_SESSION_ID`, `ANTIGRAVITY_CONVERSATION_ID` | Fingerprint detection | Gemini session binding |
| `HOSTNAME`, `HOST` | Fingerprint detection | Host fallback (`localhost` when unset) |
| `SAGE_PROCESS_START` | Fingerprint detection | Process start override; otherwise `/proc/self/stat` field 22, else `unknown` |

When neither `--harness` nor `SAGE_BADGE_HARNESS` is set, harness detection checks Claude Code, Codex, and Gemini session variables in order and falls back to `opencode`.

## Operation payloads and results

| Operation | Required / key fields | Result shape |
| --- | --- | --- |
| `badge-init` | `handle`, `name`, plus setup token when over HTTP | `{badge}` |
| `passkey-challenge` | None | `{challenge, ttl_ms}` |
| `join` | `code` (aliases `invite_code`, `credential`) | `{badge, session, credential}` |
| `check` | `service` (required on `/ops/check`; defaults to `commons` on `/check`) | `{badge, session, doors}` |
| `device-start` | None | `{device_id, user_code, expires_at, status}` |
| `device-poll` | `device_id`, optional `renew_length_ms` (`3600000` default) | `{device_id, status, pending, approved, session, credential}` |
| `sweep` | None | `{badges_retired, sessions_lapsed, invites_lapsed}` |
| `session-open` | `badge_id`, `renew_length_ms`, optional `target_fingerprint` | `{badge_id, session, credential, launcher}` |
| `session-rejoin` | Same as `session-open` | Same as `session-open` |
| `launcher-crew-request` | `kind` (`worker`\|`reviewer`), `until_ms`, `renew_length_ms`, optional `requester_badge_id`, `handle`, `name`, `note`, `target_fingerprint`, `harness`, `model` | `{badge, session, credential}` |
| `whoami` | None | `{badge, session, sessions, doors}` |
| `badge-show` | Optional `handle` or `badge_id` | `{badge}` |
| `badge-list` | Optional `ids`, `project` | `{badges}` |
| `session-list` | Optional `badge_id`, `only_live` | `{sessions, badge_id}` |
| `door-list` | Optional `badge_id` | `{doors, badge_id}` |
| `session-renew` | `renew_length_ms` | `{session}` |
| `session-end` | Optional `session_id` | `{session}` |
| `crew-request` | `kind` (`worker`\|`reviewer`), `until_ms`, `renew_length_ms`, optional `handle`, `name`, `note`, fingerprints | `{badge, session, credential}` |
| `link` | `service`, optional `renew_length_ms` (`43200000` default) | `{credential, code, session, expires_at, badge_id, service}` |
| `pool-free` | None | `{entries, free}` |
| `device-approve` | `user_code` plus owner passkey assertion | `{device_id, approved, status}` |
| `badge-issue` | `kind`, optional `handle`, `name`, `note`, `bearer`, `audience`, `project`, `manager`, `harness`, `model`, `term`, `limits`, `doors` | `{badge}` |
| `door-grant` | Target (`badge_id`\|`handle`) and `door`/`spec`/`grant` or flat `service`, `scope`, `right`, `max_live` | `{door, badge_id}` |
| `door-revoke` | Target and `door`/`spec` or flat `service`, `scope`, `right` | `{revoked, badge_id}` |
| `badge-suspend` | Target, optional `reason` | `{badge}` |
| `badge-reinstate` | Target | `{badge}` |
| `badge-retire` | Target, optional `reason` | `{badge}` |
| `term-renew` | Target, `until_ms` | `{badge}` |
| `limits-set` | Target, `limits` (`crew_limit`, `max_sessions`, `max_web_sessions`) | `{badge}` |
| `invite-mint` | New-badge (`kind`, optional `doors`, `audience`, `handle`, `name`, `note`, `project`, `manager`, `limits`, `term`) or new-session (`badge_id`, optional `renew_length_ms`), plus optional `ttl_ms` (`600000`) | `{invite_id, id, code, expires_at}` |
| `invite-withdraw` | `invite_id` | `{withdrawn, invite_id}` |
| `session-revoke` | `session_id` | `{session}` |
| `launcher-register` | `name`, optional `allowed_kinds` (cannot include `owner`) | `{name, launcher, credential}` |
| `launcher-rotate` | `name` (owner only) | `{name, launcher, credential}` |
| `audit` | Optional `after_seq` (`0`), `limit` (`100`) | `{events, audit}` |
| `alerts` | Optional `after_seq`, `limit` | `{alerts}` |
| `pool-add` | `handle`, `name`, optional `note` | `{entry}` |

## Router paths

| Route | Behavior |
| --- | --- |
| `GET /health` | Returns `200 {"ok":true}`. |
| `GET /api/badge/v1/ops` | Returns `200 {"ops":[OpSpec...]}`. |
| `POST /api/badge/v1/ops/{name}` | Dispatches operation; `200 {"ok":true,"result":...}` or refusal JSON. |
| `POST /api/badge/v1/check` | Defaults missing/null `service` to `commons`; returns `{badge, session, doors}` directly. |
| `POST /api/badge/v1/auth-code/exchange` | Exchanges single-use 60s authorization code (`code`, `door`) for badge and passkey session metadata; `Cache-Control: no-store`. |
| `POST /api/badge/v1/auth-code/session-status` | Read-only check (`session_id`, `badge_id`) returning `200 {"ok":true,"live":true,"session_expires_at_ms":...}` for active owner passkey sessions; `Cache-Control: no-store`. |
| `GET /api/badge/v1/stream?after=<seq>&limit=<n>` | Requires a live session; emits JSON `{"events":[...],"next_seq":...}` or SSE (`Accept: text/event-stream`). |
| `GET /web/passkey/challenge` | Mints a single-use challenge (`{"ok":true,"challenge":"...","ttl_ms":300000}`). |
| `GET /web` | Renders owner/chief dashboard when authenticated, otherwise HTML login form. |
| `GET /web/authorize` | Validates `door`, `state`, and exact `return_to` against `--auth-callback`; redirects with code if owner passkey cookie is live, else renders login form. |
| `POST /web/login` | Authenticates credential or owner passkey assertion (Ed25519 or ECDSA P-256 over `challenge` bytes), sets `HttpOnly; SameSite=Strict` session cookie (`__Host-sage_badge_session` on HTTPS, `sage_badge_session` on HTTP). |
| `POST /web/action` | Owner/chief dashboard actions (`approve`, `mint`, `suspend`, `reinstate`). |

## Request headers, origin guards, and status mapping

Incoming credentials and metadata map onto seven HTTP headers:

- Session secrets arrive via `Authorization: Bearer <secret>` or cookies (`Cookie: sage_badge_session=<secret>`, `__Host-sage_badge_session` over HTTPS).
- Launcher credentials pass through `X-Launcher-Secret: <secret>`.
- Tailnet owner checks inspect `Tailscale-User-Login` (`TAILSCALE_USER_LOGIN` in CLI).
- Client fingerprints travel in `X-Badge-Fingerprint: <json>`, filling absent properties from the socket peer.
- Passkey assertions pass in `X-Passkey-Assertion: <json>` (`{"credential_id","challenge","signature"}`) or JSON body properties.
- Setup tokens for `badge-init` travel in `X-Badge-Init-Token: <token>`.
- Idempotency keys use `Idempotency-Key: <id>`, though replaying `invite-mint`, `launcher-register`, `launcher-rotate`, or `crew-request` with the same identifier refuses with `command_already_applied` since plaintext secrets are never saved.

Any `Host` header must match loopback (`127.0.0.1`, `::1`, or loopback hostname), tailnet IPv4/IPv6 (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`), or `*.ts.net`, returning `403 invalid_host` otherwise. Mutating requests (`POST`, `PUT`, `DELETE`) require any present `Origin` or `Referer` to match loopback HTTP or loopback/tailnet HTTPS, returning `403 cross_site_origin` on failure.

Response headers always include `Content-Security-Policy: default-src 'self'; script-src 'none'; style-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer`.

Refusals on `/api/badge/v1/ops/{name}` map payload and syntax errors (`invalid_payload`, `missing_field`, `unknown_operation`, `invalid_slug`, `invalid_handle`, `invalid_ttl`, `invalid_until`, `invalid_limits`, `invalid_name`, `invalid_note`, `invalid_crew_kind`, `invalid_launcher_name`) to `400` and all other refusals to `403`. Authentication routes (`/check`, `/stream`, `/web`, `/auth-code/session-status`) map `missing_credential`, `invalid_credential`, `bad_credential`, `session_not_live`, and `unknown_session` to `401`.

## Domain rules and timeouts

- `Badge` (`contracts/badge.v2.json`): `handle` matches `^[a-z]{3,16}$`; `kind` is one of `owner`, `chief`, `manager`, `member`, `session`, `worker`, `reviewer`, `visitor`; `audience` is `in_house` or `guest` (immutable after issue); `term` is `standing` or `until`.
- Door catalogue (`contracts/doors.v1.json`): enumerates permitted services, rights, kind ceilings, default permissions, and `max_live` rules. Guest badges hold only `guest` or `guest-*` scopes; in-house badges hold only non-guest scopes; `{"kind":"all"}` is restricted to `owner` and `chief`.
- `MAX_SESSION_TTL_MS`: `43200000` (12 hours).
- `PHONE_SESSION_TTL_MS`: `2592000000` (30 days sliding window for owner passkey web sessions, bounded by badge term).
- `AUTH_CODE_TTL_MS`: `60000` (60 seconds single-use exchange code).
- `PASSKEY_CHALLENGE_TTL_MS`: `300000` (5 minutes single-use challenge).
- `DEFAULT_INVITE_TTL_MS` and `DEVICE_CODE_TTL_MS`: `600000` (10 minutes).
- SQLite pragmas for disk stores: `journal_mode=WAL`, `synchronous=FULL`, `foreign_keys=ON`, `busy_timeout=5000`; parent folder mode `0700`, database file mode `0600`.
