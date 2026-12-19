# sage-badge Specification (ADR-0054 Complete Standalone)

Standalone identity, doors, and client-bound sessions service (`badge` binary, `/api/badge/v1`).

## Accepted Design Decisions & Model Findings (1-10)
1. **Owner & Chief Passkey/Launcher Only (Finding #1)**: No invite may offer a session of `owner` or `chief`. Owner web/CLI sessions open only via passkey ceremony bound to owner's tailnet device (`OwnerDevice`). Chief sessions open only via its registered launcher (`Launcher`).
2. **Named Launcher Credentials (Finding #2)**: Launchers (`gateway`, `bob`) hold scoped launcher credentials (32-byte random secret stored as SHA-256 hash) rotated only by the `owner`, scoped to the badge kinds they launch (never `owner`).
3. **Per-Channel Session Limits (Finding #3)**: Session concurrency is counted per channel (`agent` vs `web`): `limits.max_sessions` bounds live agent sessions (default `1` for agents), and `limits.max_web_sessions` bounds live web sessions.
4. **Atomic Rejoin (Finding #4)**: `session-rejoin` replaces a live agent session for a badge with a new session bound to the new client in one SQLite transaction (`Ended` on old, `Live` on new), avoiding spurious `second_session` alerts after client crashes.
5. **Suspend Revokes Live Sessions (Finding #5)**: `badge-suspend` and `badge-retire` revoke all `Live` sessions of that badge in the same database transaction (`Live -> Revoked`).
6. **Stream `seq` Claim Guard (Finding #6)**: Every badge/door/session change appends an event to `event_stream` with a monotonic integer `seq`. Downstream consumers (e.g. Docket) read `GET /api/badge/v1/stream?after=<seq>` and record `seq` at claim time so stale suspend events never revoke later reinstated claims.
7. **Term End from Both Active and Suspended (Finding #7)**: Sweeper `term_end` transitions both `Active` and `Suspended` time-boxed badges whose `term <= now` to `Retired` (`reason = "term ended"`).
8. **Fail-Closed Cutover Import (Finding #8)**: `cutover_import` refuses unless the badge store is completely empty and `commons_stopped == true`.
9. **Bob Overlap Window (Finding #9)**: Documented overlap window until Increment 6; chief suspends in both if needed.
10. **Owner CLI Passkey Device-Code Flow (Finding #10)**: Owner CLI sessions never store a static file readable by same-uid agents without passkey approval: `device-start` -> passkey approval over tailnet (`OwnerDevice`) -> `device-poll` mints a short-lived owner session.

## Exact State Machine Edges (TLA+ Conformance)
Every `next` function in `src/machines.rs` must match these exact `(from, event, to)` sets bidirectionally:

### `BadgeEdges` (`Badge.tla`)
- `("none", "issue", "active")`
- `("active", "suspend", "suspended")`
- `("suspended", "reinstate", "active")`
- `("active", "retire", "retired")`
- `("suspended", "retire", "retired")`
- `("active", "term_end", "retired")`
- `("suspended", "term_end", "retired")`

### `SessionEdges` (`Session.tla`)
- `("none", "open", "live")`
- `("live", "renew", "live")`
- `("live", "end", "ended")`
- `("live", "revoke", "revoked")`
- `("live", "lapse", "lapsed")`

### `InviteEdges` (`Badge.tla`)
- `("none", "mint", "minted")`
- `("minted", "redeem", "redeemed")`
- `("minted", "withdraw", "withdrawn")`
- `("minted", "lapse", "lapsed")`

## Security & Operational Rules
- Session TTL cap (`max_until`): 12 hours (`43_200_000` ms) from opening (`SessionWithinTwelveHours`).
- Lazy expiry: `check`, `renew`, `redeem` check timestamps (`now < until`, `now < max_until`, `now < term`) regardless of sweeper progress.
- Zero `check` cache: every service check reads live state (`RetiredNeverActsAnywhere`).
- Secrets (`Secret` wrapper): 32 random bytes shown once, stored as SHA-256 hex digest, constant-time verified via `subtle`, never logged/serialized/emitted in errors (`redact_credentials`).
- Audience wall (`GuestNeverInHouse`): `Audience::Guest` badges may hold doors ONLY on guest scopes (`Scope::Channel("guest-*")` or `Scope::Project("guest-*")` or `Scope::Guest(...)`), and `Audience::InHouse` badges never hold doors on guest scopes; `audience` is immutable.
- Landlock (`src/sandbox.rs`): unprivileged kernel confinement for launched agents allowing worktree + harness config + own session credential file, denying `~/.sage/badge/`, `~/.sage/commons/`, `~/.sage/docket/`, and sibling run credentials; fails closed when Landlock is unsupported.
- Harness `join` adapters (`src/join.rs`): `claude-code`, `codex`, `opencode`, `gemini` — write project-local MCP config only (never user scope), store session file mode `0600` under `$SAGE_BADGE_HOME/sessions/<id>` (default `~/.sage/badge/sessions/<id>`), and produce stable client bindings within a client and distinct bindings across clients.
- HTTP security (`src/server.rs` & `src/web.rs`): bind `127.0.0.1`, Host/Origin header verification, `SameSite=Strict; HttpOnly` session cookies, strict `Content-Security-Policy` (`default-src 'self'; script-src 'none'`), HTML escaping on all rendered data.

## Rust Rules
- Edition 2021, `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used)]`.
- `thiserror` for library errors (`BadgeError` / `Refusal`), `anyhow` in `src/bin/badge.rs` and `src/cli.rs`.
- Always verify with `CARGO_BUILD_JOBS=1 cargo test -- --test-threads=1`, `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check`.
