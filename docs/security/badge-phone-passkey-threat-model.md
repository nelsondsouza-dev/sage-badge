# Threat model: sliding owner phone passkey flow

Mobile browsers rely on the authorization endpoints to mint door-scoped credentials over HTTP.

## Boundary 1: Callback redirect allowlist

Files: `src/server/authorize.rs`, `src/server/web_routes.rs`, `src/cli.rs`.

An attacker could supply a prefix-matching callback URL (`https://board.example/web/badge-callback-evil`), append query or fragment smuggling (`?next=...`, `#frag`), or tamper with hidden fields on `POST /web/login` to divert the code. `ServerConfig::auth_callbacks` defaults to an empty allowlist (`Vec::new()`). It fails closed. Exact equality (`allowed == candidate`) is enforced by `is_allowed_return_to`, blocking empty values, `?`, `#`, ASCII control bytes, and whitespace. `GET /web/authorize` and `POST /web/login` check `(door, return_to, state)` against `auth_callbacks` before issuing a code or `303` redirect, encoding query values per RFC 3986 unreserved bytes.

Verified by `return_to_allowlist_enforces_exact_equality` and `exchange_enforces_expiry_door_guards_and_session_badge_liveness` in `src/auth_code_tests.rs`, plus `parses_serve_command` in `src/cli_tests.rs`.

## Boundary 2: Single-use exchange artifacts

Files: `src/store/schema.rs`, `src/store/sessions/phone.rs`, `src/token.rs`, `src/server/authorize.rs`.

Replaying a leaked artifact, exchanging a `commons` grant against `docket`, presenting an expired artifact (`>= 60s`), or reading raw codes from SQLite backups would bypass single-use authorization. `mint_auth_code` draws 256 random bits and writes only the SHA-256 hex digest (`code_hash PRIMARY KEY`) into `auth_codes`. Inside a `BEGIN IMMEDIATE` transaction, `exchange_auth_code` checks constant-time SHA-256 equality, `used_at_ms IS NULL`, `now < expires_at_ms` (`AUTH_CODE_TTL_MS = 60_000`), `stored.door == req.door`, and backing liveness before setting `used_at_ms = now`. Responses carry `Cache-Control: no-store`, host/origin checks, and strict security headers.

Tests `login_authorize_exchange_slides_session_and_stores_hash_only` and `exchange_enforces_expiry_door_guards_and_session_badge_liveness` in `src/auth_code_tests.rs` verify this boundary.

## Boundary 3: 30-day sliding lifetime and revocation

Files: `src/store/sessions/phone.rs`, `src/server/web_routes.rs`, `src/types/ids.rs`.

Non-owner identities, non-passkey sessions, suspended badges, or revoked credentials must never extend lifetimes past revocation or badge term bounds. `slide_owner_passkey_session_tx` enforces `badge.kind == Kind::Owner`, `session.via == SessionVia::Passkey`, `is_badge_valid`, and `is_session_live` before advancing `until` and `max_until` to `min(now + PHONE_SESSION_TTL_MS, badge_term_until)`. Missing or expired cookies on `GET /web/authorize` render the login page without writing `auth_codes`. Running `session-revoke` or `session-end` revokes access immediately.

Verified by `authorize_rejects_bad_params_and_missing_invalid_expired_revoked_cookies`, `exchange_enforces_expiry_door_guards_and_session_badge_liveness`, and `sliding_session_respects_badge_term_and_rejects_non_owner_or_suspended` in `src/auth_code_tests.rs`.

## Boundary 4: Downstream status polling

Files: `src/store/sessions/phone.rs`, `src/server/authorize.rs`, `src/server/mod.rs`.

A relying party must not continue honoring a cached login after logout, expiration, or suspension. `/api/badge/v1/auth-code/session-status` runs behind `request_guard` (`Host`/`Origin`/`Referer`) and `security_headers`, checking non-empty `session_id` and `badge_id` inputs (`400` when malformed) and setting `Cache-Control: no-store`. Read-only checks in `BadgeStore::check_phone_session_live` emit `401` on unknown or inactive records and `403` on badge mismatches, non-owner kinds, non-passkey origins, or disabled badges. Valid owner passkey records yield `200 {"ok": true, "live": true, "session_expires_at_ms": <until_ms>}` solely when active.

Unit suites `check_phone_session_live_*` (`src/store/phone_tests.rs`) and `session_status_*` (`src/server/session_status_tests.rs`) enforce these checks.
