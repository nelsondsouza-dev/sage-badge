# Threat model: Nelson's 30-day sliding phone passkey flow (Slice e1)

Branch `feat/badge-phone-passkey` (diff against `main`). Scope: `sage-badge` phone passkey session lifetime (`PHONE_SESSION_TTL_MS`), exact-match `return_to` callback allowlist (`--auth-callback` / `SAGE_BADGE_AUTH_CALLBACKS`), `GET /web/authorize`, `POST /web/login` authorize continuation, `POST /api/badge/v1/auth-code/exchange`, and SQLite `auth_codes` storage.

## Boundary 1: Callback redirect (`return_to` open redirect & query/fragment smuggling)

Files: `sage-badge/src/server/authorize.rs`, `sage-badge/src/server/web_routes.rs`, `sage-badge/src/cli.rs`.

- Threat: An attacker supplies a prefix-matching callback URL (`https://board.example/web/badge-callback-evil`), query/fragment smuggling (`https://board.example/web/badge-callback?next=https://evil.example` or `#frag`), or tampers with hidden form fields on `POST /web/login` to steal the minted exchange code.
- Mitigation: `ServerConfig::auth_callbacks` defaults to `Vec::new()` (fail closed). `is_allowed_return_to` enforces exact string equality (`allowed == candidate`) and rejects empty strings, `?`, `#`, ASCII control bytes, and ASCII whitespace. Both `GET /web/authorize` and `POST /web/login` (`parse_optional_authorize_from_value`) re-validate `(door, return_to, state)` against `auth_callbacks` before issuing any code or `303` redirect, and `percent_encode_query_value` encodes `code` and `state` strictly per RFC 3986 unreserved bytes.
- Verified (`T1`): `return_to_allowlist_enforces_exact_equality`, `authorize_rejects_bad_params_and_missing_invalid_expired_revoked_cookies`, and `exchange_enforces_expiry_door_guards_and_session_badge_liveness` in `sage-badge/src/auth_code_tests.rs`; `parses_serve_command` in `sage-badge/src/cli_tests.rs`.

## Boundary 2: Short-lived single-use door-bound exchange codes (`auth_codes`)

Files: `sage-badge/src/store/schema.rs`, `sage-badge/src/store/sessions/phone.rs`, `sage-badge/src/token.rs`, `sage-badge/src/server/authorize.rs`.

- Threat: An attacker replays a leaked authorization code, exchanges a code minted for one door (`commons`) against another door (`docket`), exchanges an expired code (`>= 60s`), or reads raw codes from `badge.db` backups.
- Mitigation: `mint_auth_code` generates 256 bits of CSPRNG hex (`mint_secret`) and stores only its SHA-256 hex digest (`code_hash PRIMARY KEY`) in `auth_codes`, never raw codes. `exchange_auth_code` executes inside a single `BEGIN IMMEDIATE` SQLite transaction: verifies constant-time SHA-256 match, rejects `used_at_ms IS NOT NULL` (`auth_code_replayed`), rejects `now >= expires_at_ms` (`AUTH_CODE_TTL_MS = 60_000`), rejects `stored.door != req.door` (`door_mismatch`), re-validates the backing badge and session liveness, and atomically updates `used_at_ms = now`. All `authorize` and `exchange` responses carry `Cache-Control: no-store` alongside `guard::request_guard` (`Host`/`Origin`) and `guard::security_headers` (`CSP`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`).
- Verified (`T2`): `login_authorize_exchange_slides_session_and_stores_hash_only` and `exchange_enforces_expiry_door_guards_and_session_badge_liveness` in `sage-badge/src/auth_code_tests.rs`.

## Boundary 3: 30-day sliding owner passkey sessions & revocation

Files: `sage-badge/src/store/sessions/phone.rs`, `sage-badge/src/server/web_routes.rs`, `sage-badge/src/types/ids.rs`.

- Threat: A non-owner badge, non-passkey session, suspended/retired badge, or revoked/ended session mints an authorization code or has its expiry extended past revocation or badge term bounds.
- Mitigation: `slide_owner_passkey_session_tx` requires `badge.kind == Kind::Owner`, `session.via == SessionVia::Passkey`, `is_badge_valid(badge.life, badge.term, now)`, and `is_session_live(session.life, session.until, session.max_until, now)` before updating `until` and `max_until` to `min(now + PHONE_SESSION_TTL_MS, badge_term_until)`. Missing, invalid, expired, or revoked cookies on `GET /web/authorize` render the login form without minting any `auth_codes` row. Existing badge office `session-revoke` / `session-end` immediately invalidates the session for both `/web/authorize` and `/api/badge/v1/auth-code/exchange`.
- Verified (`T3`): `authorize_rejects_bad_params_and_missing_invalid_expired_revoked_cookies`, `exchange_enforces_expiry_door_guards_and_session_badge_liveness`, and `sliding_session_respects_badge_term_and_rejects_non_owner_or_suspended` in `sage-badge/src/auth_code_tests.rs`.

## Boundary 4: Relying-party revocation checks (`POST /api/badge/v1/auth-code/session-status`)

Files: `sage-badge/src/store/sessions/phone.rs`, `sage-badge/src/server/authorize.rs`, `sage-badge/src/server/mod.rs`.

- Threat: A relying party holding an exchanged phone passkey `session_id` and `badge_id` continues trusting a local session cookie after the session is revoked, ended, or expired, after the backing owner badge is suspended or retired, or for a mismatched/non-passkey/non-owner record.
- Mitigation: `POST /api/badge/v1/auth-code/session-status` is guarded by `guard::request_guard` (`Host`/`Origin`/`Referer`) and `guard::security_headers`, validates non-empty `session_id` and `badge_id` JSON fields (`400` on invalid JSON or missing/empty fields), and returns `Cache-Control: no-store` on every response. On the read path (`BadgeStore::check_phone_session_live` via `with_read`, no write lock), it fails closed in order on: missing session (`unknown_session`, `401`), `session.badge != badge_id` (`session_badge_mismatch`, `403`), `session.via != SessionVia::Passkey` (`passkey_session_required`, `403`), `!is_session_live` (`session_not_live`, `401`), missing backing badge (`unknown_badge`, `403`), `badge.kind != Kind::Owner` (`passkey_requires_owner`, `403`), and `!is_badge_valid` (`badge_not_valid`, `403`). Only a live owner passkey session returns `200 {"ok": true, "live": true, "session_expires_at_ms": <until_ms>}`.
- Verified (`T4`): `check_phone_session_live_allows_active_and_refuses_mismatch_or_non_passkey`, `check_phone_session_live_refuses_ended_revoked_expired_and_invalid_badges`, and `check_phone_session_live_refuses_non_owner_and_missing_badge` in `sage-badge/src/store/phone_tests.rs`; `session_status_requires_connect_info`, `session_status_validates_headers_and_json_fields`, `session_status_reports_live_and_rejects_mismatch_or_non_passkey`, `session_status_rejects_non_owner_and_non_passkey_sessions`, and `session_status_fails_closed_on_expiry_suspension_end_and_revocation` in `sage-badge/src/server/session_status_tests.rs`.
