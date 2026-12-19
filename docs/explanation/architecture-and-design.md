# Architecture and design

Every incoming check to `sage-badge` poses a single authorization question: should this caller exercise that right right now? Keeping that decision local, inspectable, and tamper-evident shapes each layer of the crate.

## Shared dispatch and preflight gates

All 37 operations live in `OP_SPECS` (`src/ops/mod.rs`). Server endpoints, CLI subcommands, and the stdio MCP tool list read from that single array. Maintaining separate registries per transport invites silent drift whenever a new action is introduced or renamed.

Access classes (`public`, `launcher`, `session`, `admin`) run inside `preflight_auth` before any domain JSON field is parsed. Unauthenticated callers cannot probe schema rules or trigger validation messages prior to proving credential possession. Object-level ownership, requester lineage, and door ceilings are then checked inside handlers and store transactions.

## Issuance rules by badge kind

Rather than treating `owner` and `chief` as ordinary accounts with elevated flags, the codebase constrains which issuance flows can mint each kind:

- `owner` sessions open solely through a passkey ceremony on a loopback or tailnet peer whose `Tailscale-User-Login` matches `--owner-login`, verified with an `Ed25519` or `ECDSA_P256_SHA256_ASN1` signature over a server-minted challenge.
- `PasskeyStore::verify_assertion` removes the pending challenge from memory before running signature verification, blocking brute-force retries against one challenge.
- `chief` sessions open only through a registered launcher secret, and launcher registration forbids `owner` as an allowed kind.
- Invites and web sign-in links reject both `owner` and `chief` targets before minting.

Separating issuance paths prevents a leaked invite code or web link from escalating into administrative control.

## Client binding and lazy expiration

Holding a raw secret proves possession, not caller identity. Opening a session records a fingerprint binding (`<harness>:session:<id>` or `<harness>:proc:<host>:<pid>:<process_start>`) that must match on every subsequent call. Presenting a valid secret from another host or process triggers `binding_mismatch`, committing an alert and audit record inside SQLite before returning the refusal.

Timestamp liveness is evaluated at the point of use rather than waiting for a background sweeper. Calling `is_badge_valid`, `is_session_live`, and `is_invite_live` against `now` closes any race window past the 12-hour hard cap (`MAX_SESSION_TTL_MS`). Invoking `sweep` materializes expired states for housekeeping and stream events, never for security correctness.

Downstream services call `/api/badge/v1/check` live before acting rather than caching decisions, passing the credential and request metadata through handlers into `BadgeStore`. Suspending or retiring an identity revokes all active bindings in the same transaction, so `badge-reinstate` restores the identity without resurrecting old secrets.

## Single-writer SQLite WAL tradeoffs

`BadgeStore` serializes access through one `rusqlite::Connection` behind a mutex using `journal_mode=WAL`, `synchronous=FULL`, `foreign_keys=ON`, and a 5,000 ms `busy_timeout`. Parent directories enforce mode `0700`, while database and token files enforce `0600`.

Executing every mutation inside an `IMMEDIATE` transaction trades horizontal write scaling for atomic check-then-write semantics. That atomicity lets handlers commit refusal evidence (such as a `second_session` alert or `binding_mismatch` audit row) even when rejecting a caller.

## Edge responsibilities

Changes append monotonically to `event_stream` with an integer `seq`, allowing consumers to poll `next_seq` and discard stale updates relative to their last observed sequence without persistent push sockets. Network guards enforce loopback/tailnet `Host`, same-site `Origin`/`Referer`, and strict CSP headers, leaving traffic throttling to the reverse proxy or tailnet hop.

Invite codes, session secrets, authorization codes, and launcher tokens are 256-bit random values hashed with SHA-256 and compared in constant time via `subtle`. Replaying secret-minting commands with the same command ID fails with `command_already_applied` because plaintext values are never retained on disk, while `src/sandbox.rs` provides fail-closed Landlock confinement helpers for host launchers spawning child workers.
