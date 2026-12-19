# Architecture and invariants

`sage-badge` exists to answer one question safely and repeatedly: *may this
client act as this badge, in this way, right now?* Everything else — the CLI
ergonomics, the owner dashboard, the harness join adapters, the event stream —
serves that question. This page explains the shape of the answer: why there is
one operation table, why authentication runs before parsing, why sessions are
bound to clients, why expiry is lazy, and which invariants the code treats as
non-negotiable.

## The central design move: one table, three transports

`OP_SPECS` in `src/ops/mod.rs` is the only place an operation is defined. It
carries a name, an access class, a read/write flag, and a summary. The CLI's
`badge ops` lists it, `GET /api/badge/v1/ops` serves it, HTTP dispatch
validates against it, and MCP `tools/list` filters it. That is a structural
choice, not a convenience: if a new operation were added only to HTTP, the
CLI and MCP would silently disagree about what exists. By deriving every
adapter from one table, parity is preserved by construction.

The access class is a coarse gate, not the whole authorization story.
`public` means dispatch does not require a credential (with the deliberate
exception of `check`, which authenticates a session even though it is
public-class). `launcher` requires a launcher secret. `session` and `admin`
require a session credential, and `admin` additionally requires the
authenticated badge to be owner or chief. Finer rules — owner-only launcher
rotation, owner-only device approval, self-or-privileged reads, requester-only
retirement — live in handlers and store methods, where the target object and
the actor's relation to it are visible.

This layering is why the code can say “admin” and still refuse a chief
suspending another chief. The access class gets you to the handler; the
handler and store decide whether *this* actor may touch *this* target.

## Request path: authenticate, then parse

The dispatch sequence is deliberately ordered:

1. Collect the caller's known secrets (session, launcher, invite code, device
   user code) and the payload-supplied secrets.
2. Look up the operation. Unknown names become a scrubbed
   `unknown_operation` refusal.
3. Run `preflight_auth` to check credential *presence* for the access class.
4. Only then call the handler, which authenticates the credential and, where
   needed, checks privilege and target relationships.
5. Only after authentication does the handler parse domain fields.

The ordering matters for two reasons. First, an unauthenticated caller learns
nothing about the payload schema beyond what the operation table already
publishes. Second, a malformed payload cannot be used to probe behavior before
the caller proves it holds a credential. `check` is the one public-class
operation that still requires a session credential, because its whole job is
to authenticate one; `preflight_auth` encodes that exception explicitly.

The server builds `CallerAuth` from headers before dispatch: bearer or cookie,
launcher secret, fingerprint, peer context, and passkey assertion. The CLI and
MCP build the same struct from their own inputs. This is why a session opened
over HTTP can be used by the CLI only when the fingerprint binding matches;
the transport changes, the binding does not.

## The store: one connection, explicit transactions

`BadgeStore` owns a mutex-guarded `rusqlite::Connection`, the embedded door
catalogue, and the embedded name pool (`src/store/mod.rs`). Every mutation
goes through `with_immediate_tx`, which starts an `IMMEDIATE` transaction,
runs the closure, and commits. Read paths use `with_conn` under the same
mutex.

Two consequences follow. First, a single process serializes database access,
which keeps the transaction model simple and makes “check, decide, write”
sequences atomic without distributed locking. Second, the `IMMEDIATE` behavior
takes the write lock up front, so a check-then-write cannot lose a race with
another writer. The reward is visible in the places where the code *must*
commit a refusal: a `second_session` or `binding_mismatch` refusal still
writes its alert and audit row before returning the error. A transaction that
rolled back on refusal would lose the evidence that the refusal happened.

The file store enables WAL, `synchronous = FULL`, foreign keys, and a 5000 ms
busy timeout, and tightens the parent directory to `0700` and the database file
to `0600`. These are not performance choices; they are durability and
confidentiality choices that match the threat model of a local, single-tenant
identity office.

## State machines and lazy expiry

Badge, session, and invite lifecycles are pure functions in
`src/machines.rs`. Each `*_next` function enumerates exactly the edges from
`SPEC.md`; every other `(life, event)` pair returns a refusal. The unit tests
collect all successful edges and compare them bidirectionally with the TLA+
tables, so adding an accidental transition fails a test rather than silently
widening the machine.

Expiry is deliberately *not* a state transition that depends on a background
job. `is_badge_valid`, `is_session_live`, and `is_invite_live` compare `now`
to `until`, `max_until`, and term boundaries on every use. `check`, renew, and
redeem call these helpers directly. The `sweep` operation materializes the
same outcomes — retiring ended terms from both `Active` and `Suspended`,
lapsing expired sessions and invites — but correctness never waits for it.

This is a classic “compute validity, don't store liveness” decision. Storing a
`live` bit and trusting a sweeper would create a window in which a session is
marked live but is already past its cap. Computing validity at the point of
use closes that window. The sweeper remains useful for bookkeeping and for
downstream events, not for correctness.

The session cap is absolute: `compute_open_bounds` sets
`max_until = now + 43_200_000` and clamps the requested `until` to it.
Renewal is refused at or after `until` or `max_until`, even if the session row
still says `live`. There is no way to renew a session past twelve hours from
its opening; the only path is a new session.

## Sessions are capabilities bound to clients

A session credential proves possession; a binding proves *which client* holds
it. `Fingerprint::derive_binding` prefers a harness session id
(`<harness>:session:<id>`) and falls back to process identity
(`<harness>:proc:<host>:<pid>:<process_start>`). The binding is stored on the
session and compared on every authenticated call. If it differs, the call is
refused with `binding_mismatch`, and the refusal commits an alert and audit
row before returning.

The design accepts a real tradeoff: process identity changes when a client
crashes and restarts. For agents, that could produce a spurious second-session
refusal even though the old process is gone. `session-rejoin` exists for
exactly that case: it ends the badge's live agent session and opens the
replacement for the new fingerprint in one transaction, so the crash is a
replacement rather than a second session. The alternative — allowing a second
live agent session and relying on alerts — would weaken the one-session
guarantee the system is trying to provide.

Channels make the limit model precise. `SessionVia::Passkey` and `Link` are
`web`; `Invite` and `Launcher` are `agent`. A badge can have one live agent
session and one live web session by default, counted independently. The
refusal for exceeding a channel limit is `second_session`, and it writes a
`SecondSession` alert plus a `session.second_session` stream event in the same
transaction that refuses. Suspension and retirement go further: they revoke
all live sessions of the badge in the transaction that changes its life, so a
later reinstate cannot resurrect an old credential. That is Finding #5 in
`SPEC.md`, and it is the reason the end-to-end tests assert that the old
session stays dead after reinstatement.

## Privilege is path-based

The system does not treat “owner” as a stronger version of “member” that can
use every path. It restricts *how* privileged sessions may open:

- **Owner:** passkey ceremony only, on the owner's device. The verifier checks
  network (loopback or tailnet), an exact trimmed login match, and — when
  required — a plausible assertion with each field at least eight bytes.
  `src/passkey.rs` documents that this is binding/sanity checking, not
  cryptographic WebAuthn verification.
- **Chief:** its registered launcher only.
- **Invites and links:** never owner or chief. `path_ok` refuses both, and
  invite minting refuses an owner/chief offer before the invite exists.
- **Launchers:** never owner. `verify_launcher` refuses owner targets before
  checking the credential, and launcher registration rejects an owner allowed
  kind.

The result is that a stolen invite cannot become an owner session, a stolen
link cannot become a chief session, and a launcher credential cannot mint an
owner. The owner is also never lockable-out: `suspend_badge` and
`retire_badge` refuse the owner outright, and only the owner may suspend a
chief. These are not just checks in a handler; they are invariants the store
enforces on the target object.

## Secrets are single-use capabilities

Every minted secret is 32 random bytes rendered as 64 lowercase hex
characters. Only the SHA-256 hex digest is stored; verification uses
`subtle`'s constant-time equality. The `Secret` type deliberately does not
implement `Serialize` or `Deserialize`, and its `Debug`/`Display` render as
redacted. Raw material is exposed only at the few call sites that need it:
hashing, comparison, writing a session file, or returning the one-time value.

Handlers return raw material through exactly one field: `credential`, `code`,
or `user_code`. Dispatch collects caller and payload secrets and scrubs them
from errors; HTTP responses redact refusal bodies; telemetry scrubs every
field before serializing. This defense in depth exists because the most common
credential leak is not a database breach — it is a secret embedded in an error
message, an audit row, or a log line.

The invite design leans on this directly. Minting shows the code once and
stores only its hash. A replay of `invite-mint` with the same command id is
refused with `command_already_applied` rather than returning a code the server
no longer has. A redeemed invite moves `minted → redeemed` in the same
transaction that creates the badge and session, so a replay hits
`invalid_invite_transition` and cannot consume anything twice. A new-session
invite that hits a channel limit commits the alert and leaves the invite
unspent, because the refusal happened before the state update.

## Doors are a checked catalogue, not free-form strings

A door is a `(service, scope, right, max_live)` grant. The catalogue in
`contracts/doors.v1.json` is embedded at build time, so the service cannot
start with a missing or mismatched file. `validate_grant` checks, in order:
the right exists; the badge kind is inside the right's ceiling; the audience
wall holds; `Scope::All` is privileged-only; and `max_live` is present exactly
when the right declares that parameter.

The audience wall is bidirectional: a guest badge must use a guest scope
(`guest` or `guest-*` on a channel or project), and an in-house badge must use
a non-guest scope. This is stronger than “guests cannot see in-house data”:
it prevents a guest badge from holding a door at all outside guest scopes,
and it prevents an in-house badge from accidentally acquiring a guest door.

Effective doors are derived, not stored twice. Owners receive every catalogue
right on `Scope::All`; chiefs receive every right whose ceiling includes chief
on `Scope::All`; everyone else receives only explicit, non-revoked rows for
the requested service. `Door::matches` is exact and fail-closed: a narrow door
never satisfies a request for `Scope::All`. This is why a service should call
`check` for the specific service and scope it is deciding, rather than
reusing a broad `whoami` answer. `whoami` reports effective doors for
`commons` because it authenticates through the commons path; it is not a
substitute for a per-service check.

Default doors are a separate concept. `default_doors` includes only rights
whose `defaults` list contains the kind, and it is used by crew requests on
the requester's project scope. Direct badge issuance and invite offers use the
doors explicitly supplied in their payloads. Conflating the two would either
over-grant or under-grant; the code keeps them separate.

## The event stream is a pull contract

Every badge, door, session, invite, launcher, and device-code change appends a
row to `event_stream` with a monotonic integer `seq`. `read_stream(after,
limit)` selects rows with `seq > after`, ordered by `seq`, limited by `limit`.
HTTP defaults `limit` to 100 and returns `next_seq` as the last returned
event's sequence, or the input `after` when the page is empty.

The stream's purpose is not pub/sub. It is a catch-up contract for downstream
consumers such as Docket. The important rule is stated in Finding #6: a
consumer records the `seq` at claim time. If a suspend event appears later,
the consumer can tell whether it is stale relative to the claim it is holding.
Without the sequence, a delayed event could revoke a claim made by a badge
that has since been reinstated. The pull model is a deliberate simplification:
there is no long-lived subscription, no push, and no implicit gap repair.
Consumers page with `next_seq`; the server neither loops nor signals gaps.

## Transport hardening is independent of domain logic

The HTTP edge binds loopback by default and applies two independent guards.
The Host guard runs on every request with a Host header and permits
`localhost`, loopback, tailnet IPv4/IPv6, and `*.ts.net`. The Origin/Referer
guard runs only on mutating methods and permits `http` loopback and `https`
loopback/tailnet origins. Applying the origin check to every request would be
unnecessary; applying the host check only to mutations would miss DNS
rebinding on reads. They are separate because the threats are separate.

`/web/login` issues an `HttpOnly; SameSite=Strict; Path=/` cookie. The CSP
disables scripts and objects and restricts styles to same-origin; the
dashboard escapes every dynamic value through `escape_html`. None of this
compensates for a bad authorization decision, and it is not meant to. It
reduces the blast radius of a rendering or browser-side mistake while the
operation table and store enforce the domain rules.

There is no rate-limit middleware in the router. The layers are
`request_guard` and `security_headers` only. If throttling is required, it has
to come from a reverse proxy or tailnet hop; the crate does not provide it.

## Fail-closed boundaries and their edges

Two boundaries are intentionally conservative. `cutover_import` refuses
unless the store is completely empty and `commons_stopped` is true; it is a
migration hook, not an operation, and it is not exposed in `OP_SPECS` or the
CLI. `src/sandbox.rs` implements Landlock probing and confinement with a
fail-closed policy: an unsupported kernel is an error, not a silent fallback.
The module documents that a launcher must apply confinement before executing
an agent, but no module outside `src/sandbox.rs` calls `apply_landlock` in
this repository. That is a visible gap between the policy and the wiring, not
a hidden one.

```mermaid
%%{init: {"theme": "base", "themeVariables": {"fontFamily": "Berkeley Mono, JetBrains Mono, IBM Plex Mono, ui-monospace, Consolas, monospace", "primaryColor": "#fafaf7", "primaryTextColor": "#1a1a1a", "primaryBorderColor": "#1a1a1a", "lineColor": "#3a3a3a", "secondaryColor": "#efefe7", "tertiaryColor": "#e2e2da"}}}%%
flowchart TB
  CLI[CLI] --> DISP[Dispatch]
  HTTP[HTTP] --> DISP
  MCP[MCP] --> DISP
  DISP --> AUTH[Auth and binding]
  AUTH --> TX[Immediate transaction]
  TX --> BADGES[(Badges and doors)]
  TX --> SESS[(Sessions)]
  TX --> STREAM[(Audit and stream)]
  HTTP --> WEB[Web dashboard]
```

## Invariants worth naming

| Invariant | Statement | Where enforced |
| --- | --- | --- |
| Structural parity | CLI, HTTP, and MCP advertise the same operation set | `OP_SPECS` consumed by all three |
| Auth before parse | Credential presence is checked before domain payload parsing | `ops::dispatch` → `preflight_auth` |
| Zero check cache | Every service check reads live state | `store.check_credential` |
| Client binding | A credential is valid only from the binding recorded at open | `SessionRecord.binding` comparison; `binding_mismatch` |
| Channel limits | Agent and web sessions are counted separately | `SessionVia::channel`, `open_session` |
| Atomic rejoin | Replacing a live agent session is one transaction | `rejoin_session` |
| Suspend/retire revokes | Life change and session revocation commit together | `suspend_badge`, `retire_badge` |
| Lazy expiry | `now < until` and `now < max_until` decide liveness, not the sweeper | `machines::is_*_valid/live` |
| Twelve-hour cap | No session outlives `MAX_SESSION_TTL_MS` from opening | `compute_open_bounds`, `compute_renew_until` |
| Owner passkey only | Owner sessions open only via passkey on the owner device | `path_ok`, `TailnetPasskeyVerifier` |
| No privileged invites/links | Owner/chief never use invite or link | `path_ok`, `mint_invite` |
| Launchers never owner | Launcher credentials cannot target owner | `verify_launcher`, `validate_allowed_kinds` |
| Owner never locked out | Owner cannot be suspended or retired | `suspend_badge`, `retire_badge` |
| Doors within ceiling | A grant must be catalogued and within the kind's ceiling | `DoorCatalogue::validate_grant` |
| Audience wall | Guest and in-house scopes never mix | `validate_grant`, `default_doors` |
| All scope privileged | `Scope::All` only for owner/chief | `validate_grant` |
| Secrets once | Raw material returned in one field and never stored | `Secret`, `token`, dispatch scrubbing |
| Single-use invite | Redeem transitions and consumes in one transaction | `redeem_invite` |
| Stream monotonicity | Every change appends a strictly increasing `seq` | `append_stream_tx`, `read_stream` |
| Fail-closed cutover | Import only into an empty store with commons stopped | `cutover_import` |

## Tensions the design accepts

The architecture is opinionated, and the tradeoffs are visible:

- **Single-process SQLite** keeps transactions simple and local, but it is not
  a horizontally scaled database. The mutex-guarded connection is a deliberate
  scope limit.
- **Client binding** raises the cost of credential replay, but process-based
  bindings are brittle across crashes; `session-rejoin` is the escape hatch,
  and it is explicit rather than automatic.
- **Lazy expiry** makes correctness independent of the sweeper, but it means
  rows can remain `live`/`minted` in storage past their validity. Consumers
  must respect the timestamps, not just the life column.
- **One-time secrets** force deliberate non-idempotency for minting
  operations. The receipt table cannot reconstruct a secret it never stored,
  so replay refuses rather than pretending to succeed.
- **Pull-based stream** has no push latency or subscription state, but
  consumers must page and handle gaps themselves.
- **No rate limiting** keeps the crate small and composable, but leaves
  throttling to the deployment edge.

These are not accidents to be papered over. They are the shape of a local
identity office that prefers explicit, testable rules over implicit behavior.

## Related reading

- [Knowledge map](../knowledge-map/sage-badge-knowledge-map.md) — the same
  system in four views: facts, procedures, concepts, questions.
- [CLI and HTTP API reference](../reference/cli-and-http-api.md) — the exact
  interface these invariants are expressed through.
- [How to verify doors from a service](../how-to/how-to-verify-doors-from-a-service.md)
  — the operational consequence of zero-cache checks and client binding.
- [Learn sage-badge by issuing a badge](../tutorials/learn-sage-badge.md) — the
  invariants in motion, from a clean state.
