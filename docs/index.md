# sage-badge documentation

`sage-badge` is the Badge Office from ADR-0054: a standalone identity, doors,
and client-bound sessions service. The crate publishes the `sage_badge`
library and the `badge` binary; the binary serves the operation table over
`/api/badge/v1`, exposes an owner/chief dashboard under `/web`, and keeps
badge, door, invite, launcher, session, audit, alert, and stream state in
SQLite.

These docs follow the four Diátaxis modes. Pick the one that matches what you
are trying to do.

| I want to… | Read this |
| --- | --- |
| Learn by doing, from a clean state | [Tutorial: learn sage-badge](tutorials/learn-sage-badge.md) |
| Complete a specific task | [How-to guides](how-to/index.md) |
| Look up a flag, route, or operation | [CLI and HTTP API reference](reference/cli-and-http-api.md) |
| Understand why the design works this way | [Architecture and invariants](explanation/architecture-and-invariants.md) |

## Quadrants

### Tutorials — learning-oriented

A guided lesson that starts clean, runs real commands, and ends with a working
badge, session, and door check. Start here if this is your first contact with
the service.

- [Tutorials index](tutorials/index.md)
- [Learn sage-badge by issuing a badge](tutorials/learn-sage-badge.md)

### How-to guides — task-oriented

Short, assumption-led procedures for operators and services. No teaching, no
long explanations.

- [How-to index](how-to/index.md)
- [Issue and redeem an invite](how-to/how-to-issue-and-redeem-invite.md)
- [Verify doors from a service](how-to/how-to-verify-doors-from-a-service.md)

### Reference — information-oriented

Factual descriptions of the interface: commands, environment variables, all
36 operations, HTTP routes, headers, status codes, defaults, and contracts.

- [Reference index](reference/index.md)
- [CLI and HTTP API reference](reference/cli-and-http-api.md)

### Explanation — understanding-oriented

The reasoning behind the operation table, state machines, binding rules,
door ceilings, event stream, and security posture, plus the tradeoffs that
remain visible in the code.

- [Explanation index](explanation/index.md)
- [Architecture and invariants](explanation/architecture-and-invariants.md)

## Orientation

| Question | Short answer |
| --- | --- |
| What runs? | The `badge` binary (HTTP + web + stdio MCP) and the `sage_badge` library. |
| Where does state live? | SQLite, by default `~/.sage/badge/badge.db` (override with `SAGE_BADGE_DB` or `--db`). |
| What is the transport? | `POST /api/badge/v1/ops/{name}` for operations; `badge op <name>` is the CLI adapter over the same table. |
| How does an agent get access? | An owner/chief mints a one-time invite; `badge join` redeems it and writes a `0600` session file plus project-local MCP config. |
| How does a service check access? | `POST /api/badge/v1/check` with the session credential and the client fingerprint; it returns the effective doors for one service. |
| What ends access? | Session expiry (12-hour cap), `session-end`/`session-revoke`, or `badge-suspend`/`badge-retire`, which revoke live sessions in the same transaction. |

## Two companion maps

- [Knowledge map](knowledge-map/sage-badge-knowledge-map.md) — facts,
  procedures, concepts, and open questions in one page.
- [Architecture, flow, and audit summary](knowledge-map/sage-badge-summary.md)
  — the longer written audit this documentation set is built on.

## Ground rules

- Examples assume the repository root and a debug binary at
  `./target/debug/badge`.
- The server binds loopback by default (`127.0.0.1:4295`). Tailnet access is
  explicit and host/origin checked.
- Credentials are shown once. Never paste a live credential into docs, logs,
  MCP config, or source control.
- The documents describe behavior observed in this repository at package
  version `0.1.0`; the source of truth is always `src/`, `contracts/`, and
  `SPEC.md`.
