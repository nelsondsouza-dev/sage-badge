# sage-badge

`sage-badge` is the Badge Office described by ADR-0054: a standalone identity,
doors, and client-bound sessions service. The crate publishes the `sage_badge`
library and the `badge` binary. The binary serves the operation table over
`/api/badge/v1`, exposes a small owner dashboard under `/web`, and keeps badge,
door, invite, launcher, session, audit, alert, and stream state in SQLite.

The package is `sage-badge` 0.1.0 (edition 2021). Its description is "The badge
office: identity, doors, and client-bound sessions (ADR-0054)". The binary
entry point is `src/bin/badge.rs`; the library entry point is `src/lib.rs`.

```mermaid
%%{init: {"theme": "base", "themeVariables": {"fontFamily": "Berkeley Mono, JetBrains Mono, IBM Plex Mono, ui-monospace, Consolas, monospace", "primaryColor": "#fafaf7", "primaryTextColor": "#1a1a1a", "primaryBorderColor": "#1a1a1a", "lineColor": "#3a3a3a", "secondaryColor": "#efefe7", "tertiaryColor": "#e2e2da"}}}%%
flowchart LR
  CLI[badge CLI] --> HTTP[HTTP API]
  CLI --> MCP[stdio MCP]
  MCP --> DISP[Operation dispatch]
  HTTP --> DISP
  HTTP --> WEB[Web dashboard]
  DISP --> AUTH[Session and passkey auth]
  DISP --> STORE[BadgeStore]
  WEB --> DISP
  STORE --> DB[(SQLite)]
  STORE --> DOORS[Door catalogue]
  STORE --> POOL[Name pool]
  STORE --> STREAM[Audit and event stream]
```

## Quick start

Build the binary and run the repository's documented single-threaded test
command:

```sh
cargo build --bin badge
CARGO_BUILD_JOBS=1 cargo test -- --test-threads=1
```

Inspect the canonical operation table (the same table used by HTTP and MCP):

```sh
./target/debug/badge ops
```

Initialize the owner badge in a local database, then serve that database:

```sh
./target/debug/badge init \
  --handle owner --name "The Owner" --db /tmp/sage-badge.db

./target/debug/badge serve \
  --bind 127.0.0.1:4295 --db /tmp/sage-badge.db \
  --owner-login owner@example.com
```

With the server running, the public health route answers:

```sh
curl http://127.0.0.1:4295/health
```

The default CLI URL is `http://127.0.0.1:4295` and can be overridden with
`--url` or `SAGE_BADGE_URL`. The default server bind is `127.0.0.1:4295`.
`badge op <name> --json '<payload>'` invokes one operation over HTTP, and
`badge <name>` is the external-subcommand fallback for the same call. After an
invite is redeemed with `badge join <code> --harness opencode`, the session
credential is written to a `0600` file under
`$SAGE_BADGE_HOME/sessions/` (default `~/.sage/badge/sessions/`), and a
project-local MCP configuration is written for `claude-code`, `codex`,
`opencode`, or `gemini`.

## Docs

- [Documentation index](docs/index.md)
- [Knowledge map](docs/knowledge-map/)
- [Tutorial: learn sage-badge](docs/tutorials/learn-sage-badge.md)
- [How-to: issue and redeem an invite](docs/how-to/how-to-issue-and-redeem-invite.md)
- [How-to: verify doors from a service](docs/how-to/how-to-verify-doors-from-a-service.md)
- [Reference: CLI and HTTP API](docs/reference/cli-and-http-api.md)
- [Explanation: architecture and invariants](docs/explanation/architecture-and-invariants.md)

## License & Attribution

Licensed under the [Apache License, Version 2.0](LICENSE) with mandatory
attribution preserved in [`NOTICE`](NOTICE) — Copyright 2026 Nelson D'Souza
(Dsouza Data Labs).
