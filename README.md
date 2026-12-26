# sage-badge

`sage-badge` is a standalone identity, capability, and client-bound session service backed by SQLite. It publishes the `sage_badge` library and the `badge` CLI binary, serving an HTTP API, an owner web dashboard, and a stdio MCP server from one canonical operation table.

This is one of the tools I built for Sage, my personal assistant. [How Sage works](https://www.nelsondsouza.dev/work/sage).

```mermaid
flowchart LR
  CLI[badge CLI] --> HTTP[HTTP API]
  CLI --> MCP[stdio MCP]
  HTTP --> DISP[Operation dispatch]
  MCP --> DISP
  HTTP --> WEB[Web dashboard]
  DISP --> AUTH[Passkey and session auth]
  DISP --> STORE[BadgeStore]
  WEB --> DISP
  STORE --> DB[(SQLite WAL)]
```

## Install

**Homebrew (macOS Apple Silicon & Linux):**

```sh
brew tap nelsondsouza-dev/tap
brew install sage-badge
```

**Prebuilt binaries:** Download the archive for your platform and verify it with `SHA256SUMS.txt` on the [GitHub Releases](https://github.com/nelsondsouza-dev/sage-badge/releases) page.

**Cargo ([crates.io](https://crates.io/crates/sage-badge)):**

```sh
cargo binstall sage-badge
# or build from crates.io:
cargo install sage-badge
```

## Quick start

Build the binary and run the local test suite:

```sh
cargo build --bin badge
CARGO_BUILD_JOBS=1 cargo test -- --test-threads=1
```

List the 37 operations shared across HTTP, CLI, and MCP:

```sh
./target/debug/badge ops
```

Create a temporary workspace, initialize an owner badge, and start the HTTP service on a free loopback port:

```sh
BADGE_TMP="$(mktemp -d)"
PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"

./target/debug/badge init \
  --handle owner --name "The Owner" --db "$BADGE_TMP/badge.db"

./target/debug/badge serve \
  --bind "127.0.0.1:$PORT" --db "$BADGE_TMP/badge.db" \
  --owner-login owner@example.com
```

Verify the server responds on `/health` from another shell:

```sh
curl "http://127.0.0.1:$PORT/health"
```

## Capabilities

- Single operation table (`OP_SPECS`) driving the HTTP API (`/api/badge/v1`), CLI (`badge op`), and stdio MCP (`badge mcp`).
- Cryptographic owner passkey verification (Ed25519 and ECDSA P-256) over single-use server-minted challenges, plus loopback and tailnet host/origin guards.
- Client-bound sessions pinned to harness session IDs or process fingerprints, with separate agent/web channel concurrency limits and a 12-hour hard lifetime cap.
- Catalogued service doors (`commons`, `docket`, `bob`, and additional entries in `contracts/doors.v1.json`) enforcing kind ceilings and guest/in-house isolation.
- Live zero-cache `/api/badge/v1/check` verification and a monotonic sequence event stream (`/api/badge/v1/stream`).

## Development and checks

Run the local CI script before opening a pull request:

```sh
./scripts/ci.sh
```

All changes to `main` go through a pull request reviewed by `@nelsondsouza-dev` (`.github/CODEOWNERS`).

## Docs

- [Documentation index](docs/index.md)
- [Tutorials](docs/tutorials/index.md): [Learn sage-badge by issuing a badge](docs/tutorials/learn-sage-badge.md)
- [How-to guides](docs/how-to/index.md): [Issue and redeem an invite](docs/how-to/how-to-issue-and-redeem-invite.md), [Verify doors from a service](docs/how-to/how-to-verify-doors-from-a-service.md)
- [Reference](docs/reference/index.md): [CLI and HTTP API](docs/reference/cli-and-http-api.md)
- [Explanation](docs/explanation/index.md): [Architecture and design](docs/explanation/architecture-and-design.md)

## License

Licensed under the [Apache License, Version 2.0](LICENSE) with attribution preserved in [NOTICE](NOTICE).
