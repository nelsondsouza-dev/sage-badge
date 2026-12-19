# sage-badge documentation

`sage-badge` is a standalone identity, capability, and client-bound session service backed by SQLite. It publishes the `sage_badge` library and the `badge` binary, serving 37 operations over HTTP (`/api/badge/v1`), an owner web dashboard (`/web`), and stdio MCP.

| Section | Focus | Links |
| --- | --- | --- |
| Tutorials | Guided walkthrough from a clean directory | [Learn sage-badge by issuing a badge](tutorials/learn-sage-badge.md) |
| How-to guides | Task recipes for operators and services | [Issue and redeem an invite](how-to/how-to-issue-and-redeem-invite.md), [Verify doors from a service](how-to/how-to-verify-doors-from-a-service.md) |
| Reference | Flags, routes, payloads, and constants | [CLI and HTTP API reference](reference/cli-and-http-api.md) |
| Explanation | Design rationale and tradeoffs | [Architecture and design](explanation/architecture-and-design.md) |
| Defaults | Runtime paths and socket bindings | Store `~/.sage/badge/badge.db`, credentials `$SAGE_BADGE_HOME/sessions/`, HTTP `127.0.0.1:4295` |
