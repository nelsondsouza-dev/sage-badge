# Explanation

Explanation pages answer *why*. They are not tutorials you follow step by
step, not recipes you execute, and not reference tables you look up. They
discuss tradeoffs, name the invariants the system refuses to break, and point
at the places where the design knowingly accepts a limitation.

## Available explanation

- [Architecture and invariants](architecture-and-invariants.md) — the
  reasoning behind the single operation table, authenticate-before-parse
  dispatch, client-bound sessions, lazy expiry, path-based privilege, the
  door catalogue, the pull-based event stream, and the fail-closed edges
  (cutover import, Landlock sandboxing) whose wiring is still incomplete.

## How to use this section

Read it when a behavior feels arbitrary and you want the principle behind it:
why a replayed `invite-mint` refuses instead of returning the code again, why
a service must call `check` immediately before acting instead of caching the
answer, or why suspending a badge kills its sessions in the same transaction.
Follow the links at the bottom of the main page back to the
[knowledge map](../knowledge-map/sage-badge-knowledge-map.md) for the full
fact/procedure/concept/question view, and to the
[CLI and HTTP API reference](../reference/cli-and-http-api.md) when you need
exact names rather than reasons.
