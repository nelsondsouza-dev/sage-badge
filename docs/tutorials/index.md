# Tutorials

Tutorials are lessons. You learn by doing, from a clean state, with someone
walking beside you. Every command here is a real command you can run against
this repository, and every step tells you what you should see before you move
on. If a step goes sideways, stop there: the tutorial is designed to make the
first surprising line obvious.

## Start here

- [Learn sage-badge by issuing a badge](learn-sage-badge.md) — build the
  binary, initialize the owner, sign in on the owner device, mint an invite,
  join as a member, check a door, and watch the invite refuse a second use.

## What you need

- A checkout of the `sage-badge` repository.
- A Rust toolchain that can build edition 2021.
- A POSIX-style shell and `curl`.
- Optional: `jq` for capturing the invite code from JSON. The tutorial shows
  the manual fallback too.

You do not need an existing database, an owner badge, or a running server.
The tutorial creates all of that in a temporary directory and removes it at
the end.

## How to read a tutorial

Text in a `sh` block is something you type. A following block shows the
output you should expect. Identifiers, timestamps, and absolute temporary
paths vary between runs; where that happens, the lesson says so.

We use `we` when we are doing a step together and `you` when a decision or an
observation is yours. When you finish, you should be able to explain back what
an owner passkey session is, why an invite code is single-use, and how a
client-bound session check works.

## After the lesson

Once the lesson is comfortable, switch modes:

- [How-to guides](../how-to/index.md) for task recipes without the teaching.
- [CLI and HTTP API reference](../reference/cli-and-http-api.md) for exact
  flags, routes, and operation names.
- [Architecture and invariants](../explanation/architecture-and-invariants.md)
  for the reasoning behind what you just did.
