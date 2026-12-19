# Reference

Reference pages describe the interface exactly as it is. They are consulted,
not learned from: no narrative, no recommendations, no partial instructions.

## Available reference

- [CLI and HTTP API reference](cli-and-http-api.md) — commands, flags,
  environment variables, the 36-operation table, HTTP routes, authentication
  headers, envelopes, status mapping, refusal codes, MCP methods, and the
  door catalogue.

## Conventions used in the reference

- **Operation names** are the `OP_SPECS` literals in `src/ops/mod.rs`.
- **Access class** is one of `public`, `launcher`, `session`, `admin`.
- **Mode** is `read` when `is_write` is `false`, otherwise `write`.
- **Required payload fields** list canonical snake-case names; handlers also
  accept the documented aliases mentioned in the notes.
- **Refusal** means the `{code, cause, fix}` object inside an
  `{"ok":false,"refusal":{…}}` envelope. HTTP status mapping is given per
  route family.
- **Hashes and codes**: a minted secret is 32 random bytes rendered as 64
  lowercase hex characters; only its SHA-256 hex digest is stored.

The reference describes the binary at package version `0.1.0`. Where a
behaviour is store-only or transport-specific, the entry says so.
