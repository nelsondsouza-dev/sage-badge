# How-to guides

How-to guides are for getting a job done. They assume you already know what
the service is and have a working deployment. They do not teach concepts and
they do not tour the system; they give the steps, the payloads, the expected
results, and the failure modes.

## Available guides

- [Issue and redeem an invite](how-to-issue-and-redeem-invite.md) — mint a
  new-badge or new-session invite as an owner/chief, redeem it with
  `badge join`, withdraw one, and read the refusal codes.
- [Verify doors from a service](how-to-verify-doors-from-a-service.md) — call
  `POST /api/badge/v1/check` with a caller's credential and fingerprint, make
  a scope-aware decision from the returned doors, and handle 401/403 cases.

## Before you follow a guide

- The server must be running. The default bind is `127.0.0.1:4295`; the CLI
  reads `SAGE_BADGE_URL` or `--url` and defaults to the same address.
- Administrative operations need an owner or chief session. Owner sessions
  come from the passkey device flow (`/web/login` or
  `device-start`/`device-approve`/`device-poll`); chief sessions come from a
  launcher.
- Credentials are shown once. Capture them into a secret store or a `0600`
  file at the moment they are returned.
- Use repo-relative links in these docs; the exact operations, flags, and
  status mappings are in the [CLI and HTTP API reference](../reference/cli-and-http-api.md).
