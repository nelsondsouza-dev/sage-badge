# Learn sage-badge by issuing a badge

In this lesson we build the `badge` binary, initialize an owner badge in a
throwaway database, start the service, sign in on the owner's device, mint a
one-time invite, join as a member, and check the door that member received.
Then we try to reuse the invite and watch it refuse.

Everything runs on loopback and everything is disposable. When we are done we
delete the temporary directory, so you can run the whole lesson again from the
same clean state.

You will learn:

- how the owner is bootstrapped and why the owner session needs a passkey
  ceremony;
- how an invite becomes a badge plus a client-bound session;
- where the session credential lives on disk and what its permissions are;
- how a service check turns a credential into effective doors;
- why an invite is single-use even before any sweeper runs.

## Before we start

You need a checkout of this repository, a Rust toolchain, a POSIX shell, and
`curl`. `jq` is optional; we show a manual fallback.

Run every command from the repository root. Open a second terminal for the
server when we get there, and keep both terminals in the same shell
environment.

## Step 1 — Make a clean workspace

We keep all mutable state under one temporary directory so cleanup is a single
`rm`.

```sh
export SAGE_BADGE_HOME="$(mktemp -d)"
export BADGE_DB="$SAGE_BADGE_HOME/badge.db"
export BADGE_URL="http://127.0.0.1:4295"
export OPENCODE_SESSION_ID="sage-badge-tutorial"
export OWNER_FP='{"harness":"opencode","harness_session":"sage-badge-tutorial","host":"127.0.0.1","cwd":"/","pid":4242,"process_start":"tutorial"}'
```

`SAGE_BADGE_HOME` is where `badge join` writes session files and where the
default database path points. `OPENCODE_SESSION_ID` gives every CLI
invocation the same client binding, so a session opened by one command still
belongs to the next one. `OWNER_FP` is the fingerprint we will send on the
owner's HTTP requests; the binding it derives is
`opencode:session:sage-badge-tutorial`.

You should see no output from this step.

## Step 2 — Build the binary

```sh
cargo build --bin badge
```

The last line should end with `Finished` and mention the `badge` binary. After
this, the binary is at `./target/debug/badge`.

```text
Finished `dev` profile [unoptimized + debuginfo] target(s)
```

## Step 3 — Initialize the owner badge

```sh
./target/debug/badge init --handle owner --name "The Owner" --db "$BADGE_DB"
```

This opens the SQLite store locally, creates the one owner badge, and prints
it as JSON. Identifiers and the timestamp vary; the shape and the stable
values look like this (JSON object key order is not significant):

```json
{
  "badge": {
    "schema_version": 2,
    "id": "0192f0a1-0000-7000-8000-000000000001",
    "handle": "owner",
    "name": "The Owner",
    "note": "owner badge",
    "kind": "owner",
    "bearer": "person",
    "audience": "in_house",
    "project": null,
    "manager": null,
    "runtime": {
      "harness": "passkey",
      "model": null
    },
    "term": {
      "kind": "standing"
    },
    "limits": {
      "crew_limit": 4294967295,
      "max_sessions": 4,
      "max_web_sessions": 4
    },
    "created_by": "0192f0a1-0000-7000-8000-000000000001",
    "requested_by": null,
    "created_at": 1800000000000,
    "life": "active"
  }
}
```

Notice that the owner is a person, in-house, standing, and has no project or
manager. A second `init` is refused with `owner_already_initialized`; there is
exactly one owner.

## Step 4 — Serve the database

In your first terminal, start the server:

```sh
./target/debug/badge serve \
  --bind 127.0.0.1:4295 \
  --db "$BADGE_DB" \
  --owner-login owner@example.com
```

```text
badge server listening on http://127.0.0.1:4295
```

Leave it running. The `--owner-login` value is the tailnet login the owner
device verifier expects. An empty expected login never matches anything, so
keep this flag when you want owner passkey sessions.

## Step 5 — Check that it is alive

In your second terminal, set the same exports from Step 1, then:

```sh
curl -sS "$BADGE_URL/health"
```

```json
{"ok":true}
```

The health route is public and carries the same strict security headers as
every other response.

## Step 6 — Sign in on the owner device

Owner web and CLI sessions open only through a passkey ceremony bound to the
owner's tailnet device. Locally, the verifier accepts a loopback peer whose
`Tailscale-User-Login` exactly matches the configured owner login and whose
assertion is plausible: each of `credential_id`, `challenge`, and `signature`
must be at least eight bytes after trimming. This lesson supplies a clearly
fake, non-secret assertion; the verifier checks shape and binding, not a real
WebAuthn signature.

```sh
curl -sS -o /dev/null -w '%{http_code}\n' \
  -c "$SAGE_BADGE_HOME/cookies.txt" \
  -H 'Origin: http://127.0.0.1:4295' \
  -H 'Tailscale-User-Login: owner@example.com' \
  -H "X-Badge-Fingerprint: $OWNER_FP" \
  -H 'Content-Type: application/json' \
  -d '{
        "credential_id": "tutorial-credential",
        "challenge": "tutorial-challenge",
        "signature": "tutorial-signature"
      }' \
  "$BADGE_URL/web/login"
```

```text
200
```

The response body is the owner dashboard, which contains “Badge Office”. The
`-c` flag saved the `sage_badge_session` cookie. Confirm it:

```sh
grep -q sage_badge_session "$SAGE_BADGE_HOME/cookies.txt" \
  && echo "owner session cookie stored"
```

```text
owner session cookie stored
```

The cookie is `HttpOnly`, `SameSite=Strict`, and scoped to `/`; the raw
credential is inside it. Treat that file like a password.

## Step 7 — Mint a one-time invite

Now we ask the owner session for an invite that creates a member badge. The
member will receive `commons::read` on `channel:general`. The invite lives for
ten minutes (`600000` ms).

```sh
curl -sS -b "$SAGE_BADGE_HOME/cookies.txt" \
  -H 'Origin: http://127.0.0.1:4295' \
  -H 'Tailscale-User-Login: owner@example.com' \
  -H "X-Badge-Fingerprint: $OWNER_FP" \
  -H 'Content-Type: application/json' \
  -d '{
        "kind": "member",
        "handle": "hopper",
        "name": "Grace Hopper",
        "note": "tutorial member",
        "audience": "in_house",
        "doors": [
          {
            "service": "commons",
            "scope": { "kind": "channel", "slug": "general" },
            "right": "read"
          }
        ],
        "ttl_ms": 600000
      }' \
  "$BADGE_URL/api/badge/v1/ops/invite-mint" \
  | tee "$SAGE_BADGE_HOME/invite.json"
```

The response is a compact operation envelope. The code is 64 lowercase hex
characters and is shown exactly once:

```json
{"ok":true,"result":{"invite_id":"0192f0a1-0000-7000-8000-000000000010","id":"0192f0a1-0000-7000-8000-000000000010","code":"3f1c9a2e4b5d60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9","expires_at":1800000600000}}
```

Capture the code for the next step:

```sh
CODE="$(jq -r '.result.code' "$SAGE_BADGE_HOME/invite.json")"
test -n "$CODE" && echo "invite code captured"
```

```text
invite code captured
```

If you do not have `jq`, open `"$SAGE_BADGE_HOME/invite.json"` and copy the
`code` value into `CODE` by hand.

## Step 8 — Join as the member

The `join` command redeems the invite, writes the session credential to a
`0600` file, and writes project-local MCP configuration for the chosen
harness. We use a project directory inside our temporary workspace.

```sh
mkdir -p "$SAGE_BADGE_HOME/project"
./target/debug/badge join "$CODE" \
  --harness opencode \
  --project-dir "$SAGE_BADGE_HOME/project"
```

The welcome block and the two paths look like this (the session id and the
absolute prefix vary):

```text
Welcome!
Handle: @hopper
Name: Grace Hopper
Note: tutorial member
Project: none
Doors:
- commons read on channel:general
Starter commands:
  badge whoami
  badge session-renew
  badge session-end
session file: /tmp/tmp.XXXXXXXX/sessions/0192f0a1-0000-7000-8000-000000000020
mcp config: /tmp/tmp.XXXXXXXX/project/opencode.json
```

The session file contains only the raw credential, with no newline or
framing. Its parent directory is mode `0700` and the file is `0600`. The MCP
config references the file by path and sets `SAGE_BADGE_URL`; it never contains
the raw credential.

## Step 9 — Check a door

Now act as the member. The shell still has `OPENCODE_SESSION_ID`, so this CLI
invocation derives the same binding the `join` command used.

```sh
./target/debug/badge op check \
  --session-file "$SAGE_BADGE_HOME"/sessions/* \
  --json '{"service":"commons"}'
```

The CLI prints the result object directly, not the HTTP envelope. The badge
and session objects below are abridged to the fields that identify the lesson;
the real response also carries ids, fingerprints, timestamps, limits, and
term. The door is the important part:

```text
{
  "badge": { "handle": "hopper", "kind": "member", "audience": "in_house", "life": "active", … },
  "session": { "id": "0192f0a1-0000-7000-8000-000000000020", "via": "invite", "life": "live", … },
  "doors": [
    {
      "badge": "0192f0a1-0000-7000-8000-000000000021",
      "service": "commons",
      "scope": { "kind": "channel", "slug": "general" },
      "right": "read",
      "max_live": null
    }
  ]
}
```

This is a live check. If the owner revoked that door, suspended the badge, or
the session passed its 12-hour cap, the next check would reflect it
immediately. There is no cache to wait out.

## Step 10 — Watch the invite refuse a second use

Run the same join again:

```sh
./target/debug/badge join "$CODE" \
  --harness opencode \
  --project-dir "$SAGE_BADGE_HOME/project"
echo "exit=$?"
```

The invite was already redeemed, so the invite state machine refuses the
transition. The CLI prints the refusal as JSON on standard error and exits
`1`:

```json
{"code":"invalid_invite_transition","cause":"invite in state 'redeemed' cannot handle event 'redeem'","fix":"use an event allowed from the invite's current state (see InviteEdges)"}
```

```text
exit=1
```

Nothing consumed the invitation a second time, and no second badge was
created. That is the one-time property in action.

## Step 11 — Clean up

Stop the server in the first terminal with `Ctrl-C`. Then remove the
workspace and clear the lesson variables:

```sh
rm -rf "$SAGE_BADGE_HOME"
unset SAGE_BADGE_HOME BADGE_DB BADGE_URL OPENCODE_SESSION_ID OWNER_FP CODE
```

You can now repeat the lesson from Step 1 and get the same clean-state
experience.

## What we learned

- The owner is bootstrapped once with `badge init`, and owner sessions are
  opened by a passkey ceremony bound to the owner device — not by an invite.
- An invite is a one-time capability. Only its SHA-256 digest is stored, the
  code is shown once, and redemption moves `minted → redeemed` in the same
  transaction that creates the badge and session.
- A session is bound to a client fingerprint. The join and the later check
  worked because both derived the same binding from `OPENCODE_SESSION_ID`.
- The session credential lives in a `0600` file under
  `$SAGE_BADGE_HOME/sessions/`, while project-local MCP config refers to the
  file instead of copying the secret.
- `check` returns the effective doors for one service and reads live state on
  every call.
- Invite expiry and replay are refused lazily, even if `sweep` never runs.

## Where to go next

- [How to issue and redeem an invite](../how-to/how-to-issue-and-redeem-invite.md)
  for the task recipe, including new-session invites and withdrawal.
- [How to verify doors from a service](../how-to/how-to-verify-doors-from-a-service.md)
  for the service-side check pattern and its failure modes.
- [CLI and HTTP API reference](../reference/cli-and-http-api.md) for every
  flag, route, and operation.
- [Architecture and invariants](../explanation/architecture-and-invariants.md)
  for why the state machines, binding rules, and zero-cache checks are shaped
  the way they are.
