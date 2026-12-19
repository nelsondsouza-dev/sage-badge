# Learn sage-badge by issuing a badge

In this lesson we walk through `sage-badge` end to end on loopback, finishing with an authorized lookup and replay refusal.

Two core terms appear throughout this lesson:

- A **session** is a time-bounded, client-bound capability (capped at 12 hours) represented by a one-time secret.
- **Doors** are explicit `(service, scope, right)` grants attached to a badge that control which actions a downstream endpoint permits.

Every command stays disposable so you can repeat the full sequence whenever needed.

## Prerequisites

Ensure you have a checkout of this repository, a Rust toolchain, a POSIX shell, `curl`, and `python3` with the `cryptography` package installed. Run every command from the repository root.

## Clean workspace and Ed25519 key generation

Isolate mutable state inside a temporary folder and pick a free loopback port dynamically. Exporting `SAGE_BADGE_HARNESS="opencode"` (overridable via `--harness` per call) alongside `OPENCODE_SESSION_ID` gives every CLI invocation one stable client binding.

```sh
export SAGE_BADGE_HOME="$(mktemp -d)"
export BADGE_DB="$SAGE_BADGE_HOME/badge.db"
export PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
export BADGE_URL="http://127.0.0.1:$PORT"
export SAGE_BADGE_URL="$BADGE_URL"
export SAGE_BADGE_HARNESS="opencode"
export OPENCODE_SESSION_ID="sage-badge-tutorial"
export OWNER_FP='{"harness":"opencode","harness_session":"sage-badge-tutorial","host":"127.0.0.1","cwd":"/","pid":4242,"process_start":"tutorial"}'
```

Generate an Ed25519 key pair in Python, write the private key to `$SAGE_BADGE_HOME/owner.pem`, and export `SAGE_BADGE_OWNER_PUBLIC_KEY` in the format `badge serve` expects (`credential_id`, `algorithm`, and hex-encoded 32-byte raw `public_key`):

```sh
python3 - <<'PY' > "$SAGE_BADGE_HOME/owner_key_env.sh"
import json, os
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

priv = Ed25519PrivateKey.generate()
priv_pem = priv.private_bytes(
    serialization.Encoding.PEM,
    serialization.PrivateFormat.PKCS8,
    serialization.NoEncryption(),
)
home = os.environ["SAGE_BADGE_HOME"]
with open(os.path.join(home, "owner.pem"), "wb") as f:
    f.write(priv_pem)
os.chmod(os.path.join(home, "owner.pem"), 0o600)

pub_raw = priv.public_key().public_bytes(
    serialization.Encoding.Raw,
    serialization.PublicFormat.Raw,
)
cred = json.dumps({
    "credential_id": "tutorial-owner-key",
    "algorithm": "ed25519",
    "public_key": pub_raw.hex(),
})
print(f"export SAGE_BADGE_OWNER_PUBLIC_KEY='{cred}'")
PY
. "$SAGE_BADGE_HOME/owner_key_env.sh"
```

Expect no output from these variables. Keep them active in your environment for the rest of the walkthrough.

## Build the binary

Compile `badge` with Cargo:

```sh
cargo build --bin badge
```

```text
Finished `dev` profile [unoptimized + debuginfo] target(s)
```

Cargo writes the executable to `./target/debug/badge`.

## Create the root identity

Write the sole owner record into `$BADGE_DB`:

```sh
./target/debug/badge init --handle owner --name "The Owner" --db "$BADGE_DB"
```

```json
{
  "badge": {
    "audience": "in_house",
    "bearer": "person",
    "created_at": 1797695092200,
    "created_by": "01a28efa-35e8-74bb-97b5-bcb3fbcddd86",
    "handle": "owner",
    "id": "01a28efa-35e8-74bb-97b5-bcb3fbcddd86",
    "kind": "owner",
    "life": "active",
    "limits": {
      "crew_limit": 4294967295,
      "max_sessions": 4,
      "max_web_sessions": 4
    },
    "manager": null,
    "name": "The Owner",
    "note": "owner badge",
    "project": null,
    "requested_by": null,
    "runtime": {
      "harness": "passkey",
      "model": null
    },
    "schema_version": 2,
    "term": {
      "kind": "standing"
    }
  }
}
```

You will see a freshly generated UUIDv7 `id` and current `created_at` timestamp. Calling `init` again fails with `owner_already_initialized`.

## Start the HTTP listener

Launch `badge serve` in the background on our dynamic port so `SAGE_BADGE_OWNER_PUBLIC_KEY` and `--owner-login` are both loaded:

```sh
./target/debug/badge serve \
  --bind "127.0.0.1:$PORT" \
  --db "$BADGE_DB" \
  --owner-login owner@example.com \
  > "$SAGE_BADGE_HOME/server.log" 2>&1 &
SERVER_PID=$!
sleep 0.5
cat "$SAGE_BADGE_HOME/server.log"
```

```text
badge server listening on http://127.0.0.1:59025
```

Probe `/health` to confirm the listener is accepting traffic:

```sh
curl -sS "$BADGE_URL/health"
```

```json
{"ok":true}
```

## Sign a passkey challenge

Owner web logins require a cryptographic signature over a single-use challenge minted by the server. Always include `Origin: $BADGE_URL` on mutating calls so the origin matches `$PORT`.

Request a fresh challenge first:

```sh
CHALLENGE_JSON="$(curl -sS -X POST "$BADGE_URL/api/badge/v1/ops/passkey-challenge" \
  -H "Origin: $BADGE_URL" \
  -H 'Content-Type: application/json' \
  -d '{}')"
echo "$CHALLENGE_JSON"
```

```json
{"ok":true,"result":{"challenge":"c57f15c470dcd5c3a7b33b1460687302509900b923a19b095c867532bb353038","ttl_ms":300000}}
```

Sign the UTF-8 bytes of the `challenge` hex string (`challenge.encode("utf-8")`) using our private key, then post the hex signature to `/web/login`:

```sh
export CHALLENGE_JSON
LOGIN_PAYLOAD="$(python3 - <<'PY'
import json, os
from cryptography.hazmat.primitives import serialization

challenge = json.loads(os.environ["CHALLENGE_JSON"])["result"]["challenge"]
with open(os.path.join(os.environ["SAGE_BADGE_HOME"], "owner.pem"), "rb") as f:
    priv = serialization.load_pem_private_key(f.read(), password=None)
sig = priv.sign(challenge.encode("utf-8"))
print(json.dumps({
    "credential_id": "tutorial-owner-key",
    "challenge": challenge,
    "signature": sig.hex(),
}))
PY
)"

curl -sS -o /dev/null -w 'login http_code=%{http_code}\n' \
  -c "$SAGE_BADGE_HOME/cookies.txt" \
  -H "Origin: $BADGE_URL" \
  -H 'Tailscale-User-Login: owner@example.com' \
  -H "X-Badge-Fingerprint: $OWNER_FP" \
  -H 'Content-Type: application/json' \
  -d "$LOGIN_PAYLOAD" \
  "$BADGE_URL/web/login"
```

```text
login http_code=200
```

Verify that curl stored the `sage_badge_session` cookie:

```sh
grep -q sage_badge_session "$SAGE_BADGE_HOME/cookies.txt" \
  && echo "owner session cookie stored"
```

```text
owner session cookie stored
```

## Mint a member invite

Using the owner cookie, mint a ten-minute (`600000` ms) invite for `@hopper` with `commons` `read` permission on `channel:general`, bound to `opencode` on redemption:

```sh
curl -sS -b "$SAGE_BADGE_HOME/cookies.txt" \
  -H "Origin: $BADGE_URL" \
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

```json
{"ok":true,"result":{"code":"56ab31df2921385503875fee679f68bcef8caec18ecdfc56a8b86e59a351ea77","expires_at":1797695692284,"id":"01a28efa-363c-7730-bffa-4c0ee389b813","invite_id":"01a28efa-363c-7730-bffa-4c0ee389b813"}}
```

Save the 64-character `code` into a variable:

```sh
CODE="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["result"]["code"])' "$SAGE_BADGE_HOME/invite.json")"
echo "invite code captured (${#CODE} chars)"
```

```text
invite code captured (64 chars)
```

## Join the office

Claim the invite using `badge join`. Passing `--harness opencode` overrides auto-detection explicitly (matching `SAGE_BADGE_HARNESS`) and binds the new token to our project folder:

```sh
mkdir -p "$SAGE_BADGE_HOME/project"
./target/debug/badge join "$CODE" \
  --harness opencode \
  --project-dir "$SAGE_BADGE_HOME/project"
```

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
session file: /tmp/tmp.I41b9yFykw/sessions/01a28efa-3672-76fc-8292-271570b2d620
mcp config: /tmp/tmp.I41b9yFykw/project/opencode.json
```

Look at the two created files: the raw token lives in a `0600` file under `sessions/`, while `opencode.json` references that path without duplicating it.

## Verify granted permissions

Invoke `op check` as `@hopper` for `commons`. Passing `--harness opencode` (matching `SAGE_BADGE_HARNESS`) together with `OPENCODE_SESSION_ID="sage-badge-tutorial"` produces the expected context `opencode:session:sage-badge-tutorial`:

```sh
./target/debug/badge op check \
  --session-file "$SAGE_BADGE_HOME"/sessions/* \
  --json '{"service":"commons"}'
```

```json
{
  "badge": {
    "audience": "in_house",
    "bearer": "agent",
    "created_at": 1797695092337,
    "created_by": "01a28efa-35e8-74bb-97b5-bcb3fbcddd86",
    "handle": "hopper",
    "id": "01a28efa-3672-76fc-8292-27143fa6bc25",
    "kind": "member",
    "life": "active",
    "limits": {
      "crew_limit": 0,
      "max_sessions": 1,
      "max_web_sessions": 1
    },
    "manager": null,
    "name": "Grace Hopper",
    "note": "tutorial member",
    "project": null,
    "requested_by": null,
    "runtime": {
      "harness": "opencode",
      "model": null
    },
    "schema_version": 2,
    "term": {
      "kind": "standing"
    }
  },
  "doors": [
    {
      "badge": "01a28efa-3672-76fc-8292-27143fa6bc25",
      "max_live": null,
      "right": "read",
      "scope": {
        "kind": "channel",
        "slug": "general"
      },
      "service": "commons"
    }
  ],
  "session": {
    "badge": "01a28efa-3672-76fc-8292-27143fa6bc25",
    "binding": "opencode:session:sage-badge-tutorial",
    "fingerprint": {
      "cwd": "/tmp/tmp.I41b9yFykw/project",
      "harness": "opencode",
      "harness_session": "sage-badge-tutorial",
      "host": "localhost",
      "pid": 1711732,
      "process_start": "40264305"
    },
    "id": "01a28efa-3672-76fc-8292-271570b2d620",
    "launched_by": null,
    "life": "live",
    "max_until": 1797738292337,
    "opened_at": 1797695092337,
    "until": 1797698692337,
    "via": "invite"
  }
}
```

You have just confirmed an uncached permission evaluation for `@hopper`.

## Second attempt fails

Try joining once more with the same `$CODE`:

```sh
./target/debug/badge join "$CODE" \
  --harness opencode \
  --project-dir "$SAGE_BADGE_HOME/project"
echo "exit=$?"
```

```text
{"code":"invalid_invite_transition","cause":"invite in state 'redeemed' cannot handle event 'redeem'","fix":"use an event allowed from the invite's current state (see InviteEdges)"}
exit=1
```

Claiming moved the offer to `redeemed` within one transaction, so any follow-up attempt exits `1`.

## Tear down

Stop the background server, delete the workspace, and clear the environment:

```sh
kill "$SERVER_PID"
wait "$SERVER_PID" 2>/dev/null || true
rm -rf "$SAGE_BADGE_HOME"
unset SAGE_BADGE_HOME BADGE_DB PORT BADGE_URL SAGE_BADGE_URL SAGE_BADGE_HARNESS \
  OPENCODE_SESSION_ID OWNER_FP SAGE_BADGE_OWNER_PUBLIC_KEY CHALLENGE_JSON \
  LOGIN_PAYLOAD CODE SERVER_PID
```

Read [how to verify permissions](../how-to/how-to-verify-doors-from-a-service.md) or [architecture and design](../explanation/architecture-and-design.md) for integration patterns.
