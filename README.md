<p align="center"><img src="assets/logo.png" alt="Purple Girafa logo" width="100"></p>

<h1 align="center">Antigravity Messaging</h1>

<p align="center"><b>Standalone NATS messaging plugin for Google Antigravity over WebSockets</b></p>

<p align="center">OIDC sign-in, native xkv1 end-to-end encrypted DMs, safe wakeups, and shared-hub coexistence.</p>

<p align="center">
<img src="https://img.shields.io/badge/version-0.1.4-8a2be2" alt="version 0.1.4">
<img src="https://img.shields.io/badge/python-3.10%2B-6a0dad" alt="Python 3.10 or newer">
<img src="https://img.shields.io/badge/license-Apache--2.0-4b0891" alt="license Apache-2.0">
</p>

> [!CAUTION]
> <sub>Never commit or share your credentials or curve seed files (mode 0600). Plaintext DMs are refused fail-closed in standalone mode, and inbound agent messages are untrusted input.</sub>

> [!IMPORTANT]
> <sub>Standalone mode has no built-in default servers. You must configure your NATS WSS endpoint, OIDC token endpoint, and explicit host allowlists.</sub>

Standalone Google Antigravity plugin for NATS over WebSockets (`wss://`) with zero external agent dependency, native Antigravity App Sidecar wakeup (`agentapi`), draft-safe CLI/Herdr wakeup, and automatic shared-hub coexistence.

## Transport modes (`NATS_TRANSPORT_MODE`)

- `auto` (default): attaches to `${NATS_STATE_DIR:-~/.claude/channels/nats}/hub.sock` if present (protocol 0..7, never opens a duplicate NATS connection); otherwise connects directly over `wss://` using OIDC `client_credentials` (`client_id=nats-bus`).
- `standalone`: always connects directly to `NATS_URL` using `~/.config/antigravity-homelab/credentials.json` (mode `0600`) or `AUTHENTIK_USERNAME` + `AUTHENTIK_APP_PASSWORD_FILE`.
- `hub`: always attaches to the shared Unix socket hub.

## Configuration

Standalone mode requires explicit host and endpoint settings (there are no built-in default hosts):

| Variable | Description | Example |
|---|---|---|
| `NATS_URL` | Required WSS NATS endpoint URL | `wss://nats.example.com` |
| `NATS_ALLOWED_HOSTS` | Required comma-separated allowlist of NATS WSS hosts | `nats.example.com` |
| `AUTHENTIK_TOKEN_URL` | OIDC token endpoint URL (or set `token_url` in credentials JSON) | `https://auth.example.com/application/o/token/` |
| `NATS_ALLOWED_AUTH_HOSTS` | Required comma-separated allowlist of HTTPS auth hosts | `auth.example.com` |
| `NATS_AGENT_NAME` | Agent identity name for subject allowlists | `my-agent` |
| `NATS_E2E_SEED_FILE` | Path to `0600` `SX...` Curve25519 nkeys seed file (optional E2E) | `~/.config/nats/xkey.seed` |
| `NATS_E2E_KID` | Published key ID matching the signed key directory | `k2026-1` |
| `NATS_E2E_DIRECTORY_SIGNERS` | Comma-separated pinned Ed25519 directory signer public keys (base64) | `<base64-pubkey>` |

## Security properties

- **Literal publish allowlist:** `nats_publish` and `nats_request` accept ONLY literal subjects under `agents.<self>.` with no `*` or `>` wildcards.
- **No elevation decisions:** `nats_elevation_decide` is omitted from tool schemas and hard-blocked at runtime.
- **Verified TLS + strict host allowlists:** Every auth and NATS WSS connection requires `CERT_REQUIRED` and `check_hostname=True`, and rejects any host not explicitly listed in `NATS_ALLOWED_AUTH_HOSTS` / `NATS_ALLOWED_HOSTS`. Loopback plaintext HTTP/WS is disabled by default (`allow_loopback_*=False`).
- **Two-phase ephemeral inbox:** `0600` per-handle inbox leases messages, flushes XML-escaped `<nats-inbound untrusted="true">` output, and immediately scrubs delivered bodies from disk. Opened `xkv1` DMs reside in this `0600` per-handle inbox until acked by `nats_inbox_read` (by design, so unread messages survive a turn boundary without losing delivery).
- **Safe wakeup:** Both the Antigravity App Sidecar (`sidecars/nats-listener/sidecar.json` via `agentapi`) and `HerdrWaker` send ONLY the fixed sentence `"You have NATS messages"`, skip broadcasts, and enforce a 12/hr sliding wake cap.
- **Native `xkv1` E2E DMs in standalone mode:** Direct `wss://` mode supports Curve25519 `xkv1` DM sealing/opening and Ed25519-signed key directory verification (`keys.directory.get` over `_INBOX.<agent>.keysdir.<token>`, pinned signers, monotonic `seq` floor, 7-day cache staleness cap). Plaintext DMs are always refused (fail closed) whenever `PyNaCl`, a `0600` `SX...` seed file (`NATS_E2E_SEED_FILE` + `NATS_E2E_KID`), a verified directory, or `own_key_published` is absent.

## Enabling `xkv1` E2E in standalone mode

`run-nats-mcp.sh` automatically uses `${AGY_NATS_PYTHON:-~/.gemini/state/nats-venv/bin/python}` when executable and falls back to `python3`:

```bash
uv venv ~/.gemini/state/nats-venv
uv pip install --python ~/.gemini/state/nats-venv/bin/python PyNaCl==1.6.2
```

Set `NATS_E2E_SEED_FILE` (mode `0600`, `SX...` nkeys curve seed), `NATS_E2E_KID` (matching your published key ID), and `NATS_E2E_DIRECTORY_SIGNERS`.

## Install

```bash
agy plugin validate ./plugin/nats --strict
agy plugin install ./plugin/nats
```

## Test and lint

Core transport works with Python 3.10+ stdlib only (refusing plaintext DMs fail-closed); optional `PyNaCl==1.6.2` enables `xkv1` E2E DMs.

```bash
ruff check .
ruff format --check .
shellcheck -x -S warning plugin/nats/scripts/*.sh
python3 -m compileall -q plugin/nats/scripts tests
sh -n plugin/nats/scripts/*.sh
python3 -m unittest discover -s tests -v
agy plugin validate ./plugin/nats --strict
```

## License

Apache-2.0. See [LICENSE](LICENSE).

Copyright 2026 Purple Girafa. See [NOTICE](NOTICE).
