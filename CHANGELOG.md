# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.4] - 2026-12-26

### Changed
- Preserve executable (`0755`) script file modes in published release snapshots and bump version to `0.1.4` across `plugin/nats/plugin.json`, `nats_mcp_server.py`, `nats_ws_client.py`, and `README.md`.

## [0.1.3] - 2026-12-26

### Added
- Add `[tool.ruff]` and `[tool.ruff.lint]` (`select = ["E4", "E7", "E9", "F"]`) to `pyproject.toml` so `ruff check .` runs cleanly across Ruff versions (`0.15.x` and `0.17.x`).

### Changed
- Bump version to `0.1.3` across `plugin/nats/plugin.json`, `nats_mcp_server.py`, `nats_ws_client.py`, and `README.md`.

## [0.1.2] - 2026-12-26

### Changed
- Normalize public GitHub repository name and metadata to `Purple-Girafa/antigravity-messaging` (`Antigravity Messaging`) across `.gitlab-ci.yml`, `README.md`, `NOTICE`, `plugin/nats/plugin.json`, and script docstrings/MCP server info.
- Bump version to `0.1.2` across `plugin/nats/plugin.json`, `nats_mcp_server.py`, `nats_ws_client.py`, and `README.md`.

## [0.1.1] - 2026-12-26

### Added
- Purple Girafa logo (`assets/logo.png`) and Apache-2.0 copyright `NOTICE`.

### Changed
- Standardize `README.md` header, badges, callouts, and License footer to match the Purple Girafa GitHub README template.
- Bump `plugin/nats/plugin.json` version to `0.1.1`.

## [0.1.0] - 2026-12-25

### Changed
- Relicense under Apache-2.0 and parameterize NATS WSS URL, OIDC token URL, host allowlists, default agent name, and pinned E2E directory signers via environment configuration (removing hardcoded defaults).

### Added
- Native `xkv1` E2E DM sealing/opening and Ed25519-signed key directory verification in standalone `wss://` mode (`nkcodec.py`, `agent_keys_signing.py`, `xkv1_core.py`, `xkv1_wire.py`, `xkv1_directory.py`, `hub_backend.py`) with cross-language interop and signed-directory tests.
- RFC 6455 fragmented WebSocket continuation frame reassembly with pre-read 4 MiB payload budget enforcement and strict UTF-8 text-frame validation.
- Native Google Antigravity plugin `plugin/nats` (`v0.1.0`) passing `agy plugin validate --strict`.
- Standalone OIDC `client_credentials` NATS JWT minter (`authentik_nats_auth.py`) with verified TLS, `0600` credential enforcement, 3xx redirect refusal, expired-token rejection, and loopback HTTP gated off by default.
- Pure Python 3 stdlib RFC 6455 TLS WebSocket + NATS wire protocol client (`nats_ws_client.py`) with `CONNECT.auth_token`, 30s `PING` keepalives, `PUB`/`HPUB`/`SUB`/`MSG`/`HMSG`, and `_INBOX.<agent>.*` request/reply.
- Dual-mode MCP stdio server (`nats_mcp_server.py`) supporting `auto`, `hub` (shared `hub.sock` coexistence), and `standalone` (`wss://`), with literal `agents.<self>.>` subject allowlist and hard-blocked `nats_elevation_decide`.
- Native Antigravity App Sidecar (`sidecars/nats-listener/sidecar.json`, `nats_sidecar.py`) using `agentapi` with fixed safe notice only, broadcast filtering, and 12/hr sliding wake cap.
- Two-phase ephemeral `0600` inbox store (`inbox_store.py`), lifecycle hooks (`nats_inbox_hook.py`), and draft-safe `HerdrWaker` (`herdr_waker.py`).
- Hermetic unit test suite (`tests/`) and CI verification pipeline.
