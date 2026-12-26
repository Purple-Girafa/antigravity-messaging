#!/bin/sh
set -eu
DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
PY="${AGY_NATS_PYTHON:-$HOME/.gemini/state/nats-venv/bin/python}"
if [ -x "$PY" ]; then
  exec "$PY" "$DIR/nats_mcp_server.py"
fi
exec python3 "$DIR/nats_mcp_server.py"
