#!/usr/bin/env bash
# Run the AgentGW restaurant demo end-to-end on localhost:
#   mock upstream :9000, agent key directory :9100, mock CIBA AS :9200, AgentGW :8000,
#   then the demo agent.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
PY="${PYTHON:-$ROOT/.venv/bin/python}"
cd "$HERE"
mkdir -p var
PIDS=()

# --admin: also start the admin console plugin (needs `uv pip install -e plugins/agentgw-admin`) on
# 127.0.0.1:9101 and keep everything running after the demo steps until Ctrl-C.
ADMIN=0
CONFIG=gateway.yaml
if [[ "${1:-}" == "--admin" ]]; then
  ADMIN=1
  shift
  if ! "$PY" -c "import agentgw_admin" 2>/dev/null; then
    echo "error: --admin needs the console plugin: uv pip install -e $ROOT/plugins/agentgw-admin" >&2
    exit 1
  fi
  "$PY" admin_config.py
  CONFIG=gateway.admin.yaml
fi

cleanup() {
  for pid in "${PIDS[@]}"; do kill "$pid" 2>/dev/null || true; done
  wait 2>/dev/null || true
}
trap cleanup EXIT INT TERM

wait_for() {  # wait_for <url> <name>
  for _ in $(seq 1 50); do
    if "$PY" -c "import httpx,sys; sys.exit(0 if httpx.get('$1').status_code < 500 else 1)" \
        2>/dev/null; then
      return 0
    fi
    sleep 0.2
  done
  echo "error: $2 did not start (see $HERE/var/$2.log)" >&2
  exit 1
}

"$PY" gen_keys.py

"$PY" -m uvicorn upstream:app --host 127.0.0.1 --port 9000 >var/upstream.log 2>&1 &
PIDS+=($!)
"$PY" -m uvicorn agent_directory:app --host 127.0.0.1 --port 9100 >var/directory.log 2>&1 &
PIDS+=($!)
"$PY" -m uvicorn mock_as:app --host 127.0.0.1 --port 9200 >var/mock_as.log 2>&1 &
PIDS+=($!)
"$PY" -m agentgw --config "$CONFIG" --host 127.0.0.1 --port 8000 >var/gateway.log 2>&1 &
PIDS+=($!)

wait_for "http://127.0.0.1:9000/healthz" upstream
wait_for "http://127.0.0.1:9100/.well-known/http-message-signatures-directory" directory
wait_for "http://127.0.0.1:9200/healthz" mock_as
wait_for "http://127.0.0.1:8000/healthz" gateway
if [[ "$ADMIN" == 1 ]]; then wait_for "http://127.0.0.1:9101/admin/" gateway; fi

"$PY" demo_agent.py "$@"

echo
echo "--- usage records (var/agentgw.db) ---"
"$PY" - <<'EOF'
import sqlite3
con = sqlite3.connect("var/agentgw.db")
for row in con.execute("SELECT tool, scope, status, price_krw, user, agent FROM usage ORDER BY ts, rowid"):
    print(row)
EOF

if [[ "$ADMIN" == 1 ]]; then
  echo
  echo "--- admin console: http://127.0.0.1:9101/admin/ ---"
  echo "tokens (editor / viewer): $HERE/var/admin-tokens.txt"
  echo "console edits are written to $HERE/gateway.admin.yaml; press Ctrl-C to stop"
  wait
fi
