#!/usr/bin/env bash
# Live AgentGW simulation (DEV ONLY) — everything on 127.0.0.1, runs until Ctrl-C / SIGTERM:
#   mock upstream :9000, agent key directories :9100 (agent A) and :9110 (agent B), mock CIBA AS :9200,
#   AgentGW :8000, admin console plugin :8010, simulator page + 2 mock agents :8007.
# Needs the console plugin: uv pip install -e plugins/agentgw-admin
# Remote browser: ssh -L 8010:127.0.0.1:8010 -L 8007:127.0.0.1:8007 <this host>
# --public: bind the console and the simulator on 0.0.0.0 over plain HTTP (dev keys and mock data
#   only; console needs its admin token, simulator its var/sim-token.txt token). Not for production.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
PY="${PYTHON:-$ROOT/.venv/bin/python}"
CONSOLE_PORT="${AGENTGW_CONSOLE_PORT:-8010}"
SIM_PORT="${AGENTGW_SIM_PORT:-8007}"
cd "$HERE"
mkdir -p var
PIDS=()
BIND=127.0.0.1
if [[ "${1:-}" == "--public" ]]; then
  BIND=0.0.0.0
  export AGENTGW_ADMIN_INSECURE=1
fi
export AGENTGW_CONSOLE_PORT="$CONSOLE_PORT"

if ! "$PY" -c "import agentgw_admin" 2>/dev/null; then
  echo "error: needs the console plugin: uv pip install -e $ROOT/plugins/agentgw-admin" >&2
  exit 1
fi
for port in 8000 9000 9100 9110 9200 "$CONSOLE_PORT" "$SIM_PORT"; do
  if "$PY" -c "import socket,sys; s=socket.socket(); sys.exit(s.connect_ex(('127.0.0.1',$port))!=0)"; then
    echo "error: port $port is already in use (another demo/simulation running?)" >&2
    exit 1
  fi
done

cleanup() {
  for pid in "${PIDS[@]}"; do kill "$pid" 2>/dev/null || true; done
  wait 2>/dev/null || true
}
trap cleanup EXIT INT TERM

wait_for() {  # wait_for <url> <name>
  for _ in $(seq 1 75); do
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
AGENTGW_ADMIN_BIND="$BIND:$CONSOLE_PORT" "$PY" admin_config.py

"$PY" -m uvicorn upstream:app --host 127.0.0.1 --port 9000 >var/upstream.log 2>&1 &
PIDS+=($!)
"$PY" -m uvicorn agent_directory:app --host 127.0.0.1 --port 9100 >var/directory.log 2>&1 &
PIDS+=($!)
"$PY" -m uvicorn agent_directory:app --host 127.0.0.1 --port 9110 >var/directory-b.log 2>&1 &
PIDS+=($!)
"$PY" -m uvicorn mock_as:app --host 127.0.0.1 --port 9200 >var/mock_as.log 2>&1 &
PIDS+=($!)
"$PY" -m agentgw --config gateway.admin.yaml --host 127.0.0.1 --port 8000 \
  >var/gateway.log 2>&1 &
PIDS+=($!)

wait_for "http://127.0.0.1:9000/healthz" upstream
wait_for "http://127.0.0.1:9100/.well-known/http-message-signatures-directory" directory
wait_for "http://127.0.0.1:9110/b/.well-known/http-message-signatures-directory" directory-b
wait_for "http://127.0.0.1:9200/healthz" mock_as
wait_for "http://127.0.0.1:8000/healthz" gateway
wait_for "http://127.0.0.1:$CONSOLE_PORT/admin/" gateway

"$PY" simulator.py --host "$BIND" --port "$SIM_PORT" >var/simulator.log 2>&1 &
PIDS+=($!)
wait_for "http://127.0.0.1:$SIM_PORT/api/state" simulator

HOST_SHOWN=127.0.0.1
SIM_FRAGMENT=""
if [[ "$BIND" == 0.0.0.0 ]]; then
  HOST_SHOWN="${AGENTGW_PUBLIC_HOST:-$(hostname -I | awk '{print $1}')}"
  SIM_FRAGMENT="#t=$(cat var/sim-token.txt)"
fi
cat <<EOF

AgentGW live simulation is running (bind $BIND).
  admin console : http://$HOST_SHOWN:$CONSOLE_PORT/admin/   (editor/viewer tokens: $HERE/var/admin-tokens.txt)
  simulator     : http://$HOST_SHOWN:$SIM_PORT/$SIM_FRAGMENT
  results log   : $HERE/var/sim-results.jsonl
  notes         : $HERE/var/sim-notes.md
Press Ctrl-C to stop.
EOF
wait
