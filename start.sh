#!/usr/bin/env bash
# Start the whole AgentGW stack (DEV): mock service, agent key directories, mock CIBA AS, AgentGW,
# admin console plugin and the live simulator with its two mock agents — in the background.
#
#   ./start.sh            external access on $AGENTGW_PUBLIC_HOST (console :8010, simulator :8007)
#   ./start.sh --local    loopback only (use an SSH tunnel)
#
# Stop with ./stop.sh. Logs: examples/restaurant/var/*.log
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SIM="$ROOT/examples/restaurant"
VAR="$SIM/var"
PID_FILE="$VAR/agentgw-stack.pid"
OUT="$VAR/run_sim.out"
# machine-local overrides (e.g. AGENTGW_PUBLIC_HOST=<public ip>), not committed
[[ -f "$ROOT/.env.local" ]] && set -a && . "$ROOT/.env.local" && set +a
export AGENTGW_PUBLIC_HOST="${AGENTGW_PUBLIC_HOST:-$(hostname -I 2>/dev/null | awk '{print $1}')}"  # address shown in the printed URLs
export AGENTGW_CONSOLE_PORT="${AGENTGW_CONSOLE_PORT:-8010}"
export AGENTGW_SIM_PORT="${AGENTGW_SIM_PORT:-8007}"
MODE=--public
[[ "${1:-}" == "--local" ]] && MODE=""

mkdir -p "$VAR"
if [[ -f "$PID_FILE" ]] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
  echo "AgentGW is already running (pid $(cat "$PID_FILE")). Use ./stop.sh first."
  exit 1
fi
if [[ ! -x "$ROOT/.venv/bin/python" ]]; then
  echo "error: $ROOT/.venv is missing — see README.md (빠른 시작)" >&2
  exit 1
fi

cd "$SIM"
# own session/process group, so stop.sh can end every child with one signal
setsid ./run_sim.sh $MODE >"$OUT" 2>&1 </dev/null &
echo $! >"$PID_FILE"

for _ in $(seq 1 150); do
  if grep -q "Press Ctrl-C" "$OUT" 2>/dev/null; then
    sed -n '/AgentGW live simulation is running/,/Press Ctrl-C/p' "$OUT" | grep -v "Press Ctrl-C"
    echo "  console login : personal token (keys/admin-tokens.yaml) or demo tokens in var/admin-tokens.txt"
    echo "Stop with: $ROOT/stop.sh"
    exit 0
  fi
  if ! kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
    echo "error: start failed:" >&2
    cat "$OUT" >&2
    rm -f "$PID_FILE"
    exit 1
  fi
  sleep 0.2
done
echo "error: timed out waiting for the stack (see $OUT and $VAR/*.log)" >&2
exit 1
