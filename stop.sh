#!/usr/bin/env bash
# Stop the AgentGW stack started by ./start.sh (or run_sim.sh started by hand): gateway, console,
# simulator, mock service, key directories and mock AS. Safe to run when nothing is running.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VAR="$ROOT/examples/restaurant/var"
PID_FILE="$VAR/agentgw-stack.pid"
PORTS=(8000 8010 8007 9000 9100 9110 9200)

leaders() {  # run_sim.sh process(es): ours from the pid file, plus any started by hand
  [[ -f "$PID_FILE" ]] && cat "$PID_FILE"
  ps -eo pid=,args= | awk '$2 ~ /bash$/ && $3 ~ /run_sim\.sh$/ {print $1}'
}

group_alive() { kill -0 -- "-$1" 2>/dev/null || kill -0 "$1" 2>/dev/null; }

stopped_any=0
for pid in $(leaders | sort -u); do
  group_alive "$pid" || continue
  stopped_any=1
  echo "stopping AgentGW stack (pid $pid)..."
  kill -TERM -- "-$pid" 2>/dev/null || kill -TERM "$pid" 2>/dev/null
  for _ in $(seq 1 50); do group_alive "$pid" || break; sleep 0.2; done
  if group_alive "$pid"; then
    echo "  still running after 10s, forcing"
    kill -KILL -- "-$pid" 2>/dev/null || kill -KILL "$pid" 2>/dev/null
  fi
done
rm -f "$PID_FILE"

busy=()
for port in "${PORTS[@]}"; do
  if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then busy+=("$port"); fi
done
if ((${#busy[@]})); then
  echo "warning: ports still in use: ${busy[*]} (another program, or a stray process — check 'netstat -ltnp')"
  exit 1
fi
if ((stopped_any)); then echo "AgentGW stopped."; else echo "AgentGW was not running."; fi
