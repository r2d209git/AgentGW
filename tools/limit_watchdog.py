"""Usage-limit watchdog for herdr-managed Claude agents (dev tooling, no Claude tokens used).

Claude Code normally auto-continues after a usage limit resets. This is a fallback for when it
does not (auto-continue cancelled, weekly limit, older client): it polls each named agent's screen,
detects a usage-limit message, waits until the reset time (+ grace), and if the agent is still idle
with the limit message as its latest output, sends a one-time "resume" prompt via herdr.

Usage:  .venv/bin/python tools/limit_watchdog.py lead rustcore gateway ops secreview
Stop:   touch var/limit_watchdog.stop   (or kill the PID in var/limit_watchdog.pid)
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

POLL_S = 120
GRACE = timedelta(minutes=10)
FALLBACK_WAIT = timedelta(hours=5)
TAIL_LINES = 12  # limit message must be within the last N non-empty screen lines
MAX_RUNTIME = timedelta(days=3)

LIMIT_RE = re.compile(
    r"(hit your (?:[\w-]+ )?limit|usage limit reached|limit will reset)", re.IGNORECASE
)
RESET_RE = re.compile(
    r"(?:resets?|reset at|automatically at)\s+(?:at\s+)?"
    r"(?:(?P<mon>[A-Za-z]{3})[a-z]*\s+(?P<day>\d{1,2}),?\s+(?:at\s+)?)?"
    r"(?P<hour>\d{1,2})(?::(?P<minute>\d{2}))?\s*(?P<ampm>am|pm)?",
    re.IGNORECASE,
)
MONTHS = {
    m: i
    for i, m in enumerate(
        ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"], 1
    )
}
NOISE_RE = re.compile(r"(Context █|auto mode|^\s*[─━]+\s*$|^❯\s*$|\[Opus|\[Sonnet|\[Fable)")

RESUME_MSG = (
    "사용량 한도가 해제되었습니다. 한도 때문에 중단된 작업을 이어서 진행하세요. "
    "이미 끝난 작업은 반복하지 말고, 완료되면 원래 지시대로 보고하세요."
)
LEAD_EXTRA = " 각 에이전트(herdr agent list) 상태와 워크로그 T20261208-01을 확인하고 진행 관리를 이어가세요."

ROOT = Path(__file__).resolve().parent.parent
VAR = ROOT / "var"


@dataclass(frozen=True)
class LimitEvent:
    agent: str
    reset_at: datetime
    key: str


def parse_reset(text: str, seen_at: datetime) -> datetime:
    """Reset time from a limit message; falls back to seen_at + 5h when unparsable."""
    match = None
    for match in RESET_RE.finditer(text):
        pass  # keep the last occurrence (most recent message)
    if match is None:
        return seen_at + FALLBACK_WAIT
    hour, minute, ampm = int(match["hour"]), int(match["minute"] or 0), match["ampm"]
    if ampm:
        if hour > 12:
            return seen_at + FALLBACK_WAIT
        hour = hour % 12 + (12 if ampm.lower() == "pm" else 0)
    if hour > 23 or minute > 59:
        return seen_at + FALLBACK_WAIT
    month = MONTHS.get((match["mon"] or "").lower())
    if month and match["day"]:  # weekly limit: "resets Dec 10, 11am"
        try:
            candidate = seen_at.replace(month=month, day=int(match["day"]), hour=hour,
                                        minute=minute, second=0, microsecond=0)
        except ValueError:
            return seen_at + FALLBACK_WAIT
        if candidate < seen_at - timedelta(days=180):
            candidate = candidate.replace(year=candidate.year + 1)
        return candidate
    candidate = seen_at.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if candidate < seen_at - timedelta(hours=1):
        candidate += timedelta(days=1)
    return candidate


def find_limit(screen: str) -> str | None:
    """Return the tail text if a usage-limit message is among the latest screen lines."""
    lines = [ln for ln in screen.splitlines() if ln.strip() and not NOISE_RE.search(ln)]
    tail = "\n".join(lines[-TAIL_LINES:])
    return tail if LIMIT_RE.search(tail) else None


def herdr(*args: str) -> dict:
    out = subprocess.run(["herdr", *args], capture_output=True, text=True, timeout=60)
    try:
        return json.loads(out.stdout or "{}")
    except json.JSONDecodeError:
        return {"text": out.stdout}


def agent_status(name: str) -> str:
    return herdr("agent", "get", name).get("result", {}).get("agent", {}).get("agent_status", "gone")


def agent_screen(name: str) -> str:
    data = herdr("agent", "read", name, "--source", "visible")
    result = data.get("result", {})
    for key in ("read", "output"):
        if isinstance(result.get(key), dict) and "text" in result[key]:
            return result[key]["text"]
    return result.get("text") or data.get("text", "")


def log(msg: str) -> None:
    line = f"{datetime.now():%Y-%m-%d %H:%M:%S} {msg}"
    print(line, flush=True)
    with (VAR / "limit_watchdog.log").open("a", encoding="utf-8") as fh:
        fh.write(line + "\n")


def check_agent(name: str, pending: dict[str, LimitEvent], prompted: set[str]) -> None:
    status = agent_status(name)
    if status in ("working", "gone"):
        pending.pop(name, None)
        return
    tail = find_limit(agent_screen(name))
    if tail is None:
        pending.pop(name, None)
        return
    now = datetime.now()
    event = pending.get(name)
    if event is None:
        reset_at = parse_reset(tail, now)
        event = LimitEvent(name, reset_at, f"{name}@{reset_at:%Y%m%d%H%M}")
        pending[name] = event
        log(f"{name}: limit detected, reset at {reset_at:%m-%d %H:%M} (status={status})")
    if now < event.reset_at + GRACE or event.key in prompted:
        return
    if status == "blocked":
        log(f"{name}: blocked UI after reset; leaving for a human")
        return
    msg = RESUME_MSG + (LEAD_EXTRA if name == "lead" else "")
    herdr("agent", "prompt", name, msg)
    prompted.add(event.key)
    log(f"{name}: resume prompt sent ({event.key})")


def main(names: list[str]) -> int:
    if not names:
        print(__doc__)
        return 2
    VAR.mkdir(exist_ok=True)
    (VAR / "limit_watchdog.pid").write_text(str(os.getpid()))
    stop_file, started = VAR / "limit_watchdog.stop", datetime.now()
    pending: dict[str, LimitEvent] = {}
    prompted: set[str] = set()
    log(f"watchdog started for {', '.join(names)}")
    while not stop_file.exists() and datetime.now() - started < MAX_RUNTIME:
        for name in names:
            try:
                check_agent(name, pending, prompted)
            except Exception as exc:  # keep watching other agents; record the failure
                log(f"{name}: check failed: {exc!r}")
        time.sleep(POLL_S)
    log("watchdog stopped")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
