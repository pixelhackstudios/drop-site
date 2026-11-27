#!/usr/bin/env python3
"""Run a command and append the result to a JSONL ledger.

The ledger is the fact. Callers may judge a recorded result. They may not
invent an exit code, a duration, or an output line that is not in the ledger.

The process exit code is the command's exit code. Timeout exits 124.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path


def _tail(text: str, max_lines: int = 80, max_chars: int = 8000) -> str:
    if not text:
        return ""
    lines = text.splitlines()
    clipped = "\n".join(lines[-max_lines:])
    if len(clipped) > max_chars:
        clipped = clipped[-max_chars:]
    return clipped


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Record a command result.")
    parser.add_argument("--ledger", required=True, help="JSONL file to append to")
    parser.add_argument("--label", required=True, help="Short name for this run, such as baseline or after")
    parser.add_argument("--cwd", default=None, help="Working directory for the command")
    parser.add_argument("--timeout", type=float, default=300, help="Seconds before the command is killed")
    parser.add_argument("command", nargs=argparse.REMAINDER, help="Command argv, after --")
    args = parser.parse_args(argv)

    command = args.command
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        parser.error("pass the command after --")

    cwd = os.path.abspath(args.cwd or os.getcwd())
    started = time.monotonic()
    timed_out = False
    try:
        completed = subprocess.run(
            command,
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=args.timeout,
            check=False,
        )
        exit_code: int | None = completed.returncode
        stdout = completed.stdout or ""
        stderr = completed.stderr or ""
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        exit_code = None
        stdout = exc.stdout or ""
        stderr = (exc.stderr or "") + "\nTIMEOUT"
        if isinstance(stdout, bytes):
            stdout = stdout.decode("utf-8", "replace")
        if isinstance(stderr, bytes):
            stderr = stderr.decode("utf-8", "replace")

    record = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "label": args.label,
        "cwd": cwd,
        "argv": command,
        "exit_code": 124 if timed_out else exit_code,
        "timed_out": timed_out,
        "duration_ms": int((time.monotonic() - started) * 1000),
        "stdout_tail": _tail(stdout),
        "stderr_tail": _tail(stderr),
    }

    ledger = Path(args.ledger)
    if not ledger.is_absolute():
        ledger = Path(cwd) / ledger
    ledger.parent.mkdir(parents=True, exist_ok=True)
    with ledger.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, ensure_ascii=False) + "\n")

    json.dump(record, sys.stdout, ensure_ascii=False, indent=2)
    sys.stdout.write("\n")
    return 124 if timed_out else int(exit_code or 0)


if __name__ == "__main__":
    sys.exit(main())
