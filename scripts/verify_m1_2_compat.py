#!/usr/bin/env python3
"""Bidirectional compatibility verification between actual M1.2 (23cab507) and current M1.3 CLI."""

from __future__ import annotations

import hashlib
import json
import os
import selectors
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
M1_2_COMMIT = "23cab5077c2925e40f0b2b711e9009084dad8b01"


def run_cmd(argv: list[str], cwd: Path, env: dict[str, str], timeout: int = 120) -> str:
    proc = subprocess.run(
        argv,
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"command failed ({proc.returncode}): {' '.join(argv)}\n"
            f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        )
    return proc.stdout


def build_m1_2_cli(work_dir: Path) -> Path:
    src_dir = work_dir / "m1_2_src"
    src_dir.mkdir(parents=True, exist_ok=True)
    archive = subprocess.run(
        ["git", "archive", M1_2_COMMIT],
        cwd=ROOT,
        capture_output=True,
        check=True,
    )
    subprocess.run(
        ["tar", "-x", "-C", str(src_dir)],
        input=archive.stdout,
        check=True,
    )
    target_dir = work_dir / "m1_2_target"
    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = str(target_dir)
    run_cmd(
        ["cargo", "build", "--locked", "--offline", "-p", "dropsite-cli"],
        cwd=src_dir,
        env=env,
        timeout=300,
    )
    exe = target_dir / "debug" / ("dropsite-cli.exe" if os.name == "nt" else "dropsite-cli")
    if not exe.is_file():
        raise RuntimeError(f"M1.2 binary missing at {exe}")
    return exe


def build_current_cli() -> Path:
    run_cmd(
        ["cargo", "build", "--locked", "--offline", "-p", "dropsite-cli"],
        cwd=ROOT,
        env=os.environ.copy(),
        timeout=300,
    )
    exe = ROOT / "target" / "debug" / ("dropsite-cli.exe" if os.name == "nt" else "dropsite-cli")
    if not exe.is_file():
        raise RuntimeError(f"current binary missing at {exe}")
    return exe


def start_listener(
    cli: Path, data_dir: Path, recv_dir: Path, env: dict[str, str]
) -> tuple[subprocess.Popen[bytes], str]:
    proc = subprocess.Popen(
        [
            str(cli),
            "listen",
            "--data-dir",
            str(data_dir),
            "--receive-dir",
            str(recv_dir),
            "--loopback",
            "--auto-accept",
            "--test-auto-accept-transfers",
            "--timeout-secs",
            "60",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    assert proc.stdout is not None
    fd = proc.stdout.fileno()
    if hasattr(os, "set_blocking"):
        os.set_blocking(fd, False)
    ticket = None
    buf = b""
    deadline = time.monotonic() + 20.0
    sel = selectors.DefaultSelector()
    sel.register(fd, selectors.EVENT_READ)
    try:
        while time.monotonic() < deadline and ticket is None:
            remaining = max(0.05, deadline - time.monotonic())
            events = sel.select(timeout=remaining)
            if not events:
                if proc.poll() is not None:
                    break
                continue
            try:
                chunk = os.read(fd, 4096)
            except BlockingIOError:
                continue
            if not chunk:
                break
            buf += chunk
            while b"\n" in buf:
                raw_line, buf = buf.split(b"\n", 1)
                line = raw_line.decode("utf-8", errors="replace").strip()
                if line.startswith("TICKET="):
                    ticket = line.split("=", 1)[1]
                    break
    finally:
        sel.close()
    if not ticket:
        proc.terminate()
        try:
            _, stderr_b = proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            _, stderr_b = proc.communicate()
        stderr = stderr_b.decode("utf-8", errors="replace") if stderr_b else ""
        raise RuntimeError(f"listener {cli} failed to emit TICKET within 20s\nstderr:\n{stderr}")
    return proc, ticket


def run_direction(
    label: str,
    listener_cli: Path,
    client_cli: Path,
    work_dir: Path,
) -> dict[str, object]:
    env = os.environ.copy()
    env["DROPSITE_PASSPHRASE"] = "compat-test-passphrase-2026"
    d_srv = work_dir / f"{label}_srv_data"
    d_cli = work_dir / f"{label}_cli_data"
    recv_dir = work_dir / f"{label}_recv"
    recv_dir.mkdir(parents=True, exist_ok=True)

    run_cmd([str(listener_cli), "init", "--data-dir", str(d_srv), "--label", f"{label}-srv"], work_dir, env)
    run_cmd([str(client_cli), "init", "--data-dir", str(d_cli), "--label", f"{label}-cli"], work_dir, env)

    payload = work_dir / f"{label}_sample.bin"
    raw = (f"DropSite-{label}-compat-check-" * 4096).encode("utf-8")
    payload.write_bytes(raw)
    expected_sha = hashlib.sha256(raw).hexdigest()

    listener, ticket = start_listener(listener_cli, d_srv, recv_dir, env)
    try:
        pair_out = run_cmd(
            [str(client_cli), "pair", "--data-dir", str(d_cli), "--ticket", ticket, "--loopback", "--auto-accept"],
            work_dir,
            env,
        )
        if "PAIRED=" not in pair_out:
            raise RuntimeError(f"{label}: pair did not emit PAIRED=: {pair_out}")

        ping_out = run_cmd(
            [str(client_cli), "ping", "--data-dir", str(d_cli), "--ticket", ticket, "--loopback"],
            work_dir,
            env,
        )
        if "PING_OK=" not in ping_out:
            raise RuntimeError(f"{label}: ping did not emit PING_OK=: {ping_out}")

        send_out = run_cmd(
            [str(client_cli), "send", "--data-dir", str(d_cli), "--ticket", ticket, "--file", str(payload), "--loopback"],
            work_dir,
            env,
        )
        if "TRANSFER_COMPLETED=" not in send_out:
            raise RuntimeError(f"{label}: send did not complete: {send_out}")
    finally:
        listener.terminate()
        try:
            listener.wait(timeout=5)
        except subprocess.TimeoutExpired:
            listener.kill()

    received = recv_dir / payload.name
    if not received.is_file():
        raise RuntimeError(f"{label}: received file missing at {received}")
    actual_sha = hashlib.sha256(received.read_bytes()).hexdigest()
    if actual_sha != expected_sha:
        raise RuntimeError(f"{label}: received file SHA-256 mismatch ({actual_sha} != {expected_sha})")

    return {
        "direction": label,
        "paired": True,
        "ping_ok": True,
        "single_file_bytes": len(raw),
        "sha256_match": True,
    }


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="dropsite-m1-2-compat-") as tmp:
        work_dir = Path(tmp)
        m1_2_cli = build_m1_2_cli(work_dir)
        m1_3_cli = build_current_cli()

        dir_a = run_direction("m1_3_to_m1_2", m1_2_cli, m1_3_cli, work_dir)
        dir_b = run_direction("m1_2_to_m1_3", m1_3_cli, m1_2_cli, work_dir)

        print(json.dumps({"status": "ok", "m1_2_commit": M1_2_COMMIT, "results": [dir_a, dir_b]}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
