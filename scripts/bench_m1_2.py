#!/usr/bin/env python3
"""Reproducible M1.2 two-process release benchmark for dropsite-cli.

Generates temporary non-sparse payloads under target/bench_m1_2_tmp (cleaned on exit)
and reports JSON throughput, peak RSS (Linux /proc VmHWM), CPU time, cancellation phase
and payload-bytes-at-cancel, and concurrent 2x256 MiB receiver resource usage.
"""
import argparse
import hashlib
import json
import os
import queue
import shutil
import signal
import subprocess
import threading
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BIN = REPO_ROOT / "target" / "release" / "dropsite-cli"
WORK = REPO_ROOT / "target" / "bench_m1_2_tmp"
PASS = "m12-bench-pass"
STAGING_COORD_LOCK_NAME = ".staging.lock"
CLK_TCK = os.sysconf(os.sysconf_names["SC_CLK_TCK"]) if hasattr(os, "sysconf") else 100


def staging_leftovers(recv_dir: Path) -> list[Path]:
    """Return leftover staging entries, excluding the intentionally persistent `.staging.lock`."""
    staging_dir = recv_dir / ".dropsite-staging"
    if not staging_dir.exists():
        return []
    return [p for p in staging_dir.iterdir() if p.name != STAGING_COORD_LOCK_NAME]


def read_proc_metrics(pid: int) -> tuple[float, float]:
    hwm_kib, cpu_secs = 0, 0.0
    try:
        with open(f"/proc/{pid}/status", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("VmHWM:"):
                    hwm_kib = int(line.split()[1])
                    break
        with open(f"/proc/{pid}/stat", "r", encoding="utf-8") as f:
            after = f.read().rsplit(")", 1)[1].split()
        cpu_secs = (int(after[11]) + int(after[12])) / CLK_TCK
    except OSError:
        pass
    return hwm_kib / 1024.0, cpu_secs


def sample_until_done(pid: int, stop_ev: threading.Event, out: dict) -> None:
    peak_hwm, max_cpu = 0.0, 0.0
    while not stop_ev.is_set():
        hwm, cpu = read_proc_metrics(pid)
        peak_hwm, max_cpu = max(peak_hwm, hwm), max(max_cpu, cpu)
        time.sleep(0.02)
    hwm, cpu = read_proc_metrics(pid)
    out["peak_rss_mib"] = round(max(peak_hwm, hwm), 2)
    out["cpu_secs"] = round(max(max_cpu, cpu), 3)


def make_test_file(path: Path, size_mib: int) -> str:
    h, seed = hashlib.sha256(), os.urandom(1024 * 1024)
    with open(path, "wb") as f:
        for i in range(size_mib):
            block = i.to_bytes(4, "little") + seed[4:]
            f.write(block)
            h.update(block)
    return h.hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def start_reader(stream, q: queue.Queue) -> threading.Thread:
    def _run() -> None:
        for line in iter(stream.readline, ""):
            q.put((time.monotonic(), line.strip()))
        q.put((time.monotonic(), None))

    t = threading.Thread(target=_run, daemon=True)
    t.start()
    return t


def wait_prefix(q: queue.Queue, prefix: str, timeout: float = 120.0) -> tuple[float, str]:
    deadline = time.monotonic() + timeout
    while True:
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise TimeoutError(f"Timed out waiting for prefix {prefix!r}")
        ts, line = q.get(timeout=rem)
        if line is None:
            raise RuntimeError(f"Unexpected EOF waiting for {prefix!r}")
        if line.startswith(prefix):
            return ts, line


def start_receiver(binary: Path, env: dict, dir_b: Path, recv_dir: Path):
    args = [
        str(binary), "listen", "--data-dir", str(dir_b), "--receive-dir", str(recv_dir),
        "--auto-accept", "--test-auto-accept-transfers", "--loopback", "--timeout-secs", "600",
    ]
    proc = subprocess.Popen(
        args, env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1
    )
    q: queue.Queue = queue.Queue()
    start_reader(proc.stdout, q)
    wait_prefix(q, "DEVICE_ID=")
    _, tline = wait_prefix(q, "TICKET=")
    return proc, q, tline.split("TICKET=", 1)[1]


def spawn_sender(binary: Path, env: dict, dir_a: Path, ticket: str, fpath: Path, stderr=subprocess.DEVNULL):
    args = [
        str(binary), "send", "--data-dir", str(dir_a), "--ticket", ticket,
        "--file", str(fpath), "--loopback", "--timeout-secs", "600",
    ]
    return subprocess.Popen(args, env=env, stdout=subprocess.PIPE, stderr=stderr, text=True, bufsize=1)


def run_single_size(binary: Path, env: dict, dir_a: Path, dir_b: Path, src_dir: Path, size_mib: int) -> dict:
    recv_dir = WORK / f"recv_{size_mib}m"
    recv_dir.mkdir()
    fname = f"bench_{size_mib}m.bin"
    fpath = src_dir / fname
    expected_sha = make_test_file(fpath, size_mib)

    rproc, rq, ticket = start_receiver(binary, env, dir_b, recv_dir)
    r_stop, r_metrics = threading.Event(), {}
    r_th = threading.Thread(target=sample_until_done, args=(rproc.pid, r_stop, r_metrics), daemon=True)
    r_th.start()

    t_start = time.monotonic()
    sproc = spawn_sender(binary, env, dir_a, ticket, fpath)
    s_stop, s_metrics = threading.Event(), {}
    s_th = threading.Thread(target=sample_until_done, args=(sproc.pid, s_stop, s_metrics), daemon=True)
    s_th.start()

    t_offer, _ = wait_prefix(rq, "TRANSFER_OFFER ", timeout=30.0)
    wait_prefix(rq, "TRANSFER_COMPLETED ", timeout=600.0)
    s_out, _ = sproc.communicate(timeout=60)
    t_send_done = time.monotonic()
    for ev, th in [(s_stop, s_th), (r_stop, r_th)]:
        ev.set()
        th.join()
    rproc.terminate()
    rproc.wait(timeout=5)

    assert sproc.returncode == 0, f"send failed for {size_mib} MiB: {s_out}"
    dst_file = recv_dir / fname
    assert dst_file.stat().st_size == size_mib * 1024 * 1024
    assert sha256_file(dst_file) == expected_sha
    leftovers = staging_leftovers(recv_dir)
    assert len(leftovers) == 0, f"unexpected staging leftovers: {[p.name for p in leftovers]}"
    e2e = t_send_done - t_start
    dst_file.unlink()
    if size_mib >= 1024:
        fpath.unlink()
    return {
        "size_mib": size_mib, "offer_latency_ms": round((t_offer - t_start) * 1000.0, 1),
        "e2e_secs": round(e2e, 3), "throughput_mib_s": round(size_mib / e2e, 1),
        "sender_peak_rss_mib": s_metrics["peak_rss_mib"], "receiver_peak_rss_mib": r_metrics["peak_rss_mib"],
        "sender_cpu_secs": s_metrics["cpu_secs"], "receiver_cpu_secs": r_metrics["cpu_secs"],
        "staging_leftovers": len(leftovers), "sha256_verified": True,
    }


def run_cancel_case(binary: Path, env: dict, dir_a: Path, dir_b: Path, src_dir: Path) -> dict:
    fpath = src_dir / "bench_512m.bin"
    if not fpath.exists():
        make_test_file(fpath, 512)
    recv_cancel = WORK / "recv_cancel"
    recv_cancel.mkdir()
    rproc, rq, ticket = start_receiver(binary, env, dir_b, recv_cancel)
    sproc = spawn_sender(binary, env, dir_a, ticket, fpath, stderr=subprocess.PIPE)
    sq_err: queue.Queue = queue.Queue()
    start_reader(sproc.stderr, sq_err)
    wait_prefix(rq, "TRANSFER_OFFER ", timeout=30.0)

    observed_phase, observed_bytes, deadline = "Unknown", 0, time.monotonic() + 30.0
    while time.monotonic() < deadline:
        _, line = sq_err.get(timeout=max(0.1, deadline - time.monotonic()))
        if line is None:
            break
        if line.startswith("TRANSFER_PHASE="):
            observed_phase = line.split("=", 1)[1]
        elif line.startswith("TRANSFER_PROGRESS bytes="):
            observed_bytes = int(line.split("bytes=", 1)[1].split("/", 1)[0])
            if observed_phase == "Streaming" and observed_bytes > 0:
                break

    t_sig = time.monotonic()
    sproc.send_signal(signal.SIGINT)
    sproc.wait(timeout=30)
    t_s_exit = time.monotonic()
    t_r_term, term_line = wait_prefix(rq, "TRANSFER_", timeout=30.0)
    rproc.terminate()
    rproc.wait(timeout=5)
    leftover_files = [p.name for p in recv_cancel.iterdir() if p.name != ".dropsite-staging"]
    staging_left = staging_leftovers(recv_cancel)
    return {
        "observed_phase_at_cancel": observed_phase, "observed_bytes_at_cancel": observed_bytes,
        "sender_exit_code": sproc.returncode, "sender_cancel_ms": round((t_s_exit - t_sig) * 1000.0, 1),
        "receiver_cancel_ms": round((t_r_term - t_sig) * 1000.0, 1), "receiver_terminal": term_line,
        "finalized_files_left": len(leftover_files), "staging_leftovers": len(staging_left),
    }


def run_concurrent_case(binary: Path, env: dict, dir_a: Path, dir_b: Path, src_dir: Path) -> dict:
    fpath = src_dir / "bench_256m.bin"
    sha_256 = sha256_file(fpath) if fpath.exists() else make_test_file(fpath, 256)
    recv_conc = WORK / "recv_conc"
    recv_conc.mkdir()
    rproc, _, ticket = start_receiver(binary, env, dir_b, recv_conc)
    r_stop, r_metrics = threading.Event(), {}
    r_th = threading.Thread(target=sample_until_done, args=(rproc.pid, r_stop, r_metrics), daemon=True)
    r_th.start()
    t0 = time.monotonic()
    procs = [spawn_sender(binary, env, dir_a, ticket, fpath, stderr=subprocess.PIPE) for _ in range(2)]
    s_stops, s_mets = [threading.Event(), threading.Event()], [{}, {}]
    s_ths = [threading.Thread(target=sample_until_done, args=(procs[i].pid, s_stops[i], s_mets[i]), daemon=True) for i in range(2)]
    for th in s_ths:
        th.start()
    for p in procs:
        out, err = p.communicate(timeout=180)
        assert p.returncode == 0, f"concurrent sender failed ({p.returncode}): {out}\n{err}"
    t1 = time.monotonic()
    for ev, th in list(zip(s_stops, s_ths)) + [(r_stop, r_th)]:
        ev.set()
        th.join()
    rproc.terminate()
    rproc.wait(timeout=5)
    files = sorted([p for p in recv_conc.iterdir() if p.is_file()])
    assert len(files) == 2 and all(sha256_file(f) == sha_256 for f in files)
    staging_left = staging_leftovers(recv_conc)
    assert len(staging_left) == 0, f"unexpected staging leftovers: {[p.name for p in staging_left]}"
    return {
        "total_mib": 512, "wall_secs": round(t1 - t0, 3),
        "aggregate_throughput_mib_s": round(512.0 / (t1 - t0), 1),
        "sender_peak_rss_mib": [m["peak_rss_mib"] for m in s_mets],
        "receiver_peak_rss_mib": r_metrics["peak_rss_mib"], "receiver_cpu_secs": r_metrics["cpu_secs"],
        "files_created": [f.name for f in files], "staging_leftovers": len(staging_left),
    }


def run_benchmark(binary: Path, sizes_mib: list[int]) -> dict:
    if WORK.exists():
        shutil.rmtree(WORK)
    WORK.mkdir(parents=True)
    dir_a, dir_b, src_dir = WORK / "sender_data", WORK / "recv_data", WORK / "src"
    src_dir.mkdir()
    env = os.environ.copy()
    env["DROPSITE_PASSPHRASE"] = PASS
    for d, label in [(dir_a, "bench-sender"), (dir_b, "bench-receiver")]:
        subprocess.run([str(binary), "init", "--data-dir", str(d), "--label", label], env=env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    pair_recv = WORK / "recv_pair"
    pair_recv.mkdir()
    rproc, rq, ticket = start_receiver(binary, env, dir_b, pair_recv)
    subprocess.run([str(binary), "pair", "--data-dir", str(dir_a), "--ticket", ticket, "--auto-accept", "--loopback"], env=env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    wait_prefix(rq, "PAIRED=")
    rproc.terminate()
    rproc.wait(timeout=5)

    results = {"sizes": [], "midstream_cancel": None, "concurrent_2x256": None}
    for sz in sizes_mib:
        row = run_single_size(binary, env, dir_a, dir_b, src_dir, sz)
        results["sizes"].append(row)
        print(f"[BENCH] {sz} MiB: {json.dumps(row)}", flush=True)
    results["midstream_cancel"] = run_cancel_case(binary, env, dir_a, dir_b, src_dir)
    print(f"[CANCEL] {json.dumps(results['midstream_cancel'])}", flush=True)
    results["concurrent_2x256"] = run_concurrent_case(binary, env, dir_a, dir_b, src_dir)
    print(f"[CONCURRENT] {json.dumps(results['concurrent_2x256'])}", flush=True)
    return results


def main() -> None:
    parser = argparse.ArgumentParser(description="DropSite M1.2 two-process release benchmark")
    parser.add_argument("--bin", type=Path, default=DEFAULT_BIN)
    parser.add_argument("--sizes", type=int, nargs="+", default=[256, 512, 4096])
    args = parser.parse_args()
    try:
        print(json.dumps(run_benchmark(args.bin, args.sizes), indent=2))
    finally:
        if WORK.exists():
            shutil.rmtree(WORK, ignore_errors=True)


if __name__ == "__main__":
    main()
