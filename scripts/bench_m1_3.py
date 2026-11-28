#!/usr/bin/env python3
"""Reproducible M1.3 two-process release benchmark for dropsite-cli folder transfers."""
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

from bench_m1_2 import (
    read_proc_metrics,
    sample_until_done,
    staging_leftovers,
    start_reader,
    start_receiver,
    wait_prefix,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BIN = REPO_ROOT / "target" / "release" / "dropsite-cli"
WORK = REPO_ROOT / "target" / "bench_m1_3_tmp"
PASS = "m13-bench-pass"


def write_pattern_file(path: Path, size_bytes: int, seed_byte: int) -> None:
    block = bytes([(seed_byte + i) & 0xFF for i in range(65536)])
    rem, idx = size_bytes, 0
    with open(path, "wb") as f:
        while rem > 0:
            take = min(rem, len(block))
            pfx = min(4, take)
            f.write(idx.to_bytes(4, "little")[:pfx] + block[pfx:take])
            rem -= take
            idx += 1


def tree_digest(root: Path) -> tuple[int, int, int, str]:
    h, dirs, files, total_bytes = hashlib.sha256(), 0, 0, 0
    for cur, dirnames, filenames in os.walk(root):
        dirnames.sort()
        filenames.sort()
        rel_cur = Path(cur).relative_to(root).as_posix()
        for d in dirnames:
            dirs += 1
            rel = d if rel_cur == "." else f"{rel_cur}/{d}"
            h.update(f"D:{rel}\n".encode("utf-8"))
        for fn in filenames:
            files += 1
            rel = fn if rel_cur == "." else f"{rel_cur}/{fn}"
            fh = hashlib.sha256()
            with open(Path(cur) / fn, "rb") as f:
                while chunk := f.read(1024 * 1024):
                    total_bytes += len(chunk)
                    fh.update(chunk)
            h.update(f"F:{rel}:{fh.hexdigest()}\n".encode("utf-8"))
    return dirs, files, total_bytes, h.hexdigest()


def spawn_folder_sender(binary: Path, env: dict, dir_a: Path, ticket: str, folder: Path, stderr=subprocess.DEVNULL):
    return subprocess.Popen(
        [str(binary), "send", "--data-dir", str(dir_a), "--ticket", ticket,
         "--folder", str(folder), "--loopback", "--timeout-secs", "600"],
        env=env, stdout=subprocess.PIPE, stderr=stderr, text=True, bufsize=1,
    )


def run_folder_case(binary: Path, env: dict, dir_a: Path, dir_b: Path, label: str, folder: Path) -> dict:
    exp_dirs, exp_files, exp_bytes, exp_sha = tree_digest(folder)
    recv_dir = WORK / f"recv_{label}"
    recv_dir.mkdir()
    rproc, rq, ticket = start_receiver(binary, env, dir_b, recv_dir)
    r_stop, r_met = threading.Event(), {}
    r_th = threading.Thread(target=sample_until_done, args=(rproc.pid, r_stop, r_met), daemon=True)
    r_th.start()

    t_start = time.monotonic()
    sproc = spawn_folder_sender(binary, env, dir_a, ticket, folder)
    s_stop, s_met = threading.Event(), {}
    s_th = threading.Thread(target=sample_until_done, args=(sproc.pid, s_stop, s_met), daemon=True)
    s_th.start()

    t_offer, _ = wait_prefix(rq, "TRANSFER_OFFER ", timeout=120.0)
    wait_prefix(rq, "TRANSFER_COMPLETED ", timeout=600.0)
    s_out, _ = sproc.communicate(timeout=60)
    t_done = time.monotonic()
    for ev, th in [(s_stop, s_th), (r_stop, r_th)]:
        ev.set()
        th.join()
    rproc.terminate()
    rproc.wait(timeout=5)

    assert sproc.returncode == 0, f"{label} send failed: {s_out}"
    assert tree_digest(recv_dir / folder.name) == (exp_dirs, exp_files, exp_bytes, exp_sha), f"{label} mismatch"
    leftovers = staging_leftovers(recv_dir)
    assert len(leftovers) == 0, f"{label} staging leftovers: {[p.name for p in leftovers]}"
    e2e = t_done - t_start
    shutil.rmtree(recv_dir)
    _ = read_proc_metrics  # keep explicit import check
    return {
        "case": label, "files": exp_files, "dirs": exp_dirs, "total_mib": round(exp_bytes / (1024 * 1024), 2),
        "offer_latency_ms": round((t_offer - t_start) * 1000.0, 1), "e2e_secs": round(e2e, 3),
        "throughput_mib_s": round((exp_bytes / (1024 * 1024)) / e2e, 1) if exp_bytes else 0.0,
        "files_per_sec": round(exp_files / e2e, 1) if exp_files else 0.0,
        "sender_peak_rss_mib": s_met["peak_rss_mib"], "receiver_peak_rss_mib": r_met["peak_rss_mib"],
        "sender_cpu_secs": s_met["cpu_secs"], "receiver_cpu_secs": r_met["cpu_secs"],
        "staging_leftovers": len(leftovers), "tree_sha256_verified": True,
    }


def run_cancel_case(binary: Path, env: dict, dir_a: Path, dir_b: Path, folder: Path) -> dict:
    recv_cancel = WORK / "recv_cancel"
    recv_cancel.mkdir()
    rproc, rq, ticket = start_receiver(binary, env, dir_b, recv_cancel)
    sproc = spawn_folder_sender(binary, env, dir_a, ticket, folder, stderr=subprocess.PIPE)
    sq_err: queue.Queue = queue.Queue()
    start_reader(sproc.stderr, sq_err)
    wait_prefix(rq, "TRANSFER_OFFER ", timeout=60.0)

    observed_phase, observed_bytes, deadline = "Unknown", 0, time.monotonic() + 60.0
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
    leftover_entries = [p.name for p in recv_cancel.iterdir() if p.name != ".dropsite-staging"]
    staging_left = staging_leftovers(recv_cancel)
    shutil.rmtree(recv_cancel)
    return {
        "observed_phase_at_cancel": observed_phase, "observed_bytes_at_cancel": observed_bytes,
        "sender_exit_code": sproc.returncode, "sender_cancel_ms": round((t_s_exit - t_sig) * 1000.0, 1),
        "receiver_cancel_ms": round((t_r_term - t_sig) * 1000.0, 1), "receiver_terminal": term_line,
        "finalized_dirs_left": len(leftover_entries), "staging_leftovers": len(staging_left),
    }


def run_concurrent_case(binary: Path, env: dict, dir_a: Path, dir_b: Path, folder: Path) -> dict:
    exp = tree_digest(folder)
    recv_conc = WORK / "recv_conc"
    recv_conc.mkdir()
    rproc, _, ticket = start_receiver(binary, env, dir_b, recv_conc)
    r_stop, r_met = threading.Event(), {}
    r_th = threading.Thread(target=sample_until_done, args=(rproc.pid, r_stop, r_met), daemon=True)
    r_th.start()
    t0 = time.monotonic()
    procs = [spawn_folder_sender(binary, env, dir_a, ticket, folder, stderr=subprocess.PIPE) for _ in range(2)]
    s_stops, s_mets = [threading.Event(), threading.Event()], [{}, {}]
    s_ths = [threading.Thread(target=sample_until_done, args=(procs[i].pid, s_stops[i], s_mets[i]), daemon=True) for i in range(2)]
    for th in s_ths:
        th.start()
    for p in procs:
        out, err = p.communicate(timeout=240)
        assert p.returncode == 0, f"concurrent sender failed ({p.returncode}): {out}\n{err}"
    t1 = time.monotonic()
    for ev, th in list(zip(s_stops, s_ths)) + [(r_stop, r_th)]:
        ev.set()
        th.join()
    rproc.terminate()
    rproc.wait(timeout=5)
    dirs = sorted([p for p in recv_conc.iterdir() if p.is_dir() and p.name != ".dropsite-staging"])
    assert len(dirs) == 2 and all(tree_digest(d) == exp for d in dirs)
    staging_left = staging_leftovers(recv_conc)
    assert len(staging_left) == 0, f"concurrent staging leftovers: {[p.name for p in staging_left]}"
    total_mib = round((2 * exp[2]) / (1024 * 1024), 2)
    shutil.rmtree(recv_conc)
    return {
        "total_mib": total_mib, "wall_secs": round(t1 - t0, 3),
        "aggregate_throughput_mib_s": round(total_mib / (t1 - t0), 1),
        "sender_peak_rss_mib": [m["peak_rss_mib"] for m in s_mets],
        "receiver_peak_rss_mib": r_met["peak_rss_mib"], "receiver_cpu_secs": r_met["cpu_secs"],
        "dirs_created": [d.name for d in dirs], "staging_leftovers": len(staging_left),
    }


def run_benchmark(binary: Path, small_count: int, large_mib: int) -> dict:
    if WORK.exists():
        shutil.rmtree(WORK)
    WORK.mkdir(parents=True)
    dir_a, dir_b, src = WORK / "sender_data", WORK / "recv_data", WORK / "src"
    src.mkdir()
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

    large_dir = src / "media_folder"
    large_dir.mkdir()
    for i in range(2):
        write_pattern_file(large_dir / f"clip_{i}.bin", max(1, large_mib // 2) * 1024 * 1024, 17 + i)
    r_large = run_folder_case(binary, env, dir_a, dir_b, "large_media", large_dir)
    print(f"[BENCH] large_media: {json.dumps(r_large)}", flush=True)

    small_dir = src / "many_small"
    for g in range(50):
        (small_dir / f"g_{g:02d}").mkdir(parents=True)
    for i in range(small_count):
        (small_dir / f"g_{i % 50:02d}" / f"f_{i:05d}.dat").write_bytes((f"item-{i:06d}-" * 80).encode("ascii")[:1024])
    r_small = run_folder_case(binary, env, dir_a, dir_b, "many_small", small_dir)
    print(f"[BENCH] many_small: {json.dumps(r_small)}", flush=True)
    shutil.rmtree(small_dir)

    mixed_dir = src / "mixed_project"
    (mixed_dir / "empty_a/empty_b").mkdir(parents=True)
    (mixed_dir / "assets").mkdir()
    for i in range(2):
        write_pattern_file(mixed_dir / "assets" / f"pak_{i}.bin", 64 * 1024 * 1024, 90 + i)
    for g in range(10):
        gd = mixed_dir / "src" / f"mod_{g:02d}"
        gd.mkdir(parents=True)
        for f in range(100):
            (gd / f"file_{f:03d}.txt").write_bytes(os.urandom(4096))
    r_mixed = run_folder_case(binary, env, dir_a, dir_b, "mixed_project", mixed_dir)
    print(f"[BENCH] mixed_project: {json.dumps(r_mixed)}", flush=True)

    r_cancel = run_cancel_case(binary, env, dir_a, dir_b, large_dir)
    print(f"[CANCEL] {json.dumps(r_cancel)}", flush=True)
    r_conc = run_concurrent_case(binary, env, dir_a, dir_b, mixed_dir)
    print(f"[CONCURRENT] {json.dumps(r_conc)}", flush=True)
    return {"cases": [r_large, r_small, r_mixed], "midstream_cancel": r_cancel, "concurrent_2x_mixed": r_conc}


def main() -> None:
    parser = argparse.ArgumentParser(description="DropSite M1.3 two-process release folder benchmark")
    parser.add_argument("--bin", type=Path, default=DEFAULT_BIN)
    parser.add_argument("--small-count", type=int, default=10_000)
    parser.add_argument("--large-mib", type=int, default=512)
    args = parser.parse_args()
    try:
        print(json.dumps(run_benchmark(args.bin, args.small_count, args.large_mib), indent=2))
    finally:
        if WORK.exists():
            shutil.rmtree(WORK, ignore_errors=True)


if __name__ == "__main__":
    main()
