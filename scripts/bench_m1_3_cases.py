"""Workload builders and specialized runners for the M1.3 two-process release benchmark."""
import hashlib
import os
import queue
import shutil
import signal
import subprocess
import threading
import time
from pathlib import Path

from bench_m1_2 import (
    sample_until_done,
    staging_leftovers,
    start_reader,
    start_receiver,
    wait_prefix,
)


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


def file_sha256(path: Path) -> tuple[int, str]:
    h, total = hashlib.sha256(), 0
    with open(path, "rb") as f:
        while chunk := f.read(1024 * 1024):
            total += len(chunk)
            h.update(chunk)
    return total, h.hexdigest()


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
            fbytes, fhex = file_sha256(Path(cur) / fn)
            total_bytes += fbytes
            h.update(f"F:{rel}:{fhex}\n".encode("utf-8"))
    return dirs, files, total_bytes, h.hexdigest()


def spawn_folder_sender(binary: Path, env: dict, dir_a: Path, ticket: str, folder: Path, stderr=subprocess.DEVNULL):
    return subprocess.Popen(
        [str(binary), "send", "--data-dir", str(dir_a), "--ticket", ticket,
         "--folder", str(folder), "--loopback", "--timeout-secs", "900"],
        env=env, stdout=subprocess.PIPE, stderr=stderr, text=True, bufsize=1,
    )


def spawn_file_sender(binary: Path, env: dict, dir_a: Path, ticket: str, file_path: Path, stderr=subprocess.DEVNULL):
    return subprocess.Popen(
        [str(binary), "send", "--data-dir", str(dir_a), "--ticket", ticket,
         "--file", str(file_path), "--loopback", "--timeout-secs", "900"],
        env=env, stdout=subprocess.PIPE, stderr=stderr, text=True, bufsize=1,
    )


def run_folder_case(
    binary: Path, env: dict, dir_a: Path, dir_b: Path, work: Path, label: str, folder: Path
) -> dict:
    exp_dirs, exp_files, exp_bytes, exp_sha = tree_digest(folder)
    recv_dir = work / f"recv_{label}"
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

    t_offer, _ = wait_prefix(rq, "TRANSFER_OFFER ", timeout=300.0)
    wait_prefix(rq, "TRANSFER_COMPLETED ", timeout=900.0)
    s_out, _ = sproc.communicate(timeout=120)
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
    return {
        "case": label, "files": exp_files, "dirs": exp_dirs, "total_bytes": exp_bytes,
        "total_mib": round(exp_bytes / (1024 * 1024), 2),
        "offer_latency_ms": round((t_offer - t_start) * 1000.0, 1), "e2e_secs": round(e2e, 3),
        "throughput_mib_s": round((exp_bytes / (1024 * 1024)) / e2e, 1) if exp_bytes else 0.0,
        "files_per_sec": round(exp_files / e2e, 1) if exp_files else 0.0,
        "sender_peak_rss_mib": s_met["peak_rss_mib"], "receiver_peak_rss_mib": r_met["peak_rss_mib"],
        "sender_cpu_secs": s_met["cpu_secs"], "receiver_cpu_secs": r_met["cpu_secs"],
        "staging_leftovers": len(leftovers), "tree_sha256_verified": True,
    }


def run_cancel_case(binary: Path, env: dict, dir_a: Path, dir_b: Path, work: Path, folder: Path) -> dict:
    recv_cancel = work / "recv_cancel"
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


def run_concurrent_2x_folder_case(binary: Path, env: dict, dir_a: Path, dir_b: Path, work: Path, folder: Path) -> dict:
    exp = tree_digest(folder)
    recv_conc = work / "recv_conc_2x"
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


def run_concurrent_file_and_folder_case(
    binary: Path, env: dict, dir_a: Path, dir_b: Path, work: Path, single_file: Path, folder: Path
) -> dict:
    exp_file_bytes, exp_file_sha = file_sha256(single_file)
    exp_tree = tree_digest(folder)
    recv_mix = work / "recv_conc_file_folder"
    recv_mix.mkdir()
    rproc, _, ticket = start_receiver(binary, env, dir_b, recv_mix)
    r_stop, r_met = threading.Event(), {}
    r_th = threading.Thread(target=sample_until_done, args=(rproc.pid, r_stop, r_met), daemon=True)
    r_th.start()
    t0 = time.monotonic()
    p_file = spawn_file_sender(binary, env, dir_a, ticket, single_file, stderr=subprocess.PIPE)
    p_folder = spawn_folder_sender(binary, env, dir_a, ticket, folder, stderr=subprocess.PIPE)
    stops, mets = [threading.Event(), threading.Event()], [{}, {}]
    ths = [
        threading.Thread(target=sample_until_done, args=(p_file.pid, stops[0], mets[0]), daemon=True),
        threading.Thread(target=sample_until_done, args=(p_folder.pid, stops[1], mets[1]), daemon=True),
    ]
    for th in ths:
        th.start()
    for lbl, p in [("file", p_file), ("folder", p_folder)]:
        out, err = p.communicate(timeout=240)
        assert p.returncode == 0, f"concurrent {lbl} sender failed ({p.returncode}): {out}\n{err}"
    t1 = time.monotonic()
    for ev, th in list(zip(stops, ths)) + [(r_stop, r_th)]:
        ev.set()
        th.join()
    rproc.terminate()
    rproc.wait(timeout=5)
    assert file_sha256(recv_mix / single_file.name) == (exp_file_bytes, exp_file_sha)
    assert tree_digest(recv_mix / folder.name) == exp_tree
    staging_left = staging_leftovers(recv_mix)
    assert len(staging_left) == 0, f"file+folder staging leftovers: {[p.name for p in staging_left]}"
    total_mib = round((exp_file_bytes + exp_tree[2]) / (1024 * 1024), 2)
    shutil.rmtree(recv_mix)
    return {
        "total_mib": total_mib, "wall_secs": round(t1 - t0, 3),
        "aggregate_throughput_mib_s": round(total_mib / (t1 - t0), 1),
        "file_sender_peak_rss_mib": mets[0]["peak_rss_mib"],
        "folder_sender_peak_rss_mib": mets[1]["peak_rss_mib"],
        "receiver_peak_rss_mib": r_met["peak_rss_mib"], "receiver_cpu_secs": r_met["cpu_secs"],
        "staging_leftovers": len(staging_left),
    }
