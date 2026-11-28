#!/usr/bin/env python3
"""Reproducible M1.3 two-process release benchmark suite for dropsite-cli folder transfers."""
import argparse
import json
import os
import shutil
import subprocess
from pathlib import Path

from bench_m1_2 import start_receiver, wait_prefix
from bench_m1_3_cases import (
    run_cancel_case,
    run_concurrent_2x_folder_case,
    run_concurrent_file_and_folder_case,
    run_folder_case,
    write_pattern_file,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BIN = REPO_ROOT / "target" / "release" / "dropsite-cli"
WORK = REPO_ROOT / "target" / "bench_m1_3_tmp"
PASS = "m13-bench-pass"


def build_exact_1k_bytes(index: int) -> bytes:
    """Return an exact 1,024-byte deterministic payload for small-file benchmarks."""
    return (f"item-{index:06d}-" * 90).encode("ascii")[:1024]


def run_benchmark(
    binary: Path, small_count: int, large_mib: int, entries_100k: int, scaling_mibs: list[int]
) -> dict:
    if WORK.exists():
        shutil.rmtree(WORK)
    WORK.mkdir(parents=True)
    dir_a, dir_b, src = WORK / "sender_data", WORK / "recv_data", WORK / "src"
    src.mkdir()
    env = os.environ.copy()
    env["DROPSITE_PASSPHRASE"] = PASS
    for d, label in [(dir_a, "bench-sender"), (dir_b, "bench-receiver")]:
        subprocess.run(
            [str(binary), "init", "--data-dir", str(d), "--label", label],
            env=env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
    pair_recv = WORK / "recv_pair"
    pair_recv.mkdir()
    rproc, rq, ticket = start_receiver(binary, env, dir_b, pair_recv)
    subprocess.run(
        [str(binary), "pair", "--data-dir", str(dir_a), "--ticket", ticket, "--auto-accept", "--loopback"],
        env=env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    )
    wait_prefix(rq, "PAIRED=")
    rproc.terminate()
    rproc.wait(timeout=5)

    cases = []

    # 1. Empty folder with nested empty directories.
    empty_dir = src / "empty_folder"
    (empty_dir / "a/b/c").mkdir(parents=True)
    (empty_dir / "sibling_empty").mkdir()
    r_empty = run_folder_case(binary, env, dir_a, dir_b, WORK, "empty_folder", empty_dir)
    print(f"[BENCH] empty_folder: {json.dumps(r_empty)}", flush=True)
    cases.append(r_empty)

    # 2. Large media folder (default 512 MiB).
    large_dir = src / "media_folder"
    large_dir.mkdir()
    for i in range(2):
        write_pattern_file(large_dir / f"clip_{i}.bin", max(1, large_mib // 2) * 1024 * 1024, 17 + i)
    r_large = run_folder_case(binary, env, dir_a, dir_b, WORK, "large_media", large_dir)
    print(f"[BENCH] large_media: {json.dumps(r_large)}", flush=True)
    cases.append(r_large)

    # 3. Many small files: exact 1,024-byte (1 KiB) files across 50 directories.
    small_dir = src / "many_small"
    for g in range(50):
        (small_dir / f"g_{g:02d}").mkdir(parents=True)
    for i in range(small_count):
        (small_dir / f"g_{i % 50:02d}" / f"f_{i:05d}.dat").write_bytes(build_exact_1k_bytes(i))
    r_small = run_folder_case(binary, env, dir_a, dir_b, WORK, "many_small", small_dir)
    assert r_small["total_bytes"] == small_count * 1024, f"expected exact 1 KiB files, got {r_small['total_bytes']}"
    print(f"[BENCH] many_small: {json.dumps(r_small)}", flush=True)
    cases.append(r_small)
    shutil.rmtree(small_dir)

    # 4. Mixed project (2x64 MiB binary assets + 1,000x4 KiB text files + empty dirs).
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
    r_mixed = run_folder_case(binary, env, dir_a, dir_b, WORK, "mixed_project", mixed_dir)
    print(f"[BENCH] mixed_project: {json.dumps(r_mixed)}", flush=True)
    cases.append(r_mixed)

    # 5. Deep hierarchy (48 nested levels with files at multiple depths).
    deep_dir = src / "deep_hierarchy"
    cur = deep_dir
    for level in range(48):
        cur = cur / f"lv_{level:02d}"
        cur.mkdir(parents=True)
        if level % 6 == 0 or level == 47:
            (cur / f"marker_{level:02d}.bin").write_bytes(build_exact_1k_bytes(level))
    r_deep = run_folder_case(binary, env, dir_a, dir_b, WORK, "deep_hierarchy", deep_dir)
    print(f"[BENCH] deep_hierarchy: {json.dumps(r_deep)}", flush=True)
    cases.append(r_deep)
    shutil.rmtree(deep_dir)

    # 6. High-entry-count folder (default 100,000 total entries: 1,000 dirs + 99,000 files).
    big_entries_dir = src / "entries_100k"
    num_dirs = min(1000, max(1, entries_100k // 100))
    num_files = max(0, entries_100k - num_dirs)
    for d in range(num_dirs):
        (big_entries_dir / f"b_{d:04d}").mkdir(parents=True)
    payload_tiny = b"e" * 64
    for i in range(num_files):
        (big_entries_dir / f"b_{i % num_dirs:04d}" / f"n_{i:06d}.dat").write_bytes(payload_tiny)
    r_100k = run_folder_case(binary, env, dir_a, dir_b, WORK, "entries_100k", big_entries_dir)
    print(f"[BENCH] entries_100k: {json.dumps(r_100k)}", flush=True)
    cases.append(r_100k)
    shutil.rmtree(big_entries_dir)

    # 7. Payload-size scaling series (fixed 4-file folder at 64 MiB, 512 MiB, 2 GiB) for RSS proof.
    scaling_results = []
    for mib in scaling_mibs:
        sc_dir = src / f"scale_{mib}m"
        sc_dir.mkdir()
        per_file = max(1, (mib * 1024 * 1024) // 4)
        for i in range(4):
            write_pattern_file(sc_dir / f"part_{i}.bin", per_file, 33 + i)
        r_sc = run_folder_case(binary, env, dir_a, dir_b, WORK, f"payload_scale_{mib}mib", sc_dir)
        print(f"[SCALE] {mib}MiB: {json.dumps(r_sc)}", flush=True)
        scaling_results.append(r_sc)
        shutil.rmtree(sc_dir)

    # 8. Mid-stream cancellation.
    r_cancel = run_cancel_case(binary, env, dir_a, dir_b, WORK, large_dir)
    print(f"[CANCEL] {json.dumps(r_cancel)}", flush=True)

    # 9. Two concurrent mixed-project folder transfers.
    r_conc2 = run_concurrent_2x_folder_case(binary, env, dir_a, dir_b, WORK, mixed_dir)
    print(f"[CONCURRENT_2X_FOLDER] {json.dumps(r_conc2)}", flush=True)

    # 10. Concurrent single-file (256 MiB) + folder (mixed_project) into the same receiver.
    single_file = src / "concurrent_single_256m.bin"
    write_pattern_file(single_file, 256 * 1024 * 1024, 71)
    r_conc_mix = run_concurrent_file_and_folder_case(
        binary, env, dir_a, dir_b, WORK, single_file, mixed_dir
    )
    print(f"[CONCURRENT_FILE_AND_FOLDER] {json.dumps(r_conc_mix)}", flush=True)

    return {
        "cases": cases,
        "payload_scaling": scaling_results,
        "midstream_cancel": r_cancel,
        "concurrent_2x_mixed": r_conc2,
        "concurrent_file_and_folder": r_conc_mix,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="DropSite M1.3 two-process release folder benchmark")
    parser.add_argument("--bin", type=Path, default=DEFAULT_BIN)
    parser.add_argument("--small-count", type=int, default=10_000)
    parser.add_argument("--large-mib", type=int, default=512)
    parser.add_argument("--entries-100k", type=int, default=100_000)
    parser.add_argument("--scaling-mibs", type=str, default="64,512,2048")
    args = parser.parse_args()
    scaling = [int(x.strip()) for x in args.scaling_mibs.split(",") if x.strip()]
    try:
        res = run_benchmark(args.bin, args.small_count, args.large_mib, args.entries_100k, scaling)
        print(json.dumps(res, indent=2))
    finally:
        if WORK.exists():
            shutil.rmtree(WORK, ignore_errors=True)


if __name__ == "__main__":
    main()
