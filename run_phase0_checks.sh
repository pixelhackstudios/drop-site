#!/usr/bin/env bash
# DropSite Phase 0 — One-command helper for user-side verification.
#
# Usage:
#   ./run_phase0_checks.sh          # Run full guided Phase 0 checklist
#   ./run_phase0_checks.sh bench    # Automated checks + 256 MiB streaming benchmarks
#   ./run_phase0_checks.sh egress   # Internet-available tcpdump zero-egress check
#   ./run_phase0_checks.sh gui      # Launch Iced 0.14 spike + measure idle CPU/RAM
#   ./run_phase0_checks.sh --help   # Show usage

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

SPIKE_A_BIN="spikes/target/release/spike-transport-streaming"
SPIKE_B_BIN="spikes/target/release/spike-desktop-iced"
REPORT_LOG="phase0_user_run.log"

usage() {
    cat <<'EOF'
DropSite Phase 0 User Verification Script

Usage:
  ./run_phase0_checks.sh          Run full guided checklist (bench -> egress -> gui)
  ./run_phase0_checks.sh bench    Run make check/test/lint + 256 MiB release benchmarks
  ./run_phase0_checks.sh egress   Run host tcpdump zero-egress check (uses sudo)
  ./run_phase0_checks.sh gui      Launch Iced 0.14 spike and measure idle CPU & RAM
  ./run_phase0_checks.sh --help   Show this help message

Output is also saved to phase0_user_run.log (gitignored) for easy review sharing.
EOF
}

ensure_release_bins() {
    if [[ ! -x "$SPIKE_A_BIN" || ! -x "$SPIKE_B_BIN" ]]; then
        echo "==> Building release spike binaries (first run only)..."
        cargo build --manifest-path spikes/Cargo.toml --release \
            -p spike-transport-streaming -p spike-desktop-iced
    fi
}

run_bench() {
    echo ""
    echo "=== [1/3] Governance, Tests, Lint & 256 MiB Benchmarks ==="
    make check
    make test
    make lint
    ensure_release_bins
    for mode in bao custom blobs; do
        echo "--- Benchmark: 256 MiB ($mode) ---"
        "$SPIKE_A_BIN" 256 "$mode"
    done
}

run_egress() {
    echo ""
    echo "=== [2/3] Host Internet-Available Zero-Egress Check (tcpdump) ==="
    ensure_release_bins
    if ! command -v tcpdump >/dev/null 2>&1; then
        echo "SKIP: tcpdump not installed."
        return 0
    fi

    local pcap_out
    pcap_out="$(mktemp /tmp/dropsite_egress.XXXXXX.txt)"
    # Filter excludes loopback, RFC1918 private LAN, link-local, ULA, and mDNS multicast.
    local filter='not (net 127.0.0.0/8 or net 10.0.0.0/8 or net 172.16.0.0/12 or net 192.168.0.0/16 or net fe80::/10 or net fc00::/7 or host 224.0.0.251 or host ff02::fb)'

    echo "Starting sudo tcpdump (monitoring for any non-LAN traffic during 64 MiB Spike A run)..."
    echo "(Note: pause other heavy browser/background traffic for the cleanest capture.)"
    sudo -v
    sudo tcpdump -i any -n -l "$filter" >"$pcap_out" 2>/dev/null &
    local tcpdump_pid=$!
    sleep 1

    "$SPIKE_A_BIN" 64 bao
    sleep 1

    sudo kill -INT "$tcpdump_pid" 2>/dev/null || true
    wait "$tcpdump_pid" 2>/dev/null || true

    local pkt_count
    pkt_count="$(wc -l <"$pcap_out")"
    echo "Captured non-LAN packets on host during run: $pkt_count"
    if [[ "$pkt_count" -gt 0 ]]; then
        echo "First 10 captured lines (verify none belong to spike-transport-streaming ports):"
        head -n 10 "$pcap_out"
    else
        echo "PASS: Zero non-LAN packets observed."
    fi
    rm -f "$pcap_out"
}

run_gui() {
    echo ""
    echo "=== [3/3] Interactive Iced 0.14 Evaluation Spike ==="
    ensure_release_bins
    cat <<'EOF'
Manual checklist while the window is open:
  1. Leave idle for ~5s (this script will print idle CPU % and RAM RSS automatically)
  2. Click "Simulate 256 MiB Transfer" and verify smooth progress bar / frame pacing
  3. Test text selection, copy/paste, and typing/IME inside the multi-line editor
  4. Click "Pick Files (rfd)" and drag-and-drop a file onto the window
  5. Check HiDPI / fractional scaling sharpness, then close the window to finish
EOF
    echo ""
    "$SPIKE_B_BIN" &
    local gui_pid=$!

    sleep 4
    if kill -0 "$gui_pid" 2>/dev/null; then
        echo "--- Idle Resource Sample (4s after launch) ---"
        ps -p "$gui_pid" -o pid,pcpu,pmem,rss,vsz,comm --no-headers | \
            awk '{printf "PID=%s  CPU=%s%%  MEM=%s%%  RSS=%.1f MiB  CMD=%s\n", $1, $2, $3, $4/1024, $6}'
    fi
    sleep 3
    if kill -0 "$gui_pid" 2>/dev/null; then
        echo "--- Idle Resource Sample (7s after launch) ---"
        ps -p "$gui_pid" -o pid,pcpu,pmem,rss,vsz,comm --no-headers | \
            awk '{printf "PID=%s  CPU=%s%%  MEM=%s%%  RSS=%.1f MiB  CMD=%s\n", $1, $2, $3, $4/1024, $6}'
    fi

    echo "Waiting for you to close the Iced spike window..."
    wait "$gui_pid" || true
    echo "Iced spike closed."
}

main() {
    local cmd="${1:-all}"
    case "$cmd" in
        -h|--help|help)
            usage
            exit 0
            ;;
        bench)
            run_bench 2>&1 | tee "$REPORT_LOG"
            ;;
        egress)
            run_egress 2>&1 | tee "$REPORT_LOG"
            ;;
        gui)
            run_gui 2>&1 | tee "$REPORT_LOG"
            ;;
        all)
            {
                echo "DropSite Phase 0 User Verification Run — $(date -Iseconds)"
                echo "Host: $(uname -a)"
                run_bench
            } 2>&1 | tee "$REPORT_LOG"

            read -r -p $'\nRun host tcpdump zero-egress check (requires sudo)? [Y/n] ' ans
            if [[ "${ans:-Y}" =~ ^[Yy]$ ]]; then
                run_egress 2>&1 | tee -a "$REPORT_LOG"
            fi

            read -r -p $'\nLaunch interactive Iced 0.14 evaluation window now? [Y/n] ' ans
            if [[ "${ans:-Y}" =~ ^[Yy]$ ]]; then
                run_gui 2>&1 | tee -a "$REPORT_LOG"
            fi
            ;;
        *)
            echo "Unknown option: $cmd" >&2
            usage >&2
            exit 2
            ;;
    esac

    echo ""
    echo "Saved run summary to: $ROOT_DIR/$REPORT_LOG"
}

main "$@"
