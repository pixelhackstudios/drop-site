use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

/// Two-independent-process `P1-17` regression using the same shared `receive_dir`:
/// - Process A holds an active OS kernel lock (`staging.lock`) on a live transfer directory, while
///   an unlocked abandoned sibling directory also exists in `.dropsite-staging/`.
/// - Independent child OS process B (`dropsite-cli listen --receive-dir <shared>`) runs startup
///   recovery: it MUST leave Process A's live transfer completely untouched while cleaning up the
///   unlocked abandoned directory.
/// - Once Process A drops its kernel lock (simulating process exit/crash), independent child OS
///   process C (`dropsite-cli listen --receive-dir <shared>`) cleans up the now-abandoned staging dir.
#[test]
fn test_p1_17_two_independent_processes_shared_receive_dir_preserves_live_staging() {
    let bin = env!("CARGO_BIN_EXE_dropsite-cli");
    let dir_b = tempfile::tempdir().unwrap();
    let shared_recv = tempfile::tempdir().unwrap();

    let init = Command::new(bin)
        .env("DROPSITE_PASSPHRASE", "p117-pass")
        .args([
            "init",
            "--data-dir",
            dir_b.path().to_str().unwrap(),
            "--label",
            "proc-b",
        ])
        .output()
        .unwrap();
    assert!(
        init.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    let staging = shared_recv.path().join(".dropsite-staging");
    let live_key = "11112222333344445555666677778888";
    let dead_key = "aaaabbbbccccddddeeeeffff00001111";
    let live_dir = staging.join(live_key);
    let dead_dir = staging.join(dead_key);
    std::fs::create_dir_all(&live_dir).unwrap();
    std::fs::create_dir_all(&dead_dir).unwrap();

    // Process A (current OS PID) holds exclusive kernel lock on `live_key/staging.lock`.
    let live_lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(live_dir.join("staging.lock"))
        .unwrap();
    live_lock.try_lock().unwrap();
    let live_bytes = b"process-a-live-in-progress-payload";
    std::fs::write(live_dir.join("payload.part"), live_bytes).unwrap();

    // Unlocked abandoned sibling staging directory (`dead_key`) without finalize.cbor.
    let mut dead_f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dead_dir.join("payload.part"))
        .unwrap();
    dead_f.write_all(b"abandoned-crashed-payload").unwrap();
    drop(dead_f);

    // Spawn independent child OS Process B sharing the exact same `receive_dir`.
    run_listener_startup_and_stop(bin, dir_b.path(), shared_recv.path());

    // Process B MUST NOT touch Process A's live transfer, and MUST clean up the abandoned dir!
    assert_eq!(
        std::fs::read(live_dir.join("payload.part")).unwrap(),
        live_bytes,
        "Process B corrupted or deleted Process A's live staging payload!"
    );
    assert!(
        !dead_dir.exists(),
        "Process B failed to clean up unlocked abandoned staging directory"
    );

    // Now release Process A's kernel lock (simulating crash/exit), then run Process C.
    drop(live_lock);
    run_listener_startup_and_stop(bin, dir_b.path(), shared_recv.path());
    assert!(
        !live_dir.exists(),
        "Process C failed to reclaim previously locked staging dir after Process A released lock"
    );
}

fn run_listener_startup_and_stop(
    bin: &str,
    data_dir: &std::path::Path,
    recv_dir: &std::path::Path,
) {
    let mut child = Command::new(bin)
        .env("DROPSITE_PASSPHRASE", "p117-pass")
        .args([
            "listen",
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--receive-dir",
            recv_dir.to_str().unwrap(),
            "--loopback",
            "--timeout-secs",
            "15",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut out = BufReader::new(child.stdout.take().unwrap());
    let mut saw_ticket = false;
    let mut line = String::new();
    for _ in 0..10 {
        line.clear();
        if out.read_line(&mut line).unwrap() == 0 {
            break;
        }
        if line.starts_with("TICKET=") {
            saw_ticket = true;
            break;
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    assert!(
        saw_ticket,
        "listener process did not finish startup recovery and emit TICKET="
    );
}
