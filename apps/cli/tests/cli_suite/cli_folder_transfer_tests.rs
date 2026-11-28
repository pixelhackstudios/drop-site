use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

#[test]
fn test_two_process_cli_folder_interactive_consent_collision_and_auto_accept() {
    let bin = env!("CARGO_BIN_EXE_dropsite-cli");
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let recv_dir = tempfile::tempdir().unwrap();
    let src_dir = tempfile::tempdir().unwrap();

    // 0. Reject mutually exclusive `--file` and `--folder`.
    let bad = Command::new(bin)
        .env("DROPSITE_PASSPHRASE", "m13-cli-pass")
        .args([
            "send",
            "--data-dir",
            dir_a.path().to_str().unwrap(),
            "--ticket",
            "ds1:invalid",
            "--file",
            "a",
            "--folder",
            "b",
        ])
        .output()
        .unwrap();
    assert!(
        !bad.status.success(),
        "--file and --folder together must fail"
    );

    // 1. Initialize persistent identities.
    for (dir, label) in [
        (&dir_a, "folder-cli-sender"),
        (&dir_b, "folder-cli-receiver"),
    ] {
        let out = Command::new(bin)
            .env("DROPSITE_PASSPHRASE", "m13-cli-pass")
            .args([
                "init",
                "--data-dir",
                dir.path().to_str().unwrap(),
                "--label",
                label,
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "init failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 2. Start receiver with pairing auto-accept ONLY (interactive transfer consent required).
    let mut listen_b = Command::new(bin)
        .env("DROPSITE_PASSPHRASE", "m13-cli-pass")
        .args([
            "listen",
            "--data-dir",
            dir_b.path().to_str().unwrap(),
            "--receive-dir",
            recv_dir.path().to_str().unwrap(),
            "--auto-accept",
            "--loopback",
            "--timeout-secs",
            "45",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut b_stdin = listen_b.stdin.take().unwrap();
    let mut b_out = BufReader::new(listen_b.stdout.take().unwrap());
    let mut line = String::new();
    b_out.read_line(&mut line).unwrap();
    assert!(line.starts_with("DEVICE_ID="));
    line.clear();
    b_out.read_line(&mut line).unwrap();
    let ticket_b = line.trim().strip_prefix("TICKET=").unwrap().to_string();

    // 3. Pair sender and receiver.
    let pair = Command::new(bin)
        .env("DROPSITE_PASSPHRASE", "m13-cli-pass")
        .args([
            "pair",
            "--data-dir",
            dir_a.path().to_str().unwrap(),
            "--ticket",
            &ticket_b,
            "--auto-accept",
            "--loopback",
        ])
        .output()
        .unwrap();
    assert!(
        pair.status.success(),
        "pair failed: {}",
        String::from_utf8_lossy(&pair.stderr)
    );
    wait_stdout_prefix(&mut b_out, "PAIRED=");

    // 4. Create source folder with nested dirs, empty subdir, and binary payload.
    let folder1 = src_dir.path().join("sample-dir");
    fs::create_dir_all(folder1.join("sub/empty")).unwrap();
    let payload1: Vec<u8> = (0..(256 * 1024))
        .map(|i| ((i * 19 + 7) & 0xFF) as u8)
        .collect();
    fs::write(folder1.join("readme.txt"), b"hello-folder-cli").unwrap();
    fs::write(folder1.join("sub/blob.bin"), &payload1).unwrap();

    // Decline interactive folder consent (`n`) -> non-zero exit, zero files written!
    let send_rej = Command::new(bin)
        .env("DROPSITE_PASSPHRASE", "m13-cli-pass")
        .args([
            "send",
            "--data-dir",
            dir_a.path().to_str().unwrap(),
            "--ticket",
            &ticket_b,
            "--folder",
            folder1.to_str().unwrap(),
            "--loopback",
            "--timeout-secs",
            "20",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let offer_line = wait_stdout_prefix(&mut b_out, "TRANSFER_OFFER ");
    assert!(
        offer_line.contains("kind=folder")
            && offer_line.contains("folder=sample-dir")
            && offer_line.contains("files=2")
            && offer_line.contains("dirs=2"),
        "unexpected offer line: {offer_line}"
    );
    writeln!(b_stdin, "n").unwrap();
    b_stdin.flush().unwrap();
    let rej_out = send_rej.wait_with_output().unwrap();
    assert!(!rej_out.status.success());
    assert!(String::from_utf8_lossy(&rej_out.stdout).contains("TRANSFER_REJECTED="));
    wait_stdout_prefix(&mut b_out, "TRANSFER_REJECTED ");
    assert_eq!(fs::read_dir(recv_dir.path()).unwrap().count(), 0);

    // 5. Accept interactive folder consent (`y`)!
    let send_ok = Command::new(bin)
        .env("DROPSITE_PASSPHRASE", "m13-cli-pass")
        .args([
            "send",
            "--data-dir",
            dir_a.path().to_str().unwrap(),
            "--ticket",
            &ticket_b,
            "--folder",
            folder1.to_str().unwrap(),
            "--loopback",
            "--timeout-secs",
            "30",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_stdout_prefix(&mut b_out, "TRANSFER_OFFER ");
    writeln!(b_stdin, "y").unwrap();
    b_stdin.flush().unwrap();
    let ok_out = send_ok.wait_with_output().unwrap();
    assert!(
        ok_out.status.success(),
        "folder send failed: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let expected_dur = if cfg!(windows) {
        "durability=file_flushed_dir_sync_unavailable"
    } else {
        "durability=full_dir_and_file_sync"
    };
    let ok_stdout = String::from_utf8_lossy(&ok_out.stdout);
    assert!(
        ok_stdout.contains("TRANSFER_COMPLETED=sample-dir") && ok_stdout.contains(expected_dur),
        "stdout: {ok_stdout}"
    );
    let done_line = wait_stdout_prefix(&mut b_out, "TRANSFER_COMPLETED ");
    assert!(
        done_line.contains("folder=sample-dir") && done_line.contains(expected_dur),
        "recv: {done_line}"
    );
    assert!(recv_dir.path().join("sample-dir/sub/empty").is_dir());
    assert_eq!(
        fs::read(recv_dir.path().join("sample-dir/readme.txt")).unwrap(),
        b"hello-folder-cli"
    );
    assert_eq!(
        fs::read(recv_dir.path().join("sample-dir/sub/blob.bin")).unwrap(),
        payload1
    );

    // 6. Collision: second folder with same root name lands at `sample-dir (1)`!
    let folder2 = src_dir.path().join("v2/sample-dir");
    fs::create_dir_all(&folder2).unwrap();
    fs::write(folder2.join("v2.txt"), b"v2-folder-data").unwrap();
    let send_col = Command::new(bin)
        .env("DROPSITE_PASSPHRASE", "m13-cli-pass")
        .args([
            "send",
            "--data-dir",
            dir_a.path().to_str().unwrap(),
            "--ticket",
            &ticket_b,
            "--folder",
            folder2.to_str().unwrap(),
            "--loopback",
            "--timeout-secs",
            "30",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_stdout_prefix(&mut b_out, "TRANSFER_OFFER ");
    writeln!(b_stdin, "y").unwrap();
    b_stdin.flush().unwrap();
    let col_out = send_col.wait_with_output().unwrap();
    assert!(
        col_out.status.success(),
        "collision folder send failed: {}",
        String::from_utf8_lossy(&col_out.stderr)
    );
    let done_col = wait_stdout_prefix(&mut b_out, "TRANSFER_COMPLETED ");
    assert!(
        done_col.contains("folder=sample-dir (1)"),
        "recv: {done_col}"
    );
    assert_eq!(
        fs::read(recv_dir.path().join("sample-dir (1)/v2.txt")).unwrap(),
        b"v2-folder-data"
    );
    assert_eq!(
        fs::read(recv_dir.path().join("sample-dir/readme.txt")).unwrap(),
        b"hello-folder-cli"
    );
    assert_eq!(
        fs::read_dir(recv_dir.path().join(".dropsite-staging"))
            .unwrap()
            .filter(|e| e.as_ref().unwrap().file_name() != ".staging.lock")
            .count(),
        0
    );

    let _ = listen_b.kill();
    let _ = listen_b.wait();
}

fn wait_stdout_prefix<R: BufRead>(reader: &mut R, prefix: &str) -> String {
    let mut line = String::new();
    for _ in 0..32 {
        line.clear();
        let n = reader.read_line(&mut line).unwrap();
        assert!(n > 0, "unexpected EOF while waiting for `{prefix}`");
        if line.starts_with(prefix) {
            return line;
        }
    }
    panic!("did not observe `{prefix}` within 32 stdout lines");
}
