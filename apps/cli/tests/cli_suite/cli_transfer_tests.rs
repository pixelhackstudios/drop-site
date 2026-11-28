use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

#[test]
fn test_two_process_cli_interactive_consent_reject_accept_collision_and_test_auto_accept() {
    let bin = env!("CARGO_BIN_EXE_dropsite-cli");
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let recv_dir = tempfile::tempdir().unwrap();
    let src_dir = tempfile::tempdir().unwrap();

    // 1. Initialize persistent identities for sender and receiver.
    for (dir, label) in [(&dir_a, "cli-sender"), (&dir_b, "cli-receiver")] {
        let out = Command::new(bin)
            .env("DROPSITE_PASSPHRASE", "m12-cli-pass")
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

    // 2. Start receiver with `--auto-accept` (PAIRING ONLY) + `--receive-dir`, NO transfer auto-accept!
    let mut listen_b = Command::new(bin)
        .env("DROPSITE_PASSPHRASE", "m12-cli-pass")
        .args([
            "listen",
            "--data-dir",
            dir_b.path().to_str().unwrap(),
            "--receive-dir",
            recv_dir.path().to_str().unwrap(),
            "--auto-accept",
            "--loopback",
            "--timeout-secs",
            "30",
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
        .env("DROPSITE_PASSPHRASE", "m12-cli-pass")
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

    // 4. Send 1 MiB file while receiver requires interactive consent -> pipe `n` (decline)!
    let payload1: Vec<u8> = (0..1024 * 1024)
        .map(|i| ((i * 17 + 3) & 0xFF) as u8)
        .collect();
    let file1 = src_dir.path().join("sample.bin");
    std::fs::write(&file1, &payload1).unwrap();

    let send_reject = Command::new(bin)
        .env("DROPSITE_PASSPHRASE", "m12-cli-pass")
        .args([
            "send",
            "--data-dir",
            dir_a.path().to_str().unwrap(),
            "--ticket",
            &ticket_b,
            "--file",
            file1.to_str().unwrap(),
            "--loopback",
            "--timeout-secs",
            "20",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let offer_line = wait_stdout_prefix(&mut b_out, "TRANSFER_OFFER ");
    assert!(offer_line.contains("file=sample.bin"));
    writeln!(b_stdin, "n").unwrap();
    b_stdin.flush().unwrap();
    let rej_out = send_reject.wait_with_output().unwrap();
    assert!(
        !rej_out.status.success(),
        "declined transfer MUST exit non-zero"
    );
    assert!(String::from_utf8_lossy(&rej_out.stdout).contains("TRANSFER_REJECTED="));
    wait_stdout_prefix(&mut b_out, "TRANSFER_REJECTED ");
    assert_eq!(
        std::fs::read_dir(recv_dir.path()).unwrap().count(),
        0,
        "declined transfer wrote files!"
    );

    // 5. Re-send 1 MiB file -> pipe `y` (accept)!
    let send_ok = Command::new(bin)
        .env("DROPSITE_PASSPHRASE", "m12-cli-pass")
        .args([
            "send",
            "--data-dir",
            dir_a.path().to_str().unwrap(),
            "--ticket",
            &ticket_b,
            "--file",
            file1.to_str().unwrap(),
            "--loopback",
            "--timeout-secs",
            "20",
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
        "accepted send failed: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let expected_dur_token = if cfg!(windows) {
        "durability=file_flushed_dir_sync_unavailable"
    } else {
        "durability=full_dir_and_file_sync"
    };
    let ok_stdout = String::from_utf8_lossy(&ok_out.stdout);
    assert!(ok_stdout.contains("TRANSFER_COMPLETED=sample.bin"));
    assert!(
        ok_stdout.contains(expected_dur_token),
        "sender missing durability: {ok_stdout}"
    );
    let done_line = wait_stdout_prefix(&mut b_out, "TRANSFER_COMPLETED ");
    assert!(done_line.contains("file=sample.bin"));
    assert!(
        done_line.contains(expected_dur_token),
        "receiver missing durability: {done_line}"
    );
    assert_eq!(
        std::fs::read(recv_dir.path().join("sample.bin")).unwrap(),
        payload1
    );

    // 6. Send a second file with identical name `sample.bin` -> lands at `sample (1).bin` without clobbering!
    let alt_dir = src_dir.path().join("v2");
    std::fs::create_dir_all(&alt_dir).unwrap();
    let file2 = alt_dir.join("sample.bin");
    let payload2: Vec<u8> = (0..64 * 1024)
        .map(|i| ((i * 53 + 9) & 0xFF) as u8)
        .collect();
    std::fs::write(&file2, &payload2).unwrap();

    let send_col = Command::new(bin)
        .env("DROPSITE_PASSPHRASE", "m12-cli-pass")
        .args([
            "send",
            "--data-dir",
            dir_a.path().to_str().unwrap(),
            "--ticket",
            &ticket_b,
            "--file",
            file2.to_str().unwrap(),
            "--loopback",
            "--timeout-secs",
            "20",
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
        "collision send failed: {}",
        String::from_utf8_lossy(&col_out.stderr)
    );
    let done_col = wait_stdout_prefix(&mut b_out, "TRANSFER_COMPLETED ");
    assert!(done_col.contains("file=sample (1).bin"));
    assert_eq!(
        std::fs::read(recv_dir.path().join("sample.bin")).unwrap(),
        payload1
    );
    assert_eq!(
        std::fs::read(recv_dir.path().join("sample (1).bin")).unwrap(),
        payload2
    );
    assert_eq!(
        std::fs::read_dir(recv_dir.path().join(".dropsite-staging"))
            .unwrap()
            .filter(|e| e.as_ref().unwrap().file_name() != ".staging.lock")
            .count(),
        0
    );

    let _ = listen_b.kill();
    let _ = listen_b.wait();

    // 7. Explicit `--test-auto-accept-transfers` emits stderr warning and completes without piped stdin.
    let mut listen_auto = Command::new(bin)
        .env("DROPSITE_PASSPHRASE", "m12-cli-pass")
        .args([
            "listen",
            "--data-dir",
            dir_b.path().to_str().unwrap(),
            "--receive-dir",
            recv_dir.path().to_str().unwrap(),
            "--test-auto-accept-transfers",
            "--loopback",
            "--timeout-secs",
            "20",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut auto_out = BufReader::new(listen_auto.stdout.take().unwrap());
    let mut auto_err = BufReader::new(listen_auto.stderr.take().unwrap());
    let mut warn_line = String::new();
    auto_err.read_line(&mut warn_line).unwrap();
    assert!(
        warn_line.contains("--test-auto-accept-transfers"),
        "missing warning: {warn_line}"
    );
    let mut l = String::new();
    auto_out.read_line(&mut l).unwrap();
    l.clear();
    auto_out.read_line(&mut l).unwrap();
    let ticket_auto = l.trim().strip_prefix("TICKET=").unwrap().to_string();

    let send_auto = Command::new(bin)
        .env("DROPSITE_PASSPHRASE", "m12-cli-pass")
        .args([
            "send",
            "--data-dir",
            dir_a.path().to_str().unwrap(),
            "--ticket",
            &ticket_auto,
            "--file",
            file2.to_str().unwrap(),
            "--loopback",
            "--timeout-secs",
            "20",
        ])
        .output()
        .unwrap();
    assert!(
        send_auto.status.success(),
        "auto-accept send failed: {}",
        String::from_utf8_lossy(&send_auto.stderr)
    );
    wait_stdout_prefix(&mut auto_out, "TRANSFER_COMPLETED ");
    assert_eq!(
        std::fs::read(recv_dir.path().join("sample (2).bin")).unwrap(),
        payload2
    );

    let _ = listen_auto.kill();
    let _ = listen_auto.wait();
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
