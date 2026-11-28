use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

#[test]
fn test_cli_rejects_passphrase_argv_and_accepts_passphrase_stdin() {
    let bin = env!("CARGO_BIN_EXE_dropsite-cli");
    let dir = tempfile::tempdir().unwrap();

    // 1. Passing --passphrase via CLI argv MUST be rejected to prevent shell-history/ps leaks.
    let bad = Command::new(bin)
        .args([
            "init",
            "--data-dir",
            dir.path().to_str().unwrap(),
            "--label",
            "unsafe-argv",
            "--passphrase",
            "leaked-secret",
        ])
        .output()
        .unwrap();
    assert!(!bad.status.success(), "--passphrase argv must be rejected");
    let stderr = String::from_utf8_lossy(&bad.stderr);
    assert!(
        stderr.contains("prohibited"),
        "expected prohibition error message, got: {stderr}"
    );

    // 2. Passing passphrase via --passphrase-stdin works cleanly for init and whoami.
    let mut init_child = Command::new(bin)
        .args([
            "init",
            "--data-dir",
            dir.path().to_str().unwrap(),
            "--label",
            "stdin-node",
            "--passphrase-stdin",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(init_child.stdin.take().unwrap(), "stdin-secret-pass").unwrap();
    let init_out = init_child.wait_with_output().unwrap();
    assert!(
        init_out.status.success(),
        "init --passphrase-stdin failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );

    let mut who_child = Command::new(bin)
        .args([
            "whoami",
            "--data-dir",
            dir.path().to_str().unwrap(),
            "--passphrase-stdin",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(who_child.stdin.take().unwrap(), "stdin-secret-pass").unwrap();
    let who_out = who_child.wait_with_output().unwrap();
    assert!(
        who_out.status.success(),
        "whoami --passphrase-stdin failed: {}",
        String::from_utf8_lossy(&who_out.stderr)
    );
    assert!(String::from_utf8_lossy(&who_out.stdout).contains("LABEL=stdin-node"));
}

#[test]
fn test_two_process_cli_init_pair_ping_and_revoke() {
    let bin = env!("CARGO_BIN_EXE_dropsite-cli");
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();

    // 1. Initialize persistent encrypted identities for two separate processes via env var (no argv secret).
    let mut dev_a = String::new();
    for (dir, label) in [(&dir_a, "proc-alpha"), (&dir_b, "proc-beta")] {
        let out = Command::new(bin)
            .env("DROPSITE_PASSPHRASE", "m1-test-pass")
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
        if label == "proc-alpha" {
            let stdout = String::from_utf8_lossy(&out.stdout);
            dev_a = stdout
                .lines()
                .find_map(|l| l.strip_prefix("DEVICE_ID="))
                .unwrap()
                .to_string();
        }
    }

    // 2. Start Process B in `listen` mode and read its live ConnectionTicket + DeviceId.
    let mut child_b = Command::new(bin)
        .env("DROPSITE_PASSPHRASE", "m1-test-pass")
        .args([
            "listen",
            "--data-dir",
            dir_b.path().to_str().unwrap(),
            "--auto-accept",
            "--loopback",
            "--timeout-secs",
            "20",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut reader_b = BufReader::new(child_b.stdout.take().unwrap());
    let mut line = String::new();
    reader_b.read_line(&mut line).unwrap();
    let dev_b = line.trim().strip_prefix("DEVICE_ID=").unwrap().to_string();
    line.clear();
    reader_b.read_line(&mut line).unwrap();
    let ticket_b = line.trim().strip_prefix("TICKET=").unwrap().to_string();
    assert!(ticket_b.starts_with("ds1:"));

    // 3. Process A pairs with Process B via ticket.
    let pair_out = Command::new(bin)
        .env("DROPSITE_PASSPHRASE", "m1-test-pass")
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
        pair_out.status.success(),
        "pair failed: stdout={} stderr={}",
        String::from_utf8_lossy(&pair_out.stdout),
        String::from_utf8_lossy(&pair_out.stderr)
    );
    let pair_stdout = String::from_utf8_lossy(&pair_out.stdout);
    assert!(pair_stdout.contains(&format!("PAIRED={dev_b}")));

    // Confirm Process B also finished persisting trust and reported mutual pairing completion.
    let mut b_paired = false;
    for _ in 0..8 {
        line.clear();
        if reader_b.read_line(&mut line).unwrap() == 0 {
            break;
        }
        if line.trim() == format!("PAIRED={dev_a}") {
            b_paired = true;
            break;
        }
    }
    assert!(
        b_paired,
        "Process B did not report PAIRED={dev_a} before ping"
    );

    // 4. Process A runs a trusted control ping against live Process B.
    let ping_out = Command::new(bin)
        .env("DROPSITE_PASSPHRASE", "m1-test-pass")
        .args([
            "ping",
            "--data-dir",
            dir_a.path().to_str().unwrap(),
            "--ticket",
            &ticket_b,
            "--loopback",
        ])
        .output()
        .unwrap();
    assert!(
        ping_out.status.success(),
        "ping failed: {}",
        String::from_utf8_lossy(&ping_out.stderr)
    );

    // Revoke A from a separate CLI process while B's Core is still running.
    let external_revoke = Command::new(bin)
        .args([
            "trust-revoke",
            "--data-dir",
            dir_b.path().to_str().unwrap(),
            "--device-id",
            &dev_a,
        ])
        .output()
        .unwrap();
    let denied_ping = Command::new(bin)
        .env("DROPSITE_PASSPHRASE", "m1-test-pass")
        .args([
            "ping",
            "--data-dir",
            dir_a.path().to_str().unwrap(),
            "--ticket",
            &ticket_b,
            "--loopback",
        ])
        .output()
        .unwrap();
    let listener_was_running = child_b.try_wait().unwrap().is_none();
    let _ = child_b.kill();
    let _ = child_b.wait();

    assert!(listener_was_running);
    assert!(external_revoke.status.success());
    assert!(String::from_utf8_lossy(&external_revoke.stdout).contains("REVOKED=true"));
    assert!(!denied_ping.status.success());
    let denial = String::from_utf8_lossy(&denied_ping.stderr);
    assert!(denial.contains("does not trust this device"), "{denial}");

    // 5. Verify trust persisted on disk and can be listed + revoked.
    let list_out = Command::new(bin)
        .args(["trust-list", "--data-dir", dir_a.path().to_str().unwrap()])
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&list_out.stdout).contains(&dev_b));

    let rev_out = Command::new(bin)
        .args([
            "trust-revoke",
            "--data-dir",
            dir_a.path().to_str().unwrap(),
            "--device-id",
            &dev_b,
        ])
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&rev_out.stdout).contains("REVOKED=true"));
}
