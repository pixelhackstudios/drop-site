use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};

#[test]
fn test_two_process_cli_init_pair_ping_and_revoke() {
    let bin = env!("CARGO_BIN_EXE_dropsite-cli");
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();

    // 1. Initialize persistent encrypted identities for two separate processes.
    for (dir, label) in [(&dir_a, "proc-alpha"), (&dir_b, "proc-beta")] {
        let out = Command::new(bin)
            .args([
                "init",
                "--data-dir",
                dir.path().to_str().unwrap(),
                "--label",
                label,
                "--passphrase",
                "m1-test-pass",
            ])
            .output()
            .unwrap();
        assert!(out.status.success(), "init failed: {}", String::from_utf8_lossy(&out.stderr));
    }

    // 2. Start Process B in `listen` mode and read its live ConnectionTicket + DeviceId.
    let mut child_b = Command::new(bin)
        .args([
            "listen",
            "--data-dir",
            dir_b.path().to_str().unwrap(),
            "--passphrase",
            "m1-test-pass",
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
        .args([
            "pair",
            "--data-dir",
            dir_a.path().to_str().unwrap(),
            "--passphrase",
            "m1-test-pass",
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

    // 4. Process A runs a trusted control ping against live Process B.
    let ping_out = Command::new(bin)
        .args([
            "ping",
            "--data-dir",
            dir_a.path().to_str().unwrap(),
            "--passphrase",
            "m1-test-pass",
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

    let _ = child_b.kill();
    let _ = child_b.wait();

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
