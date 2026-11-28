//! Interoperability with historical DropSite releases (acceptance: M1.2/M1.3
//! peers). Opt-in: set `DROPSITE_HISTORICAL_CLI` to a historical
//! `dropsite-cli` binary and `DROPSITE_HISTORICAL_FOLDERS=1` when it supports
//! folders (M1.3). The current binary advertises resume; a historical peer
//! does not, so both directions must use the existing exchanges unchanged.

use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Child, Command, Stdio};

const PASS: &str = "interop-pass";

fn cli(bin: &str, args: &[&str]) -> std::process::Output {
    Command::new(bin)
        .env("DROPSITE_PASSPHRASE", PASS)
        .args(args)
        .output()
        .unwrap()
}

struct Listener {
    child: Child,
    out: BufReader<std::process::ChildStdout>,
    ticket: String,
}

impl Drop for Listener {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn listen(bin: &str, data: &Path, receive: &Path) -> Listener {
    let mut child = Command::new(bin)
        .env("DROPSITE_PASSPHRASE", PASS)
        .args([
            "listen",
            "--data-dir",
            data.to_str().unwrap(),
            "--receive-dir",
            receive.to_str().unwrap(),
            "--auto-accept",
            "--test-auto-accept-transfers",
            "--loopback",
            "--timeout-secs",
            "60",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let ticket = wait_prefix(&mut out, "TICKET=")
        .trim()
        .strip_prefix("TICKET=")
        .unwrap()
        .to_owned();
    Listener { child, out, ticket }
}

fn wait_prefix<R: BufRead>(reader: &mut R, prefix: &str) -> String {
    let mut line = String::new();
    for _ in 0..64 {
        line.clear();
        assert!(
            reader.read_line(&mut line).unwrap() > 0,
            "EOF before `{prefix}`"
        );
        if line.starts_with(prefix) {
            return line;
        }
    }
    panic!("`{prefix}` not seen");
}

fn transfer(sender_bin: &str, receiver_bin: &str, folders: bool) {
    let (sender, receiver, receive, source) = (
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    );
    for (bin, dir, label) in [
        (sender_bin, &sender, "interop-sender"),
        (receiver_bin, &receiver, "interop-receiver"),
    ] {
        let out = cli(
            bin,
            &[
                "init",
                "--data-dir",
                dir.path().to_str().unwrap(),
                "--label",
                label,
            ],
        );
        assert!(out.status.success(), "{bin} init: {out:?}");
    }
    let mut listener = listen(receiver_bin, receiver.path(), receive.path());
    let paired = cli(
        sender_bin,
        &[
            "pair",
            "--data-dir",
            sender.path().to_str().unwrap(),
            "--ticket",
            &listener.ticket,
            "--auto-accept",
            "--loopback",
        ],
    );
    assert!(paired.status.success(), "pair: {paired:?}");
    wait_prefix(&mut listener.out, "PAIRED=");

    let payload = (0..4 * 1024 * 1024u32)
        .map(|i| (i.wrapping_mul(31) >> 3) as u8)
        .collect::<Vec<_>>();
    let file = source.path().join("interop.bin");
    std::fs::write(&file, &payload).unwrap();
    let sent = cli(
        sender_bin,
        &[
            "send",
            "--data-dir",
            sender.path().to_str().unwrap(),
            "--ticket",
            &listener.ticket,
            "--file",
            file.to_str().unwrap(),
            "--loopback",
            "--timeout-secs",
            "60",
        ],
    );
    assert!(sent.status.success(), "send file: {sent:?}");
    assert!(String::from_utf8_lossy(&sent.stdout).contains("TRANSFER_COMPLETED"));
    assert!(
        !String::from_utf8_lossy(&sent.stdout).contains("RESUME_FALLBACK"),
        "a peer without the extension is not a capacity fallback"
    );
    assert_eq!(
        std::fs::read(receive.path().join("interop.bin")).unwrap(),
        payload
    );

    if folders {
        let tree = source.path().join("tree");
        std::fs::create_dir_all(tree.join("nested/deeper")).unwrap();
        std::fs::write(tree.join("a.txt"), b"alpha").unwrap();
        std::fs::write(tree.join("nested/deeper/b.bin"), &payload[..65_537]).unwrap();
        std::fs::create_dir_all(tree.join("empty")).unwrap();
        let sent = cli(
            sender_bin,
            &[
                "send",
                "--data-dir",
                sender.path().to_str().unwrap(),
                "--ticket",
                &listener.ticket,
                "--folder",
                tree.to_str().unwrap(),
                "--loopback",
                "--timeout-secs",
                "60",
            ],
        );
        assert!(sent.status.success(), "send folder: {sent:?}");
        let received = receive.path().join("tree");
        assert_eq!(std::fs::read(received.join("a.txt")).unwrap(), b"alpha");
        assert_eq!(
            std::fs::read(received.join("nested/deeper/b.bin")).unwrap(),
            &payload[..65_537]
        );
        assert!(received.join("empty").is_dir());
    }
}

#[test]
#[ignore = "requires DROPSITE_HISTORICAL_CLI"]
fn historical_and_current_cli_transfer_in_both_directions() {
    let historical = std::env::var("DROPSITE_HISTORICAL_CLI").expect("DROPSITE_HISTORICAL_CLI");
    let folders = std::env::var("DROPSITE_HISTORICAL_FOLDERS").is_ok_and(|v| v == "1");
    let current = env!("CARGO_BIN_EXE_dropsite-cli");
    transfer(&historical, current, folders);
    transfer(current, &historical, folders);
}
