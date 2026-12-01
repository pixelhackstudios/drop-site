//! Separate application-process interruption and single-file resume (M1.4 L).
//!
//! Every step runs the real CLI binary in its own process with persistent,
//! passphrase-encrypted identities and file-backed trust. Interruptions are
//! abrupt process exits (SIGKILL, or an injected exit at a checkpoint boundary).
//! None of this models power loss: unsynchronized data written before the exit
//! remains in the OS cache.

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

const PASS: &str = "m14-resume-pass";
const MIB: u64 = 1024 * 1024;
const PAYLOAD_BYTES: u64 = 32 * MIB;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_dropsite-cli")
}

fn cli(binary: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(binary);
    command.env("DROPSITE_PASSPHRASE", PASS).args(args);
    command
}

fn path(p: &Path) -> &str {
    p.to_str().unwrap()
}

/// A running CLI process whose stdout lines arrive on a channel.
struct Running {
    child: Child,
    lines: Receiver<String>,
    errors: Receiver<String>,
}

impl Running {
    fn spawn(mut command: Command) -> Self {
        let mut child = command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let (tx, lines) = channel();
        let stdout = child.stdout.take().unwrap();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                let _ = tx.send(line);
            }
        });
        let (tx, errors) = channel();
        let stderr = child.stderr.take().unwrap();
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                let _ = tx.send(line);
            }
        });
        Self {
            child,
            lines,
            errors,
        }
    }

    fn wait_line(&self, prefix: &str, timeout: Duration) -> String {
        let deadline = Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.lines.recv_timeout(left) {
                Ok(line) if line.starts_with(prefix) => return line,
                Ok(_) => {}
                Err(_) => panic!("no `{prefix}` line within {timeout:?}"),
            }
        }
    }

    /// Block until the sender reports at least `bytes` written to the stream.
    fn wait_progress(&self, bytes: u64, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let line = self
                .errors
                .recv_timeout(left)
                .unwrap_or_else(|_| panic!("no progress past {bytes} within {timeout:?}"));
            let sent = line
                .strip_prefix("TRANSFER_PROGRESS bytes=")
                .and_then(|rest| rest.split('/').next())
                .and_then(|sent| sent.parse::<u64>().ok());
            if sent.is_some_and(|sent| sent >= bytes) {
                return;
            }
        }
    }

    fn drain(&self) -> Vec<String> {
        self.lines.try_iter().collect()
    }

    fn kill(mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn field<'a>(line: &'a str, key: &str) -> &'a str {
    line.split_whitespace()
        .find_map(|part| part.strip_prefix(&format!("{key}=")))
        .unwrap_or_else(|| panic!("`{key}` missing from `{line}`"))
}

struct Peers {
    sender_bin: PathBuf,
    receiver_bin: PathBuf,
    sender: tempfile::TempDir,
    receiver: tempfile::TempDir,
    receive_dir: PathBuf,
    source: PathBuf,
    payload: Vec<u8>,
}

/// Two initialized, mutually paired persistent profiles and a source file.
fn paired_peers(sender_bin: &Path, receiver_bin: &Path) -> Peers {
    let sender = tempfile::tempdir().unwrap();
    let receiver = tempfile::tempdir().unwrap();
    for (binary, dir, label) in [
        (sender_bin, &sender, "resume-sender"),
        (receiver_bin, &receiver, "resume-receiver"),
    ] {
        let out = cli(
            binary,
            &["init", "--data-dir", path(dir.path()), "--label", label],
        )
        .output()
        .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let listener = Running::spawn(cli(
        receiver_bin,
        &[
            "listen",
            "--data-dir",
            path(receiver.path()),
            "--auto-accept",
            "--loopback",
            "--timeout-secs",
            "30",
        ],
    ));
    let ticket =
        listener.wait_line("TICKET=", Duration::from_secs(10))["TICKET=".len()..].to_owned();
    let pair = cli(
        sender_bin,
        &[
            "pair",
            "--data-dir",
            path(sender.path()),
            "--ticket",
            &ticket,
            "--auto-accept",
            "--loopback",
        ],
    )
    .output()
    .unwrap();
    assert!(
        pair.status.success(),
        "{}",
        String::from_utf8_lossy(&pair.stderr)
    );
    listener.wait_line("PAIRED=", Duration::from_secs(10));
    listener.kill();
    let receive_dir = receiver.path().join("receive");
    std::fs::create_dir_all(&receive_dir).unwrap();
    let payload = (0..PAYLOAD_BYTES)
        .map(|i| (i.wrapping_mul(31) % 251) as u8)
        .collect::<Vec<_>>();
    let source = sender.path().join("payload.bin");
    std::fs::write(&source, &payload).unwrap();
    Peers {
        sender_bin: sender_bin.to_path_buf(),
        receiver_bin: receiver_bin.to_path_buf(),
        sender,
        receiver,
        receive_dir,
        source,
        payload,
    }
}

impl Peers {
    fn cli(&self, profile: &Path, args: &[&str]) -> Command {
        let binary = if profile == self.receiver.path() {
            &self.receiver_bin
        } else {
            &self.sender_bin
        };
        cli(binary, args)
    }

    fn listen(&self, profile: &Path, extra_env: &[(&str, &str)]) -> (Running, String) {
        let mut args = vec![
            "listen",
            "--data-dir",
            path(profile),
            "--test-auto-accept-transfers",
            "--loopback",
            "--timeout-secs",
            "120",
        ];
        if profile == self.receiver.path() {
            args.extend(["--receive-dir", path(&self.receive_dir)]);
        }
        let mut command = self.cli(profile, &args);
        for (key, value) in extra_env {
            command.env(key, value);
        }
        let running = Running::spawn(command);
        let ticket =
            running.wait_line("TICKET=", Duration::from_secs(10))["TICKET=".len()..].to_owned();
        (running, ticket)
    }

    fn send_throttled(&self, ticket: &str) -> Running {
        Running::spawn(self.cli(
            self.sender.path(),
            &[
                "send",
                "--data-dir",
                path(self.sender.path()),
                "--ticket",
                ticket,
                "--file",
                path(&self.source),
                "--loopback",
                "--test-read-delay-ms",
                "15",
            ],
        ))
    }

    /// Only the receiver's profile owns the receive directory.
    fn resumable(&self, profile: &Path) -> Vec<String> {
        let mut args = vec!["resumable", "--data-dir", path(profile), "--loopback"];
        if profile == self.receiver.path() {
            args.extend(["--receive-dir", path(&self.receive_dir)]);
        }
        let out = self.cli(profile, &args).output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter(|line| line.starts_with("RESUMABLE "))
            .map(str::to_owned)
            .collect()
    }

    /// The single retained transfer on both peers: its ID and checkpointed bytes.
    fn retained(&self) -> (String, u64) {
        let receiver = self.resumable(self.receiver.path());
        let sender = self.resumable(self.sender.path());
        assert_eq!(
            (receiver.len(), sender.len()),
            (1, 1),
            "{receiver:?} {sender:?}"
        );
        assert_eq!(field(&receiver[0], "role"), "receiver");
        assert_eq!(field(&sender[0], "role"), "sender");
        let id = field(&receiver[0], "id").to_owned();
        assert_eq!(field(&sender[0], "id"), id);
        (id, field(&receiver[0], "checkpointed").parse().unwrap())
    }

    fn staged_transfers(&self) -> usize {
        std::fs::read_dir(self.receive_dir.join(".dropsite-staging"))
            .map(|entries| {
                entries
                    .filter_map(Result::ok)
                    .filter(|entry| entry.path().is_dir())
                    .count()
            })
            .unwrap_or(0)
    }

    /// Completed output, no remaining durable state on either peer.
    fn assert_completed_and_released(&self) {
        assert_eq!(
            std::fs::read(self.receive_dir.join("payload.bin")).unwrap(),
            self.payload
        );
        assert!(self.resumable(self.receiver.path()).is_empty());
        assert!(self.resumable(self.sender.path()).is_empty());
        assert_eq!(self.staged_transfers(), 0);
    }
}

#[test]
fn separate_processes_survive_abrupt_kill_and_repair_only_missing_bytes() {
    let current = Path::new(bin());
    exercise_interrupted_resume(paired_peers(current, current));
}

#[test]
#[ignore = "requires the closed Slice 1 CLI binary in DROPSITE_HISTORICAL_RESUME_CLI"]
fn closed_slice1_peer_repairs_interrupted_file_in_both_directions() {
    let historical = PathBuf::from(std::env::var_os("DROPSITE_HISTORICAL_RESUME_CLI").unwrap());
    let current = Path::new(bin());
    exercise_interrupted_resume(paired_peers(current, &historical));
    exercise_interrupted_resume(paired_peers(&historical, current));
}

fn exercise_interrupted_resume(peers: Peers) {
    let (listener, ticket) = peers.listen(peers.receiver.path(), &[]);
    let send = peers.send_throttled(&ticket);
    listener.wait_line("TRANSFER_OFFER", Duration::from_secs(15));
    // Abruptly terminate both processes after half the payload was sent. The
    // receiver checkpoints at 4 MiB or 2 s (D3), so it holds at least one.
    send.wait_progress(PAYLOAD_BYTES / 2, Duration::from_secs(60));
    send.kill();
    listener.kill();
    assert_eq!(peers.staged_transfers(), 1);

    let (id, checkpointed) = peers.retained();
    assert!(
        (1..PAYLOAD_BYTES).contains(&checkpointed) && checkpointed.is_multiple_of(16 * 1024),
        "{checkpointed}"
    );

    let (listener, ticket) = peers.listen(peers.receiver.path(), &[]);
    let retry = peers
        .cli(
            peers.sender.path(),
            &[
                "retry",
                "--data-dir",
                path(peers.sender.path()),
                "--id",
                &id,
                "--ticket",
                &ticket,
                "--loopback",
                "--timeout-secs",
                "120",
            ],
        )
        .output()
        .unwrap();
    assert!(
        retry.status.success(),
        "{} listener: {:?}",
        String::from_utf8_lossy(&retry.stderr),
        listener.drain()
    );
    let repaired = listener.wait_line("RESUME_PAYLOAD_BYTES", Duration::from_secs(30));
    listener.wait_line("TRANSFER_COMPLETED", Duration::from_secs(30));
    listener.kill();
    assert_eq!(
        field(&repaired, "bytes").parse::<u64>().unwrap(),
        PAYLOAD_BYTES - checkpointed,
        "authenticated repair payload must equal the missing bytes"
    );
    peers.assert_completed_and_released();
}

#[test]
fn receiver_exit_at_each_checkpoint_boundary_resumes_from_the_durable_prefix() {
    let current = Path::new(bin());
    let peers = paired_peers(current, current);
    for (boundary, second_visible) in [
        ("payload_synced", false),
        ("temp_synced", false),
        ("renamed", true),
        ("dir_synced", true),
    ] {
        // Ordinal 1 is the empty record written at commitment; 2 and 3 are
        // the next two checkpoints. Their prefixes depend on which D3
        // trigger fired, so the receiver logs each one.
        let spec = format!("{boundary}:3");
        let log_dir = tempfile::tempdir().unwrap();
        let log = log_dir.path().join("checkpoints.log");
        let (listener, ticket) = peers.listen(
            peers.receiver.path(),
            &[
                ("DROPSITE_TEST_EXIT_AT_CHECKPOINT", spec.as_str()),
                ("DROPSITE_TEST_CHECKPOINT_LOG", path(&log)),
            ],
        );
        let send = peers.send_throttled(&ticket);
        let mut listener = listener;
        let status = wait_exit(&mut listener.child, Duration::from_secs(60));
        send.kill();
        assert_eq!(
            status,
            Some(86),
            "{boundary}: receiver did not exit at the boundary"
        );

        let (id, checkpointed) = peers.retained();
        let logged = std::fs::read_to_string(&log).unwrap();
        let prefix_of = |ordinal: u64| -> u64 {
            logged
                .lines()
                .filter_map(|line| line.split_once(' '))
                .find(|(n, _)| n.parse() == Ok(ordinal))
                .and_then(|(_, prefix)| prefix.parse().ok())
                .unwrap_or_else(|| panic!("{boundary}: ordinal {ordinal} not logged: {logged}"))
        };
        let (second, third) = (prefix_of(2), prefix_of(3));
        assert!(
            0 < second && second < third && third < PAYLOAD_BYTES,
            "{logged}"
        );
        let expected = if second_visible { third } else { second };
        assert_eq!(checkpointed, expected, "{boundary}: {logged}");

        // Receiver-initiated retry: the original sender is online and starts it.
        let (sender_listener, sender_ticket) = peers.listen(peers.sender.path(), &[]);
        let retry = peers
            .cli(
                peers.receiver.path(),
                &[
                    "retry",
                    "--data-dir",
                    path(peers.receiver.path()),
                    "--receive-dir",
                    path(&peers.receive_dir),
                    "--id",
                    &id,
                    "--ticket",
                    &sender_ticket,
                    "--loopback",
                    "--timeout-secs",
                    "120",
                ],
            )
            .output()
            .unwrap();
        sender_listener.kill();
        let stdout = String::from_utf8_lossy(&retry.stdout);
        assert!(
            retry.status.success(),
            "{boundary}: {stdout} {}",
            String::from_utf8_lossy(&retry.stderr)
        );
        let repaired = stdout
            .lines()
            .find_map(|line| line.strip_prefix("RETRY_PAYLOAD_BYTES="))
            .unwrap()
            .parse::<u64>()
            .unwrap();
        assert_eq!(repaired, PAYLOAD_BYTES - checkpointed, "{boundary}");
        peers.assert_completed_and_released();
        std::fs::remove_file(peers.receive_dir.join("payload.bin")).unwrap();
    }
}

fn wait_exit(child: &mut Child, timeout: Duration) -> Option<i32> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait().unwrap() {
            return status.code();
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let _ = child.kill();
    None
}
