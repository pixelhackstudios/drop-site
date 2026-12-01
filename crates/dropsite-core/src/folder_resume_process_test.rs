use std::fs;
use std::path::Path;
use std::process::{Child, Command};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

use dropsite_identity::{
    EncryptedFileSecretStore, FileTrustStore, LocalIdentity, SecretBytes, SecretStore,
};
use dropsite_protocol::folder_resume::{FOLDER_RESUME_ROOT_BYTES, MAX_FOLDER_CATALOG_CHUNK_BYTES};
use dropsite_transfers::{FOLDER_RESUME_RECORD_NAME, SenderResumeStore};

use crate::resume_integration_test::{config, trust, until};
use crate::{CoreCommand, CoreHandle, TransferState, start_core_with_config};

const CHILD_TEST: &str = "folder_resume_process_test::folder_resume_interruption_child";
const MIB: usize = 1024 * 1024;
const CHECKPOINT_BYTES: usize = 4 * MIB;

fn keys(profile: &Path) -> EncryptedFileSecretStore {
    EncryptedFileSecretStore::new(
        profile.join("identity"),
        SecretBytes::new(b"temporary fixture passphrase".to_vec()),
    )
    .unwrap()
}

fn park(profile: &Path) -> ! {
    fs::write(profile.join("parked"), b"").unwrap();
    loop {
        std::thread::park();
    }
}

async fn start(profile: &Path, pause_at: &str) -> CoreHandle {
    let mut settings = config(profile);
    settings.advertise_folder_resume = true;
    let path = profile.to_path_buf();
    match pause_at {
        "commit" => settings.before_folder_resume_ack = Some(Arc::new(move || park(&path))),
        "catalog" => {
            settings.after_first_folder_catalog_chunk = Some(Arc::new(move || park(&path)))
        }
        "checkpoint" => {
            settings.interrupt_folder_payload_at = Some(CHECKPOINT_BYTES as u64);
            settings.folder_payload_interrupt_hook = Some(Arc::new(move || park(&path)));
        }
        "publication" => settings.before_publication = Some(Arc::new(move || park(&path))),
        "" => {}
        invalid => panic!("unsupported interruption boundary: {invalid}"),
    }
    start_core_with_config(
        keys(profile).load_identity().unwrap().unwrap(),
        Arc::new(FileTrustStore::open(profile.join("trust.cbor")).unwrap()),
        settings,
    )
    .await
    .unwrap()
}

struct PeerProcess(Child);

impl PeerProcess {
    fn spawn(root: &Path, role: &str, pause_at: &str) -> Self {
        Self(
            Command::new(std::env::current_exe().unwrap())
                .args(["--exact", CHILD_TEST, "--ignored", "--nocapture"])
                .env("DROPSITE_FOLDER_TEST_ROOT", root)
                .env("DROPSITE_FOLDER_TEST_ROLE", role)
                .env("DROPSITE_FOLDER_TEST_PAUSE_AT", pause_at)
                .spawn()
                .unwrap(),
        )
    }

    fn assert_running(&mut self) {
        assert!(self.0.try_wait().unwrap().is_none());
    }

    fn terminate(&mut self) {
        use std::os::unix::process::ExitStatusExt;
        self.assert_running();
        self.0.kill().unwrap();
        assert!(self.0.wait().unwrap().signal().is_some());
    }
}

impl Drop for PeerProcess {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "invoked only by the process interruption test"]
async fn folder_resume_interruption_child() {
    let Some(root) = std::env::var_os("DROPSITE_FOLDER_TEST_ROOT") else {
        return;
    };
    let root = Path::new(&root);
    let role = std::env::var("DROPSITE_FOLDER_TEST_ROLE").unwrap();
    let pause_at = std::env::var("DROPSITE_FOLDER_TEST_PAUSE_AT").unwrap();
    let core = start(&root.join(&role), &pause_at).await;
    let command = if role == "sender" {
        let ticket_path = root.join("receiver/ticket");
        let ticket = until("receiver ticket", || fs::read_to_string(&ticket_path).ok()).await;
        CoreCommand::SendFolder {
            ticket,
            source_path: root.join("sender/source"),
        }
    } else {
        let profile = root.join("receiver");
        fs::write(
            profile.join("ticket.tmp"),
            core.snapshot().connection_ticket,
        )
        .unwrap();
        fs::rename(profile.join("ticket.tmp"), profile.join("ticket")).unwrap();
        let local_id = until("offer from sender process", || {
            core.snapshot()
                .pending_transfer_offers
                .values()
                .next()
                .map(|offer| offer.local_id)
        })
        .await;
        CoreCommand::RespondToTransferOffer {
            local_id,
            accept: true,
        }
    };
    assert!(core.send(1, command).await.accepted);
    std::future::pending::<()>().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn folder_resume_recovers_after_both_peer_processes_are_killed_at_commit() {
    exercise_process_interruption("commit").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn folder_finalization_journal_takes_precedence_after_both_peer_processes_are_killed() {
    exercise_process_interruption("publication").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn folder_resume_reuses_durable_checkpoint_after_both_peer_processes_are_killed() {
    exercise_process_interruption("checkpoint").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn interrupted_partial_folder_catalog_is_cleaned_without_resume_eligibility() {
    exercise_process_interruption("catalog").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dormant_folder_expiry_and_explicit_discard_release_shared_capacity() {
    exercise_process_interruption("discard").await;
    exercise_process_interruption("expire").await;
}

async fn exercise_process_interruption(pause_at: &str) {
    if std::env::var_os("DROPSITE_TEST_PERSISTENT_SOURCE").is_none() {
        return;
    }
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path();
    let alice = root.join("sender");
    let bob = root.join("receiver");
    fs::create_dir_all(alice.join("source/empty")).unwrap();
    fs::create_dir(&bob).unwrap();
    let has_checkpoint = pause_at == "checkpoint";
    let data = vec![73; if has_checkpoint { 8 * MIB } else { MIB }];
    fs::write(alice.join("source/payload"), &data).unwrap();
    if pause_at == "catalog" {
        for index in 0..(MAX_FOLDER_CATALOG_CHUNK_BYTES / FOLDER_RESUME_ROOT_BYTES) {
            fs::write(alice.join("source").join(format!("empty-{index:04}")), b"").unwrap();
        }
    }
    let alice_id = LocalIdentity::generate("sender").unwrap();
    let bob_id = LocalIdentity::generate("receiver").unwrap();
    keys(&alice).save_identity(&alice_id).unwrap();
    keys(&bob).save_identity(&bob_id).unwrap();
    trust(&alice, &bob_id);
    trust(&bob, &alice_id);
    let lifecycle_cleanup = matches!(pause_at, "discard" | "expire");
    let child_pause_at = if lifecycle_cleanup {
        "commit"
    } else {
        pause_at
    };
    let mut receiver_process = PeerProcess::spawn(root, "receiver", child_pause_at);
    let mut sender_process = PeerProcess::spawn(root, "sender", "");
    until("receiver parked before termination", || {
        receiver_process.assert_running();
        sender_process.assert_running();
        bob.join("parked").exists().then_some(())
    })
    .await;
    sender_process.terminate();
    receiver_process.terminate();

    let store = SenderResumeStore::open(&alice).unwrap();
    assert_eq!(store.retain_folders(|_| true).unwrap().len(), 1);
    let stages = fs::read_dir(bob.join("receive/.dropsite-staging"))
        .unwrap()
        .map(Result::unwrap)
        .filter(|entry| entry.path().is_dir())
        .collect::<Vec<_>>();
    assert_eq!(stages.len(), 1);
    let stage = stages[0].path();
    let marker_exists = stage.join(FOLDER_RESUME_RECORD_NAME).is_file();
    assert_eq!(marker_exists, pause_at != "catalog");
    let destination = bob.join("receive/source");
    assert!(!destination.exists());
    if pause_at == "publication" || pause_at == "catalog" {
        if pause_at == "catalog" {
            assert!(
                stage.join("manifest.tmp").metadata().unwrap().len()
                    > MAX_FOLDER_CATALOG_CHUNK_BYTES as u64
            );
            assert!(!stage.join("manifest.cbor").exists());
            assert!(!stage.join("payload-tree/payload").exists());
        } else {
            assert!(stage.join("finalize.cbor").is_file());
            assert_eq!(fs::read(stage.join("payload-tree/payload")).unwrap(), data);
        }
        let receiver = start(&bob, "").await;
        assert!(receiver.snapshot().resumable_transfers.is_empty());
        assert!(!stage.exists());
        assert!(!destination.exists());
        assert_eq!(receiver.budget_snapshot().reserved_staging_bytes, 0);
        receiver.shutdown().await;
        return;
    }
    let staged_payload = stage.join("payload-tree/payload");
    let retained = if has_checkpoint {
        assert!(stage.join("folder-progress.cbor").is_file());
        assert!(stage.join("folder-proof.part").is_file());
        assert_eq!(fs::read(staged_payload).unwrap(), data[..CHECKPOINT_BYTES]);
        CHECKPOINT_BYTES
    } else {
        assert!(!staged_payload.exists());
        0
    };

    let sender = start(&alice, "").await;
    let receiver = start(&bob, "").await;
    let snapshots = receiver.snapshot();
    let id_hex = snapshots.resumable_transfers.keys().next().unwrap().clone();
    assert!(sender.snapshot().resumable_transfers.contains_key(&id_hex));
    if lifecycle_cleanup {
        assert!(receiver.budget_snapshot().reserved_staging_bytes > 0);
        for peer in [&receiver, &sender] {
            if pause_at == "expire" {
                let shared = peer.shared_for_test();
                shared
                    .config
                    .resume_clock_offset_secs
                    .store(24 * 60 * 60 + 1, Ordering::SeqCst);
                crate::resume_lifecycle::sweep_once(&shared).await;
            } else {
                let outcome = peer
                    .send(
                        1,
                        CoreCommand::DiscardResumable {
                            id_hex: id_hex.clone(),
                        },
                    )
                    .await;
                assert!(outcome.accepted, "{outcome:?}");
            }
            assert!(peer.snapshot().resumable_transfers.is_empty());
        }
        assert!(!stage.exists());
        assert!(!destination.exists());
        assert!(store.retain_folders(|_| true).unwrap().is_empty());
        assert_eq!(receiver.budget_snapshot().reserved_staging_bytes, 0);
        assert_eq!(receiver.budget_snapshot().reserved_staging_inodes, 0);
        sender.shutdown().await;
        receiver.shutdown().await;
        return;
    }
    let started = Instant::now();
    assert!(
        receiver
            .send(
                1,
                CoreCommand::RetryTransfer {
                    id_hex,
                    ticket: sender.snapshot().connection_ticket,
                },
            )
            .await
            .accepted
    );
    for peer in [&sender, &receiver] {
        let terminal = until("resumed process transfer completes", || {
            peer.snapshot().terminal_transfers.back().cloned()
        })
        .await;
        assert!(
            matches!(terminal.view.state, TransferState::Completed { .. }),
            "{terminal:?}"
        );
        assert_eq!(
            terminal.view.resume_payload_bytes,
            Some((data.len() - retained) as u64)
        );
    }
    eprintln!(
        "process recovery: boundary={pause_at} retry_to_both_terminals_ms={} payload_bytes={}",
        started.elapsed().as_millis(),
        data.len() - retained
    );
    assert_eq!(fs::read(bob.join("receive/source/payload")).unwrap(), data);
    assert!(bob.join("receive/source/empty").is_dir());
    assert!(!bob.join("receive/source (1)").exists());
    assert!(!stage.exists());
    assert!(store.retain_folders(|_| true).unwrap().is_empty());
    sender.shutdown().await;
    receiver.shutdown().await;
}
