use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use dropsite_identity::{
    EphemeralSecretStore, FileTrustStore, LocalIdentity, SecretStore, TrustStore,
};
use dropsite_transfers::{FOLDER_RESUME_RECORD_NAME, SenderResumeStore};

use crate::resume_integration_test::{config, trust, until};
use crate::{CoreCommand, TransferState, start_core_with_config};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Retry {
    Complete,
    PeerWithoutCapability,
    RepairRetained,
    ReplaceSource,
    RePairAtPublication,
    InterruptedAfterRename,
    RevokeSenderAtAdmission,
    RevokeReceiverBeforeDecision,
    RevokeReceiverAfterDecision,
    ExternalRevokeSender,
    ExternalRevokeStreaming,
}

pub(super) async fn exercise(ack: bool, capacity: bool, retry: Retry) {
    let alice = tempfile::tempdir().unwrap();
    let bob = tempfile::tempdir().unwrap();
    let source = alice.path().join("source");
    let destination = bob.path().join("receive/source");
    let staging = bob.path().join("receive/.dropsite-staging");
    fs::create_dir(&source).unwrap();
    fs::create_dir(source.join("empty-dir")).unwrap();
    let partial = retry == Retry::RepairRetained;
    let contents = (0..(if partial { 8 } else { 1 } * 1024 * 1024))
        .map(|index| (index % 251) as u8)
        .collect::<Vec<_>>();
    fs::write(source.join("payload"), &contents).unwrap();
    fs::write(source.join("zero"), b"").unwrap();
    const SMALL_FILE: [u8; 16 * 1024] = [77; 16 * 1024];
    if partial {
        fs::write(source.join("a-retained"), SMALL_FILE).unwrap();
        fs::write(source.join("b-corrupt"), SMALL_FILE).unwrap();
    }

    let alice_id = LocalIdentity::generate("sender").unwrap();
    let bob_id = LocalIdentity::generate("receiver").unwrap();
    let alice_keys = EphemeralSecretStore::new();
    let bob_keys = EphemeralSecretStore::new();
    alice_keys.save_identity(&alice_id).unwrap();
    bob_keys.save_identity(&bob_id).unwrap();
    let alice_trust = trust(alice.path(), &bob_id);
    let bob_trust = trust(bob.path(), &alice_id);
    let mut alice_config = config(alice.path());
    alice_config.advertise_folder_resume = true;
    let mut bob_config = config(bob.path());
    bob_config.advertise_folder_resume = retry != Retry::PeerWithoutCapability;
    bob_config.receiver_resume_capacity_exhausted = !capacity;
    bob_config.interrupt_folder_payload_at =
        partial.then_some(4 * 1024 * 1024 + 2 * SMALL_FILE.len() as u64);
    let ack_count = Arc::new(AtomicUsize::new(0));
    bob_config.before_folder_resume_ack = Some(Arc::new({
        let ack_count = ack_count.clone();
        let staging = staging.clone();
        let destination = destination.clone();
        let profile = alice.path().to_owned();
        move || {
            let store = SenderResumeStore::open(&profile).unwrap();
            let records = store.retain_folders(|_| true).unwrap();
            assert_eq!(records.len(), 1);
            let stages = fs::read_dir(&staging)
                .unwrap()
                .map(Result::unwrap)
                .filter(|entry| entry.path().is_dir())
                .collect::<Vec<_>>();
            assert_eq!(stages.len(), 1);
            let stage = stages[0].path();
            assert!(stage.join(FOLDER_RESUME_RECORD_NAME).is_file());
            assert!(!stage.join("payload-tree/payload").exists());
            assert!(!destination.exists());
            ack_count.fetch_add(1, Ordering::SeqCst);
            ack || partial
        }
    }));
    let sender = start_core_with_config(alice_id, alice_trust, alice_config)
        .await
        .unwrap();
    let receiver = start_core_with_config(bob_id, bob_trust, bob_config)
        .await
        .unwrap();
    assert!(
        sender
            .send(
                1,
                CoreCommand::SendFolder {
                    ticket: receiver.snapshot().connection_ticket,
                    source_path: source.clone(),
                }
            )
            .await
            .accepted
    );
    let local_id = until("folder resume offer", || {
        assert!(
            sender.snapshot().terminal_transfers.is_empty(),
            "{:?}",
            sender.snapshot().terminal_transfers
        );
        receiver
            .snapshot()
            .pending_transfer_offers
            .values()
            .next()
            .map(|offer| offer.local_id)
    })
    .await;
    assert!(
        receiver
            .send(
                2,
                CoreCommand::RespondToTransferOffer {
                    local_id,
                    accept: true,
                }
            )
            .await
            .accepted
    );
    let received = until("folder receiver terminal", || {
        receiver.snapshot().terminal_transfers.back().cloned()
    })
    .await;
    let sent = until("folder sender terminal", || {
        sender.snapshot().terminal_transfers.back().cloned()
    })
    .await;
    assert_eq!(
        ack_count.load(Ordering::SeqCst),
        usize::from(capacity && retry != Retry::PeerWithoutCapability)
    );
    let store = SenderResumeStore::open(alice.path()).unwrap();
    if ack {
        assert!(
            matches!(received.view.state, TransferState::Completed { .. }),
            "{:?}",
            received.view.state
        );
        assert!(
            matches!(sent.view.state, TransferState::Completed { .. }),
            "{:?}",
            sent.view.state
        );
        assert_eq!(fs::read(destination.join("payload")).unwrap(), contents);
        assert!(destination.join("empty-dir").is_dir());
        assert_eq!(fs::metadata(destination.join("zero")).unwrap().len(), 0);
        assert!(store.retain_folders(|_| true).unwrap().is_empty());
        assert_eq!(
            fs::read_dir(&staging)
                .unwrap()
                .map(Result::unwrap)
                .filter(|entry| entry.path().is_dir())
                .count(),
            0
        );
    } else {
        assert!(!destination.exists());
        assert_eq!(store.retain_folders(|_| true).unwrap().len(), 1);
        let stage = fs::read_dir(&staging)
            .unwrap()
            .map(Result::unwrap)
            .find(|entry| entry.path().is_dir())
            .unwrap()
            .path();
        assert!(stage.join(FOLDER_RESUME_RECORD_NAME).is_file());
        let staged_payload = stage.join("payload-tree/payload");
        if partial {
            use std::io::{Seek, SeekFrom, Write};
            let staged_tree = stage.join("payload-tree");
            for name in ["a-retained", "b-corrupt"] {
                assert_eq!(fs::read(staged_tree.join(name)).unwrap(), SMALL_FILE);
            }
            let corrupted = staged_tree.join("b-corrupt");
            let mut corrupt_file = fs::OpenOptions::new().write(true).open(corrupted).unwrap();
            corrupt_file.write_all(&[0; SMALL_FILE.len()]).unwrap();
            corrupt_file.sync_all().unwrap();
            drop(corrupt_file);
            assert_eq!(
                fs::metadata(&staged_payload).unwrap().len(),
                4 * 1024 * 1024
            );
            let mut file = fs::OpenOptions::new()
                .write(true)
                .open(staged_payload)
                .unwrap();
            file.seek(SeekFrom::Start(64 * 1024)).unwrap();
            file.write_all(&[0; 16 * 1024]).unwrap();
            file.sync_all().unwrap();
        } else {
            assert!(!staged_payload.exists());
        }
    }
    let reserved = receiver.budget_snapshot().reserved_staging_bytes;
    let sender_runtime = Arc::downgrade(&sender.shared_for_test());
    let receiver_runtime = Arc::downgrade(&receiver.shared_for_test());
    sender.shutdown().await;
    receiver.shutdown().await;
    drop(sender);
    drop(receiver);

    if !ack {
        assert!(reserved > 0);
        until("both initial folder runtimes released", || {
            (sender_runtime.upgrade().is_none() && receiver_runtime.upgrade().is_none())
                .then_some(())
        })
        .await;
        let mut alice_config = config(alice.path());
        alice_config.advertise_folder_resume = true;
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let release_rx = std::sync::Mutex::new(release_rx);
        let mut bob_config = config(bob.path());
        bob_config.advertise_folder_resume = true;
        if matches!(
            retry,
            Retry::RevokeSenderAtAdmission
                | Retry::ExternalRevokeSender
                | Retry::ExternalRevokeStreaming
                | Retry::RevokeReceiverBeforeDecision
                | Retry::RevokeReceiverAfterDecision
        ) {
            let hook: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
                entered_tx.send(()).unwrap();
                let _ = release_rx
                    .lock()
                    .unwrap()
                    .recv_timeout(std::time::Duration::from_secs(10));
            });
            match retry {
                Retry::RevokeSenderAtAdmission | Retry::ExternalRevokeSender => {
                    alice_config.after_folder_retry_sender_admission = Some(hook)
                }
                Retry::ExternalRevokeStreaming => {
                    alice_config.during_folder_retry_send = Some(hook)
                }
                Retry::RevokeReceiverBeforeDecision => {
                    bob_config.before_folder_retry_receiver_decision = Some(hook)
                }
                Retry::RevokeReceiverAfterDecision => {
                    bob_config.before_folder_retry_receiver_registration = Some(hook)
                }
                _ => unreachable!(),
            }
        }
        bob_config.finalize_fault_hooks.simulate_crash_after_rename =
            retry == Retry::InterruptedAfterRename;
        if retry == Retry::ReplaceSource {
            let replacement = source.join("replacement");
            fs::write(&replacement, &contents).unwrap();
            fs::rename(replacement, source.join("payload")).unwrap();
        }
        let before_publication = Arc::new(AtomicUsize::new(0));
        if retry == Retry::RePairAtPublication {
            let peer = alice_keys.load_identity().unwrap().unwrap().device_id();
            let trust_path = bob.path().join("trust.cbor");
            let before_publication = before_publication.clone();
            bob_config.before_publication = Some(Arc::new(move || {
                before_publication.fetch_add(1, Ordering::SeqCst);
                let external = FileTrustStore::open(&trust_path).unwrap();
                let grant = external.get(&peer).unwrap().unwrap();
                let old = external.trust_generation(&peer).unwrap();
                assert!(external.revoke_device(&peer).unwrap());
                external.trust_device(grant).unwrap();
                assert_ne!(old, external.trust_generation(&peer).unwrap());
            }));
        }
        let sender = start_core_with_config(
            alice_keys.load_identity().unwrap().unwrap(),
            Arc::new(FileTrustStore::open(alice.path().join("trust.cbor")).unwrap()),
            alice_config,
        )
        .await
        .unwrap();
        let receiver = start_core_with_config(
            bob_keys.load_identity().unwrap().unwrap(),
            Arc::new(FileTrustStore::open(bob.path().join("trust.cbor")).unwrap()),
            bob_config,
        )
        .await
        .unwrap();
        if crate::resume_integration_test::LAN_ONLY.load(Ordering::SeqCst) {
            for ticket in [
                sender.snapshot().connection_ticket,
                receiver.snapshot().connection_ticket,
            ] {
                let addrs = dropsite_transport::ConnectionTicket::decode_string(&ticket)
                    .unwrap()
                    .direct_addrs;
                assert!(!addrs.is_empty());
                assert!(addrs.iter().all(|addr| !addr.ip().is_loopback()));
            }
        }
        assert_eq!(receiver.budget_snapshot().reserved_staging_bytes, reserved);
        let folder_id = receiver
            .snapshot()
            .resumable_transfers
            .keys()
            .next()
            .unwrap()
            .clone();
        assert!(
            sender
                .snapshot()
                .resumable_transfers
                .contains_key(&folder_id)
        );
        let requested = receiver
            .send(
                3,
                CoreCommand::RetryTransfer {
                    id_hex: folder_id.clone(),
                    ticket: sender.snapshot().connection_ticket,
                },
            )
            .await;
        assert!(requested.accepted, "{requested:?}");
        if retry == Retry::RevokeSenderAtAdmission {
            let peer = bob_keys.load_identity().unwrap().unwrap().device_id();
            crate::folder_resume_review_test::revoke_sender_at_admission(
                &sender,
                peer,
                entered_rx,
                release_tx,
                &destination,
            )
            .await;
            sender.shutdown().await;
            receiver.shutdown().await;
            return;
        }
        if matches!(
            retry,
            Retry::ExternalRevokeSender | Retry::ExternalRevokeStreaming
        ) {
            crate::folder_resume_review_test::external_revoke_stalled_sender(
                &sender,
                bob_keys.load_identity().unwrap().unwrap().device_id(),
                alice.path(),
                entered_rx,
                release_tx,
                &destination,
            )
            .await;
            sender.shutdown().await;
            receiver.shutdown().await;
            return;
        }
        if matches!(
            retry,
            Retry::RevokeReceiverBeforeDecision | Retry::RevokeReceiverAfterDecision
        ) {
            crate::folder_resume_review_test::revoke_receiver_at_admission(
                &receiver,
                alice_keys.load_identity().unwrap().unwrap().device_id(),
                bob.path(),
                entered_rx,
                release_tx,
                retry == Retry::RevokeReceiverAfterDecision,
                &destination,
            )
            .await;
            sender.shutdown().await;
            receiver.shutdown().await;
            return;
        }
        let published = until("folder retry receiver terminal", || {
            receiver.snapshot().terminal_transfers.back().cloned()
        })
        .await;
        let completed = until("folder retry sender terminal", || {
            sender.snapshot().terminal_transfers.back().cloned()
        })
        .await;
        match retry {
            Retry::ReplaceSource | Retry::RePairAtPublication => {
                let reason = if retry == Retry::ReplaceSource {
                    "SourceMutated"
                } else {
                    "TrustRevoked"
                };
                let expected = TransferState::Cancelled {
                    reason: reason.into(),
                };
                assert_eq!(completed.view.state, expected, "{completed:?}");
                assert_eq!(published.view.state, expected, "{published:?}");
                assert!(!destination.exists());
                assert_eq!(
                    before_publication.load(Ordering::SeqCst),
                    usize::from(retry == Retry::RePairAtPublication)
                );
            }
            Retry::Complete
            | Retry::RepairRetained
            | Retry::InterruptedAfterRename
            | Retry::PeerWithoutCapability => {
                if retry == Retry::InterruptedAfterRename {
                    assert!(
                        matches!(
                            published.view.state,
                            TransferState::FinalizedDurabilityUncertain { .. }
                        ),
                        "{published:?}"
                    );
                    assert!(
                        matches!(
                            completed.view.state,
                            TransferState::CompletionUncertain { .. }
                        ),
                        "{completed:?}"
                    );
                    assert!(
                        !receiver
                            .snapshot()
                            .resumable_transfers
                            .contains_key(&folder_id)
                    );
                } else {
                    assert!(
                        matches!(published.view.state, TransferState::Completed { .. }),
                        "{published:?}"
                    );
                    assert!(
                        matches!(completed.view.state, TransferState::Completed { .. }),
                        "{completed:?}"
                    );
                }
                assert_eq!(
                    published.view.resume_payload_bytes,
                    Some(if partial {
                        4 * 1024 * 1024 + 16 * 1024 + SMALL_FILE.len() as u64
                    } else {
                        contents.len() as u64
                    })
                );
                assert_eq!(
                    completed.view.resume_payload_bytes,
                    published.view.resume_payload_bytes
                );
                let payload_bytes = published.view.resume_payload_bytes.unwrap();
                let stream_bytes = published.view.resume_stream_bytes.unwrap();
                assert_eq!(completed.view.resume_stream_bytes, Some(stream_bytes));
                assert!(stream_bytes > payload_bytes);
                eprintln!(
                    "folder retry payload_bytes={payload_bytes} bao_segment_bytes={stream_bytes}"
                );
                assert_eq!(fs::read(destination.join("payload")).unwrap(), contents);
                if partial {
                    for name in ["a-retained", "b-corrupt"] {
                        assert_eq!(fs::read(destination.join(name)).unwrap(), SMALL_FILE);
                    }
                }
                assert!(destination.join("empty-dir").is_dir());
                assert_eq!(fs::metadata(destination.join("zero")).unwrap().len(), 0);
                assert!(!destination.with_file_name("source (1)").exists());
            }
            Retry::RevokeSenderAtAdmission
            | Retry::ExternalRevokeSender
            | Retry::ExternalRevokeStreaming
            | Retry::RevokeReceiverBeforeDecision
            | Retry::RevokeReceiverAfterDecision => unreachable!(),
        }
        assert_eq!(
            store.retain_folders(|_| true).unwrap().len(),
            usize::from(retry == Retry::InterruptedAfterRename)
        );
        assert_eq!(
            receiver.budget_snapshot().reserved_staging_bytes,
            0,
            "{:?}",
            receiver.snapshot().staging_cleanup_errors,
        );
        sender.shutdown().await;
        receiver.shutdown().await;
    }
}
