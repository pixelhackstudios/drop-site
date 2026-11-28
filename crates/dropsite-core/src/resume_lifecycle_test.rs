//! Core retained-transfer lifecycle (acceptance items H, J, K).

use std::sync::atomic::Ordering;

use dropsite_identity::{FileTrustStore, TrustStore};

use crate::resume_integration_test::{Interrupted, interrupt, until};
use crate::{CoreCommand, CoreHandle, TransferDirection, TransferState};

fn id_hex(interrupted: &Interrupted) -> String {
    hex::encode(interrupted.record.commitment.id.0)
}

fn stage(interrupted: &Interrupted) -> std::path::PathBuf {
    interrupted
        .bob
        .path()
        .join("receive/.dropsite-staging")
        .join(&interrupted.record.staging_key)
}

async fn roles(core: &CoreHandle) -> Vec<TransferDirection> {
    core.snapshot()
        .resumable_transfers
        .values()
        .map(|view| view.role)
        .collect()
}

/// Revoke and re-pair `peer` in a profile's trust store, as another process would.
fn repair(profile: &std::path::Path, peer: &dropsite_identity::DeviceId) {
    let other_process = FileTrustStore::open(profile.join("trust.cbor")).unwrap();
    let record = other_process.get(peer).unwrap().unwrap();
    assert!(other_process.revoke_device(peer).unwrap());
    other_process.trust_device(record).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn receiver_intent_retries_through_the_original_sender() {
    let interrupted = interrupt(false).await;
    let (sender, receiver) = interrupted.restart().await;
    let id = id_hex(&interrupted);
    let view = until("receiver projection", || {
        receiver.snapshot().resumable_transfers.get(&id).cloned()
    })
    .await;
    assert_eq!(view.role, TransferDirection::Inbound);
    assert_eq!(view.peer_device_id, interrupted.record.commitment.sender);
    assert_eq!(
        view.checkpointed_bytes,
        Some(interrupted.record.checkpointed_prefix)
    );
    until("sender projection", || {
        sender.snapshot().resumable_transfers.get(&id).cloned()
    })
    .await;
    assert_eq!(roles(&sender).await, vec![TransferDirection::Outbound]);

    let requested = receiver
        .send(
            1,
            CoreCommand::RetryTransfer {
                id_hex: id.clone(),
                ticket: sender.snapshot().connection_ticket,
            },
        )
        .await;
    assert!(requested.accepted, "{requested:?}");
    let terminal = until("receiver completion", || {
        receiver
            .snapshot()
            .terminal_transfers
            .back()
            .filter(|record| matches!(record.view.state, TransferState::Completed { .. }))
            .cloned()
    })
    .await;
    assert_eq!(
        terminal.view.resume_payload_bytes,
        Some(interrupted.payload.len() as u64 - interrupted.record.checkpointed_prefix)
    );
    assert_eq!(
        &std::fs::read(interrupted.bob.path().join("receive/payload.bin")).unwrap(),
        &interrupted.payload
    );
    until("projections cleared", || {
        (receiver.snapshot().resumable_transfers.is_empty()
            && sender.snapshot().resumable_transfers.is_empty())
        .then_some(())
    })
    .await;
    assert_eq!(receiver.budget_snapshot().reserved_staging_bytes, 0);
    sender.shutdown().await;
    receiver.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_sender_retries_coalesce_into_one_attempt() {
    let interrupted = interrupt(false).await;
    let (sender, receiver) = interrupted.restart().await;
    let ticket = receiver.snapshot().connection_ticket;
    let id = interrupted.record.commitment.id;
    let (first, second) = tokio::join!(
        sender.retry_file(&ticket, id),
        sender.retry_file(&ticket, id)
    );
    let completed = [&first, &second]
        .into_iter()
        .filter(|result| matches!(result, Ok(TransferState::Completed { .. })))
        .count();
    let coalesced = [&first, &second]
        .into_iter()
        .filter(|result| {
            matches!(result, Err(error) if error.to_string().contains("already in progress"))
        })
        .count();
    assert_eq!((completed, coalesced), (1, 1), "{first:?} {second:?}");
    sender.shutdown().await;
    receiver.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn discard_durably_releases_both_peers() {
    let interrupted = interrupt(false).await;
    let (sender, receiver) = interrupted.restart().await;
    let id = id_hex(&interrupted);
    until("projections", || {
        (receiver.snapshot().resumable_transfers.contains_key(&id)
            && sender.snapshot().resumable_transfers.contains_key(&id))
        .then_some(())
    })
    .await;
    let discarded = receiver
        .send(1, CoreCommand::DiscardResumable { id_hex: id.clone() })
        .await;
    assert!(discarded.accepted, "{discarded:?}");
    assert_eq!(receiver.retained_resume_count().await, 0);
    assert_eq!(receiver.budget_snapshot().reserved_staging_bytes, 0);
    assert!(!stage(&interrupted).exists());
    assert!(receiver.snapshot().resumable_transfers.is_empty());
    let refused = sender
        .retry_file(
            &receiver.snapshot().connection_ticket,
            interrupted.record.commitment.id,
        )
        .await;
    assert!(
        !matches!(refused, Ok(TransferState::Completed { .. })),
        "{refused:?}"
    );
    let discarded = sender
        .send(2, CoreCommand::DiscardResumable { id_hex: id.clone() })
        .await;
    assert!(discarded.accepted, "{discarded:?}");
    assert!(sender.snapshot().resumable_transfers.is_empty());
    sender.shutdown().await;
    receiver.shutdown().await;
    drop((sender, receiver));

    let (sender, receiver) = interrupted.restart().await;
    crate::resume_lifecycle::sweep_once(&sender.shared_for_test()).await;
    crate::resume_lifecycle::sweep_once(&receiver.shared_for_test()).await;
    assert_eq!(receiver.retained_resume_count().await, 0);
    assert!(receiver.snapshot().resumable_transfers.is_empty());
    assert!(sender.snapshot().resumable_transfers.is_empty());
    sender.shutdown().await;
    receiver.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn expiry_releases_both_peers_while_running() {
    let interrupted = interrupt(false).await;
    let (sender, receiver) = interrupted.restart().await;
    assert_eq!(receiver.retained_resume_count().await, 1);
    for core in [&sender, &receiver] {
        let shared = core.shared_for_test();
        shared
            .config
            .resume_clock_offset_secs
            .store(24 * 60 * 60 + 1, Ordering::SeqCst);
        crate::resume_lifecycle::sweep_once(&shared).await;
    }
    assert_eq!(receiver.retained_resume_count().await, 0);
    assert_eq!(receiver.budget_snapshot().reserved_staging_bytes, 0);
    assert!(!stage(&interrupted).exists());
    assert!(receiver.snapshot().resumable_transfers.is_empty());
    assert!(sender.snapshot().resumable_transfers.is_empty());
    sender.shutdown().await;
    receiver.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revocation_and_repairing_release_dormant_state_on_both_peers() {
    let interrupted = interrupt(false).await;
    let (sender, receiver) = interrupted.restart().await;
    let id = id_hex(&interrupted);
    until("projections", || {
        (receiver.snapshot().resumable_transfers.contains_key(&id)
            && sender.snapshot().resumable_transfers.contains_key(&id))
        .then_some(())
    })
    .await;
    repair(
        interrupted.bob.path(),
        &interrupted.record.commitment.sender,
    );
    repair(
        interrupted.alice.path(),
        &interrupted.record.commitment.receiver,
    );
    crate::resume_lifecycle::sweep_once(&receiver.shared_for_test()).await;
    crate::resume_lifecycle::sweep_once(&sender.shared_for_test()).await;
    assert_eq!(receiver.retained_resume_count().await, 0);
    assert_eq!(receiver.budget_snapshot().reserved_staging_bytes, 0);
    assert!(!stage(&interrupted).exists());
    assert!(sender.snapshot().resumable_transfers.is_empty());
    sender.shutdown().await;
    receiver.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_discard_stays_charged_until_a_retry_succeeds() {
    let interrupted = interrupt(false).await;
    let (sender, receiver) = interrupted.restart().await;
    let reserved = receiver.budget_snapshot().reserved_staging_bytes;
    assert!(reserved > 0);
    let payload = stage(&interrupted).join("payload.part");
    std::fs::remove_file(&payload).unwrap();
    std::fs::create_dir(&payload).unwrap();
    std::fs::write(payload.join("obstacle"), b"x").unwrap();
    let discarded = receiver
        .send(
            1,
            CoreCommand::DiscardResumable {
                id_hex: id_hex(&interrupted),
            },
        )
        .await;
    assert!(discarded.accepted, "{discarded:?}");
    assert!(
        discarded
            .message
            .starts_with(crate::DISCARD_CLEANUP_PENDING),
        "{discarded:?}"
    );
    let shared = receiver.shared_for_test();
    // A concurrent sweep may briefly hold the failure while retrying it.
    for _ in 0..200 {
        if shared.failed_discards.lock().await.len() == 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(shared.failed_discards.lock().await.len(), 1);
    assert_eq!(receiver.budget_snapshot().reserved_staging_bytes, reserved);
    assert!(!receiver.snapshot().staging_cleanup_errors.is_empty());
    assert!(!stage(&interrupted).join("resume.cbor").exists());

    std::fs::remove_dir_all(&payload).unwrap();
    crate::resume_lifecycle::sweep_once(&shared).await;
    until("retried discard", || {
        (receiver.budget_snapshot().reserved_staging_bytes == 0).then_some(())
    })
    .await;
    assert!(shared.failed_discards.lock().await.is_empty());
    assert_eq!(receiver.budget_snapshot().reserved_staging_bytes, 0);
    assert!(!stage(&interrupted).exists());
    sender.shutdown().await;
    receiver.shutdown().await;
}

/// A receiver's explicit cancel ends eligibility on both peers. A sender
/// record left behind would occupy one of the peer's two retained slots for
/// the full eligibility period.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn receiver_cancel_ends_sender_eligibility() {
    use crate::resume_integration_test::{config, trust};
    use crate::start_core_with_config;
    use dropsite_identity::LocalIdentity;

    let alice = tempfile::tempdir().unwrap();
    let bob = tempfile::tempdir().unwrap();
    let (alice_id, bob_id) = (
        LocalIdentity::generate("alice").unwrap(),
        LocalIdentity::generate("bob").unwrap(),
    );
    let alice_trust = trust(alice.path(), &bob_id);
    let bob_trust = trust(bob.path(), &alice_id);
    let mut sender_config = config(alice.path());
    sender_config.stream_io_fault_hooks.read_delay_ms = 10;
    let sender = start_core_with_config(alice_id, alice_trust, sender_config)
        .await
        .unwrap();
    let receiver = start_core_with_config(bob_id, bob_trust, config(bob.path()))
        .await
        .unwrap();
    let source = alice.path().join("payload.bin");
    std::fs::write(&source, vec![1u8; 16 * 1024 * 1024]).unwrap();
    let sent = sender
        .send(
            1,
            CoreCommand::SendFile {
                ticket: receiver.snapshot().connection_ticket,
                source_path: source,
            },
        )
        .await;
    assert!(sent.accepted, "{sent:?}");
    let offered = until("offer", || {
        receiver
            .snapshot()
            .pending_transfer_offers
            .keys()
            .next()
            .copied()
    })
    .await;
    receiver
        .send(
            2,
            CoreCommand::RespondToTransferOffer {
                local_id: offered,
                accept: true,
            },
        )
        .await;
    until("payload", || {
        receiver
            .snapshot()
            .active_transfers
            .get(&offered)
            .filter(|view| view.bytes_transferred > 0)
            .map(|_| ())
    })
    .await;
    assert!(
        receiver
            .send(3, CoreCommand::CancelTransfer { local_id: offered })
            .await
            .accepted
    );
    until("sender terminal", || {
        sender.snapshot().terminal_transfers.back().cloned()
    })
    .await;
    crate::resume_lifecycle::sweep_once(&sender.shared_for_test()).await;
    crate::resume_lifecycle::sweep_once(&receiver.shared_for_test()).await;
    assert_eq!(roles(&sender).await, Vec::<TransferDirection>::new());
    assert_eq!(roles(&receiver).await, Vec::<TransferDirection>::new());
    assert_eq!(receiver.budget_snapshot().reserved_staging_bytes, 0);
    sender.shutdown().await;
    receiver.shutdown().await;
}

/// A user cancels a retry while the receiver is still activating the retained
/// stage. The explicit cancel ends eligibility: the attempt is cancelled, the
/// stage and its reservation are released, and nothing is published.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn user_cancel_during_retry_activation_ends_eligibility() {
    let interrupted = interrupt(false).await;
    let mut receiver_config = crate::resume_integration_test::config(interrupted.bob.path());
    receiver_config.retry_activation_delay = std::time::Duration::from_millis(500);
    let trust = FileTrustStore::open(interrupted.bob.path().join("trust.cbor")).unwrap();
    let (sender, receiver) = interrupted
        .restart_with(std::sync::Arc::new(trust), receiver_config)
        .await;
    let ticket = receiver.snapshot().connection_ticket;
    let id = interrupted.record.commitment.id;
    let retry = tokio::spawn({
        let sender_shared = sender.shared_for_test();
        async move {
            let ticket = dropsite_transport::ConnectionTicket::decode_string(&ticket).unwrap();
            crate::resume_retry_send::send_retry(sender_shared, ticket, id).await
        }
    });
    let shared = receiver.shared_for_test();
    let local_id = until("registered activation", || {
        let registry = shared.transfer_registry.try_lock().ok()?;
        registry
            .single_file_trust_targets()
            .first()
            .map(|(local_id, ..)| *local_id)
    })
    .await;
    assert_eq!(
        receiver.retained_resume_count().await,
        0,
        "claim is activating"
    );
    let cancelled = receiver
        .send(9, CoreCommand::CancelTransfer { local_id })
        .await;
    assert!(cancelled.accepted, "{cancelled:?}");
    let state = retry.await.unwrap();
    assert!(
        !matches!(state, Ok(TransferState::Completed { .. })),
        "{state:?}"
    );
    let terminal = until("receiver terminal", || {
        receiver.snapshot().terminal_transfers.back().cloned()
    })
    .await;
    assert_eq!(
        terminal.view.state,
        TransferState::Cancelled {
            reason: "UserCancelled".into()
        }
    );
    until("receiver released", || {
        (receiver.budget_snapshot().reserved_staging_bytes == 0).then_some(())
    })
    .await;
    assert_eq!(receiver.retained_resume_count().await, 0);
    assert!(!stage(&interrupted).exists());
    assert!(!interrupted.bob.path().join("receive/payload.bin").exists());
    crate::resume_commands::publish_resumable(&sender.shared_for_test()).await;
    assert!(
        sender.snapshot().resumable_transfers.is_empty(),
        "the sender must learn that eligibility ended: {:?}",
        sender.snapshot().resumable_transfers
    );
    sender.shutdown().await;
    receiver.shutdown().await;
}

/// Two sender Cores sharing one profile and identity, as two CLI processes
/// would, each with its own process-local retry guard, retry the same durable
/// ID at once. The receiver's exclusive stage claim admits one attempt; the
/// file is published exactly once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_retries_from_independent_sender_cores_publish_once() {
    use dropsite_identity::SecretStore;
    let interrupted = interrupt(false).await;
    let (sender, receiver) = interrupted.restart().await;
    let second = crate::start_core_with_config(
        interrupted.alice_keys.load_identity().unwrap().unwrap(),
        std::sync::Arc::new(
            FileTrustStore::open(interrupted.alice.path().join("trust.cbor")).unwrap(),
        ),
        crate::resume_integration_test::config(interrupted.alice.path()),
    )
    .await
    .unwrap();
    let ticket = receiver.snapshot().connection_ticket;
    let id = interrupted.record.commitment.id;
    let (first, other) = tokio::join!(
        sender.retry_file(&ticket, id),
        second.retry_file(&ticket, id)
    );
    let completed = [&first, &other]
        .iter()
        .filter(|state| matches!(state, Ok(TransferState::Completed { .. })))
        .count();
    assert_eq!(completed, 1, "first: {first:?}; other: {other:?}");
    let receive = interrupted.bob.path().join("receive");
    let published = std::fs::read_dir(&receive)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
        .count();
    assert_eq!(published, 1);
    assert_eq!(
        std::fs::read(receive.join("payload.bin")).unwrap(),
        interrupted.payload
    );
    assert_eq!(receiver.retained_resume_count().await, 0);
    second.shutdown().await;
    sender.shutdown().await;
    receiver.shutdown().await;
}
