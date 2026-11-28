//! Ordinary-transfer fallback when resume retention is exhausted (owner
//! decision D4). Each transfer is interrupted mid-stream to show that no
//! resume state was committed on either side.

use std::time::{SystemTime, UNIX_EPOCH};

use dropsite_identity::{LocalIdentity, TrustStore};
use dropsite_protocol::file_resume::{FileResumeCommitment, FileResumeId};
use dropsite_transfers::{SenderResumeRecord, SenderResumeStore};

use crate::resume_integration_test::{config, trust, until};
use crate::{CoreCommand, CoreHandle, start_core_with_config};

const MIB: u64 = 1024 * 1024;

struct Peers {
    alice: tempfile::TempDir,
    bob: tempfile::TempDir,
    sender: CoreHandle,
    receiver: CoreHandle,
}

async fn peers(prefill_sender: bool, receiver_exhausted: bool) -> Peers {
    let alice = tempfile::tempdir().unwrap();
    let bob = tempfile::tempdir().unwrap();
    let alice_id = LocalIdentity::generate("alice").unwrap();
    let bob_id = LocalIdentity::generate("bob").unwrap();
    let alice_trust = trust(alice.path(), &bob_id);
    let bob_trust = trust(bob.path(), &alice_id);
    if prefill_sender {
        // Fill Alice's per-peer retention with two eligible records for Bob.
        let store = SenderResumeStore::open(alice.path()).unwrap();
        let generation = alice_trust
            .trust_generation(&bob_id.device_id())
            .unwrap()
            .unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        for index in 0..2u8 {
            store
                .create(&SenderResumeRecord {
                    commitment: FileResumeCommitment {
                        id: FileResumeId([index + 1; 16]),
                        sender: alice_id.device_id(),
                        receiver: bob_id.device_id(),
                        file_name: format!("retained-{index}.bin"),
                        total_bytes: MIB,
                        bao_root: [index; 32],
                    },
                    receiver_trust_generation: generation,
                    source_path: alice.path().join(format!("retained-{index}.bin")),
                    accepted_at_unix: now,
                })
                .unwrap();
        }
    }
    let mut sender_config = config(alice.path());
    sender_config.stream_io_fault_hooks.read_delay_ms = 25;
    let sender = start_core_with_config(alice_id, alice_trust, sender_config)
        .await
        .unwrap();
    let mut receiver_config = config(bob.path());
    receiver_config.receiver_resume_capacity_exhausted = receiver_exhausted;
    let receiver = start_core_with_config(bob_id, bob_trust, receiver_config)
        .await
        .unwrap();
    Peers {
        alice,
        bob,
        sender,
        receiver,
    }
}

/// Send 16 MiB, wait until it streams, check the fallback status on both
/// peers, then interrupt the sender.
async fn interrupted_fallback(peers: &Peers, expected: &str) {
    let source = peers.alice.path().join("payload.bin");
    std::fs::write(&source, vec![5u8; (16 * MIB) as usize]).unwrap();
    let sent = peers
        .sender
        .send(
            1,
            CoreCommand::SendFile {
                ticket: peers.receiver.snapshot().connection_ticket,
                source_path: source,
            },
        )
        .await;
    assert!(sent.accepted, "{sent:?}");
    let offered = until("offer", || {
        peers
            .receiver
            .snapshot()
            .pending_transfer_offers
            .keys()
            .next()
            .copied()
    })
    .await;
    assert!(
        peers
            .receiver
            .send(
                2,
                CoreCommand::RespondToTransferOffer {
                    local_id: offered,
                    accept: true,
                },
            )
            .await
            .accepted
    );
    let receiving = until("streaming without resume", || {
        assert!(
            peers.receiver.snapshot().terminal_transfers.is_empty(),
            "{:?}",
            peers.receiver.snapshot().terminal_transfers
        );
        peers
            .receiver
            .snapshot()
            .active_transfers
            .get(&offered)
            .filter(|view| view.bytes_transferred >= MIB)
            .cloned()
    })
    .await;
    assert_eq!(receiving.resume_fallback.as_deref(), Some(expected));
    let sending = peers
        .sender
        .snapshot()
        .active_transfers
        .values()
        .next()
        .cloned()
        .unwrap();
    assert_eq!(sending.resume_fallback.as_deref(), Some(expected));
    peers.sender.shutdown().await;
    until("receiver terminal", || {
        peers.receiver.snapshot().terminal_transfers.back().cloned()
    })
    .await;
    assert_eq!(peers.receiver.retained_resume_count().await, 0);
    let staging = peers.bob.path().join("receive/.dropsite-staging");
    // The coordination lock file persists; stages are directories.
    let stages = std::fs::read_dir(&staging)
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
                .count()
        })
        .unwrap_or(0);
    assert_eq!(stages, 0, "an ordinary interrupted stage is not retained");
    peers.receiver.shutdown().await;
}

fn sender_record_ids(profile: &std::path::Path) -> Vec<FileResumeId> {
    let mut ids = SenderResumeStore::open(profile)
        .unwrap()
        .retain(|_| true)
        .unwrap()
        .into_iter()
        .map(|record| record.commitment.id)
        .collect::<Vec<_>>();
    ids.sort_by_key(|id| id.0);
    ids
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sender_at_retention_limit_falls_back_to_an_ordinary_transfer() {
    let peers = peers(true, false).await;
    interrupted_fallback(&peers, "sender resume capacity reached").await;
    assert_eq!(
        sender_record_ids(peers.alice.path()),
        vec![FileResumeId([1; 16]), FileResumeId([2; 16])],
        "existing retained transfers are never evicted for a new one"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn receiver_at_retention_limit_declines_and_the_sender_removes_its_record() {
    let peers = peers(false, true).await;
    interrupted_fallback(&peers, "receiver resume capacity reached").await;
    assert!(sender_record_ids(peers.alice.path()).is_empty());
}

/// The sender persists its record before `Commit` is transmitted. A failure
/// between the two leaves a sender-only record: the receiver holds nothing,
/// a retry cannot publish, and the record stays bounded until discarded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failure_after_sender_persistence_before_commit_leaves_no_receiver_state() {
    let alice = tempfile::tempdir().unwrap();
    let bob = tempfile::tempdir().unwrap();
    let alice_id = LocalIdentity::generate("alice").unwrap();
    let bob_id = LocalIdentity::generate("bob").unwrap();
    let alice_trust = trust(alice.path(), &bob_id);
    let bob_trust = trust(bob.path(), &alice_id);
    let mut sender_config = config(alice.path());
    sender_config.reset_before_resume_commit = true;
    let sender = start_core_with_config(alice_id, alice_trust, sender_config)
        .await
        .unwrap();
    let receiver = start_core_with_config(bob_id, bob_trust, config(bob.path()))
        .await
        .unwrap();
    let source = alice.path().join("payload.bin");
    std::fs::write(&source, vec![8u8; MIB as usize]).unwrap();
    let ticket = receiver.snapshot().connection_ticket;
    assert!(
        sender
            .send(
                1,
                CoreCommand::SendFile {
                    ticket: ticket.clone(),
                    source_path: source
                }
            )
            .await
            .accepted
    );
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
    until("both terminal", || {
        (!sender.snapshot().terminal_transfers.is_empty()
            && !receiver.snapshot().terminal_transfers.is_empty())
        .then_some(())
    })
    .await;
    let ids = sender_record_ids(alice.path());
    assert_eq!(ids.len(), 1, "the record is durable before Commit is sent");
    assert_eq!(receiver.retained_resume_count().await, 0);
    assert_eq!(receiver.budget_snapshot().reserved_staging_bytes, 0);

    let retried = sender.retry_file(&ticket, ids[0]).await;
    assert!(
        !matches!(retried, Ok(crate::TransferState::Completed { .. })),
        "{retried:?}"
    );
    assert_eq!(receiver.retained_resume_count().await, 0);
    assert!(!bob.path().join("receive/payload.bin").exists());

    let discarded = sender
        .send(
            3,
            CoreCommand::DiscardResumable {
                id_hex: hex::encode(ids[0].0),
            },
        )
        .await;
    assert!(discarded.accepted, "{discarded:?}");
    assert!(sender_record_ids(alice.path()).is_empty());
    sender.shutdown().await;
    receiver.shutdown().await;
}
