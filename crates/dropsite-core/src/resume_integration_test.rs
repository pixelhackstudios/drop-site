use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use dropsite_identity::{
    EphemeralSecretStore, FileTrustStore, LocalIdentity, SecretStore, TrustStore,
    TrustedDeviceRecord,
};
use dropsite_transport::{InterfacePolicy, LanTransportConfig};

use crate::{CoreCommand, CoreConfig, TransferState, start_core_with_config};

pub(crate) async fn until<T>(label: &str, mut check: impl FnMut() -> Option<T>) -> T {
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if let Some(value) = check() {
                return value;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {label}"))
}

/// Set only by `resume_offline_lan_test`, which runs alone inside an offline
/// network namespace: peers then bind LAN-class interfaces, not loopback.
pub(crate) static LAN_ONLY: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

pub(crate) fn config(profile: &Path) -> CoreConfig {
    std::fs::create_dir_all(profile.join("receive")).unwrap();
    let lan = LAN_ONLY.load(std::sync::atomic::Ordering::SeqCst);
    let mut config = CoreConfig {
        transport: LanTransportConfig {
            enable_mdns: lan,
            interface_policy: if lan {
                InterfacePolicy::LanOnly
            } else {
                InterfacePolicy::LoopbackOnly
            },
            ..Default::default()
        },
        receive_dir: Some(profile.join("receive")),
        resume_state_dir: Some(profile.to_path_buf()),
        advertise_file_resume: true,
        ..Default::default()
    };
    config.transfer_budgets.min_free_space_bytes = 1024;
    config
}

pub(crate) fn trust(profile: &Path, peer: &LocalIdentity) -> Arc<FileTrustStore> {
    let trust = Arc::new(FileTrustStore::open(profile.join("trust.cbor")).unwrap());
    trust
        .trust_device(TrustedDeviceRecord {
            device_id: peer.device_id(),
            user_id: peer.user_id(),
            device_label: peer.certificate().device_label.clone(),
            trusted_at_unix: 1,
        })
        .unwrap();
    trust
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn core_restarts_both_peers_and_repairs_only_missing_file_payload() {
    interrupted_receive_and_retry(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn core_reconciles_lost_resume_ack_after_bilateral_persistence() {
    interrupted_receive_and_retry(true).await;
}

/// Both Core instances have been shut down after an interrupted initial transfer.
pub(crate) struct Interrupted {
    pub alice: tempfile::TempDir,
    pub bob: tempfile::TempDir,
    pub alice_keys: EphemeralSecretStore,
    pub bob_keys: EphemeralSecretStore,
    pub payload: Vec<u8>,
    pub record: dropsite_transfers::SingleFileResumeCheckpoint,
}

impl Interrupted {
    /// Restart both peers from their persisted identities, trust and resume state.
    pub(crate) async fn restart_with(
        &self,
        receiver_trust: Arc<dyn TrustStore>,
        receiver_config: CoreConfig,
    ) -> (crate::CoreHandle, crate::CoreHandle) {
        let sender = start_core_with_config(
            self.alice_keys.load_identity().unwrap().unwrap(),
            Arc::new(FileTrustStore::open(self.alice.path().join("trust.cbor")).unwrap()),
            config(self.alice.path()),
        )
        .await
        .unwrap();
        let receiver = start_core_with_config(
            self.bob_keys.load_identity().unwrap().unwrap(),
            receiver_trust,
            receiver_config,
        )
        .await
        .unwrap();
        (sender, receiver)
    }

    pub(crate) async fn restart(&self) -> (crate::CoreHandle, crate::CoreHandle) {
        let trust = FileTrustStore::open(self.bob.path().join("trust.cbor")).unwrap();
        self.restart_with(Arc::new(trust), config(self.bob.path()))
            .await
    }
}

async fn interrupted_receive_and_retry(lose_ack: bool) {
    let interrupted = interrupt(lose_ack).await;
    let (sender, receiver) = interrupted.restart().await;
    let Interrupted {
        bob,
        payload,
        record,
        ..
    } = &interrupted;
    let id = record.commitment.id;

    assert_eq!(receiver.retained_resume_count().await, 1);
    if !lose_ack {
        let runtime = receiver.shared_for_test();
        let reserved = receiver.budget_snapshot().reserved_staging_bytes;
        let mut permits = Vec::new();
        while let Ok(permit) = runtime.budgets.try_acquire_open_file() {
            permits.push(permit);
        }
        let ticket = receiver.snapshot().connection_ticket;
        let failed = sender.retry_file(&ticket, id).await;
        assert!(!matches!(failed, Ok(TransferState::Completed { .. })));
        until("failed retry terminal", || {
            receiver.snapshot().terminal_transfers.back().cloned()
        })
        .await;
        assert_eq!(receiver.retained_resume_count().await, 1);
        assert_eq!(receiver.budget_snapshot().reserved_staging_bytes, reserved);
        drop(permits);

        let stage = bob
            .path()
            .join("receive/.dropsite-staging")
            .join(&record.staging_key);
        for (index, file) in ["payload.part", "proof.part"].into_iter().enumerate() {
            let original = stage.join(file);
            let parked = stage.join("parked");
            std::fs::rename(&original, &parked).unwrap();
            let failed = sender.retry_file(&ticket, id).await;
            assert!(!matches!(failed, Ok(TransferState::Completed { .. })));
            until("failed reopen terminal", || {
                (receiver.snapshot().terminal_transfers.len() == index + 2).then_some(())
            })
            .await;
            assert_eq!(receiver.retained_resume_count().await, 1);
            assert_eq!(receiver.budget_snapshot().reserved_staging_bytes, reserved);
            std::fs::rename(parked, original).unwrap();
        }
    }
    let state = sender
        .retry_file(&receiver.snapshot().connection_ticket, id)
        .await
        .unwrap();
    assert!(
        matches!(state, TransferState::Completed { .. }),
        "{state:?}"
    );
    assert_eq!(
        &std::fs::read(bob.path().join("receive/payload.bin")).unwrap(),
        payload
    );
    let terminal = until("retry terminal", || {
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
        Some(payload.len() as u64 - record.checkpointed_prefix),
    );
    let id_hex = Some(hex::encode(id.0));
    assert_eq!(terminal.view.resume_id_hex, id_hex);
    let sent = sender
        .snapshot()
        .terminal_transfers
        .back()
        .cloned()
        .unwrap();
    assert_eq!(sent.view.resume_id_hex, id_hex);
    assert_eq!(receiver.retained_resume_count().await, 0);
    assert_eq!(receiver.budget_snapshot().reserved_staging_bytes, 0);
    sender.shutdown().await;
    receiver.shutdown().await;
}

pub(crate) async fn interrupt(lose_ack: bool) -> Interrupted {
    let alice = tempfile::tempdir().unwrap();
    let bob = tempfile::tempdir().unwrap();
    let alice_id = LocalIdentity::generate("alice").unwrap();
    let bob_id = LocalIdentity::generate("bob").unwrap();
    let alice_keys = EphemeralSecretStore::new();
    let bob_keys = EphemeralSecretStore::new();
    alice_keys.save_identity(&alice_id).unwrap();
    bob_keys.save_identity(&bob_id).unwrap();
    let alice_trust = trust(alice.path(), &bob_id);
    let bob_trust = trust(bob.path(), &alice_id);
    let mut sender_config = config(alice.path());
    sender_config.stream_io_fault_hooks.read_delay_ms = 25;
    let sender = start_core_with_config(alice_id, alice_trust.clone(), sender_config)
        .await
        .unwrap();
    let mut receiver_config = config(bob.path());
    receiver_config.reset_before_resume_ack = lose_ack;
    let receiver = start_core_with_config(bob_id, bob_trust.clone(), receiver_config)
        .await
        .unwrap();

    let payload = (0..16 * 1024 * 1024)
        .map(|i| (i % 251) as u8)
        .collect::<Vec<_>>();
    let source_path = alice.path().join("payload.bin");
    std::fs::write(&source_path, &payload).unwrap();
    let sent = sender
        .send(
            1,
            CoreCommand::SendFile {
                ticket: receiver.snapshot().connection_ticket,
                source_path,
            },
        )
        .await;
    assert!(sent.accepted, "{sent:?}");
    let offered = until("offer", || {
        assert!(
            sender.snapshot().terminal_transfers.is_empty(),
            "{:?}",
            sender.snapshot().terminal_transfers
        );
        receiver
            .snapshot()
            .pending_transfer_offers
            .keys()
            .next()
            .copied()
    })
    .await;
    assert!(
        receiver
            .send(
                1,
                CoreCommand::RespondToTransferOffer {
                    local_id: offered,
                    accept: true,
                }
            )
            .await
            .accepted
    );
    if lose_ack {
        until("sender observed lost ACK", || {
            sender.snapshot().terminal_transfers.back().cloned()
        })
        .await;
    } else {
        until("checkpoint", || {
            assert!(
                receiver.snapshot().terminal_transfers.is_empty(),
                "receiver terminal: {:?}; sender terminal: {:?}",
                receiver.snapshot().terminal_transfers,
                sender.snapshot().terminal_transfers
            );
            receiver
                .snapshot()
                .active_transfers
                .get(&offered)
                .filter(|v| v.bytes_transferred >= 5 * 1024 * 1024)
                .map(|_| ())
        })
        .await;
    }
    sender.shutdown().await;
    let sender_runtime = Arc::downgrade(&sender.shared_for_test());
    drop(sender);
    until("sender exit", || {
        sender_runtime.upgrade().is_none().then_some(())
    })
    .await;
    until("receiver terminal", || {
        receiver
            .snapshot()
            .terminal_transfers
            .back()
            .filter(|record| record.view.local_id == offered)
            .cloned()
    })
    .await;
    let runtime = receiver.shared_for_test();
    let claims = runtime.retained_resumes.lock().await;
    let record = claims
        .values()
        .next()
        .expect("live retained checkpoint")
        .record
        .clone();
    if lose_ack {
        assert_eq!(record.checkpointed_prefix, 0);
    } else {
        // Checkpoints fire at 4 MiB or 2 s (D3), so on a slow host a time
        // flush can land before 4 MiB and shift later batch boundaries
        // (4,145,152 bytes under a 15% CPU quota). The fixture needs a
        // nonzero, group-aligned durable prefix short of the file.
        assert!(record.checkpointed_prefix > 0);
        assert!(record.checkpointed_prefix.is_multiple_of(16 * 1024));
    }
    assert!(record.checkpointed_prefix < payload.len() as u64);
    drop(claims);
    let receiver_runtime = Arc::downgrade(&runtime);
    drop(runtime);
    receiver.shutdown().await;
    drop(receiver);
    until("receiver exit", || {
        receiver_runtime.upgrade().is_none().then_some(())
    })
    .await;

    Interrupted {
        alice,
        bob,
        alice_keys,
        bob_keys,
        payload,
        record,
    }
}
