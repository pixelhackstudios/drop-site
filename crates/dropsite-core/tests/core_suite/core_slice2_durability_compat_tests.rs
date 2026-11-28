use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use dropsite_core::{
    CoreCommand, CoreConfig, CoreEvent, DurabilityLevel, TransferBudgetConfig, TransferState,
    start_core_with_config,
};
use dropsite_identity::{FileTrustStore, LocalIdentity, TrustStore, TrustedDeviceRecord};
use dropsite_transfers::{
    ConfinedReceiveRoot, FinalizeFaultHooks, FinalizeOutcome, ResourceBudgetManager,
    finalize_transfer_durable_with_hooks, stream_blake3_file,
};
use dropsite_transport::{InterfacePolicy, LanTransportConfig};

fn loopback_cfg() -> LanTransportConfig {
    LanTransportConfig {
        enable_mdns: false,
        interface_policy: InterfacePolicy::LoopbackOnly,
        ..Default::default()
    }
}

fn trust_pair(a: &LocalIdentity, ta: &FileTrustStore, b: &LocalIdentity, tb: &FileTrustStore) {
    ta.trust_device(TrustedDeviceRecord {
        device_id: b.device_id(),
        user_id: b.user_id(),
        device_label: b.certificate().device_label.clone(),
        trusted_at_unix: 1,
    })
    .unwrap();
    tb.trust_device(TrustedDeviceRecord {
        device_id: a.device_id(),
        user_id: a.user_id(),
        device_label: a.certificate().device_label.clone(),
        trusted_at_unix: 1,
    })
    .unwrap();
}

async fn wait_offer_id(ev: &mut tokio::sync::broadcast::Receiver<CoreEvent>) -> u64 {
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if let Ok(CoreEvent::TransferOfferReceived { local_id, .. }) = ev.recv().await {
                return local_id;
            }
        }
    })
    .await
    .expect("timed out waiting for TransferOfferReceived")
}

async fn wait_terminal(ev: &mut tokio::sync::broadcast::Receiver<CoreEvent>) -> TransferState {
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if let Ok(CoreEvent::TransferTerminal { state, .. }) = ev.recv().await {
                return state;
            }
        }
    })
    .await
    .expect("timed out waiting for TransferTerminal")
}

/// P1-01 regression: when receiver finalization hits `DirectoryAndFileSyncedWithoutFullBarrier`,
/// a negotiated v1 peer (historical M1.2) receives the conservative wire-compatible
/// `FileFlushedDirectorySyncUnavailable`, a negotiated v2 peer receives the exact variant, and the
/// receiver preserves exact local durability in `CoreSnapshot` in both cases.
#[tokio::test]
async fn test_p1_01_durability_wire_downgrade_on_v1_and_exact_on_v2() {
    let src_dir = tempfile::tempdir().unwrap();
    let recv_dir = tempfile::tempdir().unwrap();
    let src_path = src_dir.path().join("compat.bin");
    std::fs::write(&src_path, b"m1.2-wire-durability-compat-payload").unwrap();

    let id_v1 = LocalIdentity::generate("legacy-v1-sender").unwrap();
    let id_v2 = LocalIdentity::generate("modern-v2-sender").unwrap();
    let id_rx = LocalIdentity::generate("modern-receiver").unwrap();
    let (trust_v1, trust_v2, trust_rx) = (
        Arc::new(FileTrustStore::ephemeral()),
        Arc::new(FileTrustStore::ephemeral()),
        Arc::new(FileTrustStore::ephemeral()),
    );
    trust_pair(&id_v1, &trust_v1, &id_rx, &trust_rx);
    trust_pair(&id_v2, &trust_v2, &id_rx, &trust_rx);

    let rx_cfg = CoreConfig {
        transport: loopback_cfg(),
        receive_dir: Some(recv_dir.path().to_path_buf()),
        enable_protocol_v2: true,
        transfer_budgets: TransferBudgetConfig {
            min_free_space_bytes: 1024,
            ..Default::default()
        },
        finalize_fault_hooks: FinalizeFaultHooks {
            force_durability_override: Some(
                DurabilityLevel::DirectoryAndFileSyncedWithoutFullBarrier,
            ),
            ..Default::default()
        },
        ..CoreConfig::default()
    };
    let v1_cfg = CoreConfig {
        transport: loopback_cfg(),
        enable_protocol_v2: false,
        transfer_budgets: TransferBudgetConfig {
            min_free_space_bytes: 1024,
            ..Default::default()
        },
        ..CoreConfig::default()
    };
    let v2_cfg = CoreConfig {
        transport: loopback_cfg(),
        enable_protocol_v2: true,
        transfer_budgets: TransferBudgetConfig {
            min_free_space_bytes: 1024,
            ..Default::default()
        },
        ..CoreConfig::default()
    };

    let core_rx = start_core_with_config(id_rx, trust_rx, rx_cfg)
        .await
        .unwrap();
    let core_v1 = start_core_with_config(id_v1, trust_v1, v1_cfg)
        .await
        .unwrap();
    let core_v2 = start_core_with_config(id_v2, trust_v2, v2_cfg)
        .await
        .unwrap();
    let ticket_rx = core_rx.snapshot().connection_ticket;
    let (mut ev_rx, mut ev_v1, mut ev_v2) = (
        core_rx.subscribe(),
        core_v1.subscribe(),
        core_v2.subscribe(),
    );

    // On Linux/macOS, combining native directory sync with the override yields
    // `DirectoryAndFileSyncedWithoutFullBarrier`. On Windows, directory sync is natively
    // `FileFlushedDirectorySyncUnavailable`, and the override must never promote a weaker level.
    let expected_local = if cfg!(windows) {
        DurabilityLevel::FileFlushedDirectorySyncUnavailable
    } else {
        DurabilityLevel::DirectoryAndFileSyncedWithoutFullBarrier
    };

    // 1. Legacy v1 session: sender always receives wire-safe FileFlushedDirectorySyncUnavailable;
    //    receiver locally records its exact achieved durability (`expected_local`).
    assert!(
        core_v1
            .send(
                1,
                CoreCommand::SendFile {
                    ticket: ticket_rx.clone(),
                    source_path: src_path.clone()
                }
            )
            .await
            .accepted
    );
    let lid1 = wait_offer_id(&mut ev_rx).await;
    assert!(
        core_rx
            .send(
                2,
                CoreCommand::RespondToTransferOffer {
                    local_id: lid1,
                    accept: true
                }
            )
            .await
            .accepted
    );
    let term_v1 = wait_terminal(&mut ev_v1).await;
    let term_rx_1 = wait_terminal(&mut ev_rx).await;
    assert!(
        matches!(
            term_v1,
            TransferState::Completed {
                durability: DurabilityLevel::FileFlushedDirectorySyncUnavailable,
                ..
            }
        ),
        "v1 sender must receive conservative M1.2 wire durability, got {term_v1:?}"
    );
    assert!(
        matches!(term_rx_1, TransferState::Completed { durability, .. } if durability == expected_local),
        "receiver must preserve exact local durability ({expected_local:?}), got {term_rx_1:?}"
    );

    // 2. Modern v2 session: both sender and receiver see exact achieved durability (`expected_local`).
    assert!(
        core_v2
            .send(
                3,
                CoreCommand::SendFile {
                    ticket: ticket_rx,
                    source_path: src_path
                }
            )
            .await
            .accepted
    );
    let lid2 = wait_offer_id(&mut ev_rx).await;
    assert!(
        core_rx
            .send(
                4,
                CoreCommand::RespondToTransferOffer {
                    local_id: lid2,
                    accept: true
                }
            )
            .await
            .accepted
    );
    let term_v2 = wait_terminal(&mut ev_v2).await;
    let term_rx_2 = wait_terminal(&mut ev_rx).await;
    assert!(
        matches!(term_v2, TransferState::Completed { durability, .. } if durability == expected_local),
        "v2 sender must receive exact achieved durability ({expected_local:?}), got {term_v2:?}"
    );
    assert!(
        matches!(term_rx_2, TransferState::Completed { durability, .. } if durability == expected_local),
        "receiver must preserve exact local durability on v2 ({expected_local:?}), got {term_rx_2:?}"
    );

    core_v1.shutdown().await;
    core_v2.shutdown().await;
    core_rx.shutdown().await;
}

#[test]
fn test_p1_01_single_file_finalization_combines_intermediate_durability_levels() {
    let tmp = tempfile::tempdir().unwrap();
    let root = ConfinedReceiveRoot::open(&tmp.path().join("recv")).unwrap();
    let budgets = ResourceBudgetManager::new(TransferBudgetConfig::default());
    let mut staged = root
        .create_staged_transfer(
            "e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1",
            budgets.try_acquire_open_file().unwrap(),
            budgets.try_acquire_open_file().unwrap(),
        )
        .unwrap();
    let payload = b"single-file-durability-combine";
    staged.payload_file.write_all(payload).unwrap();
    let mut tmp_hash = tempfile::tempfile().unwrap();
    tmp_hash.write_all(payload).unwrap();
    let (_, hash) = stream_blake3_file(&mut tmp_hash).unwrap();
    let cancel = AtomicBool::new(false);
    let out = finalize_transfer_durable_with_hooks(
        &root,
        staged,
        "combined.bin",
        payload.len() as u64,
        hash,
        &cancel,
        FinalizeFaultHooks {
            force_durability_override: Some(
                DurabilityLevel::DirectoryAndFileSyncedWithoutFullBarrier,
            ),
            ..Default::default()
        },
    )
    .unwrap();
    match out {
        FinalizeOutcome::DurablyCompleted { durability, .. } => {
            if cfg!(windows) {
                assert_eq!(
                    durability,
                    DurabilityLevel::FileFlushedDirectorySyncUnavailable
                );
            } else {
                assert_eq!(
                    durability,
                    DurabilityLevel::DirectoryAndFileSyncedWithoutFullBarrier
                );
            }
        }
        other => panic!("expected DurablyCompleted, got {other:?}"),
    }
}
