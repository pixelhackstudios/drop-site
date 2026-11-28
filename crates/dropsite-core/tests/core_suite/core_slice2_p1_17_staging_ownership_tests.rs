use std::sync::Arc;
use std::time::{Duration, Instant};

use dropsite_core::{
    BudgetSnapshot, CoreCommand, CoreConfig, CoreEvent, FinalizeFaultHooks, TransferBudgetConfig,
    TransferState, start_core_with_config,
};
use dropsite_identity::{FileTrustStore, LocalIdentity, TrustStore, TrustedDeviceRecord};
use dropsite_transfers::{STAGING_COORD_LOCK_NAME, STAGING_DIR_NAME};
use dropsite_transport::{InterfacePolicy, LanTransportConfig};

fn loopback_cfg() -> LanTransportConfig {
    LanTransportConfig {
        enable_mdns: false,
        interface_policy: InterfacePolicy::LoopbackOnly,
        ..Default::default()
    }
}

fn trust_pair(a: &LocalIdentity, ta: &FileTrustStore, b: &LocalIdentity, tb: &FileTrustStore) {
    for (dst, peer) in [(ta, b), (tb, a)] {
        dst.trust_device(TrustedDeviceRecord {
            device_id: peer.device_id(),
            user_id: peer.user_id(),
            device_label: peer.certificate().device_label.clone(),
            trusted_at_unix: 1,
        })
        .unwrap();
    }
}

fn staging_transfer_dirs(recv_dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let stg = recv_dir.join(STAGING_DIR_NAME);
    if !stg.is_dir() {
        return Vec::new();
    }
    std::fs::read_dir(stg)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name() != STAGING_COORD_LOCK_NAME)
        .map(|e| e.path())
        .collect()
}

#[tokio::test]
async fn test_p1_17_core_receiver_accounts_for_lock_handle_and_enforces_open_file_limit() {
    let (src_dir, recv_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let payload = b"two-handle-budget-check-payload";
    let src_file = src_dir.path().join("budget_fd.bin");
    std::fs::write(&src_file, payload).unwrap();

    // Part A: `max_open_files: 1` MUST reject inbound staging with `OpenFileLimit` because
    // staging holds 2 persistent handles (`payload.part` + `staging.lock`).
    for (max_open_files, expect_ok) in [(1usize, false), (2usize, true)] {
        let (id_a, id_b) = (
            LocalIdentity::generate("alice").unwrap(),
            LocalIdentity::generate("bob").unwrap(),
        );
        let (trust_a, trust_b) = (
            Arc::new(FileTrustStore::ephemeral()),
            Arc::new(FileTrustStore::ephemeral()),
        );
        trust_pair(&id_a, &trust_a, &id_b, &trust_b);

        let cfg_a = CoreConfig {
            transport: loopback_cfg(),
            transfer_budgets: TransferBudgetConfig {
                min_free_space_bytes: 1024,
                ..Default::default()
            },
            ..CoreConfig::default()
        };
        let cfg_b = CoreConfig {
            transport: loopback_cfg(),
            receive_dir: Some(recv_dir.path().to_path_buf()),
            transfer_budgets: TransferBudgetConfig {
                min_free_space_bytes: 1024,
                max_open_files,
                ..Default::default()
            },
            ..CoreConfig::default()
        };
        let core_a = start_core_with_config(id_a, trust_a, cfg_a).await.unwrap();
        let core_b = start_core_with_config(id_b, trust_b, cfg_b).await.unwrap();
        let (mut ev_a, mut ev_b) = (core_a.subscribe(), core_b.subscribe());
        let ticket_b = core_b.snapshot().connection_ticket;

        assert!(
            core_a
                .send(
                    1,
                    CoreCommand::SendFile {
                        ticket: ticket_b,
                        source_path: src_file.clone()
                    }
                )
                .await
                .accepted
        );
        let lid_b = wait_offer_id(&mut ev_b).await;
        assert!(
            core_b
                .send(
                    2,
                    CoreCommand::RespondToTransferOffer {
                        local_id: lid_b,
                        accept: true
                    }
                )
                .await
                .accepted
        );

        let term_b = wait_terminal(&mut ev_b).await;
        let _ = wait_terminal(&mut ev_a).await;
        if expect_ok {
            assert!(
                matches!(term_b, TransferState::Completed { ref final_name, .. } if final_name == "budget_fd.bin"),
                "max_open_files=2 must succeed, got {term_b:?}"
            );
            assert_eq!(
                std::fs::read(recv_dir.path().join("budget_fd.bin")).unwrap(),
                payload
            );
        } else {
            assert_eq!(
                term_b,
                TransferState::Cancelled {
                    reason: "OpenFileLimit".into()
                },
                "max_open_files=1 must reject staging cleanly"
            );
            assert!(!recv_dir.path().join("budget_fd.bin").exists());
        }
        assert!(staging_transfer_dirs(recv_dir.path()).is_empty());
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(core_a.budget_snapshot(), BudgetSnapshot::default());
        assert_eq!(core_b.budget_snapshot(), BudgetSnapshot::default());
        core_a.shutdown().await;
        core_b.shutdown().await;
    }
}

#[tokio::test]
async fn test_p1_17_core_receiver_surfaces_staging_cleanup_failures_in_snapshot() {
    for cancel_before_commit in [true, false] {
        let (src_dir, recv_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let payload = b"cleanup-diagnostic-surface-payload";
        let fname = if cancel_before_commit {
            "cancel_diag.bin"
        } else {
            "done_diag.bin"
        };
        let src_file = src_dir.path().join(fname);
        std::fs::write(&src_file, payload).unwrap();

        let (id_a, id_b) = (
            LocalIdentity::generate("alice").unwrap(),
            LocalIdentity::generate("bob").unwrap(),
        );
        let (trust_a, trust_b) = (
            Arc::new(FileTrustStore::ephemeral()),
            Arc::new(FileTrustStore::ephemeral()),
        );
        trust_pair(&id_a, &trust_a, &id_b, &trust_b);

        let cfg_a = CoreConfig {
            transport: loopback_cfg(),
            transfer_budgets: TransferBudgetConfig {
                min_free_space_bytes: 1024,
                ..Default::default()
            },
            ..CoreConfig::default()
        };
        let cfg_b = CoreConfig {
            receive_dir: Some(recv_dir.path().to_path_buf()),
            finalize_fault_hooks: FinalizeFaultHooks {
                pre_rename_delay_ms: 450,
                ..Default::default()
            },
            ..cfg_a.clone()
        };
        let core_a = start_core_with_config(id_a, trust_a, cfg_a).await.unwrap();
        let core_b = start_core_with_config(id_b, trust_b, cfg_b).await.unwrap();
        let (mut ev_a, mut ev_b) = (core_a.subscribe(), core_b.subscribe());
        let ticket_b = core_b.snapshot().connection_ticket;

        assert!(
            core_a
                .send(
                    1,
                    CoreCommand::SendFile {
                        ticket: ticket_b,
                        source_path: src_file
                    }
                )
                .await
                .accepted
        );
        let lid_b = wait_offer_id(&mut ev_b).await;
        assert!(
            core_b
                .send(
                    2,
                    CoreCommand::RespondToTransferOffer {
                        local_id: lid_b,
                        accept: true
                    }
                )
                .await
                .accepted
        );
        wait_state(&mut ev_b, |s| matches!(s, TransferState::Finalizing)).await;

        // Plant an unexpected extra file inside the active staging dir so `remove_dir` fails.
        let deadline = Instant::now() + Duration::from_secs(3);
        let active_dir = loop {
            let dirs = staging_transfer_dirs(recv_dir.path());
            if let Some(d) = dirs.into_iter().next() {
                break d;
            }
            assert!(
                Instant::now() < deadline,
                "timed out finding active staging dir"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        };
        std::fs::write(active_dir.join("unexpected.extra"), b"blocks-rmdir").unwrap();

        if cancel_before_commit {
            assert!(
                core_b
                    .send(3, CoreCommand::CancelTransfer { local_id: lid_b })
                    .await
                    .accepted
            );
        }

        let term_b = wait_terminal(&mut ev_b).await;
        let _ = wait_terminal(&mut ev_a).await;
        let snap = core_b.snapshot();

        assert!(
            snap.staging_cleanup_errors
                .iter()
                .any(|e| e.contains("remove staging dir")),
            "cancel={cancel_before_commit}: cleanup failure must reach CoreSnapshot::staging_cleanup_errors, got {:?}",
            snap.staging_cleanup_errors
        );
        if cancel_before_commit {
            assert!(
                matches!(&term_b, TransferState::Failed { reason } if reason.contains("remove staging dir")),
                "pre-commit cancel with cleanup failure must not report clean cancel, got {term_b:?}"
            );
            assert!(!recv_dir.path().join(fname).exists());
        } else {
            assert!(
                matches!(&term_b, TransferState::Completed { final_name, .. } if final_name == fname),
                "post-commit completion must preserve committed file despite cleanup error, got {term_b:?}"
            );
            assert_eq!(std::fs::read(recv_dir.path().join(fname)).unwrap(), payload);
        }
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(core_a.budget_snapshot(), BudgetSnapshot::default());
        assert_eq!(core_b.budget_snapshot(), BudgetSnapshot::default());
        core_a.shutdown().await;
        core_b.shutdown().await;
    }
}

async fn wait_offer_id(rx: &mut tokio::sync::broadcast::Receiver<CoreEvent>) -> u64 {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(CoreEvent::TransferOfferReceived { local_id, .. }) = rx.recv().await {
                return local_id;
            }
        }
    })
    .await
    .expect("offer timeout")
}

async fn wait_state(
    rx: &mut tokio::sync::broadcast::Receiver<CoreEvent>,
    pred: impl Fn(&TransferState) -> bool,
) {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Ok(CoreEvent::TransferStateChanged { state, .. }) = rx.recv().await
                && pred(&state)
            {
                return;
            }
        }
    })
    .await
    .expect("state timeout")
}

async fn wait_terminal(rx: &mut tokio::sync::broadcast::Receiver<CoreEvent>) -> TransferState {
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if let Ok(CoreEvent::TransferTerminal { state, .. }) = rx.recv().await {
                return state;
            }
        }
    })
    .await
    .expect("terminal timeout")
}
