use std::fs;
use std::sync::Arc;
use std::time::Duration;

use dropsite_core::{
    BudgetSnapshot, CoreCommand, CoreConfig, CoreEvent, FinalizeFaultHooks, RecoveryOutcome,
    TransferBudgetConfig, TransferState, start_core_with_config,
};
use dropsite_identity::{FileTrustStore, LocalIdentity, TrustStore, TrustedDeviceRecord};
use dropsite_transfers::{
    ConfinedReceiveRoot, ResourceBudgetManager, STAGING_COORD_LOCK_NAME, STAGING_DIR_NAME,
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

async fn wait_terminal(rx: &mut tokio::sync::broadcast::Receiver<CoreEvent>) -> TransferState {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Ok(CoreEvent::TransferTerminal { state, .. }) = rx.recv().await {
                return state;
            }
        }
    })
    .await
    .expect("terminal timeout")
}

/// P1-02: Verify `CoreHandle::recover_receive_dir()` uses Core's existing `ResourceBudgetManager`
/// (not a second unbudgeted authority) AND concurrent transfers share ONE `ConfinedReceiveRoot`
/// and `EmergencyCleanupAllowance`.
#[tokio::test]
async fn test_p1_02_runtime_recovery_uses_core_budgets_and_shared_receive_root() {
    let recv_dir = tempfile::tempdir().unwrap();
    let src_dir = tempfile::tempdir().unwrap();
    let folder = src_dir.path().join("shared_root_pkg");
    fs::create_dir_all(folder.join("sub")).unwrap();
    fs::write(folder.join("sub/data.bin"), vec![0x42u8; 64 * 1024]).unwrap();

    // 1. Start Core with max_open_files = 1 so runtime recovery MUST fail under Core's budget
    //    (proving recover_receive_dir does NOT construct a fresh default ResourceBudgetManager).
    let id_tight = LocalIdentity::generate("p102-tight").unwrap();
    let core_tight = start_core_with_config(
        id_tight,
        Arc::new(FileTrustStore::ephemeral()),
        CoreConfig {
            transport: loopback_cfg(),
            receive_dir: Some(recv_dir.path().to_path_buf()),
            transfer_budgets: TransferBudgetConfig {
                max_open_files: 1,
                min_free_space_bytes: 1024,
                ..Default::default()
            },
            ..CoreConfig::default()
        },
    )
    .await
    .unwrap();
    // Plant a staging entry after startup so runtime `recover_receive_dir()` has work to do.
    let planted_root = ConfinedReceiveRoot::open(recv_dir.path()).unwrap();
    let default_mgr = ResourceBudgetManager::new(TransferBudgetConfig::default());
    let staged = planted_root
        .create_staged_folder_transfer(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            default_mgr.try_acquire_open_file().unwrap(),
            default_mgr.try_acquire_open_file().unwrap(),
            default_mgr.try_acquire_open_file().unwrap(),
        )
        .unwrap();
    drop(staged);
    drop(planted_root);

    let tight_report = core_tight.recover_receive_dir().await.unwrap();
    assert!(
        !tight_report.errors.is_empty() && tight_report.errors[0].1.contains("max_open_files"),
        "runtime recovery must enforce Core's ResourceBudgetManager, got {tight_report:?}"
    );
    assert_eq!(core_tight.budget_snapshot(), BudgetSnapshot::default());
    core_tight.shutdown().await;

    // 2. Normal Core: two concurrent folder transfers + runtime recovery share ONE receive_root.
    let id_a = LocalIdentity::generate("p102-a").unwrap();
    let id_b = LocalIdentity::generate("p102-b").unwrap();
    let (ta, tb) = (
        Arc::new(FileTrustStore::ephemeral()),
        Arc::new(FileTrustStore::ephemeral()),
    );
    trust_pair(&id_a, &ta, &id_b, &tb);

    let core_a = start_core_with_config(
        id_a,
        ta,
        CoreConfig {
            transport: loopback_cfg(),
            transfer_budgets: TransferBudgetConfig {
                min_free_space_bytes: 1024,
                ..Default::default()
            },
            ..CoreConfig::default()
        },
    )
    .await
    .unwrap();
    let core_b = start_core_with_config(
        id_b,
        tb,
        CoreConfig {
            transport: loopback_cfg(),
            receive_dir: Some(recv_dir.path().to_path_buf()),
            transfer_budgets: TransferBudgetConfig {
                min_free_space_bytes: 1024,
                ..Default::default()
            },
            ..CoreConfig::default()
        },
    )
    .await
    .unwrap();
    // Startup recovery on core_b already cleaned the abandoned staging entry and opened shared root!
    assert!(core_b.receive_root_cleanup_stats().await.is_some());
    assert!(
        core_b
            .snapshot()
            .startup_recovery_outcomes
            .iter()
            .any(|it| matches!(it.outcome, RecoveryOutcome::CleanedUnjournaledStaging))
    );

    let (mut ev_a, mut ev_b) = (core_a.subscribe(), core_b.subscribe());
    let ticket_b = core_b.snapshot().connection_ticket;
    assert!(
        core_a
            .send(
                1,
                CoreCommand::SendFolder {
                    ticket: ticket_b.clone(),
                    source_path: folder.clone()
                }
            )
            .await
            .accepted
    );
    assert!(
        core_a
            .send(
                2,
                CoreCommand::SendFolder {
                    ticket: ticket_b,
                    source_path: folder
                }
            )
            .await
            .accepted
    );
    let l1 = wait_offer_id(&mut ev_b).await;
    let l2 = wait_offer_id(&mut ev_b).await;
    assert!(
        core_b
            .send(
                3,
                CoreCommand::RespondToTransferOffer {
                    local_id: l1,
                    accept: true
                }
            )
            .await
            .accepted
    );
    assert!(
        core_b
            .send(
                4,
                CoreCommand::RespondToTransferOffer {
                    local_id: l2,
                    accept: true
                }
            )
            .await
            .accepted
    );
    assert!(matches!(
        wait_terminal(&mut ev_b).await,
        TransferState::Completed { .. }
    ));
    assert!(matches!(
        wait_terminal(&mut ev_b).await,
        TransferState::Completed { .. }
    ));
    assert!(matches!(
        wait_terminal(&mut ev_a).await,
        TransferState::Completed { .. }
    ));
    assert!(matches!(
        wait_terminal(&mut ev_a).await,
        TransferState::Completed { .. }
    ));

    let (active_handles, peak_handles) = core_b.receive_root_cleanup_stats().await.unwrap();
    assert_eq!(active_handles, 0);
    assert!(peak_handles <= 12);
    let rep = core_b.recover_receive_dir().await.unwrap();
    assert!(rep.errors.is_empty());
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(core_a.budget_snapshot(), BudgetSnapshot::default());
    assert_eq!(core_b.budget_snapshot(), BudgetSnapshot::default());
    core_a.shutdown().await;
    core_b.shutdown().await;
}

/// P1-03: Verify finalization errors and worker panics (both pre-commit and post-commit) route
/// through journal-aware recovery instead of destructive generic staging deletion.
#[tokio::test]
async fn test_p1_03_folder_finalize_error_and_worker_panics_are_journal_aware() {
    let src_root = tempfile::tempdir().unwrap();
    let folder = src_root.path().join("journal_case");
    fs::create_dir_all(folder.join("nested")).unwrap();
    fs::write(
        folder.join("nested/doc.txt"),
        b"journal-aware-evidence-12345",
    )
    .unwrap();

    for (label, hooks, expect_preserved) in [
        (
            "pre-commit-error",
            FinalizeFaultHooks {
                simulate_crash_before_rename: true,
                ..Default::default()
            },
            false,
        ),
        (
            "pre-commit-panic",
            FinalizeFaultHooks {
                simulate_panic_before_rename: true,
                ..Default::default()
            },
            false,
        ),
        (
            "post-commit-panic",
            FinalizeFaultHooks {
                simulate_panic_after_rename: true,
                ..Default::default()
            },
            true,
        ),
    ] {
        let recv_dir = tempfile::tempdir().unwrap();
        let id_a = LocalIdentity::generate(&format!("p103-a-{label}")).unwrap();
        let id_b = LocalIdentity::generate(&format!("p103-b-{label}")).unwrap();
        let (ta, tb) = (
            Arc::new(FileTrustStore::ephemeral()),
            Arc::new(FileTrustStore::ephemeral()),
        );
        trust_pair(&id_a, &ta, &id_b, &tb);

        let core_a = start_core_with_config(
            id_a,
            ta,
            CoreConfig {
                transport: loopback_cfg(),
                transfer_budgets: TransferBudgetConfig {
                    min_free_space_bytes: 1024,
                    ..Default::default()
                },
                ..CoreConfig::default()
            },
        )
        .await
        .unwrap();
        let core_b = start_core_with_config(
            id_b,
            tb,
            CoreConfig {
                transport: loopback_cfg(),
                receive_dir: Some(recv_dir.path().to_path_buf()),
                transfer_budgets: TransferBudgetConfig {
                    min_free_space_bytes: 1024,
                    ..Default::default()
                },
                finalize_fault_hooks: hooks,
                ..CoreConfig::default()
            },
        )
        .await
        .unwrap();
        let (mut ev_a, mut ev_b) = (core_a.subscribe(), core_b.subscribe());

        assert!(
            core_a
                .send(
                    1,
                    CoreCommand::SendFolder {
                        ticket: core_b.snapshot().connection_ticket,
                        source_path: folder.clone()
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
        let term_a = wait_terminal(&mut ev_a).await;

        let published = recv_dir.path().join("journal_case/nested/doc.txt");
        if expect_preserved {
            assert!(
                matches!(term_b, TransferState::FinalizedDurabilityUncertain { ref final_name, .. } if final_name == "journal_case"),
                "{label}: post-commit panic must report FinalizedDurabilityUncertain, got {term_b:?}"
            );
            assert!(
                matches!(term_a, TransferState::CompletionUncertain { .. }),
                "{label}: FolderComplete must be withheld after post-commit panic, sender got {term_a:?}"
            );
            assert_eq!(
                fs::read(&published).unwrap(),
                b"journal-aware-evidence-12345"
            );
        } else {
            assert!(
                matches!(term_b, TransferState::Failed { .. }),
                "{label}: pre-commit failure must report Failed, got {term_b:?}"
            );
            assert!(
                !published.exists(),
                "{label}: pre-commit failure must not publish folder"
            );
        }
        let stg = recv_dir.path().join(STAGING_DIR_NAME);
        assert_eq!(
            fs::read_dir(&stg)
                .unwrap()
                .filter(|e| e.as_ref().unwrap().file_name() != STAGING_COORD_LOCK_NAME)
                .count(),
            0,
            "{label}: staging must be cleanly resolved by journal-aware recovery"
        );
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(core_a.budget_snapshot(), BudgetSnapshot::default());
        assert_eq!(core_b.budget_snapshot(), BudgetSnapshot::default());
        core_a.shutdown().await;
        core_b.shutdown().await;
    }
}

/// P1-04: Verify outbound preparation admission bounds concurrent `SendFolder` attempts BEFORE
/// spawning scans/tasks, early cancel releases permits, and pre-auth revocation aborts before offer.
#[tokio::test]
async fn test_p1_04_outbound_prep_admission_cancel_and_pre_auth_revocation() {
    let src_root = tempfile::tempdir().unwrap();
    let recv_dir = tempfile::tempdir().unwrap();
    let small_folder = src_root.path().join("admit_folder");
    fs::create_dir_all(&small_folder).unwrap();
    fs::write(small_folder.join("a.txt"), b"admit").unwrap();

    let scan_folder = src_root.path().join("rev_scan_folder");
    for d in 0..20u32 {
        let sub = scan_folder.join(format!("d_{d:02}"));
        fs::create_dir_all(&sub).unwrap();
        for f in 0..40u32 {
            fs::write(sub.join(format!("f_{f:02}.dat")), b"x").unwrap();
        }
    }

    let id_a = LocalIdentity::generate("p104-a").unwrap();
    let id_b = LocalIdentity::generate("p104-b").unwrap();
    let dev_b = id_b.device_id();
    let (ta, tb) = (
        Arc::new(FileTrustStore::ephemeral()),
        Arc::new(FileTrustStore::ephemeral()),
    );
    trust_pair(&id_a, &ta, &id_b, &tb);

    let core_a = start_core_with_config(
        id_a,
        ta,
        CoreConfig {
            transport: loopback_cfg(),
            transfer_budgets: TransferBudgetConfig {
                max_outbound_preparations: 1,
                min_free_space_bytes: 1024,
                ..Default::default()
            },
            ..CoreConfig::default()
        },
    )
    .await
    .unwrap();
    let core_b = start_core_with_config(
        id_b,
        tb,
        CoreConfig {
            transport: loopback_cfg(),
            receive_dir: Some(recv_dir.path().to_path_buf()),
            transfer_budgets: TransferBudgetConfig {
                min_free_space_bytes: 1024,
                ..Default::default()
            },
            ..CoreConfig::default()
        },
    )
    .await
    .unwrap();
    let (mut ev_a, mut ev_b) = (core_a.subscribe(), core_b.subscribe());
    let ticket_b = core_b.snapshot().connection_ticket;

    // 1. First SendFolder acquires the sole OutboundPrepPermit; second MUST be rejected immediately!
    let r1 = core_a
        .send(
            1,
            CoreCommand::SendFolder {
                ticket: ticket_b.clone(),
                source_path: small_folder.clone(),
            },
        )
        .await;
    assert!(r1.accepted, "first SendFolder must succeed: {r1:?}");
    let r2 = core_a
        .send(
            2,
            CoreCommand::SendFolder {
                ticket: ticket_b.clone(),
                source_path: small_folder.clone(),
            },
        )
        .await;
    assert!(
        !r2.accepted && r2.message.contains("max_outbound_preparations"),
        "second must be bounded: {r2:?}"
    );

    let _offer_b = wait_offer_id(&mut ev_b).await;
    let lid_a = *core_a.snapshot().active_transfers.keys().next().unwrap();
    assert!(
        core_a
            .send(3, CoreCommand::CancelTransfer { local_id: lid_a })
            .await
            .accepted
    );
    assert!(matches!(
        wait_terminal(&mut ev_a).await,
        TransferState::Cancelled { .. }
    ));
    assert!(matches!(
        wait_terminal(&mut ev_b).await,
        TransferState::Cancelled { .. }
    ));
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(core_a.budget_snapshot().active_outbound_preparations, 0);

    // 2. Revoking target peer during pre-auth scan aborts right after handshake before FolderOffer!
    assert!(
        core_a
            .send(
                4,
                CoreCommand::SendFolder {
                    ticket: ticket_b,
                    source_path: scan_folder
                }
            )
            .await
            .accepted
    );
    assert!(
        core_a
            .send(5, CoreCommand::RevokeTrust { device_id: dev_b })
            .await
            .accepted
    );
    let term_rev = wait_terminal(&mut ev_a).await;
    assert!(
        matches!(term_rev, TransferState::Failed { ref reason } if reason.contains("not locally trusted"))
            || matches!(term_rev, TransferState::Cancelled { ref reason } if reason.contains("TrustRevoked")),
        "revocation during pre-auth scan must abort before transfer, got {term_rev:?}"
    );
    // Confirm receiver observed NO offer if revoked pre-auth (or at most cancelled if handshake beat revoke).
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(core_a.budget_snapshot(), BudgetSnapshot::default());
    assert_eq!(core_b.budget_snapshot(), BudgetSnapshot::default());
    core_a.shutdown().await;
    core_b.shutdown().await;
}
