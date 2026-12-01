#[cfg(target_os = "linux")]
use std::sync::atomic::Ordering;

use crate::folder_resume_initial_test::{Retry, exercise};

fn persistent_source_test_enabled() -> bool {
    std::env::var_os("DROPSITE_TEST_PERSISTENT_SOURCE").is_some()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn folder_resume_initial_requires_both_records_and_publishes_exact_tree() {
    if persistent_source_test_enabled() {
        exercise(true, true, Retry::Complete).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn folder_resume_initial_ack_loss_leaves_both_records_and_zero_payload() {
    if persistent_source_test_enabled() {
        exercise(false, true, Retry::Complete).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn folder_resume_initial_capacity_decline_transfers_ordinarily() {
    exercise(true, false, Retry::Complete).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn folder_resume_initial_one_sided_capability_transfers_ordinarily() {
    exercise(true, true, Retry::PeerWithoutCapability).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn folder_resume_initial_retry_rejects_replaced_source_at_both_peers() {
    if persistent_source_test_enabled() {
        exercise(false, true, Retry::ReplaceSource).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn folder_resume_initial_retry_rejects_repair_after_journaling() {
    if persistent_source_test_enabled() {
        exercise(false, true, Retry::RePairAtPublication).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn folder_resume_initial_retry_repairs_only_missing_and_corrupt_payload() {
    if persistent_source_test_enabled() {
        exercise(false, true, Retry::RepairRetained).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn folder_resume_retry_rename_interruption_never_exposes_second_receive_attempt() {
    if persistent_source_test_enabled() {
        exercise(false, true, Retry::InterruptedAfterRename).await;
    }
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "environment: isolated Linux LAN namespace with ext4 temporary storage"]
async fn folder_resume_lan_repair_after_restart() {
    assert!(persistent_source_test_enabled());
    let default_route = crate::resume_offline_lan_test::default_route_present();
    assert_eq!(
        default_route,
        std::env::var_os("DROPSITE_TEST_DEFAULT_ROUTE").is_some()
    );
    crate::resume_integration_test::LAN_ONLY.store(true, Ordering::SeqCst);
    exercise(false, true, Retry::RepairRetained).await;
}
