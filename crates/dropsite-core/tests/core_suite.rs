mod core_suite {
    mod core_folder_consent_and_cancel_tests;
    mod core_folder_e2e_tests;
    mod core_folder_hardening_tests;
    mod core_folder_isolation_and_hostile_tests;
    mod core_hardening_tests;
    mod core_m1_1_tests;
    #[cfg(target_os = "linux")]
    mod core_resume_recovery_tests;
    mod core_slice1_p1_06_07_regressions;
    mod core_slice1_p1_cancel_regressions;
    mod core_slice1_p1_fsm_cancel_regressions;
    mod core_slice1_p1_regressions;
    mod core_slice2_durability_compat_tests;
    mod core_slice2_p1_14_17_regressions;
    mod core_slice2_p1_17_staging_ownership_tests;
    mod core_slice2_p1_hardening_tests;
    mod core_slice3_backpressure_and_p2_tests;
    mod core_slice3_review_regressions;
    mod core_state_tests;
    mod core_transfer_consent_tests;
    mod core_transfer_e2e_tests;
    mod core_transfer_hardening_tests;
    mod core_transfer_hostile_slice2_tests;
    mod core_transfer_isolation_tests;
    mod core_v2_handshake_tests;
}
