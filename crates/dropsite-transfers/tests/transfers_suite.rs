mod transfers_suite {
    mod transfers_folder_budget_tests;
    mod transfers_folder_fs_tests;
    mod transfers_folder_manifest_tests;
    mod transfers_folder_recovery_tests;
    mod transfers_folder_resume_ownership_tests;
    mod transfers_folder_resume_payload_tests;
    mod transfers_folder_stream_tests;
    mod transfers_foundation_tests;
    mod transfers_p1_15_blocking_lifetime_tests;
    mod transfers_p1_17_staging_ownership_tests;
    mod transfers_p1_hardening_tests;
    mod transfers_resume_checkpoint_tests;
    mod transfers_resume_discard_tests;
    mod transfers_resume_repair_tests;
    mod transfers_resume_stall_tests;
    mod transfers_slice2_confinement_and_handles_tests;
    mod transfers_slice2_p1_02_terminal_tests;
    mod transfers_slice2_p2_stream_tests;
    mod transfers_slice2_review_regressions;
    mod transfers_streaming_fs_tests;

    // Create FIFO fixtures in-process. A forked helper can keep a sibling
    // test's staging lock alive until exec closes its inherited descriptor.
    #[cfg(unix)]
    fn create_fifo(path: &std::path::Path) {
        #[cfg(not(target_os = "macos"))]
        rustix::fs::mkfifoat(
            rustix::fs::CWD,
            path,
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
        )
        .unwrap();

        #[cfg(target_os = "macos")]
        {
            use std::os::unix::ffi::OsStrExt;
            let path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
            // SAFETY: path is a live, NUL-terminated C string for the call.
            let result = unsafe { libc::mkfifo(path.as_ptr(), 0o600) };
            assert_eq!(
                result,
                0,
                "mkfifo failed: {}",
                std::io::Error::last_os_error()
            );
        }
    }
}
