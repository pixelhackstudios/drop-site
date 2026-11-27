use anyhow::Result;

fn main() -> Result<()> {
    println!("spike-fs-safety: run via `cargo test --manifest-path spikes/Cargo.toml -p spike-fs-safety`");
    Ok(())
}

#[cfg(test)]
mod tests {
    use spike_fs_safety::path_guard::{validate_manifest_paths, validate_wire_path};

    #[cfg(unix)]
    use std::io::Write;
    #[cfg(unix)]
    use anyhow::Result;
    #[cfg(unix)]
    use spike_fs_safety::source_integrity::VerifiedSourceHandle;

    #[cfg(target_os = "linux")]
    use std::sync::Arc;
    #[cfg(target_os = "linux")]
    use spike_fs_safety::confinement::ConfinedReceiveRoot;
    #[cfg(target_os = "linux")]
    use spike_fs_safety::durability::{
        DurableJournal, TransferPhase, commit_verified_batch, finalize_with_crash_record,
        recover_missing_chunks, recover_post_finalization_crash,
    };

    #[test]
    fn test_hostile_wire_paths_and_collisions_rejected() {
        let bad_paths = [
            "",
            "/etc/passwd",
            "a/b/",
            "a//b",
            ".",
            "..",
            "../.bashrc",
            "a/../b",
            r"a\b",
            "a\0b",
            "a\nb",
            "file:ads",
            "C:/Windows/win.ini",
            "dir/file.",
            "dir/file ",
            "CON",
            "con.txt",
            "sub/NUL.tar.gz",
            "COM1.log",
            "LPT9",
            "bad<name>",
        ];
        for bad in bad_paths {
            assert!(
                validate_wire_path(bad).is_err(),
                "expected hostile path to be rejected: {bad:?}"
            );
        }
        assert!(validate_wire_path("photos/2026/vacation_01.jpg").is_ok());

        // Case collision
        assert!(validate_manifest_paths(&["Readme.md", "readme.md"]).is_err());
        // Unicode NFC vs NFD collision ("café")
        assert!(validate_manifest_paths(&["caf\u{00E9}.txt", "cafe\u{0301}.txt"]).is_err());
        // File/directory prefix collision
        assert!(validate_manifest_paths(&["docs/item", "docs/item/child.txt"]).is_err());
        // Valid manifest
        assert!(validate_manifest_paths(&["docs/a.txt", "docs/b.txt", "img/1.png"]).is_ok());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_symlink_confinement_and_concurrent_atomic_no_clobber() -> Result<()> {
        let outer = tempfile::tempdir()?;
        let outside_victim = outer.path().join("outside_secret.txt");
        std::fs::write(&outside_victim, b"DO NOT OVERWRITE")?;

        let recv_path = outer.path().join("receive");
        let root = ConfinedReceiveRoot::open(&recv_path)?;

        // Plant a malicious symlink inside `.dropsite-staging/t1/escape` pointing outside receive_root.
        let stage_dir = recv_path.join(".dropsite-staging/t1");
        std::fs::create_dir_all(&stage_dir)?;
        std::os::unix::fs::symlink(&outside_victim, stage_dir.join("escape"))?;

        // cap-std MUST block writing through the escaping symlink!
        let escape_res = root.create_staged_file("t1", "escape");
        assert!(escape_res.is_err(), "symlink escape outside receive_root must fail");
        assert_eq!(std::fs::read(&outside_victim)?, b"DO NOT OVERWRITE");

        // Concurrent atomic no-clobber race test (16 threads all finalizing "report.txt" simultaneously).
        let root_arc = Arc::new(root);
        let mut handles = Vec::new();
        for i in 0..16 {
            let r = root_arc.clone();
            handles.push(std::thread::spawn(move || -> Result<String> {
                let tid = format!("race-{i}");
                let mut f = r.create_staged_file(&tid, "report.txt")?;
                write!(f, "payload-{i}")?;
                f.sync_data()?;
                r.finalize_no_clobber(&format!(".dropsite-staging/{tid}/report.txt"), "report.txt")
            }));
        }
        let mut final_names = std::collections::HashSet::new();
        for h in handles {
            final_names.insert(h.join().unwrap()?);
        }
        assert_eq!(final_names.len(), 16, "all 16 concurrent finalizations must get unique names");

        // Also test atomic no-clobber for directories on Linux!
        std::fs::create_dir_all(recv_path.join("photos"))?;
        std::fs::create_dir_all(recv_path.join(".dropsite-staging/dir1/photos"))?;
        std::fs::write(recv_path.join(".dropsite-staging/dir1/photos/a.jpg"), b"img")?;
        let final_dir = root_arc.finalize_no_clobber(".dropsite-staging/dir1/photos", "photos")?;
        assert_eq!(final_dir, "photos (1)");
        assert!(recv_path.join("photos (1)/a.jpg").is_file());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_crash_checkpoint_revalidation_and_post_finalization_recovery() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let recv_path = tmp.path().join("recv");
        let journal_dir = tmp.path().join("journals");
        std::fs::create_dir_all(&journal_dir)?;
        let root = ConfinedReceiveRoot::open(&recv_path)?;

        let chunk_size = 4096u64;
        let data = vec![0xABu8; (chunk_size * 4) as usize];
        let root_hash = *blake3::hash(&data).as_bytes();
        let chunk_hashes: Vec<[u8; 32]> = data
            .chunks(chunk_size as usize)
            .map(|c| *blake3::hash(c).as_bytes())
            .collect();

        let staged_rel = ".dropsite-staging/tx1/archive.bin";
        let staged_abs = recv_path.join(staged_rel);
        std::fs::create_dir_all(staged_abs.parent().unwrap())?;
        let mut staged = std::fs::File::create(&staged_abs)?;
        let mut journal = DurableJournal::new("tx1", "archive.bin", data.len() as u64, chunk_size, root_hash);

        // Commit chunks 0 and 1 durably.
        commit_verified_batch(
            &mut staged,
            &mut journal,
            &journal_dir,
            &[(0, &data[0..4096], chunk_hashes[0]), (1, &data[4096..8192], chunk_hashes[1])],
        )?;
        // Simulate uncheckpointed partial/corrupt write to chunk 2 before sudden power loss.
        staged.write_all(&[0x00; 1024])?;
        drop(staged);

        // Crash recovery revalidates and finds chunks 2 and 3 missing/corrupt.
        let mut recovered_journal = DurableJournal::load(&journal_dir, "tx1")?;
        let missing = recover_missing_chunks(&staged_abs, &mut recovered_journal, &chunk_hashes)?;
        assert_eq!(missing, vec![2, 3]);

        // Finish missing chunks durably.
        let mut staged = std::fs::OpenOptions::new().write(true).open(&staged_abs)?;
        commit_verified_batch(
            &mut staged,
            &mut recovered_journal,
            &journal_dir,
            &[(2, &data[8192..12288], chunk_hashes[2]), (3, &data[12288..16384], chunk_hashes[3])],
        )?;
        drop(staged);

        // Finalize, simulating a crash AFTER rename succeeded and BEFORE Completed was written!
        let moved_name =
            finalize_with_crash_record(&root, staged_rel, &mut recovered_journal, &journal_dir, true)?;
        assert_eq!(moved_name, "archive.bin");

        let mut crashed_journal = DurableJournal::load(&journal_dir, "tx1")?;
        assert!(matches!(crashed_journal.phase, TransferPhase::Finalizing { .. }));

        // Post-finalization recovery recognizes the completed file without duplicating or discarding!
        let verified_final =
            recover_post_finalization_crash(&root, &staged_abs, &mut crashed_journal, &journal_dir)?;
        assert_eq!(verified_final, recv_path.join("archive.bin"));
        assert!(matches!(crashed_journal.phase, TransferPhase::Completed { .. }));
        assert!(!recv_path.join("archive (1).bin").exists());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn test_sender_source_integrity_detects_mutation_and_symlink_swap() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let src = tmp.path().join("document.bin");
        let secret = tmp.path().join("secret.txt");
        std::fs::write(&src, vec![0x42u8; 8192])?;
        std::fs::write(&secret, b"TOP SECRET")?;

        let mut handle = VerifiedSourceHandle::open_and_snapshot(&src, 4096)?;
        assert_eq!(handle.read_verified_chunk(&src, 0)?.len(), 4096);

        // 1. In-place content mutation detected on chunk 1!
        {
            let mut f = std::fs::OpenOptions::new().write(true).open(&src)?;
            use std::io::{Seek, SeekFrom};
            f.seek(SeekFrom::Start(4096))?;
            f.write_all(&[0x99])?;
        }
        assert!(
            handle.read_verified_chunk(&src, 1).is_err(),
            "in-place source mutation must abort transfer"
        );

        // 2. Symlink swap detected immediately!
        std::fs::remove_file(&src)?;
        std::os::unix::fs::symlink(&secret, &src)?;
        assert!(
            handle.read_verified_chunk(&src, 0).is_err(),
            "symlink substitution must abort transfer"
        );
        assert!(
            VerifiedSourceHandle::open_and_snapshot(&src, 4096).is_err(),
            "O_NOFOLLOW must reject opening a symlink source"
        );
        Ok(())
    }
}
