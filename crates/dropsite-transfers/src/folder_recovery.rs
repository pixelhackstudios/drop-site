use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::ErrorKind;
use std::sync::atomic::AtomicBool;

use cap_std::fs::Dir;
use dropsite_protocol::FolderTreeRootHasher;

use crate::budget_config::DEFAULT_MAX_MANIFEST_BYTES;
use crate::confinement::ConfinedReceiveRoot;
use crate::durability::{
    FinalizationPhase, FolderFinalizationRecord, persist_record_durable, stream_blake3_file,
};
use crate::folder_confinement::{
    FolderRecoveryManifest, STAGED_FOLDER_TREE_NAME, load_recovery_manifest_bounded,
};
use crate::platform::{
    StagedFileEvidence, open_child_dir_nofollow, open_child_file_nofollow,
};
use crate::recovery::{IdentityMatchQuality, RecoveryFaultHooks, RecoveryOutcome};
use crate::source_dir_pin::read_sorted_child_names;
use crate::TransferError;

enum TreeVerifyResult {
    Verified,
    Diverged(String),
}

/// Recover a folder `FolderFinalizationRecord` with persistent uncertainty classification (`P1-10`).
pub(crate) fn recover_folder_record(
    root: &ConfinedReceiveRoot,
    staging_key: &str,
    transfer_dir: Dir,
    lock_file: File,
    record: FolderFinalizationRecord,
    hooks: RecoveryFaultHooks,
) -> Result<RecoveryOutcome, TransferError> {
    // Persistent terminal classifications: a second crash NEVER upgrades uncertainty to Completed.
    match &record.phase {
        FinalizationPhase::Completed { final_name } => {
            let name = final_name.clone();
            root.cleanup_owned_folder_staging(staging_key, transfer_dir, lock_file)?;
            return Ok(RecoveryOutcome::RecoveredCompleted { final_name: name });
        }
        FinalizationPhase::CompletedIdentityUncertain { final_name, reason } => {
            let (final_name, reason) = (final_name.clone(), reason.clone());
            root.cleanup_owned_folder_staging(staging_key, transfer_dir, lock_file)?;
            return Ok(RecoveryOutcome::RecoveredIdentityUncertain { final_name, reason });
        }
        FinalizationPhase::PublishedContentUncertain { final_name, reason } => {
            let (final_name, reason) = (final_name.clone(), reason.clone());
            root.cleanup_owned_folder_staging(staging_key, transfer_dir, lock_file)?;
            return Ok(RecoveryOutcome::RecoveredContentUncertain { final_name, reason });
        }
        FinalizationPhase::Finalizing => {}
    }

    // If `payload-tree/` still exists in staging, atomic rename never executed -> pre-commit cleanup.
    match transfer_dir.symlink_metadata(STAGED_FOLDER_TREE_NAME) {
        Ok(_) => {
            root.cleanup_owned_folder_staging(staging_key, transfer_dir, lock_file)?;
            return Ok(RecoveryOutcome::CleanedAbandonedStaging);
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => {
            return Err(TransferError::Io(format!(
                "inspect payload-tree for `{staging_key}` failed: {e}"
            )));
        }
    }

    // Post-rename crash: load `manifest.cbor` bounded and verify published directory root identity.
    let manifest_cap = DEFAULT_MAX_MANIFEST_BYTES
        .saturating_add((record.file_count as usize).saturating_mul(64))
        .saturating_add(64 * 1024);
    let rec_manifest = load_recovery_manifest_bounded(&transfer_dir, manifest_cap)?;
    if rec_manifest.dirs.len() as u64 != record.dir_count
        || rec_manifest.files.len() as u64 != record.file_count
    {
        return Err(TransferError::Io(
            "recovery manifest.cbor counts contradict finalize.cbor".into(),
        ));
    }

    let (published_dir, actual_root_ev) =
        open_child_dir_nofollow(root.root_dir(), &record.attempted_name, None).map_err(|e| {
            TransferError::Io(format!(
                "published folder `{}` missing or non-directory during recovery: {e}",
                record.attempted_name
            ))
        })?;
    let quality = verify_folder_root_evidence(&record.staged_evidence, &actual_root_ev)?;

    match verify_published_tree(&published_dir, actual_root_ev.identity, &rec_manifest, &record)? {
        TreeVerifyResult::Diverged(reason) => {
            // Root identity matched (btime did not contradict) but contents/membership diverged:
            // persist PublishedContentUncertain and preserve destination untouched (`P1-10`).
            drop(published_dir);
            let mut updated = record.clone();
            updated.phase = FinalizationPhase::PublishedContentUncertain {
                final_name: record.attempted_name.clone(),
                reason: reason.clone(),
            };
            persist_record_durable(&transfer_dir, &updated)?;
            if hooks.simulate_crash_after_phase_persist {
                return Err(TransferError::Io(
                    "simulated second crash after persisting PublishedContentUncertain".into(),
                ));
            }
            root.cleanup_owned_folder_staging(staging_key, transfer_dir, lock_file)?;
            Ok(RecoveryOutcome::RecoveredContentUncertain {
                final_name: record.attempted_name,
                reason,
            })
        }
        TreeVerifyResult::Verified => {
            drop(published_dir);
            let _ = root.sync_root_dir()?;
            let mut updated = record.clone();
            let outcome = match quality {
                IdentityMatchQuality::Strong => {
                    updated.phase = FinalizationPhase::Completed { final_name: record.attempted_name.clone() };
                    RecoveryOutcome::RecoveredCompleted { final_name: record.attempted_name }
                }
                IdentityMatchQuality::UncertainNoBirthTime => {
                    let reason = "filesystem lacks birth-time metadata to rule out directory inode recycling; folder preserved".to_owned();
                    updated.phase = FinalizationPhase::CompletedIdentityUncertain {
                        final_name: record.attempted_name.clone(),
                        reason: reason.clone(),
                    };
                    RecoveryOutcome::RecoveredIdentityUncertain { final_name: record.attempted_name, reason }
                }
            };
            persist_record_durable(&transfer_dir, &updated)?;
            if hooks.simulate_crash_after_phase_persist {
                return Err(TransferError::Io(
                    "simulated second crash after persisting recovery phase".into(),
                ));
            }
            root.cleanup_owned_folder_staging(staging_key, transfer_dir, lock_file)?;
            Ok(outcome)
        }
    }
}

fn verify_folder_root_evidence(
    expected: &StagedFileEvidence,
    actual: &StagedFileEvidence,
) -> Result<IdentityMatchQuality, TransferError> {
    if actual.identity != expected.identity {
        return Err(TransferError::Io(
            "published folder FileIdentity mismatch (refusing unrelated directory match)".into(),
        ));
    }
    match (expected.btime_nanos, actual.btime_nanos) {
        (Some(exp_b), Some(act_b)) if exp_b == act_b => Ok(IdentityMatchQuality::Strong),
        (Some(_), Some(_)) => Err(TransferError::Io(
            "published folder birth-time mismatch (recycled-inode decoy rejected)".into(),
        )),
        _ => Ok(IdentityMatchQuality::UncertainNoBirthTime),
    }
}

/// Handle-relatively verify every directory, file, and BLAKE3 root inside the published folder.
/// Distinguishes genuine I/O/permission errors (`Err`) from content/membership divergence (`Diverged`).
fn verify_published_tree(
    published_root: &Dir,
    root_id: crate::FileIdentity,
    manifest: &FolderRecoveryManifest,
    record: &FolderFinalizationRecord,
) -> Result<TreeVerifyResult, TransferError> {
    let never_cancel = AtomicBool::new(false);
    // Build expected children per directory path ("" = root).
    let mut expected_children: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    expected_children.insert(String::new(), BTreeSet::new());
    let mut dir_set: BTreeSet<&str> = BTreeSet::new();
    for d in &manifest.dirs {
        dir_set.insert(d.as_str());
        expected_children.entry(d.clone()).or_default();
        let (parent, name) = split_parent(d);
        expected_children
            .entry(parent.to_owned())
            .or_default()
            .insert(name.to_owned());
    }
    let mut file_map: BTreeMap<&str, (u64, [u8; 32])> = BTreeMap::new();
    for f in &manifest.files {
        file_map.insert(f.path.as_str(), (f.size, f.bao_root));
        let (parent, name) = split_parent(&f.path);
        expected_children
            .entry(parent.to_owned())
            .or_default()
            .insert(name.to_owned());
    }

    // 1. Walk directories strictly handle-relatively verifying exact membership and zero symlinks.
    let mut queue: Vec<String> = vec![String::new()];
    while let Some(dir_rel) = queue.pop() {
        let opened_sub = if dir_rel.is_empty() {
            None
        } else {
            match open_rel_dir_nofollow(published_root, &dir_rel, root_id) {
                Ok(d) => Some(d),
                Err(TransferError::UnsupportedSourceType(msg)) => {
                    return Ok(TreeVerifyResult::Diverged(format!(
                        "directory `{dir_rel}` missing or replaced: {msg}"
                    )));
                }
                Err(e) => return Err(e),
            }
        };
        let cur_dir = opened_sub.as_ref().unwrap_or(published_root);
        let actual_names = read_sorted_child_names(cur_dir, &never_cancel)?;
        let expected_set = expected_children
            .get(&dir_rel)
            .cloned()
            .unwrap_or_default();
        if actual_names.len() != expected_set.len()
            || !actual_names.iter().all(|n| expected_set.contains(n))
        {
            return Ok(TreeVerifyResult::Diverged(format!(
                "directory membership diverged at `{}`",
                if dir_rel.is_empty() { "<root>" } else { &dir_rel }
            )));
        }
        for name in actual_names {
            let child_rel = if dir_rel.is_empty() {
                name.clone()
            } else {
                format!("{dir_rel}/{name}")
            };
            if dir_set.contains(child_rel.as_str()) {
                queue.push(child_rel);
            }
        }
    }

    // 2. Verify every canonical file's size and BLAKE3 root, plus aggregate tree_root.
    let mut tree_hasher = FolderTreeRootHasher::new(&record.manifest_hash);
    let mut total_bytes = 0u64;
    for f in &manifest.files {
        let (parent, name) = split_parent(&f.path);
        let opened_parent = if parent.is_empty() {
            None
        } else {
            Some(open_rel_dir_nofollow(published_root, parent, root_id)?)
        };
        let parent_ref = opened_parent.as_ref().unwrap_or(published_root);
        let (mut file, _ev) =
            match open_child_file_nofollow(parent_ref, name, Some(root_id), false) {
                Ok(pair) => pair,
                Err(TransferError::UnsupportedSourceType(msg)) => {
                    return Ok(TreeVerifyResult::Diverged(format!(
                        "published file `{}` replaced or missing: {msg}",
                        f.path
                    )));
                }
                Err(e) => return Err(e),
            };
        let (actual_len, actual_hash) = stream_blake3_file(&mut file)?;
        if actual_len != f.size || actual_hash != f.bao_root {
            return Ok(TreeVerifyResult::Diverged(format!(
                "published file `{}` content or size diverged",
                f.path
            )));
        }
        total_bytes = total_bytes.saturating_add(actual_len);
        tree_hasher.push_file_root(&actual_hash);
    }
    if total_bytes != record.total_bytes || tree_hasher.finalize() != record.tree_root {
        return Ok(TreeVerifyResult::Diverged(
            "published folder aggregate total_bytes or tree_root diverged".into(),
        ));
    }
    Ok(TreeVerifyResult::Verified)
}

fn open_rel_dir_nofollow(
    root: &Dir,
    rel: &str,
    root_id: crate::FileIdentity,
) -> Result<Dir, TransferError> {
    let mut cur: Option<Dir> = None;
    for seg in rel.split('/') {
        let parent = cur.as_ref().unwrap_or(root);
        let (next, _) = open_child_dir_nofollow(parent, seg, Some(root_id))?;
        cur = Some(next);
    }
    cur.ok_or_else(|| TransferError::InvalidFileName("empty relative dir".into()))
}

fn split_parent(path: &str) -> (&str, &str) {
    path.rsplit_once('/').unwrap_or(("", path))
}
