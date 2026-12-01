//! Durable journal for atomic folder publication.

use std::io::Write;

use cap_std::fs::Dir;
use serde::{Deserialize, Serialize};

use crate::durability::{
    FINALIZE_RECORD_NAME, FINALIZE_TMP_NAME, FinalizationPhase, FinalizeFaultHooks,
};
use crate::platform::{
    DurabilityLevel, StagedFileEvidence, combine_durability, open_child_file_create_new_nofollow,
    sync_dir_handle, sync_file_durable_level,
};
use crate::{ResourceBudgetManager, TransferError};

/// Persistent crash-recovery journal record for an atomic folder publication (`INV-FS-04`, `P1-03`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FolderFinalizationRecord {
    pub staging_key: String,
    pub desired_name: String,
    pub attempted_name: String,
    pub staged_evidence: StagedFileEvidence,
    pub total_bytes: u64,
    pub file_count: u64,
    pub dir_count: u64,
    pub manifest_bytes: u64,
    #[serde(with = "serde_bytes")]
    pub manifest_hash: [u8; 32],
    #[serde(with = "serde_bytes")]
    pub tree_root: [u8; 32],
    pub pre_rename_durability: DurabilityLevel,
    pub final_durability: Option<DurabilityLevel>,
    pub phase: FinalizationPhase,
}

/// Publish claims that hold as soon as the flushed journal replaces the previous record.
/// The caller can incorporate the returned sync level into a live completion after directory sync.
pub(crate) fn persist_folder_record(
    dir: &Dir,
    record: &mut FolderFinalizationRecord,
    budgets: &ResourceBudgetManager,
    hooks: FinalizeFaultHooks,
) -> Result<DurabilityLevel, TransferError> {
    let conservative_pre_dir_sync = DurabilityLevel::FileFlushedDirectorySyncUnavailable;
    record.pre_rename_durability = conservative_pre_dir_sync;
    if matches!(
        record.phase,
        FinalizationPhase::Completed { .. } | FinalizationPhase::CompletedIdentityUncertain { .. }
    ) {
        record.final_durability = Some(conservative_pre_dir_sync);
    }
    let mut encoded = Vec::new();
    ciborium::into_writer(&*record, &mut encoded)
        .map_err(|e| TransferError::Io(format!("encode finalization record failed: {e}")))?;

    let _permit = budgets.try_acquire_open_file()?;
    let d_file = {
        let _ = dir.remove_file(FINALIZE_TMP_NAME);
        let (mut tmp, _) = open_child_file_create_new_nofollow(dir, FINALIZE_TMP_NAME, None)
            .map_err(|e| TransferError::Io(format!("create finalize.tmp failed: {e}")))?;
        tmp.write_all(&encoded)
            .map_err(|e| TransferError::Io(format!("write finalize.tmp failed: {e}")))?;
        let raw_file_dur = sync_file_durable_level(&tmp)?;
        match hooks.simulate_journal_file_sync_durability {
            Some(ov) => combine_durability(raw_file_dur, ov),
            None => raw_file_dur,
        }
    };

    dir.rename(FINALIZE_TMP_NAME, dir, FINALIZE_RECORD_NAME)
        .map_err(|e| TransferError::Io(format!("atomic replace finalize.cbor failed: {e}")))?;
    if hooks.simulate_crash_after_completed_journal_replace {
        return Err(TransferError::Io(
            "simulated crash immediately after journal replacement before directory sync".into(),
        ));
    }

    let d_dir = {
        let raw_dir_dur = sync_dir_handle(dir)?;
        match hooks.simulate_journal_dir_sync_durability {
            Some(ov) => combine_durability(raw_dir_dur, ov),
            None => raw_dir_dur,
        }
    };
    Ok(combine_durability(d_file, d_dir))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::durability::load_stored_record_bounded;
    use crate::platform::dir_evidence_from_handle;
    use crate::{StoredFinalizationRecord, TransferBudgetConfig};

    #[test]
    fn persisted_completed_durability_never_overstates_journal_sync() {
        let td = tempfile::tempdir().unwrap();
        let dir = Dir::open_ambient_dir(td.path(), cap_std::ambient_authority()).unwrap();
        let budgets = ResourceBudgetManager::new(TransferBudgetConfig::default());
        let ev = dir_evidence_from_handle(&dir).unwrap();
        let mut record = FolderFinalizationRecord {
            staging_key: "0123456789abcdef0123456789abcdef".into(),
            desired_name: "demo".into(),
            attempted_name: "demo".into(),
            staged_evidence: ev,
            total_bytes: 0,
            file_count: 0,
            dir_count: 0,
            manifest_bytes: 16,
            manifest_hash: [0x11; 32],
            tree_root: [0x22; 32],
            pre_rename_durability: DurabilityLevel::FullDirectoryAndFileSync,
            final_durability: None,
            phase: FinalizationPhase::Completed {
                final_name: "demo".into(),
            },
        };
        let weak = DurabilityLevel::FileFlushedDirectorySyncUnavailable;
        for hooks in [
            FinalizeFaultHooks {
                simulate_journal_file_sync_durability: Some(weak),
                ..Default::default()
            },
            FinalizeFaultHooks {
                simulate_journal_dir_sync_durability: Some(weak),
                ..Default::default()
            },
        ] {
            record.final_durability = Some(DurabilityLevel::FullDirectoryAndFileSync);
            let achieved = persist_folder_record(&dir, &mut record, &budgets, hooks).unwrap();
            assert_eq!(achieved, weak, "{hooks:?}");
            assert_eq!(record.final_durability, Some(weak));
            let StoredFinalizationRecord::Folder(loaded) =
                load_stored_record_bounded(&dir).unwrap()
            else {
                panic!("expected folder finalization record");
            };
            assert_eq!(loaded.final_durability, Some(weak));
            assert_eq!(budgets.snapshot().active_open_files, 0);
        }
    }
}
