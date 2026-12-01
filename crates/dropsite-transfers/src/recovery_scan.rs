//! Enumerate recognized stage keys and dispatch bounded per-entry recovery.

use dropsite_identity::DeviceId;

use crate::confinement::{ConfinedReceiveRoot, validate_staging_key};
use crate::recovery::{RecoveryFaultHooks, RecoveryOutcome, RecoveryReport, recover_entry};
use crate::resume_ownership::folder_resume_stage_owner;
use crate::{ResourceBudgetManager, TransferBudgetConfig, TransferError};

/// Scan `.dropsite-staging/` on startup using default budgets (M1.2-compatible signature).
pub fn recover_all_finalizing(root: &ConfinedReceiveRoot) -> Result<RecoveryReport, TransferError> {
    recover_all_finalizing_with_budgets(
        root,
        &ResourceBudgetManager::new(TransferBudgetConfig::default()),
    )
}

/// Budget-owned startup recovery scan (`P1-02`, `P1-04`).
pub fn recover_all_finalizing_with_budgets(
    root: &ConfinedReceiveRoot,
    budgets: &ResourceBudgetManager,
) -> Result<RecoveryReport, TransferError> {
    recover_all_entries(root, budgets, None)
}

pub fn recover_all_staging_for_receiver(
    root: &ConfinedReceiveRoot,
    budgets: &ResourceBudgetManager,
    receiver: DeviceId,
) -> Result<RecoveryReport, TransferError> {
    recover_all_entries(root, budgets, Some(receiver))
}

fn recover_all_entries(
    root: &ConfinedReceiveRoot,
    budgets: &ResourceBudgetManager,
    receiver: Option<DeviceId>,
) -> Result<RecoveryReport, TransferError> {
    let mut report = RecoveryReport::default();
    let mut keys = Vec::new();
    {
        let _enum_permit = budgets.try_acquire_open_file()?;
        let entries = root
            .staging_dir()
            .entries()
            .map_err(|e| TransferError::Io(format!("read staging entries failed: {e}")))?;
        for entry_res in entries {
            let entry = match entry_res {
                Ok(e) => e,
                Err(e) => {
                    report
                        .errors
                        .push(("<entry>".into(), format!("read staging entry failed: {e}")));
                    continue;
                }
            };
            let name = entry.file_name();
            let Some(key) = name.to_str() else { continue };
            if validate_staging_key(key).is_ok() || folder_resume_stage_owner(key).is_some() {
                keys.push(key.to_owned());
            }
        }
    }
    for key in keys {
        match recover_entry(root, &key, budgets, RecoveryFaultHooks::default(), receiver) {
            Ok(RecoveryOutcome::NoRecord) => {}
            Ok(outcome) => report.outcomes.push((key, outcome)),
            Err(err) => report.errors.push((key, err.to_string())),
        }
    }
    Ok(report)
}
