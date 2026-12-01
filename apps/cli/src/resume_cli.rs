//! Retained single-file transfer commands: `resumable`, `retry`, `discard`.
//!
//! All state comes from `CoreSnapshot::resumable_transfers`; actions are
//! `CoreCommand`s. Ephemeral profiles never advertise resume, so these
//! commands report no retained transfers for them.

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use dropsite_core::{
    CoreCommand, CoreConfig, CoreEvent, CoreHandle, DISCARD_CLEANUP_PENDING,
    TerminalTransferRecord, TransferDirection, start_core_with_config,
};

use crate::args::{
    escape_for_terminal, flag_val, has_flag, load_or_create_identity, make_transport_cfg,
    make_trust_store,
};

/// Core configuration for a persistent profile. Resume state lives in the data
/// directory; ephemeral identities have no durable trust and never resume.
pub fn core_config(args: &[String], data_dir: &Path, receive_dir: Option<PathBuf>) -> CoreConfig {
    let persistent = !has_flag(args, "--ephemeral");
    CoreConfig {
        transport: make_transport_cfg(args),
        receive_dir,
        resume_state_dir: persistent.then(|| data_dir.to_path_buf()),
        advertise_file_resume: persistent,
        advertise_folder_resume: persistent,
        ..CoreConfig::default()
    }
}

async fn start(args: &[String]) -> Result<(CoreHandle, PathBuf)> {
    let dir = PathBuf::from(flag_val(args, "--data-dir").context("--data-dir required")?);
    let receive_dir = flag_val(args, "--receive-dir").map(PathBuf::from);
    let id = load_or_create_identity(args, &dir)?;
    let trust = make_trust_store(args, &dir)?;
    let core = start_core_with_config(id, trust, core_config(args, &dir, receive_dir)).await?;
    Ok((core, dir))
}

fn role_label(role: TransferDirection) -> &'static str {
    match role {
        TransferDirection::Outbound => "sender",
        TransferDirection::Inbound => "receiver",
    }
}

pub async fn cmd_resumable(args: &[String]) -> Result<()> {
    let (core, _) = start(args).await?;
    for view in core.snapshot().resumable_transfers.values() {
        let checkpointed = view
            .checkpointed_bytes
            .map_or_else(|| "-".into(), |bytes| bytes.to_string());
        println!(
            "RESUMABLE id={} role={} peer={} file={} bytes={} checkpointed={checkpointed} expires_unix={}",
            view.id_hex,
            role_label(view.role),
            view.peer_device_id,
            escape_for_terminal(&view.file_name),
            view.total_bytes,
            view.expires_at_unix,
        );
    }
    io::stdout().flush()?;
    core.shutdown().await;
    Ok(())
}

pub async fn cmd_discard(args: &[String]) -> Result<()> {
    let id_hex = flag_val(args, "--id").context("--id required")?;
    let (core, _) = start(args).await?;
    let result = core
        .send(
            1,
            CoreCommand::DiscardResumable {
                id_hex: id_hex.clone(),
            },
        )
        .await;
    core.shutdown().await;
    if !result.accepted {
        bail!("discard not completed: {}", result.message);
    }
    // Eligibility is durably invalidated in both cases; remnants of a pending
    // cleanup stay charged and are removed by the next recovery.
    if result.message.starts_with(DISCARD_CLEANUP_PENDING) {
        println!("DISCARDED={id_hex} CLEANUP_PENDING=1");
    } else {
        println!("DISCARDED={id_hex}");
    }
    Ok(())
}

/// Retry from either side. The original sender starts the attempt; a receiver
/// asks the sender at `--ticket` and stays online to receive it.
pub async fn cmd_retry(args: &[String]) -> Result<()> {
    let id_hex = flag_val(args, "--id").context("--id required")?;
    let ticket = flag_val(args, "--ticket").context("--ticket required")?;
    let max_secs: u64 = flag_val(args, "--timeout-secs")
        .and_then(|s| s.parse().ok())
        .unwrap_or(3600);
    let (core, _) = start(args).await?;
    let role = core
        .snapshot()
        .resumable_transfers
        .get(&id_hex)
        .map(|view| view.role);
    let mut events = core.subscribe();
    let after_seq = core.snapshot().latest_terminal_seq;
    let result = core
        .send(
            1,
            CoreCommand::RetryTransfer {
                id_hex: id_hex.clone(),
                ticket,
            },
        )
        .await;
    if !result.accepted {
        core.shutdown().await;
        bail!("retry rejected: {}", result.message);
    }
    println!(
        "RETRY_STARTED={id_hex} role={}",
        role.map_or("unknown", role_label)
    );
    io::stdout().flush()?;
    // Accept only the terminal state of an attempt for this durable ID. Other
    // transfers may end meanwhile; the newest terminal record is not ours.
    let terminal = tokio::time::timeout(Duration::from_secs(max_secs), async {
        loop {
            match events.recv().await {
                Ok(CoreEvent::TransferTerminal { .. })
                | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                    let snapshot = core.snapshot();
                    if let Some(record) =
                        retry_terminal(snapshot.terminal_transfers.iter(), after_seq, &id_hex)
                    {
                        return Ok(record.view.clone());
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => bail!("core closed"),
                _ => {}
            }
        }
    })
    .await
    .context("retry timed out");
    core.shutdown().await;
    let view = terminal??;
    let (local_id, kind, state) = (view.local_id, view.kind, view.state);
    if let Some(bytes) = view.resume_payload_bytes {
        println!("RETRY_PAYLOAD_BYTES={bytes}");
    }
    crate::transfer_cli::print_transfer_terminal(local_id, kind, &state);
    io::stdout().flush()?;
    match state {
        dropsite_core::TransferState::Completed { .. } => Ok(()),
        other => bail!("retry ended: {other:?}"),
    }
}

/// The first attempt for `id_hex` to end after terminal sequence `after_seq`.
fn retry_terminal<'a>(
    mut records: impl Iterator<Item = &'a TerminalTransferRecord>,
    after_seq: u64,
    id_hex: &str,
) -> Option<&'a TerminalTransferRecord> {
    records.find(|record| {
        record.terminal_seq > after_seq && record.view.resume_id_hex.as_deref() == Some(id_hex)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use dropsite_core::{LocalIdentity, TransferKind, TransferState, TransferView};

    fn record(local_id: u64, resume_id_hex: Option<&str>, repaired: u64) -> TerminalTransferRecord {
        TerminalTransferRecord {
            terminal_seq: local_id,
            view: TransferView {
                local_id,
                transfer_id_hex: String::new(),
                kind: TransferKind::SingleFile,
                direction: TransferDirection::Inbound,
                peer_device_id: LocalIdentity::generate("peer").unwrap().device_id(),
                peer_label: "peer".into(),
                file_name: "file".into(),
                total_bytes: 0,
                file_count: None,
                dir_count: None,
                manifest_bytes: None,
                manifest_bytes_transferred: 0,
                dirs_staged: 0,
                prep_entry_index: None,
                bytes_prepared: 0,
                bytes_transferred: 0,
                resume_payload_bytes: Some(repaired),
                resume_stream_bytes: None,
                resume_id_hex: resume_id_hex.map(Into::into),
                resume_fallback: None,
                entries_audited: 0,
                dirs_synced: 0,
                state: TransferState::Cancelled {
                    reason: String::new(),
                },
                bao_root_hex: None,
                durability: None,
            },
        }
    }

    /// An unrelated transfer ending first, or ending after the retry and so
    /// becoming the newest terminal record, must not be reported (P2-01).
    #[test]
    fn retry_completion_is_correlated_with_the_requested_resume_id() {
        let records = [
            record(6, Some("aa"), 1),
            record(7, None, 0),
            record(8, Some("aa"), 12),
            record(9, Some("bb"), 99),
            record(10, None, 0),
        ];
        // Seq 6 is an earlier attempt for the same ID, before this command.
        let ours = retry_terminal(records.iter(), 6, "aa").unwrap();
        assert_eq!(ours.view.local_id, 8);
        assert_eq!(ours.view.resume_payload_bytes, Some(12));
        assert!(retry_terminal(records.iter(), 8, "aa").is_none());
        assert!(retry_terminal(records.iter(), 6, "cc").is_none());
    }
}
