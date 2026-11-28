//! Retained single-file transfer commands: `resumable`, `retry`, `discard`.
//!
//! All state comes from `CoreSnapshot::resumable_transfers`; actions are
//! `CoreCommand`s. Release builds do not advertise resume, so these commands
//! report no retained transfers there.

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use dropsite_core::{
    CoreCommand, CoreConfig, CoreEvent, CoreHandle, TransferDirection, start_core_with_config,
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
        bail!("discard rejected: {}", result.message);
    }
    println!("DISCARDED={id_hex}");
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
    let terminal = tokio::time::timeout(Duration::from_secs(max_secs), async {
        loop {
            match events.recv().await {
                Ok(CoreEvent::TransferTerminal {
                    local_id,
                    kind,
                    state,
                    ..
                }) => {
                    return Ok((local_id, kind, state));
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => bail!("core closed"),
                _ => {}
            }
        }
    })
    .await
    .context("retry timed out");
    let resume_payload = core
        .snapshot()
        .terminal_transfers
        .back()
        .and_then(|record| record.view.resume_payload_bytes);
    core.shutdown().await;
    let (local_id, kind, state) = terminal??;
    if let Some(bytes) = resume_payload {
        println!("RETRY_PAYLOAD_BYTES={bytes}");
    }
    crate::transfer_cli::print_transfer_terminal(local_id, kind, &state);
    io::stdout().flush()?;
    match state {
        dropsite_core::TransferState::Completed { .. } => Ok(()),
        other => bail!("retry ended: {other:?}"),
    }
}
