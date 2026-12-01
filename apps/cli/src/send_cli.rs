use std::io::{self, Write};
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use dropsite_core::{
    CoreCommand, CoreEvent, CoreHandle, TransferKind, TransferState, start_core_with_config,
};

use crate::args::{escape_for_terminal, flag_val, load_or_create_identity, make_trust_store};
use crate::transfer_cli::durability_label;

pub async fn cmd_send(args: &[String]) -> Result<()> {
    let dir = PathBuf::from(flag_val(args, "--data-dir").context("--data-dir required")?);
    let ticket = flag_val(args, "--ticket").context("--ticket required")?;
    let (kind, source_path) = match (flag_val(args, "--file"), flag_val(args, "--folder")) {
        (Some(f), None) => (TransferKind::SingleFile, PathBuf::from(f)),
        (None, Some(d)) => (TransferKind::Folder, PathBuf::from(d)),
        (Some(_), Some(_)) => bail!("specify either --file or --folder, not both"),
        (None, None) => bail!("--file or --folder required"),
    };
    let max_secs: u64 = flag_val(args, "--timeout-secs")
        .and_then(|s| s.parse().ok())
        .unwrap_or(3600);

    let id = load_or_create_identity(args, &dir)?;
    let trust = make_trust_store(args, &dir)?;
    #[allow(unused_mut)]
    let mut cfg = crate::resume_cli::core_config(args, &dir, None);
    #[cfg(debug_assertions)]
    if let Some(delay) = flag_val(args, "--test-read-delay-ms").and_then(|v| v.parse().ok()) {
        eprintln!("[WARNING] --test-read-delay-ms is enabled (TEST-ONLY: throttles source reads)");
        cfg.stream_io_fault_hooks.read_delay_ms = delay;
    }
    let core = start_core_with_config(id, trust, cfg).await?;
    let outcome = run_send_flow(
        &core,
        kind,
        ticket,
        source_path,
        Duration::from_secs(max_secs),
    )
    .await;
    core.shutdown().await;
    outcome
}

async fn run_send_flow(
    core: &CoreHandle,
    kind: TransferKind,
    ticket: String,
    source_path: PathBuf,
    timeout: Duration,
) -> Result<()> {
    let mut events = core.subscribe();
    let cmd = match kind {
        TransferKind::SingleFile => CoreCommand::SendFile {
            ticket,
            source_path,
        },
        TransferKind::Folder => CoreCommand::SendFolder {
            ticket,
            source_path,
        },
    };
    let res = core.send(1, cmd).await;
    if !res.accepted {
        bail!("send command rejected: {}", res.message);
    }
    let local_id: u64 = res
        .message
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .context("unexpected send response format")?;
    println!("TRANSFER_STARTED={local_id}");
    io::stdout().flush()?;

    let final_state = tokio::time::timeout(timeout, async {
        let mut cancel_sent = false;
        // Pin Ctrl-C future ONCE outside the loop so signals are never lost between progress events.
        let ctrl_c = tokio::signal::ctrl_c();
        tokio::pin!(ctrl_c);
        loop {
            if let Some(rec) = core
                .snapshot()
                .terminal_transfers
                .iter()
                .find(|r| r.view.local_id == local_id)
            {
                return Ok(rec.view.state.clone());
            }
            tokio::select! {
                _ = &mut ctrl_c, if !cancel_sent => {
                    cancel_sent = true;
                    eprintln!("\nCancelling transfer {local_id}...");
                    let _ = core.send(2, CoreCommand::CancelTransfer { local_id }).await;
                }
                ev = events.recv() => match ev {
                    Ok(CoreEvent::TransferTerminal { local_id: lid, state, .. }) if lid == local_id => {
                        return Ok(state);
                    }
                    Ok(CoreEvent::TransferStateChanged { local_id: lid, state, .. }) if lid == local_id => {
                        eprintln!("TRANSFER_PHASE={}", transfer_phase_label(&state));
                        let _ = io::stderr().flush();
                    }
                    Ok(CoreEvent::TransferProgress { local_id: lid, bytes_transferred, total_bytes, .. }) if lid == local_id => {
                        eprintln!("TRANSFER_PROGRESS bytes={bytes_transferred}/{total_bytes}");
                        let _ = io::stderr().flush();
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => bail!("core closed"),
                    _ => {}
                }
            }
        }
    })
    .await
    .context("transfer timed out")??;

    eprintln!();
    print_resume_fallback(core, local_id);
    match final_state {
        TransferState::Completed {
            final_name,
            durability,
        } => {
            println!(
                "TRANSFER_COMPLETED={} durability={}",
                escape_for_terminal(&final_name),
                durability_label(durability)
            );
            io::stdout().flush()?;
            Ok(())
        }
        TransferState::CompletionUncertain { reason } => {
            println!("TRANSFER_UNCERTAIN={reason}");
            bail!("transfer completion uncertain: {reason}")
        }
        TransferState::Rejected { reason } => {
            println!("TRANSFER_REJECTED={reason}");
            bail!("transfer rejected: {reason}")
        }
        TransferState::Cancelled { reason } => {
            println!("TRANSFER_CANCELLED={reason}");
            bail!("transfer cancelled: {reason}")
        }
        TransferState::Failed { reason } => {
            println!("TRANSFER_FAILED={reason}");
            bail!("transfer failed: {reason}")
        }
        other => bail!("unexpected terminal transfer state: {other:?}"),
    }
}

fn transfer_phase_label(state: &TransferState) -> &'static str {
    match state {
        TransferState::Offered => "Offered",
        TransferState::PendingConsent => "PendingConsent",
        TransferState::Preparing => "Preparing",
        TransferState::Streaming => "Streaming",
        TransferState::Finalizing => "Finalizing",
        TransferState::Completed { .. } => "Completed",
        TransferState::FinalizedDurabilityUncertain { .. } => "FinalizedDurabilityUncertain",
        TransferState::CompletionUncertain { .. } => "CompletionUncertain",
        TransferState::Rejected { .. } => "Rejected",
        TransferState::Cancelled { .. } => "Cancelled",
        TransferState::Failed { .. } => "Failed",
    }
}

/// Report that resume-capable peers transferred without resume because a
/// retention limit was reached (D4).
pub(crate) fn print_resume_fallback(core: &dropsite_core::CoreHandle, local_id: u64) {
    if let Some(reason) = core
        .snapshot()
        .terminal_transfers
        .iter()
        .find(|record| record.view.local_id == local_id)
        .and_then(|record| record.view.resume_fallback.clone())
    {
        println!("RESUME_FALLBACK local_id={local_id} reason={reason}");
    }
}
