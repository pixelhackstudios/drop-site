use std::io::{self, Write};
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use dropsite_core::{
    CoreCommand, CoreConfig, CoreEvent, CoreHandle, DurabilityLevel, TransferState,
    start_core_with_config,
};

use crate::args::{
    escape_for_terminal, flag_val, has_flag, load_or_create_identity, make_transport_cfg,
    make_trust_store, prompt_pairing_yes_no, prompt_transfer_yes_no,
};

pub async fn cmd_listen(args: &[String]) -> Result<()> {
    let dir = PathBuf::from(flag_val(args, "--data-dir").context("--data-dir required")?);
    let auto_accept_pairing = has_flag(args, "--auto-accept");
    let test_auto_accept_transfers = has_flag(args, "--test-auto-accept-transfers");
    if test_auto_accept_transfers {
        eprintln!("[WARNING] --test-auto-accept-transfers is enabled (TEST-ONLY: auto-accepting file offers from trusted peers)");
    }
    let receive_dir = flag_val(args, "--receive-dir").map(PathBuf::from);
    let id = load_or_create_identity(args, &dir)?;
    let trust = make_trust_store(args, &dir)?;
    let cfg = CoreConfig {
        transport: make_transport_cfg(args),
        receive_dir,
        ..CoreConfig::default()
    };
    let core = start_core_with_config(id, trust, cfg).await?;
    let snap = core.snapshot();
    println!("DEVICE_ID={}", snap.device_id);
    println!("TICKET={}", snap.connection_ticket);
    io::stdout().flush()?;

    let mut events = core.subscribe();
    let max_secs: u64 = flag_val(args, "--timeout-secs")
        .and_then(|s| s.parse().ok())
        .unwrap_or(300);

    let mut cmd_id = 1u64;
    let _ = tokio::time::timeout(Duration::from_secs(max_secs), async {
        loop {
            match events.recv().await {
                Ok(CoreEvent::PairingPrompt {
                    session_id_hex,
                    peer_device_id,
                    peer_label,
                    sas_display,
                    ..
                }) => {
                    let safe_label = escape_for_terminal(&peer_label);
                    println!("PAIR_PROMPT session={session_id_hex} peer={peer_device_id} label={safe_label} sas={sas_display}");
                    let _ = io::stdout().flush();
                    let accept = if auto_accept_pairing {
                        true
                    } else {
                        let sas = sas_display.clone();
                        tokio::task::spawn_blocking(move || prompt_pairing_yes_no(&sas))
                            .await
                            .unwrap_or(false)
                    };
                    let _ = core
                        .send(cmd_id, CoreCommand::RespondToPairing { session_id_hex, accept })
                        .await;
                    cmd_id += 1;
                }
                Ok(CoreEvent::PairingCompleted { peer_device_id, .. }) => {
                    println!("PAIRED={peer_device_id}");
                    let _ = io::stdout().flush();
                }
                Ok(CoreEvent::PairingFailed { reason, .. }) => {
                    println!("PAIR_FAILED={reason}");
                    let _ = io::stdout().flush();
                }
                Ok(CoreEvent::TransferOfferReceived {
                    local_id,
                    peer_device_id,
                    peer_label,
                    file_name,
                    total_bytes,
                    ..
                }) => {
                    let safe_file = escape_for_terminal(&file_name);
                    let safe_label = escape_for_terminal(&peer_label);
                    println!(
                        "TRANSFER_OFFER local_id={local_id} peer={peer_device_id} label={safe_label} file={safe_file} bytes={total_bytes}"
                    );
                    let _ = io::stdout().flush();
                    let accept = if test_auto_accept_transfers {
                        true
                    } else {
                        let pid = peer_device_id.to_string();
                        let pl = peer_label.clone();
                        let fnm = file_name.clone();
                        tokio::task::spawn_blocking(move || {
                            prompt_transfer_yes_no(&pl, &pid, &fnm, total_bytes)
                        })
                        .await
                        .unwrap_or(false)
                    };
                    let _ = core
                        .send(cmd_id, CoreCommand::RespondToTransferOffer { local_id, accept })
                        .await;
                    cmd_id += 1;
                }
                Ok(CoreEvent::TransferTerminal { local_id, state, .. }) => {
                    print_transfer_terminal(local_id, &state);
                    let _ = io::stdout().flush();
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                _ => {}
            }
        }
    })
    .await;
    core.shutdown().await;
    Ok(())
}

pub async fn cmd_send(args: &[String]) -> Result<()> {
    let dir = PathBuf::from(flag_val(args, "--data-dir").context("--data-dir required")?);
    let ticket = flag_val(args, "--ticket").context("--ticket required")?;
    let source_path = PathBuf::from(flag_val(args, "--file").context("--file required")?);
    let max_secs: u64 = flag_val(args, "--timeout-secs")
        .and_then(|s| s.parse().ok())
        .unwrap_or(3600);

    let id = load_or_create_identity(args, &dir)?;
    let trust = make_trust_store(args, &dir)?;
    let cfg = CoreConfig {
        transport: make_transport_cfg(args),
        ..CoreConfig::default()
    };
    let core = start_core_with_config(id, trust, cfg).await?;
    let outcome = run_send_flow(&core, ticket, source_path, Duration::from_secs(max_secs)).await;
    core.shutdown().await;
    outcome
}

async fn run_send_flow(
    core: &CoreHandle,
    ticket: String,
    source_path: PathBuf,
    timeout: Duration,
) -> Result<()> {
    let mut events = core.subscribe();
    let res = core.send(1, CoreCommand::SendFile { ticket, source_path }).await;
    if !res.accepted {
        bail!("send command rejected: {}", res.message);
    }
    let local_id: u64 = res
        .message
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .context("unexpected SendFile response format")?;
    println!("TRANSFER_STARTED={local_id}");
    io::stdout().flush()?;

    let final_state = tokio::time::timeout(timeout, async {
        let mut cancel_sent = false;
        // Pin Ctrl-C future ONCE outside the loop so signals are never lost between progress events!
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
    match final_state {
        TransferState::Completed { final_name, durability } => {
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

fn print_transfer_terminal(local_id: u64, state: &TransferState) {
    match state {
        TransferState::Completed { final_name, durability } => {
            println!(
                "TRANSFER_COMPLETED local_id={local_id} file={} durability={}",
                escape_for_terminal(final_name),
                durability_label(*durability)
            );
        }
        TransferState::FinalizedDurabilityUncertain { final_name, reason } => {
            println!("TRANSFER_UNCERTAIN local_id={local_id} file={} reason={reason}", escape_for_terminal(final_name));
        }
        TransferState::CompletionUncertain { reason } => {
            println!("TRANSFER_UNCERTAIN local_id={local_id} reason={reason}");
        }
        TransferState::Rejected { reason } => {
            println!("TRANSFER_REJECTED local_id={local_id} reason={reason}");
        }
        TransferState::Cancelled { reason } => {
            println!("TRANSFER_CANCELLED local_id={local_id} reason={reason}");
        }
        TransferState::Failed { reason } => {
            println!("TRANSFER_FAILED local_id={local_id} reason={reason}");
        }
        _ => {}
    }
}

fn durability_label(d: DurabilityLevel) -> &'static str {
    match d {
        DurabilityLevel::FullDirectoryAndFileSync => "full_dir_and_file_sync",
        DurabilityLevel::DirectoryAndFileSyncedWithoutFullBarrier => {
            "dir_and_file_synced_without_full_barrier"
        }
        DurabilityLevel::FileFlushedDirectorySyncUnavailable => "file_flushed_dir_sync_unavailable",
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
