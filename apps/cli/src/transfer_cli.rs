use std::io::{self, Write};
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result};
use dropsite_core::{
    CoreCommand, CoreEvent, DurabilityLevel, TransferKind, TransferState, start_core_with_config,
};

use crate::args::{
    escape_for_terminal, flag_val, has_flag, load_or_create_identity, make_trust_store,
    prompt_folder_transfer_yes_no, prompt_pairing_yes_no, prompt_transfer_yes_no,
};

pub async fn cmd_listen(args: &[String]) -> Result<()> {
    let dir = PathBuf::from(flag_val(args, "--data-dir").context("--data-dir required")?);
    let auto_accept_pairing = has_flag(args, "--auto-accept");
    #[cfg(debug_assertions)]
    let test_auto_accept_transfers = has_flag(args, "--test-auto-accept-transfers");
    #[cfg(not(debug_assertions))]
    let test_auto_accept_transfers = false;
    if test_auto_accept_transfers {
        eprintln!(
            "[WARNING] --test-auto-accept-transfers is enabled (TEST-ONLY: auto-accepting file and folder offers from trusted peers)"
        );
    }
    let receive_dir = flag_val(args, "--receive-dir").map(PathBuf::from);
    let id = load_or_create_identity(args, &dir)?;
    let trust = make_trust_store(args, &dir)?;
    let cfg = crate::resume_cli::core_config(args, &dir, receive_dir);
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
                    kind,
                    peer_device_id,
                    peer_label,
                    file_name,
                    total_bytes,
                    file_count,
                    dir_count,
                    manifest_bytes,
                    ..
                }) => {
                    let safe_name = escape_for_terminal(&file_name);
                    let safe_label = escape_for_terminal(&peer_label);
                    match kind {
                        TransferKind::SingleFile => {
                            println!(
                                "TRANSFER_OFFER local_id={local_id} peer={peer_device_id} label={safe_label} file={safe_name} bytes={total_bytes}"
                            );
                        }
                        TransferKind::Folder => {
                            let fc = file_count.unwrap_or(0);
                            let dc = dir_count.unwrap_or(0);
                            let mb = manifest_bytes.unwrap_or(0);
                            println!(
                                "TRANSFER_OFFER local_id={local_id} kind=folder peer={peer_device_id} label={safe_label} folder={safe_name} files={fc} dirs={dc} bytes={total_bytes} manifest_bytes={mb}"
                            );
                        }
                    }
                    let _ = io::stdout().flush();
                    let accept = if test_auto_accept_transfers {
                        true
                    } else {
                        let pid = peer_device_id.to_string();
                        let pl = peer_label.clone();
                        let fnm = file_name.clone();
                        match kind {
                            TransferKind::SingleFile => tokio::task::spawn_blocking(move || {
                                prompt_transfer_yes_no(&pl, &pid, &fnm, total_bytes)
                            })
                            .await
                            .unwrap_or(false),
                            TransferKind::Folder => {
                                let fc = file_count.unwrap_or(0);
                                let dc = dir_count.unwrap_or(0);
                                tokio::task::spawn_blocking(move || {
                                    prompt_folder_transfer_yes_no(&pl, &pid, &fnm, fc, dc, total_bytes)
                                })
                                .await
                                .unwrap_or(false)
                            }
                        }
                    };
                    let _ = core
                        .send(cmd_id, CoreCommand::RespondToTransferOffer { local_id, accept })
                        .await;
                    cmd_id += 1;
                }
                Ok(CoreEvent::TransferTerminal { local_id, kind, state, .. }) => {
                    if let Some(bytes) = core
                        .snapshot()
                        .terminal_transfers
                        .iter()
                        .find(|record| record.view.local_id == local_id)
                        .and_then(|record| record.view.resume_payload_bytes)
                    {
                        println!("RESUME_PAYLOAD_BYTES local_id={local_id} bytes={bytes}");
                    }
                    crate::send_cli::print_resume_fallback(&core, local_id);
                    print_transfer_terminal(local_id, kind, &state);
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

pub(crate) fn print_transfer_terminal(local_id: u64, kind: TransferKind, state: &TransferState) {
    let key = match kind {
        TransferKind::SingleFile => "file",
        TransferKind::Folder => "folder",
    };
    match state {
        TransferState::Completed {
            final_name,
            durability,
        } => {
            println!(
                "TRANSFER_COMPLETED local_id={local_id} {key}={} durability={}",
                escape_for_terminal(final_name),
                durability_label(*durability)
            );
        }
        TransferState::FinalizedDurabilityUncertain { final_name, reason } => {
            println!(
                "TRANSFER_UNCERTAIN local_id={local_id} {key}={} reason={reason}",
                escape_for_terminal(final_name)
            );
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

pub(crate) fn durability_label(d: DurabilityLevel) -> &'static str {
    match d {
        DurabilityLevel::FullDirectoryAndFileSync => "full_dir_and_file_sync",
        DurabilityLevel::DirectoryAndFileSyncedWithoutFullBarrier => {
            "dir_and_file_synced_without_full_barrier"
        }
        DurabilityLevel::FileFlushedDirectorySyncUnavailable => "file_flushed_dir_sync_unavailable",
    }
}
