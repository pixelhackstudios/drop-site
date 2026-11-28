use std::path::PathBuf;
use std::sync::Arc;

use dropsite_identity::DeviceId;
use dropsite_protocol::TransferId;
use dropsite_transfers::ValidatedFileName;
use dropsite_transport::ConnectionTicket;
use rand::RngCore;
use rand::rngs::OsRng;

use crate::config::FOLDER_TRANSFER_SUPPORTED;
use crate::engine::{RuntimeShared, mutate_snapshot};
use crate::folder_outbound::run_outbound_folder_transfer;
use crate::state::{CommandResult, CoreEvent};
use crate::transfer_outbound::allocate_local_transfer_id;
use crate::transfer_state::{TransferDirection, TransferKind, TransferState, TransferView};

/// Handle `CoreCommand::SendFolder` with explicit pre-spawn outbound admission control (`P1-04`),
/// immediate root precheck, Core-owned `local_id`, and full cancellation support across scanning,
/// dialing, handshake, and streaming.
///
/// Pre-authentication revocation policy (`P1-04`): `ConnectionTicket` carries only the transport
/// principal, not an authenticated `DeviceId` (Principle 2). Therefore `peer_device_id` remains
/// unset during pre-authentication scanning, local cancel by `local_id` interrupts scanning
/// immediately, and `RevokeTrust` for the target peer is enforced atomically right after
/// `IdentityHandshake` via `attach_outbound_wire_if_trusted` BEFORE any `FolderOffer` is sent.
pub(crate) async fn handle_send_folder_command(
    shared: Arc<RuntimeShared>,
    id: u64,
    ticket: String,
    source_path: PathBuf,
) -> CommandResult {
    if !FOLDER_TRANSFER_SUPPORTED || !shared.config.advertise_folder_transfer {
        return CommandResult {
            command_id: id,
            accepted: false,
            message: "folder transfer capability is disabled in CoreConfig".into(),
        };
    }
    let parsed_ticket = match ConnectionTicket::decode_string(&ticket) {
        Ok(t) => t,
        Err(e) => {
            return CommandResult {
                command_id: id,
                accepted: false,
                message: e.to_string(),
            };
        }
    };
    let Some(raw_name) = source_path
        .file_name()
        .and_then(|s| s.to_str())
        .map(str::to_owned)
    else {
        return CommandResult {
            command_id: id,
            accepted: false,
            message: "folder path lacks valid UTF-8 name".into(),
        };
    };
    let root_name = match ValidatedFileName::parse(&raw_name) {
        Ok(v) => v,
        Err(e) => {
            return CommandResult {
                command_id: id,
                accepted: false,
                message: e.to_string(),
            };
        }
    };
    // P1-04: Enforce bounded outbound preparation admission BEFORE spawning any probe or scan!
    let prep_permit = match shared.budgets.try_acquire_outbound_preparation() {
        Ok(p) => p,
        Err(e) => {
            return CommandResult {
                command_id: id,
                accepted: false,
                message: e.to_string(),
            };
        }
    };

    let probe_path = source_path.clone();
    let probe = tokio::task::spawn_blocking(move || match std::fs::symlink_metadata(&probe_path) {
        Ok(m) if m.file_type().is_symlink() => {
            Err("source folder root must not be a symlink".to_owned())
        }
        Ok(m) if !m.is_dir() => Err("source path is not a directory".to_owned()),
        Ok(_) => Ok(()),
        Err(e) => Err(format!("inspect source folder failed: {e}")),
    })
    .await;
    match probe {
        Ok(Ok(())) => {}
        Ok(Err(msg)) => {
            return CommandResult {
                command_id: id,
                accepted: false,
                message: msg,
            };
        }
        Err(e) => {
            return CommandResult {
                command_id: id,
                accepted: false,
                message: format!("source folder probe failed: {e}"),
            };
        }
    }

    let local_id = allocate_local_transfer_id(&shared);
    let mut tid_bytes = [0u8; 16];
    OsRng.fill_bytes(&mut tid_bytes);
    let transfer_id = TransferId(tid_bytes);
    let tid_hex = transfer_id.to_hex();
    let view = TransferView {
        local_id,
        transfer_id_hex: tid_hex.clone(),
        kind: TransferKind::Folder,
        direction: TransferDirection::Outbound,
        peer_device_id: DeviceId::from_ed25519_bytes([0u8; 32]),
        peer_label: String::new(),
        file_name: root_name.as_str().to_owned(),
        total_bytes: 0,
        file_count: None,
        dir_count: None,
        manifest_bytes: None,
        manifest_bytes_transferred: 0,
        dirs_staged: 0,
        prep_entry_index: None,
        bytes_prepared: 0,
        bytes_transferred: 0,
        resume_payload_bytes: None,
        resume_stream_bytes: None,
        resume_id_hex: None,
        resume_fallback: None,
        entries_audited: 0,
        dirs_synced: 0,
        state: TransferState::Preparing,
        bao_root_hex: None,
        durability: None,
    };
    let cancel_rx = shared
        .transfer_registry
        .lock()
        .await
        .register_outbound_early(local_id, TransferKind::Folder);
    let seq = mutate_snapshot(&shared, |st| {
        st.active_transfers.insert(local_id, view.clone());
    })
    .await;
    let _ = shared.event_tx.send(CoreEvent::TransferStateChanged {
        seq,
        local_id,
        transfer_id_hex: tid_hex,
        state: TransferState::Preparing,
    });

    let s = shared.clone();
    tokio::spawn(async move {
        run_outbound_folder_transfer(
            s,
            parsed_ticket,
            source_path,
            transfer_id,
            view,
            prep_permit,
            cancel_rx,
        )
        .await;
    });
    CommandResult {
        command_id: id,
        accepted: true,
        message: format!("transfer {local_id} started"),
    }
}
