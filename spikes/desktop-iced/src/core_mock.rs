#![forbid(unsafe_code)]

use tokio::sync::{broadcast, mpsc, watch};

/// Expresses user intent to the core engine.
#[derive(Debug, Clone)]
pub enum CoreCommand {
    StartSimulatedTransfer { label: String, total_bytes: u64 },
    CancelTransfer,
    QueueSelectedFiles(Vec<String>),
}

/// Synchronous/awaited acceptance or rejection of a command.
#[derive(Debug, Clone)]
pub struct CommandResult {
    pub command_id: u64,
    pub accepted: bool,
    pub message: String,
}

/// Authoritative application state snapshot (single source of truth; UI projects from this).
#[derive(Debug, Clone, Default)]
pub struct CoreSnapshot {
    pub seq: u64,
    pub status: String,
    pub active_transfer_label: Option<String>,
    pub bytes_transferred: u64,
    pub total_bytes: u64,
    pub queued_files: Vec<String>,
}

/// Bounded transition event stream; lag triggers mandatory CoreSnapshot resync.
#[derive(Debug, Clone)]
pub enum CoreEvent {
    Progress { seq: u64, bytes: u64, total: u64 },
    TransferCompleted { seq: u64, label: String },
    SnapshotUpdated(CoreSnapshot),
}

#[derive(Clone)]
pub struct MockCoreHandle {
    cmd_tx: mpsc::Sender<(u64, CoreCommand)>,
    snap_rx: watch::Receiver<CoreSnapshot>,
    event_tx: broadcast::Sender<CoreEvent>,
}

impl MockCoreHandle {
    pub fn spawn() -> Self {
        let (cmd_tx, mut cmd_rx) = mpsc::channel::<(u64, CoreCommand)>(32);
        let initial = CoreSnapshot {
            seq: 1,
            status: "Idle (LAN-only mock core)".into(),
            ..Default::default()
        };
        let (snap_tx, snap_rx) = watch::channel(initial.clone());
        let (event_tx, _) = broadcast::channel(64);
        let ev_out = event_tx.clone();

        tokio::spawn(async move {
            let mut state = initial;
            let mut transfer_active = false;
            let mut tick = tokio::time::interval(std::time::Duration::from_millis(50));
            loop {
                tokio::select! {
                    Some((_id, cmd)) = cmd_rx.recv() => {
                        state.seq += 1;
                        match cmd {
                            CoreCommand::StartSimulatedTransfer { label, total_bytes } => {
                                state.active_transfer_label = Some(label);
                                state.bytes_transferred = 0;
                                state.total_bytes = total_bytes;
                                state.status = "Transferring...".into();
                                transfer_active = true;
                            }
                            CoreCommand::CancelTransfer => {
                                state.active_transfer_label = None;
                                state.status = "Transfer cancelled".into();
                                transfer_active = false;
                            }
                            CoreCommand::QueueSelectedFiles(files) => {
                                state.queued_files = files;
                                state.status = format!("Queued {} file(s)", state.queued_files.len());
                            }
                        }
                        let _ = snap_tx.send(state.clone());
                        let _ = ev_out.send(CoreEvent::SnapshotUpdated(state.clone()));
                    }
                    _ = tick.tick(), if transfer_active => {
                        state.seq += 1;
                        state.bytes_transferred = (state.bytes_transferred + 8 * 1024 * 1024).min(state.total_bytes);
                        if state.bytes_transferred >= state.total_bytes {
                            transfer_active = false;
                            let label = state.active_transfer_label.take().unwrap_or_default();
                            state.status = format!("Completed: {label}");
                            let _ = snap_tx.send(state.clone());
                            let _ = ev_out.send(CoreEvent::TransferCompleted { seq: state.seq, label });
                        } else {
                            let _ = snap_tx.send(state.clone());
                            let _ = ev_out.send(CoreEvent::Progress {
                                seq: state.seq,
                                bytes: state.bytes_transferred,
                                total: state.total_bytes,
                            });
                        }
                    }
                }
            }
        });

        Self {
            cmd_tx,
            snap_rx,
            event_tx,
        }
    }

    pub fn snapshot(&self) -> CoreSnapshot {
        self.snap_rx.borrow().clone()
    }

    pub fn subscribe(&self) -> broadcast::Receiver<CoreEvent> {
        self.event_tx.subscribe()
    }

    pub async fn send(&self, command_id: u64, cmd: CoreCommand) -> CommandResult {
        match self.cmd_tx.send((command_id, cmd)).await {
            Ok(()) => CommandResult {
                command_id,
                accepted: true,
                message: "accepted".into(),
            },
            Err(e) => CommandResult {
                command_id,
                accepted: false,
                message: e.to_string(),
            },
        }
    }
}
