#![forbid(unsafe_code)]

//! Phase 0 Spike B — Iced 0.14 Candidate Evaluation Harness.
//!
//! Instrumented under `AGENTS.md` agent launch authorization (isolated test runs; clean teardown).

mod core_mock;

use std::path::PathBuf;

use iced::widget::{button, column, container, progress_bar, row, text, text_editor};
use iced::{Color, Element, Fill, Subscription, Task, Theme, window};

use crate::core_mock::{CommandResult, CoreCommand, CoreEvent, CoreSnapshot, MockCoreHandle};

pub fn main() -> iced::Result {
    tracing_subscriber::fmt()
        .with_env_filter(std::env::var("RUST_LOG").unwrap_or_else(|_| "info".into()))
        .init();

    iced::application(
        DropSiteSpike::new,
        DropSiteSpike::update,
        DropSiteSpike::view,
    )
    .title("DropSite — Phase 0 Iced 0.14 Evaluation Spike")
    .theme(DropSiteSpike::theme)
    .subscription(DropSiteSpike::subscription)
    .run()
}

struct DropSiteSpike {
    core: MockCoreHandle,
    snapshot: CoreSnapshot,
    next_cmd_id: u64,
    notes: text_editor::Content,
    last_command_result: String,
    dropped_files: Vec<PathBuf>,
}

#[derive(Debug, Clone)]
enum Message {
    StartTransfer,
    CancelTransfer,
    PickFiles,
    FilesPicked(Vec<PathBuf>),
    FileDropped(PathBuf),
    EditorAction(text_editor::Action),
    CommandAck(CommandResult),
    CoreEventReceived(CoreEvent),
    ResyncSnapshot,
}

impl DropSiteSpike {
    fn new() -> (Self, Task<Message>) {
        let core = MockCoreHandle::spawn();
        let snapshot = core.snapshot();
        let state = Self {
            core,
            snapshot,
            next_cmd_id: 1,
            notes: text_editor::Content::with_text(
                "DropSite Iced 0.14 spike: test selection, copy/paste, IME, HiDPI, and idle CPU/GPU.",
            ),
            last_command_result: "Ready".into(),
            dropped_files: Vec::new(),
        };
        (state, Task::none())
    }

    fn theme(&self) -> Theme {
        Theme::custom(
            "DropSite Dark",
            iced::theme::Palette {
                background: Color::from_rgb8(0x12, 0x15, 0x1C),
                text: Color::from_rgb8(0xE8, 0xEC, 0xF4),
                primary: Color::from_rgb8(0x4C, 0x9A, 0xFF),
                success: Color::from_rgb8(0x3F, 0xB9, 0x7A),
                warning: Color::from_rgb8(0xE3, 0xB3, 0x41),
                danger: Color::from_rgb8(0xE0, 0x5A, 0x62),
            },
        )
    }

    fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::StartTransfer => {
                let id = self.take_cmd_id();
                let core = self.core.clone();
                Task::perform(
                    async move {
                        core.send(
                            id,
                            CoreCommand::StartSimulatedTransfer {
                                label: "4K_Capture_Demo.mkv".into(),
                                total_bytes: 256 * 1024 * 1024,
                            },
                        )
                        .await
                    },
                    Message::CommandAck,
                )
            }
            Message::CancelTransfer => {
                let id = self.take_cmd_id();
                let core = self.core.clone();
                Task::perform(
                    async move { core.send(id, CoreCommand::CancelTransfer).await },
                    Message::CommandAck,
                )
            }
            Message::PickFiles => Task::perform(
                async {
                    rfd::AsyncFileDialog::new()
                        .pick_files()
                        .await
                        .map(|handles| {
                            handles
                                .into_iter()
                                .map(|h| h.path().to_path_buf())
                                .collect()
                        })
                        .unwrap_or_default()
                },
                Message::FilesPicked,
            ),
            Message::FilesPicked(paths) => {
                let names: Vec<String> = paths.iter().map(|p| p.display().to_string()).collect();
                self.dropped_files = paths;
                let id = self.take_cmd_id();
                let core = self.core.clone();
                Task::perform(
                    async move { core.send(id, CoreCommand::QueueSelectedFiles(names)).await },
                    Message::CommandAck,
                )
            }
            Message::FileDropped(path) => {
                self.dropped_files.push(path);
                Task::none()
            }
            Message::EditorAction(action) => {
                self.notes.perform(action);
                Task::none()
            }
            Message::CommandAck(res) => {
                self.last_command_result =
                    format!("#{} ({}): {}", res.command_id, res.accepted, res.message);
                Task::none()
            }
            Message::CoreEventReceived(ev) => {
                match ev {
                    CoreEvent::SnapshotUpdated(snap) => self.snapshot = snap,
                    CoreEvent::Progress { seq, bytes, total } => {
                        self.snapshot.seq = seq;
                        self.snapshot.bytes_transferred = bytes;
                        self.snapshot.total_bytes = total;
                    }
                    CoreEvent::TransferCompleted { seq, label } => {
                        tracing::info!(seq, %label, "transfer completed");
                        self.snapshot = self.core.snapshot();
                    }
                }
                Task::none()
            }
            Message::ResyncSnapshot => {
                self.snapshot = self.core.snapshot();
                Task::none()
            }
        }
    }

    fn subscription(&self) -> Subscription<Message> {
        let drop_sub = iced::event::listen_with(|event, _status, _id| match event {
            iced::Event::Window(window::Event::FileDropped(path)) => {
                Some(Message::FileDropped(path))
            }
            _ => None,
        });

        let core_sub = Subscription::run_with(CoreSubKey(self.core.clone()), |key| {
            let rx = key.0.subscribe();
            iced::futures::stream::unfold(rx, |mut rx| async move {
                match rx.recv().await {
                    Ok(ev) => Some((Message::CoreEventReceived(ev), rx)),
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        Some((Message::ResyncSnapshot, rx))
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => None,
                }
            })
        });

        Subscription::batch([drop_sub, core_sub])
    }

    fn view(&self) -> Element<'_, Message> {
        let ratio = if self.snapshot.total_bytes > 0 {
            self.snapshot.bytes_transferred as f32 / self.snapshot.total_bytes as f32
        } else {
            0.0
        };

        let controls = row![
            button("Simulate 256 MiB Transfer").on_press(Message::StartTransfer),
            button("Cancel").on_press(Message::CancelTransfer),
            button("Pick Files (rfd)").on_press(Message::PickFiles),
        ]
        .spacing(12);

        let content = column![
            text("DropSite — Phase 0 Iced 0.14 Spike").size(24),
            text(format!(
                "Core Snapshot seq={} | Status: {}",
                self.snapshot.seq, self.snapshot.status
            )),
            progress_bar(0.0..=1.0, ratio),
            controls,
            text(format!("Last CommandResult: {}", self.last_command_result)),
            text(format!(
                "Dropped/Picked files: {}",
                self.dropped_files.len()
            )),
            text_editor(&self.notes)
                .on_action(Message::EditorAction)
                .height(140),
        ]
        .spacing(12);

        container(content)
            .padding(20)
            .width(Fill)
            .height(Fill)
            .into()
    }

    fn take_cmd_id(&mut self) -> u64 {
        let id = self.next_cmd_id;
        self.next_cmd_id += 1;
        id
    }
}

struct CoreSubKey(MockCoreHandle);

impl std::hash::Hash for CoreSubKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        0xD005_17E0u64.hash(state);
    }
}
