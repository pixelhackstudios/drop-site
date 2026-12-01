use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use dropsite_identity::LocalIdentity;
use dropsite_transfers::SenderResumeStore;

use crate::resume_integration_test::{config, trust, until};
use crate::{CoreCommand, CoreHandle, TransferState, start_core_with_config};

async fn send_folder(sender: &CoreHandle, receiver: &CoreHandle, path: PathBuf, command: u64) {
    assert!(
        sender
            .send(
                1,
                CoreCommand::SendFolder {
                    ticket: receiver.snapshot().connection_ticket,
                    source_path: path,
                }
            )
            .await
            .accepted
    );
    let local_id = until("concurrent folder offer", || {
        receiver
            .snapshot()
            .pending_transfer_offers
            .values()
            .next()
            .map(|offer| offer.local_id)
    })
    .await;
    assert!(
        receiver
            .send(
                command,
                CoreCommand::RespondToTransferOffer {
                    local_id,
                    accept: true,
                }
            )
            .await
            .accepted
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn ordinary_folder_publishes_while_a_resumable_folder_is_committed() {
    if std::env::var_os("DROPSITE_TEST_PERSISTENT_SOURCE").is_none() {
        return;
    }
    let fixture = tempfile::tempdir().unwrap();
    let resume_profile = fixture.path().join("resumable");
    let ordinary_profile = fixture.path().join("ordinary");
    let receiver_profile = fixture.path().join("receiver");
    let resume_source = resume_profile.join("resumable-tree");
    let ordinary_source = ordinary_profile.join("ordinary-tree");
    let resume_payload = vec![81; 1024 * 1024];
    let ordinary_payload = vec![34; 2 * 1024 * 1024];
    fs::create_dir_all(&resume_source).unwrap();
    fs::create_dir_all(&ordinary_source).unwrap();
    fs::create_dir(&receiver_profile).unwrap();
    fs::write(resume_source.join("payload"), &resume_payload).unwrap();
    fs::write(ordinary_source.join("payload"), &ordinary_payload).unwrap();

    let resume_id = LocalIdentity::generate("resumable sender").unwrap();
    let ordinary_id = LocalIdentity::generate("ordinary sender").unwrap();
    let receiver_id = LocalIdentity::generate("common receiver").unwrap();
    let resume_trust = trust(&resume_profile, &receiver_id);
    let ordinary_trust = trust(&ordinary_profile, &receiver_id);
    trust(&receiver_profile, &resume_id);
    let receiver_trust = trust(&receiver_profile, &ordinary_id);

    let entered = Arc::new(AtomicBool::new(false));
    let (release, released) = mpsc::channel();
    let released = Mutex::new(released);
    let mut receiver_config = config(&receiver_profile);
    receiver_config.advertise_folder_resume = true;
    receiver_config.before_folder_resume_ack = Some(Arc::new({
        let entered = entered.clone();
        move || {
            entered.store(true, Ordering::Release);
            released
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(20))
                .is_ok()
        }
    }));
    let mut resume_config = config(&resume_profile);
    resume_config.advertise_folder_resume = true;
    let resume_sender = start_core_with_config(resume_id, resume_trust, resume_config)
        .await
        .unwrap();
    let ordinary_sender =
        start_core_with_config(ordinary_id, ordinary_trust, config(&ordinary_profile))
            .await
            .unwrap();
    let receiver = start_core_with_config(receiver_id, receiver_trust, receiver_config)
        .await
        .unwrap();

    send_folder(&resume_sender, &receiver, resume_source, 1).await;
    until("resumable folder ACK parked", || {
        entered.load(Ordering::Acquire).then_some(())
    })
    .await;
    let started = Instant::now();
    send_folder(&ordinary_sender, &receiver, ordinary_source, 2).await;
    let ordinary = until("ordinary folder complete", || {
        receiver.snapshot().terminal_transfers.back().cloned()
    })
    .await;
    assert!(matches!(
        ordinary.view.state,
        TransferState::Completed { .. }
    ));
    assert!(resume_sender.snapshot().terminal_transfers.is_empty());
    let held = receiver.budget_snapshot();
    assert!(held.reserved_staging_bytes > 0);
    assert!(held.reserved_staging_inodes > 0);
    eprintln!(
        "mixed folders: ordinary_publish_ms={} outstanding_staging_bytes={} outstanding_staging_inodes={}",
        started.elapsed().as_millis(),
        held.reserved_staging_bytes,
        held.reserved_staging_inodes
    );
    let receive = receiver_profile.join("receive");
    assert_eq!(
        fs::read(receive.join("ordinary-tree/payload")).unwrap(),
        ordinary_payload
    );
    assert!(!receive.join("resumable-tree").exists());
    let store = SenderResumeStore::open(&resume_profile).unwrap();
    assert_eq!(store.retain_folders(|_| true).unwrap().len(), 1);
    release.send(()).unwrap();
    let resumed = until("resumable folder complete", || {
        let snapshot = receiver.snapshot();
        (snapshot.terminal_transfers.len() == 2)
            .then(|| snapshot.terminal_transfers.back().unwrap().clone())
    })
    .await;
    assert!(matches!(
        resumed.view.state,
        TransferState::Completed { .. }
    ));
    assert_eq!(
        fs::read(receive.join("resumable-tree/payload")).unwrap(),
        resume_payload
    );
    until("resumable sender deletes its record", || {
        store
            .retain_folders(|_| true)
            .unwrap()
            .is_empty()
            .then_some(())
    })
    .await;
    assert!(
        fs::read_dir(receive.join(".dropsite-staging"))
            .unwrap()
            .all(|entry| !entry.unwrap().path().is_dir())
    );
    resume_sender.shutdown().await;
    ordinary_sender.shutdown().await;
    receiver.shutdown().await;
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires an empty private 16 MiB tmpfs with a fixed inode limit"]
async fn committed_folder_survives_receive_volume_exhaustion_until_discard() {
    use std::io::{ErrorKind, Write};

    let mount = std::env::var_os("DROPSITE_FOLDER_TEST_LIMITED_RECEIVE").unwrap();
    let receive = tempfile::tempdir_in(mount).unwrap();
    let profiles = tempfile::tempdir().unwrap();
    let sender_profile = profiles.path().join("sender");
    let receiver_profile = profiles.path().join("receiver");
    let source = sender_profile.join("tree");
    fs::create_dir_all(&source).unwrap();
    fs::create_dir(&receiver_profile).unwrap();
    fs::write(source.join("payload"), vec![81; 1024 * 1024]).unwrap();

    let sender_id = LocalIdentity::generate("sender").unwrap();
    let receiver_id = LocalIdentity::generate("receiver").unwrap();
    let sender_trust = trust(&sender_profile, &receiver_id);
    let receiver_trust = trust(&receiver_profile, &sender_id);
    let mut sender_config = config(&sender_profile);
    sender_config.advertise_folder_resume = true;
    let mode = std::env::var("DROPSITE_FOLDER_TEST_EXHAUSTION").unwrap();
    assert!(matches!(mode.as_str(), "bytes" | "inodes"));
    let filler = receive.path().join("filler");
    fs::create_dir(&filler).unwrap();
    let mut receiver_config = config(&receiver_profile);
    receiver_config.receive_dir = Some(receive.path().to_owned());
    receiver_config.advertise_folder_resume = true;
    receiver_config.before_folder_resume_ack = Some(Arc::new({
        let filler = filler.clone();
        let mode = mode.clone();
        move || {
            let mut file = fs::File::create(filler.join("blocks")).unwrap();
            let block = [0x5c; 4096];
            let exhausted = (0..8192).find_map(|index| {
                let result = if mode == "bytes" {
                    file.write_all(&block)
                } else {
                    fs::File::create(filler.join(index.to_string())).map(|_| ())
                };
                result.err().map(|error| (index, error))
            });
            let (completed, error) = exhausted.expect("private fixture must hit ENOSPC");
            assert_eq!(error.kind(), ErrorKind::StorageFull);
            eprintln!("private tmpfs exhaustion: mode={mode} completed_allocations={completed}");
            true
        }
    }));
    let sender = start_core_with_config(sender_id, sender_trust, sender_config)
        .await
        .unwrap();
    let receiver = start_core_with_config(receiver_id, receiver_trust, receiver_config)
        .await
        .unwrap();

    send_folder(&sender, &receiver, source, 1).await;
    let terminal = until("receive fails on full volume", || {
        receiver.snapshot().terminal_transfers.back().cloned()
    })
    .await;
    assert!(
        matches!(&terminal.view.state, TransferState::Failed { reason } if reason.contains("No space left on device")),
        "{:?}",
        terminal.view.state
    );
    assert!(!receive.path().join("tree").exists());
    let held = receiver.budget_snapshot();
    assert!(held.reserved_staging_bytes > 0);
    assert!(held.reserved_staging_inodes > 0);
    eprintln!(
        "full volume retains staging_bytes={} staging_inodes={}",
        held.reserved_staging_bytes, held.reserved_staging_inodes
    );
    fs::remove_dir_all(filler).unwrap();
    let id_hex = until("full volume leaves retry eligible", || {
        receiver
            .snapshot()
            .resumable_transfers
            .keys()
            .next()
            .cloned()
    })
    .await;
    let outcome = receiver
        .send(2, CoreCommand::DiscardResumable { id_hex })
        .await;
    assert!(outcome.accepted, "{outcome:?}");
    assert_eq!(receiver.budget_snapshot().reserved_staging_bytes, 0);
    assert_eq!(receiver.budget_snapshot().reserved_staging_inodes, 0);
    assert!(
        fs::read_dir(receive.path().join(".dropsite-staging"))
            .unwrap()
            .all(|entry| !entry.unwrap().path().is_dir())
    );
    sender.shutdown().await;
    receiver.shutdown().await;
}
