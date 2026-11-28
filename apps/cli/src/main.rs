#![forbid(unsafe_code)]

//! DropSite Headless CLI (`apps/cli`) — drives `dropsite-core` exclusively.
//!
//! Passphrases are NEVER accepted via CLI argv (`--passphrase` is explicitly rejected to avoid
//! leaking secrets into shell history and OS process listings). Provide passphrases via
//! `--passphrase-stdin` or `DROPSITE_PASSPHRASE` (or use `--ephemeral` for CI/testing).

mod args;
mod resume_cli;
mod send_cli;
mod transfer_cli;

use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use dropsite_core::{
    CoreCommand, CoreEvent, CoreHandle, DeviceId, EncryptedFileSecretStore, FileTrustStore,
    LocalIdentity, SecretStore, TrustStore, start_core,
};

use crate::args::{
    flag_val, has_flag, load_or_create_identity, make_transport_cfg, make_trust_store, print_usage,
    prompt_pairing_yes_no, read_passphrase, reject_argv_passphrase,
};
use crate::send_cli::cmd_send;
use crate::transfer_cli::cmd_listen;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(std::env::var("RUST_LOG").unwrap_or_else(|_| "warn".into()))
        .with_writer(io::stderr)
        .init();

    let args: Vec<String> = std::env::args().skip(1).collect();
    reject_argv_passphrase(&args)?;
    let Some(cmd) = args.first().map(String::as_str) else {
        print_usage();
        return Ok(());
    };

    match cmd {
        "-h" | "--help" | "help" => print_usage(),
        "init" => cmd_init(&args[1..])?,
        "whoami" => cmd_whoami(&args[1..])?,
        "trust-list" => cmd_trust_list(&args[1..])?,
        "trust-revoke" => cmd_trust_revoke(&args[1..])?,
        "listen" => cmd_listen(&args[1..]).await?,
        "pair" => cmd_pair(&args[1..]).await?,
        "ping" => cmd_ping(&args[1..]).await?,
        "send" => cmd_send(&args[1..]).await?,
        "resumable" => resume_cli::cmd_resumable(&args[1..]).await?,
        "retry" => resume_cli::cmd_retry(&args[1..]).await?,
        "discard" => resume_cli::cmd_discard(&args[1..]).await?,
        other => bail!("unknown command `{other}` (run `--help`)"),
    }
    Ok(())
}

fn cmd_init(args: &[String]) -> Result<()> {
    let dir = PathBuf::from(flag_val(args, "--data-dir").context("--data-dir required")?);
    let label = flag_val(args, "--label").context("--label required")?;
    let pw = read_passphrase(args)?;
    let store = EncryptedFileSecretStore::new(dir.join("identity.keystore"), pw)?;
    if store.load_identity()?.is_some() {
        bail!("identity already exists in {}", dir.display());
    }
    let id = LocalIdentity::generate(&label)?;
    store.save_identity(&id)?;
    println!("USER_ID={}", id.user_id());
    println!("DEVICE_ID={}", id.device_id());
    println!("LABEL={label}");
    Ok(())
}

fn cmd_whoami(args: &[String]) -> Result<()> {
    let dir = PathBuf::from(flag_val(args, "--data-dir").context("--data-dir required")?);
    let pw = read_passphrase(args)?;
    let store = EncryptedFileSecretStore::new(dir.join("identity.keystore"), pw)?;
    let id = store
        .load_identity()?
        .context("no identity initialized; run `init`")?;
    println!("USER_ID={}", id.user_id());
    println!("DEVICE_ID={}", id.device_id());
    println!("LABEL={}", id.certificate().device_label);
    Ok(())
}

fn cmd_trust_list(args: &[String]) -> Result<()> {
    let dir = PathBuf::from(flag_val(args, "--data-dir").context("--data-dir required")?);
    let store = FileTrustStore::open(dir.join("trust.cbor"))?;
    for rec in store.list_trusted()? {
        println!("TRUSTED={} LABEL={}", rec.device_id, rec.device_label);
    }
    Ok(())
}

fn cmd_trust_revoke(args: &[String]) -> Result<()> {
    let dir = PathBuf::from(flag_val(args, "--data-dir").context("--data-dir required")?);
    let dev_hex = flag_val(args, "--device-id").context("--device-id required")?;
    let dev = DeviceId::from_hex(&dev_hex)?;
    let store = FileTrustStore::open(dir.join("trust.cbor"))?;
    let removed = store.revoke_device(&dev)?;
    println!("REVOKED={removed}");
    Ok(())
}

async fn cmd_pair(args: &[String]) -> Result<()> {
    let dir = PathBuf::from(flag_val(args, "--data-dir").context("--data-dir required")?);
    let ticket = flag_val(args, "--ticket").context("--ticket required")?;
    let auto_accept = has_flag(args, "--auto-accept");
    let id = load_or_create_identity(args, &dir)?;
    let trust = make_trust_store(args, &dir)?;
    let core = start_core(id, trust, make_transport_cfg(args)).await?;
    run_pair_flow(&core, ticket, auto_accept).await?;
    core.shutdown().await;
    Ok(())
}

async fn run_pair_flow(core: &CoreHandle, ticket: String, auto_accept: bool) -> Result<()> {
    let mut events = core.subscribe();
    let res = core.send(1, CoreCommand::PairWithTicket { ticket }).await;
    if !res.accepted {
        bail!("pair command rejected: {}", res.message);
    }
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match events.recv().await {
                Ok(CoreEvent::PairingPrompt {
                    session_id_hex,
                    peer_device_id,
                    sas_display,
                    ..
                }) => {
                    println!("PAIR_PROMPT session={session_id_hex} peer={peer_device_id} sas={sas_display}");
                    let _ = io::stdout().flush();
                    let accept = if auto_accept {
                        true
                    } else {
                        let sas = sas_display.clone();
                        tokio::task::spawn_blocking(move || prompt_pairing_yes_no(&sas))
                            .await
                            .unwrap_or(false)
                    };
                    let _ = core
                        .send(2, CoreCommand::RespondToPairing { session_id_hex, accept })
                        .await;
                }
                Ok(CoreEvent::PairingCompleted { peer_device_id, .. }) => {
                    println!("PAIRED={peer_device_id}");
                    return Ok(());
                }
                Ok(CoreEvent::PairingFailed { reason, .. }) => {
                    bail!("pairing failed: {reason}");
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => bail!("core closed"),
                _ => {}
            }
        }
    })
    .await
    .context("pairing timed out")?
}

async fn cmd_ping(args: &[String]) -> Result<()> {
    let dir = PathBuf::from(flag_val(args, "--data-dir").context("--data-dir required")?);
    let ticket = flag_val(args, "--ticket").context("--ticket required")?;
    let id = load_or_create_identity(args, &dir)?;
    let trust = Arc::new(FileTrustStore::open(dir.join("trust.cbor"))?);
    let core = start_core(id, trust, make_transport_cfg(args)).await?;
    let res = core
        .send(1, CoreCommand::PingTrustedPeer { ticket, seq: 1 })
        .await;
    core.shutdown().await;
    if !res.accepted {
        bail!("{}", res.message);
    }
    println!("PING_OK={}", res.message);
    Ok(())
}
