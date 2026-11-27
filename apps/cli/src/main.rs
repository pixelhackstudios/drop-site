#![forbid(unsafe_code)]

//! DropSite Headless CLI (`apps/cli`) — drives `dropsite-core` exclusively.
//!
//! Passphrases are NEVER accepted via CLI argv (`--passphrase` is explicitly rejected to avoid
//! leaking secrets into shell history and OS process listings). Provide passphrases via
//! `--passphrase-stdin` or `DROPSITE_PASSPHRASE` (or use `--ephemeral` for CI/testing).

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use dropsite_core::{
    CoreCommand, CoreEvent, CoreHandle, DeviceId, EncryptedFileSecretStore, FileTrustStore,
    InterfacePolicy, LanTransportConfig, LocalIdentity, SecretBytes, SecretStore, TrustStore,
    start_core,
};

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
        other => bail!("unknown command `{other}` (run `--help`)"),
    }
    Ok(())
}

fn reject_argv_passphrase(args: &[String]) -> Result<()> {
    if args.iter().any(|a| a == "--passphrase" || a.starts_with("--passphrase=")) {
        bail!("--passphrase CLI argument is prohibited (leaks via shell history/ps); use --passphrase-stdin or DROPSITE_PASSPHRASE");
    }
    Ok(())
}

fn print_usage() {
    println!(
        "dropsite-cli (M1.1)\n\
         Passphrase input: --passphrase-stdin or DROPSITE_PASSPHRASE env var (CLI argv --passphrase is forbidden)\n\
         Commands:\n  \
           init         --data-dir <dir> --label <name> [--passphrase-stdin]\n  \
           whoami       --data-dir <dir> [--passphrase-stdin]\n  \
           trust-list   --data-dir <dir>\n  \
           trust-revoke --data-dir <dir> --device-id <hex>\n  \
           listen       --data-dir <dir> [--passphrase-stdin | --ephemeral --label <name>] [--auto-accept] [--loopback]\n  \
           pair         --data-dir <dir> --ticket <ds1:...> [--passphrase-stdin | --ephemeral --label <name>] [--auto-accept] [--loopback]\n  \
           ping         --data-dir <dir> --ticket <ds1:...> [--passphrase-stdin] [--loopback]"
    );
}

fn flag_val(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

fn read_passphrase(args: &[String]) -> Result<SecretBytes> {
    if has_flag(args, "--passphrase-stdin") {
        let mut line = String::new();
        io::stdin().read_line(&mut line).context("failed to read passphrase from stdin")?;
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            bail!("empty passphrase provided on stdin");
        }
        return Ok(SecretBytes::new(trimmed.as_bytes().to_vec()));
    }
    match std::env::var("DROPSITE_PASSPHRASE") {
        Ok(pw) if !pw.is_empty() => Ok(SecretBytes::new(pw.into_bytes())),
        Ok(_) => bail!("DROPSITE_PASSPHRASE is set but empty"),
        Err(_) => bail!("passphrase required via --passphrase-stdin or DROPSITE_PASSPHRASE (no plaintext fallback)"),
    }
}

fn load_or_create_identity(args: &[String], data_dir: &Path) -> Result<LocalIdentity> {
    if has_flag(args, "--ephemeral") {
        let label = flag_val(args, "--label").unwrap_or_else(|| "ephemeral-cli".into());
        return Ok(LocalIdentity::generate(&label)?);
    }
    let pw = read_passphrase(args)?;
    let store = EncryptedFileSecretStore::new(data_dir.join("identity.keystore"), pw)?;
    if let Some(id) = store.load_identity()? {
        return Ok(id);
    }
    let label = flag_val(args, "--label").unwrap_or_else(|| "dropsite-node".into());
    let id = LocalIdentity::generate(&label)?;
    store.save_identity(&id)?;
    Ok(id)
}

fn make_transport_cfg(args: &[String]) -> LanTransportConfig {
    let loopback = has_flag(args, "--loopback");
    LanTransportConfig {
        enable_mdns: !loopback && !has_flag(args, "--no-mdns"),
        interface_policy: if loopback { InterfacePolicy::LoopbackOnly } else { InterfacePolicy::LanOnly },
        ..Default::default()
    }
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
    let id = store.load_identity()?.context("no identity initialized; run `init`")?;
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

fn make_trust_store(args: &[String], dir: &Path) -> Result<Arc<dyn TrustStore>> {
    if has_flag(args, "--ephemeral") {
        Ok(Arc::new(FileTrustStore::ephemeral()))
    } else {
        Ok(Arc::new(FileTrustStore::open(dir.join("trust.cbor"))?))
    }
}

async fn cmd_listen(args: &[String]) -> Result<()> {
    let dir = PathBuf::from(flag_val(args, "--data-dir").context("--data-dir required")?);
    let auto_accept = has_flag(args, "--auto-accept");
    let id = load_or_create_identity(args, &dir)?;
    let trust = make_trust_store(args, &dir)?;
    let core = start_core(id, trust, make_transport_cfg(args)).await?;
    let snap = core.snapshot();
    println!("DEVICE_ID={}", snap.device_id);
    println!("TICKET={}", snap.connection_ticket);
    io::stdout().flush()?;

    let mut events = core.subscribe();
    let max_secs: u64 = flag_val(args, "--timeout-secs")
        .and_then(|s| s.parse().ok())
        .unwrap_or(300);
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
                    println!("PAIR_PROMPT session={session_id_hex} peer={peer_device_id} label={peer_label} sas={sas_display}");
                    let _ = io::stdout().flush();
                    let accept = if auto_accept { true } else { prompt_yes_no(&sas_display) };
                    let _ = core
                        .send(1, CoreCommand::RespondToPairing { session_id_hex, accept })
                        .await;
                }
                Ok(CoreEvent::PairingCompleted { peer_device_id, .. }) => {
                    println!("PAIRED={peer_device_id}");
                    let _ = io::stdout().flush();
                }
                Ok(CoreEvent::PairingFailed { reason, .. }) => {
                    println!("PAIR_FAILED={reason}");
                    let _ = io::stdout().flush();
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                _ => {}
            }
        }
    })
    .await;
    core.shutdown().await;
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
                    let accept = if auto_accept { true } else { prompt_yes_no(&sas_display) };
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
    let res = core.send(1, CoreCommand::PingTrustedPeer { ticket, seq: 1 }).await;
    core.shutdown().await;
    if !res.accepted {
        bail!("{}", res.message);
    }
    println!("PING_OK={}", res.message);
    Ok(())
}

fn prompt_yes_no(sas: &str) -> bool {
    eprint!("Confirm SAS {sas} matches peer? [y/N] ");
    let _ = io::stderr().flush();
    let mut line = String::new();
    io::stdin().read_line(&mut line).is_ok() && matches!(line.trim(), "y" | "Y" | "yes" | "YES")
}
