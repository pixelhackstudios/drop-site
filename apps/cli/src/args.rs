use std::io::{self, Write};
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use dropsite_core::{
    EncryptedFileSecretStore, FileTrustStore, InterfacePolicy, LanTransportConfig, LocalIdentity,
    SecretBytes, SecretStore, TrustStore,
};

pub fn reject_argv_passphrase(args: &[String]) -> Result<()> {
    if args
        .iter()
        .any(|a| a == "--passphrase" || a.starts_with("--passphrase="))
    {
        bail!(
            "--passphrase CLI argument is prohibited (leaks via shell history/ps); use --passphrase-stdin or DROPSITE_PASSPHRASE"
        );
    }
    Ok(())
}

pub fn print_usage() {
    println!(
        "dropsite-cli (M1.3)\n\
         Passphrase input: --passphrase-stdin or DROPSITE_PASSPHRASE env var (CLI argv --passphrase is forbidden)\n\
         Commands:\n  \
           init         --data-dir <dir> --label <name> [--passphrase-stdin]\n  \
           whoami       --data-dir <dir> [--passphrase-stdin]\n  \
           trust-list   --data-dir <dir>\n  \
           trust-revoke --data-dir <dir> --device-id <hex>\n  \
           listen       --data-dir <dir> [--receive-dir <dir>] [--passphrase-stdin | --ephemeral --label <name>]\n  \
                        [--auto-accept] [--test-auto-accept-transfers] [--loopback] [--timeout-secs <n>]\n  \
           pair         --data-dir <dir> --ticket <ds1:...> [--passphrase-stdin | --ephemeral --label <name>] [--auto-accept] [--loopback]\n  \
           ping         --data-dir <dir> --ticket <ds1:...> [--passphrase-stdin] [--loopback]\n  \
           send         --data-dir <dir> --ticket <ds1:...> (--file <path> | --folder <path>) [--passphrase-stdin | --ephemeral --label <name>] [--loopback] [--timeout-secs <n>]\n  \
           resumable    --data-dir <dir> [--receive-dir <dir>] [--passphrase-stdin] [--loopback]\n  \
           retry        --data-dir <dir> --id <hex> --ticket <ds1:...> [--receive-dir <dir>] [--passphrase-stdin] [--loopback] [--timeout-secs <n>]\n  \
           discard      --data-dir <dir> --id <hex> [--receive-dir <dir>] [--passphrase-stdin] [--loopback]\n\
         Retained transfers are available only in builds with single-file resume enabled."
    );
}

pub fn flag_val(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

pub fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

pub fn read_passphrase(args: &[String]) -> Result<SecretBytes> {
    if has_flag(args, "--passphrase-stdin") {
        let mut line = String::new();
        io::stdin()
            .read_line(&mut line)
            .context("failed to read passphrase from stdin")?;
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            bail!("empty passphrase provided on stdin");
        }
        return Ok(SecretBytes::new(trimmed.as_bytes().to_vec()));
    }
    match std::env::var("DROPSITE_PASSPHRASE") {
        Ok(pw) if !pw.is_empty() => Ok(SecretBytes::new(pw.into_bytes())),
        Ok(_) => bail!("DROPSITE_PASSPHRASE is set but empty"),
        Err(_) => bail!(
            "passphrase required via --passphrase-stdin or DROPSITE_PASSPHRASE (no plaintext fallback)"
        ),
    }
}

pub fn load_or_create_identity(args: &[String], data_dir: &Path) -> Result<LocalIdentity> {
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

pub fn make_transport_cfg(args: &[String]) -> LanTransportConfig {
    let loopback = has_flag(args, "--loopback");
    LanTransportConfig {
        enable_mdns: !loopback && !has_flag(args, "--no-mdns"),
        interface_policy: if loopback {
            InterfacePolicy::LoopbackOnly
        } else {
            InterfacePolicy::LanOnly
        },
        ..Default::default()
    }
}

pub fn make_trust_store(args: &[String], dir: &Path) -> Result<Arc<dyn TrustStore>> {
    if has_flag(args, "--ephemeral") {
        Ok(Arc::new(FileTrustStore::ephemeral()))
    } else {
        Ok(Arc::new(FileTrustStore::open(dir.join("trust.cbor"))?))
    }
}

/// Escape control/ANSI/newline characters before displaying untrusted peer labels or filenames.
pub fn escape_for_terminal(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if ch.is_control() || matches!(ch, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}') {
            out.push_str(&format!("\\u{{{:04X}}}", ch as u32));
        } else {
            out.push(ch);
        }
    }
    out
}

pub fn prompt_pairing_yes_no(sas: &str) -> bool {
    eprint!("[PAIRING SAS] Confirm SAS {sas} matches peer? [y/N] ");
    let _ = io::stderr().flush();
    read_yes_no_line()
}

pub fn prompt_transfer_yes_no(
    peer_label: &str,
    peer_id: &str,
    file_name: &str,
    total_bytes: u64,
) -> bool {
    let safe_label = escape_for_terminal(peer_label);
    let safe_file = escape_for_terminal(file_name);
    eprint!(
        "[TRANSFER CONSENT] Accept file \"{safe_file}\" ({total_bytes} bytes) from \"{safe_label}\" ({peer_id})? [y/N] "
    );
    let _ = io::stderr().flush();
    read_yes_no_line()
}

pub fn prompt_folder_transfer_yes_no(
    peer_label: &str,
    peer_id: &str,
    root_name: &str,
    file_count: u64,
    dir_count: u64,
    total_bytes: u64,
) -> bool {
    let safe_label = escape_for_terminal(peer_label);
    let safe_root = escape_for_terminal(root_name);
    eprint!(
        "[TRANSFER CONSENT] Accept folder \"{safe_root}\" ({file_count} files, {dir_count} dirs, {total_bytes} bytes) from \"{safe_label}\" ({peer_id})? [y/N] "
    );
    let _ = io::stderr().flush();
    read_yes_no_line()
}

fn read_yes_no_line() -> bool {
    let mut line = String::new();
    io::stdin().read_line(&mut line).is_ok() && matches!(line.trim(), "y" | "Y" | "yes" | "YES")
}
