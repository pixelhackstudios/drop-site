use std::collections::HashSet;

use spike_transport_streaming::egress::{EgressObservation, filter_external_remotes_for_inodes};

#[test]
fn test_unsupported_observation_is_never_verified_clean() {
    let obs = EgressObservation::Unsupported {
        platform: "macos",
        reason: "linux procfs only",
    };
    assert!(!obs.is_verified_clean());
    let ok = EgressObservation::LinuxSocketSnapshot {
        samples_taken: 5,
        external_remotes: vec![],
    };
    assert!(ok.is_verified_clean());
    let zero_samples = EgressObservation::LinuxSocketSnapshot {
        samples_taken: 0,
        external_remotes: vec![],
    };
    assert!(!zero_samples.is_verified_clean());
}

#[test]
fn test_external_remote_filtering_ignores_foreign_and_catches_owned() {
    let tcp_v4 = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0A00A8C0:C350 36AF9A95:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 111111
   1: 0A00A8C0:C351 027100CB:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 222222
   2: 0A00A8C0:C352 3201A8C0:2328 01 00000000:00000000 00:00000000 00000000  1000        0 333333
";
    let udp_v6 = "\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:C353 0000000000000000FFFF0000027100CB:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 444444
   1: 00000000000000000000000000000000:C354 0000000000000000FFFF00000100007F:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 555555
";
    let owned = HashSet::from([222222u64, 333333, 444444, 555555]);
    let found =
        filter_external_remotes_for_inodes(&[("tcp", tcp_v4)], &[("udp6", udp_v6)], &owned);
    assert_eq!(
        found,
        vec![
            "tcp://203.0.113.2:443".to_string(),
            "udp6://[::ffff:203.0.113.2]:443".to_string(),
        ]
    );
}

#[cfg(target_os = "linux")]
#[test]
fn test_owned_socket_inodes_isolates_current_process_from_sibling() -> anyhow::Result<()> {
    use std::net::{TcpListener, TcpStream};
    use std::process::{Command, Stdio};

    use anyhow::Context;
    use spike_transport_streaming::egress::owned_socket_inodes;

    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let _own_stream = TcpStream::connect(addr)?;
    let (_accepted, _) = listener.accept()?;

    let mut sibling = Command::new("python3")
        .args([
            "-c",
            &format!(
                "import os, socket, time; s = socket.create_connection(('127.0.0.1', {})); print(os.readlink(f'/proc/self/fd/{{s.fileno()}}'), flush=True); time.sleep(5)",
                addr.port()
            ),
        ])
        .stdout(Stdio::piped())
        .spawn()
        .context("spawn sibling process")?;
    let (_sib_accepted, _) = listener.accept()?;

    let mut line = String::new();
    std::io::BufRead::read_line(
        &mut std::io::BufReader::new(sibling.stdout.take().context("sibling stdout")?),
        &mut line,
    )?;
    let sib_inode: u64 = line
        .trim()
        .strip_prefix("socket:[")
        .and_then(|s| s.strip_suffix(']'))
        .context("parse sibling socket inode")?
        .parse()?;

    let own_inodes = owned_socket_inodes()?;
    let _ = sibling.kill();
    let _ = sibling.wait();
    assert!(!own_inodes.contains(&sib_inode));

    let tcp_table = std::fs::read_to_string("/proc/self/net/tcp")?;
    let matched_own = tcp_table
        .lines()
        .skip(1)
        .filter_map(|l| {
            let mut cols = l.split_whitespace();
            let remote = cols.nth(2)?;
            let inode: u64 = cols.nth(6)?.parse().ok()?;
            let (_, port_hex) = remote.split_once(':')?;
            let port = u16::from_str_radix(port_hex, 16).ok()?;
            Some((port, inode))
        })
        .any(|(port, inode)| port == addr.port() && own_inodes.contains(&inode));
    assert!(
        matched_own,
        "failed to attribute current process's own TCP socket inode"
    );
    Ok(())
}
