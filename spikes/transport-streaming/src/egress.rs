#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use anyhow::Result;
#[cfg(target_os = "linux")]
use anyhow::Context;

/// Collect the kernel socket inodes currently owned by THIS process from `/proc/self/fd` (Linux).
#[cfg(target_os = "linux")]
pub fn owned_socket_inodes() -> Result<HashSet<u64>> {
    let mut inodes = HashSet::new();
    let entries = std::fs::read_dir("/proc/self/fd").context("read /proc/self/fd")?;
    for entry in entries.flatten() {
        let Ok(target) = std::fs::read_link(entry.path()) else {
            continue;
        };
        if let Some(s) = target.to_str()
            && let Some(inner) = s.strip_prefix("socket:[").and_then(|r| r.strip_suffix(']'))
            && let Ok(inode) = inner.parse::<u64>()
            && inode != 0
        {
            inodes.insert(inode);
        }
    }
    Ok(inodes)
}

/// Inspect Linux `/proc/self/net/{tcp,tcp6,udp,udp6}` and return any non-local remote peers
/// on sockets owned strictly by THIS process (attributed via `/proc/self/fd` socket inodes).
#[cfg(target_os = "linux")]
pub fn active_external_remotes() -> Result<Vec<String>> {
    let owned = owned_socket_inodes()?;
    let mut v4_owned = Vec::new();
    for proto in ["tcp", "udp"] {
        if let Ok(content) = std::fs::read_to_string(format!("/proc/self/net/{proto}")) {
            v4_owned.push((proto, content));
        }
    }
    let mut v6_owned = Vec::new();
    for proto in ["tcp6", "udp6"] {
        if let Ok(content) = std::fs::read_to_string(format!("/proc/self/net/{proto}")) {
            v6_owned.push((proto, content));
        }
    }
    let v4_refs: Vec<(&str, &str)> = v4_owned.iter().map(|(p, c)| (*p, c.as_str())).collect();
    let v6_refs: Vec<(&str, &str)> = v6_owned.iter().map(|(p, c)| (*p, c.as_str())).collect();
    Ok(filter_external_remotes_for_inodes(&v4_refs, &v6_refs, &owned))
}

/// Non-Linux platforms do not expose `/proc/self/fd` + `/proc/self/net/*`;
/// process-level socket egress attribution is verified on Linux CI and host `tcpdump`.
#[cfg(not(target_os = "linux"))]
pub fn active_external_remotes() -> Result<Vec<String>> {
    Ok(Vec::new())
}

/// Parse `/proc/self/net/*` tables and return non-local remote peers whose socket inode is in `owned_inodes`.
pub fn filter_external_remotes_for_inodes(
    v4_tables: &[(&str, &str)],
    v6_tables: &[(&str, &str)],
    owned_inodes: &HashSet<u64>,
) -> Vec<String> {
    let mut external = Vec::new();
    for &(proto, content) in v4_tables {
        for line in content.lines().skip(1) {
            if let Some((ip, port, inode)) = parse_proc_v4_entry(line)
                && owned_inodes.contains(&inode)
                && port != 0
                && !is_local_ip(IpAddr::V4(ip))
            {
                external.push(format!("{proto}://{ip}:{port}"));
            }
        }
    }
    for &(proto, content) in v6_tables {
        for line in content.lines().skip(1) {
            if let Some((ip, port, inode)) = parse_proc_v6_entry(line)
                && owned_inodes.contains(&inode)
                && port != 0
                && !is_local_ip(IpAddr::V6(ip))
            {
                external.push(format!("{proto}://[{ip}]:{port}"));
            }
        }
    }
    external
}

fn is_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_unspecified()
        }
        IpAddr::V6(v6) => {
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                return is_local_ip(IpAddr::V4(mapped_v4));
            }
            v6.is_loopback()
                || v6.is_unicast_link_local()
                || v6.is_unique_local()
                || v6.is_multicast()
                || v6.is_unspecified()
        }
    }
}

fn parse_proc_v4_entry(line: &str) -> Option<(Ipv4Addr, u16, u64)> {
    let mut cols = line.split_whitespace();
    let remote = cols.nth(2)?;
    let inode: u64 = cols.nth(6)?.parse().ok()?; // col 9 overall (2 + 1 + 6)
    let (ip_hex, port_hex) = remote.split_once(':')?;
    let ip_u32 = u32::from_str_radix(ip_hex, 16).ok()?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    Some((Ipv4Addr::from(ip_u32.swap_bytes()), port, inode))
}

fn parse_proc_v6_entry(line: &str) -> Option<(Ipv6Addr, u16, u64)> {
    let mut cols = line.split_whitespace();
    let remote = cols.nth(2)?;
    let inode: u64 = cols.nth(6)?.parse().ok()?; // col 9 overall (2 + 1 + 6)
    let (ip_hex, port_hex) = remote.split_once(':')?;
    if ip_hex.len() != 32 {
        return None;
    }
    let mut octets = [0u8; 16];
    for chunk in 0..4 {
        let word = u32::from_str_radix(&ip_hex[chunk * 8..(chunk + 1) * 8], 16).ok()?;
        let le = word.to_le_bytes();
        octets[chunk * 4..chunk * 4 + 4].copy_from_slice(&le);
    }
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    Some((Ipv6Addr::from(octets), port, inode))
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let found = filter_external_remotes_for_inodes(&[("tcp", tcp_v4)], &[("udp6", udp_v6)], &owned);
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
    fn test_owned_socket_inodes_isolates_current_process_from_sibling() -> Result<()> {
        use std::net::{TcpListener, TcpStream};
        use std::process::{Command, Stdio};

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

        assert!(
            !own_inodes.contains(&sib_inode),
            "sibling socket inode {sib_inode} leaked into current process owned_socket_inodes"
        );
        let tcp_table = std::fs::read_to_string("/proc/self/net/tcp")?;
        let matched_own = tcp_table
            .lines()
            .skip(1)
            .filter_map(parse_proc_v4_entry)
            .any(|(ip, port, inode)| {
                ip.is_loopback() && port == addr.port() && own_inodes.contains(&inode)
            });
        assert!(matched_own, "failed to attribute current process's own TCP socket inode");
        Ok(())
    }
}
