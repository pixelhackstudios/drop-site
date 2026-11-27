use std::io::{Read, Write};
use std::path::Path;

use std::time::Duration;

use anyhow::Result;
use spike_transport_streaming::bench_bao::{bench_bao_tree, bench_custom_chunked};
use spike_transport_streaming::bench_blobs::bench_iroh_blobs;
use spike_transport_streaming::iroh_lan::{
    DROPSITE_ALPN, HandshakeRole, LocalDeviceIdentity, bind_lan_only_endpoint,
    endpoint_addr_from_ticket, make_connection_ticket, run_identity_handshake,
};
use spike_transport_streaming::EgressMonitor;

fn hash_file_streaming(path: &Path) -> Result<blake3::Hash> {
    let mut f = std::fs::File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize())
}

fn generate_test_file(path: &Path, size_bytes: usize) -> Result<blake3::Hash> {
    let mut f = std::fs::File::create(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut block = vec![0u8; 1024 * 1024];
    let mut remaining = size_bytes;
    let mut counter: u64 = 0;
    while remaining > 0 {
        let n = remaining.min(block.len());
        for (i, b) in block[..n].iter_mut().enumerate() {
            *b = ((counter.wrapping_add(i as u64).wrapping_mul(31)) & 0xFF) as u8;
        }
        f.write_all(&block[..n])?;
        hasher.update(&block[..n]);
        remaining -= n;
        counter += n as u64;
    }
    f.sync_data()?;
    Ok(hasher.finalize())
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(std::env::var("RUST_LOG").unwrap_or_else(|_| "warn".into()))
        .init();

    let size_mib: usize = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(64);
    let mode = std::env::args().nth(2).unwrap_or_else(|| "all".into());
    let payload_bytes = (size_mib * 1024 * 1024) as u64;

    let tmp = tempfile::tempdir()?;
    let src = tmp.path().join("payload.bin");
    let expected_hash = generate_test_file(&src, payload_bytes as usize)?;

    let mut results = Vec::new();
    let mut sas_match = true;
    let egress_monitor = EgressMonitor::start(Duration::from_millis(20));

    if mode == "all" || mode == "bao" || mode == "custom" {
        let ep_a = bind_lan_only_endpoint(false, vec![DROPSITE_ALPN.to_vec()]).await?;
        let ep_b = bind_lan_only_endpoint(false, vec![DROPSITE_ALPN.to_vec()]).await?;
        let ticket_b = make_connection_ticket(&ep_b)?;
        let addr_b = endpoint_addr_from_ticket(&ticket_b)?;

        let (conn_a, conn_b) = tokio::join!(
            async { ep_a.connect(addr_b, DROPSITE_ALPN).await },
            async { ep_b.accept().await.expect("incoming").await }
        );
        let (conn_a, conn_b) = (conn_a?, conn_b?);

        let id_a = LocalDeviceIdentity::generate("bench-a")?;
        let id_b = LocalDeviceIdentity::generate("bench-b")?;
        let (hs_a, hs_b) = tokio::join!(
            run_identity_handshake(&conn_a, ep_a.id(), &id_a, HandshakeRole::Initiator, None),
            run_identity_handshake(&conn_b, ep_b.id(), &id_b, HandshakeRole::Responder, None),
        );
        let (_, sas_a) = hs_a?;
        let (_, sas_b) = hs_b?;
        sas_match = sas_a == sas_b;
        assert!(sas_match, "SAS mismatch across endpoints");

        if mode == "all" || mode == "bao" {
            let dst_bao = tmp.path().join("out_bao.bin");
            let r_bao = bench_bao_tree(&conn_a, &conn_b, &src, &dst_bao, payload_bytes).await?;
            assert_eq!(hash_file_streaming(&dst_bao)?, expected_hash);
            results.push(r_bao);
        }
        if mode == "all" || mode == "custom" {
            let dst_custom = tmp.path().join("out_custom.bin");
            let r_custom =
                bench_custom_chunked(&conn_a, &conn_b, &src, &dst_custom, payload_bytes).await?;
            assert_eq!(hash_file_streaming(&dst_custom)?, expected_hash);
            results.push(r_custom);
        }
        ep_a.close().await;
        ep_b.close().await;
    }

    if mode == "all" || mode == "blobs" {
        let dst_blobs = tmp.path().join("out_blobs.bin");
        let r_blobs = bench_iroh_blobs(&src, &dst_blobs, payload_bytes).await?;
        assert_eq!(hash_file_streaming(&dst_blobs)?, expected_hash);
        results.push(r_blobs);
    }

    let egress_obs = egress_monitor.finish().await?;
    println!("=== DropSite Phase 0 Spike A — Transport & Streaming Evidence (mode={mode}) ===");
    println!("payload_mib: {size_mib}");
    println!("sas_verified_match: {sas_match}");
    println!("egress_observation: {egress_obs:?}");
    for r in results {
        println!(
            "BENCH | approach={} | payload={} | prep_ms={} | ttfb_ms={} | e2e_ms={} | mib_s={:.2} | read_amp={:.1}x | write_amp={:.1}x | resume_50pct_ms={:?} | peak_rss_kib={:?} | cpu_ms={:?}",
            r.approach,
            r.payload_bytes,
            r.prep_ms,
            r.ttfb_ms,
            r.e2e_ms,
            r.throughput_mib_s,
            r.sender_disk_read_amp,
            r.receiver_disk_write_amp,
            r.resume_50pct_ms,
            r.peak_rss_kib,
            r.cpu_delta_ms
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use spike_transport_streaming::{
        EgressObservation, SecretBytes, decode_cbor_bounded, encode_cbor_bounded,
    };

    #[tokio::test]
    async fn test_iroh_lan_offline_handshake_egress_and_stolen_cert_rejection() -> Result<()> {
        let egress_monitor = EgressMonitor::start(Duration::from_millis(20));
        let ep_a = bind_lan_only_endpoint(true, vec![DROPSITE_ALPN.to_vec()]).await?;
        let ep_b = bind_lan_only_endpoint(true, vec![DROPSITE_ALPN.to_vec()]).await?;

        let ticket_b = make_connection_ticket(&ep_b)?;
        let addr_b = endpoint_addr_from_ticket(&ticket_b)?;

        // 1. Legitimate proof-of-possession handshake succeeds with matching SAS.
        let (c_a, c_b) = tokio::join!(
            async { ep_a.connect(addr_b.clone(), DROPSITE_ALPN).await },
            async { ep_b.accept().await.expect("incoming").await }
        );
        let (c_a, c_b) = (c_a?, c_b?);
        let id_a = LocalDeviceIdentity::generate("laptop-a")?;
        let id_b = LocalDeviceIdentity::generate("desktop-b")?;
        let (ra, rb) = tokio::join!(
            run_identity_handshake(&c_a, ep_a.id(), &id_a, HandshakeRole::Initiator, None),
            run_identity_handshake(&c_b, ep_b.id(), &id_b, HandshakeRole::Responder, None),
        );
        let (seen_b, sas_a) = ra?;
        let (seen_a, sas_b) = rb?;
        assert_eq!(seen_b, id_b.cert.device_pubkey);
        assert_eq!(seen_a, id_a.cert.device_pubkey);
        assert_eq!(sas_a, sas_b);

        // 2. Stolen DeviceCertificate (attacker presents victim's valid cert without private key) MUST FAIL.
        let victim = LocalDeviceIdentity::generate("victim")?;
        let attacker = LocalDeviceIdentity::generate("attacker")?;
        let (c_att, c_srv) = tokio::join!(
            async { ep_a.connect(addr_b, DROPSITE_ALPN).await },
            async { ep_b.accept().await.expect("incoming").await }
        );
        let (c_att, c_srv) = (c_att?, c_srv?);
        let (_, srv_res) = tokio::join!(
            run_identity_handshake(
                &c_att,
                ep_a.id(),
                &attacker,
                HandshakeRole::Initiator,
                Some(victim.cert.clone())
            ),
            run_identity_handshake(&c_srv, ep_b.id(), &id_b, HandshakeRole::Responder, None),
        );
        assert!(
            srv_res.is_err(),
            "stolen DeviceCertificate must fail proof-of-possession"
        );

        // 3. Monitored egress across the full lifecycle:
        //    Linux verifies >=1 procfs socket snapshot with zero external remotes;
        //    non-Linux explicitly reports Unsupported (never silently claiming verified clean).
        ep_a.close().await;
        ep_b.close().await;
        let obs = egress_monitor.finish().await?;
        match &obs {
            EgressObservation::LinuxSocketSnapshot {
                samples_taken,
                external_remotes,
            } => {
                assert!(*samples_taken >= 1, "expected at least 1 egress sample");
                assert!(
                    external_remotes.is_empty(),
                    "detected unauthorized external network connections: {external_remotes:?}"
                );
            }
            EgressObservation::Unsupported { platform, reason } => {
                eprintln!("UNVERIFIED egress check on {platform}: {reason}");
                assert!(!obs.is_verified_clean());
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_bao_tree_and_iroh_blobs_roundtrip_and_resume() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let src = tmp.path().join("sample.bin");
        let size = 4 * 1024 * 1024;
        let expected = generate_test_file(&src, size)?;

        let ep_a = bind_lan_only_endpoint(false, vec![DROPSITE_ALPN.to_vec()]).await?;
        let ep_b = bind_lan_only_endpoint(false, vec![DROPSITE_ALPN.to_vec()]).await?;
        let addr_b = endpoint_addr_from_ticket(&make_connection_ticket(&ep_b)?)?;
        let (ca, cb) = tokio::join!(
            async { ep_a.connect(addr_b, DROPSITE_ALPN).await },
            async { ep_b.accept().await.expect("inc").await }
        );
        let (ca, cb) = (ca?, cb?);

        let dst_bao = tmp.path().join("bao.bin");
        let r_bao = bench_bao_tree(&ca, &cb, &src, &dst_bao, size as u64).await?;
        assert!(r_bao.resume_50pct_ms.is_some());
        assert_eq!(blake3::hash(&std::fs::read(&dst_bao)?), expected);

        let dst_blobs = tmp.path().join("blobs.bin");
        let _r_blobs = bench_iroh_blobs(&src, &dst_blobs, size as u64).await?;
        assert_eq!(blake3::hash(&std::fs::read(&dst_blobs)?), expected);

        ep_a.close().await;
        ep_b.close().await;
        Ok(())
    }

    #[test]
    fn test_cbor_bounds_and_secret_redaction() -> Result<()> {
        let s = SecretBytes::new(vec![0xDE, 0xAD, 0xBE, 0xEF]);
        let dbg = format!("{s:?}");
        assert!(dbg.contains("REDACTED"));
        assert!(!dbg.contains("222"));

        let oversized = vec![0u8; 2048];
        assert!(decode_cbor_bounded::<Vec<u8>>(&oversized, 128).is_err());

        let enc = encode_cbor_bounded(&("dropsite", 1u16), 64)?;
        let dec: (String, u16) = decode_cbor_bounded(&enc, 64)?;
        assert_eq!(dec, ("dropsite".into(), 1));
        Ok(())
    }
}
