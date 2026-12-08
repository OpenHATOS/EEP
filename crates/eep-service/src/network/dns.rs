//! Lightweight local UDP DNS filter/sinkhole with optional `systemd-resolved` integration.
//!
//! Uses a minimal, bounds-checked RFC 1035 parser for DNS question headers and `NXDOMAIN` replies
//! so the service carries no heavy third-party DNS protocol dependencies.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use eep_core::{AlertSeverity, EventKind, SecurityEvent};
use jiff::Timestamp;
use tokio::net::UdpSocket;
use tokio::process::Command;
use tokio::sync::{RwLock, watch};
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::feeds::ThreatIndex;
use crate::store::Store;

/// Path of the `systemd-resolved` drop-in managed by `eep-service` on Fedora Workstation.
pub const RESOLVED_DROPIN_PATH: &str = "/etc/systemd/resolved.conf.d/99-eep.conf";

const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(3);
const DNS_HEADER_LEN: usize = 12;

/// Parsed first question of an RFC 1035 DNS query packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedDnsQuery {
    /// Transaction ID from the DNS header.
    pub id: u16,
    /// Normalized lowercase FQDN without trailing dot.
    pub qname: String,
    /// Byte offset immediately after the first question section (QNAME + QTYPE + QCLASS).
    pub question_end: usize,
}

/// Parses the first question QNAME from a raw RFC 1035 DNS UDP packet without panicking.
///
/// Returns `None` if the packet is truncated, malformed, not a standard query, or contains
/// invalid label lengths or compression pointers in the first question.
#[must_use]
pub fn parse_dns_query(packet: &[u8]) -> Option<ParsedDnsQuery> {
    if packet.len() < DNS_HEADER_LEN {
        return None;
    }
    let id = u16::from_be_bytes([packet[0], packet[1]]);
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);

    // QR bit (0x8000) must be 0 (query) and QDCOUNT must be >= 1.
    if (flags & 0x8000) != 0 || qdcount == 0 {
        return None;
    }

    let mut pos = DNS_HEADER_LEN;
    let mut labels = Vec::new();
    let mut total_len: usize = 0;

    loop {
        let &len_byte = packet.get(pos)?;
        pos += 1;

        if len_byte == 0 {
            break;
        }
        // Reject compression pointers / reserved label types (> 63 bytes) in the first question.
        if (len_byte & 0xC0) != 0 || len_byte > 63 {
            return None;
        }
        let label_len = usize::from(len_byte);
        let end = pos.checked_add(label_len)?;
        let label_bytes = packet.get(pos..end)?;
        let label = std::str::from_utf8(label_bytes).ok()?;

        total_len = total_len.checked_add(label_len + 1)?;
        if total_len > 255 {
            return None;
        }
        labels.push(label.to_ascii_lowercase());
        pos = end;
    }

    // QTYPE (2 bytes) + QCLASS (2 bytes) must be present after QNAME.
    let question_end = pos.checked_add(4)?;
    if question_end > packet.len() || labels.is_empty() {
        return None;
    }

    Some(ParsedDnsQuery {
        id,
        qname: labels.join("."),
        question_end,
    })
}

/// Builds an RFC 1035 `NXDOMAIN` DNS response echoing the original first question.
#[must_use]
pub fn build_nxdomain_reply(packet: &[u8], parsed: &ParsedDnsQuery) -> Option<Vec<u8>> {
    let question_slice = packet.get(DNS_HEADER_LEN..parsed.question_end)?;
    let orig_flags = u16::from_be_bytes([*packet.get(2)?, *packet.get(3)?]);
    // Set QR=1 (response), preserve RD (0x0100), set RA=1 (0x0080), set RCODE=3 (NXDOMAIN).
    let resp_flags: u16 = 0x8083 | (orig_flags & 0x0100);

    let mut reply = Vec::with_capacity(DNS_HEADER_LEN + question_slice.len());
    reply.extend_from_slice(&parsed.id.to_be_bytes());
    reply.extend_from_slice(&resp_flags.to_be_bytes());
    reply.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    reply.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    reply.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    reply.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0
    reply.extend_from_slice(question_slice);
    Some(reply)
}

/// Installs the `systemd-resolved` drop-in pointing system DNS queries to `dns_listen`
/// and routes non-loopback links through the global EEP DNS filter.
///
/// # Errors
///
/// Returns an I/O error if writing the drop-in or reloading `systemd-resolved` fails.
pub async fn configure_systemd_resolved(dns_listen: SocketAddr) -> std::io::Result<()> {
    let dropin = Path::new(RESOLVED_DROPIN_PATH);
    if let Some(parent) = dropin.parent() {
        tokio::fs::create_dir_all(parent).await?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ =
                tokio::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o755)).await;
        }
    }
    let content = format!(
        "# Managed by eep-service. Removed automatically on service stop.\n\
         [Resolve]\n\
         DNS={}\n\
         Domains=~.\n",
        dns_listen.ip()
    );
    tokio::fs::write(dropin, content).await?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tokio::fs::set_permissions(dropin, std::fs::Permissions::from_mode(0o644)).await?;
    }
    let status = Command::new("systemctl")
        .args(["restart", "systemd-resolved"])
        .status()
        .await?;
    if !status.success() {
        return Err(std::io::Error::other(
            "systemctl restart systemd-resolved failed",
        ));
    }
    for iface in list_non_loopback_interfaces() {
        let _ = Command::new("resolvectl")
            .args(["default-route", &iface, "false"])
            .status()
            .await;
    }
    info!(dropin = RESOLVED_DROPIN_PATH, "configured systemd-resolved");
    Ok(())
}

/// Removes the managed `systemd-resolved` drop-in and restores link default routes.
pub async fn teardown_systemd_resolved() {
    let dropin = Path::new(RESOLVED_DROPIN_PATH);
    if dropin.exists() {
        if let Err(err) = tokio::fs::remove_file(dropin).await {
            warn!(error = %err, "failed to remove systemd-resolved drop-in");
        }
        for iface in list_non_loopback_interfaces() {
            let _ = Command::new("resolvectl")
                .args(["default-route", &iface, "true"])
                .status()
                .await;
        }
        let _ = Command::new("systemctl")
            .args(["restart", "systemd-resolved"])
            .status()
            .await;
    }
}

fn list_non_loopback_interfaces() -> Vec<String> {
    let Ok(entries) = std::fs::read_dir("/sys/class/net") else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|name| name != "lo")
        .collect()
}

/// Starts the local UDP DNS filter loop until `shutdown_rx` signals termination.
///
/// # Errors
///
/// Returns an I/O error if binding the UDP socket fails.
pub async fn run_dns_filter(
    listen_addr: SocketAddr,
    upstream: SocketAddr,
    threats: Arc<RwLock<ThreatIndex>>,
    store: Store,
    mut shutdown_rx: watch::Receiver<bool>,
) -> std::io::Result<()> {
    let socket = Arc::new(UdpSocket::bind(listen_addr).await?);
    info!(listen = %listen_addr, upstream = %upstream, "local DNS filter listening");

    let mut buf = [0u8; 4096];
    loop {
        let (len, peer) = tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            recv = socket.recv_from(&mut buf) => {
                match recv {
                    Ok(pair) => pair,
                    Err(err) => {
                        warn!(error = %err, "DNS socket recv error");
                        continue;
                    }
                }
            }
        };

        let packet = buf[..len].to_vec();
        let socket_clone = Arc::clone(&socket);
        let threats_clone = Arc::clone(&threats);
        let store_clone = store.clone();

        tokio::spawn(async move {
            handle_dns_packet(
                &socket_clone,
                peer,
                &packet,
                upstream,
                &threats_clone,
                &store_clone,
            )
            .await;
        });
    }

    Ok(())
}

async fn handle_dns_packet(
    socket: &UdpSocket,
    peer: SocketAddr,
    packet: &[u8],
    upstream: SocketAddr,
    threats: &Arc<RwLock<ThreatIndex>>,
    store: &Store,
) {
    if let Some(parsed) = parse_dns_query(packet) {
        let matched = {
            let guard = threats.read().await;
            guard.match_blocked_fqdn(&parsed.qname)
        };

        if let Some(source) = matched {
            debug!(fqdn = %parsed.qname, source = %source, "sinkholing blocked DNS query");
            if let Some(reply) = build_nxdomain_reply(packet, &parsed) {
                let _ = socket.send_to(&reply, peer).await;
            }
            let event = SecurityEvent {
                id: Uuid::new_v4(),
                kind: EventKind::NetworkFqdnBlocked,
                severity: AlertSeverity::High,
                summary: format!("Blocked DNS query for malicious domain `{}`", parsed.qname),
                target: parsed.qname,
                rule_name: Some(source),
                occurred_at: Timestamp::now(),
                process: None,
            };
            let _ = store.insert_event(&event);
            return;
        }
    }

    // Forward allowed query to upstream DNS resolver.
    let bind_addr: SocketAddr = if upstream.is_ipv4() {
        "0.0.0.0:0".parse().expect("valid v4 bind")
    } else {
        "[::]:0".parse().expect("valid v6 bind")
    };
    let Ok(fwd) = UdpSocket::bind(bind_addr).await else {
        return;
    };
    if fwd.send_to(packet, upstream).await.is_err() {
        return;
    }
    let mut resp_buf = [0u8; 4096];
    if let Ok(Ok((n, _))) =
        tokio::time::timeout(UPSTREAM_TIMEOUT, fwd.recv_from(&mut resp_buf)).await
    {
        let _ = socket.send_to(&resp_buf[..n], peer).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_test_query(id: u16, domain: &str) -> Vec<u8> {
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&id.to_be_bytes());
        pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // Standard query, RD=1
        pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        for label in domain.split('.') {
            pkt.push(u8::try_from(label.len()).expect("short label"));
            pkt.extend_from_slice(label.as_bytes());
        }
        pkt.push(0); // root label
        pkt.extend_from_slice(&1u16.to_be_bytes()); // QTYPE = A
        pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
        pkt
    }

    #[test]
    fn hostile_and_truncated_dns_packets_return_none_without_panicking() {
        assert!(parse_dns_query(&[]).is_none());
        assert!(parse_dns_query(&[0u8; 11]).is_none());
        assert!(parse_dns_query(&[0u8; 12]).is_none());
        // Compression pointer loop in question
        let mut loop_pkt = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        loop_pkt.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]);
        assert!(parse_dns_query(&loop_pkt).is_none());
    }

    #[tokio::test]
    async fn blocks_malicious_fqdn_with_nxdomain_and_logs_event() {
        let store = Store::open_in_memory().expect("in-memory store");
        let threats = Arc::new(RwLock::new(ThreatIndex::with_baseline()));
        let (tx, rx) = watch::channel(false);

        let listener = UdpSocket::bind("127.0.0.1:0").await.expect("bind test dns");
        let listen_addr = listener.local_addr().expect("local addr");
        drop(listener);

        let store_bg = store.clone();
        let threats_bg = Arc::clone(&threats);
        let server = tokio::spawn(async move {
            let _ = run_dns_filter(
                listen_addr,
                "127.0.0.1:5353".parse().expect("dummy upstream"),
                threats_bg,
                store_bg,
                rx,
            )
            .await;
        });

        tokio::time::sleep(Duration::from_millis(50)).await;

        let wire = encode_test_query(0x1234, "malware.eep.example");
        let client = UdpSocket::bind("127.0.0.1:0").await.expect("bind client");
        client
            .send_to(&wire, listen_addr)
            .await
            .expect("send dns query");

        let mut buf = [0u8; 512];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .expect("dns reply timeout")
            .expect("recv reply");

        assert!(n >= DNS_HEADER_LEN);
        assert_eq!(u16::from_be_bytes([buf[0], buf[1]]), 0x1234);
        // RCODE = 3 (NXDOMAIN), QR = 1
        let flags = u16::from_be_bytes([buf[2], buf[3]]);
        assert_eq!(flags & 0x8000, 0x8000);
        assert_eq!(flags & 0x000F, 3);

        let events = store.list_events(10).expect("list events");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, EventKind::NetworkFqdnBlocked);
        assert_eq!(events[0].target, "malware.eep.example");

        let _ = tx.send(true);
        let _ = server.await;
    }
}
