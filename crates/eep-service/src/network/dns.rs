//! Lightweight local UDP DNS filter/sinkhole with optional `systemd-resolved` integration.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use eep_core::{AlertSeverity, EventKind, SecurityEvent};
use hickory_proto::op::{Message, MessageType, ResponseCode};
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

/// Installs the `systemd-resolved` drop-in pointing system DNS queries to `dns_listen_ip`
/// and reloads `systemd-resolved`.
///
/// # Errors
///
/// Returns an I/O error if writing the drop-in or reloading `systemd-resolved` fails.
pub async fn configure_systemd_resolved(dns_listen: SocketAddr) -> std::io::Result<()> {
    let dropin = Path::new(RESOLVED_DROPIN_PATH);
    if let Some(parent) = dropin.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    let content = format!(
        "# Managed by eep-service. Removed automatically on service stop.\n\
         [Resolve]\n\
         DNS={}\n\
         Domains=~.\n",
        dns_listen.ip()
    );
    tokio::fs::write(dropin, content).await?;
    let status = Command::new("systemctl")
        .args(["restart", "systemd-resolved"])
        .status()
        .await?;
    if !status.success() {
        return Err(std::io::Error::other(
            "systemctl restart systemd-resolved failed",
        ));
    }
    // Route all non-loopback links through the global EEP DNS filter so DHCP DNS does not bypass it.
    for iface in list_non_loopback_interfaces() {
        let _ = Command::new("resolvectl")
            .args(["default-route", &iface, "false"])
            .status()
            .await;
    }
    info!(dropin = RESOLVED_DROPIN_PATH, "configured systemd-resolved");
    Ok(())
}

/// Removes the managed `systemd-resolved` drop-in and reloads `systemd-resolved`.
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

/// Builds an `NXDOMAIN` DNS response for a blocked query packet.
#[must_use]
pub fn build_nxdomain_reply(query: &Message) -> Option<Vec<u8>> {
    let mut reply = Message::new();
    reply.set_id(query.id());
    reply.set_message_type(MessageType::Response);
    reply.set_op_code(query.op_code());
    reply.set_recursion_desired(query.recursion_desired());
    reply.set_recursion_available(true);
    reply.set_response_code(ResponseCode::NXDomain);
    for q in query.queries() {
        reply.add_query(q.clone());
    }
    reply.to_vec().ok()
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
    if let Ok(query) = Message::from_vec(packet)
        && let Some(first_q) = query.queries().first()
    {
        let fqdn = first_q.name().to_utf8();
        let matched = {
            let guard = threats.read().await;
            guard.match_blocked_fqdn(&fqdn)
        };

        if let Some(source) = matched {
            debug!(fqdn = %fqdn, source = %source, "sinkholing blocked DNS query");
            if let Some(reply) = build_nxdomain_reply(&query) {
                let _ = socket.send_to(&reply, peer).await;
            }
            let event = SecurityEvent {
                id: Uuid::new_v4(),
                kind: EventKind::NetworkFqdnBlocked,
                severity: AlertSeverity::High,
                summary: format!("Blocked DNS query for malicious domain `{fqdn}`"),
                target: fqdn.trim_end_matches('.').to_owned(),
                rule_name: Some(source),
                occurred_at: Utc::now(),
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
    use std::str::FromStr;

    use hickory_proto::op::Query;
    use hickory_proto::rr::{Name, RecordType};

    use super::*;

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

        // Give the background task a brief moment to bind.
        tokio::time::sleep(Duration::from_millis(50)).await;

        let mut query = Message::new();
        query.set_id(0x1234);
        query.set_recursion_desired(true);
        query.add_query(Query::query(
            Name::from_str("malware.eep.example.").expect("valid name"),
            RecordType::A,
        ));
        let wire = query.to_vec().expect("encode query");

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

        let reply = Message::from_vec(&buf[..n]).expect("decode reply");
        assert_eq!(reply.id(), 0x1234);
        assert_eq!(reply.response_code(), ResponseCode::NXDomain);

        let events = store.list_events(10).expect("list events");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, EventKind::NetworkFqdnBlocked);
        assert_eq!(events[0].target, "malware.eep.example");

        let _ = tx.send(true);
        let _ = server.await;
    }
}
