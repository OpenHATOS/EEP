//! Atomic `nftables` IP/CIDR outbound blocker (`table inet eep`).
//!
//! Designed to coexist cleanly with Fedora Workstation's `firewalld` by owning an isolated
//! `inet eep` table that is atomically replaced on policy updates and deleted on shutdown.

use std::fmt::Write as _;
use std::process::Stdio;

use ipnet::{Ipv4Net, Ipv6Net};
use thiserror::Error;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

/// Errors returned while applying or tearing down `nftables` rules.
#[derive(Debug, Error)]
pub enum NftError {
    /// Failed to spawn or communicate with the `nft` binary.
    #[error("failed to execute nft: {0}")]
    Io(#[from] std::io::Error),
    /// `nft` exited with a non-zero status code.
    #[error("nft exited with status {code}: {stderr}")]
    CommandFailed {
        /// Exit code returned by `nft`.
        code: i32,
        /// Captured stderr output.
        stderr: String,
    },
}

/// Configuration for blocking rogue outbound DNS, `DoT`, and `DoH` traffic in `table inet eep`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsBypassConfig {
    /// Effective UID of `eep-service` exempted from outbound DNS/`DoT`/`DoH` blocking.
    pub exempt_uid: u32,
    /// Public `DoH` IPv4 endpoints blocked on TCP/UDP port 443 for non-exempt UIDs.
    pub doh_ipv4: Vec<Ipv4Net>,
    /// Public `DoH` IPv6 endpoints blocked on TCP/UDP port 443 for non-exempt UIDs.
    pub doh_ipv6: Vec<Ipv6Net>,
}

/// Returns the current process's effective UID from `/proc/self/status` without `unsafe` code,
/// falling back to `0` (`root`) if unavailable.
#[must_use]
pub fn current_effective_uid() -> u32 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| parse_euid_from_proc_status(&status))
        .unwrap_or(0)
}

fn parse_euid_from_proc_status(status: &str) -> Option<u32> {
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let mut fields = rest.split_whitespace();
            let _real = fields.next()?;
            let effective = fields.next()?;
            return effective.parse::<u32>().ok();
        }
    }
    None
}

fn append_ip_set<T: std::fmt::Display>(
    script: &mut String,
    name: &str,
    addr_type: &str,
    items: &[T],
) {
    let _ = writeln!(
        script,
        "    set {name} {{\n        type {addr_type}\n        flags interval"
    );
    if !items.is_empty() {
        script.push_str("        elements = { ");
        for (idx, net) in items.iter().enumerate() {
            if idx > 0 {
                script.push_str(", ");
            }
            let _ = write!(script, "{net}");
        }
        script.push_str(" }\n");
    }
    script.push_str("    }\n\n");
}

/// Renders an atomic `nftables` ruleset for `table inet eep`.
#[must_use]
pub fn render_ruleset(
    ipv4: &[Ipv4Net],
    ipv6: &[Ipv6Net],
    isolated: bool,
    dns_bypass: Option<&DnsBypassConfig>,
) -> String {
    let mut script = String::from(
        "table inet eep\n\
         delete table inet eep\n\
         table inet eep {\n",
    );

    append_ip_set(&mut script, "blocked_ipv4", "ipv4_addr", ipv4);
    append_ip_set(&mut script, "blocked_ipv6", "ipv6_addr", ipv6);
    if let Some(cfg) = dns_bypass {
        append_ip_set(&mut script, "blocked_doh_ipv4", "ipv4_addr", &cfg.doh_ipv4);
        append_ip_set(&mut script, "blocked_doh_ipv6", "ipv6_addr", &cfg.doh_ipv6);
    }

    script.push_str(
        "    chain output {\n\
             type filter hook output priority -10; policy accept;\n\
             oifname \"lo\" accept\n",
    );

    if let Some(cfg) = dns_bypass {
        let uid = cfg.exempt_uid;
        let _ = write!(
            script,
            "        meta skuid != {uid} udp dport {{ 53, 853 }} counter reject with icmpx type admin-prohibited\n\
             meta skuid != {uid} tcp dport {{ 53, 853 }} counter reject with tcp reset\n\
             meta skuid != {uid} ip daddr @blocked_doh_ipv4 tcp dport 443 counter reject with tcp reset\n\
             meta skuid != {uid} ip daddr @blocked_doh_ipv4 udp dport 443 counter reject with icmp type admin-prohibited\n\
             meta skuid != {uid} ip6 daddr @blocked_doh_ipv6 tcp dport 443 counter reject with tcp reset\n\
             meta skuid != {uid} ip6 daddr @blocked_doh_ipv6 udp dport 443 counter reject with icmpv6 type admin-prohibited\n"
        );
    }

    if isolated {
        // In host isolation mode, drop all non-loopback outbound traffic.
        script.push_str("        ct state established,related accept\n");
        script.push_str("        counter reject with icmpx type admin-prohibited\n");
    } else {
        script.push_str(
            "        ip daddr @blocked_ipv4 counter reject with icmp type admin-prohibited\n\
             ip6 daddr @blocked_ipv6 counter reject with icmpv6 type admin-prohibited\n",
        );
    }

    script.push_str("    }\n}\n");
    script
}

/// Applies the `table inet eep` ruleset atomically via `nft -f -`.
///
/// # Errors
///
/// Returns [`NftError`] if `nft` is missing, lacks `CAP_NET_ADMIN`, or rejects the script.
pub async fn apply_ruleset(
    ipv4: &[Ipv4Net],
    ipv6: &[Ipv6Net],
    isolated: bool,
    dns_bypass: Option<&DnsBypassConfig>,
) -> Result<(), NftError> {
    let script = render_ruleset(ipv4, ipv6, isolated, dns_bypass);
    run_nft_script(&script).await
}

/// Removes `table inet eep` cleanly if it exists.
///
/// # Errors
///
/// Returns [`NftError`] if `nft` cannot be executed.
pub async fn teardown() -> Result<(), NftError> {
    // Declare before delete so teardown is idempotent even if the table does not exist yet.
    run_nft_script("table inet eep\ndelete table inet eep\n").await
}

async fn run_nft_script(script: &str) -> Result<(), NftError> {
    let mut child = Command::new("nft")
        .arg("-f")
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(script.as_bytes()).await?;
        stdin.shutdown().await?;
    }

    let output = child.wait_with_output().await?;
    if !output.status.success() {
        return Err(NftError::CommandFailed {
            code: output.status.code().unwrap_or(-1),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_atomic_nftables_script_with_ipv4_and_ipv6_sets() {
        let v4 = vec!["203.0.113.10/32".parse().expect("valid ipv4")];
        let v6 = vec!["2001:db8::1/128".parse().expect("valid ipv6")];
        let script = render_ruleset(&v4, &v6, false, None);

        assert!(script.contains("delete table inet eep"));
        assert!(script.contains("elements = { 203.0.113.10/32 }"));
        assert!(script.contains("elements = { 2001:db8::1/128 }"));
        assert!(script.contains("ip daddr @blocked_ipv4 counter reject"));
        assert!(script.contains("ip6 daddr @blocked_ipv6 counter reject"));
        assert!(!script.contains("blocked_doh_ipv4"));
        assert!(!script.contains("meta skuid"));
    }

    #[test]
    fn renders_isolation_mode_script() {
        let script = render_ruleset(&[], &[], true, None);
        assert!(script.contains("oifname \"lo\" accept"));
        assert!(script.contains("counter reject with icmpx type admin-prohibited"));
    }

    #[test]
    fn renders_dns_bypass_protection_rules_when_enabled() {
        let bypass = DnsBypassConfig {
            exempt_uid: 987,
            doh_ipv4: vec!["1.1.1.1/32".parse().expect("valid v4")],
            doh_ipv6: vec!["2606:4700:4700::1111/128".parse().expect("valid v6")],
        };
        let script = render_ruleset(&[], &[], false, Some(&bypass));

        assert!(script.contains("set blocked_doh_ipv4"));
        assert!(script.contains("set blocked_doh_ipv6"));
        assert!(script.contains("elements = { 1.1.1.1/32 }"));
        assert!(script.contains("elements = { 2606:4700:4700::1111/128 }"));
        assert!(script.contains("meta skuid != 987 udp dport { 53, 853 }"));
        assert!(script.contains("meta skuid != 987 tcp dport { 53, 853 }"));
        assert!(script.contains("meta skuid != 987 ip daddr @blocked_doh_ipv4 tcp dport 443"));
        assert!(script.contains("meta skuid != 987 ip daddr @blocked_doh_ipv4 udp dport 443"));
        assert!(script.contains("meta skuid != 987 ip6 daddr @blocked_doh_ipv6 tcp dport 443"));
        assert!(script.contains("meta skuid != 987 ip6 daddr @blocked_doh_ipv6 udp dport 443"));
    }

    #[test]
    fn parses_effective_uid_from_proc_status() {
        let sample = "Name:\teep-service\nUmask:\t0022\nUid:\t1000\t0\t0\t0\n";
        assert_eq!(parse_euid_from_proc_status(sample), Some(0));

        let non_root = "Uid:\t1000\t1001\t1001\t1001\n";
        assert_eq!(parse_euid_from_proc_status(non_root), Some(1001));

        assert_eq!(parse_euid_from_proc_status("Name:\tbad\n"), None);
        assert_eq!(parse_euid_from_proc_status("Uid:\t1000\n"), None);
    }

    #[test]
    fn renders_dns_bypass_before_isolation_established_rule() {
        let bypass = DnsBypassConfig {
            exempt_uid: 987,
            doh_ipv4: vec!["1.1.1.1/32".parse().expect("valid v4")],
            doh_ipv6: Vec::new(),
        };
        let script = render_ruleset(&[], &[], true, Some(&bypass));
        let bypass_pos = script
            .find("meta skuid != 987")
            .expect("dns bypass rule present");
        let established_pos = script
            .find("ct state established,related accept")
            .expect("established rule present");
        assert!(bypass_pos < established_pos);
    }
}
