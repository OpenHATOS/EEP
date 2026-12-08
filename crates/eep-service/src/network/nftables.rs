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

/// Renders an atomic `nftables` ruleset for `table inet eep`.
#[must_use]
pub fn render_ruleset(ipv4: &[Ipv4Net], ipv6: &[Ipv6Net], isolated: bool) -> String {
    let mut script = String::from(
        "table inet eep\n\
         delete table inet eep\n\
         table inet eep {\n",
    );

    script.push_str("    set blocked_ipv4 {\n        type ipv4_addr\n        flags interval\n");
    if !ipv4.is_empty() {
        script.push_str("        elements = { ");
        for (idx, net) in ipv4.iter().enumerate() {
            if idx > 0 {
                script.push_str(", ");
            }
            let _ = write!(script, "{net}");
        }
        script.push_str(" }\n");
    }
    script.push_str("    }\n\n");

    script.push_str("    set blocked_ipv6 {\n        type ipv6_addr\n        flags interval\n");
    if !ipv6.is_empty() {
        script.push_str("        elements = { ");
        for (idx, net) in ipv6.iter().enumerate() {
            if idx > 0 {
                script.push_str(", ");
            }
            let _ = write!(script, "{net}");
        }
        script.push_str(" }\n");
    }
    script.push_str("    }\n\n");

    script.push_str(
        "    chain output {\n\
             type filter hook output priority -10; policy accept;\n\
             oifname \"lo\" accept\n",
    );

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
) -> Result<(), NftError> {
    let script = render_ruleset(ipv4, ipv6, isolated);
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
        let script = render_ruleset(&v4, &v6, false);

        assert!(script.contains("delete table inet eep"));
        assert!(script.contains("elements = { 203.0.113.10/32 }"));
        assert!(script.contains("elements = { 2001:db8::1/128 }"));
        assert!(script.contains("ip daddr @blocked_ipv4 counter reject"));
        assert!(script.contains("ip6 daddr @blocked_ipv6 counter reject"));
    }

    #[test]
    fn renders_isolation_mode_script() {
        let script = render_ruleset(&[], &[], true);
        assert!(script.contains("oifname \"lo\" accept"));
        assert!(script.contains("counter reject with icmpx type admin-prohibited"));
    }
}
