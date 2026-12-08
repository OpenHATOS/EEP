//! Local IPC peer credential extraction (`SO_PEERCRED`) and Polkit authorization.

use std::time::Duration;

use tokio::process::Command;

const PKCHECK_TIMEOUT: Duration = Duration::from_secs(45);

/// Peer credentials extracted from a Unix domain socket connection via `SO_PEERCRED`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCreds {
    /// Peer effective user ID.
    pub uid: u32,
    /// Peer effective group ID.
    pub gid: u32,
    /// Peer process ID, if available.
    pub pid: Option<i32>,
}

#[cfg(unix)]
impl
    axum::extract::connect_info::Connected<
        axum::serve::IncomingStream<'_, tokio::net::UnixListener>,
    > for PeerCreds
{
    fn connect_info(target: axum::serve::IncomingStream<'_, tokio::net::UnixListener>) -> Self {
        match target.io().peer_cred() {
            Ok(cred) => Self {
                uid: cred.uid(),
                gid: cred.gid(),
                pid: cred.pid(),
            },
            Err(_) => Self {
                // Fail closed: treat unavailable peer credentials as unprivileged non-root.
                uid: u32::MAX,
                gid: u32::MAX,
                pid: None,
            },
        }
    }
}

/// Privileged local operations gated by Polkit (`org.openhatos.eep.*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolkitAction {
    /// Toggle host network isolation.
    ManageIsolation,
    /// Toggle `nftables` DNS bypass protection.
    ManageNetwork,
    /// Restore or permanently delete quarantined files.
    ManageQuarantine,
    /// Add or delete custom allow/block policy rules.
    ManagePolicy,
    /// Trigger threat intelligence feed refresh.
    UpdateFeeds,
    /// Trigger an immediate upstream API sync.
    TriggerSync,
    /// Create Btrfs rollback snapshots or restore files from snapshots.
    ManageRollback,
}

impl PolkitAction {
    /// Returns the Polkit action ID corresponding to this operation.
    #[must_use]
    pub const fn action_id(self) -> &'static str {
        match self {
            Self::ManageIsolation => "org.openhatos.eep.manage-isolation",
            Self::ManageNetwork => "org.openhatos.eep.manage-network",
            Self::ManageQuarantine => "org.openhatos.eep.manage-quarantine",
            Self::ManagePolicy => "org.openhatos.eep.manage-policy",
            Self::UpdateFeeds => "org.openhatos.eep.update-feeds",
            Self::TriggerSync => "org.openhatos.eep.trigger-sync",
            Self::ManageRollback => "org.openhatos.eep.manage-rollback",
        }
    }
}

/// Authorization policy for privileged local control API endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthPolicy {
    /// No authorization checks (dev/TCP mode or explicit opt-out).
    Disabled,
    /// Enforce root (`uid == 0`) or Polkit (`pkcheck`) authorization over Unix domain sockets.
    Polkit,
    /// Deterministic test policy for non-root callers.
    #[cfg(test)]
    AllowNonRoot(bool),
}

impl AuthPolicy {
    /// Authorizes a privileged [`PolkitAction`] for the given peer credentials.
    ///
    /// # Errors
    ///
    /// Returns a human-readable denial reason if credentials are missing or Polkit denies the action.
    pub async fn authorize(
        &self,
        action: PolkitAction,
        creds: Option<PeerCreds>,
    ) -> Result<(), String> {
        match self {
            Self::Disabled => Ok(()),
            Self::Polkit => authorize_polkit(action, creds).await,
            #[cfg(test)]
            Self::AllowNonRoot(allow) => match creds {
                Some(PeerCreds { uid: 0, .. }) => Ok(()),
                Some(_) if *allow => Ok(()),
                Some(PeerCreds { uid, .. }) => Err(format!(
                    "authorization denied for `{}` (uid {uid})",
                    action.action_id()
                )),
                None => {
                    Err("missing Unix socket peer credentials for privileged action".to_owned())
                }
            },
        }
    }
}

async fn authorize_polkit(action: PolkitAction, creds: Option<PeerCreds>) -> Result<(), String> {
    let Some(peer) = creds else {
        return Err("missing Unix socket peer credentials for privileged action".to_owned());
    };
    if peer.uid == 0 {
        return Ok(());
    }
    let Some(pid) = peer
        .pid
        .and_then(|p| u32::try_from(p).ok())
        .filter(|&p| p > 0)
    else {
        return Err(format!(
            "missing peer PID for Polkit check `{}` (uid {})",
            action.action_id(),
            peer.uid
        ));
    };

    let Ok(stat) = read_proc_stat(pid).await else {
        return Err(format!(
            "unable to read proc stat for PID {pid} during Polkit check `{}`",
            action.action_id()
        ));
    };
    let Some(start_time) = parse_proc_stat_starttime(&stat) else {
        return Err(format!(
            "unable to parse process start time for PID {pid} during Polkit check `{}`",
            action.action_id()
        ));
    };

    let proc_arg = format!("{pid},{start_time},{}", peer.uid);
    let mut cmd = Command::new("pkcheck");
    cmd.args([
        "--action-id",
        action.action_id(),
        "--process",
        &proc_arg,
        "--allow-user-interaction",
    ])
    .kill_on_drop(true);

    let output = tokio::time::timeout(PKCHECK_TIMEOUT, cmd.output())
        .await
        .map_err(|_| {
            format!(
                "Polkit authorization timed out for `{}` (uid {})",
                action.action_id(),
                peer.uid
            )
        })?
        .map_err(|e| format!("failed to execute pkcheck: {e}"))?;

    if output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "Polkit denied `{}` for uid {}",
            action.action_id(),
            peer.uid
        ))
    }
}

async fn read_proc_stat(pid: u32) -> std::io::Result<String> {
    let mut entries = tokio::fs::read_dir("/proc").await?;
    while let Some(entry) = entries.next_entry().await? {
        if entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
            == Some(pid)
        {
            return tokio::fs::read_to_string(entry.path().join("stat")).await;
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        "process not found in /proc",
    ))
}

/// Parses field 22 (`starttime`) from `/proc/<pid>/stat` without panicking.
///
/// Handles arbitrary process names inside parentheses, including spaces and nested parentheses.
#[must_use]
pub fn parse_proc_stat_starttime(stat: &str) -> Option<u64> {
    let rparen = stat.rfind(')')?;
    let after = stat.get(rparen + 1..)?.trim_start();
    // After `(comm)`, fields start at field 3 (`state`, index 0), so field 22 (`starttime`) is index 19.
    after.split_whitespace().nth(19)?.parse::<u64>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_stat_starttime_including_nested_parens() {
        let normal =
            "1234 (eep-cli) S 1 1234 1234 0 -1 4194304 100 0 0 0 1 0 0 0 20 0 1 0 987654 1024 50";
        assert_eq!(parse_proc_stat_starttime(normal), Some(987_654));

        let weird_comm = "5678 (my (weird) proc) R 1 5678 5678 0 -1 4194304 100 0 0 0 1 0 0 0 20 0 1 0 424242 1024 50";
        assert_eq!(parse_proc_stat_starttime(weird_comm), Some(424_242));

        assert_eq!(parse_proc_stat_starttime(""), None);
        assert_eq!(parse_proc_stat_starttime("1234 (no-close"), None);
        assert_eq!(parse_proc_stat_starttime("1234 (short) S 1 2"), None);
    }

    #[test]
    fn polkit_actions_have_expected_prefix() {
        let actions = [
            PolkitAction::ManageIsolation,
            PolkitAction::ManageNetwork,
            PolkitAction::ManageQuarantine,
            PolkitAction::ManagePolicy,
            PolkitAction::UpdateFeeds,
            PolkitAction::TriggerSync,
        ];
        for action in actions {
            assert!(action.action_id().starts_with("org.openhatos.eep."));
        }
    }

    #[tokio::test]
    async fn polkit_policy_allows_root_and_rejects_missing_creds_or_pid() {
        let policy = AuthPolicy::Polkit;
        assert!(
            policy
                .authorize(
                    PolkitAction::ManagePolicy,
                    Some(PeerCreds {
                        uid: 0,
                        gid: 0,
                        pid: None,
                    })
                )
                .await
                .is_ok()
        );
        assert!(
            policy
                .authorize(PolkitAction::ManagePolicy, None)
                .await
                .is_err()
        );
        assert!(
            policy
                .authorize(
                    PolkitAction::ManagePolicy,
                    Some(PeerCreds {
                        uid: 1000,
                        gid: 1000,
                        pid: None,
                    })
                )
                .await
                .is_err()
        );
    }
}
