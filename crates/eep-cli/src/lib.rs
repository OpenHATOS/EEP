//! Command-line interface (`eep-cli`) for inspecting and controlling the local `eep-service`
//! over its Unix domain socket (`/run/eep/eep.sock`).

use std::fmt::Write as _;
use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};
use eep_client::{ClientError, LocalServiceClient};
use eep_core::{
    CreateRuleRequest, DEFAULT_LOCAL_SOCKET_PATH, FeedStats, PersistenceEntry, PolicyRule,
    QuarantineEntry, RollbackRestoreResponse, RuleAction, RuleKind, ScanReport, SecurityEvent,
    ServiceStatus, SnapshotRecord,
};
use uuid::Uuid;

/// CLI arguments for `eep-cli`.
#[derive(Debug, Parser)]
#[command(version, about = "OpenHATOS EEP local endpoint CLI")]
pub struct Cli {
    /// Unix domain socket path (or HTTP base URL) of the local `eep-service` daemon.
    #[arg(
        long,
        env = "EEP_SOCKET_PATH",
        default_value = DEFAULT_LOCAL_SOCKET_PATH
    )]
    pub socket: String,

    /// Emit machine-readable JSON output to stdout.
    #[arg(long, global = true)]
    pub json: bool,

    /// Operation to perform against the local endpoint service.
    #[command(subcommand)]
    pub command: Command,
}

/// Indicator type argument for `rules` subcommands.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliRuleKind {
    /// IPv4/IPv6 address or CIDR.
    Ip,
    /// Fully qualified domain name.
    Fqdn,
    /// Full URL (host/IP extracted).
    Url,
    /// Hex-encoded SHA-256 file digest.
    Sha256,
}

impl From<CliRuleKind> for RuleKind {
    fn from(value: CliRuleKind) -> Self {
        match value {
            CliRuleKind::Ip => Self::Ip,
            CliRuleKind::Fqdn => Self::Fqdn,
            CliRuleKind::Url => Self::Url,
            CliRuleKind::Sha256 => Self::Sha256,
        }
    }
}

/// Supported CLI subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Show protection posture, active engines, and threat feed stats.
    Status,
    /// Show recent security events (blocked domains/IPs and file detections).
    Events {
        /// Maximum number of events to return.
        #[arg(long, default_value_t = 25)]
        limit: usize,
    },
    /// Scan a file on demand.
    Scan {
        /// Path to the file to scan.
        path: PathBuf,
        /// Automatically move the file to quarantine if detected as malicious.
        #[arg(long)]
        quarantine: bool,
    },
    /// Manage quarantined files.
    Quarantine {
        /// Quarantine action.
        #[command(subcommand)]
        action: QuarantineCommand,
    },
    /// Manage custom allow/block rules for IPs, FQDNs, URLs, and SHA-256 hashes.
    Rules {
        /// Policy rule action.
        #[command(subcommand)]
        action: RulesCommand,
    },
    /// Manage threat intelligence feeds.
    Feeds {
        /// Threat feed action.
        #[command(subcommand)]
        action: FeedsCommand,
    },
    /// Enable or disable DNS bypass protection (blocking rogue DNS, `DoT`, and `DoH` egress).
    DnsBypass {
        /// DNS bypass protection action.
        #[command(subcommand)]
        action: DnsBypassCommand,
    },
    /// Enable host network isolation on this endpoint.
    Isolate,
    /// Disable host network isolation and return to protected mode.
    Unisolate,
    /// Manage Btrfs rollback snapshots and file recovery.
    Rollback {
        /// Rollback action to perform.
        #[command(subcommand)]
        action: RollbackCommand,
    },
    /// List monitored Linux persistence footholds (`systemd`, autostart, `cron`, `ld.so.preload`, `SSH`, profiles).
    Persistence,
}

/// Btrfs snapshot rollback subcommands.
#[derive(Debug, Subcommand)]
pub enum RollbackCommand {
    /// List available read-only Btrfs snapshots.
    List,
    /// Create a new read-only Btrfs snapshot now.
    Create {
        /// Optional reason for creating the snapshot.
        #[arg(long)]
        reason: Option<String>,
    },
    /// Restore a file from a read-only Btrfs snapshot.
    Restore {
        /// Snapshot identifier (from `eep-cli rollback list`).
        snapshot: String,
        /// Path of the file to restore.
        path: PathBuf,
    },
}

/// Quarantine management subcommands.
#[derive(Debug, Subcommand)]
pub enum QuarantineCommand {
    /// List quarantined files.
    List,
    /// Restore a quarantined file to its original path.
    Restore {
        /// Quarantine entry UUID.
        id: Uuid,
        /// Do not add the file's SHA-256 hash to the allowlist on restore.
        #[arg(long)]
        no_allowlist: bool,
    },
    /// Permanently delete a quarantined file.
    Delete {
        /// Quarantine entry UUID.
        id: Uuid,
    },
}

/// Policy rule management subcommands.
#[derive(Debug, Subcommand)]
pub enum RulesCommand {
    /// List all custom allow/block rules.
    List,
    /// Add a block rule for an IP, CIDR, FQDN, URL, or SHA-256 hash.
    Block {
        /// Indicator type.
        kind: CliRuleKind,
        /// Indicator value.
        value: String,
        /// Optional reason.
        #[arg(long)]
        reason: Option<String>,
    },
    /// Add an allowlist override for an IP, CIDR, FQDN, URL, or SHA-256 hash.
    Allow {
        /// Indicator type.
        kind: CliRuleKind,
        /// Indicator value.
        value: String,
        /// Optional reason.
        #[arg(long)]
        reason: Option<String>,
    },
    /// Remove a custom policy rule by UUID.
    Remove {
        /// Policy rule UUID.
        id: Uuid,
    },
}

/// Threat feed management subcommands.
#[derive(Debug, Subcommand)]
pub enum FeedsCommand {
    /// Refresh threat intelligence feeds and re-apply firewall/DNS rules.
    Update,
}

/// DNS bypass protection subcommands.
#[derive(Debug, Subcommand)]
pub enum DnsBypassCommand {
    /// Block direct outbound DNS (53), `DoT` (853), and public `DoH` (443) egress.
    Enable,
    /// Disable DNS bypass egress blocking.
    Disable,
}

/// Formats a [`ServiceStatus`] for human or JSON output.
///
/// # Errors
///
/// Returns a JSON serialization error if formatting in `--json` mode fails.
pub fn format_status(status: &ServiceStatus, as_json: bool) -> Result<String, serde_json::Error> {
    if as_json {
        return serde_json::to_string_pretty(status);
    }

    Ok(format!(
        "Endpoint ID     : {}\n\
         Hostname        : {}\n\
         OS              : {}\n\
         Version         : {}\n\
         Status          : {:?}\n\
         nftables Filter : {}\n\
         DNS Filter      : {}\n\
         DNS Bypass Block: {}\n\
         Download Watch  : {} ({})\n\
         Threat Feeds    : {} IPs, {} FQDNs, {} hashes\n\
         Quarantined     : {}",
        status.endpoint_id,
        status.hostname,
        status.os,
        status.version,
        status.protection_status,
        if status.engine_health.nftables_active {
            "active"
        } else {
            "inactive"
        },
        if status.engine_health.dns_filter_active {
            "active"
        } else {
            "inactive"
        },
        if status.engine_health.dns_bypass_protection_active {
            "active"
        } else {
            "inactive"
        },
        if status.engine_health.download_watcher_active {
            "active"
        } else {
            "inactive"
        },
        if status.engine_health.watched_dirs.is_empty() {
            "none".to_owned()
        } else {
            status.engine_health.watched_dirs.join(", ")
        },
        status.feed_stats.blocked_ips,
        status.feed_stats.blocked_fqdns,
        status.feed_stats.blocked_hashes,
        status.quarantined_count,
    ))
}

fn format_events(events: &[SecurityEvent], as_json: bool) -> Result<String, serde_json::Error> {
    if as_json {
        return serde_json::to_string_pretty(events);
    }
    if events.is_empty() {
        return Ok("No security events recorded.".to_owned());
    }
    let mut out = String::new();
    for ev in events {
        let _ = writeln!(
            out,
            "[{}] {:?} {:?} — {} ({})",
            ev.occurred_at, ev.severity, ev.kind, ev.summary, ev.target
        );
        if let Some(proc_ctx) = &ev.process {
            let _ = writeln!(out, "  lineage: {}", proc_ctx.lineage);
            if let Some(sha) = &proc_ctx.process.sha256 {
                let _ = writeln!(out, "  sha256: {sha}");
            }
        }
    }
    Ok(out.trim_end().to_owned())
}

fn format_snapshots(snaps: &[SnapshotRecord], as_json: bool) -> Result<String, serde_json::Error> {
    if as_json {
        return serde_json::to_string_pretty(snaps);
    }
    if snaps.is_empty() {
        return Ok("No Btrfs rollback snapshots available.".to_owned());
    }
    let mut out = String::new();
    for s in snaps {
        let reason = s.reason.as_deref().unwrap_or("-");
        let _ = writeln!(
            out,
            "{} | {} | {} | reason={reason}",
            s.id, s.created_at, s.snapshot_path
        );
    }
    Ok(out.trim_end().to_owned())
}

fn format_rollback_restore(
    res: &RollbackRestoreResponse,
    as_json: bool,
) -> Result<String, serde_json::Error> {
    if as_json {
        return serde_json::to_string_pretty(res);
    }
    Ok(format!(
        "Restored {} ({} bytes) from snapshot {}",
        res.restored_path, res.bytes_restored, res.snapshot_id
    ))
}

fn format_quarantine(
    entries: &[QuarantineEntry],
    as_json: bool,
) -> Result<String, serde_json::Error> {
    if as_json {
        return serde_json::to_string_pretty(entries);
    }
    if entries.is_empty() {
        return Ok("Quarantine vault is empty.".to_owned());
    }
    let mut out = String::new();
    for entry in entries {
        let _ = writeln!(
            out,
            "{} | {} | {} | sha256:{}",
            entry.id, entry.rule_name, entry.original_path, entry.sha256
        );
    }
    Ok(out.trim_end().to_owned())
}

fn format_rules(rules: &[PolicyRule], as_json: bool) -> Result<String, serde_json::Error> {
    if as_json {
        return serde_json::to_string_pretty(rules);
    }
    if rules.is_empty() {
        return Ok("No custom policy rules configured.".to_owned());
    }
    let mut out = String::new();
    for rule in rules {
        let _ = writeln!(
            out,
            "{} | {:?} {:?} | {}",
            rule.id, rule.action, rule.kind, rule.value
        );
    }
    Ok(out.trim_end().to_owned())
}

fn format_scan(report: &ScanReport, as_json: bool) -> Result<String, serde_json::Error> {
    if as_json {
        return serde_json::to_string_pretty(report);
    }
    Ok(format!(
        "Path       : {}\nVerdict    : {:?}\nRule       : {}\nSHA-256    : {}\nQuarantine : {}",
        report.path,
        report.verdict,
        report.rule_name.as_deref().unwrap_or("none"),
        report.sha256,
        report
            .quarantined_id
            .map_or_else(|| "no".to_owned(), |id| id.to_string())
    ))
}

fn format_feeds(stats: &FeedStats, as_json: bool) -> Result<String, serde_json::Error> {
    if as_json {
        return serde_json::to_string_pretty(stats);
    }
    Ok(format!(
        "Feeds updated: {} blocked IPs, {} blocked FQDNs, {} blocked hashes",
        stats.blocked_ips, stats.blocked_fqdns, stats.blocked_hashes
    ))
}

/// Executes the parsed CLI command against `eep-service` and returns the formatted stdout payload.
///
/// # Errors
///
/// Returns [`ClientError`] if the local service cannot be reached or rejects the request.
pub async fn execute(cli: &Cli) -> Result<String, ClientError> {
    let client = LocalServiceClient::new(&cli.socket)?;
    let formatted = match &cli.command {
        Command::Status => format_status(&client.status().await?, cli.json),
        Command::Events { limit } => format_events(&client.list_events(*limit).await?, cli.json),
        Command::Scan { path, quarantine } => {
            let abs = std::fs::canonicalize(path).unwrap_or_else(|_| path.clone());
            let report = client
                .scan_path(&abs.display().to_string(), *quarantine)
                .await?;
            format_scan(&report, cli.json)
        }
        Command::Quarantine { action } => match action {
            QuarantineCommand::List => {
                format_quarantine(&client.list_quarantine().await?, cli.json)
            }
            QuarantineCommand::Restore { id, no_allowlist } => {
                let entry = client.restore_quarantine(*id, !no_allowlist).await?;
                if cli.json {
                    serde_json::to_string_pretty(&entry)
                } else {
                    Ok(format!("Restored {} to {}", entry.id, entry.original_path))
                }
            }
            QuarantineCommand::Delete { id } => {
                client.delete_quarantine(*id).await?;
                if cli.json {
                    Ok(format!(r#"{{"deleted":"{id}"}}"#))
                } else {
                    Ok(format!("Deleted quarantine entry {id}"))
                }
            }
        },
        Command::Rules { action } => match action {
            RulesCommand::List => format_rules(&client.list_rules().await?, cli.json),
            RulesCommand::Block {
                kind,
                value,
                reason,
            } => {
                let rule = client
                    .add_rule(&CreateRuleRequest {
                        kind: (*kind).into(),
                        value: value.clone(),
                        action: RuleAction::Block,
                        reason: reason.clone(),
                    })
                    .await?;
                if cli.json {
                    serde_json::to_string_pretty(&rule)
                } else {
                    Ok(format!("Added block rule {} ({})", rule.id, rule.value))
                }
            }
            RulesCommand::Allow {
                kind,
                value,
                reason,
            } => {
                let rule = client
                    .add_rule(&CreateRuleRequest {
                        kind: (*kind).into(),
                        value: value.clone(),
                        action: RuleAction::Allow,
                        reason: reason.clone(),
                    })
                    .await?;
                if cli.json {
                    serde_json::to_string_pretty(&rule)
                } else {
                    Ok(format!("Added allow rule {} ({})", rule.id, rule.value))
                }
            }
            RulesCommand::Remove { id } => {
                client.delete_rule(*id).await?;
                if cli.json {
                    Ok(format!(r#"{{"removed":"{id}"}}"#))
                } else {
                    Ok(format!("Removed rule {id}"))
                }
            }
        },
        Command::Feeds { action } => match action {
            FeedsCommand::Update => format_feeds(&client.update_feeds().await?, cli.json),
        },
        Command::DnsBypass { action } => {
            let enabled = matches!(action, DnsBypassCommand::Enable);
            format_status(&client.set_dns_bypass_protection(enabled).await?, cli.json)
        }
        Command::Isolate => format_status(&client.set_isolation(true).await?, cli.json),
        Command::Unisolate => format_status(&client.set_isolation(false).await?, cli.json),
        Command::Rollback { action } => execute_rollback(&client, action, cli.json).await?,
        Command::Persistence => format_persistence(&client.list_persistence().await?, cli.json),
    };

    Ok(formatted.unwrap_or_else(|err| format!("format error: {err}")))
}

async fn execute_rollback(
    client: &LocalServiceClient,
    action: &RollbackCommand,
    as_json: bool,
) -> Result<Result<String, serde_json::Error>, ClientError> {
    match action {
        RollbackCommand::List => Ok(format_snapshots(&client.list_snapshots().await?, as_json)),
        RollbackCommand::Create { reason } => {
            let rec = client.create_snapshot(reason.clone()).await?;
            if as_json {
                Ok(serde_json::to_string_pretty(&rec))
            } else {
                Ok(Ok(format!(
                    "Created snapshot {} at {}",
                    rec.id, rec.snapshot_path
                )))
            }
        }
        RollbackCommand::Restore { snapshot, path } => {
            let target = path.display().to_string();
            let res = client.restore_from_snapshot(snapshot, &target).await?;
            Ok(format_rollback_restore(&res, as_json))
        }
    }
}

fn format_persistence(
    entries: &[PersistenceEntry],
    as_json: bool,
) -> Result<String, serde_json::Error> {
    if as_json {
        return serde_json::to_string_pretty(entries);
    }
    if entries.is_empty() {
        return Ok("No persistence baseline entries recorded.".to_owned());
    }
    let mut out = String::new();
    for entry in entries {
        let _ = writeln!(
            out,
            "[{}] {} ({}) - {}",
            entry.vector, entry.path, entry.sha256, entry.summary
        );
    }
    Ok(out.trim_end().to_owned())
}

#[cfg(test)]
mod tests {
    use clap::Parser;
    use eep_core::{EngineHealth, ProtectionStatus};

    use super::*;

    #[test]
    fn parses_status_and_rules_subcommands() {
        let cli = Cli::try_parse_from(["eep-cli", "--json", "status"]).expect("parse status");
        assert!(cli.json);
        assert!(matches!(cli.command, Command::Status));
        assert_eq!(cli.socket, DEFAULT_LOCAL_SOCKET_PATH);

        let block_cli =
            Cli::try_parse_from(["eep-cli", "rules", "block", "fqdn", "bad.test.invalid"])
                .expect("parse block");
        assert!(matches!(
            block_cli.command,
            Command::Rules {
                action: RulesCommand::Block {
                    kind: CliRuleKind::Fqdn,
                    ..
                }
            }
        ));

        let enable_bypass =
            Cli::try_parse_from(["eep-cli", "dns-bypass", "enable"]).expect("parse enable");
        assert!(matches!(
            enable_bypass.command,
            Command::DnsBypass {
                action: DnsBypassCommand::Enable
            }
        ));

        let disable_bypass =
            Cli::try_parse_from(["eep-cli", "dns-bypass", "disable"]).expect("parse disable");
        assert!(matches!(
            disable_bypass.command,
            Command::DnsBypass {
                action: DnsBypassCommand::Disable
            }
        ));
    }

    #[test]
    fn formats_status_in_text_and_json() {
        let status = ServiceStatus {
            endpoint_id: Uuid::new_v4(),
            hostname: "fedora-ws".to_owned(),
            os: "linux".to_owned(),
            version: "0.1.0".to_owned(),
            protection_status: ProtectionStatus::Protected,
            engine_health: EngineHealth {
                nftables_active: true,
                dns_filter_active: true,
                dns_bypass_protection_active: true,
                download_watcher_active: true,
                process_monitor_active: true,
                ransomware_guard_active: true,
                btrfs_rollback_available: true,
                persistence_auditor_active: true,
                fanotify_active: true,
                watched_dirs: vec!["/home/user/Downloads".to_owned()],
            },
            feed_stats: FeedStats {
                blocked_ips: 2,
                blocked_fqdns: 2,
                blocked_hashes: 1,
                last_updated_at: None,
            },
            quarantined_count: 0,
            api_connected: false,
            api_url: None,
            last_sync_at: None,
            active_alerts: Vec::new(),
        };

        let text = format_status(&status, false).expect("format text");
        assert!(text.contains("fedora-ws"));
        assert!(text.contains("DNS Bypass Block: active"));
        assert!(text.contains("2 IPs, 2 FQDNs, 1 hashes"));

        let json = format_status(&status, true).expect("format json");
        let parsed: ServiceStatus = serde_json::from_str(&json).expect("valid json");
        assert_eq!(parsed, status);
    }
}
