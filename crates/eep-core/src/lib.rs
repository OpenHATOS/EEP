//! Shared domain models and protocol contracts for `OpenHATOS` Enterprise Endpoint Protection.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Default Unix domain socket path for local IPC between CLI/GUI and `eep-service`.
pub const DEFAULT_LOCAL_SOCKET_PATH: &str = "/run/eep/eep.sock";

/// Default local data directory for `eep-service` (SQLite DB, quarantine vault, feeds).
pub const DEFAULT_DATA_DIR: &str = "/var/lib/eep";

/// Default local DNS filter listen address integrated with `systemd-resolved`
/// (avoids `127.0.0.53` and `127.0.0.54`, which are both reserved by `systemd-resolved`).
pub const DEFAULT_DNS_LISTEN_ADDR: &str = "127.0.0.55:53";

/// Default loopback TCP address for `eep-service` when TCP mode is explicitly requested.
pub const DEFAULT_LOCAL_SERVICE_ADDR: &str = "127.0.0.1:9443";

/// Default loopback HTTP base URL (used in dev/test fallback).
pub const DEFAULT_LOCAL_SERVICE_URL: &str = "http://127.0.0.1:9443";

/// Default socket address for the cloud/enterprise Web API server.
pub const DEFAULT_API_ADDR: &str = "0.0.0.0:8080";

/// High-level protection posture of an endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionStatus {
    /// Agent is healthy and active protections are enabled.
    Protected,
    /// Agent is running with degraded capabilities or pending updates.
    Degraded,
    /// Host network isolation is active.
    Isolated,
}

/// Severity classification for endpoint security alerts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertSeverity {
    /// Informational or low-impact finding.
    Low,
    /// Suspicious activity requiring analyst review.
    Medium,
    /// Confirmed malicious indicator or policy violation.
    High,
    /// Active compromise or malware detection.
    Critical,
}

/// Health status of local protection subsystems inside `eep-service`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent boolean health flags for local protection subsystems"
)]
pub struct EngineHealth {
    /// Whether the `nftables` IP/CIDR blocking engine is active.
    pub nftables_active: bool,
    /// Whether the local DNS FQDN filter is active.
    pub dns_filter_active: bool,
    /// Whether `nftables` DNS bypass protection (rogue DNS, `DoT`, and `DoH` blocking) is active.
    #[serde(default)]
    pub dns_bypass_protection_active: bool,
    /// Whether the on-download file watcher is active.
    pub download_watcher_active: bool,
    /// Whether the kernel process execution & lineage telemetry monitor is active.
    #[serde(default)]
    pub process_monitor_active: bool,
    /// Whether ransomware canary and entropy-burst protection is active.
    #[serde(default)]
    pub ransomware_guard_active: bool,
    /// Whether Btrfs snapshot-backed rollback is available on the host.
    #[serde(default)]
    pub btrfs_rollback_available: bool,
    /// Whether periodic Linux persistence auditing is active.
    #[serde(default)]
    pub persistence_auditor_active: bool,
    /// Whether `fanotify` synchronous on-access execution blocking is active.
    #[serde(default)]
    pub fanotify_active: bool,
    /// Directories currently watched for downloaded files.
    pub watched_dirs: Vec<String>,
}

/// Summary statistics for loaded threat intelligence indicators.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedStats {
    /// Number of active blocked IP/CIDR entries.
    pub blocked_ips: usize,
    /// Number of active blocked FQDNs (including hosts extracted from URL feeds).
    pub blocked_fqdns: usize,
    /// Number of active malicious SHA-256 file hashes.
    pub blocked_hashes: usize,
    /// Timestamp of the most recent threat feed refresh.
    pub last_updated_at: Option<Timestamp>,
}

/// Summary of an alert detected on an endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertSummary {
    /// Unique identifier for the alert.
    pub id: Uuid,
    /// Human-readable alert title.
    pub title: String,
    /// Severity level.
    pub severity: AlertSeverity,
    /// Timestamp when the alert was recorded.
    pub detected_at: Timestamp,
    /// Detection source (e.g., `dns_filter`, `nftables`, `download_scanner`).
    pub source: String,
}

/// Current status reported by the local `eep-service` daemon to CLI/GUI clients.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceStatus {
    /// Stable identifier for this endpoint agent.
    pub endpoint_id: Uuid,
    /// Hostname of the machine running the local service.
    pub hostname: String,
    /// Operating system identifier (e.g., `linux`, `windows`, `macos`).
    pub os: String,
    /// Running service version.
    pub version: String,
    /// Current protection posture.
    pub protection_status: ProtectionStatus,
    /// Status of local protection subsystems.
    #[serde(default)]
    pub engine_health: EngineHealth,
    /// Loaded threat intelligence counts.
    #[serde(default)]
    pub feed_stats: FeedStats,
    /// Total files currently held in the quarantine vault.
    #[serde(default)]
    pub quarantined_count: usize,
    /// Whether an upstream Web API is configured and reachable.
    pub api_connected: bool,
    /// Configured upstream Web API base URL, if any.
    pub api_url: Option<String>,
    /// Timestamp of the last successful upstream heartbeat, if any.
    pub last_sync_at: Option<Timestamp>,
    /// Active local alerts.
    pub active_alerts: Vec<AlertSummary>,
}

/// Type of indicator targeted by a local policy rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleKind {
    /// IPv4/IPv6 address or CIDR range.
    Ip,
    /// Fully qualified domain name (matches exact domain and subdomains).
    Fqdn,
    /// Full URL (its host/IP is extracted for network blocking).
    Url,
    /// Hex-encoded SHA-256 file digest.
    Sha256,
}

/// Enforcement action for a local policy rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    /// Block access or quarantine matching artifacts.
    Block,
    /// Explicitly allow, overriding threat-feed blocks.
    Allow,
}

/// Persisted local policy rule configured by the user or administrator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRule {
    /// Unique rule identifier.
    pub id: Uuid,
    /// Indicator type.
    pub kind: RuleKind,
    /// Normalized indicator value.
    pub value: String,
    /// Enforcement action.
    pub action: RuleAction,
    /// Optional human-readable justification.
    pub reason: Option<String>,
    /// Creation timestamp.
    pub created_at: Timestamp,
}

/// Request payload to create a new local policy rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateRuleRequest {
    /// Indicator type.
    pub kind: RuleKind,
    /// Raw indicator value (IP/CIDR, FQDN, URL, or SHA-256).
    pub value: String,
    /// Enforcement action.
    pub action: RuleAction,
    /// Optional human-readable reason.
    pub reason: Option<String>,
}

/// Category of security event recorded in the local SQLite log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    /// Outbound connection to a blocked IP/CIDR was blocked.
    NetworkIpBlocked,
    /// DNS query for a blocked FQDN/URL host was sinkholed.
    NetworkFqdnBlocked,
    /// A scanned file matched a known malware signature or hash.
    FileMalicious,
    /// A malicious file was moved into the quarantine vault.
    FileQuarantined,
    /// A quarantined file was restored by an operator.
    FileRestored,
    /// Threat intelligence feeds were refreshed.
    FeedUpdated,
    /// A threat intelligence feed update failed verification or parsing and rolled back.
    FeedRollback,
    /// A suspicious parent-child process execution chain or anomalous binary launch was observed.
    SuspiciousProcessChain,
    /// A hidden ransomware canary decoy file was modified, renamed, or deleted.
    RansomwareCanaryTripped,
    /// Rapid high-entropy writes or mass renames indicative of ransomware encryption were detected.
    RansomwareEntropyBurst,
    /// A Linux persistence vector was added or modified.
    PersistenceChanged,
    /// A malicious binary execution attempt was denied synchronously via `fanotify`.
    ExecutionBlocked,
}

/// Metadata for a single process observed by the runtime telemetry monitor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessNode {
    /// OS process identifier (`PID`).
    pub pid: u32,
    /// Parent process identifier (`PPID`).
    pub ppid: u32,
    /// Real user ID owning the process, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    /// Kernel task name (`comm`).
    pub comm: String,
    /// Resolved executable path (e.g., `/usr/bin/bash`), if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
    /// Command-line invocation string, if captured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cmdline: Option<String>,
    /// Hex-encoded SHA-256 digest of the executable, if computed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Timestamp when the process event was captured.
    pub started_at: Timestamp,
}

/// Parent-child process lineage context attached to process-related [`SecurityEvent`]s.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessContext {
    /// Leaf process that triggered the event.
    pub process: ProcessNode,
    /// Ordered ancestor chain from root-most observed ancestor down to the immediate parent.
    #[serde(default)]
    pub ancestors: Vec<ProcessNode>,
    /// Human-readable lineage summary (`root -> parent (ppid) -> child (pid)`).
    pub lineage: String,
}

/// Persisted security event displayed in `eep-cli` and `eep-gui`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityEvent {
    /// Unique event identifier.
    pub id: Uuid,
    /// Event category.
    pub kind: EventKind,
    /// Severity classification.
    pub severity: AlertSeverity,
    /// Human-readable description.
    pub summary: String,
    /// Target indicator (IP, FQDN, or file path).
    pub target: String,
    /// Matching rule or feed name, if applicable.
    pub rule_name: Option<String>,
    /// Timestamp when the event occurred.
    pub occurred_at: Timestamp,
    /// Correlated process execution and parent-child lineage context, if applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<ProcessContext>,
}

/// Paginated insertion-order slice of security events returned by the local event feed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventPage {
    /// Events ordered oldest-inserted first (`rowid ASC`).
    pub events: Vec<SecurityEvent>,
    /// Monotonic insertion cursor to pass as `after` on the next poll.
    pub next_cursor: u64,
}

/// Metadata for a read-only Btrfs rollback snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotRecord {
    /// Unique snapshot identifier (e.g., `eep-1733660000-a1b2`).
    pub id: String,
    /// Source subvolume path that was snapshotted (e.g., `/home`).
    pub source_subvolume: String,
    /// Filesystem path of the read-only snapshot directory.
    pub snapshot_path: String,
    /// Optional human-readable reason for the snapshot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Timestamp when the snapshot was created.
    pub created_at: Timestamp,
    /// Whether the snapshot is read-only.
    pub read_only: bool,
}

/// Request payload to create a new Btrfs rollback snapshot.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CreateSnapshotRequest {
    /// Optional human-readable reason for creating the snapshot.
    #[serde(default)]
    pub reason: Option<String>,
}

/// Request payload to restore a file from a Btrfs rollback snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollbackRestoreRequest {
    /// Snapshot identifier returned by `GET /api/v1/rollback/snapshots`.
    pub snapshot_id: String,
    /// Absolute path of the file to restore inside the snapshotted subvolume.
    pub target_path: String,
}

/// Response returned after restoring a file from a Btrfs rollback snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackRestoreResponse {
    /// Snapshot identifier used for the restore.
    pub snapshot_id: String,
    /// Path that was restored.
    pub restored_path: String,
    /// Number of bytes written to the restored file.
    pub bytes_restored: u64,
}

/// Metadata for a file stored inside the local quarantine vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineEntry {
    /// Unique quarantine record identifier.
    pub id: Uuid,
    /// Original filesystem path prior to quarantine.
    pub original_path: String,
    /// Path inside the quarantine vault.
    pub quarantine_path: String,
    /// Hex-encoded SHA-256 digest of the quarantined file.
    pub sha256: String,
    /// Signature or rule that triggered quarantine.
    pub rule_name: String,
    /// File size in bytes.
    pub file_size: u64,
    /// Timestamp when the file was quarantined.
    pub quarantined_at: Timestamp,
}

/// Request payload to scan a file on demand via `eep-service`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanRequest {
    /// Absolute path to the file to scan.
    pub path: String,
    /// Whether to automatically quarantine the file if detected as malicious.
    #[serde(default)]
    pub quarantine_if_malicious: bool,
}

/// Outcome of scanning a single file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanVerdict {
    /// File did not match any known malicious hash or signature.
    Clean,
    /// File matched a malicious hash or signature.
    Malicious,
}

/// Detailed result returned by the file scanner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanReport {
    /// Path of the scanned file.
    pub path: String,
    /// Hex-encoded SHA-256 digest of the file.
    pub sha256: String,
    /// Size of the file in bytes.
    pub file_size: u64,
    /// Detection verdict.
    pub verdict: ScanVerdict,
    /// Matching rule or hash source when malicious.
    pub rule_name: Option<String>,
    /// Quarantine record ID if the file was moved to quarantine.
    pub quarantined_id: Option<Uuid>,
}

/// Request payload when restoring a file from quarantine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreRequest {
    /// If `true`, add the file's SHA-256 digest to the local allowlist to prevent re-quarantine.
    #[serde(default = "default_true")]
    pub allowlist_hash: bool,
}

const fn default_true() -> bool {
    true
}

/// Heartbeat payload sent from `eep-service` to `eep-api` when upstream sync is configured.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointHeartbeat {
    /// Unique endpoint identifier.
    pub endpoint_id: Uuid,
    /// Machine hostname.
    pub hostname: String,
    /// Operating system identifier.
    pub os: String,
    /// Local service version.
    pub version: String,
    /// Current protection posture.
    pub protection_status: ProtectionStatus,
    /// Number of currently active local alerts.
    pub active_alert_count: usize,
    /// Timestamp when the heartbeat was generated.
    pub reported_at: Timestamp,
}

/// Endpoint inventory record exposed by `eep-api` to the Nuxt web UI and operators.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointRecord {
    /// Unique endpoint identifier.
    pub endpoint_id: Uuid,
    /// Machine hostname.
    pub hostname: String,
    /// Operating system identifier.
    pub os: String,
    /// Agent version last reported.
    pub version: String,
    /// Protection status last reported.
    pub protection_status: ProtectionStatus,
    /// Active alert count last reported.
    pub active_alert_count: usize,
    /// Timestamp when the API last received a heartbeat from this endpoint.
    pub last_seen_at: Timestamp,
}

/// Fleet-level aggregate status returned by `eep-api`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetStatus {
    /// API server version.
    pub api_version: String,
    /// Total number of registered endpoints.
    pub total_endpoints: usize,
    /// Number of endpoints currently in `Protected` state.
    pub protected_endpoints: usize,
    /// Number of endpoints currently in `Isolated` state.
    pub isolated_endpoints: usize,
    /// Total active alerts across all reporting endpoints.
    pub total_active_alerts: usize,
    /// Server timestamp when the summary was computed.
    pub generated_at: Timestamp,
}

/// Request payload to toggle local host isolation on `eep-service`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsolationRequest {
    /// `true` to isolate the endpoint; `false` to restore normal networking.
    pub isolated: bool,
}

/// Request payload to toggle DNS bypass protection (rogue DNS, `DoT`, and `DoH` blocking) on `eep-service`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsBypassProtectionRequest {
    /// `true` to block direct outbound DNS/`DoT`/`DoH` egress; `false` to disable bypass blocking.
    pub enabled: bool,
}

/// Request payload to apply a detached Ed25519-signed threat feed bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedFeedBundleRequest {
    /// Raw JSON payload of the versioned threat feed bundle.
    pub payload: String,
    /// Hex-encoded 64-byte detached Ed25519 signature over `payload`.
    pub signature: String,
}

/// RFC 9457 Problem Details payload for structured HTTP API errors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProblemDetails {
    /// URI reference identifying the problem type.
    #[serde(rename = "type")]
    pub problem_type: String,
    /// Short, human-readable summary of the problem type.
    pub title: String,
    /// HTTP status code.
    pub status: u16,
    /// Human-readable explanation specific to this occurrence.
    pub detail: String,
}

impl ProblemDetails {
    /// Creates a new RFC 9457 problem details payload.
    #[must_use]
    pub fn new(status: u16, title: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            problem_type: "about:blank".to_owned(),
            title: title.into(),
            status,
            detail: detail.into(),
        }
    }
}

/// Category of Linux persistence foothold monitored by the persistence auditor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PersistenceVector {
    /// Systemd service or timer unit file.
    SystemdUnit,
    /// XDG desktop autostart entry (`~/.config/autostart/*.desktop` or `/etc/xdg/autostart/*.desktop`).
    UserAutostart,
    /// System or user cron table / cron directory entry.
    CronJob,
    /// Dynamic linker preload configuration (`/etc/ld.so.preload`).
    LdPreload,
    /// OpenSSH `authorized_keys` file.
    SshAuthorizedKey,
    /// Shell startup profile (`/etc/profile`, `/etc/profile.d/*`, `~/.bashrc`, etc.).
    ShellProfile,
}

impl std::fmt::Display for PersistenceVector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let label = match self {
            Self::SystemdUnit => "systemd_unit",
            Self::UserAutostart => "user_autostart",
            Self::CronJob => "cron_job",
            Self::LdPreload => "ld_preload",
            Self::SshAuthorizedKey => "ssh_authorized_key",
            Self::ShellProfile => "shell_profile",
        };
        f.write_str(label)
    }
}

/// Snapshot of a discovered Linux persistence entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistenceEntry {
    /// Persistence mechanism category.
    pub vector: PersistenceVector,
    /// Canonical or normalized path to the persistence artifact.
    pub path: String,
    /// Hex-encoded SHA-256 digest of the artifact contents.
    pub sha256: String,
    /// Short human-readable summary (e.g. `Exec=` target or line count).
    pub summary: String,
    /// Timestamp when this entry was last observed.
    pub detected_at: Timestamp,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_status_round_trips_json() {
        let status = ServiceStatus {
            endpoint_id: Uuid::new_v4(),
            hostname: "fedora-workstation".to_owned(),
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
                blocked_ips: 100,
                blocked_fqdns: 500,
                blocked_hashes: 250,
                last_updated_at: Some(Timestamp::now()),
            },
            quarantined_count: 1,
            api_connected: false,
            api_url: None,
            last_sync_at: None,
            active_alerts: Vec::new(),
        };

        let encoded = serde_json::to_string(&status).expect("serialize ServiceStatus");
        let decoded: ServiceStatus =
            serde_json::from_str(&encoded).expect("deserialize ServiceStatus");
        assert_eq!(status, decoded);
    }

    #[test]
    fn problem_details_uses_rfc9457_type_field() {
        let problem = ProblemDetails::new(400, "Bad Request", "invalid payload");
        let value = serde_json::to_value(&problem).expect("serialize ProblemDetails");
        assert_eq!(value["type"], "about:blank");
        assert_eq!(value["status"], 400);
        assert_eq!(value["title"], "Bad Request");
        assert_eq!(value["detail"], "invalid payload");
    }
}
