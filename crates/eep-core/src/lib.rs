//! Shared domain models and protocol contracts for `OpenHATOS` Enterprise Endpoint Protection.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Default socket address for the local endpoint service daemon.
pub const DEFAULT_LOCAL_SERVICE_ADDR: &str = "127.0.0.1:9443";

/// Default base URL used by CLI and GUI clients to reach the local endpoint service.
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
    /// Active compromise or ransomware behavior.
    Critical,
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
    pub detected_at: DateTime<Utc>,
    /// Detection source (e.g., `process_monitor`, `yara`, `canary`).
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
    /// Whether an upstream Web API is configured and reachable.
    pub api_connected: bool,
    /// Configured upstream Web API base URL, if any.
    pub api_url: Option<String>,
    /// Timestamp of the last successful upstream heartbeat, if any.
    pub last_sync_at: Option<DateTime<Utc>>,
    /// Active local alerts.
    pub active_alerts: Vec<AlertSummary>,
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
    pub reported_at: DateTime<Utc>,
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
    pub last_seen_at: DateTime<Utc>,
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
    pub generated_at: DateTime<Utc>,
}

/// Request payload to toggle local host isolation on `eep-service`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsolationRequest {
    /// `true` to isolate the endpoint; `false` to restore normal networking.
    pub isolated: bool,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_status_round_trips_json() {
        let status = ServiceStatus {
            endpoint_id: Uuid::new_v4(),
            hostname: "workstation-01".to_owned(),
            os: "linux".to_owned(),
            version: "0.1.0".to_owned(),
            protection_status: ProtectionStatus::Protected,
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
