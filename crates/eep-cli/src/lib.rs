//! Command-line interface (`eep-cli`) for inspecting and controlling the local `eep-service`.

use clap::{Parser, Subcommand};
use eep_client::{ClientError, LocalServiceClient};
use eep_core::{DEFAULT_LOCAL_SERVICE_URL, ServiceStatus};

/// CLI arguments for `eep-cli`.
#[derive(Debug, Parser)]
#[command(version, about = "OpenHATOS EEP local endpoint CLI")]
pub struct Cli {
    /// Base URL of the local `eep-service` daemon.
    #[arg(long, env = "EEP_SERVICE_URL", default_value = DEFAULT_LOCAL_SERVICE_URL)]
    pub service_url: String,

    /// Emit machine-readable JSON output to stdout.
    #[arg(long, global = true)]
    pub json: bool,

    /// Operation to perform against the local endpoint service.
    #[command(subcommand)]
    pub command: Command,
}

/// Supported CLI subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Show the current protection posture and upstream API sync status.
    Status,
    /// Trigger an immediate heartbeat sync to the configured upstream API.
    Sync,
    /// Enable host network isolation on this endpoint.
    Isolate,
    /// Disable host network isolation and return to protected mode.
    Unisolate,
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

    let api_state = match (&status.api_url, status.api_connected) {
        (Some(url), true) => format!("connected ({url})"),
        (Some(url), false) => format!("disconnected ({url})"),
        (None, _) => "standalone (no API configured)".to_owned(),
    };

    Ok(format!(
        "Endpoint ID : {}\nHostname    : {}\nOS          : {}\nVersion     : {}\nStatus      : {:?}\nUpstream API: {}\nAlerts      : {}",
        status.endpoint_id,
        status.hostname,
        status.os,
        status.version,
        status.protection_status,
        api_state,
        status.active_alerts.len()
    ))
}

/// Executes the parsed CLI command against `eep-service` and returns the formatted stdout payload.
///
/// # Errors
///
/// Returns [`ClientError`] if the local service cannot be reached or rejects the request.
pub async fn execute(cli: &Cli) -> Result<String, ClientError> {
    let client = LocalServiceClient::new(&cli.service_url)?;
    let status = match cli.command {
        Command::Status => client.status().await?,
        Command::Sync => client.trigger_sync().await?,
        Command::Isolate => client.set_isolation(true).await?,
        Command::Unisolate => client.set_isolation(false).await?,
    };

    Ok(format_status(&status, cli.json).unwrap_or_else(|err| format!("format error: {err}")))
}

#[cfg(test)]
mod tests {
    use clap::Parser;
    use eep_core::ProtectionStatus;
    use uuid::Uuid;

    use super::*;

    #[test]
    fn parses_status_subcommand_with_json_flag() {
        let cli = Cli::try_parse_from(["eep-cli", "--json", "status"]).expect("parse CLI");
        assert!(cli.json);
        assert!(matches!(cli.command, Command::Status));
        assert_eq!(cli.service_url, DEFAULT_LOCAL_SERVICE_URL);
    }

    #[test]
    fn formats_status_in_text_and_json() {
        let status = ServiceStatus {
            endpoint_id: Uuid::new_v4(),
            hostname: "laptop-01".to_owned(),
            os: "linux".to_owned(),
            version: "0.1.0".to_owned(),
            protection_status: ProtectionStatus::Protected,
            api_connected: false,
            api_url: None,
            last_sync_at: None,
            active_alerts: Vec::new(),
        };

        let text = format_status(&status, false).expect("format text");
        assert!(text.contains("laptop-01"));
        assert!(text.contains("standalone"));

        let json = format_status(&status, true).expect("format json");
        let parsed: ServiceStatus = serde_json::from_str(&json).expect("valid json");
        assert_eq!(parsed, status);
    }
}
