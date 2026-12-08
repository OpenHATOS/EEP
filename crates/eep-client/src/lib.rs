//! Shared HTTP and Unix Domain Socket client library for `OpenHATOS` EEP.
//!
//! - [`LocalServiceClient`] is used by `eep-cli` and `eep-gui` to communicate with `eep-service`
//!   over a Unix domain socket (`/run/eep/eep.sock`) or loopback HTTP.
//! - [`ApiClient`] is used by `eep-service` when optional upstream `eep-api` sync is enabled.

use std::path::Path;
use std::time::Duration;

use eep_core::{
    CreateRuleRequest, CreateSnapshotRequest, DnsBypassProtectionRequest, EndpointHeartbeat,
    EndpointRecord, EventPage, FeedStats, FleetStatus, IsolationRequest, PersistenceEntry,
    PolicyRule, ProcessNode, QuarantineEntry, RestoreRequest, RollbackRestoreRequest,
    RollbackRestoreResponse, ScanReport, ScanRequest, SecurityEvent, ServiceStatus, SnapshotRecord,
};
use thiserror::Error;
use url::Url;
use uuid::Uuid;

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);

/// Errors returned by EEP clients.
#[derive(Debug, Error)]
pub enum ClientError {
    /// Base URL could not be parsed.
    #[error("invalid base URL `{url}`: {source}")]
    InvalidUrl {
        /// The raw URL string that failed to parse.
        url: String,
        /// Underlying parse error.
        #[source]
        source: url::ParseError,
    },
    /// Underlying HTTP transport or serialization error.
    #[error("request failed: {0}")]
    Http(#[from] reqwest::Error),
    /// Remote service returned a non-success HTTP status code.
    #[error("service returned HTTP {status}: {body}")]
    UnexpectedStatus {
        /// HTTP status code.
        status: u16,
        /// Response body for diagnostics.
        body: String,
    },
    /// Unix sockets are not supported on this platform.
    #[error("unix domain sockets are only supported on Unix platforms")]
    UnsupportedPlatform,
}

fn build_http_client() -> Result<reqwest::Client, ClientError> {
    let client = reqwest::Client::builder()
        .use_rustls_tls()
        .timeout(DEFAULT_TIMEOUT)
        .build()?;
    Ok(client)
}

#[cfg(unix)]
fn build_unix_client(socket_path: &Path) -> Result<reqwest::Client, ClientError> {
    let client = reqwest::Client::builder()
        .unix_socket(socket_path)
        .timeout(DEFAULT_TIMEOUT)
        .build()?;
    Ok(client)
}

#[cfg(not(unix))]
fn build_unix_client(_socket_path: &Path) -> Result<reqwest::Client, ClientError> {
    Err(ClientError::UnsupportedPlatform)
}

fn parse_base_url(raw: &str) -> Result<Url, ClientError> {
    let trimmed = raw.trim_end_matches('/');
    let mut normalized = String::with_capacity(trimmed.len() + 1);
    normalized.push_str(trimmed);
    normalized.push('/');
    Url::parse(&normalized).map_err(|source| ClientError::InvalidUrl {
        url: raw.to_owned(),
        source,
    })
}

async fn check_status(response: reqwest::Response) -> Result<reqwest::Response, ClientError> {
    if response.status().is_success() {
        return Ok(response);
    }
    let status = response.status().as_u16();
    let body = response.text().await.unwrap_or_default();
    Err(ClientError::UnexpectedStatus { status, body })
}

/// Client used by `eep-cli` and `eep-gui` to communicate with the local `eep-service` daemon.
#[derive(Debug, Clone)]
pub struct LocalServiceClient {
    base_url: Url,
    endpoint_label: String,
    http: reqwest::Client,
}

impl LocalServiceClient {
    /// Creates a new client targeting either a Unix domain socket path (e.g., `/run/eep/eep.sock`)
    /// or an HTTP(S) base URL (e.g., `http://127.0.0.1:9443`).
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the URL is invalid or the underlying HTTP client fails to build.
    pub fn new(target: &str) -> Result<Self, ClientError> {
        let trimmed = target.trim();
        if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
            let base_url = parse_base_url(trimmed)?;
            Ok(Self {
                endpoint_label: base_url.to_string(),
                base_url,
                http: build_http_client()?,
            })
        } else {
            Self::connect_socket(Path::new(trimmed))
        }
    }

    /// Creates a new client communicating over the given Unix domain socket path.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the socket client cannot be initialized or on non-Unix platforms.
    pub fn connect_socket(socket_path: &Path) -> Result<Self, ClientError> {
        let base_url = parse_base_url("http://localhost")?;
        Ok(Self {
            base_url,
            endpoint_label: socket_path.display().to_string(),
            http: build_unix_client(socket_path)?,
        })
    }

    /// Returns the human-readable target label (socket path or URL).
    #[must_use]
    pub fn target(&self) -> &str {
        &self.endpoint_label
    }

    /// Returns the normalized HTTP base URL used internally.
    #[must_use]
    pub fn base_url(&self) -> &Url {
        &self.base_url
    }

    fn endpoint(&self, path: &str) -> Result<Url, ClientError> {
        self.base_url
            .join(path)
            .map_err(|source| ClientError::InvalidUrl {
                url: path.to_owned(),
                source,
            })
    }

    /// Checks whether the local service responds cleanly to `/healthz`.
    ///
    /// # Errors
    ///
    /// Returns an error if the request fails or returns a non-2xx status.
    pub async fn health(&self) -> Result<(), ClientError> {
        let response = self.http.get(self.endpoint("healthz")?).send().await?;
        let _ = check_status(response).await?;
        Ok(())
    }

    /// Retrieves the current [`ServiceStatus`] from the local daemon.
    ///
    /// # Errors
    ///
    /// Returns an error if the service is unreachable or returns an invalid payload.
    pub async fn status(&self) -> Result<ServiceStatus, ClientError> {
        let response = self
            .http
            .get(self.endpoint("api/v1/status")?)
            .send()
            .await?;
        let response = check_status(response).await?;
        Ok(response.json().await?)
    }

    /// Requests the local service to immediately synchronize with the configured upstream API.
    ///
    /// # Errors
    ///
    /// Returns an error if the service is unreachable or returns a non-2xx status.
    pub async fn trigger_sync(&self) -> Result<ServiceStatus, ClientError> {
        let response = self.http.post(self.endpoint("api/v1/sync")?).send().await?;
        let response = check_status(response).await?;
        Ok(response.json().await?)
    }

    /// Enables or disables local host isolation on the endpoint.
    ///
    /// # Errors
    ///
    /// Returns an error if the service is unreachable or rejects the request.
    pub async fn set_isolation(&self, isolated: bool) -> Result<ServiceStatus, ClientError> {
        let response = self
            .http
            .post(self.endpoint("api/v1/isolation")?)
            .json(&IsolationRequest { isolated })
            .send()
            .await?;
        let response = check_status(response).await?;
        Ok(response.json().await?)
    }

    /// Enables or disables `nftables` DNS bypass protection (rogue DNS, `DoT`, and `DoH` blocking).
    ///
    /// # Errors
    ///
    /// Returns an error if the service is unreachable or rejects the request.
    pub async fn set_dns_bypass_protection(
        &self,
        enabled: bool,
    ) -> Result<ServiceStatus, ClientError> {
        let response = self
            .http
            .post(self.endpoint("api/v1/network/dns-bypass")?)
            .json(&DnsBypassProtectionRequest { enabled })
            .send()
            .await?;
        let response = check_status(response).await?;
        Ok(response.json().await?)
    }

    /// Lists recent security events recorded by `eep-service`.
    ///
    /// # Errors
    ///
    /// Returns an error if the service is unreachable or returns a non-2xx status.
    pub async fn list_events(&self, limit: usize) -> Result<Vec<SecurityEvent>, ClientError> {
        let mut url = self.endpoint("api/v1/events")?;
        url.query_pairs_mut()
            .append_pair("limit", &limit.to_string());
        let response = self.http.get(url).send().await?;
        let response = check_status(response).await?;
        Ok(response.json().await?)
    }

    /// Lists insertion-ordered security events from `/api/v1/events/feed`.
    ///
    /// When `after` is `None`, returns an empty `events` list and the latest insertion cursor
    /// (`next_cursor`) so a notifier can start tailing new events from that point onward.
    ///
    /// # Errors
    ///
    /// Returns an error if the service is unreachable or returns a non-2xx status.
    pub async fn list_events_feed(
        &self,
        after: Option<u64>,
        limit: usize,
    ) -> Result<EventPage, ClientError> {
        let mut url = self.endpoint("api/v1/events/feed")?;
        {
            let mut pairs = url.query_pairs_mut();
            pairs.append_pair("limit", &limit.to_string());
            if let Some(cursor) = after {
                pairs.append_pair("after", &cursor.to_string());
            }
        }
        let response = self.http.get(url).send().await?;
        let response = check_status(response).await?;
        Ok(response.json().await?)
    }

    /// Lists recently observed process nodes from `/api/v1/processes`.
    ///
    /// # Errors
    ///
    /// Returns an error if the service is unreachable or returns a non-2xx status.
    pub async fn list_processes(&self, limit: usize) -> Result<Vec<ProcessNode>, ClientError> {
        let mut url = self.endpoint("api/v1/processes")?;
        url.query_pairs_mut()
            .append_pair("limit", &limit.to_string());
        let response = self.http.get(url).send().await?;
        let response = check_status(response).await?;
        Ok(response.json().await?)
    }

    /// Lists Btrfs rollback snapshots recorded by `eep-service`.
    ///
    /// # Errors
    ///
    /// Returns an error if the service is unreachable or returns a non-2xx status.
    pub async fn list_snapshots(&self) -> Result<Vec<SnapshotRecord>, ClientError> {
        let response = self
            .http
            .get(self.endpoint("api/v1/rollback/snapshots")?)
            .send()
            .await?;
        let response = check_status(response).await?;
        Ok(response.json().await?)
    }

    /// Lists monitored Linux persistence baseline entries discovered by `eep-service`.
    ///
    /// # Errors
    ///
    /// Returns an error if the service is unreachable or returns a non-2xx status.
    pub async fn list_persistence(&self) -> Result<Vec<PersistenceEntry>, ClientError> {
        let response = self
            .http
            .get(self.endpoint("api/v1/persistence")?)
            .send()
            .await?;
        let response = check_status(response).await?;
        Ok(response.json().await?)
    }

    /// Creates a new read-only Btrfs rollback snapshot.
    ///
    /// # Errors
    ///
    /// Returns an error if Btrfs is unavailable or authorization fails.
    pub async fn create_snapshot(
        &self,
        reason: Option<String>,
    ) -> Result<SnapshotRecord, ClientError> {
        let response = self
            .http
            .post(self.endpoint("api/v1/rollback/snapshots")?)
            .json(&CreateSnapshotRequest { reason })
            .send()
            .await?;
        let response = check_status(response).await?;
        Ok(response.json().await?)
    }

    /// Restores a file from a Btrfs rollback snapshot.
    ///
    /// # Errors
    ///
    /// Returns an error if the snapshot or target file is invalid or authorization fails.
    pub async fn restore_from_snapshot(
        &self,
        snapshot_id: &str,
        target_path: &str,
    ) -> Result<RollbackRestoreResponse, ClientError> {
        let response = self
            .http
            .post(self.endpoint("api/v1/rollback/restore")?)
            .json(&RollbackRestoreRequest {
                snapshot_id: snapshot_id.to_owned(),
                target_path: target_path.to_owned(),
            })
            .send()
            .await?;
        let response = check_status(response).await?;
        Ok(response.json().await?)
    }

    /// Lists all files currently held in the quarantine vault.
    ///
    /// # Errors
    ///
    /// Returns an error if the service is unreachable or returns a non-2xx status.
    pub async fn list_quarantine(&self) -> Result<Vec<QuarantineEntry>, ClientError> {
        let response = self
            .http
            .get(self.endpoint("api/v1/quarantine")?)
            .send()
            .await?;
        let response = check_status(response).await?;
        Ok(response.json().await?)
    }

    /// Restores a quarantined file to its original path.
    ///
    /// # Errors
    ///
    /// Returns an error if the entry does not exist or restore fails.
    pub async fn restore_quarantine(
        &self,
        id: Uuid,
        allowlist_hash: bool,
    ) -> Result<QuarantineEntry, ClientError> {
        let path = format!("api/v1/quarantine/{id}/restore");
        let response = self
            .http
            .post(self.endpoint(&path)?)
            .json(&RestoreRequest { allowlist_hash })
            .send()
            .await?;
        let response = check_status(response).await?;
        Ok(response.json().await?)
    }

    /// Permanently deletes a file from the quarantine vault.
    ///
    /// # Errors
    ///
    /// Returns an error if the entry does not exist or deletion fails.
    pub async fn delete_quarantine(&self, id: Uuid) -> Result<(), ClientError> {
        let path = format!("api/v1/quarantine/{id}");
        let response = self.http.delete(self.endpoint(&path)?).send().await?;
        let _ = check_status(response).await?;
        Ok(())
    }

    /// Requests an on-demand scan of a local file.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be scanned or the service is unreachable.
    pub async fn scan_path(
        &self,
        path: &str,
        quarantine_if_malicious: bool,
    ) -> Result<ScanReport, ClientError> {
        let response = self
            .http
            .post(self.endpoint("api/v1/scan")?)
            .json(&ScanRequest {
                path: path.to_owned(),
                quarantine_if_malicious,
            })
            .send()
            .await?;
        let response = check_status(response).await?;
        Ok(response.json().await?)
    }

    /// Lists custom local allow/block policy rules.
    ///
    /// # Errors
    ///
    /// Returns an error if the service is unreachable or returns a non-2xx status.
    pub async fn list_rules(&self) -> Result<Vec<PolicyRule>, ClientError> {
        let response = self.http.get(self.endpoint("api/v1/rules")?).send().await?;
        let response = check_status(response).await?;
        Ok(response.json().await?)
    }

    /// Adds a custom allow/block policy rule.
    ///
    /// # Errors
    ///
    /// Returns an error if the indicator is invalid or the service rejects the rule.
    pub async fn add_rule(&self, req: &CreateRuleRequest) -> Result<PolicyRule, ClientError> {
        let response = self
            .http
            .post(self.endpoint("api/v1/rules")?)
            .json(req)
            .send()
            .await?;
        let response = check_status(response).await?;
        Ok(response.json().await?)
    }

    /// Deletes a custom policy rule by ID.
    ///
    /// # Errors
    ///
    /// Returns an error if the rule does not exist or deletion fails.
    pub async fn delete_rule(&self, id: Uuid) -> Result<(), ClientError> {
        let path = format!("api/v1/rules/{id}");
        let response = self.http.delete(self.endpoint(&path)?).send().await?;
        let _ = check_status(response).await?;
        Ok(())
    }

    /// Triggers a refresh of threat intelligence feeds.
    ///
    /// # Errors
    ///
    /// Returns an error if the service is unreachable or feed refresh fails.
    pub async fn update_feeds(&self) -> Result<FeedStats, ClientError> {
        let response = self
            .http
            .post(self.endpoint("api/v1/feeds/update")?)
            .send()
            .await?;
        let response = check_status(response).await?;
        Ok(response.json().await?)
    }
}

/// Client used by `eep-service` (and administrative tools) to communicate with `eep-api`.
#[derive(Debug, Clone)]
pub struct ApiClient {
    base_url: Url,
    http: reqwest::Client,
}

impl ApiClient {
    /// Creates a new client targeting the given Web API URL.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::InvalidUrl`] if `base_url` is invalid, or
    /// [`ClientError::Http`] if the HTTP client cannot be initialized.
    pub fn new(base_url: &str) -> Result<Self, ClientError> {
        Ok(Self {
            base_url: parse_base_url(base_url)?,
            http: build_http_client()?,
        })
    }

    /// Returns the normalized base URL configured for this client.
    #[must_use]
    pub fn base_url(&self) -> &Url {
        &self.base_url
    }

    /// Sends an endpoint heartbeat to the central Web API.
    ///
    /// # Errors
    ///
    /// Returns an error if the API is unreachable or rejects the heartbeat.
    pub async fn send_heartbeat(
        &self,
        heartbeat: &EndpointHeartbeat,
    ) -> Result<EndpointRecord, ClientError> {
        let url = self
            .base_url
            .join("api/v1/endpoints/heartbeat")
            .map_err(|source| ClientError::InvalidUrl {
                url: "api/v1/endpoints/heartbeat".to_owned(),
                source,
            })?;
        let response = self.http.post(url).json(heartbeat).send().await?;
        let response = check_status(response).await?;
        Ok(response.json().await?)
    }

    /// Fetches the aggregate fleet status from `eep-api`.
    ///
    /// # Errors
    ///
    /// Returns an error if the API is unreachable or returns a non-2xx status.
    pub async fn fleet_status(&self) -> Result<FleetStatus, ClientError> {
        let url =
            self.base_url
                .join("api/v1/status")
                .map_err(|source| ClientError::InvalidUrl {
                    url: "api/v1/status".to_owned(),
                    source,
                })?;
        let response = self.http.get(url).send().await?;
        let response = check_status(response).await?;
        Ok(response.json().await?)
    }

    /// Lists all endpoints currently registered with `eep-api`.
    ///
    /// # Errors
    ///
    /// Returns an error if the API is unreachable or returns a non-2xx status.
    pub async fn list_endpoints(&self) -> Result<Vec<EndpointRecord>, ClientError> {
        let url =
            self.base_url
                .join("api/v1/endpoints")
                .map_err(|source| ClientError::InvalidUrl {
                    url: "api/v1/endpoints".to_owned(),
                    source,
                })?;
        let response = self.http.get(url).send().await?;
        let response = check_status(response).await?;
        Ok(response.json().await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_trailing_slash_in_http_base_url() {
        let client = LocalServiceClient::new("http://127.0.0.1:9443").expect("valid URL");
        assert_eq!(client.base_url().as_str(), "http://127.0.0.1:9443/");
    }

    #[cfg(unix)]
    #[test]
    fn accepts_unix_socket_path_in_new() {
        let client = LocalServiceClient::new("/run/eep/eep.sock").expect("valid socket path");
        assert_eq!(client.target(), "/run/eep/eep.sock");
    }

    #[test]
    fn rejects_invalid_api_url_without_panicking() {
        let result = ApiClient::new("not a url");
        assert!(matches!(result, Err(ClientError::InvalidUrl { .. })));
    }
}
