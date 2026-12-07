//! Shared HTTP client library for `OpenHATOS` EEP.
//!
//! - [`LocalServiceClient`] is used by `eep-cli` and `eep-gui` to communicate with `eep-service`.
//! - [`ApiClient`] is used by `eep-service` to synchronize heartbeats and telemetry with `eep-api`.

use std::time::Duration;

use eep_core::{EndpointHeartbeat, EndpointRecord, FleetStatus, IsolationRequest, ServiceStatus};
use thiserror::Error;
use url::Url;

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

/// Errors returned by EEP HTTP clients.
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
    #[error("HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),
    /// Remote server returned a non-success HTTP status code.
    #[error("remote service returned HTTP {status}: {body}")]
    UnexpectedStatus {
        /// HTTP status code.
        status: u16,
        /// Truncated response body for diagnostics.
        body: String,
    },
}

fn build_http_client() -> Result<reqwest::Client, ClientError> {
    let client = reqwest::Client::builder()
        .use_rustls_tls()
        .timeout(DEFAULT_TIMEOUT)
        .build()?;
    Ok(client)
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
    http: reqwest::Client,
}

impl LocalServiceClient {
    /// Creates a new client targeting the given local service URL.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::InvalidUrl`] if `base_url` is not a valid URL, or
    /// [`ClientError::Http`] if the TLS/HTTP client cannot be initialized.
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

    /// Checks whether the local service responds cleanly to `/healthz`.
    ///
    /// # Errors
    ///
    /// Returns an error if the request fails or returns a non-2xx status.
    pub async fn health(&self) -> Result<(), ClientError> {
        let url = self
            .base_url
            .join("healthz")
            .map_err(|source| ClientError::InvalidUrl {
                url: "healthz".to_owned(),
                source,
            })?;
        let response = self.http.get(url).send().await?;
        let _ = check_status(response).await?;
        Ok(())
    }

    /// Retrieves the current [`ServiceStatus`] from the local daemon.
    ///
    /// # Errors
    ///
    /// Returns an error if the service is unreachable or returns an invalid payload.
    pub async fn status(&self) -> Result<ServiceStatus, ClientError> {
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

    /// Requests the local service to immediately synchronize with the configured upstream API.
    ///
    /// # Errors
    ///
    /// Returns an error if the service is unreachable or returns a non-2xx status.
    pub async fn trigger_sync(&self) -> Result<ServiceStatus, ClientError> {
        let url = self
            .base_url
            .join("api/v1/sync")
            .map_err(|source| ClientError::InvalidUrl {
                url: "api/v1/sync".to_owned(),
                source,
            })?;
        let response = self.http.post(url).send().await?;
        let response = check_status(response).await?;
        Ok(response.json().await?)
    }

    /// Enables or disables local host isolation on the endpoint.
    ///
    /// # Errors
    ///
    /// Returns an error if the service is unreachable or rejects the request.
    pub async fn set_isolation(&self, isolated: bool) -> Result<ServiceStatus, ClientError> {
        let url =
            self.base_url
                .join("api/v1/isolation")
                .map_err(|source| ClientError::InvalidUrl {
                    url: "api/v1/isolation".to_owned(),
                    source,
                })?;
        let response = self
            .http
            .post(url)
            .json(&IsolationRequest { isolated })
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
    fn normalizes_trailing_slash_in_base_url() {
        let client = LocalServiceClient::new("http://127.0.0.1:9443").expect("valid URL");
        assert_eq!(client.base_url().as_str(), "http://127.0.0.1:9443/");
    }

    #[test]
    fn rejects_invalid_url_without_panicking() {
        let result = ApiClient::new("not a url");
        assert!(matches!(result, Err(ClientError::InvalidUrl { .. })));
    }
}
