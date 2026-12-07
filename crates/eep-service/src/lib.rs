//! Local endpoint protection service daemon (`eep-service`).
//!
//! Exposes a local control API for `eep-cli` and `eep-gui`, and optionally synchronizes
//! heartbeats with `eep-api` when an upstream API URL is configured.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use clap::Parser;
use eep_client::ApiClient;
use eep_core::{
    DEFAULT_LOCAL_SERVICE_ADDR, EndpointHeartbeat, IsolationRequest, ProtectionStatus,
    ServiceStatus,
};
use tokio::sync::RwLock;
use tower::ServiceBuilder;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::TraceLayer;
use tracing::{info, warn};
use uuid::Uuid;

/// Command-line and environment configuration for `eep-service`.
#[derive(Debug, Clone, Parser)]
#[command(version, about = "OpenHATOS EEP local endpoint service daemon")]
pub struct ServiceConfig {
    /// Local address to bind for CLI and GUI communication.
    #[arg(long, env = "EEP_SERVICE_LISTEN", default_value = DEFAULT_LOCAL_SERVICE_ADDR)]
    pub listen: SocketAddr,

    /// Optional upstream Web API base URL (e.g., `https://eep-api.example.com`).
    #[arg(long, env = "EEP_API_URL")]
    pub api_url: Option<String>,

    /// Interval in seconds between upstream API heartbeats when `api_url` is configured.
    #[arg(long, env = "EEP_SYNC_INTERVAL_SECS", default_value_t = 30)]
    pub sync_interval_secs: u64,

    /// Optional hostname override for this endpoint.
    #[arg(long, env = "EEP_HOSTNAME")]
    pub hostname: Option<String>,
}

/// Shared runtime state of the local endpoint service.
#[derive(Debug, Clone)]
pub struct ServiceState {
    inner: Arc<RwLock<InnerState>>,
    api_client: Option<ApiClient>,
    api_url: Option<String>,
}

#[derive(Debug)]
struct InnerState {
    endpoint_id: Uuid,
    hostname: String,
    os: String,
    protection_status: ProtectionStatus,
    api_connected: bool,
    last_sync_at: Option<DateTime<Utc>>,
}

impl ServiceState {
    /// Initializes runtime state from [`ServiceConfig`].
    ///
    /// # Errors
    ///
    /// Returns an error if `api_url` is provided but invalid.
    pub fn from_config(config: &ServiceConfig) -> Result<Self, eep_client::ClientError> {
        let api_client = match &config.api_url {
            Some(url) if !url.trim().is_empty() => Some(ApiClient::new(url)?),
            _ => None,
        };

        let hostname = config
            .hostname
            .clone()
            .or_else(|| std::env::var("HOSTNAME").ok())
            .filter(|h| !h.trim().is_empty())
            .unwrap_or_else(|| "local-endpoint".to_owned());

        Ok(Self {
            inner: Arc::new(RwLock::new(InnerState {
                endpoint_id: Uuid::new_v4(),
                hostname,
                os: std::env::consts::OS.to_owned(),
                protection_status: ProtectionStatus::Protected,
                api_connected: false,
                last_sync_at: None,
            })),
            api_client,
            api_url: config.api_url.clone().filter(|u| !u.trim().is_empty()),
        })
    }

    /// Returns a snapshot of the current [`ServiceStatus`].
    pub async fn status(&self) -> ServiceStatus {
        let guard = self.inner.read().await;
        ServiceStatus {
            endpoint_id: guard.endpoint_id,
            hostname: guard.hostname.clone(),
            os: guard.os.clone(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            protection_status: guard.protection_status,
            api_connected: guard.api_connected,
            api_url: self.api_url.clone(),
            last_sync_at: guard.last_sync_at,
            active_alerts: Vec::new(),
        }
    }

    /// Sends a heartbeat to the configured upstream Web API, if any.
    pub async fn sync_once(&self) -> ServiceStatus {
        let Some(client) = &self.api_client else {
            return self.status().await;
        };

        let heartbeat = {
            let guard = self.inner.read().await;
            EndpointHeartbeat {
                endpoint_id: guard.endpoint_id,
                hostname: guard.hostname.clone(),
                os: guard.os.clone(),
                version: env!("CARGO_PKG_VERSION").to_owned(),
                protection_status: guard.protection_status,
                active_alert_count: 0,
                reported_at: Utc::now(),
            }
        };

        match client.send_heartbeat(&heartbeat).await {
            Ok(_record) => {
                let mut guard = self.inner.write().await;
                guard.api_connected = true;
                guard.last_sync_at = Some(Utc::now());
                info!(endpoint_id = %guard.endpoint_id, "upstream API heartbeat succeeded");
            }
            Err(err) => {
                let mut guard = self.inner.write().await;
                guard.api_connected = false;
                warn!(error = %err, "upstream API heartbeat failed");
            }
        }

        self.status().await
    }

    /// Updates the local host isolation posture.
    pub async fn set_isolation(&self, isolated: bool) -> ServiceStatus {
        {
            let mut guard = self.inner.write().await;
            guard.protection_status = if isolated {
                ProtectionStatus::Isolated
            } else {
                ProtectionStatus::Protected
            };
        }
        self.status().await
    }
}

/// Builds the Axum router for the local service daemon.
pub fn build_router(state: ServiceState) -> Router {
    let middleware = ServiceBuilder::new()
        .layer(TraceLayer::new_for_http())
        .layer(RequestBodyLimitLayer::new(1024 * 1024))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(15),
        ));

    Router::new()
        .route("/healthz", get(healthz))
        .route("/api/v1/status", get(get_status))
        .route("/api/v1/sync", post(post_sync))
        .route("/api/v1/isolation", post(post_isolation))
        .with_state(state)
        .layer(middleware)
}

async fn healthz() -> &'static str {
    "ok"
}

async fn get_status(State(state): State<ServiceState>) -> Json<ServiceStatus> {
    Json(state.status().await)
}

async fn post_sync(State(state): State<ServiceState>) -> Json<ServiceStatus> {
    Json(state.sync_once().await)
}

async fn post_isolation(
    State(state): State<ServiceState>,
    Json(payload): Json<IsolationRequest>,
) -> Json<ServiceStatus> {
    Json(state.set_isolation(payload.isolated).await)
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
}

/// Starts the local endpoint service HTTP server and optional background API sync loop.
///
/// # Errors
///
/// Returns an I/O or client configuration error if startup fails.
pub async fn run(config: ServiceConfig) -> Result<(), Box<dyn std::error::Error>> {
    let state = ServiceState::from_config(&config)?;

    if state.api_client.is_some() {
        let sync_state = state.clone();
        let interval = Duration::from_secs(config.sync_interval_secs.max(5));
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            loop {
                ticker.tick().await;
                let _ = sync_state.sync_once().await;
            }
        });
    } else {
        info!("no upstream EEP_API_URL configured; running in standalone local mode");
    }

    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind(config.listen).await?;
    info!(listen = %config.listen, "eep-service listening");

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    use super::*;

    fn test_state() -> ServiceState {
        let config = ServiceConfig {
            listen: DEFAULT_LOCAL_SERVICE_ADDR
                .parse()
                .expect("valid default addr"),
            api_url: None,
            sync_interval_secs: 30,
            hostname: Some("test-host".to_owned()),
        };
        ServiceState::from_config(&config).expect("valid config")
    }

    #[tokio::test]
    async fn status_and_isolation_endpoints_work_in_memory() {
        let app = build_router(test_state());

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/status")
                    .body(Body::empty())
                    .expect("build request"),
            )
            .await
            .expect("call router");
        assert_eq!(response.status(), StatusCode::OK);

        let body = axum::body::to_bytes(response.into_body(), 1024 * 64)
            .await
            .expect("read body");
        let status: ServiceStatus = serde_json::from_slice(&body).expect("parse status");
        assert_eq!(status.hostname, "test-host");
        assert_eq!(status.protection_status, ProtectionStatus::Protected);
        assert!(!status.api_connected);

        let iso_response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/isolation")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"isolated":true}"#))
                    .expect("build request"),
            )
            .await
            .expect("call router");
        assert_eq!(iso_response.status(), StatusCode::OK);

        let iso_body = axum::body::to_bytes(iso_response.into_body(), 1024 * 64)
            .await
            .expect("read body");
        let updated: ServiceStatus = serde_json::from_slice(&iso_body).expect("parse status");
        assert_eq!(updated.protection_status, ProtectionStatus::Isolated);
    }
}
