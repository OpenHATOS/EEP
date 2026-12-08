//! Enterprise Web API server (`eep-api`) for `OpenHATOS` EEP.
//!
//! Designed for containerized Kubernetes deployment behind Helm. Receives heartbeats
//! from `eep-service` agents and serves fleet telemetry to the static Nuxt web UI.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use clap::Parser;
use eep_core::{
    DEFAULT_API_ADDR, EndpointHeartbeat, EndpointRecord, FleetStatus, ProblemDetails,
    ProtectionStatus,
};
use jiff::Timestamp;
use tokio::sync::RwLock;
use tower::ServiceBuilder;
use tower_http::compression::CompressionLayer;
use tower_http::cors::CorsLayer;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::TraceLayer;
use tracing::info;
use uuid::Uuid;

/// Command-line and environment configuration for `eep-api`.
#[derive(Debug, Clone, Parser)]
#[command(version, about = "OpenHATOS EEP enterprise Web API server")]
pub struct ApiConfig {
    /// Socket address to bind the HTTP API server.
    #[arg(long, env = "EEP_API_LISTEN", default_value = DEFAULT_API_ADDR)]
    pub listen: SocketAddr,

    /// Comma-separated list of allowed CORS origins for the static Nuxt web UI.
    #[arg(
        long,
        env = "EEP_CORS_ORIGINS",
        default_value = "http://localhost:3000"
    )]
    pub cors_origins: String,
}

/// Shared application state injected into Axum handlers.
#[derive(Debug, Clone, Default)]
pub struct AppState {
    endpoints: Arc<RwLock<HashMap<Uuid, EndpointRecord>>>,
}

impl AppState {
    /// Records an incoming endpoint heartbeat and returns the updated inventory record.
    pub async fn upsert_heartbeat(&self, hb: EndpointHeartbeat) -> EndpointRecord {
        let record = EndpointRecord {
            endpoint_id: hb.endpoint_id,
            hostname: hb.hostname,
            os: hb.os,
            version: hb.version,
            protection_status: hb.protection_status,
            active_alert_count: hb.active_alert_count,
            last_seen_at: Timestamp::now(),
        };

        let mut guard = self.endpoints.write().await;
        guard.insert(record.endpoint_id, record.clone());
        record
    }

    /// Returns all known endpoints sorted by hostname.
    pub async fn list_endpoints(&self) -> Vec<EndpointRecord> {
        let guard = self.endpoints.read().await;
        let mut records: Vec<EndpointRecord> = guard.values().cloned().collect();
        records.sort_by(|a, b| a.hostname.cmp(&b.hostname));
        records
    }

    /// Fetches a single endpoint by its UUID.
    pub async fn get_endpoint(&self, id: Uuid) -> Option<EndpointRecord> {
        let guard = self.endpoints.read().await;
        guard.get(&id).cloned()
    }

    /// Computes aggregate fleet metrics.
    pub async fn fleet_status(&self) -> FleetStatus {
        let guard = self.endpoints.read().await;
        let total_endpoints = guard.len();
        let protected_endpoints = guard
            .values()
            .filter(|e| e.protection_status == ProtectionStatus::Protected)
            .count();
        let isolated_endpoints = guard
            .values()
            .filter(|e| e.protection_status == ProtectionStatus::Isolated)
            .count();
        let total_active_alerts = guard.values().map(|e| e.active_alert_count).sum();

        FleetStatus {
            api_version: env!("CARGO_PKG_VERSION").to_owned(),
            total_endpoints,
            protected_endpoints,
            isolated_endpoints,
            total_active_alerts,
            generated_at: Timestamp::now(),
        }
    }
}

/// Centralized API error type returning RFC 9457 Problem Details.
#[derive(Debug)]
pub enum ApiError {
    /// Requested resource was not found.
    NotFound(String),
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, title, detail) = match self {
            Self::NotFound(msg) => (StatusCode::NOT_FOUND, "Not Found", msg),
        };
        let problem = ProblemDetails::new(status.as_u16(), title, detail);
        (
            status,
            [(header::CONTENT_TYPE, "application/problem+json")],
            Json(problem),
        )
            .into_response()
    }
}

fn build_cors_layer(raw_origins: &str) -> CorsLayer {
    let origins: Vec<HeaderValue> = raw_origins
        .split(',')
        .map(str::trim)
        .filter(|origin| !origin.is_empty())
        .filter_map(|origin| HeaderValue::from_str(origin).ok())
        .collect();

    CorsLayer::new()
        .allow_origin(origins)
        .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
        .allow_headers([header::CONTENT_TYPE, header::AUTHORIZATION])
}

/// Builds the Axum router for `eep-api`.
pub fn build_router(state: AppState, cors_origins: &str) -> Router {
    let middleware = ServiceBuilder::new()
        .layer(TraceLayer::new_for_http())
        .layer(CompressionLayer::new())
        .layer(RequestBodyLimitLayer::new(2 * 1024 * 1024))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(30),
        ))
        .layer(build_cors_layer(cors_origins));

    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/api/v1/status", get(get_fleet_status))
        .route("/api/v1/endpoints", get(list_endpoints))
        .route("/api/v1/endpoints/{id}", get(get_endpoint))
        .route("/api/v1/endpoints/heartbeat", post(post_heartbeat))
        .with_state(state)
        .layer(middleware)
}

async fn healthz() -> &'static str {
    "ok"
}

async fn readyz() -> &'static str {
    "ready"
}

async fn get_fleet_status(State(state): State<AppState>) -> Json<FleetStatus> {
    Json(state.fleet_status().await)
}

async fn list_endpoints(State(state): State<AppState>) -> Json<Vec<EndpointRecord>> {
    Json(state.list_endpoints().await)
}

async fn get_endpoint(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<EndpointRecord>, ApiError> {
    state
        .get_endpoint(id)
        .await
        .map(Json)
        .ok_or_else(|| ApiError::NotFound(format!("endpoint `{id}` not found")))
}

async fn post_heartbeat(
    State(state): State<AppState>,
    Json(heartbeat): Json<EndpointHeartbeat>,
) -> (StatusCode, Json<EndpointRecord>) {
    let record = state.upsert_heartbeat(heartbeat).await;
    (StatusCode::OK, Json(record))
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

/// Runs the `eep-api` HTTP server until a shutdown signal is received.
///
/// # Errors
///
/// Returns an I/O error if binding or serving fails.
pub async fn run(config: ApiConfig) -> std::io::Result<()> {
    let state = AppState::default();
    let app = build_router(state, &config.cors_origins);
    let listener = tokio::net::TcpListener::bind(config.listen).await?;
    info!(listen = %config.listen, "eep-api listening");

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    use super::*;

    #[tokio::test]
    async fn heartbeat_registers_endpoint_and_updates_fleet_status() {
        let app = build_router(AppState::default(), "http://localhost:3000");

        let endpoint_id = Uuid::new_v4();
        let heartbeat = EndpointHeartbeat {
            endpoint_id,
            hostname: "srv-prod-01".to_owned(),
            os: "linux".to_owned(),
            version: "0.1.0".to_owned(),
            protection_status: ProtectionStatus::Protected,
            active_alert_count: 1,
            reported_at: Timestamp::now(),
        };

        let payload = serde_json::to_string(&heartbeat).expect("serialize heartbeat");
        let hb_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/endpoints/heartbeat")
                    .header("content-type", "application/json")
                    .body(Body::from(payload))
                    .expect("build request"),
            )
            .await
            .expect("call router");
        assert_eq!(hb_res.status(), StatusCode::OK);

        let status_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/status")
                    .body(Body::empty())
                    .expect("build request"),
            )
            .await
            .expect("call router");
        assert_eq!(status_res.status(), StatusCode::OK);

        let body = axum::body::to_bytes(status_res.into_body(), 1024 * 64)
            .await
            .expect("read body");
        let fleet: FleetStatus = serde_json::from_slice(&body).expect("parse fleet status");
        assert_eq!(fleet.total_endpoints, 1);
        assert_eq!(fleet.protected_endpoints, 1);
        assert_eq!(fleet.total_active_alerts, 1);

        let missing_res = app
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/endpoints/{}", Uuid::new_v4()))
                    .body(Body::empty())
                    .expect("build request"),
            )
            .await
            .expect("call router");
        assert_eq!(missing_res.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            missing_res
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/problem+json")
        );
    }

    #[tokio::test]
    async fn hostile_and_malformed_requests_return_4xx_without_panicking() {
        let app = build_router(AppState::default(), "http://localhost:3000");

        let bad_json = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/endpoints/heartbeat")
                    .header("content-type", "application/json")
                    .body(Body::from("{truncated"))
                    .expect("build request"),
            )
            .await
            .expect("call router");
        assert!(bad_json.status().is_client_error());

        let bad_uuid = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/endpoints/not-a-uuid")
                    .body(Body::empty())
                    .expect("build request"),
            )
            .await
            .expect("call router");
        assert!(bad_uuid.status().is_client_error());

        let oversized = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/endpoints/heartbeat")
                    .header("content-type", "application/json")
                    .body(Body::from(vec![b'a'; 3 * 1024 * 1024]))
                    .expect("build request"),
            )
            .await
            .expect("call router");
        assert_eq!(oversized.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }
}
