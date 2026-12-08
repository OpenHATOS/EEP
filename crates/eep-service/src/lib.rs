//! Local endpoint protection service daemon (`eep-service`).
//!
//! Runs locally on Fedora Workstation (no cloud API required), exposing a Unix domain socket
//! control API for `eep-cli` and `eep-gui`, while enforcing:
//! - Malicious IP/CIDR blocking via `nftables` (`table inet eep`)
//! - Malicious FQDN & URL-host blocking via a local DNS filter (`systemd-resolved`)
//! - On-download file scanning (`inotify`) and restricted quarantine vault

pub mod auth;
pub mod detection;
pub mod feed_store;
pub mod feeds;
pub mod network;
pub mod recovery;
pub mod scanner;
pub mod store;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use axum::extract::{ConnectInfo, Extension, Path as AxumPath, Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use clap::Parser;
use eep_client::ApiClient;
use eep_core::{
    AlertSeverity, CreateRuleRequest, CreateSnapshotRequest, DEFAULT_DATA_DIR,
    DEFAULT_DNS_LISTEN_ADDR, DEFAULT_LOCAL_SOCKET_PATH, DnsBypassProtectionRequest,
    EndpointHeartbeat, EngineHealth, EventKind, EventPage, FeedStats, IsolationRequest,
    PersistenceEntry, PolicyRule, ProblemDetails, ProcessNode, ProtectionStatus, QuarantineEntry,
    RestoreRequest, RollbackRestoreRequest, RollbackRestoreResponse, RuleAction, RuleKind,
    ScanReport, ScanRequest, ScanVerdict, SecurityEvent, ServiceStatus, SignedFeedBundleRequest,
    SnapshotRecord,
};
use jiff::Timestamp;
use serde::Deserialize;
use tokio::sync::{RwLock, watch};
use tower::ServiceBuilder;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::TraceLayer;
use tracing::{info, warn};
use uuid::Uuid;

use crate::auth::{AuthPolicy, PeerCreds, PolkitAction};
use crate::feed_store::{FeedStore, parse_verifying_key_hex};
use crate::feeds::{ThreatIndex, extract_url_host, normalize_fqdn, parse_ip_or_cidr};
use crate::network::{dns, nftables};
use crate::scanner::engine::scan_file_with_yara;
use crate::scanner::quarantine::{QuarantineError, delete_entry, quarantine_file, restore_entry};
use crate::scanner::watcher::{discover_download_dirs, run_download_watcher};
use crate::scanner::yara::YaraRuleSet;
use crate::store::Store;

/// Command-line and environment configuration for `eep-service`.
#[derive(Debug, Clone, Parser)]
#[command(version, about = "OpenHATOS EEP local endpoint service daemon")]
#[expect(
    clippy::struct_excessive_bools,
    reason = "CLI feature flags for optional local protection engines"
)]
pub struct ServiceConfig {
    /// Unix domain socket path for local CLI/GUI IPC.
    #[arg(long, env = "EEP_SOCKET_PATH", default_value = DEFAULT_LOCAL_SOCKET_PATH)]
    pub socket: PathBuf,

    /// Octal permissions mode for the Unix domain socket (e.g., `0666` or `0660`).
    #[arg(long, env = "EEP_SOCKET_MODE", default_value = "0666", value_parser = parse_octal_mode)]
    pub socket_mode: u32,

    /// Enforce Polkit (`org.openhatos.eep.*`) authorization for privileged local operations.
    #[arg(long, env = "EEP_ENFORCE_POLKIT", default_value_t = false)]
    pub enforce_polkit: bool,

    /// Optional loopback TCP listen address (if set, listens on TCP instead of Unix socket).
    #[arg(long, env = "EEP_SERVICE_LISTEN")]
    pub listen: Option<SocketAddr>,

    /// Data directory for SQLite DB and quarantine vault.
    #[arg(long, env = "EEP_DATA_DIR", default_value = DEFAULT_DATA_DIR)]
    pub data_dir: PathBuf,

    /// Directories to watch for newly downloaded files (auto-discovers `/home/*/Downloads` if empty).
    #[arg(long = "watch-dir", env = "EEP_WATCH_DIRS", value_delimiter = ',')]
    pub watch_dirs: Vec<PathBuf>,

    /// Enable `nftables` outbound IP/CIDR blocking (`table inet eep`).
    #[arg(long, env = "EEP_ENABLE_NFTABLES", default_value_t = false)]
    pub enable_nftables: bool,

    /// Block direct outbound DNS (port 53), `DoT` (port 853), and public `DoH` (port 443) egress
    /// via `nftables` (exempting `eep-service`).
    #[arg(long, env = "EEP_BLOCK_DNS_BYPASS", default_value_t = false)]
    pub block_dns_bypass: bool,

    /// Enable local UDP DNS FQDN filter.
    #[arg(long, env = "EEP_ENABLE_DNS_FILTER", default_value_t = false)]
    pub enable_dns_filter: bool,

    /// Automatically manage `/etc/systemd/resolved.conf.d/99-eep.conf` when DNS filter is enabled.
    #[arg(long, env = "EEP_MANAGE_RESOLVED", default_value_t = false)]
    pub manage_resolved: bool,

    /// Local UDP address for the DNS filter.
    #[arg(long, env = "EEP_DNS_LISTEN", default_value = DEFAULT_DNS_LISTEN_ADDR)]
    pub dns_listen: SocketAddr,

    /// Upstream DNS resolver used for allowed queries.
    #[arg(long, env = "EEP_UPSTREAM_DNS", default_value = "1.1.1.1:53")]
    pub upstream_dns: SocketAddr,

    /// Enable on-download directory watcher and automatic quarantine.
    #[arg(long, env = "EEP_ENABLE_WATCHER", default_value_t = true)]
    pub enable_watcher: bool,

    /// Enable synchronous `fanotify` (`FAN_OPEN_EXEC_PERM`) on-access execution blocking.
    #[arg(long, env = "EEP_ENABLE_FANOTIFY", default_value_t = false)]
    pub enable_fanotify: bool,

    /// Deny execution when `fanotify` scanning times out or fails (default: fail-open).
    #[arg(long, env = "EEP_FANOTIFY_FAIL_CLOSED", default_value_t = false)]
    pub fanotify_fail_closed: bool,

    /// Maximum milliseconds allowed per `fanotify` scan before applying fail-open/closed policy.
    #[arg(long, env = "EEP_FANOTIFY_TIMEOUT_MS", default_value_t = 2000)]
    pub fanotify_timeout_ms: u64,

    /// Enable kernel process execution & parent-child lineage telemetry (`sched_process_*`).
    #[arg(long, env = "EEP_ENABLE_PROCESS_MONITOR", default_value_t = false)]
    pub enable_process_monitor: bool,

    /// Enable ransomware canary decoy files and entropy-burst detection.
    #[arg(long, env = "EEP_ENABLE_RANSOMWARE_GUARD", default_value_t = false)]
    pub enable_ransomware_guard: bool,

    /// Enable periodic Linux persistence foothold auditing (`systemd`, autostart, `cron`, `ld.so.preload`, `SSH`, shell profiles).
    #[arg(long, env = "EEP_ENABLE_PERSISTENCE_AUDITOR", default_value_t = false)]
    pub enable_persistence_auditor: bool,

    /// Interval in seconds between Linux persistence audit scans.
    #[arg(long, env = "EEP_PERSISTENCE_INTERVAL_SECS", default_value_t = 60)]
    pub persistence_interval_secs: u64,

    /// Directories in which to deploy ransomware canaries (defaults to `/home/*/{Documents,Desktop}`).
    #[arg(long = "canary-dir")]
    pub canary_dirs: Vec<PathBuf>,

    /// Source filesystem/subvolume path for Btrfs rollback snapshots.
    #[arg(long, env = "EEP_SNAPSHOT_SOURCE", default_value = "/home")]
    pub snapshot_source: PathBuf,

    /// Maximum number of retained Btrfs rollback snapshots.
    #[arg(long, env = "EEP_MAX_SNAPSHOTS", default_value_t = 24)]
    pub max_snapshots: usize,

    /// Allow fetching live online threat feeds (Feodo Tracker, `URLhaus`).
    #[arg(long, env = "EEP_ENABLE_ONLINE_FEEDS", default_value_t = false)]
    pub enable_online_feeds: bool,

    /// Optional hex-encoded 32-byte Ed25519 public key for verifying signed threat feed bundles.
    #[arg(long, env = "EEP_FEED_PUBLIC_KEY")]
    pub feed_public_key: Option<String>,

    /// Optional upstream Web API base URL (omitted in local-only mode).
    #[arg(long, env = "EEP_API_URL")]
    pub api_url: Option<String>,

    /// Interval in seconds between upstream API heartbeats when `api_url` is configured.
    #[arg(long, env = "EEP_SYNC_INTERVAL_SECS", default_value_t = 30)]
    pub sync_interval_secs: u64,

    /// Optional hostname override for this endpoint.
    #[arg(long, env = "EEP_HOSTNAME")]
    pub hostname: Option<String>,
}

/// Structured RFC 9457 error response returned by `eep-service`.
#[derive(Debug)]
pub enum ServiceError {
    /// Invalid client input.
    BadRequest(String),
    /// Caller lacks Polkit or root authorization for the requested operation.
    Forbidden(String),
    /// Requested resource does not exist.
    NotFound(String),
    /// Internal I/O or database failure.
    Internal(String),
}

impl IntoResponse for ServiceError {
    fn into_response(self) -> Response {
        let (status, title, detail) = match self {
            Self::BadRequest(msg) => (StatusCode::BAD_REQUEST, "Bad Request", msg),
            Self::Forbidden(msg) => (StatusCode::FORBIDDEN, "Forbidden", msg),
            Self::NotFound(msg) => (StatusCode::NOT_FOUND, "Not Found", msg),
            Self::Internal(msg) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Internal Server Error",
                msg,
            ),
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

/// Shared runtime state of the local endpoint service.
#[derive(Debug, Clone)]
pub struct ServiceState {
    inner: Arc<RwLock<InnerState>>,
    threats: Arc<RwLock<ThreatIndex>>,
    yara_rules: Arc<YaraRuleSet>,
    policy_generation: Arc<AtomicU64>,
    fanotify_active: Arc<AtomicBool>,
    nftables_sync_lock: Arc<tokio::sync::Mutex<()>>,
    auth: AuthPolicy,
    feed_store: Option<FeedStore>,
    process_cache: Arc<RwLock<detection::process::ProcessLineageCache>>,
    btrfs: Arc<recovery::btrfs::BtrfsManager>,
    store: Store,
    quarantine_dir: PathBuf,
    nftables_enabled: bool,
    online_feeds_enabled: bool,
    api_client: Option<ApiClient>,
    api_url: Option<String>,
}

#[derive(Debug)]
struct InnerState {
    endpoint_id: Uuid,
    hostname: String,
    os: String,
    protection_status: ProtectionStatus,
    engine_health: EngineHealth,
    dns_bypass_protection: bool,
    api_connected: bool,
    last_sync_at: Option<Timestamp>,
}

impl ServiceState {
    /// Initializes runtime state from [`ServiceConfig`].
    ///
    /// # Errors
    ///
    /// Returns an error if the database cannot be opened or `api_url` is invalid.
    pub fn from_config(config: &ServiceConfig) -> Result<Self, Box<dyn std::error::Error>> {
        let api_client = match &config.api_url {
            Some(url) if !url.trim().is_empty() => Some(ApiClient::new(url)?),
            _ => None,
        };

        let db_path = config.data_dir.join("eep.db");
        let quarantine_dir = config.data_dir.join("quarantine");
        let store = Store::open(&db_path)?;
        Self::build(config, store, quarantine_dir, api_client)
    }

    /// Creates an in-memory state backed by an ephemeral SQLite store (for unit tests).
    ///
    /// # Errors
    ///
    /// Returns an error if SQLite initialization fails.
    pub fn in_memory(
        config: &ServiceConfig,
        quarantine_dir: PathBuf,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let store = Store::open_in_memory()?;
        Self::build(config, store, quarantine_dir, None)
    }

    fn build(
        config: &ServiceConfig,
        store: Store,
        quarantine_dir: PathBuf,
        api_client: Option<ApiClient>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let hostname = config
            .hostname
            .clone()
            .or_else(|| std::env::var("HOSTNAME").ok())
            .filter(|h| !h.trim().is_empty())
            .unwrap_or_else(|| "fedora-workstation".to_owned());

        let mut threats = ThreatIndex::with_baseline();
        let existing_rules = store.list_rules()?;
        threats.apply_custom_rules(&existing_rules);

        let feed_store = match &config.feed_public_key {
            Some(hex_key) if !hex_key.trim().is_empty() => {
                let verifying_key = parse_verifying_key_hex(hex_key)?;
                let fs = FeedStore::new(config.data_dir.join("feeds"), verifying_key);
                match fs.load_last_known_good(&existing_rules, &store) {
                    Ok(Some((loaded_index, meta))) => {
                        info!(
                            version = meta.active_version,
                            source = %meta.source,
                            "loaded verified threat feed snapshot"
                        );
                        threats = loaded_index;
                    }
                    Ok(None) => {}
                    Err(err) => {
                        warn!(error = %err, "failed to load verified feed snapshot; using baseline");
                    }
                }
                Some(fs)
            }
            _ => None,
        };

        let yara_rules = Arc::new(YaraRuleSet::load_from_dir(
            &config.data_dir.join("rules").join("yara"),
        ));

        let auth = if config.enforce_polkit {
            AuthPolicy::Polkit
        } else {
            AuthPolicy::Disabled
        };

        let btrfs = Arc::new(recovery::btrfs::BtrfsManager::new(
            config.snapshot_source.clone(),
            config.data_dir.join("snapshots"),
            recovery::btrfs::RetentionPolicy {
                max_snapshots: config.max_snapshots,
                ..recovery::btrfs::RetentionPolicy::default()
            },
        ));
        let engine_health = EngineHealth {
            btrfs_rollback_available: btrfs.is_available(),
            ..EngineHealth::default()
        };

        Ok(Self {
            inner: Arc::new(RwLock::new(InnerState {
                endpoint_id: Uuid::new_v4(),
                hostname,
                os: std::env::consts::OS.to_owned(),
                protection_status: ProtectionStatus::Protected,
                engine_health,
                dns_bypass_protection: config.block_dns_bypass,
                api_connected: false,
                last_sync_at: None,
            })),
            threats: Arc::new(RwLock::new(threats)),
            yara_rules,
            policy_generation: Arc::new(AtomicU64::new(1)),
            fanotify_active: Arc::new(AtomicBool::new(false)),
            nftables_sync_lock: Arc::new(tokio::sync::Mutex::new(())),
            auth,
            feed_store,
            process_cache: Arc::new(RwLock::new(detection::process::ProcessLineageCache::new())),
            btrfs,
            store,
            quarantine_dir,
            nftables_enabled: config.enable_nftables,
            online_feeds_enabled: config.enable_online_feeds,
            api_client,
            api_url: config.api_url.clone().filter(|u| !u.trim().is_empty()),
        })
    }

    /// Authorizes a privileged [`PolkitAction`] for the incoming connection's peer credentials.
    async fn authorize(
        &self,
        action: PolkitAction,
        creds: Option<Extension<ConnectInfo<PeerCreds>>>,
    ) -> Result<(), ServiceError> {
        self.auth
            .authorize(action, creds.map(|Extension(ConnectInfo(c))| c))
            .await
            .map_err(ServiceError::Forbidden)
    }

    /// Returns a snapshot of the current [`ServiceStatus`].
    pub async fn status(&self) -> ServiceStatus {
        let guard = self.inner.read().await;
        let feed_stats = self.threats.read().await.stats();
        let quarantined_count = self
            .store
            .list_quarantine()
            .map_or(0, |entries| entries.len());

        let mut engine_health = guard.engine_health.clone();
        engine_health.fanotify_active = self.fanotify_active.load(Ordering::Relaxed);

        ServiceStatus {
            endpoint_id: guard.endpoint_id,
            hostname: guard.hostname.clone(),
            os: guard.os.clone(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            protection_status: guard.protection_status,
            engine_health,
            feed_stats,
            quarantined_count,
            api_connected: guard.api_connected,
            api_url: self.api_url.clone(),
            last_sync_at: guard.last_sync_at,
            active_alerts: Vec::new(),
        }
    }

    /// Synchronizes `nftables` sets with the current [`ThreatIndex`] and isolation state.
    pub async fn sync_nftables(&self) {
        let _ = self.sync_nftables_inner().await;
    }

    async fn sync_nftables_inner(&self) -> Result<(), nftables::NftError> {
        if !self.nftables_enabled {
            return Ok(());
        }
        let _sync_guard = self.nftables_sync_lock.lock().await;
        let (isolated, dns_bypass_enabled) = {
            let guard = self.inner.read().await;
            (
                guard.protection_status == ProtectionStatus::Isolated,
                guard.dns_bypass_protection,
            )
        };
        let (v4, v6, dns_bypass) = {
            let guard = self.threats.read().await;
            let bypass = dns_bypass_enabled.then(|| nftables::DnsBypassConfig {
                exempt_uid: nftables::current_effective_uid(),
                doh_ipv4: guard.effective_blocked_doh_ipv4(),
                doh_ipv6: guard.effective_blocked_doh_ipv6(),
            });
            (
                guard.effective_blocked_ipv4(),
                guard.effective_blocked_ipv6(),
                bypass,
            )
        };
        match nftables::apply_ruleset(&v4, &v6, isolated, dns_bypass.as_ref()).await {
            Ok(()) => {
                let mut guard = self.inner.write().await;
                guard.engine_health.nftables_active = true;
                guard.engine_health.dns_bypass_protection_active = dns_bypass_enabled;
                info!(
                    ipv4_count = v4.len(),
                    ipv6_count = v6.len(),
                    isolated,
                    dns_bypass = dns_bypass_enabled,
                    "applied nftables ruleset"
                );
                Ok(())
            }
            Err(err) => {
                self.inner.write().await.engine_health.nftables_active = false;
                warn!(error = %err, "failed to apply nftables ruleset");
                Err(err)
            }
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
                reported_at: Timestamp::now(),
            }
        };

        match client.send_heartbeat(&heartbeat).await {
            Ok(_record) => {
                let mut guard = self.inner.write().await;
                guard.api_connected = true;
                guard.last_sync_at = Some(Timestamp::now());
            }
            Err(err) => {
                let mut guard = self.inner.write().await;
                guard.api_connected = false;
                warn!(error = %err, "upstream API heartbeat failed");
            }
        }

        self.status().await
    }

    /// Updates the local host isolation posture and re-applies `nftables`.
    pub async fn set_isolation(&self, isolated: bool) -> ServiceStatus {
        {
            let mut guard = self.inner.write().await;
            guard.protection_status = if isolated {
                ProtectionStatus::Isolated
            } else {
                ProtectionStatus::Protected
            };
        }
        self.sync_nftables().await;
        self.status().await
    }

    /// Enables or disables `nftables` DNS bypass protection (rogue DNS, `DoT`, and `DoH` blocking).
    ///
    /// # Errors
    ///
    /// Returns [`ServiceError::BadRequest`] if `enabled` is `true` while `nftables` is disabled,
    /// or [`ServiceError::Internal`] if applying the updated `nftables` ruleset fails.
    pub async fn set_dns_bypass_protection(
        &self,
        enabled: bool,
    ) -> Result<ServiceStatus, ServiceError> {
        if enabled && !self.nftables_enabled {
            return Err(ServiceError::BadRequest(
                "cannot enable DNS bypass protection when nftables is disabled".to_owned(),
            ));
        }
        let prev = {
            let mut guard = self.inner.write().await;
            let prev = guard.dns_bypass_protection;
            guard.dns_bypass_protection = enabled;
            prev
        };
        if let Err(err) = self.sync_nftables_inner().await {
            self.inner.write().await.dns_bypass_protection = prev;
            return Err(ServiceError::Internal(err.to_string()));
        }
        Ok(self.status().await)
    }

    /// Reloads custom policy rules from SQLite into [`ThreatIndex`] and re-applies `nftables`.
    async fn reload_rules(&self) -> Result<(), ServiceError> {
        let rules = self
            .store
            .list_rules()
            .map_err(|e| ServiceError::Internal(e.to_string()))?;
        self.threats.write().await.apply_custom_rules(&rules);
        self.policy_generation.fetch_add(1, Ordering::Relaxed);
        self.sync_nftables().await;
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
struct EventsQuery {
    #[serde(default = "default_event_limit")]
    limit: usize,
}

#[derive(Debug, Deserialize)]
struct EventFeedQuery {
    #[serde(default)]
    after: Option<u64>,
    #[serde(default = "default_event_limit")]
    limit: usize,
}

const fn default_event_limit() -> usize {
    50
}

/// Builds the Axum router for the local service daemon.
pub fn build_router(state: ServiceState) -> Router {
    let middleware = ServiceBuilder::new()
        .layer(TraceLayer::new_for_http())
        .layer(RequestBodyLimitLayer::new(1024 * 1024))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(60),
        ));

    Router::new()
        .route("/healthz", get(healthz))
        .route("/api/v1/status", get(get_status))
        .route("/api/v1/sync", post(post_sync))
        .route("/api/v1/isolation", post(post_isolation))
        .route("/api/v1/network/dns-bypass", post(post_dns_bypass))
        .route("/api/v1/events", get(get_events))
        .route("/api/v1/events/feed", get(get_events_feed))
        .route("/api/v1/processes", get(get_processes))
        .route("/api/v1/quarantine", get(get_quarantine))
        .route("/api/v1/quarantine/{id}/restore", post(post_restore))
        .route("/api/v1/quarantine/{id}", delete(delete_quarantine))
        .route("/api/v1/scan", post(post_scan))
        .route("/api/v1/rules", get(get_rules).post(post_rule))
        .route("/api/v1/rules/{id}", delete(delete_rule))
        .route("/api/v1/feeds/update", post(post_feeds_update))
        .route("/api/v1/feeds/bundle", post(post_feed_bundle))
        .route(
            "/api/v1/rollback/snapshots",
            get(get_snapshots).post(post_snapshot),
        )
        .route("/api/v1/rollback/restore", post(post_rollback_restore))
        .route("/api/v1/persistence", get(get_persistence))
        .with_state(state)
        .layer(middleware)
}

async fn healthz() -> &'static str {
    "ok"
}

async fn get_status(State(state): State<ServiceState>) -> Json<ServiceStatus> {
    Json(state.status().await)
}

async fn post_sync(
    State(state): State<ServiceState>,
    creds: Option<Extension<ConnectInfo<PeerCreds>>>,
) -> Result<Json<ServiceStatus>, ServiceError> {
    state.authorize(PolkitAction::TriggerSync, creds).await?;
    Ok(Json(state.sync_once().await))
}

async fn post_isolation(
    State(state): State<ServiceState>,
    creds: Option<Extension<ConnectInfo<PeerCreds>>>,
    Json(payload): Json<IsolationRequest>,
) -> Result<Json<ServiceStatus>, ServiceError> {
    state
        .authorize(PolkitAction::ManageIsolation, creds)
        .await?;
    Ok(Json(state.set_isolation(payload.isolated).await))
}

async fn post_dns_bypass(
    State(state): State<ServiceState>,
    creds: Option<Extension<ConnectInfo<PeerCreds>>>,
    Json(payload): Json<DnsBypassProtectionRequest>,
) -> Result<Json<ServiceStatus>, ServiceError> {
    state.authorize(PolkitAction::ManageNetwork, creds).await?;
    Ok(Json(
        state.set_dns_bypass_protection(payload.enabled).await?,
    ))
}

async fn get_events(
    State(state): State<ServiceState>,
    Query(query): Query<EventsQuery>,
) -> Result<Json<Vec<SecurityEvent>>, ServiceError> {
    let events = state
        .store
        .list_events(query.limit)
        .map_err(|e| ServiceError::Internal(e.to_string()))?;
    Ok(Json(events))
}

async fn get_events_feed(
    State(state): State<ServiceState>,
    Query(query): Query<EventFeedQuery>,
) -> Result<Json<EventPage>, ServiceError> {
    let page = match query.after {
        Some(after) => state.store.list_events_after(after, query.limit),
        None => Ok(EventPage {
            events: Vec::new(),
            next_cursor: state
                .store
                .latest_event_cursor()
                .map_err(|e| ServiceError::Internal(e.to_string()))?,
        }),
    }
    .map_err(|e| ServiceError::Internal(e.to_string()))?;
    Ok(Json(page))
}

async fn get_processes(
    State(state): State<ServiceState>,
    Query(query): Query<EventsQuery>,
) -> Json<Vec<ProcessNode>> {
    let snapshot = state.process_cache.read().await.snapshot(query.limit);
    Json(snapshot)
}

async fn get_snapshots(
    State(state): State<ServiceState>,
) -> Result<Json<Vec<SnapshotRecord>>, ServiceError> {
    let btrfs = Arc::clone(&state.btrfs);
    let snaps = tokio::task::spawn_blocking(move || btrfs.list_snapshots())
        .await
        .map_err(|e| ServiceError::Internal(e.to_string()))?
        .map_err(ServiceError::Internal)?;
    Ok(Json(snaps))
}

async fn get_persistence(
    State(state): State<ServiceState>,
) -> Result<Json<Vec<PersistenceEntry>>, ServiceError> {
    let entries = state
        .store
        .list_persistence_baseline()
        .map_err(|e| ServiceError::Internal(e.to_string()))?;
    Ok(Json(entries))
}

async fn post_snapshot(
    State(state): State<ServiceState>,
    creds: Option<Extension<ConnectInfo<PeerCreds>>>,
    Json(payload): Json<CreateSnapshotRequest>,
) -> Result<Json<SnapshotRecord>, ServiceError> {
    state.authorize(PolkitAction::ManageRollback, creds).await?;
    let btrfs = Arc::clone(&state.btrfs);
    let record = tokio::task::spawn_blocking(move || btrfs.create_snapshot(payload.reason))
        .await
        .map_err(|e| ServiceError::Internal(e.to_string()))?
        .map_err(ServiceError::BadRequest)?;
    Ok(Json(record))
}

async fn post_rollback_restore(
    State(state): State<ServiceState>,
    creds: Option<Extension<ConnectInfo<PeerCreds>>>,
    Json(payload): Json<RollbackRestoreRequest>,
) -> Result<Json<RollbackRestoreResponse>, ServiceError> {
    state.authorize(PolkitAction::ManageRollback, creds).await?;
    let btrfs = Arc::clone(&state.btrfs);
    let snapshot_id = payload.snapshot_id.clone();
    let target_path = PathBuf::from(&payload.target_path);
    let res = tokio::task::spawn_blocking(move || btrfs.restore_file(&snapshot_id, &target_path))
        .await
        .map_err(|e| ServiceError::Internal(e.to_string()))?
        .map_err(ServiceError::BadRequest)?;

    let event = SecurityEvent {
        id: Uuid::new_v4(),
        kind: EventKind::FileRestored,
        severity: AlertSeverity::Medium,
        summary: format!(
            "Rolled back `{}` from Btrfs snapshot `{}`",
            res.restored_path, res.snapshot_id
        ),
        target: res.restored_path.clone(),
        rule_name: Some("btrfs_rollback".to_owned()),
        occurred_at: Timestamp::now(),
        process: None,
    };
    let _ = state.store.insert_event(&event);
    Ok(Json(res))
}

async fn get_quarantine(
    State(state): State<ServiceState>,
) -> Result<Json<Vec<QuarantineEntry>>, ServiceError> {
    let entries = state
        .store
        .list_quarantine()
        .map_err(|e| ServiceError::Internal(e.to_string()))?;
    Ok(Json(entries))
}

async fn post_restore(
    State(state): State<ServiceState>,
    creds: Option<Extension<ConnectInfo<PeerCreds>>>,
    AxumPath(id): AxumPath<Uuid>,
    Json(payload): Json<RestoreRequest>,
) -> Result<Json<QuarantineEntry>, ServiceError> {
    state
        .authorize(PolkitAction::ManageQuarantine, creds)
        .await?;
    let existing = state
        .store
        .get_quarantine(id)
        .map_err(|e| ServiceError::Internal(e.to_string()))?
        .ok_or_else(|| ServiceError::NotFound(format!("quarantine entry `{id}` not found")))?;

    // Add SHA-256 allowlist rule BEFORE restoring so the download watcher won't re-quarantine it.
    if payload.allowlist_hash {
        state.authorize(PolkitAction::ManagePolicy, creds).await?;
        let allow_rule = PolicyRule {
            id: Uuid::new_v4(),
            kind: RuleKind::Sha256,
            value: existing.sha256.clone(),
            action: RuleAction::Allow,
            reason: Some(format!("Restored from quarantine ({id})")),
            created_at: Timestamp::now(),
        };
        state
            .store
            .insert_rule(&allow_rule)
            .map_err(|e| ServiceError::Internal(e.to_string()))?;
        state.reload_rules().await?;
    }

    let store = state.store.clone();
    let restored = tokio::task::spawn_blocking(move || restore_entry(id, &store))
        .await
        .map_err(|e| ServiceError::Internal(e.to_string()))?
        .map_err(|err| match err {
            QuarantineError::NotFound(missing) => {
                ServiceError::NotFound(format!("quarantine entry `{missing}` not found"))
            }
            other => ServiceError::Internal(other.to_string()),
        })?;

    Ok(Json(restored))
}

async fn delete_quarantine(
    State(state): State<ServiceState>,
    creds: Option<Extension<ConnectInfo<PeerCreds>>>,
    AxumPath(id): AxumPath<Uuid>,
) -> Result<StatusCode, ServiceError> {
    state
        .authorize(PolkitAction::ManageQuarantine, creds)
        .await?;
    let store = state.store.clone();
    tokio::task::spawn_blocking(move || delete_entry(id, &store))
        .await
        .map_err(|e| ServiceError::Internal(e.to_string()))?
        .map_err(|err| match err {
            QuarantineError::NotFound(missing) => {
                ServiceError::NotFound(format!("quarantine entry `{missing}` not found"))
            }
            other => ServiceError::Internal(other.to_string()),
        })?;

    Ok(StatusCode::NO_CONTENT)
}

async fn post_scan(
    State(state): State<ServiceState>,
    creds: Option<Extension<ConnectInfo<PeerCreds>>>,
    Json(req): Json<ScanRequest>,
) -> Result<Json<ScanReport>, ServiceError> {
    if req.quarantine_if_malicious {
        state
            .authorize(PolkitAction::ManageQuarantine, creds)
            .await?;
    }
    let path = PathBuf::from(&req.path);
    if !path.is_file() {
        return Err(ServiceError::BadRequest(format!(
            "path `{}` is not a readable regular file",
            req.path
        )));
    }

    let snapshot = state.threats.read().await.clone();
    let yara = Arc::clone(&state.yara_rules);
    let mut report =
        tokio::task::spawn_blocking(move || scan_file_with_yara(&path, &snapshot, &yara))
            .await
            .map_err(|e| ServiceError::Internal(e.to_string()))?
            .map_err(|e| ServiceError::Internal(format!("scan failed: {e}")))?;

    if report.verdict == ScanVerdict::Malicious && req.quarantine_if_malicious {
        let q_dir = state.quarantine_dir.clone();
        let store = state.store.clone();
        let report_clone = report.clone();
        let entry =
            tokio::task::spawn_blocking(move || quarantine_file(&q_dir, &report_clone, &store))
                .await
                .map_err(|e| ServiceError::Internal(e.to_string()))?
                .map_err(|e| ServiceError::Internal(e.to_string()))?;
        report.quarantined_id = Some(entry.id);
    }

    Ok(Json(report))
}

async fn get_rules(
    State(state): State<ServiceState>,
) -> Result<Json<Vec<PolicyRule>>, ServiceError> {
    let rules = state
        .store
        .list_rules()
        .map_err(|e| ServiceError::Internal(e.to_string()))?;
    Ok(Json(rules))
}

async fn post_rule(
    State(state): State<ServiceState>,
    creds: Option<Extension<ConnectInfo<PeerCreds>>>,
    Json(req): Json<CreateRuleRequest>,
) -> Result<(StatusCode, Json<PolicyRule>), ServiceError> {
    state.authorize(PolkitAction::ManagePolicy, creds).await?;
    let normalized = validate_rule_value(req.kind, &req.value)?;
    let rule = PolicyRule {
        id: Uuid::new_v4(),
        kind: req.kind,
        value: normalized,
        action: req.action,
        reason: req.reason,
        created_at: Timestamp::now(),
    };
    state
        .store
        .insert_rule(&rule)
        .map_err(|e| ServiceError::Internal(e.to_string()))?;
    state.reload_rules().await?;
    Ok((StatusCode::CREATED, Json(rule)))
}

async fn delete_rule(
    State(state): State<ServiceState>,
    creds: Option<Extension<ConnectInfo<PeerCreds>>>,
    AxumPath(id): AxumPath<Uuid>,
) -> Result<StatusCode, ServiceError> {
    state.authorize(PolkitAction::ManagePolicy, creds).await?;
    let removed = state
        .store
        .delete_rule(id)
        .map_err(|e| ServiceError::Internal(e.to_string()))?;
    if !removed {
        return Err(ServiceError::NotFound(format!("rule `{id}` not found")));
    }
    state.reload_rules().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn post_feeds_update(
    State(state): State<ServiceState>,
    creds: Option<Extension<ConnectInfo<PeerCreds>>>,
) -> Result<Json<FeedStats>, ServiceError> {
    state.authorize(PolkitAction::UpdateFeeds, creds).await?;
    let feed_stats = {
        let mut guard = state.threats.write().await;
        guard.load_baseline();
        if state.online_feeds_enabled {
            guard.refresh_online_feeds().await
        } else {
            guard.stats()
        }
    };
    state.sync_nftables().await;
    state.policy_generation.fetch_add(1, Ordering::Relaxed);

    let event = SecurityEvent {
        id: Uuid::new_v4(),
        kind: EventKind::FeedUpdated,
        severity: AlertSeverity::Low,
        summary: format!(
            "Threat feeds updated ({} IPs, {} FQDNs, {} hashes)",
            feed_stats.blocked_ips, feed_stats.blocked_fqdns, feed_stats.blocked_hashes
        ),
        target: "threat_feeds".to_owned(),
        rule_name: None,
        occurred_at: Timestamp::now(),
        process: None,
    };
    let _ = state.store.insert_event(&event);
    Ok(Json(feed_stats))
}

async fn post_feed_bundle(
    State(state): State<ServiceState>,
    creds: Option<Extension<ConnectInfo<PeerCreds>>>,
    Json(req): Json<SignedFeedBundleRequest>,
) -> Result<Json<FeedStats>, ServiceError> {
    state.authorize(PolkitAction::UpdateFeeds, creds).await?;
    let Some(feed_store) = &state.feed_store else {
        return Err(ServiceError::BadRequest(
            "signed threat feed verification key is not configured (--feed-public-key)".to_owned(),
        ));
    };

    let (meta, feed_stats) = {
        let mut guard = state.threats.write().await;
        let custom_rules = state
            .store
            .list_rules()
            .map_err(|e| ServiceError::Internal(e.to_string()))?;
        let meta = feed_store
            .apply_signed_bundle(
                req.payload.as_bytes(),
                &req.signature,
                &mut guard,
                &custom_rules,
                &state.store,
            )
            .map_err(|e| ServiceError::BadRequest(e.to_string()))?;
        (meta, guard.stats())
    };
    state.policy_generation.fetch_add(1, Ordering::Relaxed);
    state.sync_nftables().await;
    state.policy_generation.fetch_add(1, Ordering::Relaxed);

    let event = SecurityEvent {
        id: Uuid::new_v4(),
        kind: EventKind::FeedUpdated,
        severity: AlertSeverity::Low,
        summary: format!(
            "Applied signed feed v{} from `{}` ({} IPs, {} FQDNs, {} hashes)",
            meta.active_version,
            meta.source,
            feed_stats.blocked_ips,
            feed_stats.blocked_fqdns,
            feed_stats.blocked_hashes
        ),
        target: "threat_feeds".to_owned(),
        rule_name: Some(meta.source),
        occurred_at: Timestamp::now(),
        process: None,
    };
    let _ = state.store.insert_event(&event);
    Ok(Json(feed_stats))
}

fn validate_rule_value(kind: RuleKind, raw: &str) -> Result<String, ServiceError> {
    match kind {
        RuleKind::Ip => parse_ip_or_cidr(raw)
            .map(|net| net.to_string())
            .ok_or_else(|| ServiceError::BadRequest(format!("invalid IP or CIDR: `{raw}`"))),
        RuleKind::Fqdn => {
            let domain = normalize_fqdn(raw);
            if domain.is_empty() || domain.contains('/') || domain.contains(' ') {
                return Err(ServiceError::BadRequest(format!("invalid FQDN: `{raw}`")));
            }
            Ok(domain)
        }
        RuleKind::Url => {
            if extract_url_host(raw).is_none() {
                return Err(ServiceError::BadRequest(format!("invalid URL: `{raw}`")));
            }
            Ok(raw.trim().to_owned())
        }
        RuleKind::Sha256 => {
            let digest = raw.trim().to_ascii_lowercase();
            if digest.len() != 64 || !digest.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(ServiceError::BadRequest(format!(
                    "invalid SHA-256 digest: `{raw}`"
                )));
            }
            Ok(digest)
        }
    }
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

/// Starts `eep-service` with all configured local protection engines and IPC listener.
///
/// # Errors
///
/// Returns an error if initialization or binding the control socket fails.
pub async fn run(config: ServiceConfig) -> Result<(), Box<dyn std::error::Error>> {
    let state = ServiceState::from_config(&config)?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    // 1. Optional online feed refresh on startup.
    if config.enable_online_feeds {
        let _ = state.threats.write().await.refresh_online_feeds().await;
    }

    // 2. Apply nftables IP/CIDR ruleset if enabled.
    if config.enable_nftables {
        state.sync_nftables().await;
    }

    // 3. Start local DNS FQDN filter if enabled.
    let mut bg_tasks = Vec::new();
    if config.enable_dns_filter {
        let dns_state = state.clone();
        let listen = config.dns_listen;
        let upstream = config.upstream_dns;
        let rx = shutdown_rx.clone();
        if config.manage_resolved
            && let Err(err) = dns::configure_systemd_resolved(listen).await
        {
            warn!(error = %err, "failed to configure systemd-resolved drop-in");
        }
        state.inner.write().await.engine_health.dns_filter_active = true;
        bg_tasks.push(tokio::spawn(async move {
            if let Err(err) =
                dns::run_dns_filter(listen, upstream, dns_state.threats, dns_state.store, rx).await
            {
                warn!(error = %err, "DNS filter stopped with error");
            }
        }));
    }

    // 4. Start on-download file watcher if enabled.
    if config.enable_watcher {
        let dirs = if config.watch_dirs.is_empty() {
            discover_download_dirs()
        } else {
            config.watch_dirs.clone()
        };
        let watched_labels: Vec<String> = dirs.iter().map(|p| p.display().to_string()).collect();
        {
            let mut guard = state.inner.write().await;
            guard.engine_health.download_watcher_active = !dirs.is_empty();
            guard.engine_health.watched_dirs = watched_labels;
        }
        if !dirs.is_empty() {
            let q_dir = state.quarantine_dir.clone();
            let threats = Arc::clone(&state.threats);
            let yara = Arc::clone(&state.yara_rules);
            let store = state.store.clone();
            let rx = shutdown_rx.clone();
            bg_tasks.push(tokio::spawn(async move {
                if let Err(err) = run_download_watcher(dirs, q_dir, threats, yara, store, rx).await
                {
                    warn!(error = %err, "download watcher stopped with error");
                }
            }));
        }
    }

    // 4b-d. Start runtime behavioral detection engines if enabled.
    let fanotify_handle = start_fanotify_guard(&config, &state);
    let proc_monitor_handle = start_process_monitor(&config, &state).await;
    start_ransomware_guard(&config, &state, &shutdown_rx, &mut bg_tasks).await;
    start_persistence_auditor(&config, &state, &shutdown_rx, &mut bg_tasks).await;

    // 5. Optional upstream API heartbeat loop (omitted in local-only mode).
    start_upstream_sync_loop(&config, &state, &mut bg_tasks);

    // 6. Serve control API over Unix domain socket (default) or optional TCP loopback.
    let app = build_router(state.clone());
    if let Some(listen_addr) = config.listen {
        let listener = tokio::net::TcpListener::bind(listen_addr).await?;
        info!(listen = %listen_addr, "eep-service listening on TCP");
        axum::serve(listener, app)
            .with_graceful_shutdown(shutdown_signal())
            .await?;
    } else {
        serve_unix_socket(&config.socket, config.socket_mode, app).await?;
    }

    // 7. Graceful teardown of background engines and OS hooks.
    if let Some(handle) = fanotify_handle {
        handle.shutdown();
    }
    if let Some(handle) = proc_monitor_handle {
        handle.shutdown();
    }
    let _ = shutdown_tx.send(true);
    for handle in bg_tasks {
        let _ = handle.await;
    }
    if config.enable_nftables
        && let Err(err) = nftables::teardown().await
    {
        warn!(error = %err, "failed to tear down nftables table inet eep");
    }
    if config.enable_dns_filter && config.manage_resolved {
        dns::teardown_systemd_resolved().await;
    }
    if config.listen.is_none() && config.socket.exists() {
        let _ = std::fs::remove_file(&config.socket);
    }

    Ok(())
}

fn start_fanotify_guard(
    config: &ServiceConfig,
    state: &ServiceState,
) -> Option<scanner::fanotify::FanotifyHandle> {
    if !config.enable_fanotify {
        return None;
    }
    let watch_dirs = if config.watch_dirs.is_empty() {
        discover_download_dirs()
    } else {
        config.watch_dirs.clone()
    };
    if watch_dirs.is_empty() {
        warn!("fanotify requested but no watch directories were found");
        return None;
    }
    let policy = scanner::fanotify::FanotifyPolicy {
        fail_closed: config.fanotify_fail_closed,
        timeout: Duration::from_millis(config.fanotify_timeout_ms.max(50)),
        ..scanner::fanotify::FanotifyPolicy::default()
    };
    match scanner::fanotify::start_fanotify_monitor(
        watch_dirs,
        policy,
        Arc::clone(&state.threats),
        Arc::clone(&state.yara_rules),
        state.store.clone(),
        Arc::clone(&state.policy_generation),
        &state.fanotify_active,
        tokio::runtime::Handle::current(),
    ) {
        Ok(handle) => Some(handle),
        Err(err) => {
            warn!(error = %err, "fanotify unavailable; falling back gracefully to inotify");
            None
        }
    }
}

async fn start_process_monitor(
    config: &ServiceConfig,
    state: &ServiceState,
) -> Option<detection::process::ProcessMonitorHandle> {
    if !config.enable_process_monitor {
        return None;
    }
    match detection::process::spawn_process_monitor(
        state.store.clone(),
        Arc::clone(&state.process_cache),
    )
    .await
    {
        Ok(handle) => {
            let mut guard = state.inner.write().await;
            guard.engine_health.process_monitor_active = true;
            Some(handle)
        }
        Err(err) => {
            warn!(error = %err, "failed to start process lineage monitor");
            None
        }
    }
}

fn start_upstream_sync_loop(
    config: &ServiceConfig,
    state: &ServiceState,
    bg_tasks: &mut Vec<tokio::task::JoinHandle<()>>,
) {
    if state.api_client.is_some() {
        let sync_state = state.clone();
        let interval = Duration::from_secs(config.sync_interval_secs.max(5));
        bg_tasks.push(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            loop {
                ticker.tick().await;
                let _ = sync_state.sync_once().await;
            }
        }));
    } else {
        info!("running in local-only mode (no upstream API configured)");
    }
}

async fn start_persistence_auditor(
    config: &ServiceConfig,
    state: &ServiceState,
    shutdown_rx: &tokio::sync::watch::Receiver<bool>,
    bg_tasks: &mut Vec<tokio::task::JoinHandle<()>>,
) {
    if !config.enable_persistence_auditor {
        return;
    }
    let interval_secs = config.persistence_interval_secs.max(1);
    {
        let mut inner = state.inner.write().await;
        inner.engine_health.persistence_auditor_active = true;
    }
    let store = state.store.clone();
    let rx = shutdown_rx.clone();
    bg_tasks.push(tokio::spawn(async move {
        detection::persistence::run_persistence_auditor(
            store,
            std::time::Duration::from_secs(interval_secs),
            rx,
        )
        .await;
    }));
}

async fn start_ransomware_guard(
    config: &ServiceConfig,
    state: &ServiceState,
    shutdown_rx: &tokio::sync::watch::Receiver<bool>,
    bg_tasks: &mut Vec<tokio::task::JoinHandle<()>>,
) {
    if !config.enable_ransomware_guard {
        return;
    }
    let dirs = if config.canary_dirs.is_empty() {
        detection::ransomware::discover_canary_dirs()
    } else {
        config.canary_dirs.clone()
    };
    let canaries = detection::ransomware::CanarySet::deploy(&dirs);
    if canaries.watched_dirs().is_empty() {
        warn!("no writable canary directories found; ransomware guard inactive");
        return;
    }
    {
        let mut guard = state.inner.write().await;
        guard.engine_health.ransomware_guard_active = true;
    }
    let guard_state = state.clone();
    let rx = shutdown_rx.clone();
    bg_tasks.push(tokio::spawn(async move {
        if let Err(err) =
            detection::ransomware::run_ransomware_guard(canaries, guard_state, rx).await
        {
            warn!(error = %err, "ransomware guard stopped with error");
        }
    }));
}

fn parse_octal_mode(raw: &str) -> Result<u32, String> {
    let trimmed = raw.trim().trim_start_matches("0o");
    u32::from_str_radix(trimmed, 8).map_err(|e| format!("invalid octal socket mode `{raw}`: {e}"))
}

#[cfg(unix)]
async fn serve_unix_socket(
    socket_path: &Path,
    socket_mode: u32,
    app: Router,
) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    if let Some(parent) = socket_path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    if socket_path.exists() {
        let _ = tokio::fs::remove_file(socket_path).await;
    }

    let listener = tokio::net::UnixListener::bind(socket_path)?;
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(socket_mode))?;
    info!(
        socket = %socket_path.display(),
        mode = format_args!("{socket_mode:04o}"),
        "eep-service listening on Unix socket"
    );

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<PeerCreds>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
}

#[cfg(not(unix))]
async fn serve_unix_socket(
    _socket_path: &Path,
    _socket_mode: u32,
    _app: Router,
) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "Unix domain sockets are only supported on Unix platforms; pass --listen",
    ))
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::Request;
    use tempfile::tempdir;
    use tower::ServiceExt;

    use super::*;
    use crate::scanner::engine::EICAR_SIGNATURE;

    fn test_config(data_dir: PathBuf) -> ServiceConfig {
        ServiceConfig {
            socket: data_dir.join("eep.sock"),
            socket_mode: 0o666,
            enforce_polkit: false,
            listen: None,
            data_dir,
            watch_dirs: Vec::new(),
            enable_nftables: false,
            block_dns_bypass: false,
            enable_dns_filter: false,
            manage_resolved: false,
            dns_listen: DEFAULT_DNS_LISTEN_ADDR.parse().expect("valid dns addr"),
            upstream_dns: "1.1.1.1:53".parse().expect("valid upstream"),
            enable_watcher: false,
            enable_fanotify: false,
            fanotify_fail_closed: false,
            fanotify_timeout_ms: 2000,
            enable_process_monitor: false,
            enable_ransomware_guard: false,
            enable_persistence_auditor: false,
            persistence_interval_secs: 60,
            canary_dirs: Vec::new(),
            snapshot_source: PathBuf::from("/tmp"),
            max_snapshots: 24,
            enable_online_feeds: false,
            feed_public_key: None,
            api_url: None,
            sync_interval_secs: 30,
            hostname: Some("fedora-test".to_owned()),
        }
    }

    #[tokio::test]
    async fn local_rules_scan_and_quarantine_endpoints_work_end_to_end() {
        let dir = tempdir().expect("tempdir");
        let config = test_config(dir.path().to_path_buf());
        let state = ServiceState::in_memory(&config, dir.path().join("quarantine"))
            .expect("in-memory state");
        let app = build_router(state);

        // 1. Add a custom blocked FQDN rule.
        let create_rule = CreateRuleRequest {
            kind: RuleKind::Fqdn,
            value: "evil.example.invalid".to_owned(),
            action: RuleAction::Block,
            reason: Some("unit test".to_owned()),
        };
        let rule_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/rules")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_string(&create_rule).expect("json"),
                    ))
                    .expect("req"),
            )
            .await
            .expect("router");
        assert_eq!(rule_res.status(), StatusCode::CREATED);

        // 2. Scan and quarantine an EICAR file.
        let sample = dir.path().join("eicar.com");
        std::fs::write(&sample, EICAR_SIGNATURE).expect("write eicar");

        let scan_req = ScanRequest {
            path: sample.display().to_string(),
            quarantine_if_malicious: true,
        };
        let scan_response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/scan")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_string(&scan_req).expect("json")))
                    .expect("req"),
            )
            .await
            .expect("router");
        assert_eq!(scan_response.status(), StatusCode::OK);

        let body = axum::body::to_bytes(scan_response.into_body(), 64 * 1024)
            .await
            .expect("bytes");
        let report: ScanReport = serde_json::from_slice(&body).expect("report");
        assert_eq!(report.verdict, ScanVerdict::Malicious);
        let q_id = report.quarantined_id.expect("quarantined");
        assert!(!sample.exists());

        // 3. Restore from quarantine with hash allowlisting.
        let restore_res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/quarantine/{q_id}/restore"))
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"allowlist_hash":true}"#))
                    .expect("req"),
            )
            .await
            .expect("router");
        assert_eq!(restore_res.status(), StatusCode::OK);
        assert!(sample.exists());
    }

    #[tokio::test]
    async fn dns_bypass_endpoint_rejects_enable_when_nftables_disabled() {
        let dir = tempdir().expect("tempdir");
        let config = test_config(dir.path().to_path_buf());
        let state = ServiceState::in_memory(&config, dir.path().join("quarantine"))
            .expect("in-memory state");
        let app = build_router(state);

        let enable_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/network/dns-bypass")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"enabled":true}"#))
                    .expect("req"),
            )
            .await
            .expect("router");
        assert_eq!(enable_res.status(), StatusCode::BAD_REQUEST);

        let disable_res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/network/dns-bypass")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"enabled":false}"#))
                    .expect("req"),
            )
            .await
            .expect("router");
        assert_eq!(disable_res.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn polkit_enforcement_allows_reads_and_gates_mutations() {
        let dir = tempdir().expect("tempdir");
        let mut config = test_config(dir.path().to_path_buf());
        config.enforce_polkit = true;
        let state = ServiceState::in_memory(&config, dir.path().join("quarantine"))
            .expect("in-memory state");
        let app = build_router(state);

        let non_root = ConnectInfo(PeerCreds {
            uid: 1000,
            gid: 1000,
            pid: None,
        });
        let root = ConnectInfo(PeerCreds {
            uid: 0,
            gid: 0,
            pid: Some(1),
        });

        // Unprivileged reads succeed.
        let status_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/v1/status")
                    .extension(non_root)
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("router");
        assert_eq!(status_res.status(), StatusCode::OK);

        let events_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/v1/events")
                    .extension(non_root)
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("router");
        assert_eq!(events_res.status(), StatusCode::OK);

        // Unprivileged mutations are rejected with 403 Forbidden (RFC 9457).
        for (uri, body) in [
            ("/api/v1/isolation", r#"{"isolated":true}"#),
            ("/api/v1/network/dns-bypass", r#"{"enabled":false}"#),
            (
                "/api/v1/rules",
                r#"{"kind":"fqdn","value":"blocked.example","action":"block","reason":null}"#,
            ),
            ("/api/v1/feeds/update", ""),
        ] {
            let res = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(uri)
                        .header("content-type", "application/json")
                        .extension(non_root)
                        .body(Body::from(body))
                        .expect("req"),
                )
                .await
                .expect("router");
            assert_eq!(
                res.status(),
                StatusCode::FORBIDDEN,
                "expected 403 for {uri}"
            );
        }

        // Root caller succeeds on mutating endpoints.
        let root_res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/rules")
                    .header("content-type", "application/json")
                    .extension(root)
                    .body(Body::from(
                        r#"{"kind":"fqdn","value":"blocked.example","action":"block","reason":"root"}"#,
                    ))
                    .expect("req"),
            )
            .await
            .expect("router");
        assert_eq!(root_res.status(), StatusCode::CREATED);
    }

    #[tokio::test]
    async fn signed_feed_bundle_endpoint_verifies_and_rejects_tampering() {
        use ed25519_dalek::{Signer as _, SigningKey};

        use crate::feed_store::FeedBundle;

        let dir = tempdir().expect("tempdir");
        let signing_key = SigningKey::from_bytes(&[11u8; 32]);
        let mut config = test_config(dir.path().to_path_buf());
        config.feed_public_key = Some(hex::encode(signing_key.verifying_key().to_bytes()));

        let state = ServiceState::in_memory(&config, dir.path().join("quarantine"))
            .expect("in-memory state");
        let app = build_router(state);

        let bundle = FeedBundle {
            version: 1,
            published_at: Timestamp::now(),
            source: "router_test_feed".to_owned(),
            blocked_ips: vec!["192.0.2.77/32".to_owned()],
            blocked_fqdns: vec!["signed-c2.eep.example".to_owned()],
            blocked_urls: Vec::new(),
            blocked_hashes: Vec::new(),
        };
        let payload = serde_json::to_string(&bundle).expect("serialize bundle");
        let sig = signing_key.sign(payload.as_bytes());
        let valid_req = SignedFeedBundleRequest {
            payload: payload.clone(),
            signature: hex::encode(sig.to_bytes()),
        };

        let ok_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/feeds/bundle")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_string(&valid_req).expect("json")))
                    .expect("req"),
            )
            .await
            .expect("router");
        assert_eq!(ok_res.status(), StatusCode::OK);

        let tampered_req = SignedFeedBundleRequest {
            payload: format!("{payload} "),
            signature: valid_req.signature,
        };
        let bad_res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/feeds/bundle")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_string(&tampered_req).expect("json"),
                    ))
                    .expect("req"),
            )
            .await
            .expect("router");
        assert_eq!(bad_res.status(), StatusCode::BAD_REQUEST);
    }
}
