//! Desktop GUI (`eep-gui`) built with Iced (Elm architecture).
//!
//! Communicates asynchronously with the local `eep-service` daemon over its Unix domain socket
//! (`/run/eep/eep.sock`) so IPC I/O never blocks the UI thread.

pub mod notifications;
pub mod tray;

use std::sync::Arc;
use std::time::{Duration, Instant};

use eep_client::LocalServiceClient;
use eep_core::{
    CreateRuleRequest, DEFAULT_LOCAL_SOCKET_PATH, PolicyRule, ProtectionStatus, QuarantineEntry,
    RuleAction, RuleKind, SecurityEvent, ServiceStatus,
};
use iced::widget::{button, column, container, row, scrollable, text, text_input};
use iced::{Element, Length, Task};
use tokio::sync::RwLock;
use tracing::{info, warn};
use uuid::Uuid;

use crate::notifications::{
    EventTracker, NotificationRateLimiter, map_event_to_notification, send_dbus_notification,
};
use crate::tray::TrayPosture;

/// Active view tab inside `eep-gui`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    /// Protection status, engine health, and feed counts.
    Overview,
    /// Recent blocked network requests and file detections.
    Events,
    /// Quarantined files with restore/delete controls.
    Quarantine,
    /// Custom IP/FQDN/URL allow and block rules.
    Rules,
}

/// Snapshot bundled from a full refresh against `eep-service`.
#[derive(Debug, Clone)]
pub struct DashboardSnapshot {
    /// Current local service status.
    pub status: ServiceStatus,
    /// Recent security events.
    pub events: Vec<SecurityEvent>,
    /// Current quarantine entries.
    pub quarantine: Vec<QuarantineEntry>,
    /// Custom policy rules.
    pub rules: Vec<PolicyRule>,
}

/// Messages driving the Elm-architecture update loop.
#[derive(Debug, Clone)]
pub enum Message {
    /// Switch active navigation tab.
    SelectTab(Tab),
    /// Refresh all dashboard data from `eep-service`.
    Refresh,
    /// Trigger threat feed refresh on `eep-service`.
    UpdateFeeds,
    /// Toggle host network isolation on `eep-service`.
    ToggleIsolation,
    /// Toggle `nftables` DNS bypass protection on `eep-service`.
    ToggleDnsBypass,
    /// Restore a quarantined file (allowlisting its SHA-256).
    RestoreQuarantine(Uuid),
    /// Permanently delete a quarantined file.
    DeleteQuarantine(Uuid),
    /// Update the new rule text input value.
    RuleInputChanged(String),
    /// Select indicator kind for the new rule form.
    SelectRuleKind(RuleKind),
    /// Submit a new block rule.
    AddBlockRule,
    /// Submit a new allow rule.
    AddAllowRule,
    /// Remove an existing custom rule.
    DeleteRule(Uuid),
    /// Result of an asynchronous dashboard refresh.
    SnapshotLoaded(Result<Box<DashboardSnapshot>, String>),
}

/// Application state for the desktop GUI.
#[derive(Debug, Clone)]
pub struct AppModel {
    socket_path: String,
    active_tab: Tab,
    status: Option<ServiceStatus>,
    events: Vec<SecurityEvent>,
    quarantine: Vec<QuarantineEntry>,
    rules: Vec<PolicyRule>,
    new_rule_kind: RuleKind,
    new_rule_value: String,
    last_error: Option<String>,
    loading: bool,
}

impl AppModel {
    /// Creates a new GUI model targeting the configured local service socket or URL.
    #[must_use]
    pub fn new(socket_path: impl Into<String>) -> Self {
        Self {
            socket_path: socket_path.into(),
            active_tab: Tab::Overview,
            status: None,
            events: Vec::new(),
            quarantine: Vec::new(),
            rules: Vec::new(),
            new_rule_kind: RuleKind::Fqdn,
            new_rule_value: String::new(),
            last_error: None,
            loading: false,
        }
    }

    /// Returns the currently selected tab.
    #[must_use]
    pub const fn active_tab(&self) -> Tab {
        self.active_tab
    }

    /// Returns the most recently fetched [`ServiceStatus`], if available.
    #[must_use]
    pub fn status(&self) -> Option<&ServiceStatus> {
        self.status.as_ref()
    }

    /// Returns the most recent error message, if any.
    #[must_use]
    pub fn last_error(&self) -> Option<&str> {
        self.last_error.as_deref()
    }

    /// Handles a [`Message`] and returns an optional asynchronous [`Task`].
    pub fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::SelectTab(tab) => {
                self.active_tab = tab;
                Task::none()
            }
            Message::Refresh => self.start_refresh(|_| async { Ok(()) }),
            Message::UpdateFeeds => self.start_refresh(|client| async move {
                let _ = client.update_feeds().await.map_err(|e| e.to_string())?;
                Ok(())
            }),
            Message::ToggleIsolation => {
                let target_isolated = self
                    .status
                    .as_ref()
                    .is_none_or(|s| s.protection_status != ProtectionStatus::Isolated);
                self.start_refresh(move |client| async move {
                    let _ = client
                        .set_isolation(target_isolated)
                        .await
                        .map_err(|e| e.to_string())?;
                    Ok(())
                })
            }
            Message::ToggleDnsBypass => {
                let target_enabled = self
                    .status
                    .as_ref()
                    .is_none_or(|s| !s.engine_health.dns_bypass_protection_active);
                self.start_refresh(move |client| async move {
                    let _ = client
                        .set_dns_bypass_protection(target_enabled)
                        .await
                        .map_err(|e| e.to_string())?;
                    Ok(())
                })
            }
            Message::RestoreQuarantine(id) => self.start_refresh(move |client| async move {
                let _ = client
                    .restore_quarantine(id, true)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(())
            }),
            Message::DeleteQuarantine(id) => self.start_refresh(move |client| async move {
                client
                    .delete_quarantine(id)
                    .await
                    .map_err(|e| e.to_string())
            }),
            Message::RuleInputChanged(val) => {
                self.new_rule_value = val;
                Task::none()
            }
            Message::SelectRuleKind(kind) => {
                self.new_rule_kind = kind;
                Task::none()
            }
            Message::AddBlockRule => self.submit_rule(RuleAction::Block),
            Message::AddAllowRule => self.submit_rule(RuleAction::Allow),
            Message::DeleteRule(id) => self.start_refresh(move |client| async move {
                client.delete_rule(id).await.map_err(|e| e.to_string())
            }),
            Message::SnapshotLoaded(result) => {
                self.loading = false;
                match result {
                    Ok(snapshot) => {
                        self.status = Some(snapshot.status);
                        self.events = snapshot.events;
                        self.quarantine = snapshot.quarantine;
                        self.rules = snapshot.rules;
                        self.last_error = None;
                    }
                    Err(err) => {
                        self.last_error = Some(err);
                    }
                }
                Task::none()
            }
        }
    }

    fn start_refresh<F, Fut>(&mut self, action: F) -> Task<Message>
    where
        F: FnOnce(LocalServiceClient) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<(), String>> + Send + 'static,
    {
        self.loading = true;
        self.last_error = None;
        let target = self.socket_path.clone();
        Task::perform(
            async move {
                let client = LocalServiceClient::new(&target).map_err(|e| e.to_string())?;
                action(client).await?;
                fetch_snapshot(target).await.map(Box::new)
            },
            Message::SnapshotLoaded,
        )
    }

    fn submit_rule(&mut self, action: RuleAction) -> Task<Message> {
        let value = self.new_rule_value.trim().to_owned();
        if value.is_empty() {
            self.last_error = Some("Enter an IP, FQDN, or URL before adding a rule.".to_owned());
            return Task::none();
        }
        let kind = self.new_rule_kind;
        self.new_rule_value.clear();
        self.start_refresh(move |client| async move {
            let _ = client
                .add_rule(&CreateRuleRequest {
                    kind,
                    value,
                    action,
                    reason: Some("Added from eep-gui".to_owned()),
                })
                .await
                .map_err(|e| e.to_string())?;
            Ok(())
        })
    }

    /// Renders the desktop UI tree.
    #[must_use]
    pub fn view(&self) -> Element<'_, Message> {
        let header = text("OpenHATOS EEP — Fedora Endpoint Protection").size(24);
        let socket_line = text(format!("Service IPC: {}", self.socket_path)).size(13);

        let tabs = row![
            button("Overview").on_press(Message::SelectTab(Tab::Overview)),
            button(text(format!("Events ({})", self.events.len())))
                .on_press(Message::SelectTab(Tab::Events)),
            button(text(format!("Quarantine ({})", self.quarantine.len())))
                .on_press(Message::SelectTab(Tab::Quarantine)),
            button(text(format!("Rules ({})", self.rules.len())))
                .on_press(Message::SelectTab(Tab::Rules)),
            button("Refresh").on_press(Message::Refresh),
        ]
        .spacing(10);

        let body: Element<'_, Message> = match self.active_tab {
            Tab::Overview => self.view_overview(),
            Tab::Events => self.view_events(),
            Tab::Quarantine => self.view_quarantine(),
            Tab::Rules => self.view_rules(),
        };

        let mut content = column![header, socket_line, tabs, body].spacing(16);
        if let Some(err) = self.last_error.as_deref() {
            content = content.push(text(format!("Error: {err}")));
        }

        container(content)
            .padding(24)
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
    }

    fn view_overview(&self) -> Element<'_, Message> {
        let Some(status) = &self.status else {
            let msg = if self.loading {
                "Contacting local eep-service..."
            } else {
                "No status loaded yet. Click Refresh to query eep-service."
            };
            return column![text(msg)].into();
        };

        let isolate_label = if status.protection_status == ProtectionStatus::Isolated {
            "Disable Isolation"
        } else {
            "Isolate Host"
        };
        let dns_bypass_label = if status.engine_health.dns_bypass_protection_active {
            "Disable DNS Bypass Protection"
        } else {
            "Enable DNS Bypass Protection"
        };

        column![
            text(format!("Hostname: {}", status.hostname)),
            text(format!("Protection Status: {:?}", status.protection_status)),
            text(format!(
                "nftables IP Blocker: {}",
                if status.engine_health.nftables_active {
                    "Active"
                } else {
                    "Inactive"
                }
            )),
            text(format!(
                "Local DNS FQDN Filter: {}",
                if status.engine_health.dns_filter_active {
                    "Active"
                } else {
                    "Inactive"
                }
            )),
            text(format!(
                "DNS Bypass Protection: {}",
                if status.engine_health.dns_bypass_protection_active {
                    "Active"
                } else {
                    "Inactive"
                }
            )),
            text(format!(
                "Download Scanner: {}",
                if status.engine_health.download_watcher_active {
                    "Active"
                } else {
                    "Inactive"
                }
            )),
            text(format!(
                "Threat Feeds: {} IPs | {} FQDNs | {} SHA-256 hashes",
                status.feed_stats.blocked_ips,
                status.feed_stats.blocked_fqdns,
                status.feed_stats.blocked_hashes,
            )),
            text(format!("Quarantined Files: {}", status.quarantined_count)),
            row![
                button("Update Feeds").on_press(Message::UpdateFeeds),
                button(isolate_label).on_press(Message::ToggleIsolation),
                button(dns_bypass_label).on_press(Message::ToggleDnsBypass),
            ]
            .spacing(12),
        ]
        .spacing(8)
        .into()
    }

    fn view_events(&self) -> Element<'_, Message> {
        if self.events.is_empty() {
            return column![text("No security events recorded yet.")].into();
        }
        let mut list = column![].spacing(6);
        for ev in &self.events {
            let label = if let Some(proc_ctx) = &ev.process {
                format!(
                    "[{}] {:?} — {} ({}) [lineage: {}]",
                    ev.occurred_at, ev.kind, ev.summary, ev.target, proc_ctx.lineage
                )
            } else {
                format!(
                    "[{}] {:?} — {} ({})",
                    ev.occurred_at, ev.kind, ev.summary, ev.target
                )
            };
            list = list.push(text(label));
        }
        scrollable(list).height(Length::Fill).into()
    }

    fn view_quarantine(&self) -> Element<'_, Message> {
        if self.quarantine.is_empty() {
            return column![text("Quarantine vault is empty.")].into();
        }
        let mut list = column![].spacing(10);
        for entry in &self.quarantine {
            let id = entry.id;
            list = list.push(
                row![
                    text(format!("{} ({})", entry.original_path, entry.rule_name))
                        .width(Length::Fill),
                    button("Restore").on_press(Message::RestoreQuarantine(id)),
                    button("Delete").on_press(Message::DeleteQuarantine(id)),
                ]
                .spacing(8),
            );
        }
        scrollable(list).height(Length::Fill).into()
    }

    fn view_rules(&self) -> Element<'_, Message> {
        let kind_selector = row![
            button("FQDN").on_press(Message::SelectRuleKind(RuleKind::Fqdn)),
            button("IP/CIDR").on_press(Message::SelectRuleKind(RuleKind::Ip)),
            button("URL").on_press(Message::SelectRuleKind(RuleKind::Url)),
            text(format!("Selected: {:?}", self.new_rule_kind)),
        ]
        .spacing(8);

        let form = row![
            text_input("Enter domain, IP/CIDR, or URL...", &self.new_rule_value)
                .on_input(Message::RuleInputChanged),
            button("Block").on_press(Message::AddBlockRule),
            button("Allow").on_press(Message::AddAllowRule),
        ]
        .spacing(8);

        let mut list = column![].spacing(6);
        for rule in &self.rules {
            let id = rule.id;
            list = list.push(
                row![
                    text(format!("{:?} {:?}: {}", rule.action, rule.kind, rule.value))
                        .width(Length::Fill),
                    button("Remove").on_press(Message::DeleteRule(id)),
                ]
                .spacing(8),
            );
        }

        column![kind_selector, form, scrollable(list).height(Length::Fill)]
            .spacing(12)
            .into()
    }
}

async fn fetch_snapshot(target: String) -> Result<DashboardSnapshot, String> {
    let client = LocalServiceClient::new(&target).map_err(|e| e.to_string())?;
    let status = client.status().await.map_err(|e| e.to_string())?;
    let events = client.list_events(50).await.map_err(|e| e.to_string())?;
    let quarantine = client.list_quarantine().await.map_err(|e| e.to_string())?;
    let rules = client.list_rules().await.map_err(|e| e.to_string())?;
    Ok(DashboardSnapshot {
        status,
        events,
        quarantine,
        rules,
    })
}

/// Runs the lightweight background desktop notifier and `StatusNotifier` tray indicator.
///
/// Polls `eep-service` over `socket_path` every 3 seconds, updates the tray posture, and
/// dispatches rate-limited `FreeDesktop` D-Bus notifications for new [`SecurityEvent`]s.
///
/// # Errors
///
/// Returns an error if the local service client cannot be constructed.
pub async fn run_notifier(socket_path: String) -> Result<(), String> {
    const EVENT_PAGE_SIZE: usize = 100;
    const MAX_PAGES_PER_TICK: usize = 50;

    let client = LocalServiceClient::new(&socket_path).map_err(|e| e.to_string())?;
    let posture = Arc::new(RwLock::new(TrayPosture::Offline));
    let mut last_posture = TrayPosture::Offline;

    #[cfg(target_os = "linux")]
    let tray_conn = match crate::tray::register_tray_indicator(Arc::clone(&posture)).await {
        Ok(conn) => {
            info!("registered StatusNotifierItem tray indicator");
            Some(conn)
        }
        Err(err) => {
            warn!(error = %err, "tray indicator registration unavailable; continuing with notifications");
            None
        }
    };

    let startup_time = std::time::SystemTime::now();
    let mut tracker = EventTracker::default();
    let mut limiter = NotificationRateLimiter::default();
    let mut event_cursor: Option<u64> = client
        .list_events_feed(None, 1)
        .await
        .ok()
        .map(|page| page.next_cursor);

    let mut ticker = tokio::time::interval(Duration::from_secs(3));
    loop {
        ticker.tick().await;

        let next_posture = match client.status().await {
            Ok(status) => TrayPosture::from_status(Some(&status)),
            Err(_) => TrayPosture::Offline,
        };
        if next_posture != last_posture {
            *posture.write().await = next_posture;
            last_posture = next_posture;
            #[cfg(target_os = "linux")]
            if let Some(ref conn) = tray_conn
                && let Err(err) = crate::tray::notify_posture_changed(conn, next_posture).await
            {
                warn!(error = %err, "failed to emit tray posture change signals");
            }
        }

        let Some(mut cursor) = event_cursor else {
            if let Ok(page) = client.list_events_feed(None, 1).await {
                if let Ok(recent) = client.list_events(100).await {
                    for ev in tracker.collect_new(&recent) {
                        if std::time::SystemTime::try_from(ev.occurred_at)
                            .is_ok_and(|t| t >= startup_time)
                            && limiter.should_notify(&ev, Instant::now())
                        {
                            let notif = map_event_to_notification(&ev);
                            if let Err(err) = send_dbus_notification(&notif).await {
                                warn!(error = %err, "failed to dispatch desktop notification");
                            }
                        }
                    }
                }
                event_cursor = Some(page.next_cursor);
            }
            continue;
        };

        for _ in 0..MAX_PAGES_PER_TICK {
            let Ok(page) = client.list_events_feed(Some(cursor), EVENT_PAGE_SIZE).await else {
                break;
            };
            let page_len = page.events.len();
            let next_cursor = page.next_cursor;
            event_cursor = Some(next_cursor);

            for ev in tracker.collect_new_chronological(&page.events) {
                if limiter.should_notify(&ev, Instant::now()) {
                    let notif = map_event_to_notification(&ev);
                    if let Err(err) = send_dbus_notification(&notif).await {
                        warn!(error = %err, "failed to dispatch desktop notification");
                    }
                }
            }

            if page_len < EVENT_PAGE_SIZE || next_cursor == cursor {
                break;
            }
            cursor = next_cursor;
        }
    }
}

/// Launches the Iced desktop application.
///
/// # Errors
///
/// Returns an [`iced::Error`] if the GUI runtime fails to initialize.
pub fn run() -> iced::Result {
    let socket_path =
        std::env::var("EEP_SOCKET_PATH").unwrap_or_else(|_| DEFAULT_LOCAL_SOCKET_PATH.to_owned());

    iced::application(
        move || {
            let mut model = AppModel::new(socket_path.clone());
            let initial_task = model.update(Message::Refresh);
            (model, initial_task)
        },
        AppModel::update,
        AppModel::view,
    )
    .title("OpenHATOS EEP")
    .run()
}

#[cfg(test)]
mod tests {
    use eep_core::{EngineHealth, FeedStats};

    use super::*;

    #[test]
    fn tab_switching_and_snapshot_updates_work_headlessly() {
        let mut model = AppModel::new(DEFAULT_LOCAL_SOCKET_PATH);
        assert_eq!(model.active_tab(), Tab::Overview);

        let _ = model.update(Message::SelectTab(Tab::Quarantine));
        assert_eq!(model.active_tab(), Tab::Quarantine);

        let _ = model.update(Message::SnapshotLoaded(Err("socket offline".to_owned())));
        assert_eq!(model.last_error(), Some("socket offline"));

        let status = ServiceStatus {
            endpoint_id: Uuid::new_v4(),
            hostname: "fedora-ws".to_owned(),
            os: "linux".to_owned(),
            version: "0.1.0".to_owned(),
            protection_status: ProtectionStatus::Protected,
            engine_health: EngineHealth::default(),
            feed_stats: FeedStats::default(),
            quarantined_count: 0,
            api_connected: false,
            api_url: None,
            last_sync_at: None,
            active_alerts: Vec::new(),
        };

        let _ = model.update(Message::SnapshotLoaded(Ok(Box::new(DashboardSnapshot {
            status: status.clone(),
            events: Vec::new(),
            quarantine: Vec::new(),
            rules: Vec::new(),
        }))));
        assert!(model.last_error().is_none());
        assert_eq!(model.status(), Some(&status));
    }
}
