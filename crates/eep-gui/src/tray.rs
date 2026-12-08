//! `StatusNotifierItem` (`org.kde.StatusNotifierItem`) system tray indicator for GNOME Shell.

use std::sync::Arc;

use eep_core::{ProtectionStatus, ServiceStatus};
use tokio::sync::RwLock;

/// High-level endpoint posture reflected in the desktop tray indicator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayPosture {
    /// All active engines are healthy and host is protected.
    Protected,
    /// Service is reachable but one or more protection engines are inactive.
    Degraded,
    /// Host network isolation is active.
    Isolated,
    /// Local `eep-service` daemon is unreachable.
    Offline,
}

impl TrayPosture {
    /// Derives [`TrayPosture`] from the latest [`ServiceStatus`] snapshot.
    #[must_use]
    pub const fn from_status(status: Option<&ServiceStatus>) -> Self {
        let Some(status) = status else {
            return Self::Offline;
        };
        match status.protection_status {
            ProtectionStatus::Isolated => Self::Isolated,
            ProtectionStatus::Degraded => Self::Degraded,
            ProtectionStatus::Protected => {
                let h = &status.engine_health;
                if h.nftables_active && h.dns_filter_active && h.download_watcher_active {
                    Self::Protected
                } else {
                    Self::Degraded
                }
            }
        }
    }

    /// Returns the `FreeDesktop` icon name for this posture.
    #[must_use]
    pub const fn icon_name(self) -> &'static str {
        match self {
            Self::Protected => "security-high",
            Self::Degraded => "security-medium",
            Self::Isolated => "network-offline",
            Self::Offline => "security-low",
        }
    }

    /// Returns the `StatusNotifierItem` status string (`Active` or `NeedsAttention`).
    #[must_use]
    pub const fn item_status(self) -> &'static str {
        match self {
            Self::Protected => "Active",
            Self::Degraded | Self::Isolated | Self::Offline => "NeedsAttention",
        }
    }

    /// Formats a human-readable tooltip summarizing the current posture.
    #[must_use]
    pub fn tooltip(self, status: Option<&ServiceStatus>) -> String {
        match (self, status) {
            (Self::Offline, _) | (_, None) => "OpenHATOS EEP — Service Offline".to_owned(),
            (posture, Some(s)) => format!(
                "OpenHATOS EEP — {posture:?} ({} quarantined, {} IPs / {} FQDNs)",
                s.quarantined_count, s.feed_stats.blocked_ips, s.feed_stats.blocked_fqdns
            ),
        }
    }
}

/// D-Bus `org.kde.StatusNotifierItem` object served on the user session bus.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone)]
pub struct EepStatusNotifier {
    posture: Arc<RwLock<TrayPosture>>,
}

#[cfg(target_os = "linux")]
#[zbus::interface(name = "org.kde.StatusNotifierItem")]
impl EepStatusNotifier {
    #[zbus(property)]
    #[expect(
        clippy::unused_self,
        reason = "zbus::interface macro requires &self on D-Bus property handlers"
    )]
    fn category(&self) -> &'static str {
        "SystemServices"
    }

    #[zbus(property)]
    #[expect(
        clippy::unused_self,
        reason = "zbus::interface macro requires &self on D-Bus property handlers"
    )]
    fn id(&self) -> &'static str {
        "openhatos-eep"
    }

    #[zbus(property)]
    #[expect(
        clippy::unused_self,
        reason = "zbus::interface macro requires &self on D-Bus property handlers"
    )]
    fn title(&self) -> &'static str {
        "OpenHATOS EEP"
    }

    #[zbus(property)]
    async fn status(&self) -> String {
        self.posture.read().await.item_status().to_owned()
    }

    #[zbus(property)]
    async fn icon_name(&self) -> String {
        self.posture.read().await.icon_name().to_owned()
    }

    /// Launches the `eep-gui` dashboard window when the user clicks the tray indicator.
    #[expect(
        clippy::unused_self,
        reason = "D-Bus method signature requires &self receiver"
    )]
    fn activate(&self, x: i32, y: i32) {
        let _ = (x, y);
        if let Ok(exe) = std::env::current_exe() {
            let _ = std::process::Command::new(exe).spawn();
        }
    }

    #[zbus(signal)]
    async fn new_icon(emitter: &zbus::object_server::SignalEmitter<'_>) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn new_status(
        emitter: &zbus::object_server::SignalEmitter<'_>,
        status: &str,
    ) -> zbus::Result<()>;
}

/// Emits `PropertiesChanged` and `StatusNotifierItem` `NewIcon` / `NewStatus` signals after a
/// tray posture transition.
///
/// # Errors
///
/// Returns an error if the exported `/StatusNotifierItem` interface cannot be resolved or D-Bus
/// signal emission fails.
#[cfg(target_os = "linux")]
pub async fn notify_posture_changed(
    conn: &zbus::Connection,
    posture: TrayPosture,
) -> Result<(), String> {
    let iface = conn
        .object_server()
        .interface::<_, EepStatusNotifier>("/StatusNotifierItem")
        .await
        .map_err(|e| format!("failed to resolve StatusNotifierItem interface: {e}"))?;

    let emitter = iface.signal_emitter();
    iface
        .get()
        .await
        .status_changed(emitter)
        .await
        .map_err(|e| format!("failed to emit Status property change: {e}"))?;
    iface
        .get()
        .await
        .icon_name_changed(emitter)
        .await
        .map_err(|e| format!("failed to emit IconName property change: {e}"))?;
    EepStatusNotifier::new_icon(emitter)
        .await
        .map_err(|e| format!("failed to emit NewIcon signal: {e}"))?;
    EepStatusNotifier::new_status(emitter, posture.item_status())
        .await
        .map_err(|e| format!("failed to emit NewStatus signal: {e}"))?;
    Ok(())
}

/// Registers the `org.kde.StatusNotifierItem` object on the session D-Bus and notifies
/// `org.kde.StatusNotifierWatcher` if a tray host is active.
///
/// # Errors
///
/// Returns an error if connecting to the session D-Bus or exporting the object fails.
#[cfg(target_os = "linux")]
pub async fn register_tray_indicator(
    posture: Arc<RwLock<TrayPosture>>,
) -> Result<zbus::Connection, String> {
    let conn = zbus::Connection::session()
        .await
        .map_err(|e| format!("D-Bus session error: {e}"))?;

    let item = EepStatusNotifier { posture };
    conn.object_server()
        .at("/StatusNotifierItem", item)
        .await
        .map_err(|e| format!("failed to export StatusNotifierItem: {e}"))?;

    let well_known = format!("org.kde.StatusNotifierItem-{}-1", std::process::id());
    conn.request_name(well_known.as_str())
        .await
        .map_err(|e| format!("failed to request D-Bus name `{well_known}`: {e}"))?;

    let _ = conn
        .call_method(
            Some("org.kde.StatusNotifierWatcher"),
            "/StatusNotifierWatcher",
            Some("org.kde.StatusNotifierWatcher"),
            "RegisterStatusNotifierItem",
            &(well_known.as_str(),),
        )
        .await;

    Ok(conn)
}

#[cfg(test)]
mod tests {
    use eep_core::{EngineHealth, FeedStats};
    use uuid::Uuid;

    use super::*;

    fn test_status(protection_status: ProtectionStatus, healthy: bool) -> ServiceStatus {
        ServiceStatus {
            endpoint_id: Uuid::new_v4(),
            hostname: "fedora-ws".to_owned(),
            os: "linux".to_owned(),
            version: "0.1.0".to_owned(),
            protection_status,
            engine_health: EngineHealth {
                nftables_active: healthy,
                dns_filter_active: healthy,
                dns_bypass_protection_active: healthy,
                download_watcher_active: healthy,
                process_monitor_active: healthy,
                ransomware_guard_active: healthy,
                btrfs_rollback_available: healthy,
                persistence_auditor_active: healthy,
                fanotify_active: healthy,
                watched_dirs: Vec::new(),
            },
            feed_stats: FeedStats::default(),
            quarantined_count: 0,
            api_connected: false,
            api_url: None,
            last_sync_at: None,
            active_alerts: Vec::new(),
        }
    }

    #[test]
    fn derives_tray_posture_icons_and_tooltips() {
        assert_eq!(TrayPosture::from_status(None), TrayPosture::Offline);
        assert_eq!(TrayPosture::Offline.icon_name(), "security-low");

        let ok = test_status(ProtectionStatus::Protected, true);
        assert_eq!(TrayPosture::from_status(Some(&ok)), TrayPosture::Protected);
        assert_eq!(TrayPosture::Protected.icon_name(), "security-high");
        assert!(
            TrayPosture::Protected
                .tooltip(Some(&ok))
                .contains("Protected")
        );

        let degraded = test_status(ProtectionStatus::Protected, false);
        assert_eq!(
            TrayPosture::from_status(Some(&degraded)),
            TrayPosture::Degraded
        );
        assert_eq!(TrayPosture::Degraded.icon_name(), "security-medium");

        let isolated = test_status(ProtectionStatus::Isolated, true);
        assert_eq!(
            TrayPosture::from_status(Some(&isolated)),
            TrayPosture::Isolated
        );
        assert_eq!(TrayPosture::Isolated.icon_name(), "network-offline");
    }
}
