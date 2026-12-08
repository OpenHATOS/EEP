//! Native GNOME / `FreeDesktop` desktop notifications (`org.freedesktop.Notifications`)
//! with burst and per-indicator rate limiting.

use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

use eep_core::{AlertSeverity, EventKind, SecurityEvent};
use uuid::Uuid;

/// Urgency level per the `FreeDesktop` Desktop Notifications specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum NotificationUrgency {
    /// Low urgency (informational).
    Low = 0,
    /// Normal urgency (standard security event).
    Normal = 1,
    /// Critical urgency (malware detection, quarantine, or rollback).
    Critical = 2,
}

impl From<AlertSeverity> for NotificationUrgency {
    fn from(severity: AlertSeverity) -> Self {
        match severity {
            AlertSeverity::Low => Self::Low,
            AlertSeverity::Medium => Self::Normal,
            AlertSeverity::High | AlertSeverity::Critical => Self::Critical,
        }
    }
}

/// Rendered desktop notification ready for D-Bus dispatch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesktopNotification {
    /// Application display name.
    pub app_name: String,
    /// `FreeDesktop` icon name.
    pub icon: String,
    /// Notification title/summary.
    pub summary: String,
    /// Notification body text.
    pub body: String,
    /// `FreeDesktop` urgency level.
    pub urgency: NotificationUrgency,
    /// Expiration timeout in milliseconds (`-1` = server default, `0` = never expire).
    pub expire_timeout_ms: i32,
}

/// Maps a [`SecurityEvent`] to a severity-appropriate [`DesktopNotification`].
#[must_use]
pub fn map_event_to_notification(event: &SecurityEvent) -> DesktopNotification {
    let (title, icon) = match event.kind {
        EventKind::NetworkIpBlocked => ("Blocked Malicious IP", "network-error"),
        EventKind::NetworkFqdnBlocked => ("Blocked Malicious Domain", "network-error"),
        EventKind::FileMalicious => ("Malware Detected", "dialog-warning"),
        EventKind::FileQuarantined => ("Threat Quarantined", "security-high"),
        EventKind::FileRestored => ("File Restored from Quarantine", "security-medium"),
        EventKind::FeedUpdated => ("Threat Feeds Updated", "software-update-available"),
        EventKind::FeedRollback => ("Threat Feed Rollback", "dialog-warning"),
        EventKind::SuspiciousProcessChain => ("Suspicious Process Chain", "dialog-warning"),
        EventKind::RansomwareCanaryTripped => ("Ransomware Canary Tripped", "dialog-error"),
        EventKind::RansomwareEntropyBurst => ("Ransomware Entropy Burst", "dialog-error"),
        EventKind::PersistenceChanged => ("Persistence Foothold Detected", "dialog-warning"),
        EventKind::ExecutionBlocked => ("Malicious Execution Blocked", "dialog-error"),
    };

    let urgency = NotificationUrgency::from(event.severity);
    let expire_timeout_ms = match urgency {
        NotificationUrgency::Critical => 10_000,
        NotificationUrgency::Normal => 6_000,
        NotificationUrgency::Low => 4_000,
    };

    let mut body = format!("{}\nTarget: {}", event.summary, event.target);
    if let Some(proc_ctx) = &event.process {
        body.push_str("\nLineage: ");
        body.push_str(&proc_ctx.lineage);
    }
    if let Some(rule) = &event.rule_name {
        body.push_str("\nRule: ");
        body.push_str(rule);
    }

    DesktopNotification {
        app_name: "OpenHATOS EEP".to_owned(),
        icon: icon.to_owned(),
        summary: format!("OpenHATOS EEP: {title}"),
        body,
        urgency,
        expire_timeout_ms,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct DedupKey {
    kind: &'static str,
    target: String,
}

const fn event_kind_label(kind: EventKind) -> &'static str {
    match kind {
        EventKind::NetworkIpBlocked => "network_ip_blocked",
        EventKind::NetworkFqdnBlocked => "network_fqdn_blocked",
        EventKind::FileMalicious => "file_malicious",
        EventKind::FileQuarantined => "file_quarantined",
        EventKind::FileRestored => "file_restored",
        EventKind::FeedUpdated => "feed_updated",
        EventKind::FeedRollback => "feed_rollback",
        EventKind::SuspiciousProcessChain => "suspicious_process_chain",
        EventKind::RansomwareCanaryTripped => "ransomware_canary_tripped",
        EventKind::RansomwareEntropyBurst => "ransomware_entropy_burst",
        EventKind::PersistenceChanged => "persistence_changed",
        EventKind::ExecutionBlocked => "execution_blocked",
    }
}

/// Sliding-window burst limiter and per-target deduplicator to prevent notification storms.
#[derive(Debug)]
pub struct NotificationRateLimiter {
    window: Duration,
    max_per_window: usize,
    cooldown: Duration,
    max_dedup_keys: usize,
    recent_dispatches: VecDeque<Instant>,
    last_by_key: HashMap<DedupKey, Instant>,
    key_order: VecDeque<DedupKey>,
}

impl Default for NotificationRateLimiter {
    fn default() -> Self {
        Self::new(Duration::from_secs(30), 5, Duration::from_secs(60))
    }
}

impl NotificationRateLimiter {
    /// Creates a rate limiter allowing at most `max_per_window` notifications per `window`,
    /// with per-`(kind, target)` deduplication over `cooldown`.
    #[must_use]
    pub fn new(window: Duration, max_per_window: usize, cooldown: Duration) -> Self {
        Self {
            window,
            max_per_window,
            cooldown,
            max_dedup_keys: 256,
            recent_dispatches: VecDeque::new(),
            last_by_key: HashMap::new(),
            key_order: VecDeque::new(),
        }
    }

    /// Returns `true` if a notification for `event` at `now` should be dispatched.
    pub fn should_notify(&mut self, event: &SecurityEvent, now: Instant) -> bool {
        while let Some(&front) = self.recent_dispatches.front() {
            if now.saturating_duration_since(front) >= self.window {
                let _ = self.recent_dispatches.pop_front();
            } else {
                break;
            }
        }

        if self.recent_dispatches.len() >= self.max_per_window {
            return false;
        }

        let key = DedupKey {
            kind: event_kind_label(event.kind),
            target: event.target.clone(),
        };

        if let Some(&prev) = self.last_by_key.get(&key)
            && now.saturating_duration_since(prev) < self.cooldown
        {
            return false;
        }

        if !self.last_by_key.contains_key(&key) {
            if self.key_order.len() >= self.max_dedup_keys
                && let Some(oldest) = self.key_order.pop_front()
            {
                let _ = self.last_by_key.remove(&oldest);
            }
            self.key_order.push_back(key.clone());
        }
        self.last_by_key.insert(key, now);
        self.recent_dispatches.push_back(now);
        true
    }
}

/// Bounded tracker of seen [`SecurityEvent`] IDs so initial startup does not replay old history.
#[derive(Debug)]
pub struct EventTracker {
    max_entries: usize,
    seen_set: HashSet<Uuid>,
    seen_order: VecDeque<Uuid>,
}

impl Default for EventTracker {
    fn default() -> Self {
        Self::new(512)
    }
}

impl EventTracker {
    /// Creates a new tracker retaining up to `max_entries` event IDs.
    #[must_use]
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            seen_set: HashSet::new(),
            seen_order: VecDeque::new(),
        }
    }

    /// Seeds the tracker with existing events without returning them.
    pub fn seed(&mut self, events: &[SecurityEvent]) {
        for ev in events.iter().rev() {
            self.record(ev.id);
        }
    }

    /// Returns newly observed events in chronological (oldest-first) order from a newest-first
    /// slice (such as `/api/v1/events`).
    pub fn collect_new(&mut self, events: &[SecurityEvent]) -> Vec<SecurityEvent> {
        let mut fresh = Vec::new();
        for ev in events.iter().rev() {
            if !self.seen_set.contains(&ev.id) {
                self.record(ev.id);
                fresh.push(ev.clone());
            }
        }
        fresh
    }

    /// Returns newly observed events in chronological (oldest-first) order from an already
    /// oldest-first slice (such as `/api/v1/events/feed`).
    pub fn collect_new_chronological(&mut self, events: &[SecurityEvent]) -> Vec<SecurityEvent> {
        let mut fresh = Vec::new();
        for ev in events {
            if !self.seen_set.contains(&ev.id) {
                self.record(ev.id);
                fresh.push(ev.clone());
            }
        }
        fresh
    }

    fn record(&mut self, id: Uuid) {
        if self.seen_set.contains(&id) {
            return;
        }
        if self.seen_order.len() >= self.max_entries
            && let Some(oldest) = self.seen_order.pop_front()
        {
            let _ = self.seen_set.remove(&oldest);
        }
        self.seen_order.push_back(id);
        self.seen_set.insert(id);
    }
}

/// Sends a desktop notification over the user's D-Bus session (`org.freedesktop.Notifications`).
///
/// # Errors
///
/// Returns a human-readable error if the D-Bus session or notification daemon is unavailable.
#[cfg(target_os = "linux")]
pub async fn send_dbus_notification(notif: &DesktopNotification) -> Result<u32, String> {
    let conn = zbus::Connection::session()
        .await
        .map_err(|e| format!("D-Bus session error: {e}"))?;

    let mut hints: HashMap<&str, zbus::zvariant::Value<'_>> = HashMap::new();
    hints.insert("urgency", zbus::zvariant::Value::U8(notif.urgency as u8));
    hints.insert("category", zbus::zvariant::Value::from("device.error"));

    let actions: Vec<&str> = Vec::new();
    let reply = conn
        .call_method(
            Some("org.freedesktop.Notifications"),
            "/org/freedesktop/Notifications",
            Some("org.freedesktop.Notifications"),
            "Notify",
            &(
                notif.app_name.as_str(),
                0u32,
                notif.icon.as_str(),
                notif.summary.as_str(),
                notif.body.as_str(),
                actions,
                hints,
                notif.expire_timeout_ms,
            ),
        )
        .await
        .map_err(|e| format!("org.freedesktop.Notifications.Notify failed: {e}"))?;

    reply
        .body()
        .deserialize::<u32>()
        .map_err(|e| format!("invalid notification ID reply: {e}"))
}

/// No-op desktop notification dispatch on non-Linux platforms.
///
/// # Errors
///
/// Always returns `Ok(0)` on non-Linux targets.
#[cfg(not(target_os = "linux"))]
pub async fn send_dbus_notification(_notif: &DesktopNotification) -> Result<u32, String> {
    Ok(0)
}

#[cfg(test)]
mod tests {
    use jiff::Timestamp;

    use super::*;

    fn sample_event(kind: EventKind, severity: AlertSeverity, target: &str) -> SecurityEvent {
        SecurityEvent {
            id: Uuid::new_v4(),
            kind,
            severity,
            summary: "Test security event".to_owned(),
            target: target.to_owned(),
            rule_name: Some("test_rule".to_owned()),
            occurred_at: Timestamp::now(),
            process: None,
        }
    }

    #[test]
    fn maps_events_to_appropriate_urgency_and_text() {
        let quarantine = sample_event(
            EventKind::FileQuarantined,
            AlertSeverity::Critical,
            "/home/u/Downloads/eicar.com",
        );
        let n_crit = map_event_to_notification(&quarantine);
        assert_eq!(n_crit.urgency, NotificationUrgency::Critical);
        assert!(n_crit.summary.contains("Threat Quarantined"));
        assert!(n_crit.body.contains("eicar.com"));
        assert!(n_crit.body.contains("test_rule"));

        let feed = sample_event(EventKind::FeedUpdated, AlertSeverity::Low, "threat_feeds");
        let n_low = map_event_to_notification(&feed);
        assert_eq!(n_low.urgency, NotificationUrgency::Low);
    }

    #[test]
    fn rate_limiter_prevents_notification_storms_and_duplicates() {
        let mut limiter =
            NotificationRateLimiter::new(Duration::from_secs(30), 3, Duration::from_secs(60));
        let t0 = Instant::now();

        let dup1 = sample_event(
            EventKind::NetworkFqdnBlocked,
            AlertSeverity::High,
            "evil.example",
        );
        let dup2 = sample_event(
            EventKind::NetworkFqdnBlocked,
            AlertSeverity::High,
            "evil.example",
        );
        assert!(limiter.should_notify(&dup1, t0));
        // Duplicate target within cooldown is suppressed.
        assert!(!limiter.should_notify(&dup2, t0 + Duration::from_secs(5)));

        // Different targets up to max_per_window=3 succeed, 4th is burst-limited.
        let ev2 = sample_event(
            EventKind::NetworkFqdnBlocked,
            AlertSeverity::High,
            "two.example",
        );
        let ev3 = sample_event(
            EventKind::NetworkFqdnBlocked,
            AlertSeverity::High,
            "three.example",
        );
        let ev4 = sample_event(
            EventKind::NetworkFqdnBlocked,
            AlertSeverity::High,
            "four.example",
        );
        assert!(limiter.should_notify(&ev2, t0 + Duration::from_secs(6)));
        assert!(limiter.should_notify(&ev3, t0 + Duration::from_secs(7)));
        assert!(!limiter.should_notify(&ev4, t0 + Duration::from_secs(8)));

        // After window elapses, new target is allowed again.
        assert!(limiter.should_notify(&ev4, t0 + Duration::from_secs(31)));
    }

    #[test]
    fn event_tracker_seeds_and_returns_new_events_chronologically() {
        let mut tracker = EventTracker::new(10);
        let old = sample_event(EventKind::FeedUpdated, AlertSeverity::Low, "feeds");
        tracker.seed(std::slice::from_ref(&old));

        let newer1 = sample_event(EventKind::NetworkIpBlocked, AlertSeverity::High, "1.2.3.4");
        let newer2 = sample_event(
            EventKind::FileQuarantined,
            AlertSeverity::Critical,
            "/tmp/a",
        );
        // API returns newest-first: [newer2, newer1, old]
        let fresh = tracker.collect_new(&[newer2.clone(), newer1.clone(), old]);
        assert_eq!(fresh.len(), 2);
        assert_eq!(fresh[0].id, newer1.id);
        assert_eq!(fresh[1].id, newer2.id);

        // Chronological feed input: [newer1, newer2, newer3]
        let newer3 = sample_event(
            EventKind::NetworkFqdnBlocked,
            AlertSeverity::High,
            "bad.test",
        );
        let fresh_feed = tracker.collect_new_chronological(&[newer1, newer2, newer3.clone()]);
        assert_eq!(fresh_feed.len(), 1);
        assert_eq!(fresh_feed[0].id, newer3.id);
    }
}
