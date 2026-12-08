//! Ransomware canary decoy deployment and entropy-burst detection.
//!
//! Deploys hidden, randomly named decoy files (`.docx`, `.pdf`, `.xlsx`) in user directories
//! (`~/Documents`, `~/Desktop`), monitors them for unauthorized writes, renames, or deletions,
//! and tracks per-directory write/rename velocity and Shannon entropy deltas to detect active
//! ransomware encryption early and trigger `nftables` host isolation.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use eep_core::{AlertSeverity, EventKind, SecurityEvent};
use jiff::Timestamp;
use notify::event::{AccessKind, AccessMode, ModifyKind, RenameMode};
use notify::{Event, EventKind as NotifyEventKind, RecommendedWatcher, RecursiveMode, Watcher};
use tokio::sync::{mpsc, watch};
use tracing::{info, warn};
use uuid::Uuid;

use crate::ServiceState;

const CANARY_EXTENSIONS: &[&str] = &["docx", "pdf", "xlsx"];
const CANARY_PAYLOAD: &[u8] = b"OpenHATOS EEP Ransomware Canary Decoy Document - Do Not Modify\n";
const MAX_ENTROPY_SAMPLE_BYTES: usize = 64 * 1024;
const MAX_TRACKED_DIRS: usize = 512;

/// Computes the Shannon entropy (in bits per byte, `0.0..=8.0`) of `bytes`.
#[must_use]
pub fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }

    let mut counts = [0_usize; 256];
    for &b in bytes {
        counts[usize::from(b)] += 1;
    }

    #[expect(
        clippy::cast_precision_loss,
        reason = "sample buffer length is bounded by MAX_ENTROPY_SAMPLE_BYTES (64 KiB)"
    )]
    let total = bytes.len() as f64;
    let mut entropy = 0.0_f64;
    for count in counts {
        if count == 0 {
            continue;
        }
        #[expect(
            clippy::cast_precision_loss,
            reason = "byte frequency count is bounded by MAX_ENTROPY_SAMPLE_BYTES (64 KiB)"
        )]
        let p = (count as f64) / total;
        entropy -= p * p.log2();
    }
    entropy
}

/// Computes Shannon entropy of up to `MAX_ENTROPY_SAMPLE_BYTES` from `path`.
#[must_use]
pub fn file_entropy(path: &Path) -> Option<f64> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let mut file = File::open(path).ok()?;
    let mut buf = vec![0_u8; MAX_ENTROPY_SAMPLE_BYTES];
    let n = file.read(&mut buf).ok()?;
    buf.truncate(n);
    Some(shannon_entropy(&buf))
}

/// Discovers existing user `Documents` and `Desktop` directories under `/home/*` and `$HOME`.
#[must_use]
pub fn discover_canary_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut seen = HashSet::new();

    if let Ok(home) = std::env::var("HOME") {
        let home_path = PathBuf::from(home);
        for sub in ["Documents", "Desktop"] {
            let candidate = home_path.join(sub);
            if candidate.is_dir() && seen.insert(candidate.clone()) {
                dirs.push(candidate);
            }
        }
    }

    if let Ok(entries) = std::fs::read_dir("/home") {
        for entry in entries.flatten() {
            let user_home = entry.path();
            if !user_home.is_dir() {
                continue;
            }
            for sub in ["Documents", "Desktop"] {
                let candidate = user_home.join(sub);
                if candidate.is_dir() && seen.insert(candidate.clone()) {
                    dirs.push(candidate);
                }
            }
        }
    }

    dirs
}

/// Set of hidden ransomware canary decoy files deployed in monitored directories.
#[derive(Debug, Default)]
pub struct CanarySet {
    watched_dirs: Vec<PathBuf>,
    canary_paths: HashSet<PathBuf>,
    deployed_files: Vec<PathBuf>,
}

impl CanarySet {
    /// Deploys hidden randomly-named `.docx`, `.pdf`, and `.xlsx` decoy files into each existing
    /// directory in `dirs`.
    #[must_use]
    pub fn deploy(dirs: &[PathBuf]) -> Self {
        let mut watched_dirs = Vec::new();
        let mut canary_paths = HashSet::new();
        let mut deployed_files = Vec::new();

        for dir in dirs {
            let is_real_dir = std::fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir());
            if !is_real_dir {
                continue;
            }
            let canonical_dir = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.clone());
            let mut placed_any = false;
            for ext in CANARY_EXTENSIONS {
                let token = Uuid::new_v4().simple().to_string();
                let short = token.get(..8).unwrap_or("00000000");
                let filename = format!(".eep-canary-{short}.{ext}");
                let path = dir.join(&filename);
                let Ok(mut file) = OpenOptions::new().write(true).create_new(true).open(&path)
                else {
                    continue;
                };
                if file.write_all(CANARY_PAYLOAD).is_err() {
                    let _ = std::fs::remove_file(&path);
                    continue;
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::{MetadataExt, PermissionsExt, chown};
                    let _ = file.set_permissions(std::fs::Permissions::from_mode(0o644));
                    if std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_file())
                        && let Ok(dir_meta) = std::fs::metadata(dir)
                    {
                        let _ = chown(&path, Some(dir_meta.uid()), Some(dir_meta.gid()));
                    }
                }
                canary_paths.insert(path.clone());
                canary_paths.insert(canonical_dir.join(&filename));
                deployed_files.push(path);
                placed_any = true;
            }
            if placed_any {
                watched_dirs.push(dir.clone());
            }
        }

        Self {
            watched_dirs,
            canary_paths,
            deployed_files,
        }
    }

    /// Returns `true` if `path` matches a deployed canary decoy file.
    #[must_use]
    pub fn is_canary(&self, path: &Path) -> bool {
        if self.canary_paths.contains(path) {
            return true;
        }
        if let Some(name) = path.file_name().and_then(|n| n.to_str())
            && name.starts_with(".eep-canary-")
            && let Some(parent) = path.parent()
            && let Ok(canon_parent) = std::fs::canonicalize(parent)
        {
            return self.canary_paths.contains(&canon_parent.join(name));
        }
        false
    }

    /// Returns the directories where canary files were successfully deployed.
    #[must_use]
    pub fn watched_dirs(&self) -> &[PathBuf] {
        &self.watched_dirs
    }

    /// Returns the paths of deployed canary files.
    #[must_use]
    pub fn deployed_files(&self) -> &[PathBuf] {
        &self.deployed_files
    }

    /// Removes all deployed canary files on clean service shutdown.
    pub fn cleanup(&self) {
        for path in &self.deployed_files {
            let _ = std::fs::remove_file(path);
        }
    }
}

#[derive(Debug, Default)]
struct DirVelocityState {
    high_entropy_writes: VecDeque<Instant>,
    renames: VecDeque<Instant>,
    last_baseline_entropy: Option<f64>,
    last_alert_at: Option<Instant>,
}

/// Per-directory write/rename velocity and Shannon entropy-delta detector.
#[derive(Debug)]
pub struct RansomwareBurstTracker {
    window: Duration,
    cooldown: Duration,
    high_entropy_threshold: f64,
    entropy_delta_threshold: f64,
    max_high_entropy_writes: usize,
    max_renames: usize,
    dirs: HashMap<PathBuf, DirVelocityState>,
    dir_order: VecDeque<PathBuf>,
}

impl Default for RansomwareBurstTracker {
    fn default() -> Self {
        Self::new(
            Duration::from_secs(10),
            Duration::from_secs(30),
            7.2,
            2.0,
            8,
            12,
        )
    }
}

impl RansomwareBurstTracker {
    /// Creates a [`RansomwareBurstTracker`] with explicit thresholds.
    #[must_use]
    pub fn new(
        window: Duration,
        cooldown: Duration,
        high_entropy_threshold: f64,
        entropy_delta_threshold: f64,
        max_high_entropy_writes: usize,
        max_renames: usize,
    ) -> Self {
        Self {
            window,
            cooldown,
            high_entropy_threshold,
            entropy_delta_threshold,
            max_high_entropy_writes: max_high_entropy_writes.max(1),
            max_renames: max_renames.max(1),
            dirs: HashMap::new(),
            dir_order: VecDeque::new(),
        }
    }

    /// Records a file write in `dir` with measured Shannon `entropy`, returning an alert summary
    /// when a high-entropy write burst threshold is crossed.
    pub fn record_write(&mut self, dir: &Path, entropy: f64, now: Instant) -> Option<String> {
        let window = self.window;
        let cooldown = self.cooldown;
        let high_thresh = self.high_entropy_threshold;
        let delta_thresh = self.entropy_delta_threshold;
        let max_writes = self.max_high_entropy_writes;

        let state = self.get_or_insert_dir(dir);
        prune_old(&mut state.high_entropy_writes, window, now);

        let is_high = entropy >= high_thresh;
        let has_large_delta = state
            .last_baseline_entropy
            .is_some_and(|prev| entropy - prev >= delta_thresh && entropy >= 6.0);

        if !is_high && !has_large_delta {
            state.last_baseline_entropy = Some(match state.last_baseline_entropy {
                Some(prev) => (prev * 0.7) + (entropy * 0.3),
                None => entropy,
            });
        }

        if is_high || has_large_delta {
            state.high_entropy_writes.push_back(now);
            if state.high_entropy_writes.len() >= max_writes && can_alert(state, cooldown, now) {
                state.last_alert_at = Some(now);
                return Some(format!(
                    "Detected {} high-entropy writes (latest {:.2} bits/byte) in `{}` within {}s",
                    state.high_entropy_writes.len(),
                    entropy,
                    dir.display(),
                    window.as_secs()
                ));
            }
        }
        None
    }

    /// Records a rename/move event in `dir`, returning an alert summary when mass-rename velocity
    /// exceeds `max_renames`.
    pub fn record_rename(&mut self, dir: &Path, now: Instant) -> Option<String> {
        let window = self.window;
        let cooldown = self.cooldown;
        let max_renames = self.max_renames;

        let state = self.get_or_insert_dir(dir);
        prune_old(&mut state.renames, window, now);
        state.renames.push_back(now);

        if state.renames.len() >= max_renames && can_alert(state, cooldown, now) {
            state.last_alert_at = Some(now);
            return Some(format!(
                "Detected {} rapid file renames in `{}` within {}s",
                state.renames.len(),
                dir.display(),
                window.as_secs()
            ));
        }
        None
    }

    fn get_or_insert_dir(&mut self, dir: &Path) -> &mut DirVelocityState {
        if !self.dirs.contains_key(dir) {
            if self.dir_order.len() >= MAX_TRACKED_DIRS
                && let Some(evicted) = self.dir_order.pop_front()
            {
                let _ = self.dirs.remove(&evicted);
            }
            let key = dir.to_path_buf();
            self.dir_order.push_back(key.clone());
            self.dirs.insert(key, DirVelocityState::default());
        }
        self.dirs.entry(dir.to_path_buf()).or_default()
    }
}

fn prune_old(queue: &mut VecDeque<Instant>, window: Duration, now: Instant) {
    while let Some(&front) = queue.front() {
        if now.saturating_duration_since(front) >= window {
            let _ = queue.pop_front();
        } else {
            break;
        }
    }
}

fn can_alert(state: &DirVelocityState, cooldown: Duration, now: Instant) -> bool {
    state
        .last_alert_at
        .is_none_or(|prev| now.saturating_duration_since(prev) >= cooldown)
}

/// Runs the background ransomware canary & entropy-burst watcher until `shutdown_rx` fires.
///
/// # Errors
///
/// Returns an error if the filesystem watcher cannot be initialized.
pub async fn run_ransomware_guard(
    canaries: CanarySet,
    state: ServiceState,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), String> {
    let (tx, mut rx) = mpsc::channel::<Event>(1024);
    let overflow_flag = Arc::new(AtomicBool::new(false));
    let overflow_cb = Arc::clone(&overflow_flag);
    let mut watcher: RecommendedWatcher =
        notify::recommended_watcher(move |res: notify::Result<Event>| {
            if let Ok(event) = res {
                if event.need_rescan() {
                    overflow_cb.store(true, Ordering::Release);
                }
                if !is_relevant_fs_event(event.kind) {
                    return;
                }
                if let Err(tokio::sync::mpsc::error::TrySendError::Full(_)) = tx.try_send(event) {
                    overflow_cb.store(true, Ordering::Release);
                    warn!("ransomware watcher event queue full; scheduling canary reconciliation");
                }
            }
        })
        .map_err(|e| format!("failed to initialize ransomware watcher: {e}"))?;

    for dir in canaries.watched_dirs() {
        if let Err(err) = watcher.watch(dir, RecursiveMode::NonRecursive) {
            warn!(dir = %dir.display(), error = %err, "failed to watch canary directory");
        } else {
            info!(dir = %dir.display(), "deployed ransomware canaries and entropy guard");
        }
    }

    let mut tracker = RansomwareBurstTracker::default();
    let mut tripped_canaries = HashSet::new();
    reconcile_canaries(&canaries, &mut tripped_canaries, &state).await;
    let mut reconcile_tick = tokio::time::interval(Duration::from_secs(2));
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = reconcile_tick.tick() => {
                if overflow_flag.swap(false, Ordering::AcqRel) {
                    reconcile_canaries(&canaries, &mut tripped_canaries, &state).await;
                }
            }
            maybe_event = rx.recv() => {
                let Some(event) = maybe_event else {
                    break;
                };
                handle_fs_event(&event, &canaries, &mut tracker, &mut tripped_canaries, &state).await;
                if overflow_flag.swap(false, Ordering::AcqRel) {
                    reconcile_canaries(&canaries, &mut tripped_canaries, &state).await;
                }
            }
        }
    }

    // Drop watcher before removing decoy files so shutdown cleanup cannot self-trigger.
    drop(watcher);
    canaries.cleanup();
    Ok(())
}

fn is_relevant_fs_event(kind: NotifyEventKind) -> bool {
    matches!(
        kind,
        NotifyEventKind::Access(AccessKind::Close(AccessMode::Write))
            | NotifyEventKind::Modify(ModifyKind::Data(_) | ModifyKind::Any | ModifyKind::Name(_))
            | NotifyEventKind::Create(_)
            | NotifyEventKind::Remove(_)
    )
}

fn canary_intact(path: &Path) -> bool {
    if !std::fs::symlink_metadata(path).is_ok_and(|m| m.is_file()) {
        return false;
    }
    let Ok(file) = File::open(path) else {
        return false;
    };
    let mut buf = Vec::with_capacity(CANARY_PAYLOAD.len() + 1);
    if file
        .take((CANARY_PAYLOAD.len() + 1) as u64)
        .read_to_end(&mut buf)
        .is_err()
    {
        return false;
    }
    buf.as_slice() == CANARY_PAYLOAD
}

async fn reconcile_canaries(
    canaries: &CanarySet,
    tripped_canaries: &mut HashSet<PathBuf>,
    state: &ServiceState,
) {
    for path in canaries.deployed_files() {
        if tripped_canaries.contains(path) {
            continue;
        }
        if !canary_intact(path) {
            tripped_canaries.insert(path.clone());
            record_canary_trip(path, "tampered or removed (reconciled)", state).await;
        }
    }
}

async fn record_canary_trip(path: &Path, action: &str, state: &ServiceState) {
    let sec_event = SecurityEvent {
        id: Uuid::new_v4(),
        kind: EventKind::RansomwareCanaryTripped,
        severity: AlertSeverity::Critical,
        summary: format!(
            "Ransomware canary `{}` was {action}; activating host isolation",
            path.display()
        ),
        target: path.display().to_string(),
        rule_name: Some("ransomware_canary".to_owned()),
        occurred_at: Timestamp::now(),
        process: None,
    };
    let _ = state.store.insert_event(&sec_event);
    if state.nftables_enabled {
        let _ = state.set_isolation(true).await;
    } else {
        warn!("canary tripped while nftables is disabled; skipping host isolation");
    }
}

async fn handle_fs_event(
    event: &Event,
    canaries: &CanarySet,
    tracker: &mut RansomwareBurstTracker,
    tripped_canaries: &mut HashSet<PathBuf>,
    state: &ServiceState,
) {
    let is_write = matches!(
        event.kind,
        NotifyEventKind::Access(AccessKind::Close(AccessMode::Write))
            | NotifyEventKind::Modify(ModifyKind::Data(_) | ModifyKind::Any)
            | NotifyEventKind::Create(_)
    );
    let is_rename = matches!(event.kind, NotifyEventKind::Modify(ModifyKind::Name(_)));
    let is_remove = matches!(event.kind, NotifyEventKind::Remove(_));

    if !(is_write || is_rename || is_remove) {
        return;
    }

    for path in &event.paths {
        if canaries.is_canary(path) {
            let action = if is_remove {
                "deleted"
            } else if is_rename {
                "renamed"
            } else {
                "modified"
            };
            tripped_canaries.insert(path.clone());
            record_canary_trip(path, action, state).await;
            return;
        }
    }

    let Some(path) = event.paths.first() else {
        return;
    };
    let Some(dir) = path.parent() else {
        return;
    };
    let now = Instant::now();

    let is_close_write = matches!(
        event.kind,
        NotifyEventKind::Access(AccessKind::Close(AccessMode::Write))
    );
    let is_counted_rename = matches!(
        event.kind,
        NotifyEventKind::Modify(ModifyKind::Name(RenameMode::From | RenameMode::Both))
    );

    let alert_summary = if is_counted_rename {
        tracker.record_rename(dir, now)
    } else if is_close_write && let Some(entropy) = file_entropy(path) {
        tracker.record_write(dir, entropy, now)
    } else {
        None
    };

    if let Some(summary) = alert_summary {
        let sec_event = SecurityEvent {
            id: Uuid::new_v4(),
            kind: EventKind::RansomwareEntropyBurst,
            severity: AlertSeverity::Critical,
            summary,
            target: dir.display().to_string(),
            rule_name: Some("ransomware_entropy_burst".to_owned()),
            occurred_at: Timestamp::now(),
            process: None,
        };
        let _ = state.store.insert_event(&sec_event);
        if state.nftables_enabled {
            let _ = state.set_isolation(true).await;
        } else {
            warn!("entropy burst detected while nftables is disabled; skipping host isolation");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shannon_entropy_distinguishes_uniform_text_and_random() {
        assert!((shannon_entropy(&[]) - 0.0).abs() < f64::EPSILON);
        assert!((shannon_entropy(&[0x41_u8; 4096]) - 0.0).abs() < f64::EPSILON);

        let english = b"This is a normal plain-text document stored in Documents for testing.";
        let e_text = shannon_entropy(english);
        assert!(e_text > 3.0 && e_text < 5.5, "text entropy={e_text}");

        // Pseudo-random full-byte distribution has entropy near 8.0.
        let mut high = Vec::with_capacity(4096);
        let mut state = 0x1234_5678_9abc_def0_u64;
        for _ in 0..4096 {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            high.push((state >> 56) as u8);
        }
        let e_high = shannon_entropy(&high);
        assert!(e_high > 7.5, "high entropy={e_high}");
    }

    #[test]
    fn burst_tracker_triggers_on_entropy_and_rename_bursts() {
        let mut tracker = RansomwareBurstTracker::new(
            Duration::from_secs(10),
            Duration::from_secs(30),
            7.2,
            2.0,
            3,
            4,
        );
        let dir = Path::new("/home/user/Documents");
        let t0 = Instant::now();

        // Benign low-entropy writes never trigger.
        for i in 0..10 {
            assert!(
                tracker
                    .record_write(dir, 4.2, t0 + Duration::from_millis(i * 50))
                    .is_none()
            );
        }

        // 3 high-entropy writes within window trigger on the 3rd.
        assert!(
            tracker
                .record_write(dir, 7.8, t0 + Duration::from_secs(1))
                .is_none()
        );
        assert!(
            tracker
                .record_write(dir, 7.9, t0 + Duration::from_secs(2))
                .is_none()
        );
        let alert = tracker
            .record_write(dir, 7.7, t0 + Duration::from_secs(3))
            .expect("entropy burst alert");
        assert!(alert.contains("high-entropy writes"));

        // Cooldown suppresses immediate repeat alert.
        assert!(
            tracker
                .record_write(dir, 7.9, t0 + Duration::from_secs(4))
                .is_none()
        );

        // Mass renames trigger at threshold 4.
        let dir2 = Path::new("/home/user/Desktop");
        assert!(tracker.record_rename(dir2, t0).is_none());
        assert!(
            tracker
                .record_rename(dir2, t0 + Duration::from_millis(10))
                .is_none()
        );
        assert!(
            tracker
                .record_rename(dir2, t0 + Duration::from_millis(20))
                .is_none()
        );
        let rename_alert = tracker
            .record_rename(dir2, t0 + Duration::from_millis(30))
            .expect("rename burst alert");
        assert!(rename_alert.contains("rapid file renames"));
    }

    #[test]
    fn canary_set_deploys_detects_and_cleans_up() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let docs = tmp.path().join("Documents");
        std::fs::create_dir_all(&docs).expect("mkdir");

        let canaries = CanarySet::deploy(std::slice::from_ref(&docs));
        assert_eq!(canaries.watched_dirs(), &[docs]);
        assert_eq!(canaries.deployed_files().len(), 3);
        for path in canaries.deployed_files() {
            assert!(path.exists());
            assert!(canaries.is_canary(path));
        }

        canaries.cleanup();
        for path in canaries.deployed_files() {
            assert!(!path.exists());
        }
    }
}
