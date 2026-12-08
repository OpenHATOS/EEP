//! Periodic Linux persistence foothold auditor (`systemd`, autostart, `cron`, `ld.so.preload`, `SSH`, shell profiles).

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use eep_core::{AlertSeverity, EventKind, PersistenceEntry, PersistenceVector, SecurityEvent};
use jiff::Timestamp;
use sha2::{Digest as _, Sha256};
use tokio::sync::watch;
use uuid::Uuid;

use crate::store::Store;

/// Maximum bytes read from a single persistence artifact when hashing (`256 KiB`).
const MAX_PERSISTENCE_FILE_BYTES: u64 = 256 * 1024;
/// Maximum directory recursion depth under a persistence directory.
const MAX_SCAN_DEPTH: usize = 3;

/// Configurable filesystem roots scanned by the Linux persistence auditor.
#[derive(Debug, Clone)]
pub struct PersistenceRoots {
    /// Directories holding `systemd` unit or timer files.
    pub systemd_dirs: Vec<PathBuf>,
    /// Directories holding XDG `.desktop` autostart files.
    pub autostart_dirs: Vec<PathBuf>,
    /// Files or directories holding `cron` schedules.
    pub cron_paths: Vec<PathBuf>,
    /// Dynamic linker preload files (e.g., `/etc/ld.so.preload`).
    pub ld_preload_paths: Vec<PathBuf>,
    /// OpenSSH `authorized_keys` files.
    pub ssh_authorized_keys: Vec<PathBuf>,
    /// Shell startup profile files or directories (`/etc/profile.d`).
    pub shell_profile_paths: Vec<PathBuf>,
}

impl PersistenceRoots {
    /// Builds persistence roots for the live Linux host (`/`).
    #[must_use]
    pub fn system_default() -> Self {
        Self::for_root(Path::new("/"))
    }

    /// Builds persistence roots anchored at `root` (useful for isolated unit tests).
    #[must_use]
    pub fn for_root(root: &Path) -> Self {
        let mut home_dirs = Vec::new();
        let root_home = root.join("root");
        if root_home.is_dir() {
            home_dirs.push(root_home);
        }
        let home_parent = root.join("home");
        if let Ok(entries) = fs::read_dir(&home_parent) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    home_dirs.push(path);
                }
            }
        }
        home_dirs.sort();

        let mut systemd_dirs = vec![
            root.join("etc/systemd/system"),
            root.join("etc/systemd/user"),
        ];
        let mut autostart_dirs = vec![root.join("etc/xdg/autostart")];
        let mut ssh_authorized_keys = Vec::new();
        let mut shell_profile_paths = vec![
            root.join("etc/profile"),
            root.join("etc/profile.d"),
            root.join("etc/bash.bashrc"),
            root.join("etc/bashrc"),
        ];

        for home in &home_dirs {
            systemd_dirs.push(home.join(".config/systemd/user"));
            autostart_dirs.push(home.join(".config/autostart"));
            ssh_authorized_keys.push(home.join(".ssh/authorized_keys"));
            shell_profile_paths.push(home.join(".bashrc"));
            shell_profile_paths.push(home.join(".bash_profile"));
            shell_profile_paths.push(home.join(".profile"));
            shell_profile_paths.push(home.join(".zshrc"));
        }

        let cron_paths = vec![
            root.join("etc/crontab"),
            root.join("etc/cron.d"),
            root.join("etc/cron.daily"),
            root.join("etc/cron.hourly"),
            root.join("etc/cron.weekly"),
            root.join("etc/cron.monthly"),
            root.join("var/spool/cron"),
        ];
        let ld_preload_paths = vec![root.join("etc/ld.so.preload")];

        Self {
            systemd_dirs,
            autostart_dirs,
            cron_paths,
            ld_preload_paths,
            ssh_authorized_keys,
            shell_profile_paths,
        }
    }
}

/// Difference detected between a stored baseline and the latest persistence scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistenceChange {
    /// Whether the artifact is newly added or modified.
    pub kind: PersistenceChangeKind,
    /// Current persistence artifact metadata.
    pub entry: PersistenceEntry,
}

/// Kind of change observed for a persistence artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersistenceChangeKind {
    /// New persistence artifact not present in the previous baseline.
    Added,
    /// Existing persistence artifact whose `SHA-256` digest changed.
    Modified,
}

/// Maps a [`PersistenceVector`] to a [`SecurityEvent`] severity level.
#[must_use]
pub const fn severity_for_vector(vector: PersistenceVector) -> AlertSeverity {
    match vector {
        PersistenceVector::LdPreload | PersistenceVector::SshAuthorizedKey => {
            AlertSeverity::Critical
        }
        PersistenceVector::SystemdUnit
        | PersistenceVector::UserAutostart
        | PersistenceVector::CronJob => AlertSeverity::High,
        PersistenceVector::ShellProfile => AlertSeverity::Medium,
    }
}

/// Scans all configured Linux persistence vectors and returns sorted entries.
#[must_use]
pub fn scan_persistence_vectors(roots: &PersistenceRoots, now: Timestamp) -> Vec<PersistenceEntry> {
    let mut entries = Vec::new();
    let vector_sets: [(PersistenceVector, &[PathBuf]); 6] = [
        (PersistenceVector::SystemdUnit, &roots.systemd_dirs),
        (PersistenceVector::UserAutostart, &roots.autostart_dirs),
        (PersistenceVector::CronJob, &roots.cron_paths),
        (PersistenceVector::LdPreload, &roots.ld_preload_paths),
        (
            PersistenceVector::SshAuthorizedKey,
            &roots.ssh_authorized_keys,
        ),
        (PersistenceVector::ShellProfile, &roots.shell_profile_paths),
    ];

    for (vector, paths) in vector_sets {
        for path in paths {
            collect_path(path, vector, now, 0, &mut entries);
        }
    }

    entries.sort_by(|a, b| a.path.cmp(&b.path));
    entries.dedup_by(|a, b| a.path == b.path);
    entries
}

/// Compares `current` persistence artifacts against `baseline` and returns additions/modifications.
#[must_use]
pub fn diff_persistence(
    baseline: &[PersistenceEntry],
    current: &[PersistenceEntry],
) -> Vec<PersistenceChange> {
    let by_path: HashMap<&str, &str> = baseline
        .iter()
        .map(|entry| (entry.path.as_str(), entry.sha256.as_str()))
        .collect();

    let mut changes = Vec::new();
    for entry in current {
        match by_path.get(entry.path.as_str()) {
            None => changes.push(PersistenceChange {
                kind: PersistenceChangeKind::Added,
                entry: entry.clone(),
            }),
            Some(&prev_hash) if prev_hash != entry.sha256 => changes.push(PersistenceChange {
                kind: PersistenceChangeKind::Modified,
                entry: entry.clone(),
            }),
            Some(_) => {}
        }
    }
    changes
}

/// Performs one persistence audit pass against `store`, returning the number of alerts emitted.
pub fn audit_once(store: &Store, roots: &PersistenceRoots) -> usize {
    let now = Timestamp::now();
    let current = scan_persistence_vectors(roots, now);
    let baseline = match store.list_persistence_baseline() {
        Ok(entries) => entries,
        Err(err) => {
            tracing::warn!(error = %err, "failed to load persistence baseline");
            return 0;
        }
    };

    if baseline.is_empty() {
        if let Err(err) = store.replace_persistence_baseline(&current) {
            tracing::warn!(error = %err, "failed to initialize persistence baseline");
        } else {
            tracing::info!(
                entries = current.len(),
                "initialized Linux persistence baseline"
            );
        }
        return 0;
    }

    let changes = diff_persistence(&baseline, &current);
    let mut emitted = 0usize;
    for change in &changes {
        let verb = match change.kind {
            PersistenceChangeKind::Added => "added",
            PersistenceChangeKind::Modified => "modified",
        };
        let event = SecurityEvent {
            id: Uuid::new_v4(),
            kind: EventKind::PersistenceChanged,
            severity: severity_for_vector(change.entry.vector),
            summary: format!(
                "Linux persistence foothold {verb} ({}): {}",
                change.entry.vector, change.entry.summary
            ),
            target: change.entry.path.clone(),
            rule_name: Some(format!("persistence_{}", change.entry.vector)),
            occurred_at: now,
            process: None,
        };
        if let Err(err) = store.insert_event(&event) {
            tracing::warn!(error = %err, path = %change.entry.path, "failed to store persistence event");
        } else {
            emitted += 1;
        }
    }

    if (!changes.is_empty() || current.len() != baseline.len())
        && let Err(err) = store.replace_persistence_baseline(&current)
    {
        tracing::warn!(error = %err, "failed to update persistence baseline");
    }

    emitted
}

/// Runs the periodic Linux persistence foothold auditor until `shutdown_rx` signals `true`.
pub async fn run_persistence_auditor(
    store: Store,
    interval: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let store_init = store.clone();
    let _ = tokio::task::spawn_blocking(move || {
        audit_once(&store_init, &PersistenceRoots::system_default());
    })
    .await;

    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    ticker.tick().await;

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = ticker.tick() => {
                let store_tick = store.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    audit_once(&store_tick, &PersistenceRoots::system_default());
                })
                .await;
            }
        }
    }
}

fn collect_path(
    path: &Path,
    vector: PersistenceVector,
    now: Timestamp,
    depth: usize,
    out: &mut Vec<PersistenceEntry>,
) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() {
        return;
    }
    if meta.is_file() {
        if !matches_vector_filename(path, vector) {
            return;
        }
        if let Some(entry) = inspect_file(path, vector, now) {
            out.push(entry);
        }
        return;
    }
    if meta.is_dir() && depth < MAX_SCAN_DEPTH {
        let Ok(read_dir) = fs::read_dir(path) else {
            return;
        };
        for child in read_dir.flatten() {
            collect_path(&child.path(), vector, now, depth + 1, out);
        }
    }
}

fn matches_vector_filename(path: &Path, vector: PersistenceVector) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if name.starts_with('.')
        && !matches!(
            vector,
            PersistenceVector::ShellProfile | PersistenceVector::SshAuthorizedKey
        )
    {
        return false;
    }
    match vector {
        PersistenceVector::SystemdUnit => path.extension().is_some_and(|ext| {
            ext == "service" || ext == "timer" || ext == "socket" || ext == "path"
        }),
        PersistenceVector::UserAutostart => path.extension().is_some_and(|ext| ext == "desktop"),
        PersistenceVector::CronJob
        | PersistenceVector::LdPreload
        | PersistenceVector::SshAuthorizedKey
        | PersistenceVector::ShellProfile => true,
    }
}

fn inspect_file(
    path: &Path,
    vector: PersistenceVector,
    now: Timestamp,
) -> Option<PersistenceEntry> {
    let file = File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take(MAX_PERSISTENCE_FILE_BYTES)
        .read_to_end(&mut buf)
        .ok()?;
    let digest = hex::encode(Sha256::digest(&buf));
    let summary = summarize_artifact(&buf, vector);
    Some(PersistenceEntry {
        vector,
        path: path.to_string_lossy().into_owned(),
        sha256: digest,
        summary,
        detected_at: now,
    })
}

fn summarize_artifact(bytes: &[u8], vector: PersistenceVector) -> String {
    let text = String::from_utf8_lossy(bytes);
    if matches!(
        vector,
        PersistenceVector::SystemdUnit | PersistenceVector::UserAutostart
    ) && let Some(exec_line) = text
        .lines()
        .map(str::trim)
        .find(|line| line.starts_with("Exec=") || line.starts_with("ExecStart="))
    {
        return truncate_summary(exec_line);
    }
    let non_empty_lines = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .count();
    format!("{non_empty_lines} active line(s), {} byte(s)", bytes.len())
}

fn truncate_summary(raw: &str) -> String {
    const MAX_LEN: usize = 120;
    if raw.chars().count() <= MAX_LEN {
        raw.to_owned()
    } else {
        let prefix: String = raw.chars().take(MAX_LEN - 3).collect();
        format!("{prefix}...")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scans_and_diffs_persistence_vectors() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();

        let autostart_dir = root.join("home/alice/.config/autostart");
        fs::create_dir_all(&autostart_dir).expect("create autostart dir");
        let desktop_path = autostart_dir.join("updater.desktop");
        fs::write(
            &desktop_path,
            "[Desktop Entry]\nType=Application\nExec=/usr/bin/updater\n",
        )
        .expect("write initial desktop");

        let etc_dir = root.join("etc");
        fs::create_dir_all(&etc_dir).expect("create etc");
        let ld_preload = etc_dir.join("ld.so.preload");
        fs::write(&ld_preload, "").expect("write empty ld.so.preload");

        let roots = PersistenceRoots::for_root(root);
        let store = Store::open_in_memory().expect("in-memory store");

        // First pass initializes baseline silently.
        assert_eq!(audit_once(&store, &roots), 0);
        assert_eq!(
            store.list_persistence_baseline().expect("baseline").len(),
            2
        );

        // Modify ld.so.preload and add a systemd user service.
        fs::write(&ld_preload, "/tmp/libhook.so\n").expect("modify ld.so.preload");
        let user_systemd = root.join("home/alice/.config/systemd/user");
        fs::create_dir_all(&user_systemd).expect("create systemd user dir");
        fs::write(
            user_systemd.join("backdoor.service"),
            "[Service]\nExecStart=/tmp/backdoor\n",
        )
        .expect("write backdoor.service");

        assert_eq!(audit_once(&store, &roots), 2);
        let events = store.list_events(10).expect("list events");
        assert_eq!(events.len(), 2);
        assert!(
            events
                .iter()
                .all(|ev| ev.kind == EventKind::PersistenceChanged)
        );
        assert!(events.iter().any(|ev| {
            ev.severity == AlertSeverity::Critical && ev.target.ends_with("ld.so.preload")
        }));
        assert!(events.iter().any(|ev| {
            ev.severity == AlertSeverity::High && ev.target.ends_with("backdoor.service")
        }));

        // Subsequent unchanged pass emits zero new alerts.
        assert_eq!(audit_once(&store, &roots), 0);
    }
}
