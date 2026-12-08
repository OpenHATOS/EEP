//! Btrfs read-only snapshot management, retention enforcement, and file-level rollback.

use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use eep_core::{RollbackRestoreResponse, SnapshotRecord};
use jiff::Timestamp;
use tracing::warn;
use uuid::Uuid;

/// Retention policy governing rolling Btrfs snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetentionPolicy {
    /// Maximum number of retained snapshots (oldest pruned first).
    pub max_snapshots: usize,
    /// Maximum snapshot age in seconds before pruning.
    pub max_age_secs: i64,
    /// Minimum number of newest snapshots always preserved regardless of age.
    pub min_keep: usize,
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self {
            max_snapshots: 24,
            max_age_secs: 7 * 86_400,
            min_keep: 1,
        }
    }
}

/// Returns the IDs of snapshots in `snapshots` that should be pruned according to `policy` at
/// `now`.
#[must_use]
pub fn select_snapshots_to_prune(
    snapshots: &[SnapshotRecord],
    policy: &RetentionPolicy,
    now: Timestamp,
) -> Vec<String> {
    if snapshots.is_empty() {
        return Vec::new();
    }

    let mut ordered: Vec<&SnapshotRecord> = snapshots.iter().collect();
    ordered.sort_by(|a, b| {
        b.created_at
            .cmp(&a.created_at)
            .then_with(|| b.id.cmp(&a.id))
    });

    let keep_floor = policy.min_keep.min(ordered.len());
    let max_keep = policy.max_snapshots.max(keep_floor);
    let now_secs = now.as_second();

    let mut prune = Vec::new();
    for (idx, snap) in ordered.into_iter().enumerate() {
        if idx < keep_floor {
            continue;
        }
        let over_count = idx >= max_keep;
        let age_secs = now_secs.saturating_sub(snap.created_at.as_second());
        let over_age = policy.max_age_secs > 0 && age_secs > policy.max_age_secs;
        if over_count || over_age {
            prune.push(snap.id.clone());
        }
    }
    prune
}

/// Validates that a snapshot identifier is safe (`1..=64` ASCII alphanumeric, `-`, `_`, no leading `.`).
///
/// # Errors
///
/// Returns an error string if the identifier is empty, too long, or contains disallowed characters.
pub fn validate_snapshot_id(id: &str) -> Result<(), String> {
    if id.is_empty() || id.len() > 64 {
        return Err("snapshot ID must be 1..=64 characters".to_owned());
    }
    if id.starts_with('.') {
        return Err("snapshot ID must not start with `.`".to_owned());
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("snapshot ID contains invalid characters".to_owned());
    }
    Ok(())
}

/// Resolves and validates `(snapshot_source_file, safe_target_path)` for restoring a single file
/// from `snapshot_id`, rejecting path traversal and symlinks outside `source_subvol`.
///
/// # Errors
///
/// Returns an error if `snapshot_id` is invalid, `target_path` escapes `source_subvol`, or the
/// snapshot file is not a regular file.
pub fn resolve_restore_paths(
    source_subvol: &Path,
    snapshot_dir: &Path,
    snapshot_id: &str,
    target_path: &Path,
) -> Result<(PathBuf, PathBuf), String> {
    validate_snapshot_id(snapshot_id)?;
    if !target_path.is_absolute() {
        return Err("target path must be absolute".to_owned());
    }

    let canon_subvol = std::fs::canonicalize(source_subvol).map_err(|e| {
        format!(
            "failed to canonicalize source subvolume {}: {e}",
            source_subvol.display()
        )
    })?;

    if let Ok(meta) = std::fs::symlink_metadata(target_path)
        && meta.file_type().is_symlink()
    {
        return Err("refusing to restore over a symbolic link".to_owned());
    }

    let safe_target = if target_path.exists() {
        std::fs::canonicalize(target_path)
            .map_err(|e| format!("failed to canonicalize target path: {e}"))?
    } else {
        let parent = target_path
            .parent()
            .ok_or_else(|| "target path has no parent directory".to_owned())?;
        let file_name = target_path
            .file_name()
            .ok_or_else(|| "target path has no filename".to_owned())?;
        let canon_parent = std::fs::canonicalize(parent)
            .map_err(|e| format!("failed to canonicalize target parent directory: {e}"))?;
        canon_parent.join(file_name)
    };

    let rel_path = safe_target.strip_prefix(&canon_subvol).map_err(|_| {
        format!(
            "target path `{}` is outside snapshotted subvolume `{}`",
            safe_target.display(),
            canon_subvol.display()
        )
    })?;

    if rel_path.as_os_str().is_empty() {
        return Err("target path cannot be the subvolume root itself".to_owned());
    }

    let snap_root = snapshot_dir.join(snapshot_id);
    let canon_snap_root = std::fs::canonicalize(&snap_root)
        .map_err(|e| format!("snapshot root `{}` invalid: {e}", snap_root.display()))?;
    let snap_file = snap_root.join(rel_path);
    let snap_meta = std::fs::symlink_metadata(&snap_file)
        .map_err(|e| format!("snapshot entry `{}` not found: {e}", snap_file.display()))?;
    if !snap_meta.is_file() {
        return Err(format!(
            "snapshot entry `{}` is not a regular file",
            snap_file.display()
        ));
    }
    let canon_snap_file = std::fs::canonicalize(&snap_file)
        .map_err(|e| format!("failed to canonicalize snapshot entry: {e}"))?;
    if canon_snap_file != canon_snap_root.join(rel_path) {
        return Err("snapshot path resolves outside or via symlink within snapshot".to_owned());
    }

    Ok((canon_snap_file, safe_target))
}

/// Manages rolling read-only Btrfs snapshots and file-level rollback for `source_subvol`.
#[derive(Debug, Clone)]
pub struct BtrfsManager {
    source_subvol: PathBuf,
    snapshot_dir: PathBuf,
    policy: RetentionPolicy,
}

impl BtrfsManager {
    /// Creates a new [`BtrfsManager`].
    #[must_use]
    pub const fn new(
        source_subvol: PathBuf,
        snapshot_dir: PathBuf,
        policy: RetentionPolicy,
    ) -> Self {
        Self {
            source_subvol,
            snapshot_dir,
            policy,
        }
    }

    /// Returns `true` if `source_subvol` resides on Btrfs and the `btrfs` CLI is installed.
    #[must_use]
    pub fn is_available(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            is_btrfs_subvolume(&self.source_subvol)
                && dest_on_btrfs(&self.snapshot_dir)
                && btrfs_cli_available()
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    /// Lists all recorded snapshots ordered newest-first.
    ///
    /// # Errors
    ///
    /// Returns an error if the snapshot directory exists and cannot be read.
    pub fn list_snapshots(&self) -> Result<Vec<SnapshotRecord>, String> {
        if !self.snapshot_dir.exists() {
            return Ok(Vec::new());
        }
        let entries = std::fs::read_dir(&self.snapshot_dir)
            .map_err(|e| format!("failed to read snapshot dir: {e}"))?;

        let mut records = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(id) = name.to_str() else {
                continue;
            };
            if validate_snapshot_id(id).is_err() {
                continue;
            }
            let snap_path = entry.path();
            if !std::fs::symlink_metadata(&snap_path).is_ok_and(|m| m.is_dir()) {
                continue;
            }
            if let Some(meta) = self.read_meta(id) {
                records.push(meta);
            } else {
                let fallback_ts = snap_path
                    .metadata()
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|st| Timestamp::try_from(st).ok())
                    .unwrap_or(Timestamp::UNIX_EPOCH);
                records.push(SnapshotRecord {
                    id: id.to_owned(),
                    source_subvolume: self.source_subvol.display().to_string(),
                    snapshot_path: snap_path.display().to_string(),
                    reason: None,
                    created_at: fallback_ts,
                    read_only: true,
                });
            }
        }

        records.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| b.id.cmp(&a.id))
        });
        Ok(records)
    }

    /// Creates a new read-only Btrfs snapshot of `source_subvol` and prunes expired snapshots.
    ///
    /// # Errors
    ///
    /// Returns an error if Btrfs is unavailable or `btrfs subvolume snapshot -r` fails.
    pub fn create_snapshot(&self, reason: Option<String>) -> Result<SnapshotRecord, String> {
        if !self.is_available() {
            return Err(format!(
                "Btrfs snapshot rollback unavailable for `{}`",
                self.source_subvol.display()
            ));
        }

        std::fs::create_dir_all(&self.snapshot_dir)
            .map_err(|e| format!("failed to create snapshot directory: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(
                &self.snapshot_dir,
                std::fs::Permissions::from_mode(0o700),
            );
        }

        let now = Timestamp::now();
        let uuid_str = Uuid::new_v4().simple().to_string();
        let short = uuid_str.get(..4).unwrap_or("0000");
        let id = format!("eep-{}-{short}", now.as_second());
        let snapshot_path = self.snapshot_dir.join(&id);

        let output = Command::new("btrfs")
            .args(["subvolume", "snapshot", "-r"])
            .arg(&self.source_subvol)
            .arg(&snapshot_path)
            .output()
            .map_err(|e| format!("failed to invoke btrfs CLI: {e}"))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!("btrfs snapshot failed: {}", stderr.trim()));
        }

        let record = SnapshotRecord {
            id: id.clone(),
            source_subvolume: self.source_subvol.display().to_string(),
            snapshot_path: snapshot_path.display().to_string(),
            reason,
            created_at: now,
            read_only: true,
        };
        if let Err(err) = self.write_meta(&record) {
            warn!(id = %record.id, error = %err, "failed to persist snapshot metadata sidecar");
        }

        self.enforce_retention();
        Ok(record)
    }

    /// Atomically restores `target_path` from the read-only snapshot `snapshot_id`.
    ///
    /// # Errors
    ///
    /// Returns an error if path validation fails or copying/renaming the file fails.
    pub fn restore_file(
        &self,
        snapshot_id: &str,
        target_path: &Path,
    ) -> Result<RollbackRestoreResponse, String> {
        let (snap_file, safe_target) = resolve_restore_paths(
            &self.source_subvol,
            &self.snapshot_dir,
            snapshot_id,
            target_path,
        )?;

        let parent = safe_target
            .parent()
            .ok_or_else(|| "target path has no parent".to_owned())?;
        let tmp_name = format!(".eep-restore-{}", Uuid::new_v4().simple());
        let tmp_path = parent.join(tmp_name);

        let mut src = std::fs::File::open(&snap_file)
            .map_err(|e| format!("failed to open snapshot file: {e}"))?;
        let mut dst = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| format!("failed to stage restore file: {e}"))?;

        let stage_res = copy_and_apply_metadata(&mut src, &mut dst);
        drop(dst);
        let total_bytes = match stage_res {
            Ok(n) => n,
            Err(err) => {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(err);
            }
        };

        if let Err(err) = std::fs::rename(&tmp_path, &safe_target) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(format!("failed to move restored file into place: {err}"));
        }

        Ok(RollbackRestoreResponse {
            snapshot_id: snapshot_id.to_owned(),
            restored_path: safe_target.display().to_string(),
            bytes_restored: total_bytes,
        })
    }

    fn enforce_retention(&self) {
        let Ok(records) = self.list_snapshots() else {
            return;
        };
        let to_prune = select_snapshots_to_prune(&records, &self.policy, Timestamp::now());
        for id in to_prune {
            if validate_snapshot_id(&id).is_err() {
                continue;
            }
            let snap_path = self.snapshot_dir.join(&id);
            let output = Command::new("btrfs")
                .args(["subvolume", "delete"])
                .arg(&snap_path)
                .output();
            match output {
                Ok(out) if out.status.success() => {
                    let _ = std::fs::remove_file(self.meta_path(&id));
                }
                Ok(out) => {
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    warn!(id = %id, error = %stderr.trim(), "failed to prune Btrfs snapshot");
                }
                Err(err) => {
                    warn!(id = %id, error = %err, "failed to invoke btrfs delete during prune");
                }
            }
        }
    }

    fn meta_path(&self, id: &str) -> PathBuf {
        self.snapshot_dir.join(format!(".{id}.meta.json"))
    }

    fn write_meta(&self, record: &SnapshotRecord) -> Result<(), String> {
        let json = serde_json::to_vec_pretty(record).map_err(|e| format!("serialize meta: {e}"))?;
        let path = self.meta_path(&record.id);
        std::fs::write(&path, json).map_err(|e| format!("write meta: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }

    fn read_meta(&self, id: &str) -> Option<SnapshotRecord> {
        let bytes = std::fs::read(self.meta_path(id)).ok()?;
        serde_json::from_slice(&bytes).ok()
    }
}

#[cfg(target_os = "linux")]
fn is_btrfs_subvolume(path: &Path) -> bool {
    if !path.is_dir() {
        return false;
    }
    let Ok(out) = Command::new("stat")
        .args(["-f", "-c", "%T"])
        .arg(path)
        .output()
    else {
        return false;
    };
    out.status.success() && String::from_utf8_lossy(&out.stdout).trim() == "btrfs"
}

#[cfg(target_os = "linux")]
fn dest_on_btrfs(path: &Path) -> bool {
    let mut cursor = Some(path);
    while let Some(p) = cursor {
        if p.exists() {
            return is_btrfs_subvolume(p);
        }
        cursor = p.parent();
    }
    false
}

fn copy_and_apply_metadata(
    src: &mut std::fs::File,
    dst: &mut std::fs::File,
) -> Result<u64, String> {
    let mut buf = [0_u8; 8192];
    let mut total_bytes = 0_u64;
    loop {
        let n = src
            .read(&mut buf)
            .map_err(|e| format!("failed to read snapshot file: {e}"))?;
        if n == 0 {
            break;
        }
        if let Some(chunk) = buf.get(..n) {
            dst.write_all(chunk)
                .map_err(|e| format!("failed to write staged restore file: {e}"))?;
            total_bytes = total_bytes.saturating_add(n as u64);
        }
    }
    dst.sync_all()
        .map_err(|e| format!("failed to sync staged restore file: {e}"))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, fchown};
        let snap_meta = src
            .metadata()
            .map_err(|e| format!("failed to inspect snapshot file metadata: {e}"))?;
        dst.set_permissions(snap_meta.permissions())
            .map_err(|e| format!("failed to apply permissions on staged restore file: {e}"))?;
        let _ = fchown(dst, Some(snap_meta.uid()), Some(snap_meta.gid()));
    }
    Ok(total_bytes)
}

#[cfg(target_os = "linux")]
fn btrfs_cli_available() -> bool {
    Command::new("btrfs")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snap(id: &str, secs: i64) -> SnapshotRecord {
        SnapshotRecord {
            id: id.to_owned(),
            source_subvolume: "/home".to_owned(),
            snapshot_path: format!("/var/lib/eep/snapshots/{id}"),
            reason: None,
            created_at: Timestamp::from_second(secs).expect("valid timestamp"),
            read_only: true,
        }
    }

    #[test]
    fn retention_policy_prunes_by_count_and_age_respecting_min_keep() {
        let now = Timestamp::from_second(1_000_000).expect("now");
        let policy = RetentionPolicy {
            max_snapshots: 2,
            max_age_secs: 1_000,
            min_keep: 1,
        };

        let snaps = vec![
            snap("snap-old-3", 990_000),
            snap("snap-fresh-1", 999_900),
            snap("snap-old-2", 999_500),
        ];

        // Sorted newest-first: snap-fresh-1 (idx 0, keep), snap-old-2 (idx 1, keep), snap-old-3 (idx 2, prune).
        let pruned = select_snapshots_to_prune(&snaps, &policy, now);
        assert_eq!(pruned, vec!["snap-old-3".to_owned()]);

        // When all snapshots are expired, min_keep=1 still preserves the newest one.
        let all_old = vec![snap("old-a", 100), snap("old-b", 200)];
        let pruned_old = select_snapshots_to_prune(&all_old, &policy, now);
        assert_eq!(pruned_old, vec!["old-a".to_owned()]);
    }

    #[test]
    fn validates_snapshot_ids() {
        assert!(validate_snapshot_id("eep-1733660000-a1b2").is_ok());
        assert!(validate_snapshot_id("..").is_err());
        assert!(validate_snapshot_id(".hidden").is_err());
        assert!(validate_snapshot_id("foo/bar").is_err());
        assert!(validate_snapshot_id("").is_err());
    }

    #[test]
    fn restores_file_from_snapshot_and_rejects_traversal() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let subvol = tmp.path().join("home");
        let docs = subvol.join("eep").join("Documents");
        let snap_dir = tmp.path().join("snapshots");
        let snap_docs = snap_dir.join("eep-100-abcd").join("eep").join("Documents");
        std::fs::create_dir_all(&docs).expect("mkdir docs");
        std::fs::create_dir_all(&snap_docs).expect("mkdir snap docs");

        let target_file = docs.join("report.txt");
        let snap_file = snap_docs.join("report.txt");
        std::fs::write(&snap_file, b"clean original content").expect("write snap");
        std::fs::write(&target_file, b"ENCRYPTED GARBAGE").expect("write encrypted");

        let mgr = BtrfsManager::new(subvol.clone(), snap_dir, RetentionPolicy::default());
        let res = mgr
            .restore_file("eep-100-abcd", &target_file)
            .expect("restore ok");
        assert_eq!(res.bytes_restored, 22);
        assert_eq!(
            std::fs::read(&target_file).expect("read restored"),
            b"clean original content"
        );

        let outside = tmp.path().join("etc_passwd");
        std::fs::write(&outside, b"x").expect("write outside");
        assert!(mgr.restore_file("eep-100-abcd", &outside).is_err());
    }
}
