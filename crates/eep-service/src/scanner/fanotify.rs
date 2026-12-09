//! Synchronous on-access execution blocking via Linux `fanotify` (`FAN_OPEN_EXEC_PERM`).

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use eep_core::{ScanReport, ScanVerdict};
use thiserror::Error;

/// Bounded audit-event queue capacity for `fanotify` denial logging.
const MAX_PENDING_AUDIT_EVENTS: usize = 256;
/// Maximum concurrent `fanotify` permission-event scans in flight.
const MAX_CONCURRENT_SCANS: usize = 8;

/// Policy controlling timeout, fail-open/fail-closed behavior, and verdict caching for `fanotify`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FanotifyPolicy {
    /// When `true`, scanning errors or timeouts deny execution (`FAN_DENY`); when `false`, they allow (`FAN_ALLOW`).
    pub fail_closed: bool,
    /// Maximum time allowed (including queue + lock wait + scan) before applying `fail_closed`.
    pub timeout: Duration,
    /// Maximum number of `(dev, ino, ctime, policy_gen, masquerade_ext)` entries retained in the verdict cache.
    pub cache_capacity: usize,
}

impl Default for FanotifyPolicy {
    fn default() -> Self {
        Self {
            fail_closed: false,
            timeout: Duration::from_millis(2000),
            cache_capacity: 4096,
        }
    }
}

/// Cache key uniquely identifying an immutable file version, path extension class, and policy generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CacheKey {
    /// Device ID (`st_dev`).
    pub dev: u64,
    /// Inode number (`st_ino`).
    pub ino: u64,
    /// Inode status-change seconds (`st_ctime`).
    pub ctime_sec: i64,
    /// Inode status-change nanoseconds (`st_ctime_nsec`).
    pub ctime_nsec: i64,
    /// Monotonic policy/feed generation counter invalidated on rule or feed updates.
    pub policy_gen: u64,
    /// Whether the invoked path has a non-executable extension (for ELF masquerading heuristics).
    pub masquerade_ext: bool,
}

/// Cached or freshly computed `fanotify` execution verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FanotifyDecision {
    /// Allow binary execution (`FAN_ALLOW`).
    Allow,
    /// Deny binary execution (`FAN_DENY` -> `EPERM` in caller).
    Deny {
        /// Matched rule or heuristic name, if known.
        rule_name: Option<String>,
        /// Hex-encoded SHA-256 digest of the denied binary (empty on fail-closed timeout).
        sha256: String,
    },
}

/// Bounded LRU-like cache of `(dev, ino, ctime, policy_gen, masquerade_ext)` execution scan verdicts.
#[derive(Debug)]
pub struct VerdictCache {
    capacity: usize,
    entries: HashMap<CacheKey, FanotifyDecision>,
    order: VecDeque<CacheKey>,
}

impl VerdictCache {
    /// Creates a new verdict cache holding at most `capacity` entries.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    /// Returns a cached decision for `key` and promotes it as most recently used.
    pub fn get(&mut self, key: &CacheKey) -> Option<&FanotifyDecision> {
        if self.entries.contains_key(key) {
            if let Some(pos) = self.order.iter().position(|k| k == key) {
                self.order.remove(pos);
            }
            self.order.push_back(*key);
            self.entries.get(key)
        } else {
            None
        }
    }

    /// Inserts or updates a decision for `key`, evicting the oldest entry if at capacity.
    pub fn insert(&mut self, key: CacheKey, decision: FanotifyDecision) {
        if self.entries.contains_key(&key) {
            if let Some(pos) = self.order.iter().position(|k| k == &key) {
                self.order.remove(pos);
            }
        } else if self.entries.len() >= self.capacity
            && let Some(oldest) = self.order.pop_front()
        {
            self.entries.remove(&oldest);
        }
        self.order.push_back(key);
        self.entries.insert(key, decision);
    }

    /// Returns the number of cached entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when the cache contains no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Errors returned when initializing `fanotify` synchronous execution blocking.
#[derive(Debug, Error)]
pub enum FanotifyError {
    /// `fanotify` is only supported on Linux.
    #[error("fanotify execution blocking is only supported on Linux")]
    UnsupportedPlatform,
    /// Failed to initialize the `fanotify` file descriptor (e.g., missing `CAP_SYS_ADMIN`).
    #[error("failed to initialize fanotify: {0}")]
    InitFailed(String),
    /// Failed to mark a target mountpoint/filesystem for `FAN_OPEN_EXEC_PERM`.
    #[error("failed to mark mountpoint {path}: {reason}")]
    MarkFailed {
        /// Directory whose mountpoint/filesystem could not be marked.
        path: String,
        /// Underlying OS error string.
        reason: String,
    },
}

/// Background handle for the active `fanotify` watcher thread.
pub struct FanotifyHandle {
    shutdown: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
    audit_thread: Option<std::thread::JoinHandle<()>>,
}

impl std::fmt::Debug for FanotifyHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FanotifyHandle")
            .field("shutdown", &self.shutdown.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl FanotifyHandle {
    /// Signals the `fanotify` event loop to exit and waits for the worker thread to finish.
    pub fn shutdown(self) {
        drop(self);
    }
}

impl Drop for FanotifyHandle {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
        if let Some(audit_handle) = self.audit_thread.take() {
            let _ = audit_handle.join();
        }
    }
}

/// Returns `true` if `candidate` resides inside any directory in `watch_dirs`.
#[must_use]
pub fn is_within_watched_dirs(candidate: &Path, watch_dirs: &[PathBuf]) -> bool {
    watch_dirs.iter().any(|dir| candidate.starts_with(dir))
}

/// Evaluates a timed scan outcome, returning `(decision, cacheable)`:
/// only completed successful scan reports are marked cacheable so transient timeouts or I/O
/// errors are never persisted into the verdict cache.
#[must_use]
pub fn evaluate_timed_scan(
    result: Option<std::io::Result<ScanReport>>,
    policy: &FanotifyPolicy,
) -> (FanotifyDecision, bool) {
    if let Some(Ok(report)) = result {
        let decision = match report.verdict {
            ScanVerdict::Malicious => FanotifyDecision::Deny {
                rule_name: report.rule_name,
                sha256: report.sha256,
            },
            ScanVerdict::Clean => FanotifyDecision::Allow,
        };
        (decision, true)
    } else {
        let decision = if policy.fail_closed {
            FanotifyDecision::Deny {
                rule_name: Some("Fanotify.TimeoutOrScanError".to_owned()),
                sha256: String::new(),
            }
        } else {
            FanotifyDecision::Allow
        };
        (decision, false)
    }
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use std::collections::HashSet;
    use std::fs::File;
    use std::os::fd::{AsFd as _, AsRawFd as _};
    use std::os::unix::fs::MetadataExt as _;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicU64;

    use eep_core::{AlertSeverity, EventKind, SecurityEvent};
    use jiff::Timestamp;
    use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
    use nix::sys::fanotify::{
        EventFFlags, Fanotify, FanotifyEvent, FanotifyResponse, InitFlags, MarkFlags, MaskFlags,
        Response,
    };
    use tokio::sync::{RwLock, Semaphore};
    use tracing::{debug, info, warn};
    use uuid::Uuid;

    use super::{
        Arc, AtomicBool, CacheKey, FanotifyDecision, FanotifyError, FanotifyHandle, FanotifyPolicy,
        MAX_CONCURRENT_SCANS, MAX_PENDING_AUDIT_EVENTS, Ordering, Path, PathBuf, VerdictCache,
        evaluate_timed_scan, is_within_watched_dirs,
    };
    use crate::feeds::ThreatIndex;
    use crate::scanner::engine::{has_non_exec_extension, scan_reader_with_yara};
    use crate::scanner::yara::YaraRuleSet;
    use crate::store::Store;

    struct FanotifyCleanupGuard {
        active_flag: Arc<AtomicBool>,
        fanotify: Arc<Fanotify>,
    }

    impl Drop for FanotifyCleanupGuard {
        fn drop(&mut self) {
            let _ = self.fanotify.mark(
                MarkFlags::FAN_MARK_FLUSH | MarkFlags::FAN_MARK_FILESYSTEM,
                MaskFlags::empty(),
                nix::fcntl::AT_FDCWD,
                None::<&Path>,
            );
            let _ = self.fanotify.mark(
                MarkFlags::FAN_MARK_FLUSH | MarkFlags::FAN_MARK_MOUNT,
                MaskFlags::empty(),
                nix::fcntl::AT_FDCWD,
                None::<&Path>,
            );
            self.active_flag.store(false, Ordering::Relaxed);
        }
    }

    /// Starts the Linux `fanotify` (`FAN_OPEN_EXEC_PERM`) synchronous execution blocker.
    ///
    /// # Errors
    ///
    /// Returns [`FanotifyError`] if `fanotify_init` fails (e.g., missing `CAP_SYS_ADMIN`),
    /// if no watch directories can be marked, or if marking fails.
    #[expect(
        clippy::too_many_arguments,
        reason = "monitor requires explicit policy, threat index, store, health flag, and runtime handle"
    )]
    pub fn start_fanotify_monitor(
        watch_dirs: Vec<PathBuf>,
        policy: FanotifyPolicy,
        threats: Arc<RwLock<ThreatIndex>>,
        yara_rules: Arc<YaraRuleSet>,
        store: Store,
        policy_gen: Arc<AtomicU64>,
        active_flag: &Arc<AtomicBool>,
        runtime_handle: tokio::runtime::Handle,
    ) -> Result<FanotifyHandle, FanotifyError> {
        let fanotify = Fanotify::init(
            InitFlags::FAN_CLOEXEC | InitFlags::FAN_CLASS_CONTENT | InitFlags::FAN_NONBLOCK,
            EventFFlags::O_RDONLY | EventFFlags::O_LARGEFILE | EventFFlags::O_CLOEXEC,
        )
        .map_err(|err| FanotifyError::InitFailed(err.to_string()))?;

        let canonical_dirs = mark_watch_directories(&fanotify, watch_dirs)?;

        if canonical_dirs.is_empty() {
            return Err(FanotifyError::InitFailed(
                "no accessible watch directories could be marked".to_owned(),
            ));
        }

        let (audit_tx, audit_rx) =
            std::sync::mpsc::sync_channel::<SecurityEvent>(MAX_PENDING_AUDIT_EVENTS);
        let audit_store = store;
        let audit_thread = std::thread::Builder::new()
            .name("eep-fanotify-audit".to_owned())
            .spawn(move || {
                for event in audit_rx {
                    if let Err(err) = audit_store.insert_event(&event) {
                        warn!(
                            error = %err,
                            target = %event.target,
                            "failed to persist fanotify execution_blocked event"
                        );
                    }
                }
            })
            .map_err(|err| {
                active_flag.store(false, Ordering::Relaxed);
                FanotifyError::InitFailed(err.to_string())
            })?;

        let fanotify = Arc::new(fanotify);
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_worker = Arc::clone(&shutdown);
        active_flag.store(true, Ordering::Relaxed);
        let active_guard_flag = Arc::clone(active_flag);
        let fanotify_guard = Arc::clone(&fanotify);

        let thread = std::thread::Builder::new()
            .name("eep-fanotify".to_owned())
            .spawn(move || {
                let _cleanup_guard = FanotifyCleanupGuard {
                    active_flag: active_guard_flag,
                    fanotify: fanotify_guard,
                };
                run_event_loop(
                    &fanotify,
                    &canonical_dirs,
                    policy,
                    &threats,
                    &yara_rules,
                    &audit_tx,
                    &policy_gen,
                    &runtime_handle,
                    &shutdown_worker,
                );
            })
            .map_err(|err| {
                active_flag.store(false, Ordering::Relaxed);
                FanotifyError::InitFailed(err.to_string())
            })?;

        Ok(FanotifyHandle {
            shutdown,
            thread: Some(thread),
            audit_thread: Some(audit_thread),
        })
    }

    fn contains_symlink_component(dir: &Path) -> bool {
        let abs = if dir.is_relative() {
            let Ok(cwd) = std::env::current_dir() else {
                return true;
            };
            cwd.join(dir)
        } else {
            dir.to_path_buf()
        };
        let mut prefix = PathBuf::new();
        for comp in abs.components() {
            prefix.push(comp);
            if matches!(comp, std::path::Component::Normal(_))
                && std::fs::symlink_metadata(&prefix).is_ok_and(|m| m.file_type().is_symlink())
            {
                return true;
            }
        }
        false
    }

    fn mark_watch_directories(
        fanotify: &Fanotify,
        watch_dirs: Vec<PathBuf>,
    ) -> Result<Vec<PathBuf>, FanotifyError> {
        let mut canonical_dirs = Vec::new();
        let mut marked_devs = HashSet::new();
        for dir in watch_dirs {
            let Ok(link_meta) = std::fs::symlink_metadata(&dir) else {
                continue;
            };
            if link_meta.file_type().is_symlink() || !link_meta.is_dir() {
                warn!(dir = %dir.display(), "skipping symlink or non-directory fanotify watch target");
                continue;
            }
            if contains_symlink_component(&dir) {
                warn!(
                    dir = %dir.display(),
                    "skipping watch directory whose path traverses symlinks"
                );
                continue;
            }
            let Ok(canon) = std::fs::canonicalize(&dir) else {
                continue;
            };
            let Ok(meta) = std::fs::metadata(&canon) else {
                continue;
            };
            if marked_devs.insert(meta.dev()) {
                let fs_res = fanotify.mark(
                    MarkFlags::FAN_MARK_ADD | MarkFlags::FAN_MARK_FILESYSTEM,
                    MaskFlags::FAN_OPEN_EXEC_PERM,
                    nix::fcntl::AT_FDCWD,
                    Some(&canon),
                );
                if let Err(err) = fs_res {
                    if matches!(
                        err,
                        nix::errno::Errno::EINVAL | nix::errno::Errno::EOPNOTSUPP
                    ) {
                        fanotify
                            .mark(
                                MarkFlags::FAN_MARK_ADD | MarkFlags::FAN_MARK_MOUNT,
                                MaskFlags::FAN_OPEN_EXEC_PERM,
                                nix::fcntl::AT_FDCWD,
                                Some(&canon),
                            )
                            .map_err(|mount_err| FanotifyError::MarkFailed {
                                path: canon.display().to_string(),
                                reason: mount_err.to_string(),
                            })?;
                    } else {
                        return Err(FanotifyError::MarkFailed {
                            path: canon.display().to_string(),
                            reason: err.to_string(),
                        });
                    }
                }
            }
            info!(dir = %canon.display(), "fanotify FAN_OPEN_EXEC_PERM enabled");
            canonical_dirs.push(canon);
        }
        Ok(canonical_dirs)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "fanotify intake loop dispatches cache misses to bounded async workers"
    )]
    fn run_event_loop(
        fanotify: &Arc<Fanotify>,
        watch_dirs: &[PathBuf],
        policy: FanotifyPolicy,
        threats: &Arc<RwLock<ThreatIndex>>,
        yara_rules: &Arc<YaraRuleSet>,
        audit_tx: &std::sync::mpsc::SyncSender<SecurityEvent>,
        policy_gen: &Arc<AtomicU64>,
        runtime_handle: &tokio::runtime::Handle,
        shutdown: &AtomicBool,
    ) {
        let cache = Arc::new(Mutex::new(VerdictCache::new(policy.cache_capacity)));
        let scan_slots = Arc::new(Semaphore::new(MAX_CONCURRENT_SCANS));
        let self_pid = i32::try_from(std::process::id()).ok();

        while !shutdown.load(Ordering::Relaxed) {
            let mut poll_fds = [PollFd::new(fanotify.as_fd(), PollFlags::POLLIN)];
            match poll(&mut poll_fds, PollTimeout::from(200_u16)) {
                Ok(0) | Err(nix::errno::Errno::EINTR) => continue,
                Ok(_) => {}
                Err(err) => {
                    warn!(error = %err, "fanotify poll error; stopping monitor");
                    break;
                }
            }

            let events = match fanotify.read_events() {
                Ok(events) => events,
                Err(nix::errno::Errno::EAGAIN) => continue,
                Err(err) => {
                    warn!(error = %err, "fanotify read_events failed");
                    continue;
                }
            };

            for event in events {
                dispatch_event(
                    fanotify,
                    event,
                    self_pid,
                    watch_dirs,
                    policy,
                    &cache,
                    &scan_slots,
                    threats,
                    yara_rules,
                    audit_tx,
                    policy_gen,
                    runtime_handle,
                );
            }
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "handles exemptions and cache hits inline while offloading cache misses"
    )]
    fn dispatch_event(
        fanotify: &Arc<Fanotify>,
        event: FanotifyEvent,
        self_pid: Option<i32>,
        watch_dirs: &[PathBuf],
        policy: FanotifyPolicy,
        cache: &Arc<Mutex<VerdictCache>>,
        scan_slots: &Arc<Semaphore>,
        threats: &Arc<RwLock<ThreatIndex>>,
        yara_rules: &Arc<YaraRuleSet>,
        audit_tx: &std::sync::mpsc::SyncSender<SecurityEvent>,
        policy_gen: &Arc<AtomicU64>,
        runtime_handle: &tokio::runtime::Handle,
    ) {
        let Some(fd) = event.fd() else {
            return;
        };

        // 1. Always exempt eep-service's own PID immediately.
        if Some(event.pid()) == self_pid {
            let _ = fanotify.write_response(FanotifyResponse::new(fd, Response::FAN_ALLOW));
            return;
        }

        // 2. Scope blocking to watched directories immediately without blocking intake.
        let proc_link = PathBuf::from(format!("/proc/self/fd/{}", fd.as_raw_fd()));
        let Ok(resolved_path) = std::fs::read_link(&proc_link) else {
            let _ = fanotify.write_response(FanotifyResponse::new(fd, Response::FAN_ALLOW));
            return;
        };
        if !is_within_watched_dirs(&resolved_path, watch_dirs) {
            let _ = fanotify.write_response(FanotifyResponse::new(fd, Response::FAN_ALLOW));
            return;
        }

        let Ok(owned_fd) = fd.try_clone_to_owned() else {
            let resp = if policy.fail_closed {
                Response::FAN_DENY
            } else {
                Response::FAN_ALLOW
            };
            let _ = fanotify.write_response(FanotifyResponse::new(fd, resp));
            return;
        };
        let file = File::from(owned_fd);
        let Ok(meta) = file.metadata() else {
            let _ = fanotify.write_response(FanotifyResponse::new(fd, Response::FAN_ALLOW));
            return;
        };

        let cache_key = CacheKey {
            dev: meta.dev(),
            ino: meta.ino(),
            ctime_sec: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
            policy_gen: policy_gen.load(Ordering::Relaxed),
            masquerade_ext: has_non_exec_extension(&resolved_path),
        };
        if let Ok(mut guard) = cache.lock()
            && let Some(cached) = guard.get(&cache_key).cloned()
        {
            respond_and_record(fanotify, &event, &resolved_path, &cached, audit_tx);
            return;
        }

        // 3. Dispatch cache miss to bounded async workers under a single deadline covering
        // queue wait, threat read-lock acquisition, and file scanning.
        let fanotify_c = Arc::clone(fanotify);
        let cache_c = Arc::clone(cache);
        let slots_c = Arc::clone(scan_slots);
        let threats_c = Arc::clone(threats);
        let yara_c = Arc::clone(yara_rules);
        let audit_tx_c = audit_tx.clone();
        let file_size = meta.len();
        let deadline = tokio::time::Instant::now() + policy.timeout;

        runtime_handle.spawn(async move {
            let timed = tokio::time::timeout_at(deadline, async {
                let permit = slots_c.acquire_owned().await.ok()?;
                let threats_snapshot = threats_c.read().await.clone();
                let scan_path = resolved_path.clone();
                let scan_res = tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    scan_reader_with_yara(file, file_size, &scan_path, &threats_snapshot, &yara_c)
                })
                .await
                .ok()?;
                Some(scan_res)
            })
            .await
            .ok()
            .flatten();

            let (decision, cacheable) = evaluate_timed_scan(timed, &policy);
            if cacheable && let Ok(mut guard) = cache_c.lock() {
                guard.insert(cache_key, decision.clone());
            }
            respond_and_record(&fanotify_c, &event, &resolved_path, &decision, &audit_tx_c);
        });
    }

    fn respond_and_record(
        fanotify: &Fanotify,
        event: &FanotifyEvent,
        resolved_path: &Path,
        decision: &FanotifyDecision,
        audit_tx: &std::sync::mpsc::SyncSender<SecurityEvent>,
    ) {
        let Some(fd) = event.fd() else {
            return;
        };
        let response = match decision {
            FanotifyDecision::Allow => Response::FAN_ALLOW,
            FanotifyDecision::Deny { .. } => Response::FAN_DENY,
        };
        if let Err(err) = fanotify.write_response(FanotifyResponse::new(fd, response)) {
            warn!(error = %err, path = %resolved_path.display(), "failed to write fanotify response");
        }
        if let FanotifyDecision::Deny { rule_name, .. } = decision {
            let target = resolved_path.display().to_string();
            let rule_label = rule_name
                .clone()
                .unwrap_or_else(|| "Fanotify.Policy".to_owned());
            let security_event = SecurityEvent {
                id: Uuid::new_v4(),
                kind: EventKind::ExecutionBlocked,
                severity: AlertSeverity::Critical,
                summary: format!("Blocked execution of malicious binary `{target}` ({rule_label})"),
                target,
                rule_name: Some(rule_label),
                occurred_at: Timestamp::now(),
                process: None,
            };
            if let Err(err) = audit_tx.try_send(security_event) {
                warn!(error = %err, path = %resolved_path.display(), "dropping fanotify execution_blocked audit event");
            }
            debug!(pid = event.pid(), path = %resolved_path.display(), "denied execution via fanotify");
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux_impl::start_fanotify_monitor;

/// Non-Linux stub returning [`FanotifyError::UnsupportedPlatform`].
///
/// # Errors
///
/// Always returns [`FanotifyError::UnsupportedPlatform`].
#[cfg(not(target_os = "linux"))]
pub fn start_fanotify_monitor(
    _watch_dirs: Vec<PathBuf>,
    _policy: FanotifyPolicy,
    _threats: Arc<tokio::sync::RwLock<crate::feeds::ThreatIndex>>,
    _yara_rules: Arc<crate::scanner::yara::YaraRuleSet>,
    _store: crate::store::Store,
    _policy_gen: Arc<std::sync::atomic::AtomicU64>,
    _active_flag: &Arc<AtomicBool>,
    _runtime_handle: tokio::runtime::Handle,
) -> Result<FanotifyHandle, FanotifyError> {
    Err(FanotifyError::UnsupportedPlatform)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdict_cache_evicts_oldest_and_separates_policy_gen_and_ext() {
        let mut cache = VerdictCache::new(2);
        let k1 = CacheKey {
            dev: 1,
            ino: 10,
            ctime_sec: 100,
            ctime_nsec: 0,
            policy_gen: 1,
            masquerade_ext: false,
        };
        let k2 = CacheKey {
            masquerade_ext: true,
            ..k1
        };
        let k3 = CacheKey {
            policy_gen: 2,
            ..k1
        };

        cache.insert(k1, FanotifyDecision::Allow);
        cache.insert(
            k2,
            FanotifyDecision::Deny {
                rule_name: Some("Heuristic.ELF.MasqueradedExtension".to_owned()),
                sha256: "abc".to_owned(),
            },
        );
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.get(&k1), Some(&FanotifyDecision::Allow));

        // Adding k3 evicts k2 (least recently used since k1 was accessed above).
        cache.insert(k3, FanotifyDecision::Allow);
        assert_eq!(cache.len(), 2);
        assert!(cache.get(&k1).is_some());
        assert!(cache.get(&k2).is_none());
        assert!(cache.get(&k3).is_some());
    }

    #[test]
    fn timed_scan_honors_fail_open_and_fail_closed_without_caching_fallbacks() {
        let fail_open = FanotifyPolicy {
            fail_closed: false,
            ..FanotifyPolicy::default()
        };
        let (decision_open, cacheable_open) = evaluate_timed_scan(None, &fail_open);
        assert_eq!(decision_open, FanotifyDecision::Allow);
        assert!(!cacheable_open);

        let fail_closed = FanotifyPolicy {
            fail_closed: true,
            ..FanotifyPolicy::default()
        };
        let (decision_closed, cacheable_closed) = evaluate_timed_scan(
            Some(Err(std::io::Error::other("transient read failure"))),
            &fail_closed,
        );
        assert!(matches!(decision_closed, FanotifyDecision::Deny { .. }));
        assert!(!cacheable_closed);

        let clean_report = ScanReport {
            path: "/home/eep/Downloads/ok".to_owned(),
            sha256: "00".repeat(32),
            file_size: 12,
            verdict: ScanVerdict::Clean,
            rule_name: None,
            quarantined_id: None,
        };
        let (decision_clean, cacheable_clean) =
            evaluate_timed_scan(Some(Ok(clean_report)), &fail_closed);
        assert_eq!(decision_clean, FanotifyDecision::Allow);
        assert!(cacheable_clean);
    }

    #[test]
    fn scopes_paths_to_watched_dirs() {
        let dirs = vec![PathBuf::from("/home/eep/Downloads")];
        assert!(is_within_watched_dirs(
            Path::new("/home/eep/Downloads/payload.bin"),
            &dirs
        ));
        assert!(!is_within_watched_dirs(Path::new("/usr/bin/ls"), &dirs));
    }
}
