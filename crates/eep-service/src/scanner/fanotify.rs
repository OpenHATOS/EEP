//! Synchronous on-access execution blocking via Linux `fanotify` (`FAN_OPEN_EXEC_PERM`).

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::Duration;

use eep_core::{ScanReport, ScanVerdict};
use thiserror::Error;

/// Policy controlling timeout, fail-open/fail-closed behavior, and verdict caching for `fanotify`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FanotifyPolicy {
    /// When `true`, scanning errors or timeouts deny execution (`FAN_DENY`); when `false`, they allow (`FAN_ALLOW`).
    pub fail_closed: bool,
    /// Maximum time allowed to scan a binary before applying `fail_closed`.
    pub timeout: Duration,
    /// Maximum number of `(dev, ino, ctime, policy_gen)` entries retained in the verdict cache.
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

/// Cache key uniquely identifying an immutable file version under a specific policy generation.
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

/// Bounded LRU-like cache of `(dev, ino, ctime, policy_gen)` execution scan verdicts.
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
    /// Failed to mark a target mountpoint for `FAN_OPEN_EXEC_PERM`.
    #[error("failed to mark mountpoint {path}: {reason}")]
    MarkFailed {
        /// Directory whose mountpoint could not be marked.
        path: String,
        /// Underlying OS error string.
        reason: String,
    },
}

/// Background handle for the active `fanotify` watcher thread.
pub struct FanotifyHandle {
    shutdown: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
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
    pub fn shutdown(mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

/// Returns `true` if `candidate` resides inside any directory in `watch_dirs`.
#[must_use]
pub fn is_within_watched_dirs(candidate: &Path, watch_dirs: &[PathBuf]) -> bool {
    watch_dirs.iter().any(|dir| candidate.starts_with(dir))
}

/// Converts a [`ScanReport`] (or scan error/timeout) into a [`FanotifyDecision`] honoring `policy`.
#[must_use]
pub fn decision_from_scan(
    result: Result<std::io::Result<ScanReport>, mpsc::RecvTimeoutError>,
    policy: &FanotifyPolicy,
) -> FanotifyDecision {
    match result {
        Ok(Ok(report)) => match report.verdict {
            ScanVerdict::Malicious => FanotifyDecision::Deny {
                rule_name: report.rule_name,
                sha256: report.sha256,
            },
            ScanVerdict::Clean => FanotifyDecision::Allow,
        },
        Ok(Err(_)) | Err(_) => {
            if policy.fail_closed {
                FanotifyDecision::Deny {
                    rule_name: Some("Fanotify.TimeoutOrScanError".to_owned()),
                    sha256: String::new(),
                }
            } else {
                FanotifyDecision::Allow
            }
        }
    }
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use std::collections::HashSet;
    use std::fs::File;
    use std::os::fd::{AsFd as _, AsRawFd as _};
    use std::os::unix::fs::MetadataExt as _;
    use std::sync::atomic::AtomicU64;

    use eep_core::{AlertSeverity, EventKind, SecurityEvent};
    use jiff::Timestamp;
    use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
    use nix::sys::fanotify::{
        EventFFlags, Fanotify, FanotifyEvent, FanotifyResponse, InitFlags, MarkFlags, MaskFlags,
        Response,
    };
    use tokio::sync::RwLock;
    use tracing::{debug, info, warn};
    use uuid::Uuid;

    use super::{
        Arc, AtomicBool, CacheKey, FanotifyDecision, FanotifyError, FanotifyHandle, FanotifyPolicy,
        Ordering, Path, PathBuf, VerdictCache, decision_from_scan, is_within_watched_dirs, mpsc,
    };
    use crate::feeds::ThreatIndex;
    use crate::scanner::engine::scan_reader_with_yara;
    use crate::scanner::yara::YaraRuleSet;
    use crate::store::Store;

    /// Starts the Linux `fanotify` (`FAN_OPEN_EXEC_PERM`) synchronous execution blocker.
    ///
    /// # Errors
    ///
    /// Returns [`FanotifyError`] if `fanotify_init` fails (e.g., missing `CAP_SYS_ADMIN`)
    /// or if marking target mountpoints fails.
    pub fn start_fanotify_monitor(
        watch_dirs: Vec<PathBuf>,
        policy: FanotifyPolicy,
        threats: Arc<RwLock<ThreatIndex>>,
        yara_rules: Arc<YaraRuleSet>,
        store: Store,
        policy_gen: Arc<AtomicU64>,
        runtime_handle: tokio::runtime::Handle,
    ) -> Result<FanotifyHandle, FanotifyError> {
        let fanotify = Fanotify::init(
            InitFlags::FAN_CLOEXEC | InitFlags::FAN_CLASS_CONTENT | InitFlags::FAN_NONBLOCK,
            EventFFlags::O_RDONLY | EventFFlags::O_LARGEFILE | EventFFlags::O_CLOEXEC,
        )
        .map_err(|err| FanotifyError::InitFailed(err.to_string()))?;

        let mut canonical_dirs = Vec::new();
        let mut marked_devs = HashSet::new();
        for dir in watch_dirs {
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
                    None::<i32>,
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
                                None::<i32>,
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

        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_worker = Arc::clone(&shutdown);
        let thread = std::thread::Builder::new()
            .name("eep-fanotify".to_owned())
            .spawn(move || {
                run_event_loop(
                    &fanotify,
                    &canonical_dirs,
                    policy,
                    &threats,
                    &yara_rules,
                    &store,
                    &policy_gen,
                    &runtime_handle,
                    &shutdown_worker,
                );
            })
            .map_err(|err| FanotifyError::InitFailed(err.to_string()))?;

        Ok(FanotifyHandle {
            shutdown,
            thread: Some(thread),
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "fanotify worker needs explicit runtime, policy, cache, and store handles"
    )]
    fn run_event_loop(
        fanotify: &Fanotify,
        watch_dirs: &[PathBuf],
        policy: FanotifyPolicy,
        threats: &Arc<RwLock<ThreatIndex>>,
        yara_rules: &Arc<YaraRuleSet>,
        store: &Store,
        policy_gen: &Arc<AtomicU64>,
        runtime_handle: &tokio::runtime::Handle,
        shutdown: &AtomicBool,
    ) {
        let mut cache = VerdictCache::new(policy.cache_capacity);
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
                handle_event(
                    fanotify,
                    &event,
                    self_pid,
                    watch_dirs,
                    &policy,
                    &mut cache,
                    threats,
                    yara_rules,
                    store,
                    policy_gen,
                    runtime_handle,
                );
            }
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "single permission-event evaluator passing explicit state"
    )]
    fn handle_event(
        fanotify: &Fanotify,
        event: &FanotifyEvent,
        self_pid: Option<i32>,
        watch_dirs: &[PathBuf],
        policy: &FanotifyPolicy,
        cache: &mut VerdictCache,
        threats: &Arc<RwLock<ThreatIndex>>,
        yara_rules: &Arc<YaraRuleSet>,
        store: &Store,
        policy_gen: &Arc<AtomicU64>,
        runtime_handle: &tokio::runtime::Handle,
    ) {
        let Some(fd) = event.fd() else {
            return;
        };

        // 1. Always exempt eep-service's own PID to prevent self-deadlocks.
        if Some(event.pid()) == self_pid {
            let _ = fanotify.write_response(FanotifyResponse::new(fd, Response::FAN_ALLOW));
            return;
        }

        // 2. Scope blocking to watched directories.
        let proc_link = PathBuf::from(format!("/proc/self/fd/{}", fd.as_raw_fd()));
        let Ok(resolved_path) = std::fs::read_link(&proc_link) else {
            let _ = fanotify.write_response(FanotifyResponse::new(fd, Response::FAN_ALLOW));
            return;
        };
        if !is_within_watched_dirs(&resolved_path, watch_dirs) {
            let _ = fanotify.write_response(FanotifyResponse::new(fd, Response::FAN_ALLOW));
            return;
        }

        // 3. Evaluate verdict with (dev, ino, ctime, policy_gen) cache and bounded timeout.
        let decision = evaluate_fd(
            fd,
            &resolved_path,
            policy,
            cache,
            threats,
            yara_rules,
            policy_gen,
            runtime_handle,
        );

        let response = match &decision {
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
            if let Err(err) = store.insert_event(&security_event) {
                warn!(error = %err, "failed to persist fanotify execution_blocked event");
            }
            debug!(pid = event.pid(), path = %resolved_path.display(), "denied execution via fanotify");
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "evaluates an already-open fd against cache and scanner"
    )]
    fn evaluate_fd(
        fd: std::os::fd::BorrowedFd<'_>,
        resolved_path: &Path,
        policy: &FanotifyPolicy,
        cache: &mut VerdictCache,
        threats: &Arc<RwLock<ThreatIndex>>,
        yara_rules: &Arc<YaraRuleSet>,
        policy_gen: &Arc<AtomicU64>,
        runtime_handle: &tokio::runtime::Handle,
    ) -> FanotifyDecision {
        let Ok(owned_fd) = fd.try_clone_to_owned() else {
            return if policy.fail_closed {
                FanotifyDecision::Deny {
                    rule_name: Some("Fanotify.FdCloneFailed".to_owned()),
                    sha256: String::new(),
                }
            } else {
                FanotifyDecision::Allow
            };
        };
        let file = File::from(owned_fd);
        let Ok(meta) = file.metadata() else {
            return FanotifyDecision::Allow;
        };
        let cache_key = CacheKey {
            dev: meta.dev(),
            ino: meta.ino(),
            ctime_sec: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
            policy_gen: policy_gen.load(Ordering::Relaxed),
        };
        if let Some(cached) = cache.get(&cache_key) {
            return cached.clone();
        }

        let file_size = meta.len();
        let scan_path = resolved_path.to_path_buf();
        let threats_snapshot = runtime_handle.block_on(async { threats.read().await.clone() });
        let yara = Arc::clone(yara_rules);
        let (tx, rx) = mpsc::sync_channel(1);

        runtime_handle.spawn_blocking(move || {
            let res = scan_reader_with_yara(file, file_size, &scan_path, &threats_snapshot, &yara);
            let _ = tx.send(res);
        });

        let decision = decision_from_scan(rx.recv_timeout(policy.timeout), policy);
        cache.insert(cache_key, decision.clone());
        decision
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
    _runtime_handle: tokio::runtime::Handle,
) -> Result<FanotifyHandle, FanotifyError> {
    Err(FanotifyError::UnsupportedPlatform)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdict_cache_evicts_oldest_and_respects_policy_gen() {
        let mut cache = VerdictCache::new(2);
        let k1 = CacheKey {
            dev: 1,
            ino: 10,
            ctime_sec: 100,
            ctime_nsec: 0,
            policy_gen: 1,
        };
        let k2 = CacheKey {
            policy_gen: 2,
            ..k1
        };
        let k3 = CacheKey { ino: 20, ..k1 };

        cache.insert(k1, FanotifyDecision::Allow);
        cache.insert(
            k2,
            FanotifyDecision::Deny {
                rule_name: Some("rule".to_owned()),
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
    fn decision_honors_fail_open_and_fail_closed_on_timeout() {
        let fail_open = FanotifyPolicy {
            fail_closed: false,
            ..FanotifyPolicy::default()
        };
        assert_eq!(
            decision_from_scan(Err(mpsc::RecvTimeoutError::Timeout), &fail_open),
            FanotifyDecision::Allow
        );

        let fail_closed = FanotifyPolicy {
            fail_closed: true,
            ..FanotifyPolicy::default()
        };
        assert!(matches!(
            decision_from_scan(Err(mpsc::RecvTimeoutError::Timeout), &fail_closed),
            FanotifyDecision::Deny { .. }
        ));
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
