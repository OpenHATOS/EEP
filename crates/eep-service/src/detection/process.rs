//! Real-time process execution & parent-child lineage telemetry (`sched_process_*` tracepoints).
//!
//! Correlates `exec`, `fork`, and `exit` events into an in-memory process tree, enriches active
//! processes with `/proc` metadata and bounded executable `SHA-256` digests, and flags suspicious
//! execution chains (such as browsers or office suites spawning shells, or `memfd:` / `/dev/shm/`
//! execution).

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::UNIX_EPOCH;

use eep_core::{AlertSeverity, EventKind, ProcessContext, ProcessNode, SecurityEvent};
use jiff::Timestamp;
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;
use tracing::{info, warn};
use uuid::Uuid;

use crate::store::Store;

const MAX_ACTIVE_PROCESSES: usize = 8_192;
const MAX_EXITED_PROCESSES: usize = 1_024;
const MAX_HASH_CACHE_ENTRIES: usize = 2_048;
const MAX_LINEAGE_DEPTH: usize = 8;
const MAX_HASH_FILE_BYTES: u64 = 32 * 1024 * 1024;

const BROWSER_NAMES: &[&str] = &[
    "firefox",
    "firefox-bin",
    "chromium",
    "chromium-browser",
    "chrome",
    "google-chrome",
    "brave",
    "brave-browser",
    "epiphany",
    "web content",
    "isolated web co",
];

const OFFICE_NAMES: &[&str] = &[
    "soffice.bin",
    "libreoffice",
    "lowriter",
    "localc",
    "loimpress",
    "evince",
    "okular",
    "papers",
];

const SHELL_OR_NET_NAMES: &[&str] = &[
    "sh", "bash", "dash", "zsh", "fish", "python", "python3", "perl", "nc", "ncat", "socat",
    "curl", "wget",
];

/// Parsed kernel process lifecycle tracepoint event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TraceEvent {
    /// Process executed a new binary (`sched_process_exec`).
    Exec {
        /// Process ID (`PID`).
        pid: u32,
        /// Executed binary path from the tracepoint.
        filename: String,
        /// Task `comm` from the trace header, if present.
        comm: Option<String>,
    },
    /// Parent process forked a child (`sched_process_fork`).
    Fork {
        /// Parent `PID`.
        parent_pid: u32,
        /// Child `PID`.
        child_pid: u32,
        /// Child task `comm`.
        child_comm: String,
    },
    /// Process exited (`sched_process_exit`).
    Exit {
        /// Exiting `PID`.
        pid: u32,
        /// Task `comm`.
        comm: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct HashCacheKey {
    path: String,
    dev: u64,
    ino: u64,
    len: u64,
    mtime_secs: u64,
    mtime_nanos: u32,
}

/// Bounded in-memory process lineage cache correlating `PID`, `PPID`, `UID`, executable path,
/// command line, and `SHA-256`.
#[derive(Debug)]
pub struct ProcessLineageCache {
    active: HashMap<u32, ProcessNode>,
    active_order: VecDeque<u32>,
    exited: HashMap<u32, ProcessNode>,
    exited_order: VecDeque<u32>,
    hash_cache: HashMap<HashCacheKey, String>,
    hash_order: VecDeque<HashCacheKey>,
}

impl Default for ProcessLineageCache {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessLineageCache {
    /// Creates an empty [`ProcessLineageCache`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            active: HashMap::new(),
            active_order: VecDeque::new(),
            exited: HashMap::new(),
            exited_order: VecDeque::new(),
            hash_cache: HashMap::new(),
            hash_order: VecDeque::new(),
        }
    }

    /// Inserts or updates a [`ProcessNode`] in the active map.
    pub fn upsert(&mut self, node: ProcessNode) {
        let pid = node.pid;
        if !self.active.contains_key(&pid) {
            if self.active_order.len() >= MAX_ACTIVE_PROCESSES
                && let Some(evicted) = self.active_order.pop_front()
            {
                let _ = self.active.remove(&evicted);
            }
            self.active_order.push_back(pid);
        }
        self.active.insert(pid, node);
    }

    /// Seeds the cache from currently running processes in `/proc` on `Linux`.
    pub fn seed_from_proc(&mut self) {
        #[cfg(target_os = "linux")]
        {
            let Ok(entries) = std::fs::read_dir("/proc") else {
                return;
            };
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(pid_str) = name.to_str() else {
                    continue;
                };
                let Ok(pid) = pid_str.parse::<u32>() else {
                    continue;
                };
                if let Some(node) = read_proc_node(pid, None, None, self) {
                    self.upsert(node);
                }
            }
        }
    }

    /// Records a `fork` event, preserving parent linkage for the child `PID`.
    pub fn on_fork(&mut self, parent_pid: u32, child_pid: u32, child_comm: String) {
        let existing_uid = self.lookup_any(parent_pid).and_then(|p| p.uid);
        let node = ProcessNode {
            pid: child_pid,
            ppid: parent_pid,
            uid: existing_uid,
            comm: child_comm,
            exe: None,
            cmdline: None,
            sha256: None,
            started_at: Timestamp::now(),
        };
        self.upsert(node);
    }

    /// Records an `exec` event, enriching from `/proc` when available and returning the correlated
    /// [`ProcessContext`].
    pub fn on_exec(
        &mut self,
        pid: u32,
        filename: Option<&str>,
        comm: Option<&str>,
    ) -> ProcessContext {
        let existing = self.lookup_any(pid).cloned();
        let fallback_comm = comm
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .or_else(|| {
                filename.and_then(|f| {
                    Path::new(f)
                        .file_name()
                        .and_then(|n| n.to_str())
                        .map(ToOwned::to_owned)
                })
            })
            .or_else(|| existing.as_ref().map(|n| n.comm.clone()))
            .unwrap_or_else(|| format!("pid-{pid}"));

        #[cfg(target_os = "linux")]
        let mut node =
            read_proc_node(pid, filename, Some(&fallback_comm), self).unwrap_or_else(|| {
                ProcessNode {
                    pid,
                    ppid: existing.as_ref().map_or(0, |n| n.ppid),
                    uid: existing.as_ref().and_then(|n| n.uid),
                    comm: fallback_comm.clone(),
                    exe: filename.map(ToOwned::to_owned),
                    cmdline: None,
                    sha256: filename.and_then(|path| self.hash_executable(path)),
                    started_at: Timestamp::now(),
                }
            });

        #[cfg(not(target_os = "linux"))]
        let mut node = ProcessNode {
            pid,
            ppid: existing.as_ref().map_or(0, |n| n.ppid),
            uid: existing.as_ref().and_then(|n| n.uid),
            comm: fallback_comm,
            exe: filename.map(ToOwned::to_owned),
            cmdline: None,
            sha256: filename.and_then(|path| self.hash_executable(path)),
            started_at: Timestamp::now(),
        };

        if let Some(prev) = existing
            && prev.ppid != 0
            && (node.ppid == 0 || (node.ppid == 1 && prev.ppid != 1))
        {
            node.ppid = prev.ppid;
        }
        if node.exe.is_none()
            && let Some(path) = filename
        {
            node.exe = Some(path.to_owned());
        }
        if node.sha256.is_none()
            && let Some(ref exe) = node.exe
        {
            node.sha256 = self.hash_executable(exe);
        }

        let fallback_node = node.clone();
        self.upsert(node);
        self.build_context(pid).unwrap_or_else(|| {
            let lineage = format!("{} ({})", fallback_node.comm, fallback_node.pid);
            ProcessContext {
                process: fallback_node,
                ancestors: Vec::new(),
                lineage,
            }
        })
    }

    /// Moves an exited process into a bounded `recently_exited` map so short-lived parent lineage
    /// queries still resolve.
    pub fn on_exit(&mut self, pid: u32) {
        if let Some(node) = self.active.remove(&pid) {
            if !self.exited.contains_key(&pid) {
                if self.exited_order.len() >= MAX_EXITED_PROCESSES
                    && let Some(evicted) = self.exited_order.pop_front()
                {
                    let _ = self.exited.remove(&evicted);
                }
                self.exited_order.push_back(pid);
            }
            self.exited.insert(pid, node);
        }
    }

    /// Builds a correlated [`ProcessContext`] walking `ppid` links up to `MAX_LINEAGE_DEPTH`.
    #[must_use]
    pub fn build_context(&self, pid: u32) -> Option<ProcessContext> {
        let leaf = self.lookup_any(pid)?.clone();
        let mut ancestors_rev = Vec::new();
        let mut visited = HashSet::new();
        visited.insert(leaf.pid);

        let mut cursor = leaf.ppid;
        for _ in 0..MAX_LINEAGE_DEPTH {
            if cursor == 0 || !visited.insert(cursor) {
                break;
            }
            let Some(parent) = self.lookup_any(cursor) else {
                break;
            };
            ancestors_rev.push(parent.clone());
            cursor = parent.ppid;
        }

        ancestors_rev.reverse();
        let mut parts: Vec<String> = ancestors_rev
            .iter()
            .map(|n| format!("{} ({})", n.comm, n.pid))
            .collect();
        parts.push(format!("{} ({})", leaf.comm, leaf.pid));
        let lineage = parts.join(" -> ");

        Some(ProcessContext {
            process: leaf,
            ancestors: ancestors_rev,
            lineage,
        })
    }

    /// Returns up to `limit` most recently recorded active processes.
    #[must_use]
    pub fn snapshot(&self, limit: usize) -> Vec<ProcessNode> {
        let cap = limit.clamp(1, 500);
        self.active_order
            .iter()
            .rev()
            .filter_map(|pid| self.active.get(pid).cloned())
            .take(cap)
            .collect()
    }

    fn lookup_any(&self, pid: u32) -> Option<&ProcessNode> {
        self.active.get(&pid).or_else(|| self.exited.get(&pid))
    }

    fn hash_executable(&mut self, path: &str) -> Option<String> {
        if path.starts_with("memfd:") || path.contains("/memfd:") {
            return None;
        }
        let meta = std::fs::metadata(path).ok()?;
        if !meta.is_file() || meta.len() > MAX_HASH_FILE_BYTES {
            return None;
        }
        let (mtime_secs, mtime_nanos) = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or((0, 0), |d| (d.as_secs(), d.subsec_nanos()));
        #[cfg(unix)]
        let (dev, ino) = {
            use std::os::unix::fs::MetadataExt;
            (meta.dev(), meta.ino())
        };
        #[cfg(not(unix))]
        let (dev, ino) = (0_u64, 0_u64);
        let key = HashCacheKey {
            path: path.to_owned(),
            dev,
            ino,
            len: meta.len(),
            mtime_secs,
            mtime_nanos,
        };
        if let Some(cached) = self.hash_cache.get(&key) {
            return Some(cached.clone());
        }

        let mut file = File::open(path).ok()?;
        let mut hasher = Sha256::new();
        let mut buf = [0_u8; 8192];
        loop {
            let n = file.read(&mut buf).ok()?;
            if n == 0 {
                break;
            }
            if let Some(chunk) = buf.get(..n) {
                hasher.update(chunk);
            }
        }
        let digest = hex_lower(&hasher.finalize());

        if self.hash_order.len() >= MAX_HASH_CACHE_ENTRIES
            && let Some(evicted) = self.hash_order.pop_front()
        {
            let _ = self.hash_cache.remove(&evicted);
        }
        self.hash_order.push_back(key.clone());
        self.hash_cache.insert(key, digest.clone());
        Some(digest)
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[cfg(target_os = "linux")]
fn read_proc_node(
    pid: u32,
    fallback_exe: Option<&str>,
    fallback_comm: Option<&str>,
    cache: &mut ProcessLineageCache,
) -> Option<ProcessNode> {
    let proc_dir = format!("/proc/{pid}");
    let status = std::fs::read_to_string(format!("{proc_dir}/status")).ok()?;
    let mut parent_pid = 0_u32;
    let mut uid = None;
    let mut name = None;

    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Name:") {
            name = Some(rest.trim().to_owned());
        } else if let Some(rest) = line.strip_prefix("PPid:") {
            parent_pid = rest.trim().parse().unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("Uid:") {
            uid = rest.split_whitespace().next().and_then(|v| v.parse().ok());
        }
    }

    let comm = name
        .filter(|s| !s.is_empty())
        .or_else(|| fallback_comm.map(ToOwned::to_owned))
        .unwrap_or_else(|| format!("pid-{pid}"));

    let exe = std::fs::read_link(format!("{proc_dir}/exe"))
        .ok()
        .map(|p| {
            let s = p.to_string_lossy().into_owned();
            s.strip_suffix(" (deleted)").unwrap_or(&s).to_owned()
        })
        .or_else(|| fallback_exe.map(ToOwned::to_owned));

    let cmdline = std::fs::read(format!("{proc_dir}/cmdline"))
        .ok()
        .map(|bytes| {
            bytes
                .split(|b| *b == 0)
                .filter(|part| !part.is_empty())
                .map(|part| String::from_utf8_lossy(part).into_owned())
                .collect::<Vec<_>>()
                .join(" ")
        })
        .filter(|s| !s.is_empty());

    let proc_exe_path = format!("{proc_dir}/exe");
    let sha256 = cache
        .hash_executable(&proc_exe_path)
        .or_else(|| exe.as_deref().and_then(|p| cache.hash_executable(p)));

    Some(ProcessNode {
        pid,
        ppid: parent_pid,
        uid,
        comm,
        exe,
        cmdline,
        sha256,
        started_at: Timestamp::now(),
    })
}

/// Parses a single Linux `trace_pipe` line into a [`TraceEvent`].
#[must_use]
pub fn parse_trace_line(line: &str) -> Option<TraceEvent> {
    if let Some((_, body)) = line.split_once("sched_process_exec:") {
        let trimmed = body.trim();
        let before_old = trimmed
            .rsplit_once(" old_pid=")
            .map_or(trimmed, |(left, _)| left);
        let (left, pid_str) = before_old.rsplit_once(" pid=")?;
        let pid = pid_str.split_whitespace().next()?.parse::<u32>().ok()?;
        let filename = left
            .trim_start()
            .strip_prefix("filename=")?
            .trim()
            .to_owned();
        let comm = header_comm(line);
        return Some(TraceEvent::Exec {
            pid,
            filename,
            comm,
        });
    }

    if let Some((_, body)) = line.split_once("sched_process_fork:") {
        let parent_pid = extract_field(body, "pid=")?.parse::<u32>().ok()?;
        let child_pid = extract_field(body, "child_pid=")?.parse::<u32>().ok()?;
        let child_comm = extract_field(body, "child_comm=").unwrap_or("").to_owned();
        return Some(TraceEvent::Fork {
            parent_pid,
            child_pid,
            child_comm,
        });
    }

    if let Some((_, body)) = line.split_once("sched_process_exit:") {
        let pid = extract_field(body, "pid=")?.parse::<u32>().ok()?;
        let comm = extract_field(body, "comm=").unwrap_or("").to_owned();
        return Some(TraceEvent::Exit { pid, comm });
    }

    None
}

fn header_comm(line: &str) -> Option<String> {
    let prefix = line.split('[').next()?.trim();
    let (comm_part, pid_part) = prefix.rsplit_once('-')?;
    if !pid_part.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let candidate = comm_part.trim();
    if candidate.is_empty() {
        None
    } else {
        Some(candidate.to_owned())
    }
}

fn extract_field<'a>(body: &'a str, key: &str) -> Option<&'a str> {
    let idx = body.find(key)?;
    let rest = body.get(idx + key.len()..)?;
    if key == "filename=" || key == "comm=" || key == "child_comm=" {
        // Values end before the next `<space><ident>=` token or end of line.
        let end = find_next_kv_boundary(rest).unwrap_or(rest.len());
        return rest.get(..end).map(str::trim);
    }
    rest.split_whitespace().next()
}

fn find_next_kv_boundary(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b' ' {
            let after = s.get(i + 1..)?;
            if after.starts_with("pid=")
                || after.starts_with("old_pid=")
                || after.starts_with("child_pid=")
                || after.starts_with("child_comm=")
                || after.starts_with("prio=")
            {
                return Some(i);
            }
        }
    }
    None
}

fn normalized_name(node: &ProcessNode) -> String {
    let base = node
        .exe
        .as_deref()
        .and_then(|p| Path::new(p).file_name().and_then(|n| n.to_str()))
        .unwrap_or(&node.comm);
    base.to_ascii_lowercase()
}

fn is_shell_or_net_tool(node: &ProcessNode) -> bool {
    let name = normalized_name(node);
    let comm_lower = node.comm.to_ascii_lowercase();
    SHELL_OR_NET_NAMES
        .iter()
        .any(|target| name == *target || comm_lower == *target)
}

fn matches_any(node: &ProcessNode, candidates: &[&str]) -> bool {
    let name = normalized_name(node);
    let comm_lower = node.comm.to_ascii_lowercase();
    candidates
        .iter()
        .any(|target| name == *target || comm_lower == *target)
}

/// Evaluates a correlated [`ProcessContext`] against behavioral process-chain rules.
///
/// Returns `(rule_name, severity, summary)` when a suspicious execution chain is detected.
#[must_use]
pub fn detect_suspicious_chain(
    ctx: &ProcessContext,
) -> Option<(&'static str, AlertSeverity, String)> {
    let child = &ctx.process;
    let exe = child.exe.as_deref().unwrap_or("");

    if exe.starts_with("memfd:") || exe.contains("/memfd:") {
        return Some((
            "memfd_execution",
            AlertSeverity::Critical,
            format!("Fileless memfd execution detected: {}", ctx.lineage),
        ));
    }

    if exe.starts_with("/dev/shm/") {
        return Some((
            "dev_shm_execution",
            AlertSeverity::High,
            format!("Executable launched from /dev/shm: {}", ctx.lineage),
        ));
    }

    if is_shell_or_net_tool(child) {
        if ctx
            .ancestors
            .iter()
            .any(|anc| matches_any(anc, BROWSER_NAMES))
        {
            return Some((
                "browser_spawns_shell",
                AlertSeverity::Critical,
                format!("Browser spawned shell/network tool: {}", ctx.lineage),
            ));
        }
        if ctx
            .ancestors
            .iter()
            .any(|anc| matches_any(anc, OFFICE_NAMES))
        {
            return Some((
                "office_spawns_shell",
                AlertSeverity::Critical,
                format!("Office/document reader spawned shell/tool: {}", ctx.lineage),
            ));
        }
    }

    if matches_any(child, &["sh", "bash", "dash", "zsh"])
        && let Some(cmdline) = child.cmdline.as_deref()
    {
        let lower = cmdline.to_ascii_lowercase();
        let has_dev_tcp = lower.contains("/dev/tcp/");
        let has_b64_pipe =
            lower.contains("base64") && (lower.contains("| sh") || lower.contains("| bash"));
        if has_dev_tcp || has_b64_pipe {
            return Some((
                "encoded_shell_command",
                AlertSeverity::High,
                format!("Suspicious encoded/socket shell command: {}", ctx.lineage),
            ));
        }
    }

    None
}

/// Handle controlling the background kernel tracepoint monitor.
pub struct ProcessMonitorHandle {
    stop: Arc<AtomicBool>,
    #[cfg(target_os = "linux")]
    instance_dir: std::path::PathBuf,
}

impl ProcessMonitorHandle {
    /// Signals the background process monitor to stop and disables its `tracefs` instance.
    pub fn shutdown(&self) {
        self.stop.store(true, Ordering::Relaxed);
        #[cfg(target_os = "linux")]
        disable_trace_instance(&self.instance_dir);
    }
}

#[cfg(target_os = "linux")]
fn disable_trace_instance(instance_dir: &Path) {
    let _ = std::fs::write(instance_dir.join("tracing_on"), "0");
    for tp in [
        "events/sched/sched_process_exec/enable",
        "events/sched/sched_process_fork/enable",
        "events/sched/sched_process_exit/enable",
    ] {
        let _ = std::fs::write(instance_dir.join(tp), "0");
    }
}

/// Starts the kernel `sched_process_*` tracepoint monitor on Linux.
///
/// # Errors
///
/// Returns an error if `tracefs` cannot be initialized or on non-Linux platforms.
pub async fn spawn_process_monitor(
    store: Store,
    cache: Arc<RwLock<ProcessLineageCache>>,
) -> Result<ProcessMonitorHandle, String> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (store, cache);
        Err("kernel process tracepoints are only supported on Linux".to_owned())
    }

    #[cfg(target_os = "linux")]
    {
        use std::path::PathBuf;

        let trace_root = [
            Path::new("/sys/kernel/tracing"),
            Path::new("/sys/kernel/debug/tracing"),
        ]
        .into_iter()
        .find(|p| p.join("instances").exists() || p.join("trace_pipe").exists())
        .ok_or_else(|| "tracefs not mounted at /sys/kernel/tracing".to_owned())?;

        let instance_dir: PathBuf = trace_root.join("instances").join("eep");
        std::fs::create_dir_all(&instance_dir).map_err(|e| {
            format!(
                "failed to create tracefs instance {}: {e}",
                instance_dir.display()
            )
        })?;

        for tp in [
            "events/sched/sched_process_exec/enable",
            "events/sched/sched_process_fork/enable",
            "events/sched/sched_process_exit/enable",
        ] {
            std::fs::write(instance_dir.join(tp), "1")
                .map_err(|e| format!("failed to enable tracepoint {tp}: {e}"))?;
        }
        std::fs::write(instance_dir.join("tracing_on"), "1")
            .map_err(|e| format!("failed to enable tracing_on: {e}"))?;

        let pipe_file = File::open(instance_dir.join("trace_pipe"))
            .map_err(|e| format!("failed to open trace_pipe: {e}"))?;

        {
            let mut guard = cache.write().await;
            guard.seed_from_proc();
        }

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let rt_handle = tokio::runtime::Handle::current();

        std::thread::Builder::new()
            .name("eep-proc-monitor".to_owned())
            .spawn(move || run_trace_loop(pipe_file, &store, &cache, &stop_bg, &rt_handle))
            .map_err(|e| format!("failed to spawn process monitor thread: {e}"))?;

        info!(instance = %instance_dir.display(), "process execution & lineage monitor active");
        Ok(ProcessMonitorHandle { stop, instance_dir })
    }
}

#[cfg(target_os = "linux")]
fn run_trace_loop(
    pipe_file: File,
    store: &Store,
    cache: &Arc<RwLock<ProcessLineageCache>>,
    stop_bg: &AtomicBool,
    rt_handle: &tokio::runtime::Handle,
) {
    use std::io::{BufRead, BufReader};

    let mut reader = BufReader::new(pipe_file);
    let mut raw_line = Vec::new();
    while !stop_bg.load(Ordering::Relaxed) {
        raw_line.clear();
        match reader.read_until(b'\n', &mut raw_line) {
            Ok(0) => break,
            Ok(_) => {
                let line = String::from_utf8_lossy(&raw_line);
                let Some(ev) = parse_trace_line(&line) else {
                    continue;
                };
                let ctx_opt = rt_handle.block_on(async {
                    let mut guard = cache.write().await;
                    match ev {
                        TraceEvent::Fork {
                            parent_pid,
                            child_pid,
                            child_comm,
                        } => {
                            guard.on_fork(parent_pid, child_pid, child_comm);
                            None
                        }
                        TraceEvent::Exec {
                            pid,
                            filename,
                            comm,
                        } => Some(guard.on_exec(pid, Some(&filename), comm.as_deref())),
                        TraceEvent::Exit { pid, .. } => {
                            guard.on_exit(pid);
                            None
                        }
                    }
                });

                if let Some(ctx) = ctx_opt
                    && let Some((rule, severity, summary)) = detect_suspicious_chain(&ctx)
                {
                    let target = ctx
                        .process
                        .exe
                        .clone()
                        .unwrap_or_else(|| ctx.process.comm.clone());
                    let event = SecurityEvent {
                        id: Uuid::new_v4(),
                        kind: EventKind::SuspiciousProcessChain,
                        severity,
                        summary,
                        target,
                        rule_name: Some(rule.to_owned()),
                        occurred_at: Timestamp::now(),
                        process: Some(ctx),
                    };
                    if let Err(err) = store.insert_event(&event) {
                        warn!(error = %err, "failed to record suspicious process event");
                    }
                }
            }
            Err(err) => {
                if !stop_bg.load(Ordering::Relaxed) {
                    warn!(error = %err, "trace_pipe read error; stopping process monitor");
                }
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(
        pid: u32,
        parent_pid: u32,
        comm: &str,
        exe: Option<&str>,
        cmdline: Option<&str>,
    ) -> ProcessNode {
        ProcessNode {
            pid,
            ppid: parent_pid,
            uid: Some(1000),
            comm: comm.to_owned(),
            exe: exe.map(ToOwned::to_owned),
            cmdline: cmdline.map(ToOwned::to_owned),
            sha256: None,
            started_at: Timestamp::now(),
        }
    }

    #[test]
    fn parses_sched_tracepoint_lines() {
        let exec_line = "           bash-2145    [002] d..1. 1234.567890: sched_process_exec: filename=/usr/bin/curl pid=2145 old_pid=2145";
        assert_eq!(
            parse_trace_line(exec_line),
            Some(TraceEvent::Exec {
                pid: 2145,
                filename: "/usr/bin/curl".to_owned(),
                comm: Some("bash".to_owned()),
            })
        );

        let fork_line = "        firefox-1050    [000] d..1. 1234.560000: sched_process_fork: comm=firefox pid=1050 child_comm=bash child_pid=2145";
        assert_eq!(
            parse_trace_line(fork_line),
            Some(TraceEvent::Fork {
                parent_pid: 1050,
                child_pid: 2145,
                child_comm: "bash".to_owned(),
            })
        );

        let exit_line = "           curl-2145    [001] d..1. 1234.570000: sched_process_exit: comm=curl pid=2145 prio=120";
        assert_eq!(
            parse_trace_line(exit_line),
            Some(TraceEvent::Exit {
                pid: 2145,
                comm: "curl".to_owned(),
            })
        );

        let spoofed_exec = "   sshd-session-941     [000] d..1. 1234.580000: sched_process_exec: filename=/tmp/evil pid=999 pid=2145 old_pid=2145";
        assert_eq!(
            parse_trace_line(spoofed_exec),
            Some(TraceEvent::Exec {
                pid: 2145,
                filename: "/tmp/evil pid=999".to_owned(),
                comm: Some("sshd-session".to_owned()),
            })
        );
    }

    #[test]
    fn builds_multi_hop_lineage_and_handles_exited_parents() {
        let mut cache = ProcessLineageCache::new();
        cache.upsert(node(
            1,
            0,
            "systemd",
            Some("/usr/lib/systemd/systemd"),
            None,
        ));
        cache.upsert(node(
            1000,
            1,
            "firefox",
            Some("/usr/lib64/firefox/firefox"),
            None,
        ));
        cache.on_fork(1000, 2000, "sh".to_owned());
        cache.on_exit(1000);
        let ctx = cache.on_exec(2000, Some("/usr/bin/bash"), Some("bash"));

        assert_eq!(ctx.ancestors.len(), 2);
        assert_eq!(ctx.ancestors[0].comm, "systemd");
        assert_eq!(ctx.ancestors[1].comm, "firefox");
        assert_eq!(ctx.lineage, "systemd (1) -> firefox (1000) -> bash (2000)");
    }

    #[test]
    fn detects_suspicious_process_chains_and_ignores_benign() {
        let browser_parent = node(1000, 1, "firefox", Some("/usr/lib64/firefox/firefox"), None);
        let shell_child = node(2000, 1000, "bash", Some("/usr/bin/bash"), Some("bash -i"));
        let ctx_browser = ProcessContext {
            process: shell_child,
            ancestors: vec![browser_parent],
            lineage: "firefox (1000) -> bash (2000)".to_owned(),
        };
        let (rule, sev, _) = detect_suspicious_chain(&ctx_browser).expect("browser rule");
        assert_eq!(rule, "browser_spawns_shell");
        assert_eq!(sev, AlertSeverity::Critical);

        let office_parent = node(
            1100,
            1,
            "soffice.bin",
            Some("/usr/lib64/libreoffice/program/soffice.bin"),
            None,
        );
        let curl_child = node(
            2100,
            1100,
            "curl",
            Some("/usr/bin/curl"),
            Some("curl http://x"),
        );
        let ctx_office = ProcessContext {
            process: curl_child,
            ancestors: vec![office_parent],
            lineage: "soffice.bin (1100) -> curl (2100)".to_owned(),
        };
        assert_eq!(
            detect_suspicious_chain(&ctx_office).map(|r| r.0),
            Some("office_spawns_shell")
        );

        let memfd_ctx = ProcessContext {
            process: node(3000, 1, "payload", Some("memfd:payload"), None),
            ancestors: Vec::new(),
            lineage: "payload (3000)".to_owned(),
        };
        assert_eq!(
            detect_suspicious_chain(&memfd_ctx).map(|r| r.0),
            Some("memfd_execution")
        );

        let shm_ctx = ProcessContext {
            process: node(3001, 1, "dropper", Some("/dev/shm/dropper"), None),
            ancestors: Vec::new(),
            lineage: "dropper (3001)".to_owned(),
        };
        assert_eq!(
            detect_suspicious_chain(&shm_ctx).map(|r| r.0),
            Some("dev_shm_execution")
        );

        let encoded_ctx = ProcessContext {
            process: node(
                3002,
                1,
                "bash",
                Some("/usr/bin/bash"),
                Some("bash -c 'echo ZWNobyAx | base64 -d | sh'"),
            ),
            ancestors: Vec::new(),
            lineage: "bash (3002)".to_owned(),
        };
        assert_eq!(
            detect_suspicious_chain(&encoded_ctx).map(|r| r.0),
            Some("encoded_shell_command")
        );

        let benign_ctx = ProcessContext {
            process: node(
                4000,
                10,
                "cargo",
                Some("/usr/bin/cargo"),
                Some("cargo test"),
            ),
            ancestors: vec![node(10, 1, "bash", Some("/usr/bin/bash"), None)],
            lineage: "bash (10) -> cargo (4000)".to_owned(),
        };
        assert!(detect_suspicious_chain(&benign_ctx).is_none());
    }
}
