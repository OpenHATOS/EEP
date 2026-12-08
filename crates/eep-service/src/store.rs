//! Local SQLite persistence for security events, quarantine entries, and custom policy rules.

use std::path::Path;
use std::sync::{Arc, Mutex};

use eep_core::{
    AlertSeverity, EventKind, EventPage, PersistenceEntry, PersistenceVector, PolicyRule,
    ProcessContext, QuarantineEntry, RuleAction, RuleKind, SecurityEvent,
};
use jiff::Timestamp;
use rusqlite::{Connection, params};
use thiserror::Error;
use uuid::Uuid;

/// Errors returned by the local SQLite store.
#[derive(Debug, Error)]
pub enum StoreError {
    /// Underlying SQLite error.
    #[error("database error: {0}")]
    Sql(#[from] rusqlite::Error),
    /// Invalid persisted enum or timestamp value.
    #[error("corrupted database record: {0}")]
    CorruptRecord(String),
    /// Internal mutex poisoning error.
    #[error("database lock poisoned")]
    LockPoisoned,
}

/// Thread-safe handle to the local SQLite database.
#[derive(Debug, Clone)]
pub struct Store {
    conn: Arc<Mutex<Connection>>,
}

impl Store {
    /// Opens or creates the SQLite database at `path` and runs schema initialization.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the database cannot be opened or migrated.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
        }
        let conn = Connection::open(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        store.init_schema()?;
        Ok(store)
    }

    /// Opens an ephemeral in-memory SQLite database (for unit tests).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if SQLite initialization fails.
    pub fn open_in_memory() -> Result<Self, StoreError> {
        let conn = Connection::open_in_memory()?;
        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        store.init_schema()?;
        Ok(store)
    }

    fn init_schema(&self) -> Result<(), StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS events (
                id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                severity TEXT NOT NULL,
                summary TEXT NOT NULL,
                target TEXT NOT NULL,
                rule_name TEXT,
                occurred_at TEXT NOT NULL,
                process_json TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_events_occurred_at ON events(occurred_at DESC);

            CREATE TABLE IF NOT EXISTS quarantine (
                id TEXT PRIMARY KEY,
                original_path TEXT NOT NULL,
                quarantine_path TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                rule_name TEXT NOT NULL,
                file_size INTEGER NOT NULL,
                quarantined_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS rules (
                id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                value TEXT NOT NULL,
                action TEXT NOT NULL,
                reason TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS persistence_baseline (
                path TEXT PRIMARY KEY,
                vector TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                summary TEXT NOT NULL,
                detected_at TEXT NOT NULL
            );
            ",
        )?;
        let mut stmt = conn.prepare("PRAGMA table_info(events)")?;
        let has_process_json = stmt
            .query_map([], |row| row.get::<_, String>(1))?
            .collect::<Result<Vec<_>, _>>()?
            .iter()
            .any(|name| name == "process_json");
        if !has_process_json {
            conn.execute("ALTER TABLE events ADD COLUMN process_json TEXT", [])?;
        }
        Ok(())
    }

    /// Persists a [`SecurityEvent`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the insert fails.
    pub fn insert_event(&self, event: &SecurityEvent) -> Result<(), StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        insert_event_conn(&conn, event)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "maps 8 SQLite event columns directly into SecurityEvent"
    )]
    fn decode_event_row(
        id_str: &str,
        kind_str: &str,
        sev_str: &str,
        summary: String,
        target: String,
        rule_name: Option<String>,
        ts_str: &str,
        process_json: Option<&str>,
    ) -> Result<SecurityEvent, StoreError> {
        let id = Uuid::parse_str(id_str).map_err(|e| StoreError::CorruptRecord(e.to_string()))?;
        let kind: EventKind =
            serde_json::from_str(kind_str).map_err(|e| StoreError::CorruptRecord(e.to_string()))?;
        let severity: AlertSeverity =
            serde_json::from_str(sev_str).map_err(|e| StoreError::CorruptRecord(e.to_string()))?;
        let occurred_at: Timestamp = ts_str
            .parse()
            .map_err(|e: jiff::Error| StoreError::CorruptRecord(e.to_string()))?;
        let process: Option<ProcessContext> = process_json
            .map(serde_json::from_str)
            .transpose()
            .map_err(|e| StoreError::CorruptRecord(e.to_string()))?;
        Ok(SecurityEvent {
            id,
            kind,
            severity,
            summary,
            target,
            rule_name,
            occurred_at,
            process,
        })
    }

    /// Returns the most recent security events up to `limit`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if querying or decoding fails.
    pub fn list_events(&self, limit: usize) -> Result<Vec<SecurityEvent>, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let limit_i64 = i64::try_from(limit.clamp(1, 1000)).unwrap_or(100);
        let mut stmt = conn.prepare(
            "SELECT id, kind, severity, summary, target, rule_name, occurred_at, process_json
             FROM events
             ORDER BY occurred_at DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit_i64], |row| {
            let id_str: String = row.get(0)?;
            let kind_str: String = row.get(1)?;
            let sev_str: String = row.get(2)?;
            let summary: String = row.get(3)?;
            let target: String = row.get(4)?;
            let rule_name: Option<String> = row.get(5)?;
            let ts_str: String = row.get(6)?;
            let process_json: Option<String> = row.get(7)?;
            Ok((
                id_str,
                kind_str,
                sev_str,
                summary,
                target,
                rule_name,
                ts_str,
                process_json,
            ))
        })?;

        let mut out = Vec::new();
        for row in rows {
            let (id_str, kind_str, sev_str, summary, target, rule_name, ts_str, process_json) =
                row?;
            out.push(Self::decode_event_row(
                &id_str,
                &kind_str,
                &sev_str,
                summary,
                target,
                rule_name,
                &ts_str,
                process_json.as_deref(),
            )?);
        }
        Ok(out)
    }

    /// Returns the current maximum insertion sequence (`rowid`) in the `events` table, or `0` if empty.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if querying fails.
    pub fn latest_event_cursor(&self) -> Result<u64, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let max_rowid: i64 =
            conn.query_row("SELECT COALESCE(MAX(rowid), 0) FROM events", [], |row| {
                row.get(0)
            })?;
        Ok(u64::try_from(max_rowid).unwrap_or(0))
    }

    /// Returns security events inserted strictly after `after_seq`, ordered by insertion (`rowid ASC`).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if querying or decoding fails.
    pub fn list_events_after(&self, after_seq: u64, limit: usize) -> Result<EventPage, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let after_i64 = i64::try_from(after_seq).unwrap_or(i64::MAX);
        let limit_i64 = i64::try_from(limit.clamp(1, 1000)).unwrap_or(100);
        let mut stmt = conn.prepare(
            "SELECT rowid, id, kind, severity, summary, target, rule_name, occurred_at, process_json
             FROM events
             WHERE rowid > ?1
             ORDER BY rowid ASC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![after_i64, limit_i64], |row| {
            let seq: i64 = row.get(0)?;
            let id_str: String = row.get(1)?;
            let kind_str: String = row.get(2)?;
            let sev_str: String = row.get(3)?;
            let summary: String = row.get(4)?;
            let target: String = row.get(5)?;
            let rule_name: Option<String> = row.get(6)?;
            let ts_str: String = row.get(7)?;
            let process_json: Option<String> = row.get(8)?;
            Ok((
                seq,
                id_str,
                kind_str,
                sev_str,
                summary,
                target,
                rule_name,
                ts_str,
                process_json,
            ))
        })?;

        let mut events = Vec::new();
        let mut next_cursor = after_seq;
        for row in rows {
            let (seq, id_str, kind_str, sev_str, summary, target, rule_name, ts_str, process_json) =
                row?;
            let seq_u64 = u64::try_from(seq).unwrap_or(next_cursor);
            next_cursor = next_cursor.max(seq_u64);
            events.push(Self::decode_event_row(
                &id_str,
                &kind_str,
                &sev_str,
                summary,
                target,
                rule_name,
                &ts_str,
                process_json.as_deref(),
            )?);
        }
        Ok(EventPage {
            events,
            next_cursor,
        })
    }

    /// Persists a [`QuarantineEntry`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the insert fails.
    pub fn insert_quarantine(&self, entry: &QuarantineEntry) -> Result<(), StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let size_i64 = i64::try_from(entry.file_size).unwrap_or(i64::MAX);
        conn.execute(
            "INSERT INTO quarantine (id, original_path, quarantine_path, sha256, rule_name, file_size, quarantined_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                entry.id.to_string(),
                entry.original_path,
                entry.quarantine_path,
                entry.sha256,
                entry.rule_name,
                size_i64,
                entry.quarantined_at.to_string(),
            ],
        )?;
        Ok(())
    }

    /// Lists all quarantine records ordered newest first.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if querying fails.
    pub fn list_quarantine(&self) -> Result<Vec<QuarantineEntry>, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let mut stmt = conn.prepare(
            "SELECT id, original_path, quarantine_path, sha256, rule_name, file_size, quarantined_at
             FROM quarantine
             ORDER BY quarantined_at DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            let id_str: String = row.get(0)?;
            let original_path: String = row.get(1)?;
            let quarantine_path: String = row.get(2)?;
            let sha256: String = row.get(3)?;
            let rule_name: String = row.get(4)?;
            let file_size: i64 = row.get(5)?;
            let ts_str: String = row.get(6)?;
            Ok((
                id_str,
                original_path,
                quarantine_path,
                sha256,
                rule_name,
                file_size,
                ts_str,
            ))
        })?;

        let mut out = Vec::new();
        for row in rows {
            let (id_str, original_path, quarantine_path, sha256, rule_name, file_size, ts_str) =
                row?;
            let id =
                Uuid::parse_str(&id_str).map_err(|e| StoreError::CorruptRecord(e.to_string()))?;
            let quarantined_at: Timestamp = ts_str
                .parse()
                .map_err(|e: jiff::Error| StoreError::CorruptRecord(e.to_string()))?;
            out.push(QuarantineEntry {
                id,
                original_path,
                quarantine_path,
                sha256,
                rule_name,
                file_size: u64::try_from(file_size).unwrap_or(0),
                quarantined_at,
            });
        }
        Ok(out)
    }

    /// Retrieves a single quarantine entry by ID.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if querying fails.
    pub fn get_quarantine(&self, id: Uuid) -> Result<Option<QuarantineEntry>, StoreError> {
        let entries = self.list_quarantine()?;
        Ok(entries.into_iter().find(|e| e.id == id))
    }

    /// Deletes a quarantine record by ID. Returns `true` if a row was removed.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if deletion fails.
    pub fn delete_quarantine(&self, id: Uuid) -> Result<bool, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let affected = conn.execute(
            "DELETE FROM quarantine WHERE id = ?1",
            params![id.to_string()],
        )?;
        Ok(affected > 0)
    }

    /// Persists a custom [`PolicyRule`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if insertion fails.
    pub fn insert_rule(&self, rule: &PolicyRule) -> Result<(), StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let kind = serde_json::to_string(&rule.kind)
            .map_err(|e| StoreError::CorruptRecord(e.to_string()))?;
        let action = serde_json::to_string(&rule.action)
            .map_err(|e| StoreError::CorruptRecord(e.to_string()))?;
        conn.execute(
            "INSERT INTO rules (id, kind, value, action, reason, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                rule.id.to_string(),
                kind,
                rule.value,
                action,
                rule.reason,
                rule.created_at.to_string(),
            ],
        )?;
        Ok(())
    }

    /// Lists all custom policy rules ordered newest first.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if querying fails.
    pub fn list_rules(&self) -> Result<Vec<PolicyRule>, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let mut stmt = conn.prepare(
            "SELECT id, kind, value, action, reason, created_at
             FROM rules
             ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            let id_str: String = row.get(0)?;
            let kind_str: String = row.get(1)?;
            let value: String = row.get(2)?;
            let action_str: String = row.get(3)?;
            let reason: Option<String> = row.get(4)?;
            let ts_str: String = row.get(5)?;
            Ok((id_str, kind_str, value, action_str, reason, ts_str))
        })?;

        let mut out = Vec::new();
        for row in rows {
            let (id_str, kind_str, value, action_str, reason, ts_str) = row?;
            let id =
                Uuid::parse_str(&id_str).map_err(|e| StoreError::CorruptRecord(e.to_string()))?;
            let kind: RuleKind = serde_json::from_str(&kind_str)
                .map_err(|e| StoreError::CorruptRecord(e.to_string()))?;
            let action: RuleAction = serde_json::from_str(&action_str)
                .map_err(|e| StoreError::CorruptRecord(e.to_string()))?;
            let created_at: Timestamp = ts_str
                .parse()
                .map_err(|e: jiff::Error| StoreError::CorruptRecord(e.to_string()))?;
            out.push(PolicyRule {
                id,
                kind,
                value,
                action,
                reason,
                created_at,
            });
        }
        Ok(out)
    }

    /// Deletes a custom policy rule by ID. Returns `true` if removed.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if deletion fails.
    pub fn delete_rule(&self, id: Uuid) -> Result<bool, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let affected = conn.execute("DELETE FROM rules WHERE id = ?1", params![id.to_string()])?;
        Ok(affected > 0)
    }

    /// Lists all persisted Linux persistence baseline entries ordered by path.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if querying or decoding fails.
    pub fn list_persistence_baseline(&self) -> Result<Vec<PersistenceEntry>, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let mut stmt = conn.prepare(
            "SELECT vector, path, sha256, summary, detected_at
             FROM persistence_baseline
             ORDER BY path ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            let vector_raw: String = row.get(0)?;
            let path: String = row.get(1)?;
            let sha256: String = row.get(2)?;
            let summary: String = row.get(3)?;
            let detected_at_raw: String = row.get(4)?;
            Ok((vector_raw, path, sha256, summary, detected_at_raw))
        })?;

        let mut entries = Vec::new();
        for row in rows {
            let (vector_raw, path, sha256, summary, detected_at_raw) = row?;
            let vector = parse_persistence_vector(&vector_raw)?;
            let detected_at = detected_at_raw
                .parse()
                .map_err(|err| StoreError::CorruptRecord(format!("detected_at: {err}")))?;
            entries.push(PersistenceEntry {
                vector,
                path,
                sha256,
                summary,
                detected_at,
            });
        }
        Ok(entries)
    }

    /// Atomically replaces the stored Linux persistence baseline with `entries`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the SQLite transaction fails.
    pub fn replace_persistence_baseline(
        &self,
        entries: &[PersistenceEntry],
    ) -> Result<(), StoreError> {
        let mut conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let tx = conn.transaction()?;
        replace_persistence_baseline_conn(&tx, entries)?;
        tx.commit()?;
        Ok(())
    }

    /// Atomically persists persistence `events` and updates the `persistence_baseline` table
    /// in a single SQLite transaction so a failed event insert never advances the baseline.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if inserting any event or updating the baseline fails.
    pub fn commit_persistence_audit(
        &self,
        events: &[SecurityEvent],
        baseline: &[PersistenceEntry],
    ) -> Result<(), StoreError> {
        let mut conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let tx = conn.transaction()?;
        for event in events {
            insert_event_conn(&tx, event)?;
        }
        replace_persistence_baseline_conn(&tx, baseline)?;
        tx.commit()?;
        Ok(())
    }
}

fn insert_event_conn(conn: &Connection, event: &SecurityEvent) -> Result<(), StoreError> {
    let kind =
        serde_json::to_string(&event.kind).map_err(|e| StoreError::CorruptRecord(e.to_string()))?;
    let severity = serde_json::to_string(&event.severity)
        .map_err(|e| StoreError::CorruptRecord(e.to_string()))?;
    let process_json = event
        .process
        .as_ref()
        .map(serde_json::to_string)
        .transpose()
        .map_err(|e| StoreError::CorruptRecord(e.to_string()))?;
    conn.execute(
        "INSERT INTO events (id, kind, severity, summary, target, rule_name, occurred_at, process_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            event.id.to_string(),
            kind,
            severity,
            event.summary,
            event.target,
            event.rule_name,
            event.occurred_at.to_string(),
            process_json,
        ],
    )?;
    Ok(())
}

fn replace_persistence_baseline_conn(
    conn: &Connection,
    entries: &[PersistenceEntry],
) -> Result<(), StoreError> {
    conn.execute("DELETE FROM persistence_baseline", [])?;
    let mut stmt = conn.prepare(
        "INSERT INTO persistence_baseline (path, vector, sha256, summary, detected_at)
         VALUES (?1, ?2, ?3, ?4, ?5)",
    )?;
    for entry in entries {
        stmt.execute(params![
            entry.path,
            entry.vector.to_string(),
            entry.sha256,
            entry.summary,
            entry.detected_at.to_string(),
        ])?;
    }
    Ok(())
}

fn parse_persistence_vector(raw: &str) -> Result<PersistenceVector, StoreError> {
    match raw {
        "systemd_unit" => Ok(PersistenceVector::SystemdUnit),
        "user_autostart" => Ok(PersistenceVector::UserAutostart),
        "cron_job" => Ok(PersistenceVector::CronJob),
        "ld_preload" => Ok(PersistenceVector::LdPreload),
        "ssh_authorized_key" => Ok(PersistenceVector::SshAuthorizedKey),
        "shell_profile" => Ok(PersistenceVector::ShellProfile),
        other => Err(StoreError::CorruptRecord(format!(
            "unknown persistence vector: {other}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_quarantine_and_rules_round_trip() {
        let store = Store::open_in_memory().expect("in-memory sqlite");

        let event = SecurityEvent {
            id: Uuid::new_v4(),
            kind: EventKind::NetworkFqdnBlocked,
            severity: AlertSeverity::High,
            summary: "Blocked malicious domain".to_owned(),
            target: "malware.test.invalid".to_owned(),
            rule_name: Some("baseline_feed".to_owned()),
            occurred_at: Timestamp::now(),
            process: None,
        };
        store.insert_event(&event).expect("insert event");
        let events = store.list_events(10).expect("list events");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].target, "malware.test.invalid");

        let rule = PolicyRule {
            id: Uuid::new_v4(),
            kind: RuleKind::Fqdn,
            value: "bad.example".to_owned(),
            action: RuleAction::Block,
            reason: Some("test".to_owned()),
            created_at: Timestamp::now(),
        };
        store.insert_rule(&rule).expect("insert rule");
        assert_eq!(store.list_rules().expect("list rules").len(), 1);
        assert!(store.delete_rule(rule.id).expect("delete rule"));
        assert_eq!(store.list_rules().expect("list rules").len(), 0);
    }

    #[test]
    fn list_events_after_drains_by_insertion_order() {
        let store = Store::open_in_memory().expect("in-memory sqlite");
        assert_eq!(store.latest_event_cursor().expect("empty cursor"), 0);

        let ts_same: Timestamp = "2026-12-08T12:00:05Z".parse().expect("timestamp");
        let ts_earlier: Timestamp = "2026-12-08T12:00:01Z".parse().expect("timestamp");

        // Insert 3 events with identical timestamps and 1 inserted later with an earlier occurred_at.
        let timestamps = [ts_same, ts_same, ts_same, ts_earlier];
        for (idx, occurred_at) in timestamps.into_iter().enumerate() {
            let event = SecurityEvent {
                id: Uuid::new_v4(),
                kind: EventKind::NetworkFqdnBlocked,
                severity: AlertSeverity::High,
                summary: format!("event {idx}"),
                target: format!("host-{idx}.invalid"),
                rule_name: None,
                occurred_at,
                process: None,
            };
            store.insert_event(&event).expect("insert event");
        }

        assert_eq!(store.latest_event_cursor().expect("populated cursor"), 4);

        let page1 = store.list_events_after(0, 2).expect("page 1");
        assert_eq!(page1.events.len(), 2);
        assert_eq!(page1.events[0].summary, "event 0");
        assert_eq!(page1.events[1].summary, "event 1");
        assert_eq!(page1.next_cursor, 2);

        let page2 = store
            .list_events_after(page1.next_cursor, 2)
            .expect("page 2");
        assert_eq!(page2.events.len(), 2);
        assert_eq!(page2.events[0].summary, "event 2");
        assert_eq!(page2.events[1].summary, "event 3");
        assert_eq!(page2.next_cursor, 4);

        let page3 = store
            .list_events_after(page2.next_cursor, 2)
            .expect("page 3");
        assert_eq!(page3.events.len(), 0);
        assert_eq!(page3.next_cursor, 4);
    }

    #[test]
    fn events_process_context_round_trip() {
        let store = Store::open_in_memory().expect("in-memory sqlite");
        let now = Timestamp::now();
        let node = eep_core::ProcessNode {
            pid: 4242,
            ppid: 1000,
            uid: Some(1000),
            comm: "bash".to_owned(),
            exe: Some("/usr/bin/bash".to_owned()),
            cmdline: Some("bash -i".to_owned()),
            sha256: Some("deadbeef".to_owned()),
            started_at: now,
        };
        let parent = eep_core::ProcessNode {
            pid: 1000,
            ppid: 1,
            uid: Some(1000),
            comm: "firefox".to_owned(),
            exe: Some("/usr/lib64/firefox/firefox".to_owned()),
            cmdline: None,
            sha256: None,
            started_at: now,
        };
        let ctx = ProcessContext {
            process: node,
            ancestors: vec![parent],
            lineage: "firefox (1000) -> bash (4242)".to_owned(),
        };
        let event = SecurityEvent {
            id: Uuid::new_v4(),
            kind: EventKind::SuspiciousProcessChain,
            severity: AlertSeverity::Critical,
            summary: "Browser spawned interactive shell".to_owned(),
            target: "/usr/bin/bash".to_owned(),
            rule_name: Some("browser_spawns_shell".to_owned()),
            occurred_at: now,
            process: Some(ctx.clone()),
        };
        store.insert_event(&event).expect("insert process event");

        let listed = store.list_events(10).expect("list events");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].process, Some(ctx.clone()));

        let feed = store.list_events_after(0, 10).expect("list feed");
        assert_eq!(feed.events.len(), 1);
        assert_eq!(feed.events[0].process, Some(ctx));
    }

    #[test]
    fn persistence_baseline_round_trips_and_replaces() {
        let store = Store::open_in_memory().expect("in-memory sqlite");
        let now = Timestamp::now();
        let initial = vec![PersistenceEntry {
            vector: PersistenceVector::UserAutostart,
            path: "/home/alice/.config/autostart/evil.desktop".to_owned(),
            sha256: "abc123".to_owned(),
            summary: "Exec=/tmp/evil".to_owned(),
            detected_at: now,
        }];
        store
            .replace_persistence_baseline(&initial)
            .expect("insert baseline");
        let loaded = store
            .list_persistence_baseline()
            .expect("list persistence baseline");
        assert_eq!(loaded, initial);

        let updated = vec![PersistenceEntry {
            vector: PersistenceVector::LdPreload,
            path: "/etc/ld.so.preload".to_owned(),
            sha256: "def456".to_owned(),
            summary: "/tmp/libhook.so".to_owned(),
            detected_at: now,
        }];
        store
            .replace_persistence_baseline(&updated)
            .expect("replace baseline");
        let reloaded = store
            .list_persistence_baseline()
            .expect("reload persistence baseline");
        assert_eq!(reloaded, updated);

        let audit_event = SecurityEvent {
            id: Uuid::new_v4(),
            kind: EventKind::PersistenceChanged,
            severity: AlertSeverity::Critical,
            summary: "Modified ld.so.preload".to_owned(),
            target: "/etc/ld.so.preload".to_owned(),
            rule_name: Some("persistence_ld_preload".to_owned()),
            occurred_at: now,
            process: None,
        };
        let next_baseline = vec![PersistenceEntry {
            vector: PersistenceVector::LdPreload,
            path: "/etc/ld.so.preload".to_owned(),
            sha256: "ghi789".to_owned(),
            summary: "/tmp/libhook2.so".to_owned(),
            detected_at: now,
        }];
        store
            .commit_persistence_audit(&[audit_event], &next_baseline)
            .expect("atomic audit commit");
        assert_eq!(store.list_events(10).expect("events").len(), 1);
        assert_eq!(
            store.list_persistence_baseline().expect("baseline"),
            next_baseline
        );
    }
}
