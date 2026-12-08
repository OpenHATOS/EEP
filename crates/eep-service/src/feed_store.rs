//! Ed25519 signature verification, versioned snapshot persistence, and atomic rollback
//! for threat intelligence feeds.

use std::path::{Path, PathBuf};

use ed25519_dalek::{Signature, VerifyingKey};
use eep_core::{AlertSeverity, EventKind, PolicyRule, SecurityEvent};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tracing::warn;
use uuid::Uuid;

use crate::feeds::{ThreatIndex, UrlHost, extract_url_host, normalize_fqdn, parse_ip_or_cidr};
use crate::store::Store;

/// Errors returned while verifying, persisting, or rolling back signed threat feed bundles.
#[derive(Debug, Error)]
pub enum FeedStoreError {
    /// Invalid Ed25519 verifying key encoding.
    #[error("invalid Ed25519 verifying key: {0}")]
    InvalidKey(String),
    /// Detached Ed25519 signature failed verification.
    #[error("Ed25519 signature verification failed: {0}")]
    InvalidSignature(String),
    /// Feed bundle payload could not be parsed or failed validation.
    #[error("invalid threat feed bundle payload: {0}")]
    InvalidPayload(String),
    /// Bundle version is older than the currently active snapshot.
    #[error("feed version downgrade rejected: incoming v{incoming} < active v{active}")]
    VersionDowngrade {
        /// Incoming bundle version.
        incoming: u64,
        /// Currently active snapshot version.
        active: u64,
    },
    /// No verified fallback snapshot is available for rollback.
    #[error("no verified fallback snapshot available for rollback")]
    NoRollbackSnapshot,
    /// Underlying filesystem I/O error.
    #[error("feed store I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Malicious SHA-256 indicator inside a signed [`FeedBundle`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HashIndicator {
    /// 64-character hex-encoded SHA-256 digest.
    pub sha256: String,
    /// Rule or malware family name.
    pub rule_name: String,
}

/// Versioned threat intelligence bundle signed with an Ed25519 key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedBundle {
    /// Monotonically increasing bundle version (`>= 1`).
    pub version: u64,
    /// Publication timestamp.
    pub published_at: Timestamp,
    /// Feed source identifier.
    pub source: String,
    /// Blocked IPv4/IPv6 addresses or CIDRs.
    #[serde(default)]
    pub blocked_ips: Vec<String>,
    /// Blocked FQDNs.
    #[serde(default)]
    pub blocked_fqdns: Vec<String>,
    /// Blocked URLs (hosts/IPs extracted).
    #[serde(default)]
    pub blocked_urls: Vec<String>,
    /// Blocked SHA-256 file hashes.
    #[serde(default)]
    pub blocked_hashes: Vec<HashIndicator>,
}

/// Metadata tracking the currently active and previous verified feed snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedSnapshotMeta {
    /// Currently active verified snapshot version.
    pub active_version: u64,
    /// Previous verified snapshot version available for rollback.
    pub previous_version: Option<u64>,
    /// Source identifier of the active snapshot.
    pub source: String,
    /// Hex-encoded SHA-256 digest of the active bundle payload.
    pub sha256: String,
    /// Timestamp when the active snapshot was applied.
    pub applied_at: Timestamp,
}

/// Parses a 32-byte hex-encoded Ed25519 verifying key.
///
/// # Errors
///
/// Returns [`FeedStoreError::InvalidKey`] if the hex string is malformed or not 32 bytes.
pub fn parse_verifying_key_hex(hex_key: &str) -> Result<VerifyingKey, FeedStoreError> {
    let raw = hex::decode(hex_key.trim())
        .map_err(|e| FeedStoreError::InvalidKey(format!("invalid hex: {e}")))?;
    let bytes: [u8; 32] = raw.try_into().map_err(|_| {
        FeedStoreError::InvalidKey("expected 32-byte Ed25519 public key".to_owned())
    })?;
    VerifyingKey::from_bytes(&bytes)
        .map_err(|e| FeedStoreError::InvalidKey(format!("invalid Ed25519 point: {e}")))
}

/// Verifies a hex-encoded 64-byte detached Ed25519 signature over `payload`.
///
/// # Errors
///
/// Returns [`FeedStoreError::InvalidSignature`] if decoding or strict verification fails.
pub fn verify_detached_signature(
    verifying_key: &VerifyingKey,
    payload: &[u8],
    signature_hex: &str,
) -> Result<(), FeedStoreError> {
    let raw = hex::decode(signature_hex.trim())
        .map_err(|e| FeedStoreError::InvalidSignature(format!("invalid signature hex: {e}")))?;
    let bytes: [u8; 64] = raw.try_into().map_err(|_| {
        FeedStoreError::InvalidSignature("expected 64-byte Ed25519 signature".to_owned())
    })?;
    let sig = Signature::from_bytes(&bytes);
    verifying_key
        .verify_strict(payload, &sig)
        .map_err(|e| FeedStoreError::InvalidSignature(e.to_string()))
}

/// Persistent store for verified threat feed snapshots under `<data_dir>/feeds/`.
#[derive(Debug, Clone)]
pub struct FeedStore {
    root_dir: PathBuf,
    verifying_key: VerifyingKey,
}

impl FeedStore {
    /// Creates a new [`FeedStore`] rooted at `root_dir` using `verifying_key`.
    #[must_use]
    pub const fn new(root_dir: PathBuf, verifying_key: VerifyingKey) -> Self {
        Self {
            root_dir,
            verifying_key,
        }
    }

    /// Verifies, validates, persists, and atomically hot-swaps a signed [`FeedBundle`].
    ///
    /// On signature failure, parse/validation failure, or version downgrade, logs a
    /// [`EventKind::FeedRollback`] event and leaves `index` untouched.
    ///
    /// # Errors
    ///
    /// Returns [`FeedStoreError`] if verification, validation, or persistence fails.
    pub fn apply_signed_bundle(
        &self,
        payload_bytes: &[u8],
        signature_hex: &str,
        index: &mut ThreatIndex,
        custom_rules: &[PolicyRule],
        store: &Store,
    ) -> Result<FeedSnapshotMeta, FeedStoreError> {
        if let Err(err) =
            verify_detached_signature(&self.verifying_key, payload_bytes, signature_hex)
        {
            record_rollback_event(store, &err.to_string(), "signature_verification");
            return Err(err);
        }

        let bundle: FeedBundle = match serde_json::from_slice(payload_bytes) {
            Ok(b) => b,
            Err(err) => {
                let wrapped = FeedStoreError::InvalidPayload(format!("JSON parse error: {err}"));
                record_rollback_event(store, &wrapped.to_string(), "bundle_parse");
                return Err(wrapped);
            }
        };

        if let Err(err) = validate_bundle(&bundle) {
            record_rollback_event(store, &err.to_string(), &bundle.source);
            return Err(err);
        }

        let existing_meta = match self.read_meta() {
            Ok(meta) => meta,
            Err(err) => {
                record_rollback_event(store, &err.to_string(), &bundle.source);
                return Err(err);
            }
        };
        let incoming_sha256 = hex::encode(Sha256::digest(payload_bytes));
        if let Some(active) = existing_meta.as_ref() {
            if bundle.version < active.active_version {
                let err = FeedStoreError::VersionDowngrade {
                    incoming: bundle.version,
                    active: active.active_version,
                };
                record_rollback_event(store, &err.to_string(), &bundle.source);
                return Err(err);
            }
            if bundle.version == active.active_version {
                if incoming_sha256 == active.sha256 {
                    return Ok(active.clone());
                }
                let err = FeedStoreError::VersionDowngrade {
                    incoming: bundle.version,
                    active: active.active_version,
                };
                record_rollback_event(store, &err.to_string(), &bundle.source);
                return Err(err);
            }
        }

        let candidate = build_index_from_bundle(&bundle, custom_rules);

        self.ensure_dirs()?;
        let (json_path, sig_path) = self.snapshot_paths(bundle.version);
        write_restricted(&json_path, payload_bytes)?;
        write_restricted(&sig_path, signature_hex.trim().as_bytes())?;

        let previous_version = existing_meta.as_ref().map(|m| m.active_version);

        let meta = FeedSnapshotMeta {
            active_version: bundle.version,
            previous_version,
            source: bundle.source,
            sha256: incoming_sha256,
            applied_at: Timestamp::now(),
        };
        self.write_meta_atomic(&meta)?;

        // Atomic in-memory hot-swap only after disk persistence succeeds.
        *index = candidate;
        Ok(meta)
    }

    /// Loads and re-verifies the active snapshot on startup, automatically falling back to
    /// `previous_version` if the active snapshot is missing, corrupted, or fails signature checks.
    ///
    /// Records an [`EventKind::FeedRollback`] event when falling back to `previous_version`.
    ///
    /// # Errors
    ///
    /// Returns [`FeedStoreError`] if metadata is unreadable or both active and fallback snapshots fail.
    pub fn load_last_known_good(
        &self,
        custom_rules: &[PolicyRule],
        store: &Store,
    ) -> Result<Option<(ThreatIndex, FeedSnapshotMeta)>, FeedStoreError> {
        let Some(meta) = self.read_meta()? else {
            return Ok(None);
        };

        let active_err = match self.load_verified_version(meta.active_version, custom_rules) {
            Ok(index) => return Ok(Some((index, meta))),
            Err(err) => err,
        };

        let Some(prev_ver) = meta.previous_version else {
            return Err(active_err);
        };
        let index = self.load_verified_version(prev_ver, custom_rules)?;
        record_rollback_event(
            store,
            &format!(
                "Startup feed verification failed for v{} ({active_err}); rolled back to v{prev_ver}",
                meta.active_version
            ),
            &meta.source,
        );
        let repaired_meta = self.build_repaired_meta_for_version(prev_ver, &meta.source)?;
        if let Err(err) = self.write_meta_atomic(&repaired_meta) {
            warn!(error = %err, version = prev_ver, "failed to persist repaired feed metadata; continuing with verified fallback");
        }
        Ok(Some((index, repaired_meta)))
    }

    /// Rolls back the active feed snapshot to `previous_version`, re-verifying its signature.
    ///
    /// # Errors
    ///
    /// Returns [`FeedStoreError`] if no previous verified snapshot exists or verification fails.
    pub fn rollback(
        &self,
        index: &mut ThreatIndex,
        custom_rules: &[PolicyRule],
        store: &Store,
        reason: &str,
    ) -> Result<FeedSnapshotMeta, FeedStoreError> {
        let Some(meta) = self.read_meta()? else {
            return Err(FeedStoreError::NoRollbackSnapshot);
        };
        let Some(prev_ver) = meta.previous_version else {
            return Err(FeedStoreError::NoRollbackSnapshot);
        };

        let candidate = self.load_verified_version(prev_ver, custom_rules)?;
        let repaired = self.repair_meta_for_version(prev_ver, &meta.source)?;
        *index = candidate;
        record_rollback_event(
            store,
            &format!(
                "Rolled back threat feeds from v{} to v{prev_ver}: {reason}",
                meta.active_version
            ),
            &meta.source,
        );
        Ok(repaired)
    }

    fn load_verified_version(
        &self,
        version: u64,
        custom_rules: &[PolicyRule],
    ) -> Result<ThreatIndex, FeedStoreError> {
        let (json_path, sig_path) = self.snapshot_paths(version);
        let payload = std::fs::read(&json_path)?;
        let signature_hex = std::fs::read_to_string(&sig_path)?;
        verify_detached_signature(&self.verifying_key, &payload, &signature_hex)?;
        let bundle: FeedBundle = serde_json::from_slice(&payload)
            .map_err(|e| FeedStoreError::InvalidPayload(e.to_string()))?;
        validate_bundle(&bundle)?;
        if bundle.version != version {
            return Err(FeedStoreError::InvalidPayload(format!(
                "snapshot version mismatch: expected v{version}, found v{}",
                bundle.version
            )));
        }
        Ok(build_index_from_bundle(&bundle, custom_rules))
    }

    fn build_repaired_meta_for_version(
        &self,
        version: u64,
        source: &str,
    ) -> Result<FeedSnapshotMeta, FeedStoreError> {
        let (json_path, _) = self.snapshot_paths(version);
        let payload = std::fs::read(&json_path)?;
        Ok(FeedSnapshotMeta {
            active_version: version,
            previous_version: None,
            source: source.to_owned(),
            sha256: hex::encode(Sha256::digest(&payload)),
            applied_at: Timestamp::now(),
        })
    }

    fn repair_meta_for_version(
        &self,
        version: u64,
        source: &str,
    ) -> Result<FeedSnapshotMeta, FeedStoreError> {
        let meta = self.build_repaired_meta_for_version(version, source)?;
        self.write_meta_atomic(&meta)?;
        Ok(meta)
    }

    fn ensure_dirs(&self) -> std::io::Result<()> {
        let snap_dir = self.root_dir.join("snapshots");
        std::fs::create_dir_all(&snap_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ =
                std::fs::set_permissions(&self.root_dir, std::fs::Permissions::from_mode(0o700));
            let _ = std::fs::set_permissions(&snap_dir, std::fs::Permissions::from_mode(0o700));
        }
        Ok(())
    }

    fn snapshot_paths(&self, version: u64) -> (PathBuf, PathBuf) {
        let dir = self.root_dir.join("snapshots");
        (
            dir.join(format!("v{version}.json")),
            dir.join(format!("v{version}.sig")),
        )
    }

    fn meta_path(&self) -> PathBuf {
        self.root_dir.join("current.json")
    }

    fn read_meta(&self) -> Result<Option<FeedSnapshotMeta>, FeedStoreError> {
        let path = self.meta_path();
        if !path.exists() {
            return Ok(None);
        }
        let raw = std::fs::read(&path)?;
        let meta = serde_json::from_slice(&raw)
            .map_err(|e| FeedStoreError::InvalidPayload(format!("corrupt current.json: {e}")))?;
        Ok(Some(meta))
    }

    fn write_meta_atomic(&self, meta: &FeedSnapshotMeta) -> Result<(), FeedStoreError> {
        let bytes = serde_json::to_vec_pretty(meta)
            .map_err(|e| FeedStoreError::InvalidPayload(e.to_string()))?;
        let tmp_path = self.root_dir.join("current.json.tmp");
        write_restricted(&tmp_path, &bytes)?;
        std::fs::rename(&tmp_path, self.meta_path())?;
        Ok(())
    }
}

fn write_restricted(path: &Path, data: &[u8]) -> std::io::Result<()> {
    std::fs::write(path, data)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn validate_bundle(bundle: &FeedBundle) -> Result<(), FeedStoreError> {
    if bundle.version == 0 {
        return Err(FeedStoreError::InvalidPayload(
            "bundle version must be >= 1".to_owned(),
        ));
    }
    if bundle.source.trim().is_empty() {
        return Err(FeedStoreError::InvalidPayload(
            "bundle source must not be empty".to_owned(),
        ));
    }
    for raw_ip in &bundle.blocked_ips {
        if parse_ip_or_cidr(raw_ip).is_none() {
            return Err(FeedStoreError::InvalidPayload(format!(
                "invalid IP or CIDR in bundle: `{raw_ip}`"
            )));
        }
    }
    for raw_fqdn in &bundle.blocked_fqdns {
        let normalized = normalize_fqdn(raw_fqdn);
        if normalized.is_empty() || normalized.contains('/') || normalized.contains(' ') {
            return Err(FeedStoreError::InvalidPayload(format!(
                "invalid FQDN in bundle: `{raw_fqdn}`"
            )));
        }
    }
    for raw_url in &bundle.blocked_urls {
        if extract_url_host(raw_url).is_none() {
            return Err(FeedStoreError::InvalidPayload(format!(
                "invalid URL in bundle: `{raw_url}`"
            )));
        }
    }
    for item in &bundle.blocked_hashes {
        let digest = item.sha256.trim();
        if digest.len() != 64 || !digest.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(FeedStoreError::InvalidPayload(format!(
                "invalid SHA-256 digest in bundle: `{}`",
                item.sha256
            )));
        }
    }
    Ok(())
}

fn build_index_from_bundle(bundle: &FeedBundle, custom_rules: &[PolicyRule]) -> ThreatIndex {
    let mut index = ThreatIndex::with_baseline();
    for raw_ip in &bundle.blocked_ips {
        if let Some(net) = parse_ip_or_cidr(raw_ip) {
            let _ = index.insert_ip_net(net);
        }
    }
    for raw_fqdn in &bundle.blocked_fqdns {
        let _ = index.insert_fqdn(raw_fqdn, &bundle.source);
    }
    for raw_url in &bundle.blocked_urls {
        if let Some(host) = extract_url_host(raw_url) {
            match host {
                UrlHost::Ip(net) => {
                    let _ = index.insert_ip_net(net);
                }
                UrlHost::Fqdn(domain) => {
                    let _ = index.insert_fqdn(&domain, &bundle.source);
                }
            }
        }
    }
    for item in &bundle.blocked_hashes {
        let _ = index.insert_hash(&item.sha256, &item.rule_name);
    }
    index.apply_custom_rules(custom_rules);
    index
}

fn record_rollback_event(store: &Store, summary: &str, source: &str) {
    let event = SecurityEvent {
        id: Uuid::new_v4(),
        kind: EventKind::FeedRollback,
        severity: AlertSeverity::High,
        summary: summary.to_owned(),
        target: "threat_feeds".to_owned(),
        rule_name: Some(source.to_owned()),
        occurred_at: Timestamp::now(),
        process: None,
    };
    let _ = store.insert_event(&event);
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signer as _, SigningKey};
    use tempfile::tempdir;

    use super::*;

    fn test_signing_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn sign_bundle(key: &SigningKey, bundle: &FeedBundle) -> (Vec<u8>, String) {
        let payload = serde_json::to_vec(bundle).expect("serialize bundle");
        let sig = key.sign(&payload);
        (payload, hex::encode(sig.to_bytes()))
    }

    #[test]
    fn signed_bundles_verify_and_reject_tampering_with_rollback() {
        let dir = tempdir().expect("tempdir");
        let store = Store::open_in_memory().expect("in-memory sqlite");
        let signing_key = test_signing_key(7);
        let feed_store = FeedStore::new(dir.path().join("feeds"), signing_key.verifying_key());

        let mut index = ThreatIndex::with_baseline();

        // 1. Apply valid signed v1 bundle.
        let v1 = FeedBundle {
            version: 1,
            published_at: Timestamp::now(),
            source: "signed_test_feed".to_owned(),
            blocked_ips: vec!["192.0.2.55/32".to_owned()],
            blocked_fqdns: vec!["c2-v1.eep.example".to_owned()],
            blocked_urls: vec!["https://stage1.eep.example/payload".to_owned()],
            blocked_hashes: vec![HashIndicator {
                sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    .to_owned(),
                rule_name: "TestMalwareV1".to_owned(),
            }],
        };
        let (v1_bytes, v1_sig) = sign_bundle(&signing_key, &v1);
        let meta1 = feed_store
            .apply_signed_bundle(&v1_bytes, &v1_sig, &mut index, &[], &store)
            .expect("v1 bundle applied");
        assert_eq!(meta1.active_version, 1);
        assert!(index.match_blocked_fqdn("c2-v1.eep.example").is_some());
        assert!(index.match_blocked_fqdn("stage1.eep.example").is_some());

        // 2. Reject tampered payload and preserve v1 state + log FeedRollback.
        let mut tampered_bytes = v1_bytes.clone();
        tampered_bytes.push(b' ');
        let err = feed_store
            .apply_signed_bundle(&tampered_bytes, &v1_sig, &mut index, &[], &store)
            .expect_err("tampered payload must fail");
        assert!(matches!(err, FeedStoreError::InvalidSignature(_)));
        assert!(index.match_blocked_fqdn("c2-v1.eep.example").is_some());

        let events = store.list_events(10).expect("list events");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, EventKind::FeedRollback);

        // 3. Reject wrong signing key.
        let wrong_key = test_signing_key(99);
        let (wrong_bytes, wrong_sig) = sign_bundle(&wrong_key, &v1);
        let err = feed_store
            .apply_signed_bundle(&wrong_bytes, &wrong_sig, &mut index, &[], &store)
            .expect_err("wrong key must fail");
        assert!(matches!(err, FeedStoreError::InvalidSignature(_)));

        // 4. Apply valid signed v2 bundle.
        let v2 = FeedBundle {
            version: 2,
            published_at: Timestamp::now(),
            source: "signed_test_feed".to_owned(),
            blocked_ips: vec!["192.0.2.88/32".to_owned()],
            blocked_fqdns: vec!["c2-v2.eep.example".to_owned()],
            blocked_urls: Vec::new(),
            blocked_hashes: Vec::new(),
        };
        let (v2_bytes, v2_sig) = sign_bundle(&signing_key, &v2);
        let meta2 = feed_store
            .apply_signed_bundle(&v2_bytes, &v2_sig, &mut index, &[], &store)
            .expect("v2 bundle applied");
        assert_eq!(meta2.active_version, 2);
        assert_eq!(meta2.previous_version, Some(1));
        assert!(index.match_blocked_fqdn("c2-v2.eep.example").is_some());

        // Re-submitting identical v2 is an idempotent no-op preserving previous_version.
        let meta2_repeat = feed_store
            .apply_signed_bundle(&v2_bytes, &v2_sig, &mut index, &[], &store)
            .expect("identical v2 repeat should be no-op");
        assert_eq!(meta2_repeat.previous_version, Some(1));

        // 5. Reject signed invalid payload (e.g., bad IP) and preserve v2 state.
        let bad_v3 = FeedBundle {
            version: 3,
            published_at: Timestamp::now(),
            source: "signed_test_feed".to_owned(),
            blocked_ips: vec!["not-an-ip".to_owned()],
            blocked_fqdns: Vec::new(),
            blocked_urls: Vec::new(),
            blocked_hashes: Vec::new(),
        };
        let (bad_bytes, bad_sig) = sign_bundle(&signing_key, &bad_v3);
        let err = feed_store
            .apply_signed_bundle(&bad_bytes, &bad_sig, &mut index, &[], &store)
            .expect_err("invalid IP must fail");
        assert!(matches!(err, FeedStoreError::InvalidPayload(_)));
        assert!(index.match_blocked_fqdn("c2-v2.eep.example").is_some());

        // 6. Reject version downgrade (v1 < active v2).
        let err = feed_store
            .apply_signed_bundle(&v1_bytes, &v1_sig, &mut index, &[], &store)
            .expect_err("downgrade must fail");
        assert!(matches!(err, FeedStoreError::VersionDowngrade { .. }));

        // 7. Corrupt v2 on disk and verify load_last_known_good rolls back to verified v1.
        let (v2_disk_path, _) = feed_store.snapshot_paths(2);
        std::fs::write(v2_disk_path, b"corrupted").expect("corrupt v2 on disk");
        let (recovered, recovered_meta) = feed_store
            .load_last_known_good(&[], &store)
            .expect("load_last_known_good")
            .expect("snapshot present");
        assert_eq!(recovered_meta.active_version, 1);
        assert!(recovered.match_blocked_fqdn("c2-v1.eep.example").is_some());
        assert!(recovered.match_blocked_fqdn("c2-v2.eep.example").is_none());
        let events_after = store.list_events(20).expect("list events after recovery");
        assert!(
            events_after
                .iter()
                .any(|e| e.kind == EventKind::FeedRollback
                    && e.summary.contains("rolled back to v1"))
        );
    }
}
