//! Streaming file scanner combining SHA-256 hash lookups, signature matching, and basic heuristics.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use eep_core::{ScanReport, ScanVerdict};
use sha2::{Digest, Sha256};

use crate::feeds::ThreatIndex;
use crate::scanner::archive::{
    ArchiveError, ArchiveLimits, inspect_archive_bytes, is_supported_archive,
};
use crate::scanner::yara::YaraRuleSet;

/// Standard EICAR antivirus test string (harmless industry-standard test signature).
pub const EICAR_SIGNATURE: &[u8] =
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

/// Maximum prefix bytes inspected in-memory for signature & magic-byte heuristics (2 MiB).
const MAX_PATTERN_INSPECT_BYTES: usize = 2 * 1024 * 1024;

/// Maximum archive file size unpacked on disk (16 MiB).
const MAX_ARCHIVE_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Extensions that should never contain a raw ELF executable header.
const NON_EXEC_EXTENSIONS: &[&str] = &["pdf", "jpg", "jpeg", "png", "gif", "txt", "docx", "xlsx"];

/// Scans a single file on disk against `threats` and built-in signatures/heuristics.
///
/// # Errors
///
/// Returns an I/O error if the file cannot be opened or read.
pub fn scan_file(path: &Path, threats: &ThreatIndex) -> std::io::Result<ScanReport> {
    scan_file_with_yara(path, threats, &YaraRuleSet::default())
}

/// Scans a single file on disk against `threats`, `yara` rules, built-in signatures,
/// and bounded nested archives (ZIP, GZIP, TAR).
///
/// # Errors
///
/// Returns an I/O error if the file cannot be opened or read.
pub fn scan_file_with_yara(
    path: &Path,
    threats: &ThreatIndex,
    yara: &YaraRuleSet,
) -> std::io::Result<ScanReport> {
    let file = File::open(path)?;
    let file_size = file.metadata()?.len();
    scan_reader_with_yara(file, file_size, path, threats, yara)
}

/// Scans an already-opened reader (`file_size` bytes) against `threats`, `yara` rules,
/// built-in signatures/heuristics, and bounded nested archives without reopening `path`.
///
/// # Errors
///
/// Returns an I/O error if reading from `reader` fails.
pub fn scan_reader_with_yara<R: Read>(
    mut reader: R,
    file_size: u64,
    path: &Path,
    threats: &ThreatIndex,
    yara: &YaraRuleSet,
) -> std::io::Result<ScanReport> {
    let mut hasher = Sha256::new();
    let mut prefix = Vec::with_capacity(usize::try_from(file_size.min(65_536)).unwrap_or(65_536));
    let mut archive_buf: Option<Vec<u8>> = None;
    let mut buf = vec![0u8; 65_536];

    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let chunk = &buf[..n];
        hasher.update(chunk);
        if prefix.len() < MAX_PATTERN_INSPECT_BYTES {
            let remaining = MAX_PATTERN_INSPECT_BYTES - prefix.len();
            prefix.extend_from_slice(&chunk[..n.min(remaining)]);
        }
        if archive_buf.is_none()
            && file_size <= MAX_ARCHIVE_FILE_BYTES
            && is_supported_archive(&prefix)
        {
            archive_buf = Some(prefix.clone());
        } else if let Some(ref mut archive) = archive_buf
            && u64::try_from(archive.len()).unwrap_or(u64::MAX) <= MAX_ARCHIVE_FILE_BYTES
        {
            let cap_remaining =
                usize::try_from((MAX_ARCHIVE_FILE_BYTES + 1).saturating_sub(archive.len() as u64))
                    .unwrap_or(0);
            archive.extend_from_slice(&chunk[..n.min(cap_remaining)]);
        }
    }

    let sha256 = hex::encode(hasher.finalize());
    let path_str = path.display().to_string();

    if threats.is_hash_allowlisted(&sha256) {
        return Ok(ScanReport {
            path: path_str,
            sha256,
            file_size,
            verdict: ScanVerdict::Clean,
            rule_name: None,
            quarantined_id: None,
        });
    }

    if let Some(rule_name) = threats.match_blocked_hash(&sha256) {
        return Ok(ScanReport {
            path: path_str,
            sha256,
            file_size,
            verdict: ScanVerdict::Malicious,
            rule_name: Some(rule_name),
            quarantined_id: None,
        });
    }

    if contains_subslice(&prefix, EICAR_SIGNATURE) {
        return Ok(ScanReport {
            path: path_str,
            sha256,
            file_size,
            verdict: ScanVerdict::Malicious,
            rule_name: Some("EICAR-Test-Signature".to_owned()),
            quarantined_id: None,
        });
    }

    if is_masqueraded_elf(path, &prefix) {
        return Ok(ScanReport {
            path: path_str,
            sha256,
            file_size,
            verdict: ScanVerdict::Malicious,
            rule_name: Some("Heuristic.ELF.MasqueradedExtension".to_owned()),
            quarantined_id: None,
        });
    }

    if u64::try_from(prefix.len()).is_ok_and(|len| len == file_size)
        && let Some(rule_name) = yara.match_first(&prefix)
    {
        return Ok(malicious_report(path_str, sha256, file_size, rule_name));
    }

    if let Some(archive_bytes) = archive_buf
        && u64::try_from(archive_bytes.len()).unwrap_or(u64::MAX) <= MAX_ARCHIVE_FILE_BYTES
        && let Some(rule_name) = scan_archive_bytes(&archive_bytes, threats, yara)
    {
        return Ok(malicious_report(path_str, sha256, file_size, rule_name));
    }

    Ok(ScanReport {
        path: path_str,
        sha256,
        file_size,
        verdict: ScanVerdict::Clean,
        rule_name: None,
        quarantined_id: None,
    })
}

fn malicious_report(path: String, sha256: String, file_size: u64, rule_name: String) -> ScanReport {
    ScanReport {
        path,
        sha256,
        file_size,
        verdict: ScanVerdict::Malicious,
        rule_name: Some(rule_name),
        quarantined_id: None,
    }
}

fn scan_archive_bytes(
    archive_bytes: &[u8],
    threats: &ThreatIndex,
    yara: &YaraRuleSet,
) -> Option<String> {
    match inspect_archive_bytes(
        archive_bytes,
        &ArchiveLimits::default(),
        &mut |_name, entry| {
            let entry_sha = hex::encode(Sha256::digest(entry));
            if threats.is_hash_allowlisted(&entry_sha) {
                return None;
            }
            if let Some(rule) = threats.match_blocked_hash(&entry_sha) {
                return Some(rule);
            }
            if contains_subslice(entry, EICAR_SIGNATURE) {
                return Some("EICAR-Test-Signature".to_owned());
            }
            yara.match_first(entry)
        },
    ) {
        Ok(hit) => hit,
        Err(
            ArchiveError::CompressionRatioExceeded
            | ArchiveError::SizeLimitExceeded
            | ArchiveError::DepthExceeded
            | ArchiveError::EntryLimitExceeded,
        ) => Some("Heuristic.Archive.DecompressionBomb".to_owned()),
        Err(ArchiveError::Malformed(_)) => None,
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

/// Returns `true` if `path` has a document/image extension that should never execute an ELF binary.
#[must_use]
pub fn has_non_exec_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| NON_EXEC_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str()))
}

fn is_masqueraded_elf(path: &Path, prefix: &[u8]) -> bool {
    if prefix.len() < 4 || &prefix[..4] != b"\x7fELF" {
        return false;
    }
    has_non_exec_extension(path)
}

#[cfg(test)]
mod tests {
    use eep_core::{PolicyRule, RuleAction, RuleKind};
    use jiff::Timestamp;
    use tempfile::tempdir;
    use uuid::Uuid;

    use super::*;

    #[test]
    fn detects_eicar_and_allows_benign_files() {
        let dir = tempdir().expect("tempdir");
        let benign = dir.path().join("notes.txt");
        std::fs::write(&benign, b"hello fedora workstation").expect("write benign");

        let eicar = dir.path().join("eicar.com");
        std::fs::write(&eicar, EICAR_SIGNATURE).expect("write eicar");

        let threats = ThreatIndex::with_baseline();

        let benign_report = scan_file(&benign, &threats).expect("scan benign");
        assert_eq!(benign_report.verdict, ScanVerdict::Clean);

        let eicar_report = scan_file(&eicar, &threats).expect("scan eicar");
        assert_eq!(eicar_report.verdict, ScanVerdict::Malicious);
        assert!(eicar_report.rule_name.is_some());
    }

    #[test]
    fn detects_elf_masquerading_as_pdf_and_respects_hash_allowlist() {
        let dir = tempdir().expect("tempdir");
        let fake_pdf = dir.path().join("invoice.pdf");
        std::fs::write(&fake_pdf, b"\x7fELF\x02\x01\x01\x00fake-binary").expect("write fake pdf");

        let mut threats = ThreatIndex::with_baseline();
        let report = scan_file(&fake_pdf, &threats).expect("scan fake pdf");
        assert_eq!(report.verdict, ScanVerdict::Malicious);
        assert_eq!(
            report.rule_name.as_deref(),
            Some("Heuristic.ELF.MasqueradedExtension")
        );

        let allow = PolicyRule {
            id: Uuid::new_v4(),
            kind: RuleKind::Sha256,
            value: report.sha256,
            action: RuleAction::Allow,
            reason: Some("false positive".to_owned()),
            created_at: Timestamp::now(),
        };
        threats.apply_custom_rules(&[allow]);

        let re_scan = scan_file(&fake_pdf, &threats).expect("re-scan allowlisted");
        assert_eq!(re_scan.verdict, ScanVerdict::Clean);
    }

    #[test]
    fn scans_yara_rules_and_nested_gzip_archive() {
        use std::io::Write;

        use flate2::Compression;
        use flate2::write::GzEncoder;

        let dir = tempdir().expect("tempdir");
        let yara = YaraRuleSet::from_source(
            r#"rule CustomDropper { strings: $m = "stage2-beacon" condition: $m }"#,
        )
        .expect("valid yara");

        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(b"header stage2-beacon footer")
            .expect("gz write");
        let gz_bytes = gz.finish().expect("gz finish");

        let archive_path = dir.path().join("payload.gz");
        std::fs::write(&archive_path, &gz_bytes).expect("write archive");

        let threats = ThreatIndex::with_baseline();
        let report = scan_file_with_yara(&archive_path, &threats, &yara).expect("scan archive");
        assert_eq!(report.verdict, ScanVerdict::Malicious);
        assert_eq!(
            report.rule_name.as_deref(),
            Some("Archive(gzip-stream):YARA.CustomDropper")
        );
    }
}
