//! Streaming file scanner combining SHA-256 hash lookups, signature matching, and basic heuristics.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use eep_core::{ScanReport, ScanVerdict};
use sha2::{Digest, Sha256};

use crate::feeds::ThreatIndex;

/// Standard EICAR antivirus test string (harmless industry-standard test signature).
pub const EICAR_SIGNATURE: &[u8] =
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

/// Maximum prefix bytes inspected in-memory for signature & magic-byte heuristics (2 MiB).
const MAX_PATTERN_INSPECT_BYTES: usize = 2 * 1024 * 1024;

/// Extensions that should never contain a raw ELF executable header.
const NON_EXEC_EXTENSIONS: &[&str] = &["pdf", "jpg", "jpeg", "png", "gif", "txt", "docx", "xlsx"];

/// Scans a single file on disk against `threats` and built-in signatures/heuristics.
///
/// # Errors
///
/// Returns an I/O error if the file cannot be opened or read.
pub fn scan_file(path: &Path, threats: &ThreatIndex) -> std::io::Result<ScanReport> {
    let mut file = File::open(path)?;
    let metadata = file.metadata()?;
    let file_size = metadata.len();

    let mut hasher = Sha256::new();
    let mut prefix = Vec::with_capacity(usize::try_from(file_size.min(65_536)).unwrap_or(65_536));
    let mut buf = vec![0u8; 65_536];

    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        if prefix.len() < MAX_PATTERN_INSPECT_BYTES {
            let remaining = MAX_PATTERN_INSPECT_BYTES - prefix.len();
            prefix.extend_from_slice(&buf[..n.min(remaining)]);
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

    Ok(ScanReport {
        path: path_str,
        sha256,
        file_size,
        verdict: ScanVerdict::Clean,
        rule_name: None,
        quarantined_id: None,
    })
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn is_masqueraded_elf(path: &Path, prefix: &[u8]) -> bool {
    if prefix.len() < 4 || &prefix[..4] != b"\x7fELF" {
        return false;
    }
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| NON_EXEC_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str()))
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
}
