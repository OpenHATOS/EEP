//! Safe, bounded archive unpacking (ZIP, GZIP, TAR) with decompression-bomb protection.

use std::io::{Cursor, Read};

use flate2::read::{DeflateDecoder, MultiGzDecoder};
use thiserror::Error;

/// Strict resource limits enforced while unpacking nested archives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveLimits {
    /// Maximum nested archive recursion depth.
    pub max_depth: usize,
    /// Maximum number of archive entries inspected across all depths.
    pub max_entries: usize,
    /// Maximum uncompressed bytes allowed for any single entry.
    pub max_entry_bytes: usize,
    /// Maximum total uncompressed bytes across all entries.
    pub max_total_bytes: usize,
    /// Maximum allowed uncompressed-to-compressed ratio (applied above 4 KiB).
    pub max_compression_ratio: usize,
}

impl Default for ArchiveLimits {
    fn default() -> Self {
        Self {
            max_depth: 3,
            max_entries: 128,
            max_entry_bytes: 4 * 1024 * 1024,
            max_total_bytes: 16 * 1024 * 1024,
            max_compression_ratio: 100,
        }
    }
}

/// Errors returned when an archive violates resource limits or is malformed.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ArchiveError {
    /// Nested archive exceeded `max_depth`.
    #[error("archive recursion depth exceeded")]
    DepthExceeded,
    /// Archive exceeded `max_entries`.
    #[error("archive entry count limit exceeded")]
    EntryLimitExceeded,
    /// An entry or total archive exceeded byte size limits.
    #[error("archive uncompressed size limit exceeded")]
    SizeLimitExceeded,
    /// Decompression ratio exceeded `max_compression_ratio`.
    #[error("archive compression ratio limit exceeded (possible decompression bomb)")]
    CompressionRatioExceeded,
    /// Archive header or stream is corrupt/truncated.
    #[error("malformed archive: {0}")]
    Malformed(String),
}

/// Supported archive container formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveFormat {
    /// ZIP container (`PK\x03\x04` or empty `PK\x05\x06`).
    Zip,
    /// GZIP stream (`\x1f\x8b`).
    Gzip,
    /// POSIX `ustar` TAR archive.
    Tar,
}

/// Detects whether `prefix` begins with a supported archive signature.
#[must_use]
pub fn detect_archive_format(prefix: &[u8]) -> Option<ArchiveFormat> {
    if prefix.starts_with(&[0x1F, 0x8B]) {
        return Some(ArchiveFormat::Gzip);
    }
    if prefix.starts_with(b"PK\x03\x04") || prefix.starts_with(b"PK\x05\x06") {
        return Some(ArchiveFormat::Zip);
    }
    if prefix.get(257..262) == Some(b"ustar") {
        return Some(ArchiveFormat::Tar);
    }
    None
}

/// Returns `true` if `prefix` matches a supported archive format (ZIP, GZIP, or TAR).
#[must_use]
pub fn is_supported_archive(prefix: &[u8]) -> bool {
    detect_archive_format(prefix).is_some()
}

struct InspectState {
    entries_seen: usize,
    total_bytes: usize,
}

/// Recursively unpacks `data` within `limits`, calling `inspect_entry(entry_name, bytes)` on each
/// extracted payload.
///
/// Stops and returns `Ok(Some(rule_name))` on the first malicious detection, or `Ok(None)` if clean.
///
/// # Errors
///
/// Returns [`ArchiveError`] if decompression-bomb limits are breached or headers are malformed.
pub fn inspect_archive_bytes<F>(
    data: &[u8],
    limits: &ArchiveLimits,
    inspect_entry: &mut F,
) -> Result<Option<String>, ArchiveError>
where
    F: FnMut(&str, &[u8]) -> Option<String>,
{
    let mut state = InspectState {
        entries_seen: 0,
        total_bytes: 0,
    };
    inspect_recursive(data, 0, "", limits, &mut state, inspect_entry)
}

fn inspect_recursive<F>(
    data: &[u8],
    depth: usize,
    prefix_path: &str,
    limits: &ArchiveLimits,
    state: &mut InspectState,
    inspect_entry: &mut F,
) -> Result<Option<String>, ArchiveError>
where
    F: FnMut(&str, &[u8]) -> Option<String>,
{
    if depth > limits.max_depth {
        return Err(ArchiveError::DepthExceeded);
    }
    let Some(format) = detect_archive_format(data) else {
        return Ok(None);
    };

    match format {
        ArchiveFormat::Gzip => {
            let decoder = MultiGzDecoder::new(Cursor::new(data));
            let decompressed = read_bounded(
                decoder,
                data.len(),
                limits.max_entry_bytes,
                limits.max_compression_ratio,
            )?;
            let name = if prefix_path.is_empty() {
                "gzip-stream".to_owned()
            } else {
                format!("{prefix_path}:gzip-stream")
            };
            handle_extracted_entry(&name, &decompressed, depth, limits, state, inspect_entry)
        }
        ArchiveFormat::Tar => inspect_tar(data, depth, prefix_path, limits, state, inspect_entry),
        ArchiveFormat::Zip => inspect_zip(data, depth, prefix_path, limits, state, inspect_entry),
    }
}

fn handle_extracted_entry<F>(
    entry_name: &str,
    bytes: &[u8],
    depth: usize,
    limits: &ArchiveLimits,
    state: &mut InspectState,
    inspect_entry: &mut F,
) -> Result<Option<String>, ArchiveError>
where
    F: FnMut(&str, &[u8]) -> Option<String>,
{
    state.entries_seen += 1;
    if state.entries_seen > limits.max_entries {
        return Err(ArchiveError::EntryLimitExceeded);
    }
    state.total_bytes = state
        .total_bytes
        .checked_add(bytes.len())
        .ok_or(ArchiveError::SizeLimitExceeded)?;
    if state.total_bytes > limits.max_total_bytes {
        return Err(ArchiveError::SizeLimitExceeded);
    }

    if detect_archive_format(bytes).is_some() {
        match inspect_recursive(bytes, depth + 1, entry_name, limits, state, inspect_entry) {
            Ok(Some(hit)) => return Ok(Some(hit)),
            Ok(None) | Err(ArchiveError::Malformed(_)) => {}
            Err(limit_err) => return Err(limit_err),
        }
    }

    if let Some(rule) = inspect_entry(entry_name, bytes) {
        return Ok(Some(format!("Archive({entry_name}):{rule}")));
    }

    Ok(None)
}

fn read_bounded<R: Read>(
    mut reader: R,
    compressed_len: usize,
    max_bytes: usize,
    max_ratio: usize,
) -> Result<Vec<u8>, ArchiveError> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = reader
            .read(&mut chunk)
            .map_err(|e| ArchiveError::Malformed(e.to_string()))?;
        if n == 0 {
            break;
        }
        let next_len = out
            .len()
            .checked_add(n)
            .ok_or(ArchiveError::SizeLimitExceeded)?;
        if next_len > max_bytes {
            return Err(ArchiveError::SizeLimitExceeded);
        }
        if next_len > 4096 {
            let denom = compressed_len.max(1);
            if next_len / denom > max_ratio {
                return Err(ArchiveError::CompressionRatioExceeded);
            }
        }
        out.extend_from_slice(&chunk[..n]);
    }
    Ok(out)
}

fn inspect_tar<F>(
    data: &[u8],
    depth: usize,
    prefix_path: &str,
    limits: &ArchiveLimits,
    state: &mut InspectState,
    inspect_entry: &mut F,
) -> Result<Option<String>, ArchiveError>
where
    F: FnMut(&str, &[u8]) -> Option<String>,
{
    let mut offset = 0usize;
    while let Some(header) = data.get(offset..offset + 512) {
        offset += 512;
        if header.iter().all(|&b| b == 0) {
            break;
        }
        let name_bytes = header
            .get(..100)
            .ok_or_else(|| ArchiveError::Malformed("truncated tar header name".to_owned()))?;
        let name = parse_c_str(name_bytes);
        let size_bytes = header
            .get(124..136)
            .ok_or_else(|| ArchiveError::Malformed("truncated tar header size".to_owned()))?;
        let size = parse_tar_octal(size_bytes)?;
        let typeflag = *header.get(156).unwrap_or(&b'0');

        if size > limits.max_entry_bytes {
            return Err(ArchiveError::SizeLimitExceeded);
        }

        let payload_end = offset
            .checked_add(size)
            .ok_or(ArchiveError::SizeLimitExceeded)?;
        let payload = data
            .get(offset..payload_end)
            .ok_or_else(|| ArchiveError::Malformed("truncated tar entry payload".to_owned()))?;

        let padded_size = size.div_ceil(512).saturating_mul(512);
        offset = offset
            .checked_add(padded_size)
            .ok_or(ArchiveError::SizeLimitExceeded)?;

        // Inspect regular files ('0' or '\0'), and still count skipped records against max_entries.
        if typeflag == b'0' || typeflag == 0 {
            let full_name = if prefix_path.is_empty() {
                name
            } else {
                format!("{prefix_path}/{name}")
            };
            if let Some(hit) =
                handle_extracted_entry(&full_name, payload, depth, limits, state, inspect_entry)?
            {
                return Ok(Some(hit));
            }
        } else {
            state.entries_seen += 1;
            if state.entries_seen > limits.max_entries {
                return Err(ArchiveError::EntryLimitExceeded);
            }
        }
    }
    Ok(None)
}

fn inspect_zip<F>(
    data: &[u8],
    depth: usize,
    prefix_path: &str,
    limits: &ArchiveLimits,
    state: &mut InspectState,
    inspect_entry: &mut F,
) -> Result<Option<String>, ArchiveError>
where
    F: FnMut(&str, &[u8]) -> Option<String>,
{
    // Parse ZIP Central Directory via End of Central Directory (EOCD) record.
    let eocd_pos = find_zip_eocd(data).ok_or_else(|| {
        ArchiveError::Malformed("missing ZIP end-of-central-directory".to_owned())
    })?;
    let entry_count = usize::from(read_u16_le(data, eocd_pos + 10)?);
    if entry_count > limits.max_entries {
        return Err(ArchiveError::EntryLimitExceeded);
    }
    let cd_size = usize::try_from(read_u32_le(data, eocd_pos + 12)?)
        .map_err(|_| ArchiveError::SizeLimitExceeded)?;
    let cd_offset = usize::try_from(read_u32_le(data, eocd_pos + 16)?)
        .map_err(|_| ArchiveError::SizeLimitExceeded)?;
    let cd_end = cd_offset
        .checked_add(cd_size)
        .ok_or(ArchiveError::SizeLimitExceeded)?;
    if cd_end > eocd_pos {
        return Err(ArchiveError::Malformed(
            "ZIP central directory out of bounds".to_owned(),
        ));
    }

    let mut pos = cd_offset;
    for _ in 0..entry_count {
        if pos + 46 > cd_end || data.get(pos..pos + 4) != Some(b"PK\x01\x02") {
            return Err(ArchiveError::Malformed(
                "invalid ZIP central directory header".to_owned(),
            ));
        }
        let method = read_u16_le(data, pos + 10)?;
        let comp_size = usize::try_from(read_u32_le(data, pos + 20)?)
            .map_err(|_| ArchiveError::SizeLimitExceeded)?;
        let uncomp_size = usize::try_from(read_u32_le(data, pos + 24)?)
            .map_err(|_| ArchiveError::SizeLimitExceeded)?;
        let name_len = usize::from(read_u16_le(data, pos + 28)?);
        let extra_len = usize::from(read_u16_le(data, pos + 30)?);
        let comment_len = usize::from(read_u16_le(data, pos + 32)?);
        let local_offset = usize::try_from(read_u32_le(data, pos + 42)?)
            .map_err(|_| ArchiveError::SizeLimitExceeded)?;

        let name_end = pos + 46 + name_len;
        let name_bytes = data
            .get(pos + 46..name_end)
            .ok_or_else(|| ArchiveError::Malformed("truncated ZIP entry name".to_owned()))?;
        let name = String::from_utf8_lossy(name_bytes).into_owned();
        pos = name_end
            .checked_add(extra_len)
            .and_then(|v| v.checked_add(comment_len))
            .ok_or(ArchiveError::SizeLimitExceeded)?;

        if name.ends_with('/') {
            continue;
        }
        // Read and decompress entry payload from Local File Header.
        let decompressed =
            extract_zip_entry(data, local_offset, comp_size, uncomp_size, method, limits)?;

        let full_name = if prefix_path.is_empty() {
            name
        } else {
            format!("{prefix_path}/{name}")
        };
        if let Some(hit) = handle_extracted_entry(
            &full_name,
            &decompressed,
            depth,
            limits,
            state,
            inspect_entry,
        )? {
            return Ok(Some(hit));
        }
    }

    Ok(None)
}

fn extract_zip_entry(
    data: &[u8],
    local_offset: usize,
    comp_size: usize,
    uncomp_size: usize,
    method: u16,
    limits: &ArchiveLimits,
) -> Result<Vec<u8>, ArchiveError> {
    if uncomp_size > limits.max_entry_bytes {
        return Err(ArchiveError::SizeLimitExceeded);
    }
    if uncomp_size > 4096 && uncomp_size / comp_size.max(1) > limits.max_compression_ratio {
        return Err(ArchiveError::CompressionRatioExceeded);
    }

    if data.get(local_offset..local_offset + 4) != Some(b"PK\x03\x04") {
        return Err(ArchiveError::Malformed(
            "invalid ZIP local file header".to_owned(),
        ));
    }
    let lf_name_len = usize::from(read_u16_le(data, local_offset + 26)?);
    let lf_extra_len = usize::from(read_u16_le(data, local_offset + 28)?);
    let payload_start = local_offset
        .checked_add(30)
        .and_then(|v| v.checked_add(lf_name_len))
        .and_then(|v| v.checked_add(lf_extra_len))
        .ok_or(ArchiveError::SizeLimitExceeded)?;
    let payload_end = payload_start
        .checked_add(comp_size)
        .ok_or(ArchiveError::SizeLimitExceeded)?;
    let compressed = data
        .get(payload_start..payload_end)
        .ok_or_else(|| ArchiveError::Malformed("truncated ZIP entry payload".to_owned()))?;

    match method {
        0 => {
            if compressed.len() > limits.max_entry_bytes {
                return Err(ArchiveError::SizeLimitExceeded);
            }
            Ok(compressed.to_vec())
        }
        8 => read_bounded(
            DeflateDecoder::new(Cursor::new(compressed)),
            compressed.len(),
            limits.max_entry_bytes,
            limits.max_compression_ratio,
        ),
        other => Err(ArchiveError::Malformed(format!(
            "unsupported ZIP compression method {other}"
        ))),
    }
}

fn find_zip_eocd(data: &[u8]) -> Option<usize> {
    if data.len() < 22 {
        return None;
    }
    let min_pos = data.len().saturating_sub(22 + 65_535);
    (min_pos..=data.len() - 22).rev().find(|&pos| {
        if data.get(pos..pos + 4) != Some(b"PK\x05\x06") {
            return false;
        }
        let Ok(comment_len) = read_u16_le(data, pos + 20) else {
            return false;
        };
        if pos + 22 + usize::from(comment_len) != data.len() {
            return false;
        }
        let (Ok(cd_size), Ok(cd_offset)) =
            (read_u32_le(data, pos + 12), read_u32_le(data, pos + 16))
        else {
            return false;
        };
        usize::try_from(cd_offset)
            .ok()
            .zip(usize::try_from(cd_size).ok())
            .and_then(|(off, sz)| off.checked_add(sz))
            .is_some_and(|end| end <= pos)
    })
}

fn read_u16_le(data: &[u8], offset: usize) -> Result<u16, ArchiveError> {
    let slice = data
        .get(offset..offset + 2)
        .ok_or_else(|| ArchiveError::Malformed("unexpected EOF reading u16".to_owned()))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(data: &[u8], offset: usize) -> Result<u32, ArchiveError> {
    let slice = data
        .get(offset..offset + 4)
        .ok_or_else(|| ArchiveError::Malformed("unexpected EOF reading u32".to_owned()))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn parse_c_str(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn parse_tar_octal(bytes: &[u8]) -> Result<usize, ArchiveError> {
    let text = parse_c_str(bytes);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(0);
    }
    usize::from_str_radix(trimmed, 8)
        .map_err(|_| ArchiveError::Malformed(format!("invalid tar octal size `{trimmed}`")))
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::{DeflateEncoder, GzEncoder};

    use super::*;
    use crate::scanner::engine::EICAR_SIGNATURE;

    fn build_single_entry_tar(name: &str, payload: &[u8]) -> Vec<u8> {
        let mut header = [0u8; 512];
        let name_bytes = name.as_bytes();
        header[..name_bytes.len()].copy_from_slice(name_bytes);
        header[100..108].copy_from_slice(b"0000644\0");
        header[108..116].copy_from_slice(b"0000000\0");
        header[116..124].copy_from_slice(b"0000000\0");
        let size_octal = format!("{:011o}\0", payload.len());
        header[124..136].copy_from_slice(size_octal.as_bytes());
        header[136..148].copy_from_slice(b"00000000000\0");
        header[148..156].copy_from_slice(b"        ");
        header[156] = b'0';
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");

        let checksum: u32 = header.iter().map(|&b| u32::from(b)).sum();
        let cksum_str = format!("{checksum:06o}\0 ");
        header[148..156].copy_from_slice(cksum_str.as_bytes());

        let mut tar = Vec::from(header);
        tar.extend_from_slice(payload);
        let pad = (512 - (payload.len() % 512)) % 512;
        tar.resize(tar.len() + pad + 1024, 0);
        tar
    }

    fn build_deflate_zip(name: &str, payload: &[u8]) -> Vec<u8> {
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
        enc.write_all(payload).expect("deflate write");
        let comp = enc.finish().expect("deflate finish");
        let name_bytes = name.as_bytes();
        let crc = 0u32; // Not checked by our minimal reader.

        let mut zip = Vec::new();
        // Local File Header
        zip.extend_from_slice(b"PK\x03\x04");
        zip.extend_from_slice(&20u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&8u16.to_le_bytes()); // DEFLATE
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&crc.to_le_bytes());
        zip.extend_from_slice(&u32::try_from(comp.len()).expect("u32").to_le_bytes());
        zip.extend_from_slice(&u32::try_from(payload.len()).expect("u32").to_le_bytes());
        zip.extend_from_slice(&u16::try_from(name_bytes.len()).expect("u16").to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(name_bytes);
        zip.extend_from_slice(&comp);

        let cd_offset = zip.len();
        // Central Directory Header
        zip.extend_from_slice(b"PK\x01\x02");
        zip.extend_from_slice(&20u16.to_le_bytes());
        zip.extend_from_slice(&20u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&8u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&crc.to_le_bytes());
        zip.extend_from_slice(&u32::try_from(comp.len()).expect("u32").to_le_bytes());
        zip.extend_from_slice(&u32::try_from(payload.len()).expect("u32").to_le_bytes());
        zip.extend_from_slice(&u16::try_from(name_bytes.len()).expect("u16").to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u32.to_le_bytes());
        zip.extend_from_slice(&0u32.to_le_bytes()); // local offset = 0
        zip.extend_from_slice(name_bytes);

        let cd_size = zip.len() - cd_offset;
        // EOCD
        zip.extend_from_slice(b"PK\x05\x06");
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&1u16.to_le_bytes());
        zip.extend_from_slice(&1u16.to_le_bytes());
        zip.extend_from_slice(&u32::try_from(cd_size).expect("u32").to_le_bytes());
        zip.extend_from_slice(&u32::try_from(cd_offset).expect("u32").to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip
    }

    #[test]
    fn detects_eicar_nested_inside_zip_and_targz() {
        let zip_bytes = build_deflate_zip("dropper/eicar.com", EICAR_SIGNATURE);
        let hit =
            inspect_archive_bytes(&zip_bytes, &ArchiveLimits::default(), &mut |_name, data| {
                data.windows(EICAR_SIGNATURE.len())
                    .any(|w| w == EICAR_SIGNATURE)
                    .then(|| "EICAR-Test-Signature".to_owned())
            })
            .expect("zip inspect");
        assert_eq!(
            hit.as_deref(),
            Some("Archive(dropper/eicar.com):EICAR-Test-Signature")
        );

        let tar_bytes = build_single_entry_tar("eicar.com", EICAR_SIGNATURE);
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&tar_bytes).expect("gz write");
        let targz = gz.finish().expect("gz finish");

        let hit_gz =
            inspect_archive_bytes(&targz, &ArchiveLimits::default(), &mut |_name, data| {
                data.windows(EICAR_SIGNATURE.len())
                    .any(|w| w == EICAR_SIGNATURE)
                    .then(|| "EICAR-Test-Signature".to_owned())
            })
            .expect("tar.gz inspect");
        assert_eq!(
            hit_gz.as_deref(),
            Some("Archive(gzip-stream/eicar.com):EICAR-Test-Signature")
        );
    }

    #[test]
    fn rejects_decompression_bomb_and_truncated_archives_without_panicking() {
        // 512 KiB of zeroes compresses to < 1 KiB -> ratio > 500x.
        let zeroes = vec![0u8; 512 * 1024];
        let mut gz = GzEncoder::new(Vec::new(), Compression::best());
        gz.write_all(&zeroes).expect("gz write");
        let bomb = gz.finish().expect("gz finish");

        let err = inspect_archive_bytes(&bomb, &ArchiveLimits::default(), &mut |_, _| None)
            .expect_err("bomb must be rejected");
        assert_eq!(err, ArchiveError::CompressionRatioExceeded);

        // Truncated ZIP must fail cleanly without panicking.
        let truncated_zip = b"PK\x03\x04truncated";
        assert!(
            inspect_archive_bytes(truncated_zip, &ArchiveLimits::default(), &mut |_, _| None)
                .is_err()
        );
    }

    #[test]
    fn scans_all_concatenated_gzip_members() {
        let mut gz1 = GzEncoder::new(Vec::new(), Compression::default());
        gz1.write_all(b"benign first member").expect("gz1 write");
        let mut combined = gz1.finish().expect("gz1 finish");

        let mut gz2 = GzEncoder::new(Vec::new(), Compression::default());
        gz2.write_all(EICAR_SIGNATURE).expect("gz2 write");
        combined.extend_from_slice(&gz2.finish().expect("gz2 finish"));

        let hit =
            inspect_archive_bytes(&combined, &ArchiveLimits::default(), &mut |_name, data| {
                data.windows(EICAR_SIGNATURE.len())
                    .any(|w| w == EICAR_SIGNATURE)
                    .then(|| "EICAR-Test-Signature".to_owned())
            })
            .expect("multi-member gz inspect");
        assert_eq!(
            hit.as_deref(),
            Some("Archive(gzip-stream):EICAR-Test-Signature")
        );
    }
}
