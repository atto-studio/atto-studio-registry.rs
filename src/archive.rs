//! Bounded ustar archive encoder/decoder with strict path validation.
//!
//! Only regular files with relative, traversal-free ASCII paths are accepted.
//! Links, devices, absolute paths, `..`, duplicate entries and oversized
//! archives are rejected before any extraction could occur.

use std::fmt;

/// Maximum accepted archive size, in bytes.
pub const MAX_ARCHIVE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum number of entries in an archive.
pub const MAX_ARCHIVE_ENTRIES: usize = 64;
/// Maximum size of one entry, in bytes.
pub const MAX_ENTRY_BYTES: usize = 2 * 1024 * 1024;
/// Maximum accepted entry path length.
pub const MAX_ENTRY_PATH: usize = 100;

/// Archive validation failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArchiveError {
    /// The archive or an entry exceeded a size bound.
    TooLarge,
    /// The archive exceeded the entry count bound.
    TooManyEntries,
    /// An entry path was absolute, traversing, empty or contained forbidden
    /// characters.
    InvalidPath,
    /// An entry path appeared twice.
    DuplicatePath,
    /// An entry used a link, directory-like or otherwise unsupported type.
    UnsupportedEntry,
    /// The header, checksum or padding was malformed.
    Malformed,
}

impl ArchiveError {
    /// Stable machine-readable code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidPath | Self::DuplicatePath => "archive_invalid_path",
            Self::TooLarge | Self::TooManyEntries | Self::UnsupportedEntry | Self::Malformed => {
                "archive_invalid"
            }
        }
    }
}

impl fmt::Display for ArchiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooLarge => "archive exceeds size limits",
            Self::TooManyEntries => "archive has too many entries",
            Self::InvalidPath => "archive entry path is invalid",
            Self::DuplicatePath => "archive contains a duplicate entry path",
            Self::UnsupportedEntry => "archive entry type is not supported",
            Self::Malformed => "archive is malformed",
        })
    }
}

impl std::error::Error for ArchiveError {}

/// One regular file inside an archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveEntry {
    /// Relative path.
    pub path: String,
    /// File bytes.
    pub data: Vec<u8>,
}

/// Validate an archive path.
///
/// # Errors
///
/// Returns [`ArchiveError::InvalidPath`] for empty, absolute, traversing or
/// non-portable paths.
pub fn validate_archive_path(path: &str) -> Result<(), ArchiveError> {
    if path.is_empty() || path.len() > MAX_ENTRY_PATH || !path.is_ascii() {
        return Err(ArchiveError::InvalidPath);
    }
    if path.starts_with('/') || path.contains('\\') || path.contains(':') {
        return Err(ArchiveError::InvalidPath);
    }
    if !path
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b'+'))
    {
        return Err(ArchiveError::InvalidPath);
    }
    for component in path.split('/') {
        if component.is_empty() || component == "." || component == ".." {
            return Err(ArchiveError::InvalidPath);
        }
    }
    Ok(())
}

/// Encode entries as a bounded ustar archive.
///
/// # Errors
///
/// Returns [`ArchiveError`] for invalid paths, duplicates or size bounds.
pub fn encode_archive(entries: &[ArchiveEntry]) -> Result<Vec<u8>, ArchiveError> {
    if entries.len() > MAX_ARCHIVE_ENTRIES {
        return Err(ArchiveError::TooManyEntries);
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut total = 0usize;
    for entry in entries {
        validate_archive_path(&entry.path)?;
        if !seen.insert(entry.path.as_str()) {
            return Err(ArchiveError::DuplicatePath);
        }
        if entry.data.len() > MAX_ENTRY_BYTES {
            return Err(ArchiveError::TooLarge);
        }
        total = total.saturating_add(entry.data.len());
        if total > MAX_ARCHIVE_BYTES {
            return Err(ArchiveError::TooLarge);
        }
    }
    let mut output = Vec::new();
    for entry in entries {
        let mut header = [0u8; 512];
        header[..entry.path.len()].copy_from_slice(entry.path.as_bytes());
        write_octal(&mut header[100..108], 0o644);
        write_octal(&mut header[108..116], 0);
        write_octal(&mut header[116..124], 0);
        write_octal(&mut header[124..136], entry.data.len() as u64);
        write_octal(&mut header[136..148], 0);
        header[148..156].copy_from_slice(b"        ");
        header[156] = b'0';
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        let checksum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
        let checksum_field = format!("{checksum:06o}\0 ");
        header[148..156].copy_from_slice(checksum_field.as_bytes());
        output.extend_from_slice(&header);
        output.extend_from_slice(&entry.data);
        let padding = (512 - (entry.data.len() % 512)) % 512;
        output.extend(std::iter::repeat(0u8).take(padding));
        if output.len() > MAX_ARCHIVE_BYTES {
            return Err(ArchiveError::TooLarge);
        }
    }
    output.extend_from_slice(&[0u8; 1024]);
    if output.len() > MAX_ARCHIVE_BYTES {
        return Err(ArchiveError::TooLarge);
    }
    Ok(output)
}

/// Decode and validate a bounded ustar archive without writing to disk.
///
/// # Errors
///
/// Returns [`ArchiveError`] for oversized archives, malformed headers, bad
/// checksums, unsupported entry types, path traversal and duplicate entries.
pub fn decode_archive(bytes: &[u8]) -> Result<Vec<ArchiveEntry>, ArchiveError> {
    if bytes.len() > MAX_ARCHIVE_BYTES {
        return Err(ArchiveError::TooLarge);
    }
    let mut entries = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut offset = 0usize;
    let mut total = 0usize;
    while offset < bytes.len() {
        if bytes.len() - offset < 512 {
            return Err(ArchiveError::Malformed);
        }
        let block = &bytes[offset..offset + 512];
        if block.iter().all(|&byte| byte == 0) {
            break;
        }
        if entries.len() >= MAX_ARCHIVE_ENTRIES {
            return Err(ArchiveError::TooManyEntries);
        }
        if &block[257..263] != b"ustar\0" {
            return Err(ArchiveError::Malformed);
        }
        let expected_checksum = parse_octal(&block[148..156])?;
        let mut header = [0u8; 512];
        header.copy_from_slice(block);
        header[148..156].copy_from_slice(b"        ");
        let actual_checksum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
        if u64::from(actual_checksum) != expected_checksum {
            return Err(ArchiveError::Malformed);
        }
        let typeflag = block[156];
        if typeflag != b'0' && typeflag != 0 {
            return Err(ArchiveError::UnsupportedEntry);
        }
        if block[345..500].iter().any(|&byte| byte != 0) {
            return Err(ArchiveError::UnsupportedEntry);
        }
        let name_field = &block[..100];
        let name_end = name_field
            .iter()
            .position(|&byte| byte == 0)
            .unwrap_or(name_field.len());
        let name =
            std::str::from_utf8(&name_field[..name_end]).map_err(|_| ArchiveError::InvalidPath)?;
        validate_archive_path(name)?;
        if !seen.insert(name.to_owned()) {
            return Err(ArchiveError::DuplicatePath);
        }
        let size = parse_octal(&block[124..136])?;
        let size_usize = usize::try_from(size).map_err(|_| ArchiveError::TooLarge)?;
        if size_usize > MAX_ENTRY_BYTES {
            return Err(ArchiveError::TooLarge);
        }
        total = total.saturating_add(size_usize);
        if total > MAX_ARCHIVE_BYTES {
            return Err(ArchiveError::TooLarge);
        }
        let data_start = offset + 512;
        let data_end = data_start
            .checked_add(size_usize)
            .ok_or(ArchiveError::Malformed)?;
        if data_end > bytes.len() {
            return Err(ArchiveError::Malformed);
        }
        let padding = (512 - (size_usize % 512)) % 512;
        let next = data_end
            .checked_add(padding)
            .ok_or(ArchiveError::Malformed)?;
        if next > bytes.len() {
            return Err(ArchiveError::Malformed);
        }
        entries.push(ArchiveEntry {
            path: name.to_owned(),
            data: bytes[data_start..data_end].to_vec(),
        });
        offset = next;
    }
    Ok(entries)
}

fn write_octal(field: &mut [u8], value: u64) {
    let width = field.len() - 1;
    let text = format!("{value:0width$o}");
    let bytes = text.as_bytes();
    field[..width].fill(b'0');
    let start = width.saturating_sub(bytes.len());
    field[start..width].copy_from_slice(&bytes[bytes.len().saturating_sub(width)..]);
    field[width] = 0;
}

fn parse_octal(field: &[u8]) -> Result<u64, ArchiveError> {
    let text: Vec<u8> = field
        .iter()
        .copied()
        .take_while(|&byte| byte != 0 && byte != b' ')
        .collect();
    if text.is_empty() {
        return Ok(0);
    }
    if !text.iter().all(|byte| (b'0'..=b'7').contains(byte)) {
        return Err(ArchiveError::Malformed);
    }
    let mut value = 0u64;
    for byte in text {
        value = value
            .checked_mul(8)
            .and_then(|value| value.checked_add(u64::from(byte - b'0')))
            .ok_or(ArchiveError::Malformed)?;
    }
    Ok(value)
}
