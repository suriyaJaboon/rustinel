use super::{win874, ExtractError, ExtractLimits};

pub(super) fn extract(bytes: &[u8], limits: &ExtractLimits) -> Result<String, ExtractError> {
    limits.check_deadline()?;
    if bytes.len() > limits.max_text_bytes {
        return Err(ExtractError::LimitHit("text"));
    }
    let text = decode(bytes);
    // Decoding can expand the input (Windows-874 and lossy replacement up to 3x).
    if text.len() > limits.max_text_bytes {
        return Err(ExtractError::LimitHit("text"));
    }
    Ok(text)
}

fn decode(bytes: &[u8]) -> String {
    if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8_lossy(rest).into_owned();
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        return utf16(rest, u16::from_le_bytes);
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        return utf16(rest, u16::from_be_bytes);
    }
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_owned(),
        // Mostly-UTF-8 text with a few stray bytes (a truncated tail, one bad
        // row) stays UTF-8 and loses only those bytes; anything else is taken
        // as Windows-874.
        Err(_) if mostly_utf8(bytes) => String::from_utf8_lossy(bytes).into_owned(),
        Err(_) => win874::decode(bytes),
    }
}

/// True when invalid bytes are at most 10% of the non-ASCII bytes. Genuine
/// Windows-874 Thai is almost all non-ASCII and mostly invalid as UTF-8
/// (lone continuation bytes), so it lands far above this line.
fn mostly_utf8(bytes: &[u8]) -> bool {
    let mut valid = 0usize;
    let mut invalid = 0usize;
    for chunk in bytes.utf8_chunks() {
        valid = valid.saturating_add(chunk.valid().bytes().filter(|b| !b.is_ascii()).count());
        invalid = invalid.saturating_add(chunk.invalid().len());
    }
    invalid.saturating_mul(10) <= valid.saturating_add(invalid)
}

fn utf16(bytes: &[u8], unit: fn([u8; 2]) -> u16) -> String {
    let units = bytes.as_chunks::<2>().0.iter().map(|c| unit(*c));
    char::decode_utf16(units)
        .map(|r| r.unwrap_or('\u{FFFD}'))
        .collect()
}
