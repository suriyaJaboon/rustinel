//! Windows-874 (Thai) decoding. Table in code; no extra crate.

pub(super) fn decode_byte(b: u8) -> char {
    match b {
        0x00..=0x7F => char::from(b),
        0x80 => '\u{20AC}',
        0x85 => '\u{2026}',
        0x91 => '\u{2018}',
        0x92 => '\u{2019}',
        0x93 => '\u{201C}',
        0x94 => '\u{201D}',
        0x95 => '\u{2022}',
        0x96 => '\u{2013}',
        0x97 => '\u{2014}',
        0xA1..=0xDA | 0xDF..=0xFB => {
            char::from_u32(0x0E01 + u32::from(b - 0xA1)).unwrap_or('\u{FFFD}')
        }
        _ => '\u{FFFD}',
    }
}

pub(super) fn decode(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| decode_byte(b)).collect()
}
