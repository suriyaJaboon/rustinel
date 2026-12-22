//! Thai postal address detector.

use std::sync::LazyLock;

use regex::Regex;

use super::text::normalize_thai_digits;
use super::{Confidence, DetectorKind, Finding};

/// Address parts must lie within this many characters before the postal code.
const WINDOW: usize = 200;

fn re(pattern: &str) -> Regex {
    Regex::new(pattern).unwrap_or_else(|_| unreachable!("static address regex is valid"))
}

static POSTAL: LazyLock<Regex> = LazyLock::new(|| re(r"[0-9]{5}"));
static SUBDISTRICT: LazyLock<Regex> = LazyLock::new(|| re(r"ต\.|ตำบล|แขวง"));
static DISTRICT: LazyLock<Regex> = LazyLock::new(|| re(r"อ\.|อำเภอ|เขต"));
static PROVINCE: LazyLock<Regex> = LazyLock::new(|| re(r"จ\.|จังหวัด|กรุงเทพ"));

fn postal_in_range(code: &str) -> bool {
    code.parse::<u32>()
        .is_ok_and(|n| (10_000..=96_999).contains(&n))
}

/// `High` when all four parts are present, `Low` for a postal code plus two parts.
pub(crate) fn find_thai_addresses(text: &str) -> Vec<Finding> {
    let text = normalize_thai_digits(text);
    let text: &str = &text;
    let b = text.as_bytes();
    let mut out = Vec::new();
    for m in POSTAL.find_iter(text) {
        let glued = (m.start() > 0 && b[m.start() - 1].is_ascii_digit())
            || b.get(m.end()).is_some_and(u8::is_ascii_digit);
        if glued || !postal_in_range(m.as_str()) {
            continue;
        }
        let lo = text[..m.start()]
            .char_indices()
            .rev()
            .take(WINDOW)
            .last()
            .map_or(m.start(), |(i, _)| i);
        let window = &text[lo..m.start()];
        let firsts: Vec<usize> = [&*SUBDISTRICT, &*DISTRICT, &*PROVINCE]
            .iter()
            .filter_map(|r| r.find(window).map(|f| f.start()))
            .collect();
        let confidence = match firsts.len() {
            3 => Confidence::High,
            2 => Confidence::Low,
            _ => continue,
        };
        let Some(first) = firsts.iter().min() else {
            continue;
        };
        out.push(Finding {
            kind: DetectorKind::ThaiAddress,
            confidence,
            value: text[lo + first..m.end()].to_string(),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thai_address_full_is_high() {
        let f = find_thai_addresses("99/1 ต.บางรัก อ.เมือง จ.นนทบุรี 11000");
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].confidence, Confidence::High);
        let f = find_thai_addresses("99/1 อ.เมือง จ.นนทบุรี 11000");
        assert_eq!(f[0].confidence, Confidence::Low);
        assert!(find_thai_addresses("99/1 ต.บางรัก อ.เมือง จ.นนทบุรี").is_empty());
        assert!(find_thai_addresses("99/1 ต.บางรัก อ.เมือง จ.นนทบุรี 00000").is_empty());
        assert!(find_thai_addresses("ต.บางรัก อ.เมือง จ.นนทบุรี 97000").is_empty());
    }

    #[test]
    fn thai_address_handles_thai_digits_and_glued_numbers() {
        let f = find_thai_addresses("ต.บางรัก อ.เมือง จ.นนทบุรี ๑๑๐๐๐");
        assert_eq!(f.len(), 1);
        assert!(find_thai_addresses("ต.บางรัก อ.เมือง จ.นนทบุรี 1100012").is_empty());
    }
}
