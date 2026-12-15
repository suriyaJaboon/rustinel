//! Thai phone number detector.

use std::sync::LazyLock;

use regex::Regex;

use super::text::{normalize_thai_digits, term_within, window_bounds};
use super::{Confidence, DetectorKind, Finding};

const WINDOW: usize = 300;

/// Mobile `0[689]xxxxxxxx` or landline `0[2-7]xxxxxxx`, optional `-`/space separators.
static PHONE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"0(?:[689][0-9]|[2-7])[- ]?[0-9]{3}[- ]?[0-9]{4}")
        .unwrap_or_else(|_| unreachable!("static phone regex is valid"))
});

static TERMS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"โทร|(?i:(?-u:\b)(?:tel|telephone|mobile)(?-u:\b))")
        .unwrap_or_else(|_| unreachable!("static phone keyword regex is valid"))
});

pub(crate) fn find_thai_phones(text: &str) -> Vec<Finding> {
    let text = normalize_thai_digits(text);
    let text: &str = &text;
    let terms: Vec<(usize, usize)> = TERMS
        .find_iter(text)
        .map(|m| (m.start(), m.end()))
        .collect();
    let b = text.as_bytes();
    PHONE
        .find_iter(text)
        .filter(|m| {
            !(m.start() > 0 && b[m.start() - 1].is_ascii_digit())
                && !b.get(m.end()).is_some_and(u8::is_ascii_digit)
        })
        .map(|m| {
            let (lo, hi) = window_bounds(text, m.start(), m.end(), WINDOW);
            Finding {
                kind: DetectorKind::ThaiPhone,
                confidence: if term_within(&terms, lo, hi) {
                    Confidence::High
                } else {
                    Confidence::Low
                },
                value: m.as_str().chars().filter(char::is_ascii_digit).collect(),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thai_phone_formats() {
        let f = find_thai_phones("081-234-5678 0812345678 02 123 4567");
        assert_eq!(f.len(), 3);
        assert!(find_thai_phones("1812345678").is_empty());
        assert!(find_thai_phones("08123456789").is_empty());
        assert_eq!(f[0].value, "0812345678");
    }

    #[test]
    fn thai_phone_keyword_raises_confidence() {
        assert_eq!(
            find_thai_phones("โทร 081-234-5678")[0].confidence,
            Confidence::High
        );
        assert_eq!(
            find_thai_phones("Mobile: 0812345678")[0].confidence,
            Confidence::High
        );
        assert_eq!(
            find_thai_phones("hotel 0812345678")[0].confidence,
            Confidence::Low
        );
        assert_eq!(find_thai_phones("๐๘๑-๒๓๔-๕๖๗๘")[0].value, "0812345678");
    }
}
