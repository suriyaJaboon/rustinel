//! Health data detector: ICD-10 codes, raised by nearby medical terms.

use std::sync::LazyLock;

use regex::Regex;

use super::text::{normalize_thai_digits, term_within, window_bounds};
use super::{Confidence, DetectorKind, Finding};

const WINDOW: usize = 300;

static ICD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[A-TV-Z][0-9]{2}(?:\.[0-9]{1,2})?")
        .unwrap_or_else(|_| unreachable!("static ICD regex is valid"))
});

/// Thai terms verbatim; English case-insensitive with ASCII word boundaries;
/// `HN`/`AN` uppercase only, followed by a digit, `:` or space and digit.
static TERMS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"การวินิจฉัย|ผู้ป่วย|แพ้ยา|ประวัติการรักษา|เวชระเบียน|(?i:(?-u:\b)(?:diagnosis|icd-10)(?-u:\b))|(?-u:\b)(?:HN|AN)(?:[0-9]|:|\s[0-9])",
    )
    .unwrap_or_else(|_| unreachable!("static medical term regex is valid"))
});

fn bad_neighbor(c: char) -> bool {
    c == ':' || c == '$' || c.is_ascii_alphanumeric()
}

pub(crate) fn find_health(text: &str) -> Vec<Finding> {
    let text = normalize_thai_digits(text);
    let text: &str = &text;
    let terms: Vec<(usize, usize)> = TERMS
        .find_iter(text)
        .map(|m| (m.start(), m.end()))
        .collect();
    let mut out = Vec::new();
    for m in ICD.find_iter(text) {
        let before = text[..m.start()].chars().next_back();
        let after = text[m.end()..].chars().next();
        if before.is_some_and(bad_neighbor) || after.is_some_and(bad_neighbor) {
            continue;
        }
        let (lo, hi) = window_bounds(text, m.start(), m.end(), WINDOW);
        out.push(Finding {
            kind: DetectorKind::Health,
            confidence: if term_within(&terms, lo, hi) {
                Confidence::High
            } else {
                Confidence::Low
            },
            value: m.as_str().to_string(),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_icd_with_term_is_high() {
        let f = find_health("การวินิจฉัย: J45.9");
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].confidence, Confidence::High);
        assert_eq!(f[0].value, "J45.9");
        let f = find_health("J45.9");
        assert_eq!(f[0].confidence, Confidence::Low);
    }

    #[test]
    fn health_ignores_formulas_and_lowercase() {
        for text in ["=SUM(C12:C20)", "$C$12", "j45.9", "an apple and an orange"] {
            assert!(find_health(text).is_empty(), "{text}");
        }
        assert!(find_health("AB12").is_empty());
        assert!(find_health("J45.123").is_empty());
        let f = find_health("HN 1234567 J45.9");
        assert_eq!(f[0].confidence, Confidence::High);
        let f = find_health("hn 1234567 J45.9");
        assert_eq!(f[0].confidence, Confidence::Low);
        let f = find_health("An apple J45.9 Japan");
        assert_eq!(f[0].confidence, Confidence::Low);
        let f = find_health("Diagnosis J45.9");
        assert_eq!(f[0].confidence, Confidence::High);
        let f = find_health("undiagnosis J45.9");
        assert_eq!(f[0].confidence, Confidence::Low);
    }

    #[test]
    fn health_normalizes_thai_digits() {
        let f = find_health("HN ๑๒๓๔๕๖๗ J๔๕.๙");
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].confidence, Confidence::High);
        assert_eq!(f[0].value, "J45.9");
    }

    #[test]
    fn health_term_outside_window_is_low() {
        let text = format!("ผู้ป่วย{}J45.9", " ".repeat(400));
        assert_eq!(find_health(&text)[0].confidence, Confidence::Low);
    }
}
