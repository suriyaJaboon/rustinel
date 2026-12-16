//! Thai national ID detector.

use super::text::{keyword_near_bytes, lowercase_all, normalize_thai_digits};
use super::{default_keywords, Confidence, DetectorKind, Finding, DEFAULT_ID_KEYWORDS};

const WINDOW: usize = 300;
const GROUPS: [usize; 5] = [1, 4, 5, 2, 1];

pub(crate) fn thai_id_checksum_ok(digits: &[u8; 13]) -> bool {
    let sum: u32 = digits[..12]
        .iter()
        .enumerate()
        .map(|(i, d)| u32::from(*d) * (13 - i as u32))
        .sum();
    let check = (11 - sum % 11) % 10;
    check == u32::from(digits[12])
}

fn run_len(b: &[u8], i: usize) -> usize {
    b[i..].iter().take_while(|c| c.is_ascii_digit()).count()
}

/// Parses `d-dddd-ddddd-dd-d` (hyphen or space separators) at `i`; returns the end offset.
fn dashed_end(b: &[u8], i: usize) -> Option<usize> {
    let mut p = i;
    for (gi, g) in GROUPS.iter().enumerate() {
        if gi > 0 {
            if !matches!(b.get(p), Some(b'-' | b' ')) {
                return None;
            }
            p += 1;
        }
        if run_len(b, p) != *g {
            return None;
        }
        p += g;
    }
    Some(p)
}

pub(crate) fn find_thai_ids(text: &str, keywords: &[String]) -> Vec<Finding> {
    let text = normalize_thai_digits(text);
    let text: &str = &text;
    let kws = if keywords.is_empty() {
        lowercase_all(&default_keywords(DEFAULT_ID_KEYWORDS))
    } else {
        lowercase_all(keywords)
    };
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if !b[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        let run = run_len(b, i);
        let end = if run == 13 {
            Some(i + 13)
        } else if run == 1 {
            dashed_end(b, i)
        } else {
            None
        };
        let Some(end) = end else {
            i += run;
            continue;
        };
        // A dashed form must not be glued to a following digit.
        if b.get(end).is_some_and(u8::is_ascii_digit) {
            i += run;
            continue;
        }
        let digits: Vec<u8> = b[i..end]
            .iter()
            .filter(|c| c.is_ascii_digit())
            .map(|c| c - b'0')
            .collect();
        if let Ok(arr) = <[u8; 13]>::try_from(digits.as_slice()) {
            if (1..=8).contains(&arr[0]) && thai_id_checksum_ok(&arr) {
                let confidence = if keyword_near_bytes(text, i, end, &kws, WINDOW) {
                    Confidence::High
                } else {
                    Confidence::Low
                };
                out.push(Finding {
                    kind: DetectorKind::ThaiId,
                    confidence,
                    value: arr.iter().map(|d| char::from(b'0' + d)).collect(),
                });
                i = end;
                continue;
            }
        }
        i += run;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "1103702071811";

    fn kw() -> Vec<String> {
        default_keywords(DEFAULT_ID_KEYWORDS)
    }

    #[test]
    fn thai_id_valid_checksum_found() {
        let f = find_thai_ids("ID 1103702071811", &kw());
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].kind, DetectorKind::ThaiId);
        assert_eq!(f[0].confidence, Confidence::Low);
        assert_eq!(f[0].value, ID);
    }

    #[test]
    fn thai_id_dashed_form_found() {
        let f = find_thai_ids("1-1037-02071-81-1", &kw());
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].value, ID);
    }

    #[test]
    fn thai_id_thai_digits_normalized() {
        let f = find_thai_ids("๑๑๐๓๗๐๒๐๗๑๘๑๑", &kw());
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].value, ID);
    }

    #[test]
    fn thai_id_bad_checksum_rejected() {
        assert!(find_thai_ids("1103702071812", &kw()).is_empty());
    }

    #[test]
    fn thai_id_first_digit_0_or_9_rejected() {
        // Both have valid checksums but an invalid leading digit.
        for lead in [0u8, 9u8] {
            let mut d = [lead, 1, 0, 3, 7, 0, 2, 0, 7, 1, 8, 1, 0];
            let sum: u32 = d[..12]
                .iter()
                .enumerate()
                .map(|(i, x)| u32::from(*x) * (13 - i as u32))
                .sum();
            d[12] = ((11 - sum % 11) % 10) as u8;
            assert!(thai_id_checksum_ok(&d));
            let s: String = d.iter().map(|x| char::from(b'0' + x)).collect();
            assert!(find_thai_ids(&s, &kw()).is_empty(), "{s}");
        }
    }

    #[test]
    fn thai_id_inside_longer_number_rejected() {
        assert!(find_thai_ids("91103702071811", &kw()).is_empty());
        assert!(find_thai_ids("11037020718115", &kw()).is_empty());
    }

    #[test]
    fn thai_id_keyword_within_300_chars_is_high() {
        let near = format!("เลขประจำตัวประชาชน: {ID}");
        assert_eq!(find_thai_ids(&near, &kw())[0].confidence, Confidence::High);
        let far = format!("เลขประจำตัวประชาชน{}{ID}", "x".repeat(301));
        assert_eq!(find_thai_ids(&far, &kw())[0].confidence, Confidence::Low);
    }
}
