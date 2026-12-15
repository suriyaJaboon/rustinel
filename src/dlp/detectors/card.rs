//! Payment card detector (Luhn + IIN ranges).

use super::text::{keyword_near_bytes, lowercase_all, normalize_thai_digits};
use super::{default_keywords, Confidence, DetectorKind, Finding, DEFAULT_CARD_KEYWORDS};

const WINDOW: usize = 300;

pub(crate) fn luhn_ok(digits: &str) -> bool {
    let mut sum = 0u32;
    let mut n = 0;
    for (i, c) in digits.chars().rev().enumerate() {
        let Some(mut d) = c.to_digit(10) else {
            return false;
        };
        if i % 2 == 1 {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
        n += 1;
    }
    n > 0 && sum.is_multiple_of(10)
}

fn iin_ok(d: &str) -> bool {
    let len = d.len();
    let p = |n: usize| d[..n].parse::<u32>().unwrap_or(0);
    (d.starts_with('4') && matches!(len, 13 | 16 | 19))
        || (len == 16 && ((51..=55).contains(&p(2)) || (2221..=2720).contains(&p(4))))
        || (len == 15 && matches!(p(2), 34 | 37))
        || ((16..=19).contains(&len) && (3528..=3589).contains(&p(4)))
        || ((16..=19).contains(&len) && p(2) == 62)
}

pub(crate) fn find_cards(text: &str, keywords: &[String]) -> Vec<Finding> {
    let text = normalize_thai_digits(text);
    let text: &str = &text;
    let kws = if keywords.is_empty() {
        lowercase_all(&default_keywords(DEFAULT_CARD_KEYWORDS))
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
        // Collect a chain of digit groups joined by a single space or hyphen.
        let mut groups: Vec<(usize, usize)> = Vec::new();
        let mut p = i;
        loop {
            let len = b[p..].iter().take_while(|c| c.is_ascii_digit()).count();
            groups.push((p, p + len));
            p += len;
            if matches!(b.get(p), Some(b'-' | b' ')) && b.get(p + 1).is_some_and(u8::is_ascii_digit)
            {
                p += 1;
            } else {
                break;
            }
        }
        let mut matched = None;
        'search: for si in 0..groups.len() {
            let mut total = 0;
            let mut digits = String::new();
            for &(gs, ge) in &groups[si..] {
                total += ge - gs;
                if total > 19 {
                    break;
                }
                digits.push_str(&text[gs..ge]);
                if total >= 13 && iin_ok(&digits) && luhn_ok(&digits) {
                    matched = Some((digits, groups[si].0, ge));
                    break 'search;
                }
            }
        }
        if let Some((digits, start, end)) = matched {
            let confidence = if keyword_near_bytes(text, start, end, &kws, WINDOW) {
                Confidence::High
            } else {
                Confidence::Low
            };
            out.push(Finding {
                kind: DetectorKind::Card,
                confidence,
                value: digits,
            });
            i = end;
        } else {
            i = p.max(i + 1);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kw() -> Vec<String> {
        default_keywords(DEFAULT_CARD_KEYWORDS)
    }

    #[test]
    fn card_visa_test_number_found() {
        let f = find_cards("4111 1111 1111 1111", &kw());
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].value, "4111111111111111");
        assert_eq!(f[0].confidence, Confidence::Low);
        assert!(find_cards("4111-1111-1111-1112", &kw()).is_empty());
    }

    #[test]
    fn card_unknown_iin_rejected() {
        // Luhn-valid 16 digits starting with 9.
        let s = "9111111111111110";
        assert!(luhn_ok(s));
        assert!(find_cards(s, &kw()).is_empty());
    }

    #[test]
    fn card_after_preceding_number_found() {
        for t in ["2024-01-15 4111111111111111", "ref 12 4111 1111 1111 1111"] {
            let f = find_cards(t, &kw());
            assert_eq!(f.len(), 1, "{t}");
            assert_eq!(f[0].value, "4111111111111111");
        }
    }

    #[test]
    fn card_keyword_needs_a_word_boundary() {
        for t in ["company 4111 1111 1111 1111", "Japan 4111111111111111"] {
            let f = find_cards(t, &kw());
            assert_eq!(f[0].confidence, Confidence::Low, "{t}");
        }
        for t in ["pan: 4111111111111111", "PAN 4111 1111 1111 1111"] {
            let f = find_cards(t, &kw());
            assert_eq!(f[0].confidence, Confidence::High, "{t}");
        }
    }

    #[test]
    fn card_keyword_is_high() {
        let f = find_cards("card number: 4111111111111111", &kw());
        assert_eq!(f[0].confidence, Confidence::High);
    }
}
