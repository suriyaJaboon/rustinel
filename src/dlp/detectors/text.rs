//! Shared text helpers for detectors.

use std::borrow::Cow;

/// Maps Thai digits (U+0E50..U+0E59) to ASCII digits.
pub(crate) fn normalize_thai_digits(text: &str) -> Cow<'_, str> {
    if !text.chars().any(|c| ('\u{0E50}'..='\u{0E59}').contains(&c)) {
        return Cow::Borrowed(text);
    }
    Cow::Owned(
        text.chars()
            .map(|c| {
                if ('\u{0E50}'..='\u{0E59}').contains(&c) {
                    char::from(b'0' + (c as u32 - 0x0E50) as u8)
                } else {
                    c
                }
            })
            .collect(),
    )
}

pub(crate) fn lowercase_all(keywords: &[String]) -> Vec<String> {
    keywords
        .iter()
        .filter(|k| !k.is_empty())
        .map(|k| k.to_lowercase())
        .collect()
}

/// Keyword proximity by character offsets `[start, end)`; English is
/// case-insensitive. Test oracle for [`keyword_near_bytes`].
#[cfg(test)]
pub(crate) fn keyword_near(
    text: &str,
    start: usize,
    end: usize,
    keywords: &[String],
    window_chars: usize,
) -> bool {
    let to_byte = |chars: usize| {
        text.char_indices()
            .nth(chars)
            .map_or(text.len(), |(b, _)| b)
    };
    keyword_near_bytes(
        text,
        to_byte(start),
        to_byte(end),
        &lowercase_all(keywords),
        window_chars,
    )
}

/// Same as [`keyword_near`] with byte offsets and keywords already lowercased.
pub(crate) fn keyword_near_bytes(
    text: &str,
    start: usize,
    end: usize,
    lowered_keywords: &[String],
    window_chars: usize,
) -> bool {
    if lowered_keywords.is_empty() {
        return false;
    }
    let lo = text[..start]
        .char_indices()
        .rev()
        .take(window_chars)
        .last()
        .map_or(start, |(b, _)| b);
    let hi = text[end..]
        .char_indices()
        .nth(window_chars)
        .map_or(text.len(), |(b, _)| end + b);
    let window = text[lo..hi].to_lowercase();
    lowered_keywords
        .iter()
        .any(|k| contains_keyword(&window, k))
}

/// Substring match, except that an ASCII-alphanumeric edge of the keyword
/// must sit on an ASCII word boundary, so `pan` is not found in `company` or
/// `Japan`. Thai keywords have no word boundaries and match as substrings.
fn contains_keyword(window: &str, keyword: &str) -> bool {
    let w = window.as_bytes();
    let k = keyword.as_bytes();
    let (Some(&first), Some(&last)) = (k.first(), k.last()) else {
        return false;
    };
    window.match_indices(keyword).any(|(at, _)| {
        let before_ok = !first.is_ascii_alphanumeric()
            || at == 0
            || !w.get(at - 1).is_some_and(u8::is_ascii_alphanumeric);
        let after_ok = !last.is_ascii_alphanumeric()
            || !w.get(at + k.len()).is_some_and(u8::is_ascii_alphanumeric);
        before_ok && after_ok
    })
}

/// Byte bounds `[lo, hi)` of the proximity window around `[start, end)`.
pub(crate) fn window_bounds(
    text: &str,
    start: usize,
    end: usize,
    window_chars: usize,
) -> (usize, usize) {
    let lo = text[..start]
        .char_indices()
        .rev()
        .take(window_chars)
        .last()
        .map_or(start, |(b, _)| b);
    let hi = text[end..]
        .char_indices()
        .nth(window_chars)
        .map_or(text.len(), |(b, _)| end + b);
    (lo, hi)
}

/// True when a term range (sorted by start) lies entirely inside `[lo, hi)`.
pub(crate) fn term_within(terms: &[(usize, usize)], lo: usize, hi: usize) -> bool {
    let first = terms.partition_point(|(s, _)| *s < lo);
    terms[first..]
        .iter()
        .take_while(|(s, _)| *s < hi)
        .any(|(_, e)| *e <= hi)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thai_digits_become_ascii() {
        assert_eq!(normalize_thai_digits("๐๑๒๓๔๕๖๗๘๙ a"), "0123456789 a");
        assert!(matches!(normalize_thai_digits("abc"), Cow::Borrowed(_)));
    }

    #[test]
    fn keyword_near_respects_window_and_case() {
        let kw = vec!["National ID".to_string()];
        let text = format!("national id{}X", "-".repeat(10));
        // match is the single X at char offset 21
        assert!(keyword_near(&text, 21, 22, &kw, 25));
        assert!(!keyword_near(&text, 21, 22, &kw, 5));
    }
}
