//! Policy keyword detector.

use super::{Confidence, DetectorKind, Finding};

/// One finding per distinct keyword present; English is case-insensitive.
pub(crate) fn find_keywords(text: &str, list: &[String]) -> Vec<Finding> {
    let lower = text.to_lowercase();
    let mut seen = std::collections::BTreeSet::new();
    list.iter()
        .filter(|k| !k.is_empty())
        .filter(|k| lower.contains(k.to_lowercase().as_str()))
        .filter(|k| seen.insert(k.to_lowercase()))
        .map(|k| Finding {
            kind: DetectorKind::Keyword,
            confidence: Confidence::High,
            value: k.to_lowercase(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keyword_case_insensitive_english_and_thai() {
        let list = vec!["CONFIDENTIAL".to_string(), "ลับมาก".to_string()];
        let f = find_keywords("confidential ... ลับมาก", &list);
        assert_eq!(f.len(), 2);
    }
}
