//! Organization-defined regex detector.

use std::sync::Arc;

use anyhow::{bail, Context};
use regex::{Regex, RegexBuilder};

use super::text::{keyword_near_bytes, lowercase_all, normalize_thai_digits};
use super::{Confidence, DetectorKind, Finding};

const WINDOW: usize = 300;
const MAX_PATTERN_CHARS: usize = 1024;
const SIZE_LIMIT: usize = 1 << 20;

#[derive(Debug, Clone)]
pub(crate) struct CustomPattern {
    name: Arc<str>,
    regex: Regex,
    keywords: Vec<String>,
}

impl CustomPattern {
    /// Compiles `pattern` with a size limit. Errors never contain scanned text.
    pub(crate) fn new(name: &str, pattern: &str, keywords: Vec<String>) -> anyhow::Result<Self> {
        if pattern.chars().count() > MAX_PATTERN_CHARS {
            bail!("custom pattern `{name}` is longer than {MAX_PATTERN_CHARS} characters");
        }
        let regex = RegexBuilder::new(pattern)
            .size_limit(SIZE_LIMIT)
            .build()
            .with_context(|| format!("custom pattern `{name}` is invalid"))?;
        Ok(Self {
            name: Arc::from(name),
            regex,
            keywords: lowercase_all(&keywords),
        })
    }

    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    pub(crate) fn find(&self, text: &str) -> Vec<Finding> {
        let text = normalize_thai_digits(text);
        let text: &str = &text;
        self.regex
            .find_iter(text)
            .filter(|m| !m.is_empty())
            .map(|m| {
                let high = keyword_near_bytes(text, m.start(), m.end(), &self.keywords, WINDOW);
                Finding {
                    kind: DetectorKind::Custom(Arc::clone(&self.name)),
                    confidence: if high {
                        Confidence::High
                    } else {
                        Confidence::Low
                    },
                    value: m.as_str().to_string(),
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custom_employee_id_with_keyword_is_high() {
        let p =
            CustomPattern::new("employee_id", r"EMP-\d{6}", vec!["รหัสพนักงาน".to_string()]).unwrap();
        let f = p.find("รหัสพนักงาน EMP-004211");
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].confidence, Confidence::High);
        assert_eq!(f[0].kind.label(), "employee_id");
        let f = p.find("EMP-004211");
        assert_eq!(f[0].confidence, Confidence::Low);
    }

    #[test]
    fn custom_without_keywords_is_low_and_skips_empty_matches() {
        let p = CustomPattern::new("hn", r"HN\d{7}", Vec::new()).unwrap();
        assert_eq!(p.find("HN1234567")[0].confidence, Confidence::Low);
        let p = CustomPattern::new("any", r"x*", Vec::new()).unwrap();
        assert!(p.find("abc").is_empty());
    }

    #[test]
    fn custom_regex_too_large_rejected() {
        assert!(CustomPattern::new("big", &"a".repeat(1025), Vec::new()).is_err());
        assert!(CustomPattern::new("bad", "(", Vec::new()).is_err());
        assert!(CustomPattern::new("huge", r"\w{1000}{1000}", Vec::new()).is_err());
    }
}
