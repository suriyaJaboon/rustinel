//! Email address detector.

use std::sync::LazyLock;

use regex::Regex;

use super::{Confidence, DetectorKind, Finding};

static EMAIL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}")
        .unwrap_or_else(|_| unreachable!("static email regex is valid"))
});

/// Emails have no checksum or keyword, so every hit is `High`.
pub(crate) fn find_emails(text: &str) -> Vec<Finding> {
    EMAIL
        .find_iter(text)
        .map(|m| Finding {
            kind: DetectorKind::Email,
            confidence: Confidence::High,
            value: m.as_str().to_lowercase(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dlp::verdict::mask;

    #[test]
    fn email_found_and_masked() {
        let f = find_emails("contact somchai@example.co.th.");
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].value, "somchai@example.co.th");
        assert_eq!(
            mask(&DetectorKind::Email, &f[0].value).as_deref(),
            Some("s***@example.co.th")
        );
        assert!(find_emails("not an email @ nowhere, a@b").is_empty());
    }
}
