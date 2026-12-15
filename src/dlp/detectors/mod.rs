//! Detector kinds, findings and the individual detectors.

use std::fmt;
use std::sync::Arc;

pub(crate) mod card;
pub(crate) mod custom;
pub(crate) mod email;
pub(crate) mod health;
pub(crate) mod keyword;
pub(crate) mod text;
pub(crate) mod thai_address;
pub(crate) mod thai_id;
pub(crate) mod thai_phone;

#[allow(unused_imports)]
pub(crate) use card::find_cards;
#[allow(unused_imports)]
pub(crate) use custom::CustomPattern;
#[allow(unused_imports)]
pub(crate) use email::find_emails;
#[allow(unused_imports)]
pub(crate) use health::find_health;
#[allow(unused_imports)]
pub(crate) use keyword::find_keywords;
#[allow(unused_imports)]
pub(crate) use thai_address::find_thai_addresses;
#[allow(unused_imports)]
pub(crate) use thai_id::find_thai_ids;
#[allow(unused_imports)]
pub(crate) use thai_phone::find_thai_phones;

/// Default keywords that raise a Thai national ID match to high confidence.
pub(crate) const DEFAULT_ID_KEYWORDS: &[&str] = &[
    "บัตรประชาชน",
    "เลขประจำตัวประชาชน",
    "เลขบัตร",
    "national id",
    "citizen id",
    "id card",
];

/// Default keywords that raise a card number match to high confidence.
pub(crate) const DEFAULT_CARD_KEYWORDS: &[&str] =
    &["บัตรเครดิต", "card number", "credit card", "card no", "pan"];

pub(crate) fn default_keywords(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| (*s).to_string()).collect()
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum DetectorKind {
    ThaiId,
    Card,
    Keyword,
    Custom(Arc<str>),
    ThaiAddress,
    Health,
    ThaiPhone,
    Email,
}

impl DetectorKind {
    pub(crate) fn label(&self) -> &str {
        match self {
            Self::ThaiId => "thai_id",
            Self::Card => "credit_card",
            Self::Keyword => "keyword",
            Self::Custom(name) => name,
            Self::ThaiAddress => "thai_address",
            Self::Health => "health",
            Self::ThaiPhone => "thai_phone",
            Self::Email => "email",
        }
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Confidence {
    Low,
    High,
}

/// One detected value. `value` is the normalized raw value and must never be
/// serialized or logged.
#[derive(Clone)]
pub(crate) struct Finding {
    pub(crate) kind: DetectorKind,
    pub(crate) confidence: Confidence,
    pub(crate) value: String,
}

impl fmt::Debug for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Finding")
            .field("kind", &self.kind)
            .field("confidence", &self.confidence)
            .field("value", &"<redacted>")
            .finish()
    }
}

#[cfg(test)]
mod pattern_tests {
    use super::*;
    use crate::dlp::verdict::DlpVerdict;

    #[test]
    fn address_and_health_have_no_samples() {
        let mut findings = find_thai_addresses("ต.บางรัก อ.เมือง จ.นนทบุรี 11000");
        findings.extend(find_health("J45.9"));
        findings.extend(find_emails("a@example.com"));
        let v = DlpVerdict::from_findings(findings, &[1u8; 32]);
        assert!(v
            .samples
            .iter()
            .all(|s| s.kind != "thai_address" && s.kind != "health"));
        assert_eq!(v.count_at_least("thai_address", Confidence::High), 1);
        assert_eq!(v.count_at_least("health", Confidence::Low), 1);
        assert_eq!(v.samples.iter().filter(|s| s.kind == "email").count(), 1);
    }
}
