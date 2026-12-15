//! Detector kinds, findings and the individual detectors.

use std::fmt;
use std::sync::Arc;

pub(crate) mod card;
pub(crate) mod keyword;
pub(crate) mod text;
pub(crate) mod thai_id;

#[allow(unused_imports)]
pub(crate) use card::find_cards;
#[allow(unused_imports)]
pub(crate) use keyword::find_keywords;
#[allow(unused_imports)]
pub(crate) use thai_id::find_thai_ids;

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
