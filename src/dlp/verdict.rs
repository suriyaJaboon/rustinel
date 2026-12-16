//! Aggregated classification result with masked, HMAC'd samples.

use std::collections::BTreeMap;

use hmac::{Hmac, KeyInit, Mac};
use serde::ser::{Serialize, SerializeStruct, Serializer};
use sha2::Sha256;

use super::detectors::{Confidence, DetectorKind, Finding};

const MAX_SAMPLES_PER_KIND: usize = 3;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub(crate) struct MaskedSample {
    pub(crate) kind: String,
    pub(crate) masked: String,
    pub(crate) hmac: String,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct DlpVerdict {
    pub(crate) counts: BTreeMap<(String, Confidence), usize>,
    pub(crate) samples: Vec<MaskedSample>,
}

struct CountEntry<'a>(&'a (String, Confidence), usize);

impl Serialize for CountEntry<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("Count", 3)?;
        st.serialize_field("kind", &self.0 .0)?;
        st.serialize_field("confidence", &self.0 .1)?;
        st.serialize_field("count", &self.1)?;
        st.end()
    }
}

impl Serialize for DlpVerdict {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let counts: Vec<CountEntry<'_>> =
            self.counts.iter().map(|(k, v)| CountEntry(k, *v)).collect();
        let mut st = s.serialize_struct("DlpVerdict", 2)?;
        st.serialize_field("counts", &counts)?;
        st.serialize_field("samples", &self.samples)?;
        st.end()
    }
}

/// Distinct values kept per detector kind. Thresholds are at most tens, so
/// the cap only bounds memory; values past it are still counted.
pub(crate) const MAX_DISTINCT_PER_KIND: usize = 4096;

/// Findings folded in as they arrive: distinct `(kind, value)` pairs up to
/// [`MAX_DISTINCT_PER_KIND`] per kind, then one count per occurrence.
#[derive(Default)]
pub(crate) struct FindingSet {
    distinct: BTreeMap<(DetectorKind, String), Confidence>,
    kept: BTreeMap<DetectorKind, usize>,
    /// Occurrences past the cap, counted without being kept. A repeat of a
    /// value past the cap counts again, so these counts are an upper bound.
    overflow: BTreeMap<(DetectorKind, Confidence), usize>,
}

impl FindingSet {
    pub(crate) fn add(&mut self, findings: impl IntoIterator<Item = Finding>) {
        for f in findings {
            if let Some(slot) = self.distinct.get_mut(&(f.kind.clone(), f.value.clone())) {
                *slot = (*slot).max(f.confidence);
                continue;
            }
            let kept = self.kept.entry(f.kind.clone()).or_insert(0);
            if *kept < MAX_DISTINCT_PER_KIND {
                *kept += 1;
                self.distinct.insert((f.kind, f.value), f.confidence);
            } else {
                let n = self.overflow.entry((f.kind, f.confidence)).or_insert(0);
                *n = n.saturating_add(1);
            }
        }
    }

    pub(crate) fn finish(self, key: &[u8; 32]) -> DlpVerdict {
        let mut verdict = DlpVerdict::default();
        let mut sampled: BTreeMap<String, usize> = BTreeMap::new();
        for ((kind, value), confidence) in &self.distinct {
            let label = kind.label().to_string();
            *verdict
                .counts
                .entry((label.clone(), *confidence))
                .or_insert(0) += 1;
            let n = sampled.entry(label.clone()).or_insert(0);
            if *n >= MAX_SAMPLES_PER_KIND {
                continue;
            }
            if let Some(masked) = mask(kind, value) {
                *n += 1;
                verdict.samples.push(MaskedSample {
                    kind: label,
                    masked,
                    hmac: hmac_hex(key, value),
                });
            }
        }
        for ((kind, confidence), extra) in &self.overflow {
            let slot = verdict
                .counts
                .entry((kind.label().to_string(), *confidence))
                .or_insert(0);
            *slot = slot.saturating_add(*extra);
        }
        verdict
    }
}

impl DlpVerdict {
    /// Dedupes by `(kind, value)`, keeping the highest confidence.
    #[cfg(test)]
    pub(crate) fn from_findings(findings: Vec<Finding>, key: &[u8; 32]) -> DlpVerdict {
        let mut set = FindingSet::default();
        set.add(findings);
        set.finish(key)
    }

    pub(crate) fn count_at_least(&self, kind: &str, min: Confidence) -> usize {
        self.counts
            .iter()
            .filter(|((k, c), _)| k == kind && *c >= min)
            .map(|(_, n)| *n)
            .sum()
    }
}

fn hmac_hex(key: &[u8; 32], value: &str) -> String {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key)
        .unwrap_or_else(|_| unreachable!("HMAC accepts keys of any length"));
    mac.update(value.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

fn last_chars(value: &str, n: usize) -> String {
    let chars: Vec<char> = value.chars().collect();
    chars[chars.len().saturating_sub(n)..].iter().collect()
}

/// Masks a value per spec 6.7. `None` means no sample may be emitted.
pub(crate) fn mask(kind: &DetectorKind, value: &str) -> Option<String> {
    let ascii_digits = |n: usize| value.len() == n && value.bytes().all(|b| b.is_ascii_digit());
    match kind {
        DetectorKind::ThaiId => {
            if !ascii_digits(13) {
                return Some("***".to_string());
            }
            Some(format!("x-xxxx-xxxxx-{}-{}", &value[10..12], &value[12..]))
        }
        DetectorKind::Card => {
            if value.len() < 4 || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Some("***".to_string());
            }
            Some(format!("xxxx-xxxx-xxxx-{}", &value[value.len() - 4..]))
        }
        DetectorKind::ThaiPhone => {
            let digits: String = value.chars().filter(char::is_ascii_digit).collect();
            if digits.len() < 4 {
                return Some("***".to_string());
            }
            Some(format!("0xx-xxx-{}", &digits[digits.len() - 4..]))
        }
        DetectorKind::Email => {
            let (local, domain) = value.split_once('@')?;
            let first = local.chars().next()?;
            Some(format!("{first}***@{domain}"))
        }
        DetectorKind::Keyword | DetectorKind::Custom(_) => {
            if value.chars().count() <= 3 {
                Some("***".to_string())
            } else {
                Some(format!("***{}", last_chars(value, 3)))
            }
        }
        DetectorKind::ThaiAddress | DetectorKind::Health => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(kind: DetectorKind, value: &str) -> Finding {
        Finding {
            kind,
            confidence: Confidence::Low,
            value: value.to_string(),
        }
    }

    fn valid_id(seed: u32) -> String {
        let mut d = [1u8, 1, 0, 3, 7, 0, 2, 0, 7, 1, 8, 1, 0];
        d[11] = (seed % 10) as u8;
        d[10] = ((seed / 10) % 10) as u8;
        let sum: u32 = d[..12]
            .iter()
            .enumerate()
            .map(|(i, x)| u32::from(*x) * (13 - i as u32))
            .sum();
        d[12] = ((11 - sum % 11) % 10) as u8;
        d.iter().map(|x| char::from(b'0' + x)).collect()
    }

    #[test]
    fn verdict_dedups_masks_and_never_serializes_values() {
        let mut findings = vec![f(DetectorKind::ThaiId, "1103702071811"); 3];
        for s in 20..25 {
            findings.push(f(DetectorKind::ThaiId, &valid_id(s)));
        }
        findings.push(f(DetectorKind::Card, "4111111111111111"));
        let key = [7u8; 32];
        let v = DlpVerdict::from_findings(findings.clone(), &key);
        assert_eq!(v.count_at_least("thai_id", Confidence::Low), 6);
        assert_eq!(v.count_at_least("thai_id", Confidence::High), 0);
        let ids: Vec<_> = v.samples.iter().filter(|s| s.kind == "thai_id").collect();
        assert!(ids.len() <= 3);
        assert!(v
            .samples
            .iter()
            .any(|s| s.masked == "x-xxxx-xxxxx-81-1" || s.kind == "thai_id"));
        assert_eq!(
            mask(&DetectorKind::ThaiId, "1103702071811").as_deref(),
            Some("x-xxxx-xxxxx-81-1")
        );
        let card = v.samples.iter().find(|s| s.kind == "credit_card").unwrap();
        assert_eq!(card.masked, "xxxx-xxxx-xxxx-1111");

        let json = serde_json::to_string(&v).unwrap();
        assert!(!json.contains("1103702071811"));
        assert!(!json.contains("4111111111111111"));

        assert_eq!(card.hmac.len(), 64);
        assert!(card
            .hmac
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        let again = DlpVerdict::from_findings(findings.clone(), &key);
        let other = DlpVerdict::from_findings(findings, &[8u8; 32]);
        let h = |v: &DlpVerdict| {
            v.samples
                .iter()
                .find(|s| s.kind == "credit_card")
                .unwrap()
                .hmac
                .clone()
        };
        assert_eq!(h(&v), h(&again));
        assert_ne!(h(&v), h(&other));
    }

    #[test]
    fn no_samples_for_address_and_health_and_debug_redacts() {
        assert_eq!(mask(&DetectorKind::ThaiAddress, "x"), None);
        assert_eq!(mask(&DetectorKind::Health, "x"), None);
        let v = DlpVerdict::from_findings(
            vec![
                f(DetectorKind::Health, "A00"),
                f(DetectorKind::ThaiAddress, "z"),
            ],
            &[0; 32],
        );
        assert!(v.samples.is_empty());
        assert_eq!(v.count_at_least("health", Confidence::Low), 1);
        let dbg = format!("{:?}", f(DetectorKind::Card, "4111111111111111"));
        assert!(!dbg.contains("4111"));
    }

    #[test]
    fn other_masks() {
        assert_eq!(
            mask(&DetectorKind::ThaiPhone, "081-234-5678").as_deref(),
            Some("0xx-xxx-5678")
        );
        assert_eq!(
            mask(&DetectorKind::Email, "alice@example.com").as_deref(),
            Some("a***@example.com")
        );
        assert_eq!(
            mask(&DetectorKind::Custom("emp".into()), "EMP-123456").as_deref(),
            Some("***456")
        );
    }

    #[test]
    fn distinct_values_are_capped_but_still_counted() {
        let total = MAX_DISTINCT_PER_KIND + 100;
        let mut set = FindingSet::default();
        set.add((0..total).map(|i| f(DetectorKind::ThaiId, &format!("{i:013}"))));
        // A repeat of a kept value does not count twice.
        set.add([f(DetectorKind::ThaiId, &format!("{:013}", 0))]);
        assert_eq!(set.distinct.len(), MAX_DISTINCT_PER_KIND);
        let v = set.finish(&[7u8; 32]);
        assert_eq!(v.count_at_least("thai_id", Confidence::Low), total);
        assert!(v.samples.len() <= MAX_SAMPLES_PER_KIND);
    }

    #[test]
    fn cap_is_per_kind() {
        let mut set = FindingSet::default();
        set.add((0..MAX_DISTINCT_PER_KIND).map(|i| f(DetectorKind::ThaiId, &format!("{i:013}"))));
        set.add([f(DetectorKind::Card, "4111111111111111")]);
        let v = set.finish(&[7u8; 32]);
        assert_eq!(v.count_at_least("credit_card", Confidence::Low), 1);
    }
}
