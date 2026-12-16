//! softnix-dlp: DLP alerts in the shared alert model.

use super::detector::PolicyHit;
use super::detectors::Confidence;
use super::policy::{Destination, Trigger};
use super::verdict::DlpVerdict;
use crate::models::{
    Alert, DetectionEngine, DlpMatchCount, DlpMatchDetails, DlpSample, EventCategory, EventFields,
    FileEventFields, MatchDetails, NormalizedEvent, SigmaRuleMetadata,
};
use crate::utils;
use crate::vocab::Platform;

/// Policy-internal keyword labels (`keyword#<policy>#<idx>`) display as `keyword`.
fn display_kind(kind: &str) -> String {
    if kind.starts_with("keyword#") {
        "keyword".to_string()
    } else {
        kind.to_string()
    }
}

fn confidence_str(c: Confidence) -> &'static str {
    match c {
        Confidence::Low => "low",
        Confidence::High => "high",
    }
}

fn trigger_str(t: Trigger) -> &'static str {
    match t {
        Trigger::Written => "written",
        Trigger::OpenedByUploader => "opened_by_uploader",
    }
}

fn destination_str(d: Destination) -> &'static str {
    match d {
        Destination::Removable => "removable",
        Destination::Fixed => "fixed",
        Destination::Any => "any",
    }
}

/// Samples are limited to the kinds the hit matched, and keyword samples are
/// dropped entirely (they cannot be tied to one rule and are not personal data).
pub(crate) fn build_alert(hit: &PolicyHit, verdict: &DlpVerdict, event: NormalizedEvent) -> Alert {
    let mut matches: Vec<DlpMatchCount> = Vec::new();
    let mut total = 0usize;
    for (kind, confidence, count) in &hit.matched {
        total += count;
        let kind = display_kind(kind);
        let confidence = confidence_str(*confidence);
        match matches
            .iter_mut()
            .find(|m| m.kind == kind && m.confidence == confidence)
        {
            Some(existing) => existing.count += count,
            None => matches.push(DlpMatchCount {
                kind,
                confidence: confidence.to_string(),
                count: *count,
            }),
        }
    }
    let samples = verdict
        .samples
        .iter()
        .filter(|s| {
            !s.kind.starts_with("keyword") && hit.matched.iter().any(|(kind, _, _)| *kind == s.kind)
        })
        .map(|s| DlpSample {
            kind: display_kind(&s.kind),
            masked: s.masked.clone(),
            hmac: s.hmac.clone(),
        })
        .collect();
    Alert {
        severity: hit.severity,
        rule_name: hit.title.clone(),
        rule_description: None,
        rule_id: Some(hit.policy_id.clone()),
        // Audit alerts carry the `dlp-audit` tag; the ECS `tags` field is
        // filled from this metadata.
        sigma_metadata: hit.audit.then(|| SigmaRuleMetadata {
            tags: vec!["dlp-audit".to_string()],
            ..SigmaRuleMetadata::default()
        }),
        engine: DetectionEngine::Dlp,
        event,
        match_details: Some(MatchDetails {
            summary: format!("DLP policy {} matched {} item(s)", hit.policy_id, total),
            sigma: None,
            correlation: None,
            yara: None,
            dlp: Some(DlpMatchDetails {
                policy_id: hit.policy_id.clone(),
                trigger: trigger_str(hit.trigger).to_string(),
                destination: destination_str(hit.destination).to_string(),
                audit: hit.audit,
                matches,
                samples,
            }),
        }),
    }
}

pub(crate) fn file_open_event(
    path: &str,
    pid: u32,
    image: Option<&str>,
    platform: Platform,
) -> NormalizedEvent {
    NormalizedEvent {
        timestamp: utils::now_timestamp_string(),
        source_seq: None,
        ingest_seq: 0,
        platform,
        provider: "rustinel-dlp".to_string(),
        category: EventCategory::File,
        event_id: 11,
        event_id_string: "11".to_string(),
        opcode: 0,
        fields: EventFields::FileEvent(FileEventFields {
            source_filename: None,
            target_filename: Some(path.to_string()),
            process_id: Some(pid.to_string()),
            image: image.map(str::to_string),
            creation_utc_time: None,
            previous_creation_utc_time: None,
            user: None,
            file_identity: None,
            path_truncated: None,
        }),
        provenance: Default::default(),
        process_name: None,
        process_context: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dlp::detectors::{Confidence, DetectorKind, Finding};
    use crate::dlp::policy::{Destination, Trigger};
    use crate::dlp::verdict::DlpVerdict;
    use crate::models::ecs::EcsAlert;
    use crate::models::AlertSeverity;
    use crate::vocab::Platform;

    fn finding(kind: DetectorKind, value: &str) -> Finding {
        Finding {
            kind,
            confidence: Confidence::High,
            value: value.to_string(),
        }
    }

    fn hit(matched: Vec<(String, Confidence, usize)>) -> PolicyHit {
        PolicyHit {
            policy_id: "pii-export".to_string(),
            title: "PII export".to_string(),
            severity: AlertSeverity::High,
            audit: false,
            trigger: Trigger::Written,
            destination: Destination::Any,
            matched,
        }
    }

    #[test]
    fn dlp_alert_renders_masked_ecs() {
        let verdict = DlpVerdict::from_findings(
            vec![
                finding(DetectorKind::ThaiId, "1103702071811"),
                finding(DetectorKind::Health, "diabetes"),
            ],
            &[7u8; 32],
        );
        let hit = hit(vec![
            ("thai_id".to_string(), Confidence::High, 1),
            ("health".to_string(), Confidence::High, 1),
        ]);
        let event = file_open_event("C:\\data\\x.csv", 42, Some("C:\\a.exe"), Platform::Windows);
        let alert = build_alert(&hit, &verdict, event);
        let json = serde_json::to_value(EcsAlert::from(&alert)).unwrap();
        assert_eq!(json["edr.rule.engine"], "Dlp");
        let dlp = &json["edr.match"]["dlp"];
        assert_eq!(dlp["policy_id"], "pii-export");
        assert_eq!(dlp["trigger"], "written");
        assert_eq!(dlp["destination"], "any");
        assert_eq!(dlp["samples"][0]["masked"], "x-xxxx-xxxxx-81-1");
        assert!(dlp["samples"]
            .as_array()
            .unwrap()
            .iter()
            .all(|s| s["kind"] != "health"));
        assert!(!serde_json::to_string(&json)
            .unwrap()
            .contains("1103702071811"));
    }

    fn ecs_tags(audit: bool) -> serde_json::Value {
        let verdict = DlpVerdict::from_findings(
            vec![finding(DetectorKind::ThaiId, "1103702071811")],
            &[7u8; 32],
        );
        let mut hit = hit(vec![("thai_id".to_string(), Confidence::High, 1)]);
        hit.audit = audit;
        let event = file_open_event("C:\\data\\x.csv", 42, None, Platform::Windows);
        let alert = build_alert(&hit, &verdict, event);
        serde_json::to_value(EcsAlert::from(&alert)).unwrap()["tags"].clone()
    }

    #[test]
    fn audit_alert_carries_dlp_audit_tag() {
        assert_eq!(ecs_tags(true), serde_json::json!(["dlp-audit"]));
    }

    #[test]
    fn alert_mode_has_no_dlp_audit_tag() {
        let tags = ecs_tags(false);
        assert!(tags.is_null() || tags == serde_json::json!([]), "{tags}");
    }

    #[test]
    fn keyword_internal_labels_are_not_exposed() {
        let verdict = DlpVerdict {
            counts: Default::default(),
            samples: vec![crate::dlp::verdict::MaskedSample {
                kind: "keyword#pii-export#0".to_string(),
                masked: "secret".to_string(),
                hmac: "ab".to_string(),
            }],
        };
        let hit = hit(vec![(
            "keyword#pii-export#0".to_string(),
            Confidence::Low,
            2,
        )]);
        let event = file_open_event("/tmp/x", 1, None, Platform::Linux);
        let alert = build_alert(&hit, &verdict, event);
        let json = serde_json::to_string(&EcsAlert::from(&alert)).unwrap();
        assert!(!json.contains("keyword#"));
        let dlp = alert.match_details.unwrap().dlp.unwrap();
        assert_eq!(dlp.matches[0].kind, "keyword");
        assert!(dlp.samples.is_empty(), "keyword samples are dropped");
    }

    #[test]
    fn samples_are_limited_to_matched_kinds() {
        let verdict = DlpVerdict::from_findings(
            vec![
                finding(DetectorKind::ThaiId, "1103702071811"),
                finding(DetectorKind::Card, "4111111111111111"),
            ],
            &[7u8; 32],
        );
        let hit = hit(vec![("thai_id".to_string(), Confidence::High, 1)]);
        let event = file_open_event("/tmp/x", 1, None, Platform::Linux);
        let alert = build_alert(&hit, &verdict, event);
        let dlp = alert.match_details.unwrap().dlp.unwrap();
        assert_eq!(dlp.samples.len(), 1);
        assert_eq!(dlp.samples[0].kind, "thai_id");
    }
}
