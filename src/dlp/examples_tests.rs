//! The shipped example files must load through the real loaders.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use super::config::load_settings;
use super::detector::DlpDetector;
use super::detectors::Confidence;
use super::policy::{load_policies, Destination, Mode, Policy, PolicyRule, Trigger};

fn examples() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("softnix/examples")
}

fn find<'a>(policies: &'a [Policy], id: &str) -> &'a Policy {
    policies
        .iter()
        .find(|p| p.id == id)
        .unwrap_or_else(|| panic!("example policy {id} is missing"))
}

#[test]
fn examples_load() {
    let settings = load_settings(&examples().join("dlp.toml")).expect("dlp.toml loads");
    assert!(settings.enabled);
    assert_eq!(settings.policies_path, examples().join("rules/dlp"));

    let set = load_policies(&settings.policies_path).expect("example policies load");
    assert_eq!(set.policies.len(), 6);

    let audit = ["softnix-dlp-employee-ids", "softnix-dlp-customer-addresses"];
    for p in &set.policies {
        let expected = if audit.contains(&p.id.as_str()) {
            Mode::Audit
        } else {
            Mode::Alert
        };
        assert_eq!(p.mode, expected, "mode of {}", p.id);
    }

    let uploader = find(&set.policies, "softnix-dlp-patients-to-uploader");
    assert!(uploader.triggers.contains(&Trigger::OpenedByUploader));
    assert!(find(&set.policies, "softnix-dlp-thai-id-to-usb")
        .triggers
        .contains(&Trigger::Written));
}

/// Bulk-ID examples count checksum-valid IDs at `low`: `high` needs a keyword
/// near each ID, which spreadsheets rarely have, so they would never fire.
#[test]
fn bulk_id_examples_count_checksum_valid_ids_at_low() {
    let set = load_policies(&examples().join("rules/dlp")).expect("example policies load");
    for id in [
        "softnix-dlp-thai-id-to-usb",
        "softnix-dlp-patients-to-uploader",
    ] {
        let rule = find(&set.policies, id)
            .rules
            .iter()
            .find(|r| r.kind_label == "thai_id")
            .expect("thai_id rule");
        assert_eq!(rule.threshold.confidence, Confidence::Low, "{id}");
        assert!(rule.threshold.min_count >= 20, "{id}");
    }
}

#[test]
fn usb_sigma_example_parses() {
    let path = examples().join("rules/sigma/softnix_windows_usb_storage_connected.yml");
    let text = std::fs::read_to_string(path).expect("example rule exists");
    let collection = rsigma_parser::parse_sigma_yaml(&text).expect("example rule parses");
    assert_eq!(collection.rules.len(), 1);
    let logsource = &collection.rules[0].logsource;
    assert_eq!(logsource.product.as_deref(), Some("windows"));
    assert_eq!(logsource.service.as_deref(), Some("security"));
}

/// Thai national ID with a valid mod-11 checksum, varied by `seed`.
fn synthetic_thai_id(seed: u32) -> String {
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

/// 16-digit Luhn-valid number in the Visa test range, varied by `seed`.
fn synthetic_card(seed: u32) -> String {
    let body = format!("411111111{seed:06}");
    let mut sum = 0;
    for (i, c) in body.chars().rev().enumerate() {
        let mut v = c.to_digit(10).unwrap_or(0);
        if i % 2 == 0 {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
    }
    format!("{body}{}", (10 - sum % 10) % 10)
}

/// Synthetic text holding `n` distinct matches of the detector `rule` counts
/// at its configured confidence. Keyed by detector label, not by policy.
fn synthetic_text(rule: &PolicyRule, n: usize) -> String {
    let n32 = u32::try_from(n).expect("small count");
    let lines = |f: &dyn Fn(u32) -> String| (0..n32).map(f).collect::<Vec<_>>().join("\n");
    match rule.kind_label.as_str() {
        "credit_card" => lines(&|i| format!("card number: {}", synthetic_card(i))),
        "keyword" => rule
            .keyword_list
            .as_deref()
            .unwrap_or_default()
            .iter()
            .take(n)
            .cloned()
            .collect::<Vec<_>>()
            .join(" and "),
        "thai_address" => lines(&|i| format!("{}/1 ต.บางรัก อ.เมือง จ.นนทบุรี 11000", 10 + i)),
        "employee_id" => lines(&|i| format!("EMP-{:06}", 100_000 + i)),
        "thai_id" => lines(&|i| synthetic_thai_id(20 + i)),
        "health" => lines(&|i| format!("Diagnosis J{:02}.9", 10 + i)),
        "hn" => lines(&|i| format!("hospital number: HN{:07}", 1_000_000 + i)),
        other => panic!("example detector `{other}` has no synthetic text; add one to this test"),
    }
}

/// Every detector of every shipped example must be able to fire on its own,
/// under each declared trigger and destination, and must stay silent just
/// below its threshold. A policy the loader accepts but no content can satisfy
/// is silent, so it fails here instead of in the field.
#[test]
fn every_example_detector_can_match() {
    let settings = load_settings(&examples().join("dlp.toml")).expect("dlp.toml loads");
    let set = load_policies(&settings.policies_path).expect("example policies load");
    let policies = set.policies.clone();
    let detector = DlpDetector::new(settings, set, [0xA7u8; 32]);
    assert!(!policies.is_empty());
    // A path no example filters out; a future `paths.include` needs its own fixture path.
    let path = "D:/export/sample.txt";
    let classify = |text: &str| {
        let deadline = Instant::now() + Duration::from_secs(10);
        detector
            .classify(None, std::path::Path::new(path), text.as_bytes(), deadline)
            .expect("synthetic text classifies")
    };
    for p in &policies {
        let destinations: Vec<Destination> = if p.destination.contains(&Destination::Any) {
            vec![Destination::Removable, Destination::Fixed]
        } else {
            p.destination.clone()
        };
        for rule in &p.rules {
            let label = &rule.kind_label;
            let min = rule.threshold.min_count;
            let verdict = classify(&synthetic_text(rule, min + 2));
            let below = classify(&synthetic_text(rule, min - 1));
            for &trigger in &p.triggers {
                for &destination in &destinations {
                    let fired = |v| {
                        detector
                            .evaluate(v, trigger, path, None, destination)
                            .iter()
                            .any(|h| h.policy_id == p.id && h.matched.iter().any(|m| &m.0 == label))
                    };
                    assert!(
                        fired(&verdict),
                        "{}: detector `{label}` never matched its synthetic text ({trigger:?}, {destination:?}, path {path})",
                        p.id
                    );
                    assert!(
                        !fired(&below),
                        "{}: detector `{label}` matched below its threshold of {min}",
                        p.id
                    );
                }
            }
        }
    }
}
