//! The shipped example files must load through the real loaders.

use std::path::PathBuf;

use std::time::{Duration, Instant};

use super::config::load_settings;
use super::detector::DlpDetector;
use super::detectors::Confidence;
use super::policy::{load_policies, Destination, Mode, Policy, Trigger};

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

/// A small synthetic text that satisfies the example policy `id`.
fn synthetic_text(id: &str) -> String {
    let lines = |n: u32, f: &dyn Fn(u32) -> String| (0..n).map(f).collect::<Vec<_>>().join("\n");
    match id {
        "softnix-dlp-card-numbers" => lines(6, &|i| format!("card number: {}", synthetic_card(i))),
        "softnix-dlp-confidential-keywords" => "Memo. Strictly Confidential.".to_string(),
        "softnix-dlp-customer-addresses" => lines(25, &|i| {
            format!("{}/1 ต.บางรัก อ.เมือง จ.นนทบุรี 11000", 10 + i)
        }),
        "softnix-dlp-employee-ids" => lines(25, &|i| format!("EMP-{:06}", 100_000 + i)),
        "softnix-dlp-patients-to-uploader" | "softnix-dlp-thai-id-to-usb" => {
            lines(25, &|i| synthetic_thai_id(20 + i))
        }
        other => panic!("example policy {other} has no synthetic text; add one to this test"),
    }
}

/// Every shipped example must be able to fire: a policy the loader accepts but
/// no content can satisfy is silent, so it fails here instead of in the field.
#[test]
fn every_example_policy_can_match() {
    let settings = load_settings(&examples().join("dlp.toml")).expect("dlp.toml loads");
    let set = load_policies(&settings.policies_path).expect("example policies load");
    let ids: Vec<(String, Trigger, Destination)> = set
        .policies
        .iter()
        .map(|p| {
            let destination = p
                .destination
                .iter()
                .copied()
                .find(|d| *d != Destination::Any)
                .unwrap_or(Destination::Removable);
            (p.id.clone(), p.triggers[0], destination)
        })
        .collect();
    let detector = DlpDetector::new(settings, set, [0xA7u8; 32]);
    assert!(!ids.is_empty());
    for (id, trigger, destination) in ids {
        let path = "D:/export/sample.txt";
        let text = synthetic_text(&id);
        let deadline = Instant::now() + Duration::from_secs(10);
        let verdict = detector
            .classify(None, std::path::Path::new(path), text.as_bytes(), deadline)
            .expect("synthetic text classifies");
        let hits = detector.evaluate(&verdict, trigger, path, None, destination);
        assert!(
            hits.iter().any(|h| h.policy_id == id),
            "example policy {id} did not match its synthetic text"
        );
    }
}
