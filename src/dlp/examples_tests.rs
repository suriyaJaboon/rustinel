//! The shipped example files must load through the real loaders.

use std::path::PathBuf;

use super::config::load_settings;
use super::detectors::Confidence;
use super::policy::{load_policies, Mode, Policy, Trigger};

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
