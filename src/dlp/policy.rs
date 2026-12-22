//! DLP policy YAML loading.

use std::collections::HashSet;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{bail, Context};
use serde::Deserialize;

use super::detectors::{Confidence, CustomPattern, DetectorKind};
use crate::models::AlertSeverity;
use crate::utils::path_allowlist::PathAllowlistPolicy;

static GENERATION: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Trigger {
    Written,
    OpenedByUploader,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Mode {
    #[default]
    Alert,
    Audit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Destination {
    Removable,
    Fixed,
    Any,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Threshold {
    pub(crate) min_count: usize,
    pub(crate) confidence: Confidence,
}

#[derive(Debug, Clone)]
pub(crate) struct PolicyRule {
    /// Detector label (`DetectorKind::label()`), e.g. `keyword`, not the YAML key.
    pub(crate) kind_label: String,
    /// Label the verdict counts this rule under. Equals `kind_label` except
    /// for keyword rules, which count under `keyword#<policy>#<index>` so
    /// that lists of different rules never pool.
    pub(crate) count_label: String,
    pub(crate) threshold: Threshold,
    pub(crate) keyword_list: Option<Vec<String>>,
}

#[derive(Debug, Clone)]
pub(crate) struct Policy {
    pub(crate) id: String,
    pub(crate) title: String,
    pub(crate) severity: AlertSeverity,
    pub(crate) mode: Mode,
    pub(crate) triggers: Vec<Trigger>,
    pub(crate) rules: Vec<PolicyRule>,
    pub(crate) destination: Vec<Destination>,
    pub(crate) include_paths: Vec<String>,
    pub(crate) exclude_paths: Vec<String>,
    pub(crate) exclude_processes: Vec<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct PolicySet {
    pub(crate) policies: Vec<Policy>,
    pub(crate) customs: Vec<CustomPattern>,
    pub(crate) generation: u64,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum SeverityYaml {
    Informational,
    Low,
    Medium,
    High,
    Critical,
}

impl From<SeverityYaml> for AlertSeverity {
    fn from(s: SeverityYaml) -> Self {
        match s {
            SeverityYaml::Informational => Self::Informational,
            SeverityYaml::Low => Self::Low,
            SeverityYaml::Medium => Self::Medium,
            SeverityYaml::High => Self::High,
            SeverityYaml::Critical => Self::Critical,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPolicy {
    id: String,
    title: String,
    severity: SeverityYaml,
    #[serde(default)]
    mode: Mode,
    #[serde(default)]
    trigger: Option<Vec<Trigger>>,
    detect: yaml_serde::Mapping,
    #[serde(default)]
    destination: Option<Vec<Destination>>,
    #[serde(default)]
    paths: RawLists,
    #[serde(default)]
    processes: RawLists,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLists {
    #[serde(default)]
    include: Vec<String>,
    #[serde(default)]
    exclude: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawThreshold {
    min_count: Option<usize>,
    confidence: Option<Confidence>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawKeywords {
    list: Vec<String>,
    min_count: Option<usize>,
    confidence: Option<Confidence>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCustom {
    name: String,
    pattern: String,
    #[serde(default)]
    keywords: Vec<String>,
    min_count: usize,
    confidence: Option<Confidence>,
}

const RESERVED_LABELS: &[&str] = &[
    "thai_id",
    "credit_card",
    "keyword",
    "thai_address",
    "health",
    "thai_phone",
    "email",
];

fn rule(kind: &DetectorKind, t: &RawThreshold, default_min: usize) -> PolicyRule {
    PolicyRule {
        kind_label: kind.label().to_string(),
        count_label: kind.label().to_string(),
        threshold: Threshold {
            min_count: t.min_count.unwrap_or(default_min),
            confidence: t.confidence.unwrap_or(Confidence::High),
        },
        keyword_list: None,
    }
}

/// Loads every `*.yml` / `*.yaml` in `dir`, sorted by file name. Any invalid
/// file, duplicate id or bad regex fails the whole load.
pub(crate) fn load_policies(dir: &Path) -> anyhow::Result<PolicySet> {
    let mut files: Vec<_> = std::fs::read_dir(dir)
        .with_context(|| format!("cannot read DLP policy directory {}", dir.display()))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.extension().and_then(|e| e.to_str()).is_some_and(|e| {
                    e.eq_ignore_ascii_case("yml") || e.eq_ignore_ascii_case("yaml")
                })
        })
        .collect();
    files.sort();

    let mut policies = Vec::new();
    let mut customs = Vec::new();
    let mut seen = HashSet::new();
    for file in files {
        let text = std::fs::read_to_string(&file)
            .with_context(|| format!("cannot read DLP policy {}", file.display()))?;
        let raw: RawPolicy = yaml_serde::from_str(&text)
            .with_context(|| format!("invalid DLP policy {}", file.display()))?;
        if !seen.insert(raw.id.clone()) {
            bail!("duplicate DLP policy id `{}` ({})", raw.id, file.display());
        }
        let policy = build(raw, &mut customs)
            .with_context(|| format!("invalid DLP policy {}", file.display()))?;
        policies.push(policy);
    }
    Ok(PolicySet {
        policies,
        customs,
        generation: GENERATION.fetch_add(1, Ordering::Relaxed) + 1,
    })
}

fn build(raw: RawPolicy, customs: &mut Vec<CustomPattern>) -> anyhow::Result<Policy> {
    let mut rules = Vec::new();
    // YAML order is preserved: rules appear in the order written.
    for (key, value) in raw.detect {
        let key = key.as_str().unwrap_or_default().to_string();
        let threshold = || -> anyhow::Result<RawThreshold> {
            yaml_serde::from_value(value.clone()).with_context(|| format!("invalid `detect.{key}`"))
        };
        match key.as_str() {
            "thai_id" => rules.push(rule(&DetectorKind::ThaiId, &threshold()?, 1)),
            "credit_card" => rules.push(rule(&DetectorKind::Card, &threshold()?, 1)),
            "thai_address" => rules.push(rule(&DetectorKind::ThaiAddress, &threshold()?, 20)),
            "health" => rules.push(rule(&DetectorKind::Health, &threshold()?, 5)),
            "thai_phone" => rules.push(rule(&DetectorKind::ThaiPhone, &threshold()?, 20)),
            "email" => rules.push(rule(&DetectorKind::Email, &threshold()?, 20)),
            "keywords" => {
                let k: RawKeywords =
                    yaml_serde::from_value(value).context("invalid `detect.keywords`")?;
                let t = RawThreshold {
                    min_count: k.min_count,
                    confidence: k.confidence,
                };
                let mut r = rule(&DetectorKind::Keyword, &t, 1);
                r.count_label = format!("keyword#{}#{}", raw.id, rules.len());
                // One finding per distinct keyword, so a larger `min_count` never matches.
                let distinct = k
                    .list
                    .iter()
                    .filter(|w| !w.is_empty())
                    .map(|w| w.to_lowercase())
                    .collect::<HashSet<_>>()
                    .len();
                if r.threshold.min_count > distinct {
                    bail!(
                        "policy `{}`: `detect.keywords.min_count` ({}) is larger than the number of distinct keywords ({}), so it can never match",
                        raw.id,
                        r.threshold.min_count,
                        distinct
                    );
                }
                r.keyword_list = Some(k.list);
                rules.push(r);
            }
            "custom" => {
                let items: Vec<RawCustom> =
                    yaml_serde::from_value(value).context("invalid `detect.custom`")?;
                for c in items {
                    if RESERVED_LABELS.contains(&c.name.as_str()) || c.name.contains('#') {
                        bail!("custom pattern name `{}` is reserved", c.name);
                    }
                    if customs.iter().any(|x| x.name() == c.name) {
                        bail!("duplicate custom pattern name `{}`", c.name);
                    }
                    let confidence = c.confidence.unwrap_or(Confidence::High);
                    // Without a nearby keyword a match is only ever `low`.
                    if c.keywords.iter().all(String::is_empty) && confidence == Confidence::High {
                        bail!(
                            "policy `{}`: custom pattern `{}` has no `keywords`, so it only yields low-confidence matches and a `high` threshold can never match; add `keywords` or set `confidence: low`",
                            raw.id,
                            c.name
                        );
                    }
                    let pattern = CustomPattern::new(&c.name, &c.pattern, c.keywords)?;
                    rules.push(PolicyRule {
                        count_label: c.name.clone(),
                        kind_label: c.name,
                        threshold: Threshold {
                            min_count: c.min_count,
                            confidence,
                        },
                        keyword_list: None,
                    });
                    customs.push(pattern);
                }
            }
            other => bail!("unknown detector `{other}` in `detect`"),
        }
    }
    if rules.is_empty() {
        bail!("policy `{}` has an empty `detect` section", raw.id);
    }
    // A zero threshold would hit on every file; empty lists would never match.
    if rules.iter().any(|r| r.threshold.min_count == 0) {
        bail!("`min_count` must be at least 1");
    }
    if raw.trigger.as_ref().is_some_and(Vec::is_empty) {
        bail!("`trigger` must not be empty");
    }
    if raw.destination.as_ref().is_some_and(Vec::is_empty) {
        bail!("`destination` must not be empty");
    }
    let scanner = PathAllowlistPolicy::ScannerDirectory;
    Ok(Policy {
        id: raw.id,
        title: raw.title,
        severity: raw.severity.into(),
        mode: raw.mode,
        triggers: raw.trigger.unwrap_or_else(|| vec![Trigger::Written]),
        rules,
        destination: raw.destination.unwrap_or_else(|| vec![Destination::Any]),
        include_paths: scanner.normalize_prefixes(&raw.paths.include),
        exclude_paths: scanner.normalize_prefixes(&raw.paths.exclude),
        exclude_processes: raw
            .processes
            .exclude
            .iter()
            .map(|p| scanner.normalize_path(p))
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dlp::detectors::Confidence;
    use crate::models::AlertSeverity;

    const SPEC: &str = r#"
id: softnix-dlp-patients-to-uploader
title: Patient records opened by a browser or chat app
severity: high
mode: alert
trigger: [written, opened_by_uploader]
detect:
  health: { min_count: 5, confidence: high }
  thai_id: { min_count: 5, confidence: high }
  custom:
    - name: hn
      pattern: 'HN\d{7}'
      keywords: ['เลขที่ผู้ป่วย', 'hospital number']
      min_count: 10
      confidence: low
destination: [any]
paths:
  include: []
  exclude: ['C:\Program Files\']
processes:
  exclude: ['C:\Windows\System32\SearchIndexer.exe']
"#;

    fn one(dir: &std::path::Path, yaml: &str) -> anyhow::Result<PolicySet> {
        std::fs::write(dir.join("p.yml"), yaml).unwrap();
        load_policies(dir)
    }

    #[test]
    fn policy_spec_example_parses() {
        let dir = tempfile::tempdir().unwrap();
        let set = one(dir.path(), SPEC).unwrap();
        let p = &set.policies[0];
        assert_eq!(p.id, "softnix-dlp-patients-to-uploader");
        assert_eq!(p.severity, AlertSeverity::High);
        assert_eq!(p.mode, Mode::Alert);
        assert_eq!(
            p.triggers,
            vec![Trigger::Written, Trigger::OpenedByUploader]
        );
        let labels: Vec<_> = p.rules.iter().map(|r| r.kind_label.as_str()).collect();
        assert_eq!(labels, vec!["health", "thai_id", "hn"]);
        assert_eq!(p.rules[2].threshold.min_count, 10);
        assert_eq!(p.rules[2].threshold.confidence, Confidence::Low);
        assert_eq!(set.customs.len(), 1);
        assert_eq!(p.destination, vec![Destination::Any]);
        assert_eq!(p.exclude_paths.len(), 1);
        assert_eq!(p.exclude_processes.len(), 1);
    }

    #[test]
    fn policy_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let y = "id: a\ntitle: t\nseverity: low\ndetect:\n  thai_id: {}\n  thai_address: {}\n  health: {}\n  email: {}\n  credit_card: {}\n  thai_phone: {}\n";
        let set = one(dir.path(), y).unwrap();
        let p = &set.policies[0];
        assert_eq!(p.mode, Mode::Alert);
        assert_eq!(p.triggers, vec![Trigger::Written]);
        assert_eq!(p.destination, vec![Destination::Any]);
        let t: Vec<_> = p
            .rules
            .iter()
            .map(|r| (r.threshold.min_count, r.threshold.confidence))
            .collect();
        assert_eq!(t[0], (1, Confidence::High));
        assert_eq!(t[1], (20, Confidence::High));
        assert_eq!(t[2], (5, Confidence::High));
        assert_eq!(t[3].0, 20);
        assert_eq!(t[4], (1, Confidence::High));
        assert_eq!(t[5].0, 20);
    }

    #[test]
    fn policy_keywords_rule() {
        let dir = tempfile::tempdir().unwrap();
        let y = "id: a\ntitle: t\nseverity: low\ndetect:\n  keywords: { list: [secret, ลับ] }\n";
        let set = one(dir.path(), y).unwrap();
        let r = &set.policies[0].rules[0];
        assert_eq!(r.kind_label, "keyword");
        assert_eq!(r.threshold.min_count, 1);
        assert_eq!(r.keyword_list.as_ref().unwrap().len(), 2);
    }

    #[test]
    fn policy_custom_requires_min_count() {
        let dir = tempfile::tempdir().unwrap();
        let y = "id: a\ntitle: t\nseverity: low\ndetect:\n  custom:\n    - name: x\n      pattern: 'A\\d'\n";
        assert!(one(dir.path(), y).is_err());
    }

    #[test]
    fn policy_set_rejects_duplicates_invalid_yaml_and_bad_regex() {
        let ok = "id: a\ntitle: t\nseverity: low\ndetect:\n  email: {}\n";
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("1.yml"), ok).unwrap();
        std::fs::write(d.path().join("2.yaml"), ok).unwrap();
        assert!(load_policies(d.path()).is_err());

        let d = tempfile::tempdir().unwrap();
        assert!(one(d.path(), "id: [unclosed").is_err());

        let d = tempfile::tempdir().unwrap();
        let bad = "id: a\ntitle: t\nseverity: low\ndetect:\n  custom:\n    - name: x\n      pattern: '('\n      min_count: 1\n";
        assert!(one(d.path(), bad).is_err());
    }

    #[test]
    fn policy_typos_fail_the_whole_load() {
        let d = tempfile::tempdir().unwrap();
        let y = "id: a\ntitle: t\nseverity: low\ntrigers: [written]\ndetect:\n  email: {}\n";
        assert!(one(d.path(), y).is_err());
        let d = tempfile::tempdir().unwrap();
        let y = "id: a\ntitle: t\nseverity: low\ndetect:\n  thai_idd: {}\n";
        assert!(one(d.path(), y).is_err());
    }

    #[test]
    fn custom_names_must_be_unique_and_not_builtin() {
        let c = |name: &str| {
            format!("id: {name}\ntitle: t\nseverity: low\ndetect:\n  custom:\n    - name: {name}\n      pattern: 'A\\d'\n      min_count: 1\n      confidence: low\n")
        };
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("1.yml"), c("emp").replace("id: emp", "id: a")).unwrap();
        std::fs::write(d.path().join("2.yml"), c("emp").replace("id: emp", "id: b")).unwrap();
        assert!(load_policies(d.path()).is_err());
        let d = tempfile::tempdir().unwrap();
        assert!(one(d.path(), &c("email")).is_err());
        let d = tempfile::tempdir().unwrap();
        assert!(one(d.path(), &c("emp")).is_ok());
    }

    #[test]
    fn generation_increases() {
        let d = tempfile::tempdir().unwrap();
        let ok = "id: a\ntitle: t\nseverity: low\ndetect:\n  email: {}\n";
        let a = one(d.path(), ok).unwrap().generation;
        let b = load_policies(d.path()).unwrap().generation;
        assert!(b > a);
    }

    #[test]
    fn degenerate_policies_are_rejected() {
        let head = "id: a\ntitle: t\nseverity: low\n";
        for (yaml, needle) in [
            (
                format!("{head}detect:\n  email: {{ min_count: 0 }}\n"),
                "min_count",
            ),
            (
                format!("{head}detect:\n  keywords: {{ list: [x], min_count: 0 }}\n"),
                "min_count",
            ),
            (
                format!(
                    "{head}detect:\n  custom:\n    - {{ name: n, pattern: 'x', min_count: 0, confidence: low }}\n"
                ),
                "min_count",
            ),
            (
                format!("{head}trigger: []\ndetect:\n  email: {{}}\n"),
                "trigger",
            ),
            (
                format!("{head}destination: []\ndetect:\n  email: {{}}\n"),
                "destination",
            ),
        ] {
            let d = tempfile::tempdir().unwrap();
            let err = one(d.path(), &yaml).unwrap_err();
            assert!(format!("{err:#}").contains(needle), "{yaml}: {err:#}");
        }
    }

    #[test]
    fn keywords_min_count_cannot_exceed_distinct_keywords() {
        let head = "id: kw\ntitle: t\nseverity: low\ndetect:\n  keywords:\n";
        let d = tempfile::tempdir().unwrap();
        let err = one(
            d.path(),
            &format!("{head}    list: [alpha, beta]\n    min_count: 3\n"),
        )
        .unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("`kw`") && msg.contains("(3)") && msg.contains("(2)"),
            "{msg}"
        );
        // Case variants, duplicates and empty entries are not distinct keywords.
        let err = one(
            d.path(),
            &format!("{head}    list: [Alpha, alpha, '']\n    min_count: 2\n"),
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("(1)"));
        // Boundary: equal to the distinct count is accepted.
        one(
            d.path(),
            &format!("{head}    list: [alpha, beta]\n    min_count: 2\n"),
        )
        .unwrap();
    }

    #[test]
    fn custom_without_keywords_needs_low_confidence() {
        let head = "id: cu\ntitle: t\nseverity: low\ndetect:\n  custom:\n    - name: n\n      pattern: 'A\\d'\n      min_count: 1\n";
        let d = tempfile::tempdir().unwrap();
        for extra in ["", "      confidence: high\n"] {
            let err = one(d.path(), &format!("{head}{extra}")).unwrap_err();
            let msg = format!("{err:#}");
            assert!(
                msg.contains("`cu`") && msg.contains("keywords") && msg.contains("confidence: low"),
                "{msg}"
            );
        }
        // Empty strings are dropped by the detector, so they do not count as keywords.
        for extra in [
            "      keywords: ['']\n",
            "      keywords: ['']\n      confidence: high\n",
        ] {
            let err = one(d.path(), &format!("{head}{extra}")).unwrap_err();
            assert!(format!("{err:#}").contains("confidence: low"), "{extra}");
        }
        one(
            d.path(),
            &format!("{head}      keywords: ['']\n      confidence: low\n"),
        )
        .unwrap();
        one(d.path(), &format!("{head}      confidence: low\n")).unwrap();
        one(d.path(), &format!("{head}      keywords: [emp]\n")).unwrap();
    }
}
