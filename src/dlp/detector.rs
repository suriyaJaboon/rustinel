//! Immutable DLP detector: classifies file content and evaluates policies.

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use super::cache::VerdictCache;
use super::config::{load_settings, DlpSettings};
use super::counters::DlpCounters;
use super::detectors::{
    default_keywords, find_cards, find_emails, find_health, find_keywords, find_thai_addresses,
    find_thai_ids, find_thai_phones, Confidence, DetectorKind, Finding, DEFAULT_CARD_KEYWORDS,
    DEFAULT_ID_KEYWORDS,
};
use super::extract::{extract_text, kind_for, ExtractError, ExtractLimits, FileKind};
use super::key::load_or_create_key;
use super::policy::{load_policies, Destination, Mode, Policy, PolicySet, Trigger};
use super::verdict::{DlpVerdict, FindingSet};
use crate::models::AlertSeverity;
use crate::utils::file_identity::FileIdentity;
use crate::utils::path_allowlist::PathAllowlistPolicy;

#[derive(Debug, Clone)]
pub(crate) struct PolicyHit {
    pub(crate) policy_id: String,
    pub(crate) title: String,
    pub(crate) severity: AlertSeverity,
    pub(crate) audit: bool,
    pub(crate) trigger: Trigger,
    pub(crate) destination: Destination,
    pub(crate) matched: Vec<(String, Confidence, usize)>,
}

/// The per-host HMAC key. Deliberately no `Display` or `Serialize`.
struct HostKey([u8; 32]);

impl std::fmt::Debug for HostKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HostKey(<redacted>)")
    }
}

#[derive(Debug)]
pub(crate) struct DlpDetector {
    settings: DlpSettings,
    set: PolicySet,
    key: HostKey,
    cache: VerdictCache,
    counters: DlpCounters,
    /// Artifact classifications in progress; see [`DlpDetector::begin`].
    busy: AtomicUsize,
}

/// Concurrent artifact classifications allowed, so DLP never holds more than
/// one slot of the shared written-file I/O pool.
const ARTIFACT_PERMITS: usize = 1;

/// Proof that this thread may read and classify one artifact. Released on drop.
pub(crate) struct DlpPermit<'a>(&'a AtomicUsize);

impl Drop for DlpPermit<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}

type Finder<'a> = &'a dyn Fn(&str) -> Vec<Finding>;

/// Per-file classification budget.
pub(crate) const CLASSIFY_BUDGET: Duration = Duration::from_secs(2);

/// Text handed to the detectors at a time. Bounds the work between deadline
/// checks and the findings held before they are folded into the capped set.
const CHUNK_BYTES: usize = 1 << 20;

/// Context repeated at the start of the next chunk, so a keyword within the
/// 300-character window of a value on the other side of a cut is still seen.
const CHUNK_OVERLAP: usize = 4096;

/// Splits `text` into chunks of about `size` bytes. Cuts fall after a line
/// break when one is near; otherwise on a char boundary that does not split a
/// run of ASCII letters or digits, so a long number is never cut into two
/// shorter ones. Each chunk after the first starts up to `overlap` bytes
/// early, by the same rule. A value or keyword that straddles a cut is
/// therefore whole in one chunk; the set dedupes repeats.
fn text_chunks(text: &str, size: usize, overlap: usize) -> Vec<&str> {
    if text.len() <= size {
        return vec![text];
    }
    let bytes = text.as_bytes();
    let mut chunks = Vec::new();
    let mut start = 0;
    while start < text.len() {
        let nominal = (start + size).min(text.len());
        let mut end = nominal;
        if end < text.len() {
            let look = (nominal + size / 16).min(text.len());
            end = match bytes[nominal..look].iter().position(|&b| b == b'\n') {
                Some(i) => nominal + i + 1,
                None => (nominal..=look)
                    .find(|&i| is_clean_cut(text, i))
                    .or_else(|| (nominal..=look).find(|&i| text.is_char_boundary(i)))
                    .unwrap_or(text.len()),
            };
        }
        chunks.push(&text[start..end]);
        let back = end.saturating_sub(overlap);
        start = if end >= text.len() {
            end
        } else {
            // A newline at `end - 1` would leave no overlap, so look before it.
            match bytes
                .get(back..end - 1)
                .and_then(|w| w.iter().position(|&b| b == b'\n'))
            {
                Some(i) => back + i + 1,
                None => (back..=end)
                    .find(|&i| is_clean_cut(text, i))
                    .or_else(|| (back..=end).find(|&i| text.is_char_boundary(i)))
                    .unwrap_or(end),
            }
        };
    }
    chunks
}

/// A char boundary that does not fall between two ASCII letters or digits.
fn is_clean_cut(text: &str, at: usize) -> bool {
    let b = text.as_bytes();
    text.is_char_boundary(at)
        && !(at > 0
            && b.get(at - 1).is_some_and(u8::is_ascii_alphanumeric)
            && b.get(at).is_some_and(u8::is_ascii_alphanumeric))
}

impl DlpDetector {
    pub(crate) fn new(settings: DlpSettings, set: PolicySet, key: [u8; 32]) -> Self {
        Self {
            settings,
            set,
            key: HostKey(key),
            cache: VerdictCache::default(),
            counters: DlpCounters::default(),
            busy: AtomicUsize::new(0),
        }
    }

    /// `Ok(None)` when `enabled = false`.
    pub(crate) fn load(dlp_toml: &Path) -> anyhow::Result<Option<Arc<DlpDetector>>> {
        let settings = load_settings(dlp_toml)?;
        if !settings.enabled {
            return Ok(None);
        }
        let set = load_policies(&settings.policies_path)?;
        let key = load_or_create_key(&settings.hmac_key_path)?;
        Ok(Some(Arc::new(Self::new(settings, set, key))))
    }

    /// The path has an extractable type and some policy with this trigger
    /// passes the path and process filters.
    pub(crate) fn wants(&self, trigger: Trigger, path: &str, image: Option<&str>) -> bool {
        kind_for(Path::new(path)).is_some()
            && self
                .set
                .policies
                .iter()
                .any(|p| p.triggers.contains(&trigger) && filters_pass(p, path, image))
    }

    pub(crate) fn has_trigger(&self, trigger: Trigger) -> bool {
        self.set
            .policies
            .iter()
            .any(|p| p.triggers.contains(&trigger))
    }

    /// Supported type and within the size limit; counts `skipped_type` or
    /// `skipped_size` when it says no.
    pub(crate) fn qualifies(&self, path: &Path, size: u64) -> bool {
        if kind_for(path).is_none() {
            DlpCounters::bump(&self.counters.skipped_type);
            return false;
        }
        if size > self.max_read_bytes() {
            DlpCounters::bump(&self.counters.skipped_size);
            return false;
        }
        true
    }

    pub(crate) fn max_read_bytes(&self) -> u64 {
        self.settings.max_file_size_bytes
    }

    pub(crate) fn policy_count(&self) -> usize {
        self.set.policies.len()
    }

    pub(crate) fn generation(&self) -> u64 {
        self.set.generation
    }

    pub(crate) fn settings(&self) -> &DlpSettings {
        &self.settings
    }

    pub(crate) fn counters(&self) -> &DlpCounters {
        &self.counters
    }

    /// Runs every detector some policy references. Cached by
    /// `(identity, policy generation)`. Failures are counted, never alert.
    pub(crate) fn classify(
        &self,
        identity: Option<&FileIdentity>,
        path: &Path,
        bytes: &[u8],
        deadline: Instant,
    ) -> Result<Arc<DlpVerdict>, ExtractError> {
        let content: [u8; 32] = Sha256::digest(bytes).into();
        if let Some(hit) = identity.and_then(|i| self.cache.get(i, self.set.generation, &content)) {
            return Ok(hit);
        }
        let Some(kind) = kind_for(path) else {
            DlpCounters::bump(&self.counters.skipped_type);
            return Err(ExtractError::Malformed);
        };
        let deadline = deadline.min(Instant::now() + CLASSIFY_BUDGET);
        let result = self.run(kind, bytes, deadline);
        match &result {
            Ok(v) => {
                DlpCounters::bump(&self.counters.scanned);
                tracing::trace!(kinds = v.counts.len(), "dlp classified file");
            }
            Err(ExtractError::Deadline) => DlpCounters::bump(&self.counters.timeout),
            Err(ExtractError::LimitHit(_)) => DlpCounters::bump(&self.counters.limit_hit),
            Err(ExtractError::Truncated | ExtractError::Malformed) => {
                DlpCounters::bump(&self.counters.extract_failed);
            }
        }
        let verdict = Arc::new(result?);
        if let Some(i) = identity {
            self.cache
                .insert(i, self.set.generation, content, Arc::clone(&verdict));
        }
        Ok(verdict)
    }

    /// Claim the right to read and classify one artifact, without waiting.
    /// `None`, counted as `timeout`, once `deadline` has passed; `None`,
    /// counted as `skipped_busy`, while another classification holds it.
    pub(crate) fn begin(&self, deadline: Instant) -> Option<DlpPermit<'_>> {
        if Instant::now() >= deadline {
            DlpCounters::bump(&self.counters.timeout);
            return None;
        }
        let claimed = self
            .busy
            .fetch_update(Ordering::Acquire, Ordering::Relaxed, |n| {
                (n < ARTIFACT_PERMITS).then_some(n + 1)
            })
            .is_ok();
        if !claimed {
            DlpCounters::bump(&self.counters.skipped_busy);
            return None;
        }
        Some(DlpPermit(&self.busy))
    }

    /// `classify` for the artifact pipeline under a permit, bounded by the
    /// classifier's own budget. A failure is already counted; it is logged
    /// without content and yields no verdict, so it never affects the other
    /// consumers.
    pub(crate) fn classify_artifact(
        &self,
        _permit: &DlpPermit<'_>,
        identity: Option<&FileIdentity>,
        path: &Path,
        bytes: &[u8],
    ) -> Option<Arc<DlpVerdict>> {
        match self.classify(identity, path, bytes, Instant::now() + CLASSIFY_BUDGET) {
            Ok(verdict) => Some(verdict),
            Err(error) => {
                tracing::debug!(
                    target: "dlp",
                    file = %path.display(),
                    error = %error,
                    "DLP classification did not complete"
                );
                None
            }
        }
    }

    fn run(
        &self,
        kind: FileKind,
        bytes: &[u8],
        deadline: Instant,
    ) -> Result<DlpVerdict, ExtractError> {
        let limits = ExtractLimits::phase1(deadline);
        let text = extract_text(kind, bytes, &limits)?;
        let referenced = |label: &str| {
            self.set
                .policies
                .iter()
                .any(|p| p.rules.iter().any(|r| r.kind_label == label))
        };
        let steps: [(&str, Finder<'_>); 6] = [
            ("thai_id", &|t| {
                find_thai_ids(t, &default_keywords(DEFAULT_ID_KEYWORDS))
            }),
            ("credit_card", &|t| {
                find_cards(t, &default_keywords(DEFAULT_CARD_KEYWORDS))
            }),
            ("thai_address", &find_thai_addresses),
            ("health", &find_health),
            ("thai_phone", &find_thai_phones),
            ("email", &find_emails),
        ];
        let active: Vec<Finder<'_>> = steps
            .into_iter()
            .filter(|(label, _)| referenced(label))
            .map(|(_, find)| find)
            .collect();
        let mut findings = FindingSet::default();
        // Detectors run per chunk so the deadline is checked, and findings are
        // folded into the capped set, at least every `CHUNK_BYTES` of text.
        for chunk in text_chunks(&text, CHUNK_BYTES, CHUNK_OVERLAP) {
            limits.check_deadline()?;
            for find in &active {
                findings.add(find(chunk));
            }
            for rule in self.set.policies.iter().flat_map(|p| &p.rules) {
                let Some(list) = &rule.keyword_list else {
                    continue;
                };
                let label: Arc<str> = Arc::from(rule.count_label.as_str());
                findings.add(find_keywords(chunk, list).into_iter().map(|mut f| {
                    f.kind = DetectorKind::Custom(Arc::clone(&label));
                    f
                }));
            }
            for custom in &self.set.customs {
                findings.add(custom.find(chunk));
            }
        }
        limits.check_deadline()?;
        Ok(findings.finish(&self.key.0))
    }

    /// A policy hits when its trigger, destination and filters match and any
    /// rule meets its threshold.
    pub(crate) fn evaluate(
        &self,
        verdict: &DlpVerdict,
        trigger: Trigger,
        path: &str,
        image: Option<&str>,
        destination: Destination,
    ) -> Vec<PolicyHit> {
        let mut out = Vec::new();
        for p in &self.set.policies {
            if !p.triggers.contains(&trigger)
                || !(p.destination.contains(&Destination::Any)
                    || p.destination.contains(&destination))
                || !filters_pass(p, path, image)
            {
                continue;
            }
            let matched: Vec<_> = p
                .rules
                .iter()
                .filter_map(|r| {
                    let n = verdict.count_at_least(&r.count_label, r.threshold.confidence);
                    (n >= r.threshold.min_count)
                        .then(|| (r.kind_label.clone(), r.threshold.confidence, n))
                })
                .collect();
            if matched.is_empty() {
                continue;
            }
            let audit = p.mode == Mode::Audit;
            out.push(PolicyHit {
                policy_id: p.id.clone(),
                title: p.title.clone(),
                severity: if audit {
                    AlertSeverity::Informational
                } else {
                    p.severity
                },
                audit,
                trigger,
                destination,
                matched,
            });
        }
        if !out.is_empty() {
            DlpCounters::bump(&self.counters.matched);
        }
        out
    }
}

fn filters_pass(p: &Policy, path: &str, image: Option<&str>) -> bool {
    let scanner = PathAllowlistPolicy::ScannerDirectory;
    let path = scanner.normalize_path(path);
    let under = |prefixes: &[String]| prefixes.iter().any(|x| path.starts_with(x.as_str()));
    if (!p.include_paths.is_empty() && !under(&p.include_paths)) || under(&p.exclude_paths) {
        return false;
    }
    image.is_none_or(|img| {
        let img = scanner.normalize_path(img);
        !p.exclude_processes.contains(&img)
    })
}

#[cfg(all(test, any(unix, windows)))]
mod tests {
    use super::*;
    use crate::dlp::config::load_settings;
    use crate::dlp::policy::load_policies;
    use crate::utils::file_identity::synthetic;
    use std::io::Write as _;
    use std::time::Duration;

    fn all_kinds(extra: &str) -> String {
        format!(
            "id: all\ntitle: All kinds\nseverity: high\n{extra}detect:\n  thai_id: {{}}\n  credit_card: {{}}\n  thai_address: {{}}\n  health: {{}}\n  thai_phone: {{}}\n  email: {{}}\n  keywords: {{ list: [confidential, ลับมาก] }}\n"
        )
    }

    fn detector(policies: &[&str]) -> (DlpDetector, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let pdir = dir.path().join("rules");
        std::fs::create_dir(&pdir).unwrap();
        for (i, y) in policies.iter().enumerate() {
            std::fs::write(pdir.join(format!("p{i}.yml")), y).unwrap();
        }
        let toml = dir.path().join("dlp.toml");
        std::fs::write(&toml, "policies_path = \"rules\"\n").unwrap();
        let settings = load_settings(&toml).unwrap();
        let set = load_policies(&settings.policies_path).unwrap();
        (DlpDetector::new(settings, set, [0xA7u8; 32]), dir)
    }

    fn deadline() -> Instant {
        Instant::now() + Duration::from_secs(10)
    }

    fn hits(d: &DlpDetector, name: &str, text: &str) -> Vec<PolicyHit> {
        let v = d
            .classify(None, Path::new(name), text.as_bytes(), deadline())
            .unwrap();
        d.evaluate(&v, Trigger::Written, name, None, Destination::Any)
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

    fn windows_874(text: &str) -> Vec<u8> {
        text.chars()
            .map(|c| match c as u32 {
                cp @ 0x0E01..=0x0E3A => (cp - 0x0E01 + 0xA1) as u8,
                cp @ 0x0E3F..=0x0E5B => (cp - 0x0E3F + 0xDF) as u8,
                cp => cp as u8,
            })
            .collect()
    }

    #[test]
    fn default_policies_ignore_noise_corpus() {
        let (d, _g) = detector(&[&all_kinds("")]);
        let timestamps: String = (0..10_000u64)
            .map(|i| format!("{},ok\n", 1_734_249_600_000u64 + i))
            .collect();
        let letter =
            "เรียน ผู้จัดการ\nบริษัท ตัวอย่าง จำกัด\n99 หมู่ 4 ต.บางรัก อ.เมือง จ.นนทบุรี 11000\nขอแสดงความนับถือ\n";
        let sheet = "Total\n=SUM(C12:C20)\nK12\nM20.5\n=ROUND(A2*1.07,2)\nROW()\n1734249600000\n";
        let prose = "an apple and an orange were eaten by an old man in an hour. ".repeat(250);
        let memo = "บันทึกข้อความ ผู้ป่วย การวินิจฉัย ตามเวชระเบียน ไม่มีรหัสโรคแนบมา\n";
        let cases: [(&str, &str); 5] = [
            ("ts.csv", &timestamps),
            ("letter.txt", letter),
            ("sheet.txt", sheet),
            ("prose.txt", &prose),
            ("memo.txt", memo),
        ];
        for (name, text) in cases {
            let h = hits(&d, name, text);
            assert!(h.is_empty(), "{name} produced hits: {h:?}");
        }
    }

    #[test]
    fn ten_low_confidence_ids_hit_low_threshold_policy() {
        let y = "id: low\ntitle: t\nseverity: low\ndetect:\n  thai_id: { min_count: 10, confidence: low }\n";
        let (d, _g) = detector(&[y]);
        let ids = |n: u32| (20..20 + n).map(valid_id).collect::<Vec<_>>().join("\n");
        assert_eq!(hits(&d, "a.txt", &ids(10)).len(), 1);
        assert!(hits(&d, "a.txt", &ids(9)).is_empty());
    }

    #[test]
    fn win874_csv_with_keyword_is_high() {
        let y = "id: id\ntitle: t\nseverity: high\ndetect:\n  thai_id: {}\n";
        let (d, _g) = detector(&[y]);
        let text = format!("บัตรประชาชน,{}\n", valid_id(30));
        let bytes = windows_874(&text);
        let v = d
            .classify(None, Path::new("people.csv"), &bytes, deadline())
            .unwrap();
        assert_eq!(v.count_at_least("thai_id", Confidence::High), 1);
        let h = d.evaluate(&v, Trigger::Written, "people.csv", None, Destination::Any);
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].matched[0].0, "thai_id");
    }

    #[test]
    fn patient_list_hits_health_policy() {
        let y = "id: h\ntitle: t\nseverity: high\ndetect:\n  health: {}\n";
        let (d, _g) = detector(&[y]);
        let codes = ["J45.9", "E11.9", "K29.7", "I10", "N18.3"];
        let text: String = codes
            .iter()
            .map(|c| format!("HN 1234567 การวินิจฉัย {c}\n"))
            .collect();
        assert_eq!(hits(&d, "patients.txt", &text).len(), 1);
    }

    #[test]
    fn audit_mode_downgrades_severity() {
        let y = "id: a\ntitle: t\nseverity: high\nmode: audit\ndetect:\n  keywords: { list: [confidential] }\n";
        let (d, _g) = detector(&[y]);
        let h = hits(&d, "a.txt", "this is CONFIDENTIAL");
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].severity, AlertSeverity::Informational);
        assert!(h[0].audit);
        assert_eq!(d.counters().snapshot().matched, 1);
    }

    #[test]
    fn trigger_filter_respected() {
        let y = "id: a\ntitle: t\nseverity: high\ntrigger: [written]\ndetect:\n  keywords: { list: [secret] }\n";
        let (d, _g) = detector(&[y]);
        let v = d
            .classify(None, Path::new("a.txt"), b"secret", deadline())
            .unwrap();
        let up = |t| d.evaluate(&v, t, "a.txt", None, Destination::Any);
        assert!(up(Trigger::OpenedByUploader).is_empty());
        assert_eq!(up(Trigger::Written).len(), 1);
        assert!(d.has_trigger(Trigger::Written));
        assert!(!d.has_trigger(Trigger::OpenedByUploader));
    }

    #[cfg(not(windows))]
    #[test]
    fn destination_filter_respected() {
        let mk = |dest: &str| {
            format!(
                "id: a\ntitle: t\nseverity: high\ndestination: [{dest}]\ndetect:\n  keywords: {{ list: [secret] }}\n"
            )
        };
        let (rem, _g1) = detector(&[&mk("removable")]);
        let (any, _g2) = detector(&[&mk("any")]);
        let dest = crate::dlp::destination::destination_of(Path::new("/tmp/a.txt"));
        assert!(hits_with(&rem, dest).is_empty());
        assert_eq!(hits_with(&any, dest).len(), 1);
    }

    #[cfg(not(windows))]
    fn hits_with(d: &DlpDetector, dest: Destination) -> Vec<PolicyHit> {
        let v = d
            .classify(None, Path::new("a.txt"), b"secret", deadline())
            .unwrap();
        d.evaluate(&v, Trigger::Written, "a.txt", None, dest)
    }

    #[test]
    fn excluded_process_not_wanted() {
        let sep = if cfg!(windows) {
            "C:\\\\tools\\\\"
        } else {
            "/opt/tools/"
        };
        let y = format!(
            "id: a\ntitle: t\nseverity: high\nprocesses:\n  exclude: ['{sep}indexer']\npaths:\n  exclude: ['{sep}skip']\ndetect:\n  email: {{}}\n"
        );
        let (d, _g) = detector(&[&y]);
        let base = if cfg!(windows) {
            "C:\\tools\\"
        } else {
            "/opt/tools/"
        };
        let img = format!("{base}indexer");
        let other = format!("{base}other");
        let skip = format!("{base}skip{}x.txt", std::path::MAIN_SEPARATOR);
        assert!(!d.wants(Trigger::Written, "x.txt", Some(&img)));
        assert!(d.wants(Trigger::Written, "x.txt", Some(&other)));
        assert!(d.wants(Trigger::Written, "x.txt", None));
        assert!(!d.wants(Trigger::Written, &skip, None));
        assert!(!d.wants(Trigger::OpenedByUploader, "x.txt", None));
    }

    #[test]
    fn qualifies_and_counters() {
        let (d, _g) = detector(&[&all_kinds("")]);
        assert!(d.qualifies(Path::new("a.csv"), 10));
        assert!(!d.qualifies(Path::new("a.exe"), 10));
        assert!(!d.qualifies(Path::new("a.csv"), d.max_read_bytes() + 1));
        let s = d.counters().snapshot();
        assert_eq!((s.skipped_type, s.skipped_size), (1, 1));
        assert!(d
            .classify(None, Path::new("a.exe"), b"x", deadline())
            .is_err());
        assert!(d
            .classify(None, Path::new("a.txt"), b"x", Instant::now())
            .is_err());
        let s = d.counters().snapshot();
        assert_eq!(s.timeout, 1);
        let mut zip = Vec::new();
        {
            let mut w = zip::ZipWriter::new(std::io::Cursor::new(&mut zip));
            w.start_file("x", zip::write::SimpleFileOptions::default())
                .unwrap();
            w.write_all(b"x").unwrap();
            w.finish().unwrap();
        }
        let _ = d.classify(None, Path::new("a.docx"), &zip, deadline());
        let _ = d.classify(None, Path::new("b.docx"), b"junk", deadline());
        assert!(d.counters().snapshot().extract_failed >= 1);
    }

    #[test]
    fn cache_returns_same_verdict_for_same_identity_and_generation() {
        let (d, _g) = detector(&[&all_kinds("")]);
        let id = synthetic(5);
        let a = d
            .classify(Some(&id), Path::new("a.txt"), b"confidential", deadline())
            .unwrap();
        let b = d
            .classify(Some(&id), Path::new("a.txt"), b"confidential", deadline())
            .unwrap();
        assert!(Arc::ptr_eq(&a, &b));
        assert_eq!(d.counters().snapshot().scanned, 1);
        let c = d
            .classify(Some(&synthetic(6)), Path::new("a.txt"), b"x", deadline())
            .unwrap();
        assert!(!Arc::ptr_eq(&a, &c));
    }

    #[test]
    fn same_identity_different_bytes_is_not_a_cache_hit() {
        let (d, _g) = detector(&[&all_kinds("")]);
        let id = synthetic(7);
        let classify = |b: &[u8]| {
            d.classify(Some(&id), Path::new("a.txt"), b, deadline())
                .unwrap()
        };
        let clean = classify(b"nothing here");
        let dirty = classify(b"confidential");
        assert!(!Arc::ptr_eq(&clean, &dirty));
        assert_eq!(clean.count_at_least("keyword#all#6", Confidence::High), 0);
        assert_eq!(dirty.count_at_least("keyword#all#6", Confidence::High), 1);
        let again = classify(b"confidential");
        assert!(Arc::ptr_eq(&dirty, &again));
        assert_eq!(d.counters().snapshot().scanned, 2);
    }

    #[test]
    fn one_artifact_permit_at_a_time_and_none_past_the_deadline() {
        let (d, _g) = detector(&[&all_kinds("")]);
        let first = d.begin(deadline()).expect("free permit");
        assert!(d.begin(deadline()).is_none());
        assert_eq!(d.counters().snapshot().skipped_busy, 1);
        drop(first);
        let again = d.begin(deadline()).expect("released on drop");
        drop(again);
        assert!(d.begin(Instant::now()).is_none());
        let s = d.counters().snapshot();
        assert_eq!((s.timeout, s.skipped_busy), (1, 1));
    }

    #[test]
    fn debug_never_prints_the_key() {
        let (d, _g) = detector(&[&all_kinds("")]);
        let out = format!("{d:?}");
        assert!(!out.contains("167, 167"));
        assert!(!out.contains("a7a7"));
        assert!(!out.contains("A7A7"));
    }

    fn kw(id: &str, extra: &str) -> String {
        format!("id: {id}\ntitle: t\nseverity: high\ndetect:\n  keywords: {{ {extra} }}\n")
    }

    #[test]
    fn keyword_lists_do_not_pool_across_policies_or_rules() {
        let a = kw("a", "list: [confidential]");
        let b = kw("b", "list: [project]");
        let (d, _g) = detector(&[&a, &b]);
        let h = hits(&d, "a.txt", "only project here");
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].policy_id, "b");
        assert_eq!(h[0].matched[0].0, "keyword");

        let two = kw("c", "list: [alpha, beta], min_count: 2");
        let other = kw("d", "list: [gamma]");
        let (d, _g) = detector(&[&two, &other]);
        assert!(hits(&d, "a.txt", "alpha gamma")
            .iter()
            .all(|h| h.policy_id != "c"));
        assert!(hits(&d, "a.txt", "alpha beta")
            .iter()
            .any(|h| h.policy_id == "c"));
    }

    #[test]
    fn load_disabled_and_enabled() {
        let dir = tempfile::tempdir().unwrap();
        let toml = dir.path().join("dlp.toml");
        std::fs::write(&toml, "enabled = false\n").unwrap();
        assert!(DlpDetector::load(&toml).unwrap().is_none());
        std::fs::create_dir(dir.path().join("rules")).unwrap();
        std::fs::write(
            dir.path().join("rules/p.yml"),
            "id: a\ntitle: t\nseverity: low\ndetect:\n  email: {}\n",
        )
        .unwrap();
        std::fs::write(&toml, "policies_path = \"rules\"\n").unwrap();
        let d = DlpDetector::load(&toml).unwrap().unwrap();
        assert!(d.has_trigger(Trigger::Written));
        assert!(dir.path().join("dlp.key").exists());
    }

    #[derive(Clone, Default)]
    struct Capture(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Capture {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
        type Writer = Capture;
        fn make_writer(&'a self) -> Capture {
            self.clone()
        }
    }

    #[test]
    fn classify_never_logs_raw_values() {
        let (d, _g) = detector(&[&all_kinds("")]);
        let id = valid_id(40);
        let text = format!(
            "บัตรประชาชน {id}\ncard number 4111111111111111\nmail alice.secret@example.com\nHN 1234567 การวินิจฉัย J45.9\nconfidential\n"
        );
        let cap = Capture::default();
        let sub = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(cap.clone())
            .finish();
        tracing::subscriber::with_default(sub, || {
            let v = d
                .classify(None, Path::new("a.txt"), text.as_bytes(), deadline())
                .unwrap();
            let h = d.evaluate(&v, Trigger::Written, "a.txt", None, Destination::Any);
            assert!(!h.is_empty());
            let _ = format!("{v:?} {h:?}");
        });
        let out = String::from_utf8_lossy(&cap.0.lock().unwrap()).to_string();
        for raw in [
            id.as_str(),
            "4111111111111111",
            "alice.secret",
            "HN 1234567",
        ] {
            assert!(!out.contains(raw), "log leaked a raw value");
        }
    }

    #[test]
    fn wants_needs_an_extractable_type() {
        let (d, _g) = detector(&[&all_kinds("")]);
        assert!(d.wants(Trigger::Written, "report.xlsx", None));
        assert!(!d.wants(Trigger::Written, "setup.exe", None));
        assert!(!d.wants(Trigger::Written, "cache.tmp", None));
        assert!(!d.wants(Trigger::Written, "noextension", None));
    }

    #[test]
    fn chunks_cover_the_text_and_keep_straddling_values_whole() {
        let line = "abc 1103702071811 def\n";
        let text = line.repeat(200);
        for (size, overlap) in [(100, 40), (333, 50), (1000, 0)] {
            let chunks = text_chunks(&text, size, overlap);
            assert!(chunks.len() > 1);
            let ids: usize = chunks
                .iter()
                .map(|c| c.matches("1103702071811").count())
                .sum();
            assert!(ids >= 200, "size {size}: {ids}");
            assert!(chunks
                .iter()
                .all(|c| c.len() <= size + size / 16 + overlap + 1));
        }
        // No newline at all: cuts fall on char boundaries, never mid-char.
        let thai = "ก".repeat(500);
        let chunks = text_chunks(&thai, 100, 30);
        assert!(chunks.len() > 1);
        assert!(chunks.iter().all(|c| c.chars().all(|ch| ch == 'ก')));
        assert!(text_chunks("short", 100, 30) == vec!["short"]);
    }

    #[test]
    fn chunked_text_counts_the_same_ids_as_one_pass() {
        let ids: Vec<String> = (0..3000).map(valid_id_unique).collect();
        let text = ids.join("\n");
        let whole = find_thai_ids(&text, &[]);
        let mut set = FindingSet::default();
        for c in text_chunks(&text, 4096, 256) {
            set.add(find_thai_ids(c, &[]));
        }
        let v = set.finish(&[1u8; 32]);
        assert_eq!(
            v.count_at_least("thai_id", Confidence::Low),
            whole.len(),
            "chunking must not lose or double count values"
        );
    }

    #[test]
    fn far_more_ids_than_the_cap_is_classified() {
        let (d, _g) = detector(&[&all_kinds("")]);
        let n = crate::dlp::verdict::MAX_DISTINCT_PER_KIND + 200;
        let text: String = (0..n).map(|i| valid_id_unique(i) + "\n").collect();
        let v = d
            .classify(None, Path::new("many.txt"), text.as_bytes(), deadline())
            .unwrap();
        let counted = v.count_at_least("thai_id", Confidence::Low);
        assert!(
            counted >= crate::dlp::verdict::MAX_DISTINCT_PER_KIND && counted <= n,
            "{counted}"
        );
    }

    fn high_ids(chunks: &[&str]) -> (usize, usize) {
        let mut set = FindingSet::default();
        for c in chunks {
            set.add(find_thai_ids(c, &default_keywords(DEFAULT_ID_KEYWORDS)));
        }
        let v = set.finish(&[1u8; 32]);
        (
            v.count_at_least("thai_id", Confidence::High),
            v.count_at_least("thai_id", Confidence::Low),
        )
    }

    #[test]
    fn keyword_ending_a_long_line_at_the_cut_still_reaches_the_next_chunk() {
        // Cut lands in the last line of a 600-byte run; the ID is on the next line.
        let mut text = "pad pad\n".repeat(186); // 1488 bytes
        text.push_str(&"x ".repeat(293));
        text.push_str(" national id\n");
        text.push_str(&format!("{}\n", valid_id(7)));
        text.push_str(&"pad pad\n".repeat(500));
        let chunks = text_chunks(&text, 2048, 256);
        assert!(chunks.len() > 1);
        assert_eq!(high_ids(&chunks), high_ids(&[&text]));
        assert_eq!(high_ids(&[&text]), (1, 1));
    }

    #[test]
    fn a_digit_run_is_never_cut_into_a_valid_id() {
        let mut text = "a ".repeat(1017);
        text.push(' ');
        assert_eq!(text.len(), 2035);
        text.push_str(&valid_id(7));
        text.push_str("99999");
        text.push_str(&" b".repeat(300));
        let chunks = text_chunks(&text, 2048, 256);
        assert!(chunks.len() > 1);
        assert_eq!(high_ids(&[&text]), (0, 0));
        assert_eq!(high_ids(&chunks), (0, 0));
    }

    /// A checksum-valid 13-digit ID for each `i` below 10^11.
    fn valid_id_unique(i: usize) -> String {
        let body = format!("1{i:011}");
        let digits: Vec<u32> = body.bytes().map(|b| u32::from(b - b'0')).collect();
        let sum: u32 = digits
            .iter()
            .enumerate()
            .map(|(k, x)| x * (13 - k as u32))
            .sum();
        format!("{body}{}", (11 - sum % 11) % 10)
    }
}
