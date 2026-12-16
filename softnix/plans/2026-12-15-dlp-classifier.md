# DLP Content Classifier (Phase 1, design v2) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Detect sensitive content (Thai national IDs, payment cards, keywords, organization-defined patterns, Thai addresses, health records, Thai phone numbers, emails) in files that are written on the endpoint or, on Windows, opened by an uploader app (browser, LINE, Outlook). Raise masked ECS alerts when a policy matches, without blocking anything and without changing behavior when DLP is not configured.

**Architecture:** A new `src/dlp/` module (layer 7) holds extraction, detectors, policies, the verdict cache and alert building. It consumes the written-file artifact pipeline's single identity-validated read. A tiny `src/dlp_hook.rs` (layer 1) receives "file opened" calls from one line in the Windows ETW decoder and hands uploader opens to a DLP-owned worker. DLP is enabled only by `dlp.toml` next to the loaded `config.toml`, reloads itself by polling, and reaches upstream objects through values handed in by one statement in `runtime/pipeline.rs`.

**Tech Stack:** Rust 1.98.1, existing crates only (`regex`, `zip`, `hmac`, `sha2`, `arc-swap`, `yaml_serde`, `serde`, `config`, `windows`, `criterion` for the bench); no new dependencies.

**Spec:** `softnix/specs/2026-12-15-dlp-classifier-design.md` (design v2, approved 2026-12-15). Read it first; §6.3 (detectors), §6.6 (policy), §6.7 (alert) and §6.11 (uploader trigger) carry values this plan does not repeat.

## Global Constraints

- Work on branch `feature/dlp-classifier` in a worktree; merge `upstream/main` (remote `upstream` = `https://github.com/Karib0u/rustinel.git`) at least weekly. Never push to upstream.
- New code only in new files: `src/dlp/`, `src/dlp_hook.rs`, `src/artifact/ingress/dlp_tests.rs`, `tests/dlp_*.rs`, `tests/fixtures/dlp/`, `benches/dlp_hook.rs`, `softnix/`. Every edit to an upstream file is append-only, ≤ ~20 lines, and carries a `// softnix-dlp` comment. No refactors, no reformatting of upstream code.
- Upstream files that may be touched, and nothing else: `src/lib.rs`, `tests/module_dependencies.rs`, `src/models/alert.rs`, `src/models/match_details.rs` (+ the `MatchDetails` literals in `src/runtime/yara.rs`, `src/scanner/alert.rs`, `src/engine/alert.rs`, `src/models/ecs/mod.rs`, `tests/yara_disk.rs`), `src/replay/mod.rs`, `src/engine/detectors.rs`, `src/artifact/{mod,job,resolver,alerts}.rs`, `src/artifact/ingress.rs` (test module declaration only), `src/runtime/pipeline.rs` (one statement), `src/sensor/windows/etw/decode.rs` (one line), `Cargo.toml` (one `[[bench]]` entry only).
- No `dlp.toml` found → DLP disabled; `dlp_hook::file_opened` returns after one atomic load; every upstream test and behavior identical.
- Detection only. DLP alerts never go to `ResponseEngine`.
- Raw sensitive values never appear in alerts, logs (any level), errors or panic messages. Samples per spec §6.7 (≤ 3 per kind; none for `thai_address` and `health`).
- Limits: file ≤ 32 MiB (`max_file_size_mb`); extracted text ≤ 64 MiB; ≤ 500 zip entries; ratio ≤ 100:1; classify ≤ 2 s per file. Hitting a limit stops classification, is counted, never alerts.
- Keyword proximity 300 characters; Thai digits `๐-๙` normalized to ASCII first; counts are of distinct values.
- `destination` is Windows-only (`removable | fixed | any`); on Linux/macOS only `any` matches. The `opened_by_uploader` trigger is Windows-only.
- Phase 1 extracts `.txt .csv .tsv .json .xml .log .sql .md` and `.docx .docm .xlsx .xlsm .pptx .pptm`. No PDF, no OLE, no UNC paths.
- Tests run with `RUSTINEL_EBPF_STUB=1`; `cargo fmt --all` and `cargo clippy --locked --all-targets -- -D clippy::all` clean (crate has `warnings = "deny"`). Windows-only code is behind `#[cfg(windows)]` and its pure logic is unit-tested on every OS.
- Fixtures contain synthetic data only. Generate zip/OOXML fixtures in-test with `zip::ZipWriter` instead of committing binaries.

## Review Focus

1. A file still being written or a truncated OOXML zip → no panic, counted as extract failure, no alert. Pinned in Task 3.
2. A CSV/log full of 13-digit millisecond timestamps, or an xlsx full of formulas (`SUM(C12:C20)`) and product codes (`K12`, `M20.5`), or English prose containing "an" → no alert under default policies. Pinned in Task 2 and Task 5.
3. A Thai CSV saved as Windows-874 with `เลขประจำตัวประชาชน` next to IDs → `high`. Pinned in Task 3 and Task 5.
4. Word splits one ID across XML runs → extracted as one number. Pinned in Task 3.
5. A browser opening thousands of its own cache/profile files while the user attaches one sensitive file → the attachment still gets classified (filtered in the hook before the channel). Pinned in Task 9 and Task 10.

---

### Task 1: Core detectors, masking and HMAC

**Files:**
- Create: `src/dlp/mod.rs` (module declarations), `src/dlp/detectors/mod.rs`, `src/dlp/detectors/thai_id.rs`, `src/dlp/detectors/card.rs`, `src/dlp/detectors/keyword.rs`, `src/dlp/detectors/text.rs` (shared helpers), `src/dlp/verdict.rs`
- Modify: `src/lib.rs` (`pub mod dlp; // softnix-dlp`), `tests/module_dependencies.rs:32` (`"dlp"` in the layer-7 array)

**Interfaces:**
- Produces:
  - `pub(crate) enum DetectorKind { ThaiId, Card, Keyword, Custom(Arc<str>), ThaiAddress, Health, ThaiPhone, Email }`; `fn label(&self) -> &str` (`"thai_id"`, `"credit_card"`, `"keyword"`, the custom name, `"thai_address"`, `"health"`, `"thai_phone"`, `"email"`)
  - `pub(crate) enum Confidence { Low, High }` (`Ord`, serde `snake_case`)
  - `pub(crate) struct Finding { kind: DetectorKind, confidence: Confidence, value: String /* normalized, never serialized or logged */ }`
  - `text.rs`: `fn normalize_thai_digits(text: &str) -> Cow<str>`; `fn keyword_near(text: &str, start: usize, end: usize, keywords: &[String], window_chars: usize) -> bool` (char offsets; English keywords case-insensitive)
  - `fn find_thai_ids(text: &str, keywords: &[String]) -> Vec<Finding>`, `fn find_cards(text: &str, keywords: &[String]) -> Vec<Finding>`, `fn find_keywords(text: &str, list: &[String]) -> Vec<Finding>`
  - `pub(crate) struct DlpVerdict { counts: BTreeMap<(String /* kind label */, Confidence), usize>, samples: Vec<MaskedSample> }`; `DlpVerdict::from_findings(findings: Vec<Finding>, key: &[u8; 32]) -> DlpVerdict` (dedup by `(kind, value)`, ≤ 3 samples per kind, no samples for `ThaiAddress`/`Health`); `fn count_at_least(&self, kind: &str, min: Confidence) -> usize`
  - `pub(crate) struct MaskedSample { kind: String, masked: String, hmac: String }` (Serialize); `fn mask(kind: &DetectorKind, value: &str) -> Option<String>` per spec §6.7
  - `fn thai_id_checksum_ok(digits: &[u8; 13]) -> bool`, `fn luhn_ok(digits: &str) -> bool`

- [x] **Step 1: Write failing tests** (unit tests in each file):
  - `thai_id_valid_checksum_found`: `"ID 1103702071811"` → 1 `ThaiId`, `Low`.
  - `thai_id_dashed_form_found`: `"1-1037-02071-81-1"` → value `"1103702071811"`.
  - `thai_id_thai_digits_normalized`: `"๑๑๐๓๗๐๒๐๗๑๘๑๑"` → value `"1103702071811"`.
  - `thai_id_bad_checksum_rejected` (`"1103702071812"` → 0), `thai_id_first_digit_0_or_9_rejected`, `thai_id_inside_longer_number_rejected` (`"91103702071811"`, `"11037020718115"` → 0).
  - `thai_id_keyword_within_300_chars_is_high`: `"เลขประจำตัวประชาชน: 1103702071811"` → `High`; 301 filler chars between → `Low`.
  - `card_visa_test_number_found` (`"4111 1111 1111 1111"` → 1; `"4111-1111-1111-1112"` → 0), `card_unknown_iin_rejected` (Luhn-valid 16 digits starting `9` → 0).
  - `keyword_case_insensitive_english_and_thai`: `["CONFIDENTIAL", "ลับมาก"]` on `"confidential ... ลับมาก"` → 2.
  - `verdict_dedups_masks_and_never_serializes_values`: same ID ×3 + 5 distinct → count 6, ≤ 3 samples, masked `x-xxxx-xxxxx-81-1`, card `xxxx-xxxx-xxxx-1111`; `serde_json::to_string(&verdict)` lacks `"1103702071811"`; hmac is 64 lowercase hex, stable per key, different across keys.
- [x] **Step 2: Run** `RUSTINEL_EBPF_STUB=1 cargo test --locked --lib dlp::` → FAIL (not defined).
- [x] **Step 3: Implement.** Thai ID: `check = (11 − (Σ_{i=0..11} d[i]·(13−i)) mod 11) mod 10 == d[12]`, first digit 1–8, accepted shapes: 13 contiguous digits or `d-dddd-ddddd-dd-d` (hyphen or space). Card: 13–19 digits with single space/hyphen separators, Luhn, IIN Visa `4` (13/16/19), Mastercard `51–55`/`2221–2720` (16), Amex `34|37` (15), JCB `3528–3589` (16–19), UnionPay `62` (16–19). Default keyword lists `DEFAULT_ID_KEYWORDS = [บัตรประชาชน, เลขประจำตัวประชาชน, เลขบัตร, national id, citizen id, id card]`, `DEFAULT_CARD_KEYWORDS = [บัตรเครดิต, card number, credit card, card no, pan]`. HMAC-SHA256 over the normalized value.
- [x] **Step 4: Run** Step 2 → PASS; `RUSTINEL_EBPF_STUB=1 cargo test --locked --test module_dependencies` → PASS.
- [x] **Step 5: Commit** `feat(dlp): add Thai ID, card and keyword detectors with masking`

### Task 2: Pattern detectors — custom regex, Thai address, health, Thai phone, email

**Files:**
- Create: `src/dlp/detectors/custom.rs`, `src/dlp/detectors/thai_address.rs`, `src/dlp/detectors/health.rs`, `src/dlp/detectors/thai_phone.rs`, `src/dlp/detectors/email.rs`

**Interfaces:**
- Consumes: Task 1 types and `text.rs` helpers.
- Produces:
  - `pub(crate) struct CustomPattern { name: Arc<str>, regex: regex::Regex, keywords: Vec<String> }`; `CustomPattern::new(name: &str, pattern: &str, keywords: Vec<String>) -> anyhow::Result<Self>` (builder `size_limit(1 << 20)`, pattern ≤ 1024 chars); `fn find(&self, text: &str) -> Vec<Finding>` (`High` when keywords are set and one is within 300 chars, else `Low`; with no keywords every hit is `Low`)
  - `fn find_thai_addresses(text: &str) -> Vec<Finding>`, `fn find_health(text: &str) -> Vec<Finding>`, `fn find_thai_phones(text: &str) -> Vec<Finding>`, `fn find_emails(text: &str) -> Vec<Finding>` — rules exactly as spec §6.3 table.

- [x] **Step 1: Write failing tests:**
  - `custom_employee_id_with_keyword_is_high`: pattern `EMP-\d{6}`, keywords `["รหัสพนักงาน"]`: `"รหัสพนักงาน EMP-004211"` → `High`; `"EMP-004211"` alone → `Low`.
  - `custom_regex_too_large_rejected`: a pattern over 1024 chars → `Err`; `"("` → `Err`.
  - `thai_address_full_is_high`: `"99/1 ต.บางรัก อ.เมือง จ.นนทบุรี 11000"` → `High`; without `ต.` → `Low`; without postal code → 0; postal code `00000` → 0.
  - `health_icd_with_term_is_high`: `"การวินิจฉัย: J45.9"` → `High`; `"J45.9"` alone → `Low`.
  - `health_ignores_formulas_and_lowercase`: `"=SUM(C12:C20)"`, `"$C$12"`, `"j45.9"`, `"an apple and an orange"` → 0 findings; `"HN 1234567"` is a medical term (a nearby ICD-10 becomes `High`), `"hn 1234567"` is not.
  - `thai_phone_formats`: `"081-234-5678"`, `"0812345678"`, `"02 123 4567"` → 3; `"1812345678"` → 0.
  - `email_found_and_masked`: `"somchai@example.co.th"` → 1; `mask` → `"s***@example.co.th"`.
  - `address_and_health_have_no_samples`: `DlpVerdict::from_findings` with one of each → no `thai_address`/`health` samples; counts present.
- [x] **Step 2: Run** `RUSTINEL_EBPF_STUB=1 cargo test --locked --lib dlp::detectors` → FAIL.
- [x] **Step 3: Implement** per spec §6.3. Postal code range `10000–96999`. ICD-10: uppercase only, not preceded by `:`, `$`, ASCII letter or digit, not followed by `:` or a further digit.
- [x] **Step 4: Run** Step 2 → PASS.
- [x] **Step 5: Commit** `feat(dlp): add custom, address, health, phone and email detectors`

### Task 3: Text extraction

**Files:**
- Create: `src/dlp/extract/mod.rs`, `src/dlp/extract/plain.rs`, `src/dlp/extract/ooxml.rs`, `src/dlp/extract/win874.rs`

**Interfaces:**
- Produces:
  - `pub(crate) enum FileKind { Plain, Ooxml }`; `fn kind_for(path: &Path) -> Option<FileKind>` (case-insensitive extension list from Global Constraints); `fn kind_for_str(path: &str) -> Option<FileKind>` (allocation-free twin, used by Task 9 through `extensions()`); `pub(crate) fn extensions() -> &'static [&'static str]`
  - `pub(crate) struct ExtractLimits { max_text_bytes: usize, max_entries: usize, max_ratio: u64, deadline: Instant }`; `ExtractLimits::phase1(deadline: Instant)` = 64 MiB / 500 / 100
  - `pub(crate) enum ExtractError { Truncated, LimitHit(&'static str), Deadline, Malformed }` (`Display` never contains content)
  - `fn extract_text(kind: FileKind, bytes: &[u8], limits: &ExtractLimits) -> Result<String, ExtractError>`

- [x] **Step 1: Write failing tests:** `plain_utf8_and_bom_utf16` (UTF-8, UTF-8 BOM, UTF-16LE/BE BOM → same text); `plain_windows_874_decoded` (`[0xE0,0xC5,0xA2]` → `"เลข"`; invalid UTF-8 without BOM falls back); `ooxml_docx_text`; `ooxml_split_runs_joined` (`<w:p><w:r><w:t>1-1037-</w:t></w:r><w:r><w:t>02071-81-1</w:t></w:r></w:p>` → contains `"1-1037-02071-81-1"`, paragraphs end with `\n`); `ooxml_xlsx_shared_strings_and_numeric_cells` (`<v>1103702071811</v>` present); `ooxml_truncated_zip_is_error_not_panic` (first half of a valid xlsx → `Err(Truncated | Malformed)`); `ooxml_zip_bomb_stops` (ratio > 100:1 → `LimitHit`; 501 entries → `LimitHit`); `deadline_in_past_returns_deadline`; `kind_for_str_matches_kind_for`.
- [x] **Step 2: Run** `RUSTINEL_EBPF_STUB=1 cargo test --locked --lib dlp::extract` → FAIL.
- [x] **Step 3: Implement.** Windows-874: `0x00–0x7F` ASCII; `0xA1–0xFB` → `U+0E01 + (b − 0xA1)` except unassigned `0xDB–0xDE`; `0x80 → €`, `0x85 → …`, `0x91–0x97 → ‘ ’ “ ” • – —`; other bytes → `U+FFFD`. OOXML: read only `word/document.xml`, `xl/sharedStrings.xml`, `xl/worksheets/*.xml`, `ppt/slides/*.xml`; strip tags with a state machine, decode the five XML entities and numeric references; join text within `<w:p>`/`<a:p>`/`<c>`/`<si>` without separators and end each with `\n`; check ratio from entry headers before and while decompressing.
- [x] **Step 4: Run** Step 2 → PASS.
- [x] **Step 5: Commit** `feat(dlp): extract text from plain, Windows-874 and OOXML files`

### Task 4: Configuration, policies and host key

**Files:**
- Create: `src/dlp/config.rs`, `src/dlp/policy.rs`, `src/dlp/key.rs`

**Interfaces:**
- Consumes: Tasks 1–2 (`DetectorKind`, `Confidence`, `CustomPattern`).
- Produces:
  - `pub(crate) struct DlpSettings { enabled: bool, policies_path: PathBuf, max_file_size_bytes: u64, hmac_key_path: PathBuf, uploaders: Vec<String> /* lower-cased image file names */ }`; defaults per spec §6.5 (the 12 uploader names, no sync clients)
  - `fn locate(config_path: Option<&Path>) -> Option<PathBuf>`; `fn load_settings(dlp_toml: &Path) -> anyhow::Result<DlpSettings>` (relative paths against the `dlp.toml` directory; unknown keys rejected via `#[serde(deny_unknown_fields)]`; parsed with `config::File::from(path).format(config::FileFormat::Toml)`)
  - `pub(crate) enum Trigger { Written, OpenedByUploader }`, `pub(crate) enum Mode { Alert, Audit }`, `pub(crate) enum Destination { Removable, Fixed, Any }`
  - `pub(crate) struct Threshold { min_count: usize, confidence: Confidence }`
  - `pub(crate) struct Policy { id, title, severity: AlertSeverity, mode: Mode, triggers: Vec<Trigger>, rules: Vec<PolicyRule>, destination: Vec<Destination>, include_paths: Vec<String>, exclude_paths: Vec<String>, exclude_processes: Vec<String> }` with `pub(crate) struct PolicyRule { kind_label: String, threshold: Threshold, keyword_list: Option<Vec<String>> }` — one rule per `detect` entry (`thai_id`, `credit_card`, `keywords`, each `custom` item, `thai_address`, `health`, `thai_phone`, `email`)
  - `pub(crate) struct PolicySet { policies: Vec<Policy>, customs: Vec<CustomPattern>, keyword_lists: Vec<String>, generation: u64 }`; `fn load_policies(dir: &Path) -> anyhow::Result<PolicySet>` (all `*.yml`/`*.yaml` sorted by name; duplicate ids, invalid YAML or invalid regex fail the whole load; `custom` requires `min_count`)
  - `fn load_or_create_key(path: &Path) -> anyhow::Result<[u8; 32]>`

- [x] **Step 1: Write failing tests** (with `tempfile`): `settings_defaults_and_relative_paths` (uploaders contain `chrome.exe` and `line.exe`, not `onedrive.exe`); `settings_unknown_key_rejected`; `locate_none_without_config_path_or_file`; `policy_spec_example_parses` (the YAML in spec §6.6 → `mode Alert`, triggers `[Written, OpenedByUploader]`, rules `health`/`thai_id`/`hn`); `policy_defaults` (`detect: { thai_id: {} }` → `min_count 1, High`, triggers `[Written]`, destination `[Any]`, mode `Alert`; `thai_address: {}` → `20, High`; `health: {}` → `5, High`; `email: {}` → `20`); `policy_custom_requires_min_count`; `policy_set_rejects_duplicates_invalid_yaml_and_bad_regex`; `key_created_once_and_stable` (Unix mode `0o600`).
- [x] **Step 2: Run** `RUSTINEL_EBPF_STUB=1 cargo test --locked --lib dlp::` → new tests FAIL.
- [x] **Step 3: Implement.** Path prefixes normalized with the YARA variant of `PathAllowlistPolicy` (`src/utils/path_allowlist.rs:12-15`). Key from the OS CSPRNG (`/dev/urandom`; Windows `BCryptGenRandom`, `Win32_Security_Cryptography` already enabled), written with `create_new`; Unix `0o600`; Windows relies on the `C:\ProgramData\Rustinel` ACL (documented in Task 11).
- [x] **Step 4: Run** Step 2 → PASS.
- [x] **Step 5: Commit** `feat(dlp): load dlp.toml, policies and per-host HMAC key`

### Task 5: DlpDetector — classify and evaluate

**Files:**
- Create: `src/dlp/detector.rs`, `src/dlp/destination.rs`, `src/dlp/cache.rs`, `src/dlp/counters.rs`

**Interfaces:**
- Consumes: Tasks 1–4.
- Produces:
  - `pub(crate) struct DlpDetector` (immutable: settings, policy set, key, `VerdictCache`, `DlpCounters`)
  - `DlpDetector::load(dlp_toml: &Path) -> anyhow::Result<Option<Arc<DlpDetector>>>` (`Ok(None)` when `enabled = false`)
  - `fn wants(&self, trigger: Trigger, path: &str, image: Option<&str>) -> bool` — some policy with that trigger passes path/process filters
  - `fn has_trigger(&self, trigger: Trigger) -> bool`; `fn qualifies(&self, path: &Path, size: u64) -> bool`; `fn max_read_bytes(&self) -> u64`; `fn settings(&self) -> &DlpSettings`; `fn counters(&self) -> &DlpCounters`
  - `fn classify(&self, identity: Option<&FileIdentity>, path: &Path, bytes: &[u8], deadline: Instant) -> Result<Arc<DlpVerdict>, ExtractError>` — runs every detector the policy set references; cache hit by `(identity, generation)`; deadline `min(deadline, now + 2 s)`
  - `fn evaluate(&self, verdict: &DlpVerdict, trigger: Trigger, path: &str, image: Option<&str>, destination: Destination) -> Vec<PolicyHit>`; `pub(crate) struct PolicyHit { policy_id: String, title: String, severity: AlertSeverity /* Informational when mode Audit */, audit: bool, trigger: Trigger, destination: Destination, matched: Vec<(String, Confidence, usize)> }`
  - `fn destination_of(path: &Path) -> Destination` (Windows `GetDriveTypeW`: 2 → `Removable`, 3/6 → `Fixed`, else `Any`; non-Windows `Any`)
  - `VerdictCache`: `Mutex<HashMap<(FileIdentity, u64), Arc<DlpVerdict>>>`, capacity 4096, cleared wholesale when full
  - `pub(crate) struct DlpCounters` (atomics: `scanned, matched, skipped_type, skipped_size, extract_failed, limit_hit, timeout, uploader_open_seen, uploader_open_dropped`) with `fn snapshot(&self) -> DlpCountersSnapshot` (Copy, PartialEq)

- [x] **Step 1: Write failing tests:**
  - `default_policies_ignore_noise_corpus`: default-threshold policies for every kind; inputs: 10 000 lines `"<ms timestamp>,ok"` from `1734249600000`; a letter with one company address; xlsx text with `=SUM(C12:C20)`, `K12`, `M20.5`; 2 000 words of English prose with "an"; a hospital memo with `ผู้ป่วย`, `การวินิจฉัย` and no ICD-10 → no `PolicyHit` for any.
  - `ten_low_confidence_ids_hit_low_threshold_policy` (10 → 1 hit; 9 → 0).
  - `win874_csv_with_keyword_is_high`.
  - `patient_list_hits_health_policy`: 5 lines `"HN 1234567 การวินิจฉัย J45.9"` with distinct ICD codes → hit.
  - `audit_mode_downgrades_severity`: `mode: audit`, `severity: high` → `severity == Informational`, `audit == true`.
  - `trigger_filter_respected`: `trigger: [written]` → no hit for `OpenedByUploader`.
  - `destination_filter_respected` (non-Windows: `removable` → 0, `any` → hit).
  - `excluded_process_not_wanted`.
  - `cache_returns_same_verdict_for_same_identity_and_generation` (`Arc::ptr_eq`).
  - `classify_never_logs_raw_values`: a `TRACE` test subscriber captures nothing containing the ID, the card, the email or `HN 1234567`.
- [x] **Step 2: Run** `RUSTINEL_EBPF_STUB=1 cargo test --locked --lib dlp::detector` → FAIL.
- [x] **Step 3: Implement.** A policy hits when its triggers contain the trigger, its destination contains `Any` or the given destination, filters pass, and any rule's `count_at_least(kind_label, threshold.confidence) >= threshold.min_count` (OR across rules).
- [x] **Step 4: Run** Step 2 → PASS.
- [x] **Step 5: Commit** `feat(dlp): classify files and evaluate policies`

### Task 6: DLP alerts in the shared alert model

**Files:**
- Create: `src/dlp/alert.rs`, `tests/dlp_alert_output.rs`
- Modify (append-only, `// softnix-dlp`): `src/models/alert.rs:88-92` (`Dlp` variant); `src/models/match_details.rs:15-27` (`#[serde(skip_serializing_if = "Option::is_none")] pub dlp: Option<DlpMatchDetails>` + the types below in the same file); `dlp: None,` as the last field of each `MatchDetails { .. }` literal (`src/runtime/yara.rs`, `src/scanner/alert.rs`, `src/engine/alert.rs`, `src/models/ecs/mod.rs`, `tests/yara_disk.rs`, `src/models/match_details.rs`); `src/replay/mod.rs:211` add `| DetectionEngine::Dlp` to the Sigma/Yara arm. Fix any other non-exhaustive match on `DetectionEngine` the compiler reports the same way.

**Interfaces:**
- Consumes: `PolicyHit`, `DlpVerdict`, `Destination`, `Trigger` (Task 5).
- Produces:
  - In `models` (plain strings, so the foundation does not import `dlp`): `pub struct DlpMatchDetails { pub policy_id: String, pub trigger: String, pub destination: String, pub audit: bool, pub matches: Vec<DlpMatchCount>, pub samples: Vec<DlpSample> }`, `pub struct DlpMatchCount { pub kind: String, pub confidence: String, pub count: usize }`, `pub struct DlpSample { pub kind: String, pub masked: String, pub hmac: String }`
  - `pub(crate) fn build_alert(hit: &PolicyHit, verdict: &DlpVerdict, event: NormalizedEvent) -> Alert` — `engine: Dlp`, `rule_id: Some(policy_id)`, `rule_name: title`, `severity: hit.severity`, `match_details: Some(MatchDetails { summary: format!("DLP policy {id} matched {n} item(s)"), dlp: Some(..), sigma: None, correlation: None, yara: None })`. The caller supplies the event (written-file subject in Task 7, uploader open in Task 10).
  - `pub(crate) fn file_open_event(path: &str, pid: u32, image: Option<&str>, platform: Platform) -> NormalizedEvent` — `category: File`, `fields: EventFields::FileEvent(FileEventFields { target_filename: Some(path), process_id: Some(pid), image, every other field None/false })`, provider `"rustinel-dlp"`; timestamp and provenance construction mirror `crate::scanner::build_yara_alert` (`src/scanner/alert.rs:51-100`).

- [x] **Step 1: Write failing test** `dlp_alert_renders_masked_ecs`: build an alert from a hit with one Thai ID and one health count, convert with the same ECS conversion `AlertSink::write_alert` uses → JSON has `edr.rule.engine == "Dlp"` (`format!("{:?}")`, `src/models/ecs/mod.rs:238`), `edr.match.dlp.policy_id`, `edr.match.dlp.trigger == "written"`, `samples[0].masked == "x-xxxx-xxxxx-81-1"`, no `health` sample, and the JSON string does not contain `"1103702071811"`.
- [x] **Step 2: Run** `RUSTINEL_EBPF_STUB=1 cargo test --locked --test dlp_alert_output` → FAIL.
- [x] **Step 3: Implement** per Interfaces.
- [x] **Step 4: Run** Step 2 → PASS; `RUSTINEL_EBPF_STUB=1 cargo test --locked --test ecs_contract --test alert_output --test yara_disk --test replay_fixture` → PASS (`dlp` is skipped when `None`).
- [x] **Step 5: Commit** `feat(dlp): render DLP alerts as edr.match.dlp`

### Task 7: Written-file trigger in the artifact pipeline

**Files:**
- Modify (append-only, `// softnix-dlp`):
  - `src/engine/detectors.rs:13-34` — field `dlp: arc_swap::ArcSwapOption<crate::dlp::DlpDetector>` initialized `ArcSwapOption::empty()` in `new` (signature unchanged); `pub(crate) fn dlp(&self) -> Option<Arc<DlpDetector>>`; `pub(crate) fn swap_dlp(&self, detector: Option<Arc<DlpDetector>>)`.
  - `src/artifact/mod.rs:65-94` — `pub dlp: bool` in `ArtifactNeeds`, included in `is_empty`; `pub dlp: Option<Arc<crate::dlp::DlpVerdict>>` in `Artifact`.
  - `src/artifact/job.rs:24-35` and `snapshot` — `pub(super) dlp: Option<DlpPlan>` with `pub(super) struct DlpPlan { detector: Arc<DlpDetector>, image: Option<String> }`; set when `target.kind == ArtifactKind::WrittenFile`, `detectors.dlp()` is `Some(d)` and `d.wants(Trigger::Written, path, image)` (image from `EventFields::FileEvent(f) => f.image`); then `needs.dlp = true`, `max_read_bytes = max(max_read_bytes, d.max_read_bytes())`.
  - `src/artifact/resolver.rs:756-766` — when `written_file_qualifies` is false: if `plan.dlp` is `Some` and `qualifies(path, size)`, call new `fn resolve_dlp_only(..)` (read ≤ `max_read_bytes`, classify, set `artifact.dlp`, return without `stores.insert` and without YARA/IOC/PE); otherwise unchanged.
  - `src/artifact/resolver.rs:940` — `needs_bytes = missing.imphash || missing.yara || missing.dlp`; after the YARA block (`:1062-1095`), classify when `missing.dlp`; a DLP `ExtractError` is counted, logged at `debug` without content, and does not fail the resolve.
  - `src/artifact/alerts.rs:15-41` — after YARA: for each `PolicyHit` from `evaluate(verdict, Trigger::Written, path, image, destination_of(path))`, `build_alert(hit, verdict, event)` with the event from `job.describe_subject`, then `sink.write_alert(&alert)`. **No `response_engine` call.**
  - `src/artifact/ingress.rs` — `#[cfg(test)] mod dlp_tests; // softnix-dlp` beside the existing tests module declaration.
- Create: `src/artifact/ingress/dlp_tests.rs`, modeled on `written_file_alerts_describe_the_file_and_its_writer` (`src/artifact/ingress/tests.rs:1491`).

**Interfaces:**
- Consumes: `DlpDetector` (Task 5), `build_alert` (Task 6).
- Produces: `DetectorStore::dlp`, `DetectorStore::swap_dlp` (Task 8).

- [x] **Step 1: Write failing tests:** `csv_with_ids_raises_one_dlp_alert_and_no_yara_scan` (YARA rule matching everything; `ids.csv` → exactly one `Dlp` alert; YARA consumer not run); `xlsx_with_ids_gets_both_yara_and_dlp`; `no_dlp_detector_keeps_upstream_behavior` (`swap_dlp(None)` → no read, no alerts); `dlp_alert_never_reaches_response` (response enabled, `min_severity = low`, prevention on, dry run → no decision for the DLP alert); `rewrite_same_identity_alerts_once`.
- [x] **Step 2: Run** `RUSTINEL_EBPF_STUB=1 cargo test --locked --lib artifact::ingress::dlp_tests` → FAIL.
- [x] **Step 3: Implement** per Files.
- [x] **Step 4: Run** Step 2 → PASS; full `RUSTINEL_EBPF_STUB=1 cargo test --locked` → PASS.
- [x] **Step 5: Commit** `feat(dlp): classify written files in the artifact pipeline`

### Task 8: Startup, self-reload and runtime wiring

**Files:**
- Create: `src/dlp/watch.rs`
- Modify: `src/runtime/pipeline.rs` — one statement after `alert_sink` and `state.host` are available (`:248-251`), `// softnix-dlp`

**Interfaces:**
- Consumes: `DlpDetector::load`, `config::locate` (Tasks 4–5), `DetectorStore::swap_dlp` (Task 7).
- Produces:
  - `pub struct DlpStart { pub config_path: Option<PathBuf>, pub swap: Box<dyn Fn(Option<Arc<DlpDetector>>) -> bool + Send>, pub alert_sink: Option<AlertSink>, pub host: Weak<HostState> }`
  - `pub fn start(args: DlpStart)` — loads once synchronously, swaps, then spawns thread `rustinel-dlp-watch` that every 10 s fingerprints `dlp.toml`, the policy directory and each policy file (path, len, mtime) and reloads on change; exits when `swap` returns `false`. Every 5 min logs `DlpCounters` at `info` if changed. After each successful swap it calls `uploader::sync(&detector, &alert_sink, &host)` (a no-op stub until Task 10).
  - Pipeline statement:

    ```rust
    let weak = Arc::downgrade(&detectors);
    crate::dlp::start(crate::dlp::DlpStart {
        config_path: resolved_config_path.clone(),
        swap: Box::new(move |d| weak.upgrade().map(|s| s.swap_dlp(d)).is_some()),
        alert_sink: alert_sink.clone(),
        host: Arc::downgrade(&state.host),
    }); // softnix-dlp
    ```

- [x] **Step 1: Write failing tests** (test-only `start_with_interval(args, Duration)`, 50 ms): `absent_dlp_toml_swaps_none_and_stops_when_store_dropped`; `policy_change_is_picked_up` (A → B within 1 s); `invalid_policy_keeps_previous` (malformed YAML → no swap, `warn` logged, last detector still A); `disable_via_enabled_false_swaps_none`.
- [x] **Step 2: Run** `RUSTINEL_EBPF_STUB=1 cargo test --locked --lib dlp::watch` → FAIL.
- [x] **Step 3: Implement** per Interfaces; `info` on enable/disable/reload (policy count, generation), `warn` on failure (anyhow text, never content).
- [x] **Step 4: Run** Step 2 → PASS; full suite → PASS.
- [x] **Step 5: Commit** `feat(dlp): load DLP at startup and reload by polling`

### Task 9: `dlp_hook` and the ETW call site

**Files:**
- Create: `src/dlp_hook.rs`, `benches/dlp_hook.rs`
- Modify: `src/lib.rs` (`pub mod dlp_hook; // softnix-dlp`); `tests/module_dependencies.rs:16` (`"dlp_hook"` in the `vocab` layer); `Cargo.toml` (one `[[bench]] name = "dlp_hook"`, `harness = false`); `src/sensor/windows/etw/decode.rs:625-628` — first line of the `None =>` arm: `crate::dlp_hook::file_opened(record.process_id(), named_path.as_deref()); // softnix-dlp`

**Interfaces:**
- Produces (`dlp_hook` imports nothing from the crate; `std` + `arc_swap` only):
  - `pub struct OpenFilter { pub extensions: Vec<String> /* lower-case, no dot */, pub ignored_fragments: Vec<String> /* lower-case NT-path fragments, e.g. "\\appdata\\local\\google\\chrome\\user data\\", "\\appdata\\local\\microsoft\\edge\\user data\\", "\\windows\\", "\\program files" */ }`
  - `pub struct OpenedFile { pub pid: u32, pub nt_path: String }`
  - `pub fn register(pids: Arc<ArcSwap<HashSet<u32>>>, filter: OpenFilter, tx: std::sync::mpsc::SyncSender<OpenedFile>, dropped: Arc<AtomicU64>)`; `pub fn unregister()`
  - `pub fn file_opened(pid: u32, nt_path: Option<&str>)` — order: one atomic load of the registration (none → return); pid not in set → return; path `None` → return; extension (ASCII case-insensitive on the `&str` tail) not in `extensions` → return; any `ignored_fragments` entry found case-insensitively → return; `try_send(OpenedFile { pid, nt_path: path.to_owned() })`; on `Full` increment `dropped`. No allocation before `try_send`.

- [x] **Step 1: Write failing tests** (in `dlp_hook.rs`, every OS): `unregistered_returns_without_sending`; `non_uploader_pid_ignored`; `uploader_sensitive_extension_sent` (`\Device\HarddiskVolume3\Users\a\Documents\patients.xlsx`); `browser_cache_and_profile_ignored` (`...\AppData\Local\Google\Chrome\User Data\Default\Cache\f_000123`, `...\User Data\Default\History`); `full_channel_counts_drop` (channel size 1, two sends → 1 dropped). Bench `benches/dlp_hook.rs`: `unregistered`, `non_uploader_pid`, `uploader_cache_path`.
- [x] **Step 2: Run** `RUSTINEL_EBPF_STUB=1 cargo test --locked --lib dlp_hook` → FAIL.
- [x] **Step 3: Implement** per Interfaces; add the `decode.rs` line (Windows-only file: compile-check with `cargo check --target x86_64-pc-windows-msvc` if installed, else rely on Windows CI).
- [x] **Step 4: Run** Step 2 → PASS; `cargo bench --bench dlp_hook -- --quick` → all three cases < 50 ns; `RUSTINEL_EBPF_STUB=1 cargo test --locked --test module_dependencies` → PASS.
- [x] **Step 5: Commit** `feat(dlp): add allocation-free file-open hook for uploader apps`

### Task 10: Uploader worker (Windows)

**Files:**
- Create: `src/dlp/uploader.rs`

**Interfaces:**
- Consumes: `dlp_hook::{register, unregister, OpenFilter, OpenedFile}` (Task 9); `DlpDetector` (Task 5); `build_alert`, `file_open_event` (Task 6); `DlpStart` fields (Task 8); `crate::utils::convert_nt_to_dos` (`src/utils/path.rs:94`); `crate::utils::file_identity::from_file`; `HostState::enrich_process_context` (`src/state/host.rs:421`).
- Produces:
  - `pub(crate) fn sync(detector: &Option<Arc<DlpDetector>>, sink: &Option<AlertSink>, host: &Weak<HostState>)` — when the detector `has_trigger(OpenedByUploader)` and `cfg!(windows)`: start the worker once (thread `rustinel-dlp-uploader`, channel 1024) and `register(..)` with `extract::extensions()` and the default ignored fragments; otherwise `unregister()`. No-op on other OSes.
  - `trait ProcessView { fn uploader_pids(&self, uploaders: &[String]) -> HashSet<u32>; fn image_of(&self, pid: u32) -> Option<String>; }` — Windows impl uses `CreateToolhelp32Snapshot`/`Process32FirstW`/`Process32NextW` and `QueryFullProcessImageNameW` directly (not `platform::windows`, which is an upward edge); tests use a fake.
  - Worker: refresh the pid set every 2 s; per `OpenedFile`: `convert_nt_to_dos`; `destination_of` must be `Removable` or `Fixed`, else count and skip; `qualifies`; open with share read/write/delete, read ≤ `max_read_bytes`, identity from the handle; `classify`; `image_of(pid)` must still be an uploader; `evaluate(verdict, Trigger::OpenedByUploader, path, Some(&image), destination)`; per hit, `OpenDedup` on `(identity, image, policy_id)` for 10 min (bounded, 4096); `file_open_event`, then `host.upgrade()` → `enrich_process_context(&mut event, None)`, `build_alert`, `sink.write_alert`. Never call the response engine.
  - Pure helpers: `fn is_uploader(image_file_name: &str, uploaders: &[String]) -> bool`; `struct OpenDedup { fn should_alert(&mut self, key: (FileIdentity, String, String), now: Instant) -> bool }`; `fn handle_open(..)` taking `&dyn ProcessView` and a DOS path so tests can drive it.

- [x] **Step 1: Write failing tests** (every OS): `is_uploader_case_insensitive` (`"CHROME.EXE"` → true; `onedrive.exe` → false with defaults); `dedup_suppresses_repeat_within_10_minutes_and_allows_after`; `handle_open_alerts_once_for_sensitive_xlsx` (temp xlsx, fake view says pid 42 is `chrome.exe` → one alert, `trigger == "opened_by_uploader"`, `engine == Dlp`, no raw ID; second call → no alert); `handle_open_skips_pid_no_longer_uploader`; `handle_open_skips_non_local_destination`; `sync_without_uploader_policy_unregisters_hook`.
- [x] **Step 2: Run** `RUSTINEL_EBPF_STUB=1 cargo test --locked --lib dlp::uploader` → FAIL.
- [x] **Step 3: Implement** per Interfaces; Windows syscalls behind `#[cfg(windows)]`.
- [x] **Step 4: Run** Step 2 → PASS; full suite → PASS.
- [x] **Step 5: Commit** `feat(dlp): classify files opened by uploader apps on Windows`

### Task 11: Examples, USB rule and operator docs

**Files:**
- Create: `softnix/examples/dlp.toml`; `softnix/examples/rules/dlp/thai-id-to-usb.yml`, `card-numbers.yml`, `confidential-keywords.yml`, `patients-to-uploader.yml` (spec §6.6 example), `employee-ids.yml` (custom `EMP-\d{6}`, `mode: audit`), `customer-addresses.yml` (`thai_address`, `mode: audit`); `softnix/examples/rules/sigma/softnix_windows_usb_storage_connected.yml` (Security 6416, `DeviceId|startswith: 'USBSTOR\'`); `softnix/docs/dlp.md`; `softnix/scripts/deploy-dlp-intune.ps1`
- Test: `tests/dlp_examples.rs`

- [x] **Step 1: Write failing test** `examples_load`: settings + policies under `softnix/examples` load (6 policies); the Sigma example parses with `rsigma_parser` with `logsource.product == windows`, `service == security`.
- [x] **Step 2: Run** `RUSTINEL_EBPF_STUB=1 cargo test --locked --test dlp_examples` → FAIL.
- [x] **Step 3: Write the files.** `softnix/docs/dlp.md` covers: enabling (copy `dlp.toml` + `rules\dlp\` to `C:\ProgramData\Rustinel\`); GPO/Intune deployment (the script copies files only, never `dlp.key`); "Audit PNP Activity" for 6416; the `opened_by_uploader` trigger, its default list, why sync clients are excluded, and that an open is not proof of an upload; audit mode and threshold tuning; alert fields under `edr.match.dlp`; per-host hashes; Windows-only `destination`/uploader; the non-goals in spec §2.
- [x] **Step 4: Run** Step 2 → PASS.
- [x] **Step 5: Commit** `docs(dlp): add example policies, USB rule and deployment guide`

### Task 12: Branch verification

- [x] **Step 1:** `cargo fmt --all -- --check` → no output.
- [x] **Step 2:** `RUSTINEL_EBPF_STUB=1 cargo clippy --locked --all-targets -- -D clippy::all` → clean (Windows CI covers `cfg(windows)` code).
- [x] **Step 3:** `RUSTINEL_EBPF_STUB=1 cargo test --locked` → all pass.
- [x] **Step 4:** Upstream-diff audit: `git diff upstream/main --stat -- . ':!src/dlp' ':!src/dlp_hook.rs' ':!softnix' ':!tests/dlp_*' ':!tests/fixtures/dlp' ':!src/artifact/ingress/dlp_tests.rs' ':!benches/dlp_hook.rs'` lists only files in the Global Constraints list; each has ≥ 1 `softnix-dlp` marker (`git diff upstream/main -- <file> | grep -c softnix-dlp`).
- [x] **Step 5:** Merge rehearsal: `git fetch upstream && git merge --no-commit --no-ff upstream/main` → no conflicts; `git merge --abort`.
- [ ] **Step 6: Windows lab VM acceptance (human; record results in the PR description):** first confirm the spec §6.11 assumptions: with the branch build and `debug` logging of hook sends, attach a file in Chrome, Edge, LINE desktop and Outlook and check that each open arrives with a full path from a process named in `uploaders`. Then the four checks in spec §6.10: USB copy alert ≤ 5 s with `destination = removable`; one `opened_by_uploader` alert ≤ 5 s per app and no repeat within 10 min; 30 min of normal browsing → no DLP alert and no noticeable slowdown; no raw values anywhere under `C:\ProgramData\Rustinel\logs`.
  - Also check, from the final review:
    - `uploader_memo_hit` is above 0 on repeated opens of an unchanged file.
    - Attachments through new Outlook (`olk.exe`) and new Teams: note which process opens the file (a WebView2 host?).
    - 30 minutes of browsing while watching LevelDB `*.log` opens by browsers, plus any false-positive alerts.
    - `user.*` is present on uploader alerts.
    - The header pid matches the payload ProcessId on file-create events.
    - A USB SSD and a USB HDD: what `GetDriveTypeW` reports for each.
    - An `x:`-prefixed xlsx produced by the Open XML SDK is classified.
    - An NTFS write held open while content changes, then an uploader open, to check the USN close semantics.
    - Re-measure the `dlp_hook` bench on Windows.
