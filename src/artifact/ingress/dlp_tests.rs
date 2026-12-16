//! softnix-dlp: the written-file DLP trigger in the artifact pipeline.

use std::fs::File;
use std::io::Write as _;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::alerts::AlertSink;
use crate::artifact::test_support::*;
use crate::artifact::*;
use crate::config::AppConfig;
use crate::dlp::config::load_settings;
use crate::dlp::detector::DlpDetector;
use crate::dlp::policy::load_policies;
use crate::engine::Engine;
use crate::sensor::{CanonicalEventHandler, Platform, SensorEventRouter};

const POLICY: &str = "id: pii\ntitle: Thai IDs\nseverity: high\ndetect:\n  thai_id: {}\n";

fn dlp_detector(root: &Path) -> Arc<DlpDetector> {
    let rules = root.join("dlp-rules");
    std::fs::create_dir(&rules).unwrap();
    std::fs::write(rules.join("pii.yml"), POLICY).unwrap();
    let toml = root.join("dlp.toml");
    std::fs::write(&toml, "policies_path = \"dlp-rules\"\n").unwrap();
    let settings = load_settings(&toml).unwrap();
    let set = load_policies(&settings.policies_path).unwrap();
    Arc::new(DlpDetector::new(settings, set, [0x5Au8; 32]))
}

/// A synthetic, checksum-valid Thai ID.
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

fn ids_csv() -> String {
    (0..3)
        .map(|i| format!("บัตรประชาชน,{}\n", valid_id(10 + i)))
        .collect()
}

fn ids_xlsx() -> Vec<u8> {
    use zip::write::SimpleFileOptions;
    let shared = "<sst><si><t>บัตรประชาชน</t></si></sst>";
    let rows: String = (0..3)
        .map(|i| {
            format!(
                "<row><c r=\"A{i}\" t=\"s\"><v>0</v></c><c r=\"B{i}\"><v>{}</v></c></row>",
                valid_id(10 + i)
            )
        })
        .collect();
    let sheet = format!("<worksheet><sheetData>{rows}</sheetData></worksheet>");
    let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (name, data) in [
        ("[Content_Types].xml", "<Types/>".to_string()),
        ("xl/sharedStrings.xml", shared.to_string()),
        ("xl/worksheets/sheet1.xml", sheet),
    ] {
        w.start_file(name, SimpleFileOptions::default()).unwrap();
        w.write_all(data.as_bytes()).unwrap();
    }
    w.finish().unwrap().into_inner()
}

/// YARA and IOC consumers, with a YARA rule that matches every file, plus
/// the DLP detector.
fn dlp_runtime(root: &Path, dlp: Option<Arc<DlpDetector>>) -> ArtifactRuntime {
    let mut runtime = runtime_with_consumers(root, b"evil!!");
    std::fs::write(
        root.join("yara/marker.yar"),
        "rule MatchesEverything { condition: true }",
    )
    .unwrap();
    let detectors = runtime.detectors.clone().unwrap();
    detectors.swap_yara(Arc::new(
        crate::scanner::Scanner::new(root.join("yara")).unwrap(),
    ));
    detectors.swap_dlp(dlp);
    runtime.written_files = Some(select_all());
    runtime
}

fn written(path: &Path) -> crate::models::CanonicalEvent {
    file_event(path, FILE_CREATE_OPCODE, Some(object_identity(path)))
}

fn engines(alerts: &[serde_json::Value]) -> Vec<String> {
    alerts
        .iter()
        .map(|alert| alert["edr.rule.engine"].as_str().unwrap().to_string())
        .collect()
}

/// Runs `events` through a harness and returns the alerts and snapshot.
fn run(
    root: &Path,
    mut runtime: ArtifactRuntime,
    opener: ArtifactOpener,
    events: impl FnOnce(&Harness),
) -> (Vec<serde_json::Value>, ArtifactResolverSnapshot) {
    let alerts_path = root.join("alerts.ndjson");
    let (writer, guard) = tracing_appender::non_blocking(File::create(&alerts_path).unwrap());
    runtime.alert_sink = Some(AlertSink::new(writer));
    let harness = Harness::start(
        Arc::new(SensorEventRouter::new()),
        runtime,
        opener,
        ARTIFACT_QUEUE_CAPACITY,
    );
    events(&harness);
    let state = harness.finish();
    drop(guard);
    (read_alerts(&alerts_path), state.snapshot())
}

#[test]
fn csv_with_ids_raises_one_dlp_alert_and_no_yara_scan() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("ids.csv");
    std::fs::write(&path, ids_csv()).unwrap();
    let runtime = dlp_runtime(temp.path(), Some(dlp_detector(temp.path())));

    let (alerts, snapshot) = run(temp.path(), runtime, Arc::new(open_artifact), |h| {
        h.ingress.handle_event(&written(&path));
    });

    assert_eq!(engines(&alerts), vec!["Dlp"], "{alerts:?}");
    let alert = &alerts[0];
    assert_eq!(alert["file.path"], path.to_string_lossy().as_ref());
    assert_eq!(alert["process.executable"], WRITER_IMAGE);
    assert_eq!(alert["process.pid"], 43);
    assert_eq!(alert["edr.match"]["dlp"]["policy_id"], "pii");
    assert_eq!(alert["edr.match"]["dlp"]["trigger"], "written");
    let raw = serde_json::to_string(&alerts).unwrap();
    assert!(!raw.contains(&valid_id(10)), "raw ID leaked: {raw}");
    // The DLP-only path stores nothing and runs no YARA, IOC or PE consumer.
    assert_eq!(snapshot.resolved, 1);
    assert_eq!(snapshot.hash_entries, 0);
    assert_eq!(snapshot.yara_entries, 0);
}

#[test]
fn xlsx_with_ids_gets_both_yara_and_dlp() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("ids.xlsx");
    std::fs::write(&path, ids_xlsx()).unwrap();
    let runtime = dlp_runtime(temp.path(), Some(dlp_detector(temp.path())));

    let (alerts, snapshot) = run(temp.path(), runtime, Arc::new(open_artifact), |h| {
        h.ingress.handle_event(&written(&path));
    });

    let mut engines = engines(&alerts);
    engines.sort();
    assert_eq!(engines, vec!["Dlp", "Yara"], "{alerts:?}");
    for alert in &alerts {
        assert_eq!(alert["file.path"], path.to_string_lossy().as_ref());
        assert_eq!(alert["process.executable"], WRITER_IMAGE);
    }
    assert_eq!(snapshot.resolved, 1);
    assert_eq!(snapshot.yara_entries, 1);
}

#[test]
fn no_dlp_detector_keeps_upstream_behavior() {
    // No consumer at all: the written file is never queued nor opened.
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("ids.csv");
    std::fs::write(&path, ids_csv()).unwrap();
    let detectors = crate::engine::DetectorStore::new(
        Arc::new(Engine::new_for_platform(Platform::Linux)),
        Arc::new(crate::scanner::Scanner::empty()),
        Arc::new(crate::ioc::IocEngine::disabled()),
    );
    detectors.swap_dlp(None);
    let runtime = ArtifactRuntime {
        detectors: Some(detectors),
        written_files: Some(select_all()),
        ..ArtifactRuntime::capture(Platform::Linux)
    };
    let opens = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&opens);
    let opener: ArtifactOpener = Arc::new(move |path| {
        counted.fetch_add(1, Ordering::Relaxed);
        open_artifact(path)
    });
    let (alerts, snapshot) = run(temp.path(), runtime, opener, |h| {
        h.ingress.handle_event(&written(&path));
    });
    assert!(alerts.is_empty(), "{alerts:?}");
    assert_eq!(opens.load(Ordering::Relaxed), 0);
    assert_eq!(snapshot.queued, 0);

    // YARA and IOC loaded, DLP absent: the CSV fails the upstream gate and
    // nothing is scanned, stored or alerted, exactly as before.
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("ids.csv");
    std::fs::write(&path, ids_csv()).unwrap();
    let runtime = dlp_runtime(temp.path(), None);
    let (alerts, snapshot) = run(temp.path(), runtime, Arc::new(open_artifact), |h| {
        h.ingress.handle_event(&written(&path));
    });
    assert!(alerts.is_empty(), "{alerts:?}");
    assert_eq!(snapshot.resolved, 1);
    assert_eq!(snapshot.hash_entries, 0);
    assert_eq!(snapshot.yara_entries, 0);
}

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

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
fn dlp_alert_never_reaches_response() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("ids.xlsx");
    std::fs::write(&path, ids_xlsx()).unwrap();
    let mut runtime = dlp_runtime(temp.path(), Some(dlp_detector(temp.path())));

    let tokio = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut response = AppConfig::default().response;
    response.enabled = true;
    response.prevention_enabled = false; // dry run: decide, never terminate
    response.allowlist_images.clear();
    response.allowlist_paths.clear();
    response.min_severity = "low".into();
    let (engine, worker) = {
        let _entered = tokio.enter();
        crate::response::ResponseEngine::new(Arc::new(arc_swap::ArcSwap::from_pointee(response)))
    };
    runtime.response_engine = Some(engine);

    let (alerts, _) = run(temp.path(), runtime, Arc::new(open_artifact), |h| {
        h.ingress.handle_event(&written(&path));
    });
    let mut seen = engines(&alerts);
    seen.sort();
    assert_eq!(seen, vec!["Dlp", "Yara"], "{alerts:?}");

    // Every engine handle is gone with the harness, so the worker drains the
    // queued decisions and exits.
    let log = Capture::default();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(log.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, || tokio.block_on(worker).unwrap());
    let log = String::from_utf8_lossy(&log.0.lock().unwrap()).to_string();
    assert!(
        log.contains("would terminate") && log.contains("engine=Yara"),
        "the YARA alert is the control that reaches response: {log}"
    );
    assert!(!log.contains("Dlp"), "a DLP alert reached response: {log}");
}

#[test]
fn coalesced_writes_alert_once() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("ids.csv");
    std::fs::write(&path, ids_csv()).unwrap();
    let runtime = dlp_runtime(temp.path(), Some(dlp_detector(temp.path())));

    let (alerts, snapshot) = run(temp.path(), runtime, Arc::new(open_artifact), |h| {
        h.ingress.handle_event(&written(&path));
        // Rewritten in place: same object, same content.
        std::fs::write(&path, ids_csv()).unwrap();
        h.ingress.handle_event(&written(&path));
    });

    assert_eq!(engines(&alerts), vec!["Dlp"], "{alerts:?}");
    assert_eq!(snapshot.written_file_coalesced, 1);
    assert_eq!(snapshot.resolved, 1);
}

/// Resolves one written CSV directly, with `prepare` adjusting the plan.
fn resolve_csv(
    dlp: &Arc<DlpDetector>,
    prepare: impl FnOnce(&mut crate::artifact::job::ResolvePlan),
    open_delay: std::time::Duration,
) -> Artifact {
    use crate::artifact::job::ResolvePlan;
    use crate::artifact::resolver::ArtifactResolver;
    use crate::artifact::snapshot::ResolverState;
    use crate::artifact::target::ArtifactTarget;

    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("ids.csv");
    std::fs::write(&path, ids_csv()).unwrap();
    let runtime = dlp_runtime(temp.path(), Some(Arc::clone(dlp)));
    let event = written(&path);
    let target = ArtifactTarget::from_event(&event, Some(&select_all())).unwrap();
    let mut plan = ResolvePlan::snapshot(&runtime, &event, &target);
    assert!(plan.needs.dlp);
    prepare(&mut plan);
    let resolver = ArtifactResolver::new(
        Arc::new(crate::state::HostState::default()),
        runtime,
        Arc::new(ResolverState::new()),
    );
    resolver
        .resolve_with_opener(&target, &plan, |path| {
            std::thread::sleep(open_delay);
            open_artifact(path)
        })
        .unwrap_or_default()
}

#[test]
fn busy_dlp_skips_the_written_file_and_counts_it() {
    let temp = tempfile::tempdir().unwrap();
    let dlp = dlp_detector(temp.path());
    let held = dlp.begin(std::time::Instant::now() + Duration::from_secs(10));
    assert!(held.is_some());

    let artifact = resolve_csv(&dlp, |_| {}, Duration::ZERO);

    assert!(artifact.dlp.is_none());
    let counters = dlp.counters().snapshot();
    assert_eq!(counters.skipped_busy, 1);
    assert_eq!(counters.scanned, 0);
    drop(held);
    assert!(resolve_csv(&dlp, |_| {}, Duration::ZERO).dlp.is_some());
}

#[test]
fn expired_resolve_does_no_dlp_work() {
    let temp = tempfile::tempdir().unwrap();
    let dlp = dlp_detector(temp.path());

    // The deadline passes while the file is being opened, after the
    // resolver's own pre-open check, so only the DLP gate can stop the work.
    let artifact = resolve_csv(
        &dlp,
        |plan| plan.deadline = Duration::from_millis(20),
        Duration::from_millis(60),
    );

    assert!(artifact.dlp.is_none());
    let counters = dlp.counters().snapshot();
    assert_eq!(counters.scanned, 0);
    assert_eq!(counters.timeout, 1);
}
