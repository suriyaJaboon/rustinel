//! Loads `dlp.toml` at startup and reloads it by polling.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime};

use tracing::{info, warn};

use crate::alerts::AlertSink;
use crate::dlp::config::{load_settings, locate};
use crate::dlp::counters::DlpCountersSnapshot;
use crate::dlp::detector::DlpDetector;
use crate::dlp::uploader;
use crate::state::HostState;
use crate::utils::trust::{verify_rule_input, RuleTrust};

const POLL_INTERVAL: Duration = Duration::from_secs(10);
const COUNTER_LOG_INTERVAL: Duration = Duration::from_secs(300);

pub(crate) struct DlpStart {
    pub(crate) config_path: Option<PathBuf>,
    /// Installs the detector; returns `false` once the store is gone.
    pub(crate) swap: Box<dyn Fn(Option<Arc<DlpDetector>>) -> bool + Send>,
    pub(crate) alert_sink: Option<AlertSink>,
    pub(crate) host: Weak<HostState>,
    pub(crate) rule_trust: Option<RuleTrust>,
}

type Fingerprint = Vec<(PathBuf, u64, Option<SystemTime>)>;

pub(crate) fn start(args: DlpStart) {
    drop(start_with_interval(args, POLL_INTERVAL));
}

pub(crate) fn start_with_interval(args: DlpStart, interval: Duration) -> Option<JoinHandle<()>> {
    let mut watcher = Watcher::new(args);
    watcher.reload();
    #[cfg(test)]
    let dispatch = tracing::dispatcher::get_default(Clone::clone);
    std::thread::Builder::new()
        .name("rustinel-dlp-watch".into())
        .spawn(move || {
            #[cfg(test)]
            let _guard = tracing::dispatcher::set_default(&dispatch);
            watcher.run(interval);
        })
        .map_err(|err| warn!("DLP watcher thread not started: {err}"))
        .ok()
}

struct Watcher {
    args: DlpStart,
    current: Option<Arc<DlpDetector>>,
    last: Fingerprint,
    logged: DlpCountersSnapshot,
}

impl Watcher {
    fn new(args: DlpStart) -> Self {
        Self {
            args,
            current: None,
            last: Vec::new(),
            logged: DlpCountersSnapshot::default(),
        }
    }

    fn run(&mut self, interval: Duration) {
        let mut next_counter_log = Instant::now() + COUNTER_LOG_INTERVAL;
        loop {
            std::thread::sleep(interval);
            let fp = fingerprint(self.args.config_path.as_deref());
            let alive = if fp == self.last {
                // Re-storing the current value is a no-op that tells us
                // whether the detector store still exists.
                (self.args.swap)(self.current.clone())
            } else {
                self.reload()
            };
            if !alive {
                return;
            }
            if Instant::now() >= next_counter_log {
                next_counter_log = Instant::now() + COUNTER_LOG_INTERVAL;
                self.log_counters();
            }
        }
    }

    /// Returns `false` when the store is gone.
    fn reload(&mut self) -> bool {
        let fp = fingerprint(self.args.config_path.as_deref());
        let was_enabled = self.current.is_some();
        let loaded = match locate(self.args.config_path.as_deref()) {
            Some(toml) => verify_inputs(&toml, self.args.rule_trust.as_ref())
                .and_then(|()| DlpDetector::load(&toml)),
            None => Ok(None),
        };
        self.last = fp;
        match loaded {
            Ok(detector) => {
                match &detector {
                    Some(d) => info!(
                        policies = d.policy_count(),
                        generation = d.generation(),
                        "DLP policies loaded"
                    ),
                    None if was_enabled => info!("DLP disabled"),
                    None => {}
                }
                if !(self.args.swap)(detector.clone()) {
                    return false;
                }
                self.current = detector;
                uploader::sync(&self.current, &self.args.alert_sink, &self.args.host);
                true
            }
            Err(err) => {
                warn!("DLP reload failed, keeping previous policies: {err:#}");
                true
            }
        }
    }

    fn log_counters(&mut self) {
        let Some(d) = &self.current else { return };
        let snap = d.counters().snapshot();
        if snap != self.logged {
            self.logged = snap;
            info!(?snap, "DLP counters");
        }
    }
}

/// Applies the rule input trust check to `dlp.toml`, the policy directory and
/// the HMAC key directory before anything is read from them.
fn verify_inputs(toml: &Path, trust: Option<&RuleTrust>) -> anyhow::Result<()> {
    verify_rule_input(toml, trust)?;
    let settings = load_settings(toml)?;
    verify_rule_input(&settings.policies_path, trust)?;
    if let Some(dir) = settings.hmac_key_path.parent() {
        verify_rule_input(dir, trust)?;
    }
    Ok(())
}

fn stat(path: &Path, out: &mut Fingerprint) {
    if let Ok(meta) = std::fs::metadata(path) {
        out.push((path.to_path_buf(), meta.len(), meta.modified().ok()));
    }
}

/// (path, len, mtime) of `dlp.toml`, the policy directory and its files.
fn fingerprint(config_path: Option<&Path>) -> Fingerprint {
    let mut fp = Vec::new();
    let Some(toml) = locate(config_path) else {
        return fp;
    };
    stat(&toml, &mut fp);
    let Ok(settings) = load_settings(&toml) else {
        return fp;
    };
    stat(&settings.policies_path, &mut fp);
    if let Ok(entries) = std::fs::read_dir(&settings.policies_path) {
        let mut files: Vec<PathBuf> = entries.filter_map(Result::ok).map(|e| e.path()).collect();
        files.sort();
        for f in &files {
            stat(f, &mut fp);
        }
    }
    fp
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;

    struct Rig {
        dir: tempfile::TempDir,
        alive: Arc<AtomicBool>,
        calls: Arc<Mutex<Vec<Option<Arc<DlpDetector>>>>>,
    }

    impl Rig {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(dir.path().join("config.toml"), "").unwrap();
            Self {
                dir,
                alive: Arc::new(AtomicBool::new(true)),
                calls: Arc::default(),
            }
        }

        fn path(&self, name: &str) -> PathBuf {
            self.dir.path().join(name)
        }

        fn policy(&self, name: &str, id: &str) {
            std::fs::create_dir_all(self.path("rules")).unwrap();
            std::fs::write(
                self.path("rules").join(name),
                format!("id: {id}\ntitle: t\nseverity: low\ndetect:\n  email: {{}}\n"),
            )
            .unwrap();
        }

        fn start(&self) -> Option<JoinHandle<()>> {
            let alive = Arc::clone(&self.alive);
            let calls = Arc::clone(&self.calls);
            start_with_interval(
                DlpStart {
                    config_path: Some(self.path("config.toml")),
                    swap: Box::new(move |d| {
                        calls.lock().unwrap().push(d);
                        alive.load(Ordering::SeqCst)
                    }),
                    alert_sink: None,
                    host: Weak::new(),
                    rule_trust: None,
                },
                Duration::from_millis(50),
            )
        }

        fn last(&self) -> Option<Arc<DlpDetector>> {
            self.calls.lock().unwrap().last().cloned().flatten()
        }

        fn wait(&self, cond: impl Fn(&Self) -> bool) -> bool {
            let end = Instant::now() + Duration::from_secs(1);
            while Instant::now() < end {
                if cond(self) {
                    return true;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            cond(self)
        }
    }

    #[test]
    fn absent_dlp_toml_swaps_none_and_stops_when_store_dropped() {
        let rig = Rig::new();
        let handle = rig.start().unwrap();
        assert_eq!(rig.calls.lock().unwrap().len(), 1);
        assert!(rig.last().is_none());
        rig.alive.store(false, Ordering::SeqCst);
        handle.join().unwrap();
        assert!(rig.last().is_none());
    }

    #[test]
    fn policy_change_is_picked_up() {
        let rig = Rig::new();
        rig.policy("p.yml", "a");
        std::fs::write(rig.path("dlp.toml"), "policies_path = \"rules\"\n").unwrap();
        let handle = rig.start().unwrap();
        let first = rig.last().expect("loaded at startup");
        assert_eq!(first.policy_count(), 1);
        rig.policy("q.yml", "b");
        assert!(rig.wait(|r| r.last().is_some_and(|d| d.policy_count() == 2)));
        assert!(rig.last().unwrap().generation() > first.generation());
        rig.alive.store(false, Ordering::SeqCst);
        handle.join().unwrap();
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

    /// Installs a capturing subscriber for this test thread (and, through
    /// `start_with_interval`, its watcher thread).
    ///
    /// Every test that can reach a `warn!` in the watcher must call this.
    /// tracing caches each callsite's interest process-wide, so a watcher
    /// that logs first with no subscriber installed would leave the callsite
    /// disabled for the tests that run after it.
    fn capture() -> (Capture, tracing::subscriber::DefaultGuard) {
        let cap = Capture::default();
        let sub = tracing_subscriber::fmt()
            .with_writer(cap.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::TRACE)
            .finish();
        let guard = tracing::subscriber::set_default(sub);
        tracing::callsite::rebuild_interest_cache();
        (cap, guard)
    }

    /// Polls up to 5 s for `needle` in the captured log.
    fn wait_for_log(cap: &Capture, needle: &str) {
        let end = Instant::now() + Duration::from_secs(5);
        while Instant::now() < end {
            if String::from_utf8_lossy(&cap.0.lock().unwrap()).contains(needle) {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn invalid_policy_keeps_previous() {
        let (cap, _g) = capture();
        let rig = Rig::new();
        rig.policy("p.yml", "a");
        std::fs::write(rig.path("dlp.toml"), "policies_path = \"rules\"\n").unwrap();
        let handle = rig.start().unwrap();
        let first = rig.last().unwrap();
        std::fs::write(rig.path("rules/bad.yml"), "id: [unterminated\n").unwrap();
        wait_for_log(&cap, "DLP reload failed");
        let last = rig.last().unwrap();
        assert!(Arc::ptr_eq(&first, &last));
        let log = String::from_utf8(cap.0.lock().unwrap().clone()).unwrap();
        assert!(
            log.contains("WARN") && log.contains("DLP reload failed"),
            "{log}"
        );
        rig.alive.store(false, Ordering::SeqCst);
        handle.join().unwrap();
    }

    #[test]
    fn disable_via_enabled_false_swaps_none() {
        let rig = Rig::new();
        rig.policy("p.yml", "a");
        std::fs::write(rig.path("dlp.toml"), "policies_path = \"rules\"\n").unwrap();
        let handle = rig.start().unwrap();
        assert!(rig.last().is_some());
        std::fs::write(
            rig.path("dlp.toml"),
            "enabled = false\npolicies_path = \"rules\"\n",
        )
        .unwrap();
        assert!(rig.wait(|r| r.last().is_none()));
        rig.alive.store(false, Ordering::SeqCst);
        handle.join().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn world_writable_policy_dir_keeps_previous_detector_and_warns() {
        use std::os::unix::fs::PermissionsExt;
        let (cap, _g) = capture();
        let rig = Rig::new();
        rig.policy("p.yml", "a");
        std::fs::write(rig.path("dlp.toml"), "policies_path = \"rules\"\n").unwrap();
        let handle = rig.start().unwrap();
        let first = rig.last().unwrap();
        rig.policy("q.yml", "b");
        std::fs::set_permissions(rig.path("rules"), std::fs::Permissions::from_mode(0o777))
            .unwrap();
        wait_for_log(&cap, "DLP reload failed");
        assert!(Arc::ptr_eq(&first, &rig.last().unwrap()));
        let log = String::from_utf8(cap.0.lock().unwrap().clone()).unwrap();
        assert!(
            log.contains("WARN") && log.contains("DLP reload failed"),
            "{log}"
        );
        rig.alive.store(false, Ordering::SeqCst);
        handle.join().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn world_writable_dlp_toml_at_startup_loads_nothing() {
        use std::os::unix::fs::PermissionsExt;
        let (cap, _g) = capture();
        let rig = Rig::new();
        rig.policy("p.yml", "a");
        std::fs::write(rig.path("dlp.toml"), "policies_path = \"rules\"\n").unwrap();
        std::fs::set_permissions(rig.path("dlp.toml"), std::fs::Permissions::from_mode(0o666))
            .unwrap();
        let handle = rig.start().unwrap();
        assert!(rig.last().is_none());
        assert!(String::from_utf8(cap.0.lock().unwrap().clone())
            .unwrap()
            .contains("DLP reload failed"));
        rig.alive.store(false, Ordering::SeqCst);
        handle.join().unwrap();
    }
}
