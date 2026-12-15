//! softnix-dlp: classifies files opened by uploader apps (browsers, mail,
//! chat) and raises detect-only `opened_by_uploader` alerts. Windows-only at
//! runtime; every decision is a pure function the tests drive on any OS.
//!
//! The ETW hook ([`crate::dlp_hook`]) queues candidate opens on a bounded
//! channel. One dedicated thread drains it, refreshes the uploader pid set
//! every 2 s, and writes alerts to the sink. It never calls the response
//! engine and never takes the artifact pipeline's DLP permit.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::Read as _;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};
use std::time::{Duration, Instant};

use arc_swap::{ArcSwap, ArcSwapOption};
use tracing::{debug, info, warn};

use crate::alerts::AlertSink;
use crate::dlp::alert::{build_alert, file_open_event};
use crate::dlp::counters::DlpCounters;
use crate::dlp::destination::destination_of;
use crate::dlp::detector::{DlpDetector, CLASSIFY_BUDGET};
use crate::dlp::extract;
use crate::dlp::policy::{Destination, Trigger};
use crate::dlp_hook::{self, OpenFilter, OpenedFile};
use crate::models::Alert;
use crate::state::HostState;
use crate::utils::file_identity::{self, FileIdentity};
use crate::vocab::{Platform, ProcessStartKey};

const CHANNEL_CAPACITY: usize = 1024;
const PID_REFRESH: Duration = Duration::from_secs(2);
const DEDUP_WINDOW: Duration = Duration::from_secs(600);
const DEDUP_CAPACITY: usize = 4096;
/// Volume-relative prefixes on the system volume that are never classified.
const ROOT_PREFIXES: [&str; 2] = ["\\program files\\", "\\program files (x86)\\"];

/// The live process table, as far as the worker needs it.
pub(crate) trait ProcessView: Send + Sync {
    /// Pids whose image file name is one of `uploaders`.
    fn uploader_pids(&self, uploaders: &[String]) -> HashSet<u32>;
    /// Full image path of `pid`, if it is still running.
    fn image_of(&self, pid: u32) -> Option<String>;
    /// Start key for process-context enrichment; `None` leaves it out.
    fn start_key(&self, _pid: u32) -> Option<ProcessStartKey> {
        None
    }
}

/// The real process table.
struct SystemProcesses;

impl ProcessView for SystemProcesses {
    #[cfg(windows)]
    fn uploader_pids(&self, uploaders: &[String]) -> HashSet<u32> {
        windows_uploader_pids(uploaders)
    }

    /// The hook is Windows-only; elsewhere no process is an uploader.
    #[cfg(not(windows))]
    fn uploader_pids(&self, _uploaders: &[String]) -> HashSet<u32> {
        HashSet::new()
    }

    fn image_of(&self, pid: u32) -> Option<String> {
        crate::utils::query_process_identity(pid).map(|p| p.image)
    }

    fn start_key(&self, pid: u32) -> Option<ProcessStartKey> {
        let start_time = crate::utils::query_process_identity(pid)?.start_time?;
        Some(ProcessStartKey { pid, start_time })
    }
}

/// Walks a Toolhelp process snapshot. Any failure yields the pids found so
/// far (possibly none); the next refresh tries again.
#[cfg(windows)]
fn windows_uploader_pids(uploaders: &[String]) -> HashSet<u32> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };

    // PROCESSENTRY32W is a few hundred bytes, so the cast cannot truncate.
    const ENTRY_SIZE: u32 = std::mem::size_of::<PROCESSENTRY32W>() as u32;

    let mut pids = HashSet::new();
    // SAFETY: takes flags and a pid, no pointers.
    let Ok(raw) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
        return pids;
    };
    // SAFETY: the call succeeded, so `raw` is a new valid handle owned only
    // here; `OwnedHandle` closes it exactly once on drop.
    let snapshot = unsafe { OwnedHandle::from_raw_handle(raw.0) };
    let handle = HANDLE(snapshot.as_raw_handle());
    let mut entry = PROCESSENTRY32W {
        dwSize: ENTRY_SIZE,
        ..Default::default()
    };
    // SAFETY: `handle` is the live snapshot borrowed from `snapshot`, and
    // `entry` is a live PROCESSENTRY32W whose `dwSize` is set as required.
    let mut more = unsafe { Process32FirstW(handle, &mut entry) }.is_ok();
    while more {
        let name = &entry.szExeFile;
        let len = name.iter().position(|&c| c == 0).unwrap_or(name.len());
        if is_uploader(&String::from_utf16_lossy(&name[..len]), uploaders) {
            pids.insert(entry.th32ProcessID);
        }
        // SAFETY: as for `Process32FirstW` above.
        more = unsafe { Process32NextW(handle, &mut entry) }.is_ok();
    }
    pids
}

/// Whether an image file name (not a path) is a configured uploader.
/// `uploaders` are lower-cased by the settings loader.
fn is_uploader(image_file_name: &str, uploaders: &[String]) -> bool {
    !image_file_name.is_empty()
        && uploaders
            .iter()
            .any(|u| u.eq_ignore_ascii_case(image_file_name))
}

/// Final component of a Windows or Unix path.
fn file_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

type DedupKey = (FileIdentity, String, String);

/// Suppresses repeat alerts for the same `(file identity, image, policy)`
/// for 10 minutes. Holds at most 4096 keys; when full of live keys the
/// oldest is evicted, which can only cause an extra alert, never a missed one.
#[derive(Debug, Default)]
pub(crate) struct OpenDedup {
    seen: HashMap<DedupKey, Instant>,
}

impl OpenDedup {
    pub(crate) fn should_alert(&mut self, key: DedupKey, now: Instant) -> bool {
        if let Some(at) = self.seen.get(&key) {
            if now.saturating_duration_since(*at) < DEDUP_WINDOW {
                return false;
            }
        } else if self.seen.len() >= DEDUP_CAPACITY {
            self.seen
                .retain(|_, at| now.saturating_duration_since(*at) < DEDUP_WINDOW);
            if self.seen.len() >= DEDUP_CAPACITY {
                let oldest = self
                    .seen
                    .iter()
                    .min_by_key(|(_, at)| **at)
                    .map(|(k, _)| k.clone());
                if let Some(oldest) = oldest {
                    self.seen.remove(&oldest);
                }
            }
        }
        self.seen.insert(key, now);
        true
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.seen.len()
    }
}

/// One uploader open, with its path already in DOS form.
pub(crate) struct Open<'a> {
    pub(crate) pid: u32,
    pub(crate) path: &'a str,
    pub(crate) destination: Destination,
}

/// Opens without blocking writers, renamers or deleters.
#[cfg(windows)]
fn open_shared(path: &Path) -> std::io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows::Win32::Storage::FileSystem::{
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };
    std::fs::OpenOptions::new()
        .read(true)
        .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0)
        .open(path)
}

#[cfg(not(windows))]
fn open_shared(path: &Path) -> std::io::Result<File> {
    File::open(path)
}

/// The normalized DOS path of the open file: long names instead of 8.3
/// names, links resolved. `None` when it has no DOS name.
#[cfg(windows)]
fn final_path(file: &File) -> Option<String> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{GetFinalPathNameByHandleW, FILE_NAME_NORMALIZED};

    let mut buf = vec![0u16; 32_768];
    // FILE_NAME_NORMALIZED and VOLUME_NAME_DOS are both 0: a normalized
    // `\\?\X:\...` path.
    // SAFETY: the handle is borrowed from `file`, which outlives the call,
    // and the call writes at most `buf.len()` units into `buf`.
    let n = unsafe {
        GetFinalPathNameByHandleW(HANDLE(file.as_raw_handle()), &mut buf, FILE_NAME_NORMALIZED)
    } as usize;
    // 0 is failure; n >= len means the buffer was too small.
    (n > 0 && n < buf.len()).then(|| String::from_utf16_lossy(&buf[..n]))
}

#[cfg(not(windows))]
fn final_path(_file: &File) -> Option<String> {
    None
}

/// Strips the `\\?\` prefix (not `\\?\UNC\`), an alternate-data-stream
/// suffix and the trailing dots and spaces Windows ignores, so the type and
/// policy checks see the name Windows resolves.
fn display_path(path: &str) -> &str {
    let path = match path.strip_prefix(r"\\?\") {
        Some(rest) if !rest.starts_with(r"UNC\") => rest,
        _ => path,
    };
    // Separators and ':' are ASCII, so every split point is a char boundary.
    let Some(sep) = path.rfind(['\\', '/']) else {
        return path;
    };
    let end = path[sep + 1..]
        .find(':')
        .map_or(path.len(), |i| sep + 1 + i);
    path[..end].trim_end_matches(['.', ' '])
}

/// Classifies one uploader open and returns the alerts to write. Every skip
/// is counted; nothing here logs or returns file content.
pub(crate) fn handle_open(
    detector: &DlpDetector,
    view: &dyn ProcessView,
    dedup: &mut OpenDedup,
    open: Open<'_>,
    host: Option<&HostState>,
    now: Instant,
) -> Vec<Alert> {
    let counters = detector.counters();
    if !matches!(
        open.destination,
        Destination::Removable | Destination::Fixed
    ) {
        DlpCounters::bump(&counters.skipped_destination);
        return Vec::new();
    }
    let failed = |what: &str| {
        DlpCounters::bump(&counters.uploader_open_failed);
        debug!(target: "dlp", file = %open.path, "uploader open skipped: {what}");
        Vec::new()
    };
    let Ok(file) = open_shared(Path::new(open.path)) else {
        return failed("open failed");
    };
    let resolved = final_path(&file);
    let path = resolved.as_deref().unwrap_or(open.path);
    let path = if cfg!(windows) {
        display_path(path)
    } else {
        path
    };
    if !detector.wants(Trigger::OpenedByUploader, path, None) {
        return Vec::new();
    }
    let Ok(size) = file.metadata().map(|m| m.len()) else {
        return failed("metadata failed");
    };
    if !detector.qualifies(Path::new(path), size) {
        return Vec::new();
    }
    let limit = detector.max_read_bytes();
    // A hint only: the read below is bounded by `take`, not by `size`.
    let mut bytes = Vec::with_capacity(usize::try_from(size.min(limit)).unwrap_or(0));
    if (&file)
        .take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .is_err()
    {
        return failed("read failed");
    }
    if bytes.len() as u64 > limit {
        DlpCounters::bump(&counters.skipped_size);
        return Vec::new();
    }
    let Some(identity) = file_identity::from_file(&file) else {
        return failed("no file identity");
    };
    drop(file);
    let deadline = Instant::now() + CLASSIFY_BUDGET;
    let verdict = match detector.classify(Some(&identity), Path::new(path), &bytes, deadline) {
        Ok(verdict) => verdict,
        Err(error) => {
            debug!(target: "dlp", file = %path, error = %error, "uploader open not classified");
            return Vec::new();
        }
    };
    drop(bytes);
    // The pid may have exited and been reused while the file was classified.
    let Some(image) = view
        .image_of(open.pid)
        .filter(|image| is_uploader(file_name(image), &detector.settings().uploaders))
    else {
        debug!(target: "dlp", file = %path, pid = open.pid, "opener is no longer an uploader");
        return Vec::new();
    };
    let hits = detector.evaluate(
        &verdict,
        Trigger::OpenedByUploader,
        path,
        Some(&image),
        open.destination,
    );
    let image_key = image.to_ascii_lowercase();
    let mut start_key = None;
    let mut alerts = Vec::new();
    for hit in hits {
        let key = (identity.clone(), image_key.clone(), hit.policy_id.clone());
        if !dedup.should_alert(key, now) {
            continue;
        }
        let mut event = file_open_event(path, open.pid, Some(&image), Platform::Windows);
        if let Some(host) = host {
            let key = *start_key.get_or_insert_with(|| view.start_key(open.pid));
            host.enrich_process_context(&mut event, key);
        }
        debug!(target: "dlp", file = %path, policy = %hit.policy_id, "uploader open matched");
        alerts.push(build_alert(&hit, &verdict, event));
    }
    alerts
}

/// `None` (default `C`) or `X:` yields the lower-case letter.
// Called only by the Windows `resolve_system_volume`; unit-tested on every OS.
#[cfg_attr(not(windows), allow(dead_code))]
fn system_drive_letter(value: Option<&str>) -> Option<char> {
    match value.unwrap_or("C:").as_bytes() {
        [letter, b':'] if letter.is_ascii_alphabetic() => {
            Some(char::from(letter.to_ascii_lowercase()))
        }
        _ => None,
    }
}

/// The NT device path of `%SystemDrive%`, e.g. `\Device\HarddiskVolume3`.
#[cfg(windows)]
fn resolve_system_volume() -> Option<(char, String)> {
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::QueryDosDeviceW;

    let letter = system_drive_letter(std::env::var("SystemDrive").ok().as_deref())?;
    let name: Vec<u16> = format!("{letter}:").encode_utf16().chain(Some(0)).collect();
    let mut buf = [0u16; 1024];
    // SAFETY: `name` is NUL-terminated and outlives the call; the call
    // writes at most `buf.len()` units into `buf`.
    let n = unsafe { QueryDosDeviceW(PCWSTR(name.as_ptr()), Some(&mut buf)) } as usize;
    let written = &buf[..n.min(buf.len())];
    let end = written
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(written.len());
    let device = String::from_utf16_lossy(&written[..end]);
    (!device.is_empty()).then_some((letter, device))
}

#[cfg(not(windows))]
fn resolve_system_volume() -> Option<(char, String)> {
    None
}

/// The spellings of the system volume the hook matches; empty (nothing is
/// excluded) when it could not be resolved.
fn system_volume_prefixes(resolved: Option<(char, String)>) -> Vec<String> {
    let Some((letter, device)) = resolved else {
        warn!("DLP could not resolve the system volume; uploader opens under Program Files are classified too");
        return Vec::new();
    };
    let letter = letter.to_ascii_lowercase();
    vec![
        device.to_ascii_lowercase(),
        format!("\\??\\{letter}:"),
        format!("{letter}:"),
    ]
}

/// Resolved once per process, so the warning is logged once.
fn cached_system_volume_prefixes() -> Vec<String> {
    static PREFIXES: OnceLock<Vec<String>> = OnceLock::new();
    PREFIXES
        .get_or_init(|| system_volume_prefixes(resolve_system_volume()))
        .clone()
}

/// Every hook filter entry must be non-empty lower-case ASCII; an empty
/// entry would match every path and disable a check.
fn valid_entry(entry: &str) -> bool {
    !entry.is_empty()
        && entry
            .bytes()
            .all(|b| b.is_ascii() && !b.is_ascii_uppercase())
}

fn validated(mut filter: OpenFilter) -> OpenFilter {
    let lists = [
        ("extensions", &mut filter.extensions),
        ("root_prefixes", &mut filter.root_prefixes),
        ("profile_prefixes", &mut filter.profile_prefixes),
        ("system_volume_prefixes", &mut filter.system_volume_prefixes),
    ];
    for (list, entries) in lists {
        entries.retain(|entry| {
            let ok = valid_entry(entry);
            if !ok {
                warn!(list, entry = ?entry, "DLP dropped an invalid uploader filter entry");
            }
            ok
        });
    }
    filter
}

/// The hook filter: extractable extensions; Program Files on the system
/// volume excluded; no profile exclusions (browser profile directories are
/// user-writable, and browser cache files have no extension anyway).
fn open_filter(system_volume_prefixes: Vec<String>) -> OpenFilter {
    validated(OpenFilter {
        extensions: extract::extensions()
            .iter()
            .map(|e| (*e).to_string())
            .collect(),
        root_prefixes: ROOT_PREFIXES.iter().map(|p| (*p).to_string()).collect(),
        profile_prefixes: Vec::new(),
        system_volume_prefixes,
    })
}

fn hook_wanted(detector: Option<&DlpDetector>, windows: bool) -> bool {
    windows && detector.is_some_and(|d| d.has_trigger(Trigger::OpenedByUploader))
}

/// What the worker classifies against; replaced on every detector swap.
struct Context {
    detector: Arc<DlpDetector>,
    sink: Option<AlertSink>,
    host: Weak<HostState>,
}

/// Handles shared between `sync` and the worker thread.
#[derive(Clone)]
struct Shared {
    pids: Arc<ArcSwap<HashSet<u32>>>,
    dropped: Arc<AtomicU64>,
    current: Arc<ArcSwapOption<Context>>,
    view: Arc<dyn ProcessView>,
}

struct Worker {
    shared: Shared,
    tx: SyncSender<OpenedFile>,
}

static WORKER: Mutex<Option<Worker>> = Mutex::new(None);

fn spawn_worker(view: Arc<dyn ProcessView>) -> Option<Worker> {
    let (tx, rx) = sync_channel(CHANNEL_CAPACITY);
    let shared = Shared {
        pids: Arc::default(),
        dropped: Arc::default(),
        current: Arc::default(),
        view,
    };
    let thread = shared.clone();
    std::thread::Builder::new()
        .name("rustinel-dlp-uploader".into())
        .spawn(move || run(&thread, &rx))
        .map_err(|err| warn!("DLP uploader worker not started: {err}"))
        .ok()?;
    Some(Worker { shared, tx })
}

fn run(shared: &Shared, rx: &Receiver<OpenedFile>) {
    let mut dedup = OpenDedup::default();
    let mut next_refresh = Instant::now();
    loop {
        if Instant::now() >= next_refresh {
            refresh(shared);
            next_refresh = Instant::now() + PID_REFRESH;
        }
        match rx.recv_timeout(next_refresh.saturating_duration_since(Instant::now())) {
            Ok(opened) => process(shared, &mut dedup, &opened),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
    }
}

/// Publishes a fresh uploader pid set without blocking the hook, and moves
/// the hook's drop count into the current detector's counters.
fn refresh(shared: &Shared) {
    let Some(ctx) = shared.current.load_full() else {
        shared.pids.store(Arc::default());
        return;
    };
    let pids = shared
        .view
        .uploader_pids(&ctx.detector.settings().uploaders);
    shared.pids.store(Arc::new(pids));
    // Relaxed: statistics counters that order no other memory.
    let dropped = shared.dropped.swap(0, Ordering::Relaxed);
    if dropped > 0 {
        let counter = &ctx.detector.counters().uploader_open_dropped;
        counter.fetch_add(dropped, Ordering::Relaxed);
    }
}

fn process(shared: &Shared, dedup: &mut OpenDedup, opened: &OpenedFile) {
    let Some(ctx) = shared.current.load_full() else {
        return;
    };
    DlpCounters::bump(&ctx.detector.counters().uploader_open_seen);
    let path = crate::utils::convert_nt_to_dos(&opened.nt_path);
    let open = Open {
        pid: opened.pid,
        path: &path,
        destination: destination_of(Path::new(&path)),
    };
    let host = ctx.host.upgrade();
    let alerts = handle_open(
        &ctx.detector,
        shared.view.as_ref(),
        dedup,
        open,
        host.as_deref(),
        Instant::now(),
    );
    if let Some(sink) = &ctx.sink {
        for alert in &alerts {
            sink.write_alert(alert);
        }
    }
}

/// Called after every successful detector swap. Idempotent: starts the
/// worker once, re-registers the hook for the new detector, and unregisters
/// it when no policy has the `opened_by_uploader` trigger, the detector is
/// gone, or the OS is not Windows.
pub(crate) fn sync(
    detector: &Option<Arc<DlpDetector>>,
    sink: &Option<AlertSink>,
    host: &Weak<HostState>,
) {
    let mut slot = WORKER.lock().unwrap_or_else(PoisonError::into_inner);
    let wanted = detector
        .as_ref()
        .filter(|d| hook_wanted(Some(d.as_ref()), cfg!(windows)));
    let Some(detector) = wanted else {
        dlp_hook::unregister();
        if let Some(worker) = slot.as_ref() {
            worker.shared.current.store(None);
            worker.shared.pids.store(Arc::default());
        }
        return;
    };
    if slot.is_none() {
        *slot = spawn_worker(Arc::new(SystemProcesses));
    }
    let Some(worker) = slot.as_ref() else {
        dlp_hook::unregister();
        return;
    };
    let shared = &worker.shared;
    shared.current.store(Some(Arc::new(Context {
        detector: Arc::clone(detector),
        sink: sink.clone(),
        host: host.clone(),
    })));
    let uploaders = &detector.settings().uploaders;
    shared
        .pids
        .store(Arc::new(shared.view.uploader_pids(uploaders)));
    dlp_hook::register(
        Arc::clone(&shared.pids),
        open_filter(cached_system_volume_prefixes()),
        worker.tx.clone(),
        Arc::clone(&shared.dropped),
    );
    info!(
        uploaders = uploaders.len(),
        running = shared.pids.load().len(),
        "DLP uploader hook registered"
    );
}

#[cfg(all(test, any(unix, windows)))]
mod tests {
    use super::*;
    use std::collections::{HashMap, HashSet};
    use std::io::Write as _;
    use std::sync::atomic::AtomicU64;
    use std::sync::mpsc::sync_channel;
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    use arc_swap::ArcSwap;

    use crate::dlp::config::load_settings;
    use crate::dlp::policy::{load_policies, Destination};
    use crate::dlp_hook;
    use crate::models::ecs::EcsAlert;
    use crate::models::DetectionEngine;
    use crate::utils::file_identity::synthetic;

    const POLICY: &str = "id: up\ntitle: IDs to uploader\nseverity: high\ntrigger: [opened_by_uploader]\ndestination: [fixed, removable]\ndetect:\n  thai_id: {}\n";

    fn detector_with(policy: &str) -> (Arc<DlpDetector>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let rules = dir.path().join("rules");
        std::fs::create_dir(&rules).unwrap();
        std::fs::write(rules.join("p.yml"), policy).unwrap();
        let toml = dir.path().join("dlp.toml");
        std::fs::write(&toml, "policies_path = \"rules\"\n").unwrap();
        let settings = load_settings(&toml).unwrap();
        let set = load_policies(&settings.policies_path).unwrap();
        (Arc::new(DlpDetector::new(settings, set, [0x3Cu8; 32])), dir)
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

    /// pid -> image path; `uploader_pids` derives from it like the real view.
    #[derive(Default)]
    struct FakeView(Mutex<HashMap<u32, String>>);

    impl FakeView {
        fn with(pid: u32, image: &str) -> Self {
            let v = Self::default();
            v.set(pid, image);
            v
        }
        fn set(&self, pid: u32, image: &str) {
            self.0.lock().unwrap().insert(pid, image.to_string());
        }
    }

    impl ProcessView for FakeView {
        fn uploader_pids(&self, uploaders: &[String]) -> HashSet<u32> {
            self.0
                .lock()
                .unwrap()
                .iter()
                .filter(|(_, image)| is_uploader(file_name(image), uploaders))
                .map(|(pid, _)| *pid)
                .collect()
        }
        fn image_of(&self, pid: u32) -> Option<String> {
            self.0.lock().unwrap().get(&pid).cloned()
        }
    }

    const CHROME: &str = r"C:\Program Files\Google\Chrome\Application\chrome.exe";

    fn sensitive_file() -> (tempfile::TempDir, String) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("patients.xlsx");
        std::fs::write(&path, ids_xlsx()).unwrap();
        let path = path.to_str().unwrap().to_string();
        (dir, path)
    }

    fn open(pid: u32, path: &str, destination: Destination) -> Open<'_> {
        Open {
            pid,
            path,
            destination,
        }
    }

    #[test]
    fn is_uploader_case_insensitive() {
        let (d, _g) = detector_with(POLICY);
        let uploaders = &d.settings().uploaders;
        assert!(is_uploader("CHROME.EXE", uploaders));
        assert!(is_uploader("line.exe", uploaders));
        assert!(!is_uploader("onedrive.exe", uploaders));
        assert!(!is_uploader("", uploaders));
        assert_eq!(file_name(CHROME), "chrome.exe");
        assert_eq!(file_name("chrome.exe"), "chrome.exe");
    }

    #[test]
    fn dedup_suppresses_repeat_within_10_minutes_and_allows_after() {
        let mut dedup = OpenDedup::default();
        let t0 = Instant::now();
        let key = |n| (synthetic(n), "chrome.exe".to_string(), "up".to_string());
        assert!(dedup.should_alert(key(1), t0));
        assert!(!dedup.should_alert(key(1), t0 + Duration::from_secs(599)));
        assert!(dedup.should_alert(key(2), t0 + Duration::from_secs(1)));
        let mut other_policy = key(1);
        other_policy.2 = "other".to_string();
        assert!(dedup.should_alert(other_policy, t0 + Duration::from_secs(2)));
        assert!(dedup.should_alert(key(1), t0 + Duration::from_secs(601)));
        assert!(!dedup.should_alert(key(1), t0 + Duration::from_secs(602)));
    }

    #[test]
    fn dedup_is_bounded() {
        let mut dedup = OpenDedup::default();
        let t0 = Instant::now();
        for n in 0..(DEDUP_CAPACITY as u64 + 10) {
            let key = (synthetic(n), "chrome.exe".to_string(), "up".to_string());
            assert!(dedup.should_alert(key, t0));
        }
        assert!(dedup.len() <= DEDUP_CAPACITY);
    }

    #[test]
    fn handle_open_alerts_once_for_sensitive_xlsx() {
        let (d, _g) = detector_with(POLICY);
        let (_dir, path) = sensitive_file();
        let view = FakeView::with(42, CHROME);
        let mut dedup = OpenDedup::default();
        let now = Instant::now();
        let alerts = handle_open(
            &d,
            &view,
            &mut dedup,
            open(42, &path, Destination::Fixed),
            None,
            now,
        );
        assert_eq!(alerts.len(), 1);
        let alert = &alerts[0];
        assert_eq!(alert.engine, DetectionEngine::Dlp);
        let dlp = alert.match_details.as_ref().unwrap().dlp.as_ref().unwrap();
        assert_eq!(dlp.trigger, "opened_by_uploader");
        assert_eq!(dlp.destination, "fixed");
        assert_eq!(dlp.policy_id, "up");
        let json = serde_json::to_string(&EcsAlert::from(alert)).unwrap();
        for i in 0..3 {
            assert!(!json.contains(&valid_id(10 + i)), "alert leaked a raw ID");
        }
        assert!(json.contains("patients.xlsx"));
        let again = handle_open(
            &d,
            &view,
            &mut dedup,
            open(42, &path, Destination::Fixed),
            None,
            now + Duration::from_secs(5),
        );
        assert!(again.is_empty(), "second open within 10 min must not alert");
    }

    #[test]
    fn handle_open_skips_pid_no_longer_uploader() {
        let (d, _g) = detector_with(POLICY);
        let (_dir, path) = sensitive_file();
        let mut dedup = OpenDedup::default();
        let reused = FakeView::with(42, r"C:\Windows\System32\notepad.exe");
        let alerts = handle_open(
            &d,
            &reused,
            &mut dedup,
            open(42, &path, Destination::Fixed),
            None,
            Instant::now(),
        );
        assert!(alerts.is_empty());
        assert_eq!(
            d.counters().snapshot().scanned,
            1,
            "the image re-check runs after classification"
        );
        let gone = FakeView::default();
        let alerts = handle_open(
            &d,
            &gone,
            &mut dedup,
            open(42, &path, Destination::Fixed),
            None,
            Instant::now(),
        );
        assert!(alerts.is_empty());
    }

    #[test]
    fn handle_open_skips_non_local_destination() {
        let (d, _g) = detector_with(POLICY);
        let (_dir, path) = sensitive_file();
        let view = FakeView::with(42, CHROME);
        let mut dedup = OpenDedup::default();
        let alerts = handle_open(
            &d,
            &view,
            &mut dedup,
            open(42, &path, Destination::Any),
            None,
            Instant::now(),
        );
        assert!(alerts.is_empty());
        let s = d.counters().snapshot();
        assert_eq!(s.skipped_destination, 1);
        assert_eq!(s.scanned, 0, "non-local file must not be read");
    }

    #[test]
    fn handle_open_counts_unreadable_file() {
        let (d, g) = detector_with(POLICY);
        let missing = g.path().join("gone.xlsx");
        let view = FakeView::with(42, CHROME);
        let mut dedup = OpenDedup::default();
        let alerts = handle_open(
            &d,
            &view,
            &mut dedup,
            open(42, missing.to_str().unwrap(), Destination::Fixed),
            None,
            Instant::now(),
        );
        assert!(alerts.is_empty());
        assert_eq!(d.counters().snapshot().uploader_open_failed, 1);
    }

    #[test]
    fn display_path_strips_verbatim_stream_and_trailing() {
        assert_eq!(
            display_path(r"\\?\C:\a\patients.xlsx"),
            r"C:\a\patients.xlsx"
        );
        assert_eq!(display_path(r"C:\a\b.xlsx::$DATA"), r"C:\a\b.xlsx");
        assert_eq!(display_path(r"C:\a\b.xlsx:hidden"), r"C:\a\b.xlsx");
        assert_eq!(display_path(r"C:\a\b.xlsx. "), r"C:\a\b.xlsx");
        assert_eq!(
            display_path(r"\\?\UNC\srv\s\x.xlsx"),
            r"\\?\UNC\srv\s\x.xlsx"
        );
        assert_eq!(display_path(r"C:\dir.v2\x.xlsx"), r"C:\dir.v2\x.xlsx");
    }

    #[test]
    fn system_drive_parsing() {
        assert_eq!(system_drive_letter(None), Some('c'));
        assert_eq!(system_drive_letter(Some("D:")), Some('d'));
        assert_eq!(system_drive_letter(Some("D:\\")), None);
        assert_eq!(system_drive_letter(Some("")), None);
        assert_eq!(system_drive_letter(Some("1:")), None);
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

    /// Installs a capturing subscriber for this test thread. tracing caches
    /// each callsite's interest process-wide, so the cache is rebuilt after
    /// installing (see the same helper in `watch.rs`).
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

    fn log(cap: &Capture) -> String {
        String::from_utf8_lossy(&cap.0.lock().unwrap()).to_string()
    }

    #[test]
    fn filter_validation_drops_empty_entries() {
        let (cap, _g) = capture();
        let f = validated(dlp_hook::OpenFilter {
            extensions: vec!["xlsx".into(), String::new(), "XLSX".into()],
            root_prefixes: vec!["\\program files\\".into(), String::new()],
            profile_prefixes: vec![String::new(), "\\appdata\\é\\".into()],
            system_volume_prefixes: vec!["c:".into(), String::new()],
        });
        assert_eq!(f.extensions, vec!["xlsx".to_string()]);
        assert_eq!(f.root_prefixes, vec!["\\program files\\".to_string()]);
        assert!(f.profile_prefixes.is_empty());
        assert_eq!(f.system_volume_prefixes, vec!["c:".to_string()]);
        let out = log(&cap);
        assert!(out.contains("WARN") && out.contains("invalid uploader filter entry"));
    }

    #[test]
    fn default_filter_entries_are_valid() {
        let prefixes = system_volume_prefixes(Some(('C', r"\Device\HarddiskVolume3".into())));
        assert_eq!(
            prefixes,
            vec![
                r"\device\harddiskvolume3".to_string(),
                r"\??\c:".to_string(),
                "c:".to_string()
            ]
        );
        let f = open_filter(prefixes);
        assert_eq!(f.extensions.len(), crate::dlp::extract::extensions().len());
        assert_eq!(f.root_prefixes.len(), 2);
        assert!(f.profile_prefixes.is_empty());
        assert_eq!(f.system_volume_prefixes.len(), 3);
    }

    #[test]
    fn system_volume_unresolved_excludes_nothing() {
        let (cap, _g) = capture();
        let prefixes = system_volume_prefixes(None);
        assert!(prefixes.is_empty());
        assert!(open_filter(prefixes).system_volume_prefixes.is_empty());
        let out = log(&cap);
        assert!(
            out.contains("WARN") && out.contains("system volume"),
            "{out}"
        );
    }

    #[test]
    fn hook_wanted_only_on_windows_with_uploader_policy() {
        let (up, _g1) = detector_with(POLICY);
        let written =
            "id: w\ntitle: t\nseverity: high\ntrigger: [written]\ndetect:\n  thai_id: {}\n";
        let (wr, _g2) = detector_with(written);
        assert!(hook_wanted(Some(&up), true));
        assert!(!hook_wanted(Some(&up), false));
        assert!(!hook_wanted(Some(&wr), true));
        assert!(!hook_wanted(None, true));
    }

    #[test]
    fn sync_without_uploader_policy_unregisters_hook() {
        let _serial = dlp_hook::TEST_SERIAL
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let probe = r"\Device\HarddiskVolume9\Users\a\patients.xlsx";
        let arm = || {
            let (tx, rx) = sync_channel(4);
            dlp_hook::register(
                Arc::new(ArcSwap::from_pointee(HashSet::from([7u32]))),
                open_filter(Vec::new()),
                tx,
                Arc::new(AtomicU64::new(0)),
            );
            rx
        };

        let rx = arm();
        sync(&None, &None, &Weak::new());
        dlp_hook::file_opened(7, Some(probe));
        assert!(rx.try_recv().is_err(), "detector None must unregister");

        let written =
            "id: w\ntitle: t\nseverity: high\ntrigger: [written]\ndetect:\n  thai_id: {}\n";
        let (wr, _g) = detector_with(written);
        let rx = arm();
        sync(&Some(wr), &None, &Weak::new());
        dlp_hook::file_opened(7, Some(probe));
        assert!(rx.try_recv().is_err(), "no uploader policy must unregister");

        #[cfg(not(windows))]
        {
            let (up, _g) = detector_with(POLICY);
            let rx = arm();
            sync(&Some(up), &None, &Weak::new());
            dlp_hook::file_opened(7, Some(probe));
            assert!(rx.try_recv().is_err(), "the hook is Windows-only");
        }
        dlp_hook::unregister();
    }
}
