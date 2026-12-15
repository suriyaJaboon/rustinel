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
use crate::dlp::destination::uploader_destination;
use crate::dlp::detector::{DlpDetector, CLASSIFY_BUDGET};
use crate::dlp::extract::{self, ExtractError, FileKind};
use crate::dlp::policy::{Destination, Trigger};
use crate::dlp::verdict::DlpVerdict;
use crate::dlp_hook::{self, OpenFilter, OpenedFile};
use crate::models::Alert;
use crate::state::HostState;
use crate::utils::file_identity::{self, FileIdentity};
use crate::vocab::{Platform, ProcessStartKey};

const CHANNEL_CAPACITY: usize = 1024;
const PID_REFRESH: Duration = Duration::from_secs(2);
const DEDUP_WINDOW: Duration = Duration::from_secs(600);
const DEDUP_CAPACITY: usize = 4096;
const MEMO_TTL: Duration = Duration::from_secs(60);
const MEMO_CAPACITY: usize = 1024;
/// Volume-relative prefixes on the system volume that are never classified.
const ROOT_PREFIXES: [&str; 2] = ["\\program files\\", "\\program files (x86)\\"];

/// The process behind a pid at one moment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Opener {
    /// Full image path.
    pub(crate) image: String,
    /// Platform process start time; with the pid it names one process.
    pub(crate) start_time: Option<u64>,
}

/// The live process table, as far as the worker needs it.
pub(crate) trait ProcessView: Send + Sync {
    /// Pids whose image file name is one of `uploaders`. `None` when the
    /// process table could not be read, so the caller keeps its last answer
    /// instead of treating every uploader as gone.
    fn uploader_pids(&self, uploaders: &[String]) -> Option<HashSet<u32>>;
    /// Image and start time of `pid` from one query, if it is running.
    fn identity_of(&self, pid: u32) -> Option<Opener>;
}

/// The real process table.
struct SystemProcesses;

impl ProcessView for SystemProcesses {
    #[cfg(windows)]
    fn uploader_pids(&self, uploaders: &[String]) -> Option<HashSet<u32>> {
        windows_uploader_pids(uploaders)
    }

    /// The hook is Windows-only; elsewhere no process is an uploader.
    #[cfg(not(windows))]
    fn uploader_pids(&self, _uploaders: &[String]) -> Option<HashSet<u32>> {
        Some(HashSet::new())
    }

    fn identity_of(&self, pid: u32) -> Option<Opener> {
        let p = crate::utils::query_process_identity(pid)?;
        Some(Opener {
            image: p.image,
            start_time: p.start_time,
        })
    }
}

/// Walks a Toolhelp process snapshot. `None` when the snapshot cannot be
/// taken or read at all; a walk that stops part-way yields the pids found so
/// far. The next refresh tries again.
#[cfg(windows)]
fn windows_uploader_pids(uploaders: &[String]) -> Option<HashSet<u32>> {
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
        return None;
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
    if !more {
        return None;
    }
    while more {
        let name = &entry.szExeFile;
        let len = name.iter().position(|&c| c == 0).unwrap_or(name.len());
        if is_uploader(&String::from_utf16_lossy(&name[..len]), uploaders) {
            pids.insert(entry.th32ProcessID);
        }
        // SAFETY: as for `Process32FirstW` above.
        more = unsafe { Process32NextW(handle, &mut entry) }.is_ok();
    }
    Some(pids)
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

type MemoKey = (FileIdentity, i64, u64, FileKind);

/// Verdicts of recently classified files, so repeated opens of one
/// unchanged file are not re-read and re-hashed. Keyed by the full file
/// identity (object, size, mtime, ctime), the file's USN, the policy
/// generation and the extraction kind (a hard link with another extension
/// parses differently). Size and times can be forged from user mode; the
/// USN cannot, so a file without one is never memoized. `None` records a
/// deterministic extraction failure. Entries live 60 s; at most 1024 are
/// held.
#[derive(Debug, Default)]
pub(crate) struct VerdictMemo {
    map: HashMap<MemoKey, (Option<Arc<DlpVerdict>>, Instant)>,
}

impl VerdictMemo {
    fn get(&self, key: &MemoKey, now: Instant) -> Option<Option<Arc<DlpVerdict>>> {
        let (verdict, at) = self.map.get(key)?;
        (now.saturating_duration_since(*at) < MEMO_TTL).then(|| verdict.clone())
    }

    fn insert(&mut self, key: MemoKey, verdict: Option<Arc<DlpVerdict>>, now: Instant) {
        if !self.map.contains_key(&key) && self.map.len() >= MEMO_CAPACITY {
            self.map
                .retain(|_, (_, at)| now.saturating_duration_since(*at) < MEMO_TTL);
            if self.map.len() >= MEMO_CAPACITY {
                let oldest = self
                    .map
                    .iter()
                    .min_by_key(|(_, (_, at))| *at)
                    .map(|(k, _)| k.clone());
                if let Some(oldest) = oldest {
                    self.map.remove(&oldest);
                }
            }
        }
        self.map.insert(key, (verdict, now));
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.map.len()
    }
}

/// Worker-local state carried across opens.
#[derive(Debug, Default)]
pub(crate) struct OpenState {
    dedup: OpenDedup,
    memo: VerdictMemo,
}

/// What `handle_open` asks of the outside world.
pub(crate) struct Env<'a> {
    pub(crate) view: &'a dyn ProcessView,
    /// Destination of a path; `None` when it is remote.
    pub(crate) destination: fn(&Path) -> Option<Destination>,
    /// Update sequence number of an open file; `None` disables the memo.
    pub(crate) usn: fn(&File) -> Option<i64>,
}

/// One uploader open, with its path already in DOS form.
pub(crate) struct Open<'a> {
    pub(crate) pid: u32,
    pub(crate) path: &'a str,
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

    // The longest path Windows can return, in UTF-16 units.
    const MAX_UNITS: usize = 32_768;
    let handle = HANDLE(file.as_raw_handle());
    let query = |buf: &mut [u16]| {
        // FILE_NAME_NORMALIZED and VOLUME_NAME_DOS are both 0: a normalized
        // `\\?\X:\...` path.
        // SAFETY: `handle` is borrowed from `file`, which outlives the call,
        // and the call writes at most `buf.len()` units into `buf`.
        let n = unsafe { GetFinalPathNameByHandleW(handle, buf, FILE_NAME_NORMALIZED) };
        usize::try_from(n).unwrap_or(0)
    };
    // Success returns the length without the NUL (< buf.len()); a buffer
    // that is too small returns the size needed, NUL included.
    let mut buf = vec![0u16; 1024];
    let mut n = query(&mut buf);
    if n >= buf.len() && n <= MAX_UNITS {
        buf = vec![0u16; n];
        n = query(&mut buf);
    }
    (n > 0 && n < buf.len()).then(|| String::from_utf16_lossy(&buf[..n]))
}

#[cfg(not(windows))]
fn final_path(_file: &File) -> Option<String> {
    None
}

/// `USN_REASON_CLOSE`: the change session that wrote the record has ended.
const USN_REASON_CLOSE: u32 = 0x8000_0000;

/// `Usn` and `Reason` of a `USN_RECORD_V2` in `buf`, of which `returned`
/// bytes were written. `None` for a short or foreign record (the record's own
/// `RecordLength` must cover the fixed 60-byte header and fit in `returned`),
/// and for USN 0, which a file has when the change journal is not recording
/// it.
// Called only by the Windows `file_usn`; unit-tested on every OS.
#[cfg_attr(not(windows), allow(dead_code))]
fn usn_from_record(buf: &[u8], returned: usize) -> Option<(i64, u32)> {
    // RecordLength u32 @0, MajorVersion u16 @4, Usn i64 @24, Reason u32 @40;
    // the fixed header ends after FileNameOffset u16 @58.
    const HEADER_LEN: usize = 60;
    let record = buf.get(..returned)?;
    let length = u32::from_le_bytes(record.get(0..4)?.try_into().ok()?);
    let length = usize::try_from(length).ok()?;
    if !(HEADER_LEN..=returned).contains(&length) {
        return None;
    }
    let major = u16::from_le_bytes(record.get(4..6)?.try_into().ok()?);
    let usn = i64::from_le_bytes(record.get(24..32)?.try_into().ok()?);
    let reason = u32::from_le_bytes(record.get(40..44)?.try_into().ok()?);
    (major == 2 && usn > 0).then_some((usn, reason))
}

/// The USN, only once the file's last change session is closed. While a
/// writer keeps its handle open, further writes with the same reason bits
/// do not advance the USN, so it cannot vouch for the content yet.
// Called only by the Windows `file_usn`; unit-tested on every OS.
#[cfg_attr(not(windows), allow(dead_code))]
fn closed_usn(buf: &[u8], returned: usize) -> Option<i64> {
    let (usn, reason) = usn_from_record(buf, returned)?;
    (reason & USN_REASON_CLOSE != 0).then_some(usn)
}

/// The file's update sequence number from the NTFS change journal, once
/// its last change session is closed. User mode cannot set it, and it
/// advances with every new change session.
#[cfg(windows)]
fn file_usn(file: &File) -> Option<i64> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::Ioctl::{FSCTL_READ_FILE_USN_DATA, READ_FILE_USN_DATA};
    use windows::Win32::System::IO::DeviceIoControl;

    // A `USN_RECORD_V2` header (60 bytes) plus a 255-unit file name, rounded up.
    const USN_BUFFER_BYTES: usize = 1024;

    let input = READ_FILE_USN_DATA {
        MinMajorVersion: 2,
        MaxMajorVersion: 2,
    };
    let input_len = u32::try_from(std::mem::size_of::<READ_FILE_USN_DATA>()).ok()?;
    let mut out = [0u8; USN_BUFFER_BYTES];
    let out_len = u32::try_from(out.len()).ok()?;
    let mut returned = 0u32;
    // SAFETY: the handle is borrowed from `file`, which outlives the call;
    // `input` and `out` are live locals whose sizes are the lengths passed,
    // and `returned` is a live out-pointer. No OVERLAPPED: the handle is
    // synchronous.
    unsafe {
        DeviceIoControl(
            HANDLE(file.as_raw_handle()),
            FSCTL_READ_FILE_USN_DATA,
            Some((&input as *const READ_FILE_USN_DATA).cast()),
            input_len,
            Some(out.as_mut_ptr().cast()),
            out_len,
            Some(std::ptr::addr_of_mut!(returned)),
            None,
        )
    }
    .ok()?;
    closed_usn(&out, usize::try_from(returned).ok()?)
}

/// No change journal elsewhere, so the memo is never used.
#[cfg(not(windows))]
fn file_usn(_file: &File) -> Option<i64> {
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

/// Whether the opener captured at dequeue may be named in the alert after
/// classification. With a start key the capture decides: the pid now being
/// gone, the same process, or reused by another all leave the captured
/// process as the opener, so no re-query is needed. Without one the capture
/// cannot be told apart from a reused pid, so the pid must still be an
/// uploader (`requery` is called only then).
fn opener_confirmed(
    captured: &Opener,
    requery: impl FnOnce() -> Option<Opener>,
    uploaders: &[String],
) -> bool {
    captured.start_time.is_some()
        || requery().is_some_and(|now| is_uploader(file_name(&now.image), uploaders))
}

/// Classifies one uploader open and returns the alerts to write. Every skip
/// is counted; nothing here logs or returns file content.
pub(crate) fn handle_open(
    detector: &DlpDetector,
    env: &Env<'_>,
    state: &mut OpenState,
    open: Open<'_>,
    host: Option<&HostState>,
    now: Instant,
) -> Vec<Alert> {
    let counters = detector.counters();
    let uploaders = &detector.settings().uploaders;
    // One query at dequeue names the opener; an opener that exits during
    // classification still alerts.
    let Some(opener) = env
        .view
        .identity_of(open.pid)
        .filter(|o| is_uploader(file_name(&o.image), uploaders))
    else {
        debug!(target: "dlp", file = %open.path, pid = open.pid, "opener is not an uploader");
        return Vec::new();
    };
    let skipped_destination = || {
        DlpCounters::bump(&counters.skipped_destination);
        Vec::new()
    };
    // A positively remote event path is skipped before opening: a network
    // open can stall the worker.
    if (env.destination)(Path::new(open.path)).is_none() {
        return skipped_destination();
    }
    let failed = |what: &str| {
        DlpCounters::bump(&counters.uploader_open_failed);
        debug!(target: "dlp", file = %open.path, "uploader open skipped: {what}");
        Vec::new()
    };
    let Ok(file) = open_shared(Path::new(open.path)) else {
        return failed("open failed");
    };
    // From here the resolved path drives destination, filters and type.
    let resolved = final_path(&file);
    let path = resolved.as_deref().unwrap_or(open.path);
    let path = if cfg!(windows) {
        display_path(path)
    } else {
        path
    };
    let Some(destination) = (env.destination)(Path::new(path)) else {
        return skipped_destination();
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
    let Some(kind) = extract::kind_for(Path::new(path)) else {
        return Vec::new();
    };
    // Taken before the read; the memo is used only with a USN.
    let usn = (env.usn)(&file);
    let memo_key = file_identity::from_file(&file)
        .zip(usn)
        .map(|(id, usn)| (id, usn, detector.generation(), kind));
    let memoized = memo_key.as_ref().and_then(|k| state.memo.get(k, now));
    let (identity, verdict) = if let (Some(entry), Some(key)) = (memoized, &memo_key) {
        DlpCounters::bump(&counters.uploader_memo_hit);
        let Some(verdict) = entry else {
            return Vec::new();
        };
        (key.0.clone(), verdict)
    } else {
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
        let Some(after) = file_identity::from_file(&file) else {
            return failed("no file identity");
        };
        let usn_after = (env.usn)(&file);
        drop(file);
        let deadline = Instant::now() + CLASSIFY_BUDGET;
        let result = detector.classify(Some(&after), Path::new(path), &bytes, deadline);
        drop(bytes);
        // Memoize only what was read from an unchanged file.
        let memo_key = memo_key.filter(|k| k.0 == after && Some(k.1) == usn_after);
        match result {
            Ok(verdict) => {
                if let Some(key) = memo_key {
                    state.memo.insert(key, Some(Arc::clone(&verdict)), now);
                }
                (after, verdict)
            }
            Err(error) => {
                debug!(target: "dlp", file = %path, error = %error, "uploader open not classified");
                // A deadline depends on load; the other failures repeat.
                if let (Some(key), false) = (memo_key, matches!(error, ExtractError::Deadline)) {
                    state.memo.insert(key, None, now);
                }
                return Vec::new();
            }
        }
    };
    if !opener_confirmed(&opener, || env.view.identity_of(open.pid), uploaders) {
        debug!(target: "dlp", file = %path, pid = open.pid, "opener is no longer an uploader");
        return Vec::new();
    }
    let image = &opener.image;
    let hits = detector.evaluate(
        &verdict,
        Trigger::OpenedByUploader,
        path,
        Some(image),
        destination,
    );
    let image_key = image.to_ascii_lowercase();
    let start_key = opener.start_time.map(|start_time| ProcessStartKey {
        pid: open.pid,
        start_time,
    });
    let mut alerts = Vec::new();
    for hit in hits {
        let key = (identity.clone(), image_key.clone(), hit.policy_id.clone());
        if !state.dedup.should_alert(key, now) {
            continue;
        }
        let mut event = file_open_event(path, open.pid, Some(image), Platform::Windows);
        if let Some(host) = host {
            host.enrich_process_context(&mut event, start_key);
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

/// The worker loop. The thread lives for the process: `WORKER` holds the
/// sender, so the channel never disconnects. It is the only consumer, so an
/// open that stalls (for example on a slow volume) blocks every later one;
/// that shows only as `uploader_open_dropped` in the counters.
fn run(shared: &Shared, rx: &Receiver<OpenedFile>) {
    let mut state = OpenState::default();
    let mut next_refresh = Instant::now();
    loop {
        if Instant::now() >= next_refresh {
            refresh(shared);
            next_refresh = Instant::now() + PID_REFRESH;
        }
        match rx.recv_timeout(next_refresh.saturating_duration_since(Instant::now())) {
            Ok(opened) => process(shared, &mut state, &opened),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
    }
}

/// Replaces the published pid set, or keeps the previous one when the
/// process table could not be read.
fn refresh_pids(shared: &Shared, uploaders: &[String]) {
    if let Some(pids) = shared.view.uploader_pids(uploaders) {
        shared.pids.store(Arc::new(pids));
    }
}

/// Publishes a fresh uploader pid set without blocking the hook, and moves
/// the hook's drop count into the current detector's counters.
fn refresh(shared: &Shared) {
    let Some(ctx) = shared.current.load_full() else {
        shared.pids.store(Arc::default());
        return;
    };
    refresh_pids(shared, &ctx.detector.settings().uploaders);
    // Relaxed: statistics counters that order no other memory.
    let dropped = shared.dropped.swap(0, Ordering::Relaxed);
    if dropped > 0 {
        let counter = &ctx.detector.counters().uploader_open_dropped;
        counter.fetch_add(dropped, Ordering::Relaxed);
    }
}

fn process(shared: &Shared, state: &mut OpenState, opened: &OpenedFile) {
    let Some(ctx) = shared.current.load_full() else {
        return;
    };
    DlpCounters::bump(&ctx.detector.counters().uploader_open_seen);
    let path = crate::utils::convert_nt_to_dos(&opened.nt_path);
    let open = Open {
        pid: opened.pid,
        path: &path,
    };
    let env = Env {
        view: shared.view.as_ref(),
        destination: uploader_destination,
        usn: file_usn,
    };
    let host = ctx.host.upgrade();
    let alerts = handle_open(
        &ctx.detector,
        &env,
        state,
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
    refresh_pids(shared, uploaders);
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
    use std::collections::{HashSet, VecDeque};
    use std::io::Write as _;
    use std::sync::atomic::AtomicU64;
    use std::sync::mpsc::sync_channel;
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    use arc_swap::ArcSwap;

    use crate::dlp::config::load_settings;
    use crate::dlp::extract::FileKind;
    use crate::dlp::policy::{load_policies, Destination};
    use crate::dlp_hook;
    use crate::models::ecs::EcsAlert;
    use crate::models::DetectionEngine;
    use crate::utils::file_identity::synthetic;

    const POLICY: &str = "id: up\ntitle: IDs to uploader\nseverity: high\ntrigger: [opened_by_uploader]\ndestination: [fixed, removable]\ndetect:\n  thai_id: {}\n";

    fn detector_with(policy: &str) -> (Arc<DlpDetector>, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("test fixture");
        let rules = dir.path().join("rules");
        std::fs::create_dir(&rules).expect("test fixture");
        std::fs::write(rules.join("p.yml"), policy).expect("test fixture");
        let toml = dir.path().join("dlp.toml");
        std::fs::write(&toml, "policies_path = \"rules\"\n").expect("test fixture");
        let settings = load_settings(&toml).expect("test fixture");
        let set = load_policies(&settings.policies_path).expect("test fixture");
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
            w.start_file(name, SimpleFileOptions::default())
                .expect("test fixture");
            w.write_all(data.as_bytes()).expect("test fixture");
        }
        w.finish().expect("test fixture").into_inner()
    }

    /// Answers `identity_of` from a script: one answer per call, the last
    /// one repeated. The first call is the capture at dequeue, the second
    /// the re-query after classification.
    struct FakeView(Mutex<VecDeque<Option<Opener>>>);

    impl FakeView {
        fn seq(answers: Vec<Option<Opener>>) -> Self {
            Self(Mutex::new(answers.into()))
        }
    }

    impl ProcessView for FakeView {
        fn uploader_pids(&self, _uploaders: &[String]) -> Option<HashSet<u32>> {
            Some(HashSet::new())
        }
        fn identity_of(&self, _pid: u32) -> Option<Opener> {
            let mut answers = self.0.lock().expect("fake view lock");
            if answers.len() > 1 {
                answers.pop_front().flatten()
            } else {
                answers.front().cloned().flatten()
            }
        }
    }

    const CHROME: &str = r"C:\Program Files\Google\Chrome\Application\chrome.exe";
    const EDGE: &str = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe";
    const NOTEPAD: &str = r"C:\Windows\System32\notepad.exe";

    fn opener(image: &str, start_time: Option<u64>) -> Option<Opener> {
        Some(Opener {
            image: image.to_string(),
            start_time,
        })
    }

    fn fixed(_: &Path) -> Option<Destination> {
        Some(Destination::Fixed)
    }

    fn remote(_: &Path) -> Option<Destination> {
        None
    }

    fn usn_one(_: &File) -> Option<i64> {
        Some(1)
    }

    fn usn_two(_: &File) -> Option<i64> {
        Some(2)
    }

    fn no_usn(_: &File) -> Option<i64> {
        None
    }

    fn sensitive_file() -> (tempfile::TempDir, String) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("patients.xlsx");
        std::fs::write(&path, ids_xlsx()).expect("write xlsx");
        let path = path.to_str().expect("utf-8 temp path").to_string();
        (dir, path)
    }

    /// One `handle_open` call for pid 42 with the given scripted view and
    /// a constant file USN of 1.
    fn run(
        d: &DlpDetector,
        state: &mut OpenState,
        answers: Vec<Option<Opener>>,
        destination: fn(&Path) -> Option<Destination>,
        path: &str,
        now: Instant,
    ) -> Vec<Alert> {
        run_usn(d, state, answers, destination, usn_one, path, now)
    }

    fn run_usn(
        d: &DlpDetector,
        state: &mut OpenState,
        answers: Vec<Option<Opener>>,
        destination: fn(&Path) -> Option<Destination>,
        usn: fn(&File) -> Option<i64>,
        path: &str,
        now: Instant,
    ) -> Vec<Alert> {
        let view = FakeView::seq(answers);
        let env = Env {
            view: &view,
            destination,
            usn,
        };
        handle_open(d, &env, state, Open { pid: 42, path }, None, now)
    }

    fn json(alert: &Alert) -> String {
        serde_json::to_string(&EcsAlert::from(alert)).expect("serialize alert")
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
    fn verdict_memo_expires_and_is_bounded() {
        let mut memo = VerdictMemo::default();
        let t0 = Instant::now();
        let key = |n| (synthetic(n), 7i64, 1u64, FileKind::Ooxml);
        memo.insert(key(0), None, t0);
        assert!(memo.get(&key(0), t0 + Duration::from_secs(59)).is_some());
        assert!(memo.get(&key(0), t0 + Duration::from_secs(61)).is_none());
        assert!(memo
            .get(&(synthetic(0), 8, 1, FileKind::Ooxml), t0)
            .is_none());
        assert!(memo
            .get(&(synthetic(0), 7, 2, FileKind::Ooxml), t0)
            .is_none());
        assert!(memo
            .get(&(synthetic(0), 7, 1, FileKind::Plain), t0)
            .is_none());
        for n in 0..(MEMO_CAPACITY as u64 + 10) {
            memo.insert(key(n), None, t0);
        }
        assert!(memo.len() <= MEMO_CAPACITY);
    }

    #[test]
    fn handle_open_alerts_once_for_sensitive_xlsx() {
        let (d, _g) = detector_with(POLICY);
        let (_dir, path) = sensitive_file();
        let mut state = OpenState::default();
        let now = Instant::now();
        let chrome = || vec![opener(CHROME, Some(1))];
        let alerts = run(&d, &mut state, chrome(), fixed, &path, now);
        assert_eq!(alerts.len(), 1);
        let alert = &alerts[0];
        assert_eq!(alert.engine, DetectionEngine::Dlp);
        let dlp = alert
            .match_details
            .as_ref()
            .and_then(|m| m.dlp.as_ref())
            .expect("dlp details");
        assert_eq!(dlp.trigger, "opened_by_uploader");
        assert_eq!(dlp.destination, "fixed");
        assert_eq!(dlp.policy_id, "up");
        let json = json(alert);
        for i in 0..3 {
            assert!(!json.contains(&valid_id(10 + i)), "alert leaked a raw ID");
        }
        assert!(json.contains("patients.xlsx"));
        let again = run(
            &d,
            &mut state,
            chrome(),
            fixed,
            &path,
            now + Duration::from_secs(5),
        );
        assert!(again.is_empty(), "second open within 10 min must not alert");
    }

    #[test]
    fn handle_open_alerts_when_uploader_exited_before_classify() {
        let (d, _g) = detector_with(POLICY);
        let (_dir, path) = sensitive_file();
        let mut state = OpenState::default();
        let answers = vec![opener(CHROME, Some(1)), None];
        let alerts = run(&d, &mut state, answers, fixed, &path, Instant::now());
        assert_eq!(alerts.len(), 1, "an exited opener must still alert");
        assert!(json(&alerts[0]).contains("chrome.exe"));
    }

    #[test]
    fn handle_open_attributes_captured_opener_after_pid_reuse() {
        let (d, _g) = detector_with(POLICY);
        let (_dir, path) = sensitive_file();
        let mut state = OpenState::default();
        let answers = vec![opener(CHROME, Some(1)), opener(NOTEPAD, Some(2))];
        let alerts = run(&d, &mut state, answers, fixed, &path, Instant::now());
        assert_eq!(alerts.len(), 1);
        let json = json(&alerts[0]);
        assert!(json.contains("chrome.exe") && !json.contains("notepad.exe"));
    }

    #[test]
    fn handle_open_without_start_key_falls_back_to_recheck() {
        let (d, _g) = detector_with(POLICY);
        let (_dir, path) = sensitive_file();
        let gone = vec![opener(CHROME, None), None];
        let alerts = run(
            &d,
            &mut OpenState::default(),
            gone,
            fixed,
            &path,
            Instant::now(),
        );
        assert!(alerts.is_empty());
        let still = vec![opener(CHROME, None), opener(CHROME, None)];
        let alerts = run(
            &d,
            &mut OpenState::default(),
            still,
            fixed,
            &path,
            Instant::now(),
        );
        assert_eq!(alerts.len(), 1);
    }

    #[test]
    fn handle_open_skips_pid_no_longer_uploader() {
        let (d, _g) = detector_with(POLICY);
        let (_dir, path) = sensitive_file();
        let mut state = OpenState::default();
        let reused = vec![opener(NOTEPAD, Some(2))];
        assert!(run(&d, &mut state, reused, fixed, &path, Instant::now()).is_empty());
        let gone = vec![None];
        assert!(run(&d, &mut state, gone, fixed, &path, Instant::now()).is_empty());
        assert_eq!(
            d.counters().snapshot().scanned,
            0,
            "a non-uploader at dequeue is dropped before reading"
        );
    }

    #[test]
    fn handle_open_skips_non_local_destination() {
        let (d, _g) = detector_with(POLICY);
        let (_dir, path) = sensitive_file();
        let mut state = OpenState::default();
        let answers = vec![opener(CHROME, Some(1))];
        let alerts = run(&d, &mut state, answers, remote, &path, Instant::now());
        assert!(alerts.is_empty());
        let s = d.counters().snapshot();
        assert_eq!(s.skipped_destination, 1);
        assert_eq!(s.scanned, 0, "a remote file must not be read");
    }

    #[test]
    fn unresolvable_destination_still_classifies() {
        let (d, _g) = detector_with(POLICY);
        let (_dir, path) = sensitive_file();
        let mut state = OpenState::default();
        let answers = vec![opener(CHROME, Some(1))];
        let real = crate::dlp::destination::uploader_destination;
        let alerts = run(&d, &mut state, answers, real, &path, Instant::now());
        assert_eq!(alerts.len(), 1, "an unknown volume type fails closed");
        let dlp = alerts[0]
            .match_details
            .as_ref()
            .and_then(|m| m.dlp.as_ref())
            .expect("dlp details");
        assert_eq!(dlp.destination, "fixed");
    }

    #[test]
    fn handle_open_counts_unreadable_file() {
        let (d, g) = detector_with(POLICY);
        let missing = g.path().join("gone.xlsx");
        let missing = missing.to_str().expect("utf-8 temp path");
        let mut state = OpenState::default();
        let answers = vec![opener(CHROME, Some(1))];
        assert!(run(&d, &mut state, answers, fixed, missing, Instant::now()).is_empty());
        assert_eq!(d.counters().snapshot().uploader_open_failed, 1);
    }

    #[test]
    fn repeat_open_of_same_identity_skips_reread() {
        let (d, _g) = detector_with(POLICY);
        let (_dir, path) = sensitive_file();
        let mut state = OpenState::default();
        let now = Instant::now();
        let first = run(
            &d,
            &mut state,
            vec![opener(CHROME, Some(1))],
            fixed,
            &path,
            now,
        );
        assert_eq!(first.len(), 1);
        assert_eq!(d.counters().snapshot().uploader_memo_hit, 0);
        let edge = run(
            &d,
            &mut state,
            vec![opener(EDGE, Some(2))],
            fixed,
            &path,
            now,
        );
        assert_eq!(edge.len(), 1, "a different uploader must still alert");
        assert_eq!(d.counters().snapshot().uploader_memo_hit, 1);
        let repeat = run(
            &d,
            &mut state,
            vec![opener(CHROME, Some(1))],
            fixed,
            &path,
            now,
        );
        assert!(repeat.is_empty());
        assert_eq!(d.counters().snapshot().uploader_memo_hit, 2);
    }

    #[test]
    fn changed_size_or_mtime_rereads() {
        let (d, _g) = detector_with(POLICY);
        let (_dir, path) = sensitive_file();
        let mut state = OpenState::default();
        let now = Instant::now();
        let chrome = || vec![opener(CHROME, Some(1))];
        assert_eq!(run(&d, &mut state, chrome(), fixed, &path, now).len(), 1);
        let mut grown = ids_xlsx();
        grown.extend_from_slice(b"trailing");
        std::fs::write(&path, grown).expect("rewrite larger");
        run(&d, &mut state, chrome(), fixed, &path, now);
        assert_eq!(d.counters().snapshot().uploader_memo_hit, 0, "size change");
        let file = std::fs::File::options()
            .write(true)
            .open(&path)
            .expect("open for set_modified");
        let old = std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
        file.set_modified(old).expect("set mtime");
        drop(file);
        run(&d, &mut state, chrome(), fixed, &path, now);
        assert_eq!(d.counters().snapshot().uploader_memo_hit, 0, "mtime change");
        run(&d, &mut state, chrome(), fixed, &path, now);
        assert_eq!(
            d.counters().snapshot().uploader_memo_hit,
            1,
            "unchanged file"
        );
    }

    #[test]
    fn memo_requires_usn() {
        let (d, _g) = detector_with(POLICY);
        let (_dir, path) = sensitive_file();
        let mut state = OpenState::default();
        let now = Instant::now();
        let chrome = || vec![opener(CHROME, Some(1))];
        let first = run_usn(&d, &mut state, chrome(), fixed, no_usn, &path, now);
        assert_eq!(first.len(), 1);
        run_usn(&d, &mut state, chrome(), fixed, no_usn, &path, now);
        assert_eq!(d.counters().snapshot().uploader_memo_hit, 0);
        assert_eq!(state.memo.len(), 0, "nothing is memoized without a USN");
    }

    #[test]
    fn usn_change_rereads_even_with_same_metadata() {
        let (d, _g) = detector_with(POLICY);
        let (_dir, path) = sensitive_file();
        let mut state = OpenState::default();
        let now = Instant::now();
        let chrome = || vec![opener(CHROME, Some(1))];
        run_usn(&d, &mut state, chrome(), fixed, usn_one, &path, now);
        run_usn(&d, &mut state, chrome(), fixed, usn_two, &path, now);
        assert_eq!(
            d.counters().snapshot().uploader_memo_hit,
            0,
            "a new USN must re-read even when size and times match"
        );
        run_usn(&d, &mut state, chrome(), fixed, usn_two, &path, now);
        assert_eq!(d.counters().snapshot().uploader_memo_hit, 1);
    }

    #[test]
    fn same_usn_hits_memo() {
        let (d, _g) = detector_with(POLICY);
        let (_dir, path) = sensitive_file();
        let mut state = OpenState::default();
        let now = Instant::now();
        let first = run_usn(
            &d,
            &mut state,
            vec![opener(CHROME, Some(1))],
            fixed,
            usn_two,
            &path,
            now,
        );
        assert_eq!(first.len(), 1);
        let edge = run_usn(
            &d,
            &mut state,
            vec![opener(EDGE, Some(2))],
            fixed,
            usn_two,
            &path,
            now,
        );
        assert_eq!(edge.len(), 1);
        assert_eq!(d.counters().snapshot().uploader_memo_hit, 1);
    }

    /// A 64-byte `USN_RECORD_V2` with the given fields.
    fn usn_record(length: u32, major: u16, usn: i64, reason: u32) -> Vec<u8> {
        let mut record = vec![0u8; 64];
        record[0..4].copy_from_slice(&length.to_le_bytes());
        record[4..6].copy_from_slice(&major.to_le_bytes());
        record[24..32].copy_from_slice(&usn.to_le_bytes());
        record[40..44].copy_from_slice(&reason.to_le_bytes());
        record
    }

    const CLOSED: u32 = USN_REASON_CLOSE | 0x1;

    #[test]
    fn usn_from_record_reads_reason_and_validates_length() {
        let good = usn_record(64, 2, 0x1234, CLOSED);
        assert_eq!(usn_from_record(&good, 64), Some((0x1234, CLOSED)));
        assert_eq!(usn_from_record(&[], 0), None);
        assert_eq!(usn_from_record(&good, 31), None, "short buffer");
        assert_eq!(usn_from_record(&good, 200), None, "returned beyond buffer");
        let tiny = usn_record(59, 2, 0x1234, CLOSED);
        assert_eq!(
            usn_from_record(&tiny, 64),
            None,
            "RecordLength below header"
        );
        let long = usn_record(65, 2, 0x1234, CLOSED);
        assert_eq!(
            usn_from_record(&long, 64),
            None,
            "RecordLength beyond returned"
        );
        let v3 = usn_record(64, 3, 0x1234, CLOSED);
        assert_eq!(usn_from_record(&v3, 64), None, "only V2 was requested");
        let unjournaled = usn_record(64, 2, 0, CLOSED);
        assert_eq!(usn_from_record(&unjournaled, 64), None, "journal inactive");
        let open = usn_record(64, 2, 0x1234, 0x1);
        assert_eq!(usn_from_record(&open, 64), Some((0x1234, 0x1)));
        assert_eq!(closed_usn(&open, 64), None, "change session still open");
        assert_eq!(closed_usn(&good, 64), Some(0x1234));
    }

    fn usn_session_open(_: &File) -> Option<i64> {
        closed_usn(&usn_record(64, 2, 0x1234, 0x1), 64)
    }

    fn usn_session_closed(_: &File) -> Option<i64> {
        closed_usn(&usn_record(64, 2, 0x1234, CLOSED), 64)
    }

    #[test]
    fn open_change_session_disables_memo() {
        let (d, _g) = detector_with(POLICY);
        let (_dir, path) = sensitive_file();
        let now = Instant::now();
        let chrome = || vec![opener(CHROME, Some(1))];
        let mut state = OpenState::default();
        run_usn(
            &d,
            &mut state,
            chrome(),
            fixed,
            usn_session_open,
            &path,
            now,
        );
        run_usn(
            &d,
            &mut state,
            chrome(),
            fixed,
            usn_session_open,
            &path,
            now,
        );
        assert_eq!(d.counters().snapshot().uploader_memo_hit, 0);
        assert_eq!(
            state.memo.len(),
            0,
            "an open change session is never memoized"
        );
        let mut state = OpenState::default();
        run_usn(
            &d,
            &mut state,
            chrome(),
            fixed,
            usn_session_closed,
            &path,
            now,
        );
        run_usn(
            &d,
            &mut state,
            chrome(),
            fixed,
            usn_session_closed,
            &path,
            now,
        );
        assert_eq!(d.counters().snapshot().uploader_memo_hit, 1);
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
            self.0.lock().expect("capture lock").extend_from_slice(b);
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
        String::from_utf8_lossy(&cap.0.lock().expect("capture lock")).to_string()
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

    /// Answers `uploader_pids` from a script; `None` is a failed snapshot.
    struct PidScript(Mutex<VecDeque<Option<HashSet<u32>>>>);

    impl ProcessView for PidScript {
        fn uploader_pids(&self, _uploaders: &[String]) -> Option<HashSet<u32>> {
            self.0
                .lock()
                .expect("pid script lock")
                .pop_front()
                .flatten()
        }
        fn identity_of(&self, _pid: u32) -> Option<Opener> {
            None
        }
    }

    #[test]
    fn failed_process_snapshot_keeps_the_previous_pid_set() {
        let view = PidScript(Mutex::new(
            vec![Some(HashSet::from([4, 8])), None, Some(HashSet::new())].into(),
        ));
        let shared = Shared {
            pids: Arc::default(),
            dropped: Arc::default(),
            current: Arc::default(),
            view: Arc::new(view),
        };
        refresh_pids(&shared, &[]);
        assert_eq!(**shared.pids.load(), HashSet::from([4, 8]));
        refresh_pids(&shared, &[]);
        assert_eq!(**shared.pids.load(), HashSet::from([4, 8]), "failure");
        refresh_pids(&shared, &[]);
        assert!(shared.pids.load().is_empty(), "a real empty answer applies");
    }
}
