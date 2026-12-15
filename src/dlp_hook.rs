//! File-open hook for DLP uploader apps (softnix-dlp).
//!
//! `file_opened` runs on the Windows ETW decode path for every file open on the
//! machine. It must never block, never panic and never allocate before a
//! candidate is queued. When nothing is registered it costs one atomic load.
//! This module imports nothing from the crate.

use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError};
use std::sync::Arc;

use arc_swap::{ArcSwap, ArcSwapOption};

/// Which opens are worth queueing for classification.
pub struct OpenFilter {
    /// Lower-case extensions without the dot.
    pub extensions: Vec<String>,
    /// Lower-case prefixes of the volume-relative path that exclude it, e.g.
    /// `\\windows\\`. Anchored so a user folder of the same name is not excluded.
    pub root_prefixes: Vec<String>,
    /// Lower-case prefixes of the path after `\\users\\<name>` that exclude it,
    /// e.g. `\\appdata\\local\\google\\chrome\\user data\\`.
    pub profile_prefixes: Vec<String>,
}

/// A file an uploader app opened.
pub struct OpenedFile {
    pub pid: u32,
    pub nt_path: String,
}

struct Registration {
    pids: Arc<ArcSwap<HashSet<u32>>>,
    filter: OpenFilter,
    tx: SyncSender<OpenedFile>,
    dropped: Arc<AtomicU64>,
}

static REGISTRATION: ArcSwapOption<Registration> = ArcSwapOption::const_empty();

/// Installs the hook, replacing any earlier registration.
pub fn register(
    pids: Arc<ArcSwap<HashSet<u32>>>,
    filter: OpenFilter,
    tx: SyncSender<OpenedFile>,
    dropped: Arc<AtomicU64>,
) {
    REGISTRATION.store(Some(Arc::new(Registration {
        pids,
        filter,
        tx,
        dropped,
    })));
}

/// Removes the hook; `file_opened` returns after one atomic load again.
pub fn unregister() {
    REGISTRATION.store(None);
}

/// Extension of the final path component, without the dot.
fn extension(path: &str) -> Option<&str> {
    // Scan bytes backwards to the last '.' before any separator; both are
    // ASCII, so the split points are always char boundaries.
    let bytes = path.as_bytes();
    let mut i = bytes.len();
    while i > 0 {
        i -= 1;
        match bytes[i] {
            b'.' => return path.get(i + 1..),
            b'\\' | b'/' => return None,
            _ => {}
        }
    }
    None
}

/// ASCII-case-insensitive prefix test; `prefix` is lower-case ASCII, so a
/// byte-wise comparison is correct on UTF-8 text.
fn starts_with_ci(s: &str, prefix: &str) -> bool {
    s.as_bytes()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}

/// The path below the volume, starting at its leading backslash. Unknown
/// shapes (UNC, `\Device\Mup`) yield `None`, so no exclusion applies and the
/// file is classified.
fn volume_relative(path: &str) -> Option<&str> {
    if starts_with_ci(path, "\\device\\") {
        let rest = &path["\\device\\".len()..];
        let end = rest.find('\\')?;
        if end == 0 || rest[..end].eq_ignore_ascii_case("mup") {
            return None;
        }
        return Some(&rest[end..]);
    }
    let drive = if starts_with_ci(path, "\\??\\") {
        &path[4..]
    } else {
        path
    };
    match drive.as_bytes() {
        [letter, b':', b'\\', ..] if letter.is_ascii_alphabetic() => Some(&drive[2..]),
        _ => None,
    }
}

fn is_ignored(filter: &OpenFilter, path: &str) -> bool {
    let Some(rel) = volume_relative(path) else {
        return false;
    };
    if filter.root_prefixes.iter().any(|p| starts_with_ci(rel, p)) {
        return true;
    }
    if !starts_with_ci(rel, "\\users\\") {
        return false;
    }
    let after_users = &rel["\\users\\".len()..];
    let Some(end) = after_users.find('\\') else {
        return false;
    };
    let in_profile = &after_users[end..];
    filter
        .profile_prefixes
        .iter()
        .any(|p| starts_with_ci(in_profile, p))
}

/// Called for every file open. Allocation-free until a candidate is queued.
pub fn file_opened(pid: u32, nt_path: Option<&str>) {
    let guard = REGISTRATION.load();
    let Some(reg) = guard.as_ref() else {
        return;
    };
    if !reg.pids.load().contains(&pid) {
        return;
    }
    let Some(path) = nt_path else {
        return;
    };
    let Some(ext) = extension(path) else {
        return;
    };
    if !reg
        .filter
        .extensions
        .iter()
        .any(|e| e.eq_ignore_ascii_case(ext))
    {
        return;
    }
    if is_ignored(&reg.filter, path) {
        return;
    }
    match reg.tx.try_send(OpenedFile {
        pid,
        nt_path: path.to_owned(),
    }) {
        Ok(()) => {}
        Err(TrySendError::Full(_)) => {
            // Relaxed: a statistics counter that orders no other memory.
            reg.dropped.fetch_add(1, Ordering::Relaxed);
        }
        Err(TrySendError::Disconnected(_)) => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::{sync_channel, Receiver};
    use std::sync::Mutex;

    // The registration is process-wide; tests that touch it run one at a time.
    static SERIAL: Mutex<()> = Mutex::new(());

    const SENSITIVE: &str = r"\Device\HarddiskVolume3\Users\a\Documents\patients.xlsx";

    fn setup(cap: usize, pids: &[u32]) -> (Receiver<OpenedFile>, Arc<AtomicU64>) {
        let (tx, rx) = sync_channel(cap);
        let dropped = Arc::new(AtomicU64::new(0));
        let set: HashSet<u32> = pids.iter().copied().collect();
        register(
            Arc::new(ArcSwap::from_pointee(set)),
            OpenFilter {
                extensions: vec!["xlsx".into(), "docx".into()],
                root_prefixes: vec!["\\windows\\".into(), "\\program files\\".into()],
                profile_prefixes: vec!["\\appdata\\local\\google\\chrome\\user data\\".into()],
            },
            tx,
            dropped.clone(),
        );
        (rx, dropped)
    }

    #[test]
    fn unregistered_returns_without_sending() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        unregister();
        file_opened(1, Some(SENSITIVE));
        let (rx, _d) = setup(4, &[1]);
        unregister();
        file_opened(1, Some(SENSITIVE));
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn non_uploader_pid_ignored() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let (rx, _d) = setup(4, &[1]);
        file_opened(2, Some(SENSITIVE));
        unregister();
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn uploader_sensitive_extension_sent() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let (rx, _d) = setup(4, &[1]);
        file_opened(1, Some(SENSITIVE));
        file_opened(1, Some(&SENSITIVE.to_uppercase()));
        file_opened(1, None);
        file_opened(1, Some(r"\Device\HarddiskVolume3\dir.xlsx\noext"));
        file_opened(1, Some(r"\Device\HarddiskVolume3\a\b.png"));
        unregister();
        let got = rx.try_recv().expect("sent");
        assert_eq!((got.pid, got.nt_path.as_str()), (1, SENSITIVE));
        assert!(rx.try_recv().is_ok()); // upper-case variant
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn browser_cache_and_profile_ignored() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let (rx, _d) = setup(4, &[1]);
        let base = r"\Device\HarddiskVolume3\Users\a\AppData\Local\Google\Chrome\User Data\Default";
        file_opened(1, Some(&format!(r"{base}\Cache\f_000123.xlsx")));
        file_opened(1, Some(&format!(r"{base}\History")));
        file_opened(1, Some(r"\Device\HarddiskVolume3\Windows\x.docx"));
        unregister();
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn full_channel_counts_drop() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let (rx, dropped) = setup(1, &[1]);
        file_opened(1, Some(SENSITIVE));
        file_opened(1, Some(SENSITIVE));
        unregister();
        assert_eq!(dropped.load(Ordering::Relaxed), 1);
        assert!(rx.try_recv().is_ok());
    }

    fn sent(path: &str) -> bool {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let (rx, _d) = setup(4, &[1]);
        file_opened(1, Some(path));
        unregister();
        rx.try_recv().is_ok()
    }

    #[test]
    fn nested_windows_folder_in_documents_is_not_ignored() {
        assert!(sent(
            r"\Device\HarddiskVolume3\Users\a\Documents\windows\patients.xlsx"
        ));
    }

    #[test]
    fn program_files_lookalike_is_not_ignored() {
        assert!(sent(
            r"\Device\HarddiskVolume3\Users\a\Desktop\program files backup\p.xlsx"
        ));
    }

    #[test]
    fn system_windows_dir_ignored() {
        assert!(!sent(r"\Device\HarddiskVolume3\Windows\Temp\x.xlsx"));
        assert!(!sent(r"C:\Windows\Temp\x.xlsx"));
        assert!(!sent(r"\??\C:\Program Files\App\x.xlsx"));
    }

    #[test]
    fn profile_lookalike_outside_users_not_ignored() {
        assert!(sent(
            r"\Device\HarddiskVolume3\Data\AppData\Local\Google\Chrome\User Data\x.xlsx"
        ));
    }

    #[test]
    fn unknown_shapes_are_not_excluded() {
        assert!(sent(r"\Device\Mup\srv\Windows\x.xlsx"));
        assert!(sent(r"relative\Windows\x.xlsx"));
    }

    #[test]
    fn volume_relative_shapes() {
        assert_eq!(
            volume_relative(r"\Device\HarddiskVolume3\a\b"),
            Some(r"\a\b")
        );
        assert_eq!(volume_relative(r"\??\C:\a"), Some(r"\a"));
        assert_eq!(volume_relative(r"d:\a"), Some(r"\a"));
        assert_eq!(volume_relative(r"\Device\Mup\x\y"), None);
        assert_eq!(volume_relative("\\Device\\HarddiskVolume3"), None);
    }
}
