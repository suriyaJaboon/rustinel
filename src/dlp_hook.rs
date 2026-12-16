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
///
/// Every entry in every list must be non-empty lower-case ASCII: an empty
/// entry would disable a check (the caller validates).
#[derive(Debug, Clone)]
pub struct OpenFilter {
    /// Lower-case extensions without the dot.
    pub extensions: Vec<String>,
    /// Lower-case prefixes of the volume-relative path that exclude it, e.g.
    /// `\\windows\\`. Anchored so a user folder of the same name is not excluded.
    pub root_prefixes: Vec<String>,
    /// Lower-case prefixes of the path after `\\users\\<name>` that exclude it,
    /// e.g. `\\appdata\\local\\google\\chrome\\user data\\`.
    pub profile_prefixes: Vec<String>,
    /// Lower-case spellings of the system volume, e.g. `\\device\\harddiskvolume3`,
    /// `\\??\\c:`, `c:`. Exclusions apply only to paths on these volumes; an
    /// empty list excludes nothing.
    pub system_volume_prefixes: Vec<String>,
}

/// A file an uploader app opened.
#[derive(Debug)]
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

/// The registration is process-wide: every test that registers, unregisters
/// or asserts on what `file_opened` queues holds this lock.
#[cfg(test)]
pub(crate) static TEST_SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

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

/// Extension of the final path component, without the dot, and whether the
/// component looks like an 8.3 short name (`NAME~1.EXT`).
///
/// An NTFS alternate-data-stream suffix (`:stream`) is cut off first, then
/// trailing dots and spaces (which Windows ignores) are trimmed.
fn extension(path: &str) -> Option<(&str, bool)> {
    // The separators, ':', '.', '~' and ' ' are all ASCII, so every split
    // point is a char boundary.
    let name = match path.rfind(['\\', '/']) {
        Some(i) => &path[i + 1..],
        None => path,
    };
    let name = match name.find(':') {
        Some(i) => &name[..i],
        None => name,
    };
    let name = name.trim_end_matches(['.', ' ']);
    let dot = name.rfind('.')?;
    let (base, ext) = (&name[..dot], &name[dot + 1..]);
    let short = (1..=3).contains(&ext.len()) && has_tilde_digit(base);
    Some((ext, short))
}

fn has_tilde_digit(base: &str) -> bool {
    base.as_bytes()
        .windows(2)
        .any(|w| w[0] == b'~' && w[1].is_ascii_digit())
}

/// Whether `ext` (from the path) is one of the listed extensions. A short-name
/// extension also matches any listed extension it is a prefix of, because
/// `PATIEN~1.XLS` may be `patients.xlsx`; that fails toward classifying.
fn extension_listed(listed: &[String], ext: &str, short: bool) -> bool {
    listed.iter().any(|e| {
        e.eq_ignore_ascii_case(ext)
            || (short
                && e.as_bytes()
                    .get(..ext.len())
                    .is_some_and(|head| head.eq_ignore_ascii_case(ext.as_bytes())))
    })
}

/// ASCII-case-insensitive prefix test; `prefix` is lower-case ASCII, so a
/// byte-wise comparison is correct on UTF-8 text.
fn starts_with_ci(s: &str, prefix: &str) -> bool {
    s.as_bytes()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}

fn all_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// The path below the volume, starting at its leading backslash. Only local
/// volume shapes are recognised: `\Device\HarddiskVolume<n>\`,
/// `\Device\HarddiskVolumeShadowCopy<n>\`, `\??\X:\` and `X:\`. Every other
/// `\Device\<name>\` (Mup, LanmanRedirector, ...) and unknown shapes yield
/// `None`, so no exclusion applies and the file is classified.
fn volume_relative(path: &str) -> Option<&str> {
    const DEVICE: &str = "\\device\\";
    if starts_with_ci(path, DEVICE) {
        let rest = &path[DEVICE.len()..];
        let end = rest.find('\\')?;
        let name = &rest[..end];
        let digits = if starts_with_ci(name, "harddiskvolumeshadowcopy") {
            &name["harddiskvolumeshadowcopy".len()..]
        } else if starts_with_ci(name, "harddiskvolume") {
            &name["harddiskvolume".len()..]
        } else {
            return None;
        };
        return all_digits(digits).then(|| &rest[end..]);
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

/// Whether `path` is on a listed system volume (the prefix followed by `\`).
fn on_system_volume(filter: &OpenFilter, path: &str) -> bool {
    filter
        .system_volume_prefixes
        .iter()
        .any(|v| starts_with_ci(path, v) && path.as_bytes().get(v.len()) == Some(&b'\\'))
}

fn is_ignored(filter: &OpenFilter, path: &str) -> bool {
    if !on_system_volume(filter, path) {
        return false;
    }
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
    let Some((ext, short)) = extension(path) else {
        return;
    };
    if !extension_listed(&reg.filter.extensions, ext, short) {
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
        // A dead consumer is as visible as a full queue.
        Err(TrySendError::Disconnected(_)) => {
            reg.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::TEST_SERIAL as SERIAL;
    use super::*;
    use std::sync::mpsc::{sync_channel, Receiver};

    const SENSITIVE: &str = r"\Device\HarddiskVolume3\Users\a\Documents\patients.xlsx";

    fn filter() -> OpenFilter {
        OpenFilter {
            extensions: vec!["xlsx".into(), "docx".into()],
            root_prefixes: vec!["\\program files\\".into(), "\\program files (x86)\\".into()],
            profile_prefixes: vec![],
            system_volume_prefixes: vec![
                "\\device\\harddiskvolume3".into(),
                "\\??\\c:".into(),
                "c:".into(),
            ],
        }
    }

    fn setup_with(
        cap: usize,
        pids: &[u32],
        filter: OpenFilter,
    ) -> (Receiver<OpenedFile>, Arc<AtomicU64>) {
        let (tx, rx) = sync_channel(cap);
        let dropped = Arc::new(AtomicU64::new(0));
        let set: HashSet<u32> = pids.iter().copied().collect();
        register(
            Arc::new(ArcSwap::from_pointee(set)),
            filter,
            tx,
            dropped.clone(),
        );
        (rx, dropped)
    }

    fn setup(cap: usize, pids: &[u32]) -> (Receiver<OpenedFile>, Arc<AtomicU64>) {
        setup_with(cap, pids, filter())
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
        let mut f = filter();
        f.profile_prefixes = vec!["\\appdata\\local\\google\\chrome\\user data\\".into()];
        let (rx, _d) = setup_with(4, &[1], f);
        let base = r"\Device\HarddiskVolume3\Users\a\AppData\Local\Google\Chrome\User Data\Default";
        file_opened(1, Some(&format!(r"{base}\Cache\f_000123.xlsx")));
        file_opened(1, Some(&format!(r"{base}\History")));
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
    fn windows_temp_is_not_ignored() {
        assert!(sent(r"\Device\HarddiskVolume3\Windows\Temp\x.xlsx"));
    }

    #[test]
    fn program_files_on_other_volume_is_not_ignored() {
        assert!(sent(r"\Device\HarddiskVolume5\Program Files\x.xlsx"));
    }

    #[test]
    fn program_files_on_system_volume_ignored() {
        assert!(!sent(r"\Device\HarddiskVolume3\Program Files\App\x.xlsx"));
        assert!(!sent(r"C:\Program Files (x86)\App\x.xlsx"));
        assert!(!sent(r"\??\C:\Program Files\App\x.xlsx"));
    }

    #[test]
    fn redirector_paths_not_excluded() {
        assert!(sent(
            r"\Device\LanmanRedirector\srv\share\Program Files\x.xlsx"
        ));
    }

    #[test]
    fn empty_system_volume_list_excludes_nothing() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let mut f = filter();
        f.system_volume_prefixes.clear();
        let (rx, _d) = setup_with(4, &[1], f);
        file_opened(1, Some(r"\Device\HarddiskVolume3\Program Files\x.xlsx"));
        unregister();
        assert!(rx.try_recv().is_ok());
    }

    #[test]
    fn ads_suffix_uses_real_extension() {
        assert!(sent(r"\Device\HarddiskVolume3\a\b.xlsx::$DATA"));
        assert!(!sent(r"\Device\HarddiskVolume3\a\x.txt:y.xlsx"));
    }

    #[test]
    fn trailing_dot_and_space_trimmed() {
        assert!(sent(r"\Device\HarddiskVolume3\a\b.xlsx. "));
        assert!(sent(r"\Device\HarddiskVolume3\a\b.xlsx.."));
    }

    #[test]
    fn short_name_matches_long_extension() {
        assert!(sent(r"\Device\HarddiskVolume3\a\PATIEN~1.XLS"));
        assert!(sent(r"\Device\HarddiskVolume3\a\PATIEN~1.DOC"));
        assert!(!sent(r"\Device\HarddiskVolume3\a\PATIEN~1.PNG"));
        assert!(!sent(r"\Device\HarddiskVolume3\a\patients.xls"));
    }

    #[test]
    fn disconnected_consumer_counts_drop() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let (rx, dropped) = setup(1, &[1]);
        drop(rx);
        file_opened(1, Some(SENSITIVE));
        unregister();
        assert_eq!(dropped.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn profile_prefix_mechanism() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let mut f = filter();
        f.profile_prefixes = vec!["\\appdata\\x\\".into()];
        assert!(is_ignored(
            &f,
            r"\Device\HarddiskVolume3\Users\a\AppData\X\f"
        ));
        assert!(!is_ignored(&f, r"\Device\HarddiskVolume3\Data\AppData\X\f"));
    }

    #[test]
    fn profile_lookalike_outside_users_not_ignored() {
        assert!(sent(
            r"\Device\HarddiskVolume3\Data\AppData\Local\Google\Chrome\User Data\x.xlsx"
        ));
    }

    #[test]
    fn unknown_shapes_are_not_excluded() {
        assert!(sent(r"\Device\Mup\srv\Program Files\x.xlsx"));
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
        assert_eq!(volume_relative(r"\Device\LanmanRedirector\x\y"), None);
        assert_eq!(volume_relative(r"\Device\HarddiskVolumeX\y"), None);
        assert_eq!(
            volume_relative(r"\Device\HarddiskVolumeShadowCopy12\y"),
            Some(r"\y")
        );
        assert_eq!(volume_relative("\\Device\\HarddiskVolume3"), None);
    }
}
