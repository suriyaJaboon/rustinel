//! Destination volume classification (Windows drive types).

use std::path::Path;

use super::policy::Destination;

/// Maps a Win32 `GetDriveTypeW` result: 2 removable, 3 fixed, 6 RAM disk
/// (treated as fixed); everything else is `Any`.
pub(crate) fn destination_from_drive_type(kind: u32) -> Destination {
    match kind {
        2 => Destination::Removable,
        3 | 6 => Destination::Fixed,
        _ => Destination::Any,
    }
}

/// `DRIVE_REMOTE` from `GetDriveTypeW`.
const DRIVE_REMOTE: u32 = 4;

/// The `GetDriveTypeW` type of the volume that holds `path` (drive letter,
/// volume GUID or folder mount point); `None` when it cannot be resolved.
#[cfg(windows)]
fn drive_type(path: &Path) -> Option<u32> {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{GetDriveTypeW, GetVolumePathNameW};

    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut root = [0u16; 261];
    // SAFETY: `wide` is NUL-terminated and `root` is a writable buffer; both
    // outlive the call.
    unsafe { GetVolumePathNameW(PCWSTR(wide.as_ptr()), &mut root) }.ok()?;
    // SAFETY: `GetVolumePathNameW` NUL-terminates `root` on success.
    Some(unsafe { GetDriveTypeW(PCWSTR(root.as_ptr())) })
}

/// Drive types exist only on Windows.
#[cfg(not(windows))]
fn drive_type(_path: &Path) -> Option<u32> {
    None
}

/// The policy destination of a written file. Resolution failure yields
/// `Any`; on other hosts it is always `Any`.
pub(crate) fn destination_of(path: &Path) -> Destination {
    drive_type(path).map_or(Destination::Any, destination_from_drive_type)
}

/// ASCII-case-insensitive prefix test.
fn starts_with_ci(s: &str, prefix: &str) -> bool {
    s.as_bytes()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}

/// UNC paths (`\\srv\share`, `\\?\UNC\...`) and the network redirector
/// devices. `\\?\X:` and `\\.\X:` are local.
fn is_remote_path(path: &str) -> bool {
    const REMOTE: [&str; 3] = [r"\\?\unc\", r"\device\mup\", r"\device\lanmanredirector\"];
    REMOTE.iter().any(|p| starts_with_ci(path, p))
        || (path.starts_with(r"\\") && !path.starts_with(r"\\?\") && !path.starts_with(r"\\.\"))
}

/// Maps a drive type for an uploader open. Only a positively remote volume
/// is skipped (`None`); unknown and unresolved volumes fail closed as
/// `Fixed`, so a volume we cannot classify is still scanned.
pub(crate) fn uploader_destination_from_drive_type(kind: Option<u32>) -> Option<Destination> {
    match kind {
        Some(DRIVE_REMOTE) => None,
        Some(2) => Some(Destination::Removable),
        _ => Some(Destination::Fixed),
    }
}

/// The destination of a file an uploader opened; `None` when it is remote.
pub(crate) fn uploader_destination(path: &Path) -> Option<Destination> {
    if path.to_str().is_some_and(is_remote_path) {
        return None;
    }
    uploader_destination_from_drive_type(drive_type(path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drive_type_mapping() {
        assert_eq!(destination_from_drive_type(2), Destination::Removable);
        assert_eq!(destination_from_drive_type(3), Destination::Fixed);
        assert_eq!(destination_from_drive_type(6), Destination::Fixed);
        for other in [0, 1, 4, 5, 99] {
            assert_eq!(destination_from_drive_type(other), Destination::Any);
        }
    }

    #[test]
    fn uploader_destination_fails_closed() {
        let map = uploader_destination_from_drive_type;
        assert_eq!(map(Some(4)), None, "DRIVE_REMOTE is skipped");
        assert_eq!(map(Some(2)), Some(Destination::Removable));
        assert_eq!(map(Some(3)), Some(Destination::Fixed));
        for unknown in [None, Some(0), Some(1), Some(5), Some(6), Some(99)] {
            assert_eq!(map(unknown), Some(Destination::Fixed), "{unknown:?}");
        }
    }

    #[test]
    fn remote_paths_are_recognised() {
        for remote in [
            r"\\srv\share\x.xlsx",
            r"\\?\UNC\srv\share\x.xlsx",
            r"\\?\unc\srv\share\x.xlsx",
            r"\Device\Mup\srv\share\x.xlsx",
            r"\device\lanmanredirector\srv\x.xlsx",
        ] {
            assert!(is_remote_path(remote), "{remote}");
            assert_eq!(uploader_destination(Path::new(remote)), None, "{remote}");
        }
        for local in [
            r"C:\a\x.xlsx",
            r"\\?\C:\a\x.xlsx",
            r"\\.\C:\a\x.xlsx",
            r"\Device\HarddiskVolume3\a\x.xlsx",
            "/tmp/x.xlsx",
        ] {
            assert!(!is_remote_path(local), "{local}");
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn non_windows_is_any() {
        assert_eq!(destination_of(Path::new("/tmp/x")), Destination::Any);
    }
}
