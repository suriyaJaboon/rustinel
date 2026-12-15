//! Destination volume classification (Windows drive types).

use std::path::Path;

use super::policy::Destination;

/// Maps a Win32 `GetDriveTypeW` result: 2 removable, 3 fixed, 6 RAM disk
/// (treated as fixed); everything else is `Any`.
// Called only by the Windows `destination_of`; unit-tested on every OS.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn destination_from_drive_type(kind: u32) -> Destination {
    match kind {
        2 => Destination::Removable,
        3 | 6 => Destination::Fixed,
        _ => Destination::Any,
    }
}

/// Resolves the volume mount point of `path` (drive letter, volume GUID or
/// folder mount point) and classifies its drive type. Resolution failure
/// yields `Any`. Windows-only; not compiled on other hosts.
#[cfg(windows)]
pub(crate) fn destination_of(path: &Path) -> Destination {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{GetDriveTypeW, GetVolumePathNameW};

    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut root = [0u16; 261];
    // SAFETY: `wide` is NUL-terminated and `root` is a writable buffer; both
    // outlive the call.
    if unsafe { GetVolumePathNameW(PCWSTR(wide.as_ptr()), &mut root) }.is_err() {
        return Destination::Any;
    }
    // SAFETY: `GetVolumePathNameW` NUL-terminates `root` on success.
    let kind = unsafe { GetDriveTypeW(PCWSTR(root.as_ptr())) };
    destination_from_drive_type(kind)
}

#[cfg(not(windows))]
pub(crate) fn destination_of(_path: &Path) -> Destination {
    Destination::Any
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

    #[cfg(not(windows))]
    #[test]
    fn non_windows_is_any() {
        assert_eq!(destination_of(Path::new("/tmp/x")), Destination::Any);
    }
}
