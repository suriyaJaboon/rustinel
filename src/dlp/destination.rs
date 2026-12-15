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

#[cfg(windows)]
pub(crate) fn destination_of(path: &Path) -> Destination {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::GetDriveTypeW;

    let Some(std::path::Component::Prefix(prefix)) = path.components().next() else {
        return Destination::Any;
    };
    let (std::path::Prefix::Disk(letter) | std::path::Prefix::VerbatimDisk(letter)) = prefix.kind()
    else {
        return Destination::Any;
    };
    let root: Vec<u16> = std::ffi::OsStr::new(&format!("{}:\\", letter as char))
        .encode_wide()
        .chain(Some(0))
        .collect();
    // SAFETY: `root` is a NUL-terminated wide string that outlives the call.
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
