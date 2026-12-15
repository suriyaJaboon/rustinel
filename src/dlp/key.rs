//! Per-host HMAC key used to hash masked samples.

use std::io::{Read, Write};
use std::path::Path;

use anyhow::{bail, Context};

const KEY_LEN: usize = 32;

/// Loads the key, creating it from the OS CSPRNG on first use. An existing
/// file is never overwritten; one that is not exactly 32 bytes is an error.
pub(crate) fn load_or_create_key(path: &Path) -> anyhow::Result<[u8; KEY_LEN]> {
    if let Some(key) = read_key(path)? {
        return Ok(key);
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("cannot create {}", parent.display()))?;
    }
    let mut key = [0u8; KEY_LEN];
    fill_random(&mut key)?;
    match create_new_private(path) {
        Ok(mut file) => {
            file.write_all(&key)
                .and_then(|()| file.sync_all())
                .with_context(|| format!("cannot write DLP key {}", path.display()))?;
            Ok(key)
        }
        // Lost a creation race: use the winner's key.
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            read_key(path)?.with_context(|| format!("DLP key {} vanished", path.display()))
        }
        Err(e) => Err(e).with_context(|| format!("cannot create DLP key {}", path.display())),
    }
}

#[cfg(unix)]
fn create_new_private(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

/// Creates the file with a protected DACL (SYSTEM and Administrators only)
/// applied at creation, so no window exists where it inherits Users read.
#[cfg(windows)]
fn create_new_private(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{LocalFree, GENERIC_WRITE, HLOCAL};
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_NONE,
    };

    let sddl: Vec<u16> = "D:P(A;;FA;;;SY)(A;;FA;;;BA)"
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `sddl` is NUL-terminated and outlives the call; `descriptor` is a
    // valid out-pointer, freed with LocalFree below.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl.as_ptr()),
            SDDL_REVISION_1,
            &mut descriptor,
            None,
        )
    }
    .map_err(std::io::Error::other)?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: false.into(),
    };
    // SAFETY: `wide` is NUL-terminated; `attributes` and its descriptor are
    // alive for the call.
    let handle = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            GENERIC_WRITE.0,
            FILE_SHARE_NONE,
            Some(&attributes),
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
    };
    // SAFETY: the descriptor came from the conversion above and is freed once,
    // after its last use.
    unsafe {
        let _ = LocalFree(Some(HLOCAL(descriptor.0)));
    }
    let handle = handle.map_err(|e| {
        // Map ERROR_FILE_EXISTS / ERROR_ALREADY_EXISTS so callers see AlreadyExists.
        std::io::Error::from_raw_os_error((e.code().0 & 0xFFFF) as i32)
    })?;
    // SAFETY: `handle` is a freshly created, owned file handle.
    Ok(unsafe { std::fs::File::from_raw_handle(handle.0) })
}

#[cfg(unix)]
fn owner_ok(uid: u32) -> bool {
    // SAFETY: geteuid has no preconditions.
    uid == unsafe { libc::geteuid() }
}

fn read_key(path: &Path) -> anyhow::Result<Option<[u8; KEY_LEN]>> {
    let mut file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("cannot open DLP key {}", path.display())),
    };
    check_permissions(&file, path)?;
    let mut bytes = Vec::with_capacity(KEY_LEN + 1);
    Read::by_ref(&mut file)
        .take(KEY_LEN as u64 + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("cannot read DLP key {}", path.display()))?;
    match <[u8; KEY_LEN]>::try_from(bytes.as_slice()) {
        Ok(key) => Ok(Some(key)),
        Err(_) => bail!("DLP key {} must be exactly {KEY_LEN} bytes", path.display()),
    }
}

/// Refuses a key that other users could read.
#[cfg(unix)]
fn check_permissions(file: &std::fs::File, path: &Path) -> anyhow::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let meta = file
        .metadata()
        .with_context(|| format!("cannot inspect DLP key {}", path.display()))?;
    if meta.mode() & 0o077 != 0 {
        bail!(
            "DLP key {} is accessible to other users; chmod 600 it",
            path.display()
        );
    }
    if !owner_ok(meta.uid()) {
        bail!(
            "DLP key {} is not owned by the user running Rustinel",
            path.display()
        );
    }
    Ok(())
}

/// Windows: the owner must be SYSTEM or Administrators. The DACL itself is
/// not inspected; it is protected at creation time.
#[cfg(windows)]
fn check_permissions(file: &std::fs::File, path: &Path) -> anyhow::Result<()> {
    crate::utils::fs::check_windows_owner(file, path)
        .map_err(|e| anyhow::anyhow!("DLP key {} is not admin-owned: {e}", path.display()))
}

#[cfg(unix)]
fn fill_random(buf: &mut [u8]) -> anyhow::Result<()> {
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(buf))
        .context("cannot read /dev/urandom")
}

#[cfg(windows)]
fn fill_random(buf: &mut [u8]) -> anyhow::Result<()> {
    use windows::Win32::Security::Cryptography::{
        BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
    };
    // SAFETY: `buf` is a valid mutable slice; a null algorithm handle is
    // permitted with BCRYPT_USE_SYSTEM_PREFERRED_RNG.
    let status = unsafe { BCryptGenRandom(None, buf, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
    if status.is_ok() {
        Ok(())
    } else {
        bail!("BCryptGenRandom failed")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_created_once_and_stable() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("dlp.key");
        let a = load_or_create_key(&p).unwrap();
        let b = load_or_create_key(&p).unwrap();
        assert_eq!(a, b);
        assert_ne!(a, [0u8; 32]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[cfg(unix)]
    #[test]
    fn open_permissions_are_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("dlp.key");
        std::fs::write(&p, [7u8; 32]).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = load_or_create_key(&p).unwrap_err().to_string();
        assert!(err.contains("dlp.key"));
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(load_or_create_key(&p).unwrap(), [7u8; 32]);
    }

    #[cfg(unix)]
    #[test]
    fn owner_check_rejects_foreign_uid() {
        use std::os::unix::fs::MetadataExt;
        let me = std::fs::metadata(".").unwrap().uid();
        // Tests run as the owner of the working tree.
        assert!(owner_ok(me));
        assert!(!owner_ok(me.wrapping_add(1)));
    }

    #[test]
    fn wrong_length_key_is_an_error_and_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("dlp.key");
        std::fs::write(&p, b"short").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(load_or_create_key(&p).is_err());
        assert_eq!(std::fs::read(&p).unwrap(), b"short");
    }
}
