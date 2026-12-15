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
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(path) {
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

fn read_key(path: &Path) -> anyhow::Result<Option<[u8; KEY_LEN]>> {
    let mut file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("cannot open DLP key {}", path.display())),
    };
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

    #[test]
    fn wrong_length_key_is_an_error_and_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("dlp.key");
        std::fs::write(&p, b"short").unwrap();
        assert!(load_or_create_key(&p).is_err());
        assert_eq!(std::fs::read(&p).unwrap(), b"short");
    }
}
