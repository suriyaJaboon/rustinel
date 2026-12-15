//! `dlp.toml` settings. Absent file means DLP is disabled.

use std::path::{Path, PathBuf};

use anyhow::Context;
use serde::Deserialize;

const DEFAULT_UPLOADERS: &[&str] = &[
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "brave.exe",
    "opera.exe",
    "LINE.exe",
    "OUTLOOK.EXE",
    "olk.exe",
    "Teams.exe",
    "ms-teams.exe",
    "Telegram.exe",
    "WhatsApp.exe",
];
const CONFIG_PATH_ENV: &str = "RUSTINEL_CONFIG";
const FILE_NAME: &str = "dlp.toml";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DlpSettings {
    pub(crate) enabled: bool,
    pub(crate) policies_path: PathBuf,
    pub(crate) max_file_size_bytes: u64,
    pub(crate) hmac_key_path: PathBuf,
    /// Lower-cased image file names.
    pub(crate) uploaders: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct RawSettings {
    enabled: bool,
    policies_path: PathBuf,
    max_file_size_mb: u64,
    hmac_key_path: PathBuf,
    uploaders: Vec<String>,
}

impl Default for RawSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            policies_path: PathBuf::from("rules/dlp"),
            max_file_size_mb: 32,
            hmac_key_path: PathBuf::from("dlp.key"),
            uploaders: DEFAULT_UPLOADERS.iter().map(|s| (*s).to_string()).collect(),
        }
    }
}

/// Finds `dlp.toml` next to the config file (explicit path, else
/// `RUSTINEL_CONFIG`). Returns `None` when there is no such file.
pub(crate) fn locate(config_path: Option<&Path>) -> Option<PathBuf> {
    let base: PathBuf = match config_path {
        Some(p) => p.to_path_buf(),
        None => PathBuf::from(std::env::var_os(CONFIG_PATH_ENV)?),
    };
    let candidate = base.parent()?.join(FILE_NAME);
    candidate.is_file().then_some(candidate)
}

pub(crate) fn load_settings(dlp_toml: &Path) -> anyhow::Result<DlpSettings> {
    let raw: RawSettings = config::Config::builder()
        .add_source(config::File::from(dlp_toml).format(config::FileFormat::Toml))
        .build()
        .and_then(config::Config::try_deserialize)
        .with_context(|| format!("invalid DLP settings in {}", dlp_toml.display()))?;
    let base = dlp_toml.parent().unwrap_or_else(|| Path::new("."));
    let resolve = |p: PathBuf| if p.is_absolute() { p } else { base.join(p) };
    Ok(DlpSettings {
        enabled: raw.enabled,
        policies_path: resolve(raw.policies_path),
        max_file_size_bytes: raw.max_file_size_mb.saturating_mul(1024 * 1024),
        hmac_key_path: resolve(raw.hmac_key_path),
        uploaders: raw
            .uploaders
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_defaults_and_relative_paths() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("dlp.toml");
        std::fs::write(&f, "enabled = true\n").unwrap();
        let s = load_settings(&f).unwrap();
        assert!(s.enabled);
        assert_eq!(s.policies_path, dir.path().join("rules/dlp"));
        assert_eq!(s.hmac_key_path, dir.path().join("dlp.key"));
        assert_eq!(s.max_file_size_bytes, 32 * 1024 * 1024);
        assert_eq!(s.uploaders.len(), 12);
        assert!(s.uploaders.contains(&"chrome.exe".to_string()));
        assert!(s.uploaders.contains(&"line.exe".to_string()));
        assert!(!s.uploaders.contains(&"onedrive.exe".to_string()));
    }

    #[test]
    fn settings_unknown_key_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("dlp.toml");
        std::fs::write(&f, "enabled = true\nbogus = 1\n").unwrap();
        assert!(load_settings(&f).is_err());
    }

    #[test]
    fn locate_none_without_config_path_or_file() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("config.toml");
        assert_eq!(locate(Some(&cfg)), None);
        std::fs::write(dir.path().join("dlp.toml"), "").unwrap();
        assert_eq!(locate(Some(&cfg)), Some(dir.path().join("dlp.toml")));
    }
}
