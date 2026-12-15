//! softnix-dlp: content classifier (detect-only). Wired in later tasks.
#![allow(dead_code)]

pub(crate) mod alert;
pub(crate) mod cache;
pub(crate) mod config;
pub(crate) mod counters;
pub(crate) mod destination;
pub(crate) mod detector;
pub(crate) mod detectors;
pub(crate) mod extract;
pub(crate) mod key;
pub(crate) mod policy;
pub(crate) mod uploader;
pub(crate) mod verdict;
pub(crate) mod watch;

pub(crate) use watch::{start, DlpStart};
