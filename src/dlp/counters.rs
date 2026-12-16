//! Lock-free DLP counters (spec 6.9).

use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Debug, Default)]
pub(crate) struct DlpCounters {
    pub(crate) scanned: AtomicU64,
    pub(crate) matched: AtomicU64,
    pub(crate) skipped_type: AtomicU64,
    pub(crate) skipped_size: AtomicU64,
    pub(crate) extract_failed: AtomicU64,
    pub(crate) limit_hit: AtomicU64,
    pub(crate) timeout: AtomicU64,
    /// Written files skipped because another artifact classification was running.
    pub(crate) skipped_busy: AtomicU64,
    pub(crate) uploader_open_seen: AtomicU64,
    pub(crate) uploader_open_dropped: AtomicU64,
    /// Uploader opens skipped because the file is not on a local volume.
    pub(crate) skipped_destination: AtomicU64,
    /// Uploader opens whose file could not be opened, read or identified.
    pub(crate) uploader_open_failed: AtomicU64,
    /// Uploader opens answered from the verdict memo without a re-read.
    pub(crate) uploader_memo_hit: AtomicU64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct DlpCountersSnapshot {
    pub(crate) scanned: u64,
    pub(crate) matched: u64,
    pub(crate) skipped_type: u64,
    pub(crate) skipped_size: u64,
    pub(crate) extract_failed: u64,
    pub(crate) limit_hit: u64,
    pub(crate) timeout: u64,
    pub(crate) skipped_busy: u64,
    pub(crate) uploader_open_seen: u64,
    pub(crate) uploader_open_dropped: u64,
    pub(crate) skipped_destination: u64,
    pub(crate) uploader_open_failed: u64,
    pub(crate) uploader_memo_hit: u64,
}

impl DlpCounters {
    pub(crate) fn bump(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn snapshot(&self) -> DlpCountersSnapshot {
        let get = |c: &AtomicU64| c.load(Ordering::Relaxed);
        DlpCountersSnapshot {
            scanned: get(&self.scanned),
            matched: get(&self.matched),
            skipped_type: get(&self.skipped_type),
            skipped_size: get(&self.skipped_size),
            extract_failed: get(&self.extract_failed),
            limit_hit: get(&self.limit_hit),
            timeout: get(&self.timeout),
            skipped_busy: get(&self.skipped_busy),
            uploader_open_seen: get(&self.uploader_open_seen),
            uploader_open_dropped: get(&self.uploader_open_dropped),
            skipped_destination: get(&self.skipped_destination),
            uploader_open_failed: get(&self.uploader_open_failed),
            uploader_memo_hit: get(&self.uploader_memo_hit),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_reflects_bumps() {
        let c = DlpCounters::default();
        DlpCounters::bump(&c.scanned);
        DlpCounters::bump(&c.scanned);
        DlpCounters::bump(&c.timeout);
        let s = c.snapshot();
        assert_eq!((s.scanned, s.timeout, s.matched), (2, 1, 0));
        assert_eq!(s, c.snapshot());
    }
}
