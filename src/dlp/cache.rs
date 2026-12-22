//! Verdict cache keyed by file identity and policy generation.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use super::verdict::DlpVerdict;
use crate::utils::file_identity::FileIdentity;

pub(crate) const CAPACITY: usize = 4096;

/// Identity, policy generation and SHA-256 of the classified bytes, so a
/// rewrite that preserves identity metadata cannot reuse a stale verdict.
type CacheKey = (FileIdentity, u64, [u8; 32]);

#[derive(Debug, Default)]
pub(crate) struct VerdictCache {
    map: Mutex<HashMap<CacheKey, Arc<DlpVerdict>>>,
}

impl VerdictCache {
    pub(crate) fn get(
        &self,
        identity: &FileIdentity,
        generation: u64,
        content: &[u8; 32],
    ) -> Option<Arc<DlpVerdict>> {
        let map = self.map.lock().unwrap_or_else(PoisonError::into_inner);
        map.get(&(identity.clone(), generation, *content)).cloned()
    }

    /// Clears the whole cache when full, then stores the verdict.
    pub(crate) fn insert(
        &self,
        identity: &FileIdentity,
        generation: u64,
        content: [u8; 32],
        verdict: Arc<DlpVerdict>,
    ) {
        let mut map = self.map.lock().unwrap_or_else(PoisonError::into_inner);
        if map.len() >= CAPACITY {
            map.clear();
        }
        map.insert((identity.clone(), generation, content), verdict);
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.map
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

#[cfg(all(test, any(unix, windows)))]
mod tests {
    use super::*;
    use crate::utils::file_identity::synthetic;

    const H: [u8; 32] = [3; 32];

    #[test]
    fn hit_miss_generation_and_wholesale_clear() {
        let c = VerdictCache::default();
        let v = Arc::new(DlpVerdict::default());
        c.insert(&synthetic(1), 1, H, v.clone());
        assert!(Arc::ptr_eq(&c.get(&synthetic(1), 1, &H).unwrap(), &v));
        assert!(c.get(&synthetic(1), 2, &H).is_none());
        assert!(c.get(&synthetic(2), 1, &H).is_none());
        assert!(c.get(&synthetic(1), 1, &[4; 32]).is_none());
        for n in 10..(10 + CAPACITY as u64) {
            c.insert(&synthetic(n), 1, H, v.clone());
        }
        assert!(c.len() <= CAPACITY);
        assert!(c.get(&synthetic(1), 1, &H).is_none());
    }
}
