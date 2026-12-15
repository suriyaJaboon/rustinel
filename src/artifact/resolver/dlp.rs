//! DLP-only resolver methods, kept out of the upstream `impl` block so the
//! upstream file stays easy to merge. A child module keeps access to the
//! resolver's private fields.

use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;

use super::{Artifact, ArtifactResolver, ArtifactTarget, ResolveError};
use crate::utils::file_identity;

impl ArtifactResolver {
    /// The live DLP detector when it accepts this file's type and size.
    pub(super) fn dlp_qualifies(
        &self,
        path: &Path,
        size: u64,
    ) -> Option<Arc<crate::dlp::detector::DlpDetector>> {
        let dlp = self.runtime.detectors.as_ref()?.dlp()?;
        dlp.qualifies(path, size).then_some(dlp)
    }

    /// A written file the upstream gate rejects is read for DLP alone.
    /// Nothing is stored and no other consumer runs.
    pub(super) fn resolve_dlp_only(
        &self,
        target: &ArtifactTarget,
        file: &mut File,
        size: u64,
        mut artifact: Artifact,
        deadline_at: Instant,
    ) -> Result<Artifact, ResolveError> {
        let Some(dlp) = self.dlp_qualifies(&target.path, size) else {
            return Ok(artifact);
        };
        // At most one DLP read at a time, so the pool stays free for YARA/IOC.
        let Some(permit) = dlp.begin(deadline_at) else {
            return Ok(artifact);
        };
        let mut bytes = Vec::with_capacity(size as usize);
        file.take(dlp.max_read_bytes().saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|error| {
                self.state
                    .counters
                    .read_failed
                    .fetch_add(1, Ordering::Relaxed);
                ResolveError::Read(error)
            })?;
        let identity = artifact.identity.clone();
        if identity.is_none() || file_identity::from_file(file) != identity {
            return Err(self.identity_error());
        }
        if bytes.len() as u64 <= dlp.max_read_bytes() {
            artifact.dlp = dlp.classify_artifact(&permit, identity.as_ref(), &target.path, &bytes);
        }
        Ok(artifact)
    }
}
