//! Uploader-process tracking. Filled in by a later task.

use std::sync::{Arc, Weak};

use crate::alerts::AlertSink;
use crate::dlp::detector::DlpDetector;
use crate::state::HostState;

/// Called after every successful detector swap.
pub(crate) fn sync(
    _detector: &Option<Arc<DlpDetector>>,
    _sink: &Option<AlertSink>,
    _host: &Weak<HostState>,
) {
}
