//! Cost of the DLP file-open hook on the common reject paths.
//!
//! ```sh
//! cargo bench --bench dlp_hook
//! ```

use std::collections::HashSet;
use std::hint::black_box;
use std::sync::atomic::AtomicU64;
use std::sync::mpsc::sync_channel;
use std::sync::Arc;

use arc_swap::ArcSwap;
use criterion::{criterion_group, criterion_main, Criterion};
use rustinel::dlp_hook::{file_opened, register, unregister, OpenFilter};

const DEEP: &str = r"\Device\HarddiskVolume3\Program Files\Google\Chrome\Application\x.json";
const DOC: &str = r"\Device\HarddiskVolume3\Users\a\Documents\notes.txt";

fn bench(c: &mut Criterion) {
    unregister();
    c.bench_function("unregistered", |b| {
        b.iter(|| file_opened(black_box(1), black_box(Some(DOC))))
    });

    let (tx, _rx) = sync_channel(1);
    register(
        Arc::new(ArcSwap::from_pointee(HashSet::from([1u32]))),
        OpenFilter {
            extensions: ["xlsx", "docx", "csv", "json"].map(String::from).to_vec(),
            root_prefixes: ["\\program files\\", "\\program files (x86)\\"]
                .map(String::from)
                .to_vec(),
            profile_prefixes: vec![],
            system_volume_prefixes: ["\\device\\harddiskvolume3", "\\??\\c:", "c:"]
                .map(String::from)
                .to_vec(),
        },
        tx,
        Arc::new(AtomicU64::new(0)),
    );
    c.bench_function("non_uploader_pid", |b| {
        b.iter(|| file_opened(black_box(2), black_box(Some(DOC))))
    });
    c.bench_function("uploader_deep_reject", |b| {
        b.iter(|| file_opened(black_box(1), black_box(Some(DEEP))))
    });
    unregister();
}

criterion_group!(benches, bench);
criterion_main!(benches);
