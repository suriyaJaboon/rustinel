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

const CACHE: &str = r"\Device\HarddiskVolume3\Users\a\AppData\Local\Google\Chrome\User Data\Default\Cache\f_000123.xlsx";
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
            extensions: ["xlsx", "docx", "csv", "pdf"].map(String::from).to_vec(),
            root_prefixes: [
                "\\windows\\",
                "\\program files\\",
                "\\program files (x86)\\",
            ]
            .map(String::from)
            .to_vec(),
            profile_prefixes: [
                "\\appdata\\local\\google\\chrome\\user data\\",
                "\\appdata\\local\\microsoft\\edge\\user data\\",
            ]
            .map(String::from)
            .to_vec(),
        },
        tx,
        Arc::new(AtomicU64::new(0)),
    );
    c.bench_function("non_uploader_pid", |b| {
        b.iter(|| file_opened(black_box(2), black_box(Some(DOC))))
    });
    c.bench_function("uploader_cache_path", |b| {
        b.iter(|| file_opened(black_box(1), black_box(Some(CACHE))))
    });
    unregister();
}

criterion_group!(benches, bench);
criterion_main!(benches);
