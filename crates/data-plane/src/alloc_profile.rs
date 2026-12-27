//! Test-only counting global allocator used by ignored benchmark/profiling
//! child processes to quantify hot-path allocation volume. Production builds do
//! not compile this module and keep the system allocator untouched.
use serde_json::{json, Value};
use std::{
    alloc::{GlobalAlloc, Layout, System},
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
};

static ENABLED: AtomicBool = AtomicBool::new(false);
static ALLOC_OPS: AtomicU64 = AtomicU64::new(0);
static ALLOC_BYTES: AtomicU64 = AtomicU64::new(0);
static DEALLOC_OPS: AtomicU64 = AtomicU64::new(0);
static DEALLOC_BYTES: AtomicU64 = AtomicU64::new(0);
static LIVE_BYTES: AtomicU64 = AtomicU64::new(0);
static PEAK_LIVE_BYTES: AtomicU64 = AtomicU64::new(0);

struct CountingAlloc;

fn record_alloc(size: usize) {
    let size = size as u64;
    ALLOC_OPS.fetch_add(1, Ordering::Relaxed);
    ALLOC_BYTES.fetch_add(size, Ordering::Relaxed);
    let prev = LIVE_BYTES.fetch_add(size, Ordering::Relaxed);
    let new_live = prev.saturating_add(size);
    let mut peak = PEAK_LIVE_BYTES.load(Ordering::Relaxed);
    while new_live > peak {
        match PEAK_LIVE_BYTES.compare_exchange_weak(
            peak,
            new_live,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => break,
            Err(current) => peak = current,
        }
    }
}

fn record_dealloc(size: usize) {
    let size = size as u64;
    DEALLOC_OPS.fetch_add(1, Ordering::Relaxed);
    DEALLOC_BYTES.fetch_add(size, Ordering::Relaxed);
    let _ = LIVE_BYTES.try_update(Ordering::Relaxed, Ordering::Relaxed, |live| {
        Some(live.saturating_sub(size))
    });
}

#[allow(unsafe_code)]
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() && ENABLED.load(Ordering::Relaxed) {
            record_alloc(layout.size());
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ENABLED.load(Ordering::Relaxed) {
            record_dealloc(layout.size());
        }
        unsafe { System.dealloc(ptr, layout) };
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let new_ptr = unsafe { System.realloc(ptr, layout, new_size) };
        if !new_ptr.is_null() && ENABLED.load(Ordering::Relaxed) {
            if new_size >= layout.size() {
                record_alloc(new_size - layout.size());
            } else {
                record_dealloc(layout.size() - new_size);
            }
        }
        new_ptr
    }
}

#[global_allocator]
static ALLOCATOR: CountingAlloc = CountingAlloc;

pub(crate) fn reset_and_enable() {
    ENABLED.store(false, Ordering::Relaxed);
    ALLOC_OPS.store(0, Ordering::Relaxed);
    ALLOC_BYTES.store(0, Ordering::Relaxed);
    DEALLOC_OPS.store(0, Ordering::Relaxed);
    DEALLOC_BYTES.store(0, Ordering::Relaxed);
    LIVE_BYTES.store(0, Ordering::Relaxed);
    PEAK_LIVE_BYTES.store(0, Ordering::Relaxed);
    ENABLED.store(true, Ordering::Relaxed);
}

pub(crate) fn snapshot() -> Value {
    ENABLED.store(false, Ordering::Relaxed);
    json!({
        "alloc_ops": ALLOC_OPS.load(Ordering::Relaxed),
        "alloc_bytes": ALLOC_BYTES.load(Ordering::Relaxed),
        "dealloc_ops": DEALLOC_OPS.load(Ordering::Relaxed),
        "dealloc_bytes": DEALLOC_BYTES.load(Ordering::Relaxed),
        "peak_live_bytes": PEAK_LIVE_BYTES.load(Ordering::Relaxed),
    })
}
