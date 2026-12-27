#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../crates/data-plane/src/history/checkpoint.rs"]
mod checkpoint;
use checkpoint::Checkpoint;

fuzz_target!(|payload: &[u8]| {
    // Mutate raw JSON, never a disk file. Bound both the input and the cost
    // of keeping two decoded copies live for the round-trip invariant.
    if payload.len() > 128 * 1024 {
        return;
    }
    if let Ok(original) = Checkpoint::decode(payload) {
        assert!(serde_json::to_vec(&original).is_ok_and(|bytes| {
            Checkpoint::decode(&bytes).is_ok_and(|decoded| decoded == original)
        }));
    }
});
