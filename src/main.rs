//! CLI entry point.
//!
//! All logic lives in the `mtkclient_rs` library (`src/lib.rs`) so the same
//! code is shared with the Android JNI bridge (`src/android_jni.rs`).

fn main() -> Result<(), Box<dyn std::error::Error>> {
    mtkclient_rs::run()
}
