// SPDX-License-Identifier: Apache-2.0
#![allow(dead_code)]

use std::path::PathBuf;

use algovoi_bubble_production::core::bytes::hex_to_bytes;
use algovoi_bubble_production::core::canon::{loads, Object, Value};

pub fn fixture() -> Object {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("test")
        .join("fixtures")
        .join("core_vectors.json");
    let raw = std::fs::read_to_string(&path).expect("read core_vectors.json");
    loads(&raw).expect("parse core_vectors.json with strict loads")
}

pub fn as_map(value: &Value) -> &Object {
    value.as_object().expect("expected object")
}

pub fn as_list(value: &Value) -> &[Value] {
    value.as_array().expect("expected array")
}

pub fn as_str(value: &Value) -> &str {
    value.as_str().expect("expected string")
}

pub fn as_i64(value: &Value) -> i64 {
    value.as_i64().expect("expected integer")
}

pub fn as_bool(value: &Value) -> bool {
    value.as_bool().expect("expected bool")
}

pub fn strings_from(value: &Value) -> Vec<String> {
    as_list(value)
        .iter()
        .map(|item| as_str(item).to_owned())
        .collect()
}

pub fn assert_canon_equal(got: &Value, want: &Value) {
    use algovoi_bubble_production::core::canon::dumps;
    let got_text = dumps(got).expect("dump got");
    let want_text = dumps(want).expect("dump want");
    assert_eq!(got_text, want_text, "canonical JSON mismatch");
}

pub fn hex_list(value: &Value) -> Vec<Vec<u8>> {
    as_list(value)
        .iter()
        .map(|item| hex_to_bytes(as_str(item)).expect("valid hex fixture"))
        .collect()
}

use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

pub struct TempDir {
    path: PathBuf,
}

impl TempDir {
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn join(&self, name: impl AsRef<Path>) -> PathBuf {
        self.path.join(name)
    }
}

impl std::ops::Deref for TempDir {
    type Target = Path;

    fn deref(&self) -> &Self::Target {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

pub fn temp_dir() -> TempDir {
    let base = std::env::temp_dir();
    let pid = std::process::id();
    loop {
        let n = TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path = base.join(format!("algovoi-bp-rust-{pid}-{nanos}-{n}"));
        if fs::create_dir_all(&path).is_ok() {
            return TempDir { path };
        }
    }
}

pub fn fixture_dir(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("test")
        .join("fixtures")
        .join(name)
}

pub fn copy_dir_all(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).expect("create copy destination");
    for entry in fs::read_dir(src).expect("read copy source") {
        let entry = entry.expect("read copy entry");
        let target = dst.join(entry.file_name());
        if entry.file_type().expect("entry file type").is_dir() {
            copy_dir_all(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), &target).expect("copy fixture file");
        }
    }
}
