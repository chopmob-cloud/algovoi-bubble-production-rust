// SPDX-License-Identifier: Apache-2.0
mod common;

use std::fs;
use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};

use algovoi_bubble_production::core::bytes::bytes_to_hex;
use algovoi_bubble_production::core::canon::{dumps, Object, Value};
#[cfg(unix)]
use algovoi_bubble_production::key_store::set_project_root;
use algovoi_bubble_production::key_store::{
    is_inside_project, key_repr, load_hybrid_keypair, project_root, real_resolve,
    save_hybrid_keypair, KEY_REPR, KEY_STORE_SCHEMA,
};
use algovoi_bubble_production::production_common::HybridKeyPair;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

static TEST_LOCK: Mutex<()> = Mutex::new(());

fn lock() -> MutexGuard<'static, ()> {
    TEST_LOCK
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
}

fn write_private(path: &Path, text: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent");
    }
    fs::write(path, text).expect("write file");
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
}

fn key_json(classical: &str, pqc: &str) -> String {
    let mut map = Object::new();
    map.insert(
        "classical_seed".to_owned(),
        Value::Str(classical.to_owned()),
    );
    map.insert("pqc_seed".to_owned(), Value::Str(pqc.to_owned()));
    map.insert("schema".to_owned(), Value::Str(KEY_STORE_SCHEMA.to_owned()));
    dumps(&Value::Object(map)).expect("dump key json")
}

#[cfg(unix)]
struct RootGuard(PathBuf);

#[cfg(unix)]
impl Drop for RootGuard {
    fn drop(&mut self) {
        set_project_root(&self.0);
    }
}

#[cfg(unix)]
struct CwdGuard(PathBuf);

#[cfg(unix)]
impl Drop for CwdGuard {
    fn drop(&mut self) {
        let _ = std::env::set_current_dir(&self.0);
    }
}

#[test]
fn key_store_fixture_roundtrip() {
    let _lock = lock();
    let fx = common::fixture();
    let k = common::as_map(fx.get("key_store").expect("key_store"));
    let file = common::as_str(k.get("file").expect("file"));
    let fixture_path = common::fixture_dir(file);
    let dir = common::temp_dir();
    let raw_fixture = fs::read(&fixture_path).expect("read key_store_fixture.json");
    let python_copy = dir.join("from-python-key.json");
    fs::write(&python_copy, &raw_fixture).expect("write python copy");
    #[cfg(unix)]
    fs::set_permissions(&python_copy, fs::Permissions::from_mode(0o600))
        .expect("chmod python copy");

    let loaded = load_hybrid_keypair(&python_copy).expect("load python fixture");
    common::assert_canon_equal(
        &Value::Object(loaded.public().to_dict()),
        k.get("public").expect("public"),
    );
    assert_eq!(
        bytes_to_hex(&loaded.classical_key().private_bytes_raw()),
        common::as_str(k.get("classical_seed").expect("classical_seed"))
    );
    assert_eq!(
        bytes_to_hex(&loaded.pqc_key().private_bytes_raw()),
        common::as_str(k.get("pqc_seed").expect("pqc_seed"))
    );
    assert_eq!(key_repr(&loaded), KEY_REPR);
    assert_eq!(
        key_repr(&loaded),
        "<hybrid key pair: private material hidden>"
    );

    let fresh = dir.join("fresh-key.json");
    save_hybrid_keypair(&loaded, &fresh).expect("save fresh key");
    let saved = fs::read_to_string(&fresh).expect("read saved");
    let saved_normalized = saved.replace("\r\n", "\n");
    let expected_normalized = common::as_str(k.get("bytes").expect("bytes")).replace("\r\n", "\n");
    assert_eq!(saved_normalized, expected_normalized);
    #[cfg(unix)]
    {
        let mode = fs::metadata(&fresh).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let err = save_hybrid_keypair(&loaded, &fresh).expect_err("overwrite refused");
    assert!(err
        .message
        .contains("refusing to overwrite existing key file"));

    let inside = project_root()
        .join("test")
        .join(format!("should-not-write-{}.json", std::process::id()));
    let err = save_hybrid_keypair(&loaded, &inside).expect_err("inside refused");
    assert!(err.message.contains("outside the project tree"));
    assert!(!inside.exists());
    let err = load_hybrid_keypair(&inside).expect_err("inside load refused");
    assert!(err.message.contains("outside the project tree"));
    assert!(is_inside_project(project_root().join("Cargo.toml")));
}

#[cfg(unix)]
#[test]
fn key_store_refuses_loose_permissions_and_hardlinks() {
    let _lock = lock();
    let dir = common::temp_dir();
    let kp = HybridKeyPair::generate().expect("generate");

    let loose = dir.join("loose-key.json");
    save_hybrid_keypair(&kp, &loose).expect("save loose");
    fs::set_permissions(&loose, fs::Permissions::from_mode(0o644)).expect("chmod loose");
    let err = load_hybrid_keypair(&loose).expect_err("loose refused");
    assert!(err.message.contains("owner-only"), "{}", err.message);

    let original = dir.join("hard-source.json");
    save_hybrid_keypair(&kp, &original).expect("save hard source");
    let hard = dir.join("hard-link.json");
    fs::hard_link(&original, &hard).expect("hard link");
    let err = load_hybrid_keypair(&hard).expect_err("hard link refused");
    assert!(err.message.contains("single-link"), "{}", err.message);
}

#[cfg(not(unix))]
#[test]
#[ignore = "requires Unix ownership mode bits and hard links"]
fn key_store_refuses_loose_permissions_and_hardlinks_unix() {}

#[cfg(unix)]
#[test]
fn key_store_refuses_file_and_directory_symlinks() {
    let _lock = lock();
    let dir = common::temp_dir();
    let kp = HybridKeyPair::generate().expect("generate");

    let valid = dir.join("valid-key.json");
    save_hybrid_keypair(&kp, &valid).expect("save valid");
    let link = dir.join("link-key.json");
    std::os::unix::fs::symlink(&valid, &link).expect("create file symlink");
    let err = load_hybrid_keypair(&link).expect_err("symlink refused");
    assert!(
        err.message.contains("outside the project tree"),
        "{}",
        err.message
    );

    let fixture_target = common::fixture_dir("tls").join("server.key");
    let project_link = dir.join("project-link-key.json");
    std::os::unix::fs::symlink(&fixture_target, &project_link).expect("create fixture symlink");
    let err = load_hybrid_keypair(&project_link).expect_err("fixture symlink refused");
    assert!(
        err.message.contains("outside the project tree"),
        "{}",
        err.message
    );

    let link_dir = dir.join("project-link");
    let target_dir = project_root().join("test");
    std::os::unix::fs::symlink(&target_dir, &link_dir).expect("create directory symlink");
    let written_inside = target_dir.join(format!("rt-written-key-{}.json", std::process::id()));
    let _ = fs::remove_file(&written_inside);
    let escaped = link_dir.join(written_inside.file_name().expect("file name"));
    let err = save_hybrid_keypair(&kp, &escaped).expect_err("symlink dir target refused");
    assert!(
        err.message.contains("outside the project tree"),
        "{}",
        err.message
    );
    assert!(!written_inside.exists());
    let _ = fs::remove_file(&written_inside);
}

#[cfg(not(unix))]
#[test]
#[ignore = "requires Unix symlink semantics"]
fn key_store_refuses_file_and_directory_symlinks_unix() {}

#[test]
fn key_store_refuses_malformed_key_files() {
    let _lock = lock();
    let dir = common::temp_dir();
    let classical = "00".repeat(32);
    let pqc = "11".repeat(32);

    let cases: Vec<(&str, String, &str)> = vec![
        (
            "bad-json",
            "{not json".to_owned(),
            "unreadable or malformed",
        ),
        ("top-level-array", "[]".to_owned(), "unexpected fields"),
        (
            "wrong-schema",
            {
                let mut map = Object::new();
                map.insert("classical_seed".to_owned(), Value::Str(classical.clone()));
                map.insert("pqc_seed".to_owned(), Value::Str(pqc.clone()));
                map.insert("schema".to_owned(), Value::Str("wrong".to_owned()));
                dumps(&Value::Object(map)).expect("dump")
            },
            "schema is not supported",
        ),
        (
            "missing-field",
            {
                let mut map = Object::new();
                map.insert("classical_seed".to_owned(), Value::Str(classical.clone()));
                map.insert("pqc_seed".to_owned(), Value::Str(pqc.clone()));
                dumps(&Value::Object(map)).expect("dump")
            },
            "unexpected fields",
        ),
        (
            "extra-field",
            {
                let mut map = Object::new();
                map.insert("classical_seed".to_owned(), Value::Str(classical.clone()));
                map.insert("pqc_seed".to_owned(), Value::Str(pqc.clone()));
                map.insert("schema".to_owned(), Value::Str(KEY_STORE_SCHEMA.to_owned()));
                map.insert("extra".to_owned(), Value::Str("x".to_owned()));
                dumps(&Value::Object(map)).expect("dump")
            },
            "unexpected fields",
        ),
        ("bad-hex", key_json("zz", &pqc), "must be hex"),
        (
            "short-seed",
            key_json(&"00".repeat(16), &pqc),
            "32 bytes each",
        ),
        (
            "too-large",
            format!("{}{}", key_json(&classical, &pqc), " ".repeat(70000)),
            "too large",
        ),
    ];
    for (name, content, needle) in &cases {
        let path = dir.join(format!("{name}.json"));
        write_private(&path, content);
        let err = load_hybrid_keypair(&path).expect_err(name);
        assert!(
            err.message.contains(needle),
            "{name}: {:?} does not contain {needle:?}",
            err.message
        );
    }
    let missing = dir.join("does-not-exist.json");
    let err = load_hybrid_keypair(&missing).expect_err("missing file");
    assert!(err.message.contains("missing or unsafe"), "{}", err.message);
}

#[cfg(unix)]
#[test]
fn key_store_symlinked_project_root_is_still_inside() {
    let _lock = lock();
    let dir = common::temp_dir();
    let real_root = dir.join("real-project");
    fs::create_dir_all(real_root.join("keys")).expect("create real root");
    let link = dir.join("linked-project");
    std::os::unix::fs::symlink(&real_root, &link).expect("create project root symlink");
    let old = project_root();
    let _guard = RootGuard(old);
    set_project_root(&link);
    let inside = real_root.join("keys").join("secret.json");
    write_private(&inside, &key_json(&"00".repeat(32), &"11".repeat(32)));
    assert!(is_inside_project(&inside));
    let err = load_hybrid_keypair(&inside).expect_err("symlinked root inside refused");
    assert!(
        err.message.contains("outside the project tree"),
        "{}",
        err.message
    );
    let kp = HybridKeyPair::generate().expect("generate");
    let save_target = real_root.join("keys").join("save.json");
    let err = save_hybrid_keypair(&kp, &save_target).expect_err("save inside symlinked root");
    assert!(
        err.message.contains("outside the project tree"),
        "{}",
        err.message
    );
    assert!(!save_target.exists());
    assert!(!is_inside_project(dir.join("outside.json")));
}

#[cfg(not(unix))]
#[test]
#[ignore = "requires Unix symlink semantics"]
fn key_store_symlinked_project_root_is_still_inside_unix() {}

#[cfg(unix)]
#[test]
fn key_store_refuses_when_project_root_is_cwd() {
    let _lock = lock();
    let original = std::env::current_dir().expect("cwd");
    let _guard = CwdGuard(original);
    std::env::set_current_dir("/").expect("chdir to filesystem root");
    let dir = common::temp_dir();
    let target = dir.join("root-cwd.json");
    let kp = HybridKeyPair::generate().expect("generate");
    let err = save_hybrid_keypair(&kp, &target).expect_err("root cwd refused");
    assert!(
        err.message.contains("outside the project tree"),
        "{}",
        err.message
    );
    assert!(!target.exists());
}

#[cfg(not(unix))]
#[test]
#[ignore = "requires Unix chdir to root"]
fn key_store_refuses_when_project_root_is_cwd_unix() {}

#[test]
fn key_store_refuses_project_root_prefixed_double_dot_name() {
    let _lock = lock();
    let kp = HybridKeyPair::generate().expect("generate");
    let target = project_root().join(format!("..test-key-{}.json", std::process::id()));
    let _ = fs::remove_file(&target);
    let err = save_hybrid_keypair(&kp, &target).expect_err("double-dot name refused");
    assert!(
        err.message.contains("outside the project tree"),
        "{}",
        err.message
    );
    assert!(!target.exists());
    let _ = fs::remove_file(&target);
}

#[test]
fn key_store_real_resolve_keeps_missing_tail() {
    let _lock = lock();
    let dir = common::temp_dir();
    let resolved = real_resolve(dir.join("missing").join("child.json"));
    let expected_base = real_resolve(dir.path());
    let expected = expected_base.join("missing").join("child.json");
    assert_eq!(resolved, expected);
}
