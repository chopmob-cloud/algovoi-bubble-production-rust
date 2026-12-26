// SPDX-License-Identifier: Apache-2.0
mod common;

use std::fs;
use std::path::Path;

use algovoi_bubble_production::core::bytes::{bytes_to_hex, must_hex_to_bytes};
use algovoi_bubble_production::core::epoch_store::{
    with_store_lock, EpochStore, StoreError, EPOCH_LOCK_NAME,
};

#[test]
fn epoch_store_fixture_and_lifecycle() {
    let fx = common::fixture();
    let f = common::as_map(fx.get("epoch_store").expect("epoch_store fixture"));
    let vault_key = must_hex_to_bytes(common::as_str(f.get("vault_key").expect("vault_key")));
    let window = common::as_i64(f.get("window").expect("window"));
    let temp = common::temp_dir();
    let fixture_copy = temp.join("epoch_store_fixture");
    common::copy_dir_all(&common::fixture_dir("epoch_store_fixture"), &fixture_copy);
    let fixture_root = fixture_copy.to_string_lossy().into_owned();
    let mut store = EpochStore::new(&fixture_root, window).expect("open fixture store");
    let eras = store.eras().expect("eras");
    let want_eras: Vec<u64> = common::as_list(f.get("eras").expect("eras"))
        .iter()
        .map(|v| common::as_i64(v) as u64)
        .collect();
    assert_eq!(eras, want_eras);
    let keys = common::as_map(f.get("keys").expect("keys"));
    let k2 = store.get(2, &vault_key, None).expect("get 2");
    assert_eq!(
        bytes_to_hex(&k2),
        common::as_str(keys.get("2").expect("key 2"))
    );
    let k4 = store.get(4, &vault_key, Some(6)).expect("get 4");
    assert_eq!(
        bytes_to_hex(&k4),
        common::as_str(keys.get("4").expect("key 4"))
    );
    let err = store.get(1, &vault_key, None).unwrap_err();
    assert!(err.message.contains("destroyed"));
    assert!(store.get(2, &[0xffu8; 32], None).is_err());
    let err = store.get(4, &vault_key, Some(8)).unwrap_err();
    assert!(err.message.contains("outside retained window"));

    let temp_root = common::temp_dir();
    let dir = temp_root.to_string_lossy().into_owned();
    let mut s = EpochStore::new(&dir, 3).expect("new store");
    let key = [7u8; 32];
    s.put(5, &key, &vault_key).expect("put 5");
    assert_eq!(s.get(5, &vault_key, None).expect("get 5"), key);
    let err = s.put(5, &key, &vault_key).unwrap_err();
    assert!(err.message.contains("already stored"));
    assert!(s.put(0, &key, &vault_key).is_err());
    assert!(s.put(5, &[1u8; 31], &vault_key).is_err());
    for era in 1..=6 {
        if era != 5 {
            s.put(era, &[era as u8; 32], &vault_key).expect("put era");
        }
    }
    let pruned = s.prune(5, &vault_key).expect("prune");
    assert_eq!(pruned, vec![1]);
    assert!(!Path::new(&dir).join("000000000001").exists());
    let err = s.put(1, &key, &vault_key).unwrap_err();
    assert!(err.message.contains("resurrect"));
    assert!(s.destroy(2, &vault_key).expect("destroy 2"));
    assert!(!s.destroy(2, &vault_key).expect("destroy 2 again"));
    assert!(s.prune(7, &[0xabu8; 32]).is_err());
    assert_eq!(s.get(5, &vault_key, None).expect("key 5"), key);
    let mut reopened = EpochStore::new(&dir, 3).expect("reopen");
    let eras = reopened.eras().expect("reopened eras");
    assert_eq!(eras, vec![3, 4, 5, 6]);
}

#[test]
fn epoch_store_refusals_and_corrupt_index() {
    let temp = common::temp_dir();
    let root = temp.to_string_lossy().into_owned();
    assert_eq!(
        EpochStore::new("", 1).err().expect("empty root").message,
        "root must be a non-empty path"
    );
    assert_eq!(
        EpochStore::new(&root, 0)
            .err()
            .expect("window zero")
            .message,
        "window must be >= 1"
    );
    let file_path = temp.join("notadir");
    fs::write(&file_path, b"x").expect("write file");
    assert_eq!(
        EpochStore::new(&file_path.to_string_lossy(), 1)
            .err()
            .expect("file root")
            .message,
        "cannot create store root"
    );

    let mut store = EpochStore::new(&root, 3).expect("store");
    let vault = [9u8; 32];
    let key = [1u8; 32];
    assert_eq!(
        store.put(0, &key, &vault).unwrap_err().message,
        "era must be a positive integer"
    );
    assert_eq!(
        store.get(-1, &key, None).unwrap_err().message,
        "era must be a positive integer"
    );
    assert_eq!(
        store.destroy(0, &vault).unwrap_err().message,
        "era must be a positive integer"
    );
    assert_eq!(
        store.put(1, &key, &[0u8; 31]).unwrap_err().message,
        "vault_key must be exactly 32 bytes"
    );
    assert_eq!(
        store.put(1, &[1u8; 31], &vault).unwrap_err().message,
        "key must be exactly 32 bytes"
    );
    assert_eq!(
        store.get(1, &vault, Some(-1)).unwrap_err().message,
        "invalid current value"
    );
    assert_eq!(
        store.prune(-1, &vault).unwrap_err().message,
        "invalid current value"
    );
    assert_eq!(
        store.get(5, &vault, None).unwrap_err().message,
        "unknown era"
    );
    store.put(3, &key, &vault).expect("put 3");
    assert_eq!(
        store.get(3, &vault, Some(2)).unwrap_err().message,
        "era is in the future"
    );
    assert!(store.prune(3, &vault).expect("small prune").is_empty());

    // Pending index enforcement.
    let index_path = Path::new(&root).join("index.json");
    fs::write(
        &index_path,
        r#"{"destroyed":[],"pending":[3],"pending_proofs":{"3":"deadbeef"}}"#,
    )
    .expect("write pending index");
    assert_eq!(
        store.get(3, &vault, None).unwrap_err().message,
        "era destruction is pending"
    );
    assert_eq!(
        store.put(3, &key, &vault).unwrap_err().message,
        "cannot resurrect a destroyed or pending-destroy era"
    );
    assert_eq!(
        store.prune(10, &vault).unwrap_err().message,
        "invalid pending completion proof"
    );
    fs::write(
        &index_path,
        r#"{"destroyed":[],"pending":[3],"pending_proofs":{}}"#,
    )
    .expect("write pending index without proof");
    assert_eq!(
        store.prune(10, &vault).unwrap_err().message,
        "pending era has no completion proof"
    );

    fs::write(&index_path, b"{not json").expect("corrupt index");
    assert_eq!(store.eras().unwrap_err().message, "Failed to load index");
    fs::write(&index_path, br#"{"destroyed":"bad"}"#).expect("bad index field");
    assert_eq!(store.eras().unwrap_err().message, "Failed to load index");
    fs::write(&index_path, br#"{"pending":[true]}"#).expect("bad pending");
    assert!(store.eras().is_err());
    assert_eq!(
        EpochStore::new(&root, 3)
            .err()
            .expect("reload corrupt")
            .message,
        "Failed to load index"
    );
}

#[test]
fn epoch_store_symlink_root_refused() {
    let temp = common::temp_dir();
    let target = temp.join("target");
    fs::create_dir(&target).expect("mkdir target");
    let link = temp.join("link");
    #[cfg(unix)]
    let created = std::os::unix::fs::symlink(&target, &link);
    #[cfg(windows)]
    let created = std::os::windows::fs::symlink_dir(&target, &link);
    if created.is_err() {
        eprintln!("skipping symlink root test: symlink creation unavailable");
        return;
    }
    let err = EpochStore::new(&link.to_string_lossy(), 3)
        .err()
        .expect("symlink root refused");
    assert_eq!(err.message, "store root must not be a symlink");
}

#[test]
fn with_store_lock_releases_cleanly_and_preserves_foreign_lock() {
    let temp = common::temp_dir();
    let root = temp.to_string_lossy().into_owned();
    with_store_lock(&root, || -> Result<(), StoreError> { Ok(()) }).expect("lock");
    let lock_path = temp.join(EPOCH_LOCK_NAME);
    assert!(!lock_path.exists());

    let lock_for_closure = lock_path.clone();
    with_store_lock(&root, || {
        fs::write(&lock_for_closure, "999999 1 foreign\n").map_err(|e| {
            algovoi_bubble_production::core::epoch_store::StoreError::new(e.to_string())
        })
    })
    .expect("foreign lock");
    let raw = fs::read_to_string(&lock_path).expect("foreign lock remains");
    assert_eq!(raw, "999999 1 foreign\n");
}
