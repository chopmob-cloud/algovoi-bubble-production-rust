// SPDX-License-Identifier: Apache-2.0
mod common;

use std::fs;

use algovoi_bubble_production::core::bytes::{bytes_to_hex, must_hex_to_bytes};
use algovoi_bubble_production::core::era_custody::{
    split_root, validate_metadata_object, CustodyMetadata,
};
use algovoi_bubble_production::era_vault::{
    destroy_era, open_with_shares, seal_with_shares, vault_key_from_shares, EraVaultError,
    VAULT_WINDOW,
};
use algovoi_bubble_production::germline_soma::create_soma_root;

use common::{as_i64, as_list, as_map, as_str};

fn vault_setup(
    fx: &algovoi_bubble_production::core::canon::Object,
) -> (Vec<Vec<u8>>, CustodyMetadata) {
    let c = as_map(&fx["era_custody"]);
    let shards: Vec<Vec<u8>> = as_list(&c["shards"])
        .iter()
        .map(|item| must_hex_to_bytes(as_str(item)))
        .collect();
    let metadata = validate_metadata_object(as_map(&c["metadata"])).expect("fixture metadata");
    (shards, metadata)
}

fn expect_vault_error<T>(result: Result<T, EraVaultError>) -> EraVaultError {
    match result {
        Ok(_) => panic!("expected EraVaultError"),
        Err(error) => error,
    }
}

#[test]
fn era_vault_matches_python() {
    let fx = common::fixture();
    let v = as_map(&fx["era_vault"]);
    let (shards, metadata) = vault_setup(&fx);
    let habitat = must_hex_to_bytes(as_str(&v["habitat"]));
    let key = vault_key_from_shares(&shards, &metadata, &habitat).expect("vault key");
    assert_eq!(bytes_to_hex(&key), as_str(&v["vault_key"]));

    let work = common::temp_dir();
    let store_path = work.join("store");
    common::copy_dir_all(&common::fixture_dir(as_str(&v["dir"])), &store_path);
    let blob = must_hex_to_bytes(as_str(&v["blob"]));
    let error = expect_vault_error(open_with_shares(
        &blob,
        &store_path.to_string_lossy(),
        &shards,
        &metadata,
        as_i64(&v["era"]),
        &habitat,
    ));
    assert_eq!(error.message, as_str(&v["open_after_destroy"]));
}

#[test]
fn era_vault_lifecycle_on_fresh_store() {
    let fx = common::fixture();
    let v = as_map(&fx["era_vault"]);
    let (shards, metadata) = vault_setup(&fx);
    let habitat = must_hex_to_bytes(as_str(&v["habitat"]));
    let temp = common::temp_dir();
    let store_path = temp.join("store");
    let store = store_path.to_string_lossy().into_owned();
    let plaintext = b"ts vault secret";
    let blob = seal_with_shares(plaintext, &store, &shards, &metadata, 3, &habitat).expect("seal");
    let opened = open_with_shares(&blob, &store, &shards, &metadata, 3, &habitat).expect("open");
    assert_eq!(opened, plaintext);
    let other_habitat = vec![9u8; 32];
    let _ = expect_vault_error(open_with_shares(
        &blob,
        &store,
        &shards,
        &metadata,
        3,
        &other_habitat,
    ));
    assert!(destroy_era(&store, &shards, &metadata, 3, &habitat).expect("first destroy"));
    assert!(!destroy_era(&store, &shards, &metadata, 3, &habitat).expect("second destroy"));
    let error = expect_vault_error(open_with_shares(
        &blob, &store, &shards, &metadata, 3, &habitat,
    ));
    assert!(error
        .message
        .contains("era vault open failed: era has been destroyed"));
    assert_eq!(VAULT_WINDOW, 64);
}

#[test]
fn era_vault_refusals_fail_closed() {
    let fx = common::fixture();
    let v = as_map(&fx["era_vault"]);
    let (shards, metadata) = vault_setup(&fx);
    let habitat = must_hex_to_bytes(as_str(&v["habitat"]));
    let error = expect_vault_error(vault_key_from_shares(&[vec![0u8; 8]], &metadata, &habitat));
    assert_eq!(error.message, "era vault key derivation failed");

    let temp = common::temp_dir();
    let not_a_dir = temp.join("notadir");
    fs::write(&not_a_dir, b"x").expect("write notadir");
    let error = expect_vault_error(open_with_shares(
        &must_hex_to_bytes(as_str(&v["blob"])),
        &not_a_dir.to_string_lossy(),
        &shards,
        &metadata,
        as_i64(&v["era"]),
        &habitat,
    ));
    assert!(error.message.contains("era vault store refused"));
}

#[test]
fn era_vault_opens_copied_python_store() {
    let fx = common::fixture();
    let v = as_map(&fx["era_vault"]);
    let (shards, metadata) = vault_setup(&fx);
    let habitat = must_hex_to_bytes(as_str(&v["habitat"]));
    let temp = common::temp_dir();
    let work = temp.join("store");
    common::copy_dir_all(&common::fixture_dir(as_str(&v["dir"])), &work);
    let store = work.to_string_lossy().into_owned();
    let opened = open_with_shares(
        &must_hex_to_bytes(as_str(&v["blob_keep"])),
        &store,
        &shards,
        &metadata,
        as_i64(&v["era_keep"]),
        &habitat,
    )
    .expect("open kept blob");
    assert_eq!(bytes_to_hex(&opened), as_str(&v["plaintext_keep"]));
    let error = expect_vault_error(open_with_shares(
        &must_hex_to_bytes(as_str(&v["blob"])),
        &store,
        &shards,
        &metadata,
        as_i64(&v["era"]),
        &habitat,
    ));
    assert!(error
        .message
        .contains("era vault open failed: era has been destroyed"));
}

#[test]
fn era_vault_habitat_is_bound_to_destroy() {
    let temp = common::temp_dir();
    let store = temp.join("store").to_string_lossy().into_owned();
    let root = create_soma_root().expect("root");
    let split = split_root(&root, 2, 3).expect("split");
    let shards = &split.shards[..2];
    let habitat_a = b"habitat-a";
    let habitat_b = b"habitat-b";
    let blob = seal_with_shares(
        b"vault secret",
        &store,
        shards,
        &split.metadata,
        1,
        habitat_a,
    )
    .expect("seal");
    let error = expect_vault_error(destroy_era(&store, shards, &split.metadata, 1, habitat_b));
    assert!(error.message.contains("era vault destroy failed"));
    assert_eq!(
        open_with_shares(&blob, &store, shards, &split.metadata, 1, habitat_a).expect("open"),
        b"vault secret"
    );
    assert!(destroy_era(&store, shards, &split.metadata, 1, habitat_a).expect("destroy"));
    assert!(open_with_shares(&blob, &store, shards, &split.metadata, 1, habitat_a).is_err());
}
