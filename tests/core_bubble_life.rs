// SPDX-License-Identifier: Apache-2.0
mod common;

use algovoi_bubble_production::core::bubble_life::{
    advance, death_policy, dormancy_policy, key_at, life_health, life_openable, make_policy, open,
    ratchet, seal, LifePolicy, LIFE_KEY_BYTES, LIFE_MAX_EPOCH, LIFE_NONCE_BYTES, LIFE_TAG_BYTES,
};
use algovoi_bubble_production::core::bytes::{bytes_to_hex, must_hex_to_bytes};

#[test]
fn bubble_life_matches_python_fixture() {
    let fx = common::fixture();
    let life = common::as_map(fx.get("bubble_life").expect("bubble_life fixture"));
    let seed = must_hex_to_bytes(common::as_str(life.get("seed").expect("seed")));
    let k3 = key_at(&seed, 3).expect("key_at 3");
    let key_at_map = common::as_map(life.get("key_at").expect("key_at map"));
    assert_eq!(
        bytes_to_hex(&k3),
        common::as_str(key_at_map.get("3").expect("key 3"))
    );
    assert_eq!(
        key_at(&seed, 2).expect("key 2"),
        ratchet(&seed, 2).expect("ratchet")
    );
    assert_eq!(key_at(&seed, 1).expect("key 1"), seed);

    let seal_key = key_at(&seed, 7).expect("key 7");
    let seal_map = common::as_map(life.get("seal").expect("seal fixture"));
    assert_eq!(
        bytes_to_hex(&seal_key),
        common::as_str(seal_map.get("key").expect("seal key"))
    );
    let epoch = common::as_i64(seal_map.get("epoch").expect("seal epoch"));
    let habitat = must_hex_to_bytes(common::as_str(
        seal_map.get("habitat").expect("seal habitat"),
    ));
    let blob = must_hex_to_bytes(common::as_str(seal_map.get("blob").expect("seal blob")));
    let opened = open(&seal_key, &blob, epoch, &habitat).expect("open fixture blob");
    assert_eq!(
        bytes_to_hex(&opened),
        common::as_str(seal_map.get("plaintext").expect("plaintext"))
    );
    assert!(open(&seal_key, &blob, 8, &habitat).is_err());
    assert!(open(&seal_key, &blob, epoch, b"other").is_err());

    let fresh = seal(&seal_key, b"fresh", 7, b"h").expect("seal fresh");
    assert_eq!(fresh.len(), LIFE_NONCE_BYTES + LIFE_TAG_BYTES + 5);
    let pt = open(&seal_key, &fresh, 7, b"h").expect("open fresh");
    assert_eq!(pt, b"fresh");
    let mut tampered = fresh.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    let err = open(&seal_key, &tampered, 7, b"h").unwrap_err();
    assert_eq!(err.message, "decryption failed");
}

#[test]
fn bubble_life_refusals_match_reference_messages() {
    let seed = [7u8; LIFE_KEY_BYTES];
    assert_eq!(
        key_at(&seed[..31], 1).unwrap_err().message,
        "Key must be 32 bytes"
    );
    assert_eq!(
        key_at(&seed, 0).unwrap_err().message,
        "epoch must be an integer >= 1 for key_at"
    );
    assert_eq!(
        key_at(&seed, LIFE_MAX_EPOCH + 1).unwrap_err().message,
        "epoch exceeds the supported maximum"
    );
    assert_eq!(
        ratchet(&seed, 1).unwrap_err().message,
        "epoch must be an integer >= 2 for ratchet"
    );
    assert_eq!(
        ratchet(&seed, LIFE_MAX_EPOCH + 1).unwrap_err().message,
        "epoch exceeds the supported maximum"
    );
    assert_eq!(
        seal(&seed[..31], b"x", 1, b"h").unwrap_err().message,
        "Key must be 32 bytes"
    );
    assert_eq!(
        seal(&seed, b"x", 0, b"h").unwrap_err().message,
        "epoch must be an integer in [1, MAX_EPOCH] for AAD"
    );
    assert_eq!(
        open(&seed[..31], &[0u8; 28], 1, b"h").unwrap_err().message,
        "Key must be 32 bytes"
    );
    assert_eq!(
        open(&seed, &[0u8; 27], 1, b"h").unwrap_err().message,
        "blob is too short"
    );
    assert_eq!(
        open(&seed, &[0u8; 28], 0, b"h").unwrap_err().message,
        "epoch must be an integer in [1, MAX_EPOCH] for AAD"
    );
    let blob = seal(&seed, b"x", 1, b"h").expect("seal");
    let other_key = [8u8; LIFE_KEY_BYTES];
    assert_eq!(
        open(&other_key, &blob, 1, b"h").unwrap_err().message,
        "decryption failed"
    );
}

#[test]
fn bubble_life_policies_health_openable_and_advance() {
    let death = death_policy(2).expect("death policy");
    assert_eq!(life_health(&death, 2).expect("alive"), "alive");
    assert_eq!(life_health(&death, 3).expect("dead"), "dead");
    assert!(life_openable(&death, 5, 5, 2).expect("openable"));
    assert!(!life_openable(&death, 4, 5, 2).expect("not openable"));
    assert!(!life_openable(&death, 5, 5, 3).expect("dead not openable"));
    assert!(!life_openable(&death, 6, 5, 0).expect("future not openable"));

    let dormancy = dormancy_policy(1, 3).expect("dormancy policy");
    assert_eq!(life_health(&dormancy, 1).expect("alive"), "alive");
    assert_eq!(life_health(&dormancy, 2).expect("starving"), "starving");
    assert_eq!(life_health(&dormancy, 4).expect("dead"), "dead");
    assert!(life_openable(&dormancy, 2, 5, 2).expect("openable"));
    assert!(!life_openable(&dormancy, 1, 5, 2).expect("not openable"));
    assert!(!life_openable(&dormancy, 5, 5, 4).expect("dead"));

    assert_eq!(advance(1).expect("advance"), 2);
    assert_eq!(
        advance(0).unwrap_err().message,
        "current_epoch must be a positive integer"
    );
    assert_eq!(
        advance(LIFE_MAX_EPOCH).unwrap_err().message,
        "current_epoch cannot advance past MAX_EPOCH"
    );

    assert_eq!(
        death_policy(-1).unwrap_err().message,
        "stale_after_days must be a non-negative integer"
    );
    assert_eq!(
        dormancy_policy(-1, 1).unwrap_err().message,
        "day counts must be non-negative"
    );
    assert_eq!(
        dormancy_policy(3, 2).unwrap_err().message,
        "destroy_after_days must be >= stale_after_days"
    );
    assert_eq!(
        make_policy(LifePolicy {
            name: "other".to_owned(),
            stale_after_days: 0,
            destroy_after_days: None,
            retains_past: false,
        })
        .unwrap_err()
        .message,
        "unknown policy"
    );
    assert_eq!(
        make_policy(LifePolicy {
            name: "death".to_owned(),
            stale_after_days: -1,
            destroy_after_days: None,
            retains_past: false,
        })
        .unwrap_err()
        .message,
        "stale_after_days must be a non-negative integer"
    );
    assert_eq!(
        make_policy(LifePolicy {
            name: "dormancy".to_owned(),
            stale_after_days: 1,
            destroy_after_days: Some(0),
            retains_past: true,
        })
        .unwrap_err()
        .message,
        "destroy_after_days must be >= stale_after_days"
    );
    assert_eq!(
        make_policy(LifePolicy {
            name: "dormancy".to_owned(),
            stale_after_days: 1,
            destroy_after_days: None,
            retains_past: true,
        })
        .unwrap_err()
        .message,
        "dormancy requires destroy_after_days"
    );
    assert_eq!(
        make_policy(LifePolicy {
            name: "death".to_owned(),
            stale_after_days: 1,
            destroy_after_days: Some(1),
            retains_past: true,
        })
        .unwrap_err()
        .message,
        "death policy cannot retain past epochs"
    );
    assert_eq!(
        life_health(&death, -1).unwrap_err().message,
        "days_idle cannot be negative"
    );
    assert_eq!(
        life_openable(&death, 0, 1, 0).unwrap_err().message,
        "epoch arguments must be integers in [1, MAX_EPOCH]"
    );
    let bogus = LifePolicy {
        name: "bogus".to_owned(),
        stale_after_days: 0,
        destroy_after_days: None,
        retains_past: false,
    };
    assert_eq!(
        life_health(&bogus, 0).unwrap_err().message,
        "unknown policy"
    );
    assert_eq!(
        life_openable(&bogus, 1, 1, 0).unwrap_err().message,
        "unknown policy"
    );
    let mut missing_destroy = dormancy;
    missing_destroy.destroy_after_days = None;
    assert_eq!(
        life_health(&missing_destroy, 2).unwrap_err().message,
        "dormancy requires destroy_after_days"
    );
    assert!(!life_openable(&missing_destroy, 1, 1, 0).expect("missing destroy returns false"));
}
