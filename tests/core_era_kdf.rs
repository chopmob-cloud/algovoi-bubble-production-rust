// SPDX-License-Identifier: Apache-2.0
mod common;

use algovoi_bubble_production::core::bytes::{bytes_to_hex, must_hex_to_bytes};
use algovoi_bubble_production::core::era_kdf::{
    derive_era_key, era_key_chain, ratchet_step, sha256_hex, KdfError, KDF_MAX_ERA, KDF_MAX_FIELD,
};

#[test]
fn era_kdf_matches_python_fixture() {
    let fx = common::fixture();
    let kdf = common::as_map(fx.get("era_kdf").expect("era_kdf fixture"));
    let derive = common::as_map(kdf.get("derive").expect("derive"));
    let secret = must_hex_to_bytes(common::as_str(kdf.get("secret").expect("secret")));
    let habitat = must_hex_to_bytes(common::as_str(
        kdf.get("habitat_digest").expect("habitat_digest"),
    ));
    let mlkem = must_hex_to_bytes(common::as_str(
        kdf.get("mlkem_ct_digest").expect("mlkem_ct_digest"),
    ));
    let got = derive_era_key(
        &secret,
        common::as_str(derive.get("suite_id").expect("suite_id")),
        common::as_i64(derive.get("era").expect("era")),
        &habitat,
        &mlkem,
        common::as_str(derive.get("purpose").expect("purpose")),
    )
    .expect("derive era key");
    assert_eq!(
        bytes_to_hex(&got),
        common::as_str(derive.get("out").expect("out"))
    );

    let rs = common::as_map(kdf.get("ratchet_step").expect("ratchet_step"));
    let step = ratchet_step(
        &must_hex_to_bytes(common::as_str(rs.get("prev").expect("prev"))),
        common::as_i64(rs.get("era").expect("era")),
        common::as_str(rs.get("purpose").expect("purpose")),
    )
    .expect("ratchet step");
    assert_eq!(
        bytes_to_hex(&step),
        common::as_str(rs.get("out").expect("out"))
    );

    let err = derive_era_key(
        &secret,
        common::as_str(derive.get("suite_id").expect("suite_id")),
        common::as_i64(derive.get("era").expect("era")),
        &[],
        &mlkem,
        "era",
    )
    .unwrap_err();
    assert_eq!(err, KdfError::EmptyHabitatDigest);
    let err = derive_era_key(
        &secret,
        common::as_str(derive.get("suite_id").expect("suite_id")),
        1025,
        &habitat,
        &mlkem,
        "era",
    )
    .unwrap_err();
    assert_eq!(
        err,
        KdfError::EraTooLarge {
            max: KDF_MAX_ERA,
            era: 1025
        }
    );
}

#[test]
fn era_kdf_python_golden_vectors_and_field_binding() {
    let secret =
        must_hex_to_bytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    let habitat = must_hex_to_bytes(&"deadbeef".repeat(8));
    let mlkem = must_hex_to_bytes(&"cafebabe".repeat(8));
    let derive = |suite: &str, era: i64, hab: &[u8], ct: &[u8], purpose: &str| {
        derive_era_key(&secret, suite, era, hab, ct, purpose).expect("derive")
    };
    let base = derive("bubble-hybrid-2026", 7, &habitat, &mlkem, "era-key");
    assert_eq!(
        bytes_to_hex(&base),
        "7520700bbf2130a2336dbfe78d09bfb0bd3f2f8c00cdbcd1214aa6edd7d3295c"
    );
    assert_eq!(
        base,
        derive("bubble-hybrid-2026", 7, &habitat, &mlkem, "era-key")
    );
    assert_ne!(
        base,
        derive("bubble-hybrid-2027", 7, &habitat, &mlkem, "era-key")
    );
    assert_ne!(
        base,
        derive("bubble-hybrid-2026", 8, &habitat, &mlkem, "era-key")
    );
    assert_ne!(
        base,
        derive(
            "bubble-hybrid-2026",
            7,
            &must_hex_to_bytes(&"beef".repeat(8)),
            &mlkem,
            "era-key"
        )
    );
    assert_ne!(
        base,
        derive(
            "bubble-hybrid-2026",
            7,
            &habitat,
            &must_hex_to_bytes(&"beef".repeat(8)),
            "era-key"
        )
    );
    assert_ne!(
        base,
        derive("bubble-hybrid-2026", 7, &habitat, &mlkem, "era-key-v2")
    );
    let flipped_secret = {
        let mut s = secret.clone();
        s[0] ^= 1;
        s
    };
    assert_ne!(
        base,
        derive_era_key(
            &flipped_secret,
            "bubble-hybrid-2026",
            7,
            &habitat,
            &mlkem,
            "era-key"
        )
        .expect("derive")
    );

    let chain = era_key_chain(
        &secret,
        &[0, 1, 2],
        "bubble-hybrid-2026",
        &habitat,
        &mlkem,
        "",
    )
    .expect("chain");
    let chain_hex: Vec<String> = [0, 1, 2]
        .iter()
        .map(|era| bytes_to_hex(chain.get(era).expect("era key")))
        .collect();
    assert_eq!(
        chain_hex,
        vec![
            "699d2018520ad7f1ac7a8a909e9561392661b7034daa976e3d45743f4741644f".to_owned(),
            "8dd78b6d0f44a11a231231e17712bf941019f29206d053b77c66be8cfb35cc55".to_owned(),
            "43bd5c701270bcfc86cac803da8e30fa012f508d3e9d22af6b5195795a789407".to_owned(),
        ]
    );
    assert_eq!(
        chain,
        era_key_chain(
            &secret,
            &[0, 1, 2],
            "bubble-hybrid-2026",
            &habitat,
            &mlkem,
            "era"
        )
        .expect("default purpose")
    );
}

#[test]
fn era_kdf_validation_and_ratchet_behaviour() {
    let secret =
        must_hex_to_bytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    let habitat = vec![1u8; 32];
    let mlkem = vec![2u8; 32];
    let err = derive_era_key(&secret, "suite", -1, &habitat, &mlkem, "p").unwrap_err();
    assert_eq!(err, KdfError::NegativeEra(-1));
    assert_eq!(err.to_string(), "era must be non-negative, got -1");

    let err = derive_era_key(&secret, "suite", 10_i64.pow(6), &habitat, &mlkem, "p").unwrap_err();
    assert_eq!(
        err,
        KdfError::EraTooLarge {
            max: KDF_MAX_ERA,
            era: 10_i64.pow(6)
        }
    );
    assert_eq!(err.to_string(), "era must be <= 1024, got 1000000");

    let at_ceiling = derive_era_key(&secret, "suite", KDF_MAX_ERA, &habitat, &mlkem, "p")
        .expect("era at ceiling allowed");
    assert_eq!(at_ceiling.len(), 32);

    let err = derive_era_key(&secret, "suite", 1, &habitat, &[], "p").unwrap_err();
    assert_eq!(err, KdfError::EmptyMlkemCtDigest);
    let err = derive_era_key(&secret, "suite", 1, &[], &mlkem, "p").unwrap_err();
    assert_eq!(err, KdfError::EmptyHabitatDigest);

    let at_limit = "x".repeat(KDF_MAX_FIELD);
    let key = derive_era_key(&secret, "suite", 1, &habitat, &mlkem, &at_limit).expect("at limit");
    assert_eq!(key.len(), 32);
    let oversized = "x".repeat(KDF_MAX_FIELD + 1);
    let err = derive_era_key(&secret, "suite", 1, &habitat, &mlkem, &oversized).unwrap_err();
    assert_eq!(
        err,
        KdfError::FieldTooLarge {
            size: KDF_MAX_FIELD + 1,
            max: KDF_MAX_FIELD
        }
    );

    // Length-prefixed info prevents cross-field collisions.
    let k1 = derive_era_key(&secret, "a|b", 7, b"c", b"d", "p").expect("derive");
    let k2 = derive_era_key(&secret, "a", 7, b"b|c", b"d", "p").expect("derive");
    assert_ne!(k1, k2);

    // Ratchet order matters; empty purpose defaults to "era".
    let k12 =
        ratchet_step(&ratchet_step(&secret, 1, "era").expect("step"), 2, "era").expect("step");
    let k21 =
        ratchet_step(&ratchet_step(&secret, 2, "era").expect("step"), 1, "era").expect("step");
    assert_ne!(k12, k21);
    assert_ne!(
        ratchet_step(&secret, 1, "era").expect("step"),
        ratchet_step(&secret, 2, "era").expect("step")
    );
    assert_eq!(
        ratchet_step(&secret, 9, "").expect("empty purpose"),
        ratchet_step(&secret, 9, "era").expect("default purpose")
    );

    let chain = era_key_chain(&secret, &[3, 7], "suite", &habitat, &mlkem, "p").expect("chain");
    let k3 = derive_era_key(&secret, "suite", 3, &habitat, &mlkem, "p").expect("derive");
    assert_eq!(chain.get(&3), Some(&k3));
    assert_eq!(
        chain.get(&7),
        Some(&ratchet_step(&k3, 7, "p").expect("step"))
    );

    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}
