// SPDX-License-Identifier: Apache-2.0
mod common;

use algovoi_bubble_production::core::bytes::{bytes_to_hex, must_hex_to_bytes};
use algovoi_bubble_production::core::sign_binding::{
    bundle_for, bundle_from_halves, context_message, context_string, ml_dsa65_from_seed,
    pqc_key_from_seed, sign as sign_payload, verify, Ed25519PrivateKey, Ed25519PublicKey,
    HsmSigningHalf, MLDSA65PrivateKey, MLDSA65PublicKey, PrivateKey, PublicKey, SignError,
    SignatureBundle, SigningHalf, SoftwareSigningHalf, MLDSA65_PUBLIC_KEY_LEN,
    MLDSA65_SIGNATURE_LEN,
};

fn fixture_keys() -> (
    Ed25519PrivateKey,
    MLDSA65PrivateKey,
    Ed25519PublicKey,
    MLDSA65PublicKey,
) {
    let fx = common::fixture();
    let sb = common::as_map(fx.get("sign_binding").expect("sign_binding fixture"));
    let classical_seed = must_hex_to_bytes(common::as_str(
        sb.get("classical_seed").expect("classical_seed"),
    ));
    let pqc_seed = must_hex_to_bytes(common::as_str(sb.get("pqc_seed").expect("pqc_seed")));
    let classical_public = common::as_str(sb.get("classical_public").expect("classical_public"));
    let pqc_public = common::as_str(sb.get("pqc_public").expect("pqc_public"));
    let ed_priv = Ed25519PrivateKey::from_private_bytes(&classical_seed).expect("ed private");
    let pqc_priv = pqc_key_from_seed(&pqc_seed).expect("pqc private");
    assert_eq!(
        bytes_to_hex(&ed_priv.public_key().public_bytes_raw()),
        classical_public
    );
    assert_eq!(
        bytes_to_hex(&pqc_priv.public_key().public_bytes_raw()),
        pqc_public
    );
    let ed_pub =
        Ed25519PublicKey::from_bytes(&must_hex_to_bytes(classical_public)).expect("ed public");
    let pqc_pub = MLDSA65PublicKey::from_bytes(&must_hex_to_bytes(pqc_public)).expect("pqc public");
    (ed_priv, pqc_priv, ed_pub, pqc_pub)
}

#[test]
fn sign_binding_matches_python_fixture() {
    let fx = common::fixture();
    let sb = common::as_map(fx.get("sign_binding").expect("sign_binding fixture"));
    let ctx = context_string("bubble-production-v1", 7).expect("context");
    assert_eq!(ctx, common::as_str(sb.get("context").expect("context")));
    assert!(context_string("bad|suite", 0).is_err());

    let (ed_priv, pqc_priv, ed_pub, pqc_pub) = fixture_keys();
    let payload = b"hello payload";
    let bundle =
        bundle_for(&ed_priv, &pqc_priv, "bubble-production-v1", 7, payload).expect("bundle");
    assert!(bundle.verify(
        &PublicKey::Ed25519(ed_priv.public_key()),
        &PublicKey::MlDsa65(pqc_priv.public_key()),
        "bubble-production-v1",
        7,
        payload
    ));
    assert!(bundle.verify(
        &PublicKey::Ed25519(ed_pub),
        &PublicKey::MlDsa65(pqc_pub.clone()),
        "bubble-production-v1",
        7,
        payload
    ));
    assert!(!bundle.verify(
        &PublicKey::Ed25519(ed_pub),
        &PublicKey::MlDsa65(pqc_pub),
        "bubble-production-v1",
        8,
        payload
    ));
    // Same key in both roles is refused.
    let err = bundle_for(&ed_priv, &ed_priv, "bubble-production-v1", 7, payload).unwrap_err();
    assert!(err.to_string().contains("distinct"), "error = {err}");
}

#[test]
fn sign_binding_public_key_constructors_and_lengths() {
    let (ed_priv, pqc_priv, ed_pub, pqc_pub) = fixture_keys();
    assert_eq!(
        ed_pub.public_bytes_raw(),
        ed_priv.public_key().public_bytes_raw()
    );
    assert_eq!(
        pqc_pub.public_bytes_raw(),
        pqc_priv.public_key().public_bytes_raw()
    );
    assert_eq!(pqc_pub.public_bytes_raw().len(), MLDSA65_PUBLIC_KEY_LEN);
    assert_eq!(ed_priv.private_bytes_raw().len(), 32);
    assert_eq!(pqc_priv.private_bytes_raw().len(), 32);

    assert_eq!(
        Ed25519PublicKey::from_bytes(&[0u8; 31]).unwrap_err(),
        SignError::Ed25519PublicKeyLength
    );
    assert_eq!(
        Ed25519PrivateKey::from_private_bytes(&[0u8; 31]).unwrap_err(),
        SignError::Ed25519PrivateKeyLength
    );
    assert_eq!(
        MLDSA65PublicKey::from_bytes(&[0u8; 1951]).unwrap_err(),
        SignError::MlDsa65PublicKeyLength
    );
    assert_eq!(
        MLDSA65PrivateKey::from_seed(&[0u8; 31]).unwrap_err(),
        SignError::MlDsa65SeedLength
    );
    assert_eq!(
        ml_dsa65_from_seed(&[0u8; 33]).unwrap_err(),
        SignError::MlDsa65SeedLength
    );
    assert_eq!(
        pqc_key_from_seed(&[0u8; 0]).unwrap_err(),
        SignError::MlDsa65SeedLength
    );
    assert_eq!(
        Ed25519PublicKey::from_bytes(&[0u8; 31])
            .unwrap_err()
            .to_string(),
        "Ed25519 public key must be 32 bytes"
    );
    assert_eq!(
        MLDSA65PrivateKey::from_seed(&[0u8; 31])
            .unwrap_err()
            .to_string(),
        "ML-DSA-65 seed must be exactly 32 bytes"
    );
}

#[test]
fn sign_binding_context_validation_matches_reference() {
    assert_eq!(
        context_string("bubble-suite-A", 3).expect("context"),
        "bubble-sig-v1|bubble-suite-A|era=3"
    );
    for bad in [
        "a|era=9",
        "a=b",
        "bubble-suite-A\n",
        "",
        ".leading-dot",
        &"a".repeat(65),
    ] {
        let err = context_string(bad, 7).unwrap_err();
        assert_eq!(err, SignError::InvalidSuiteId);
        assert_eq!(
            err.to_string(),
            "suite_id is not a valid token (allowed: [A-Za-z0-9._-], 1-64 chars; separators are not permitted inside fields)"
        );
    }
    assert!(context_string("a", 7).is_ok());
    assert!(context_string(&"a".repeat(64), 7).is_ok());
    assert_eq!(
        context_string("bubble-suite-A", -1).unwrap_err(),
        SignError::NegativeEra
    );
    assert_eq!(
        context_string("bubble-suite-A", -1)
            .unwrap_err()
            .to_string(),
        "era must be a non-negative int"
    );

    let msg = context_message("bubble-suite-A", 3, b"payload").expect("message");
    let expected_ctx = "bubble-sig-v1|bubble-suite-A|era=3";
    let expected_digest = algovoi_bubble_production::core::era_kdf::sha256_hex(b"payload");
    assert_eq!(
        bytes_to_hex(&msg),
        format!(
            "{}{}",
            bytes_to_hex(expected_ctx.as_bytes()),
            expected_digest
        )
    );
    assert!(context_message("bad|suite", 0, b"payload").is_err());
}

#[test]
fn sign_binding_structural_ed25519_halves_cover_python_and_ts_tests() {
    let classical = Ed25519PrivateKey::generate().expect("generate classical");
    let pqc_ed = Ed25519PrivateKey::generate().expect("generate second key");
    let classical_pub = PublicKey::Ed25519(classical.public_key());
    let pqc_pub = PublicKey::Ed25519(pqc_ed.public_key());
    let suite = "bubble-suite-A";
    let era = 3;
    let payload = b"era-3 checkpoint record";
    let bundle = bundle_for(&classical, &pqc_ed, suite, era, payload).expect("bundle");
    assert!(bundle.verify(&classical_pub, &pqc_pub, suite, era, payload));

    let missing_classical = SignatureBundle::new(None, bundle.pqc_sig.clone());
    assert!(!missing_classical.verify(&classical_pub, &pqc_pub, suite, era, payload));
    let missing_pqc = SignatureBundle::new(bundle.classical_sig.clone(), None);
    assert!(!missing_pqc.verify(&classical_pub, &pqc_pub, suite, era, payload));

    // A classical-only forgery over another payload fails while PQC still gates.
    let forged = sign_payload(
        &PrivateKey::Ed25519(classical.clone()),
        suite,
        era,
        b"attacker-chosen payload",
    )
    .expect("sign");
    let forged_bundle = SignatureBundle::new(Some(forged), bundle.pqc_sig.clone());
    assert!(!forged_bundle.verify(&classical_pub, &pqc_pub, suite, era, payload));
    assert!(!verify(
        &pqc_pub,
        bundle.pqc_sig.as_ref().expect("pqc sig"),
        suite,
        era,
        b"attacker-chosen payload"
    ));

    let mut tamp = bundle.pqc_sig.clone().expect("pqc sig");
    tamp[0] ^= 0xff;
    let tampered = SignatureBundle::new(bundle.classical_sig.clone(), Some(tamp));
    assert!(!tampered.verify(&classical_pub, &pqc_pub, suite, era, payload));

    let classical_sig = bundle.classical_sig.as_ref().expect("classical sig");
    assert!(!verify(
        &classical_pub,
        classical_sig,
        suite,
        era + 1,
        payload
    ));
    assert!(!verify(
        &classical_pub,
        classical_sig,
        "bubble-suite-B",
        era,
        payload
    ));
    assert!(!verify(
        &classical_pub,
        classical_sig,
        suite,
        era,
        b"different record"
    ));
    assert!(!verify(
        &classical_pub,
        bundle.pqc_sig.as_ref().expect("pqc sig"),
        suite,
        era,
        payload
    ));
    assert!(!verify(&pqc_pub, classical_sig, suite, era, payload));

    // Same public key in both roles fails verification even if both signatures exist.
    let same_key_bundle = SignatureBundle::new(
        Some(classical.sign(&context_message(suite, era, payload).expect("message"))),
        Some(classical.sign(&context_message(suite, era, payload).expect("message"))),
    );
    assert!(!same_key_bundle.verify(&classical_pub, &classical_pub, suite, era, payload));

    let empty_public = SoftwareSigningHalf::new(classical.clone());
    assert!(!empty_public.public_key_bytes().is_empty());
}

#[test]
fn sign_binding_software_and_hsm_halves_match_direct_bundle() {
    let suite = "bubble-suite-A";
    let era = 3;
    let payload = b"era-3 checkpoint record";
    let classical = Ed25519PrivateKey::generate().expect("classical");
    let pqc = MLDSA65PrivateKey::generate().expect("pqc");
    let direct = bundle_for(&classical, &pqc, suite, era, payload).expect("direct bundle");

    let via_halves = bundle_from_halves(
        &SoftwareSigningHalf::from_ed25519(&classical),
        &SoftwareSigningHalf::from_ml_dsa65(&pqc),
        suite,
        era,
        payload,
    )
    .expect("halves bundle");
    assert_eq!(via_halves.classical_sig, direct.classical_sig);
    for bundle in [&direct, &via_halves] {
        assert!(bundle.verify(
            &PublicKey::Ed25519(classical.public_key()),
            &PublicKey::MlDsa65(pqc.public_key()),
            suite,
            era,
            payload
        ));
    }

    struct FakeHsmKey {
        key: PrivateKey,
    }
    impl SigningHalf for FakeHsmKey {
        fn public_key_bytes(&self) -> Vec<u8> {
            self.key.public_key_bytes()
        }
        fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignError> {
            self.key.sign(message)
        }
    }
    let via_hsm = bundle_from_halves(
        &HsmSigningHalf::new(FakeHsmKey {
            key: PrivateKey::Ed25519(classical.clone()),
        }),
        &HsmSigningHalf::new(FakeHsmKey {
            key: PrivateKey::MlDsa65(pqc.clone()),
        }),
        suite,
        era,
        payload,
    )
    .expect("hsm bundle");
    assert_eq!(via_hsm.classical_sig, direct.classical_sig);
    for bundle in [&direct, &via_hsm] {
        assert!(bundle.verify(
            &PublicKey::Ed25519(classical.public_key()),
            &PublicKey::MlDsa65(pqc.public_key()),
            suite,
            era,
            payload
        ));
    }
    assert_eq!(
        HsmSigningHalf::from_option(None).unwrap_err(),
        SignError::InvalidHsmKey
    );
}

#[test]
fn sign_binding_ml_dsa65_individual_sign_and_verify() {
    let (_ed_priv, pqc_priv, _ed_pub, pqc_pub) = fixture_keys();
    let message = context_message("bubble-production-v1", 7, b"hello payload").expect("message");
    let sig = pqc_priv.sign(&message).expect("ml-dsa sign");
    assert_eq!(sig.len(), MLDSA65_SIGNATURE_LEN);
    assert!(pqc_pub.verify(&sig, &message));
    let mut tampered = sig.clone();
    tampered[0] ^= 0x01;
    assert!(!pqc_pub.verify(&tampered, &message));
    assert!(!pqc_pub.verify(&message, &message));
    let mut short = sig.clone();
    short.pop();
    assert!(!pqc_pub.verify(&short, &message));

    let ed_priv = Ed25519PrivateKey::generate().expect("ed");
    let msg = context_message("suite", 0, b"payload").expect("message");
    let ed_sig = ed_priv.sign(&msg);
    assert_eq!(ed_sig.len(), 64);
    assert!(ed_priv.public_key().verify(&ed_sig, &msg));
    assert!(!ed_priv.public_key().verify(&ed_sig[..63], &msg));

    // Bundle halves signed via the public helper verify with public keys and fail on tamper.
    let bundle = bundle_for(
        &ed_priv,
        &pqc_priv,
        "bubble-production-v1",
        7,
        b"hello payload",
    )
    .expect("bundle");
    assert!(bundle.verify(
        &PublicKey::Ed25519(ed_priv.public_key()),
        &PublicKey::MlDsa65(pqc_pub.clone()),
        "bubble-production-v1",
        7,
        b"hello payload"
    ));
}
