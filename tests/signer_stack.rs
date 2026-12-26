// SPDX-License-Identifier: Apache-2.0
mod common;

use std::sync::Arc;

use algovoi_bubble_production::composite_signer::{
    BackendSigningHalf, CompositeHybridSigner, HalfConfig, KmsSigningHalf, PKCS11SigningHalf,
    SigningBackend, SigningHalf,
};
use algovoi_bubble_production::core::bytes::{bytes_to_hex, must_hex_to_bytes};
use algovoi_bubble_production::core::canon::{Object, Value};
use algovoi_bubble_production::production_common::{
    verify_signed_statement, HybridKeyPair, VerifyOptions,
};
use algovoi_bubble_production::signer_adapter::{
    KeyRef, SignerAdapterError, SignerProvider, SoftwareSigner, SIGNER_ALGORITHM,
};

type CapFn = Arc<dyn Fn(&KeyRef, &str) -> Result<bool, SignerAdapterError> + Send + Sync>;
type HealthFn = Arc<dyn Fn() -> Result<bool, SignerAdapterError> + Send + Sync>;
type PubFn = Arc<dyn Fn(&KeyRef) -> Result<Vec<u8>, SignerAdapterError> + Send + Sync>;
type SignFn = Arc<dyn Fn(&KeyRef, &[u8]) -> Result<Vec<u8>, SignerAdapterError> + Send + Sync>;
type RawSignFn = Arc<dyn Fn(&[u8]) -> Vec<u8> + Send + Sync>;

#[derive(Clone, Default)]
struct TestBackend {
    pub_bytes: Vec<u8>,
    role: Option<&'static str>,
    cap_fn: Option<CapFn>,
    health_fn: Option<HealthFn>,
    pub_fn: Option<PubFn>,
    sign_fn: Option<SignFn>,
    classical_sign: Option<RawSignFn>,
    pqc_sign: Option<RawSignFn>,
}

impl SigningBackend for TestBackend {
    fn capability(&self, key_ref: &KeyRef, role: &str) -> Result<bool, SignerAdapterError> {
        if let Some(function) = &self.cap_fn {
            return function(key_ref, role);
        }
        if let Some(expected) = self.role {
            return Ok(role == expected);
        }
        Ok(true)
    }

    fn health(&self) -> Result<bool, SignerAdapterError> {
        if let Some(function) = &self.health_fn {
            return function();
        }
        Ok(true)
    }

    fn public_bytes(&self, key_ref: &KeyRef) -> Result<Vec<u8>, SignerAdapterError> {
        if let Some(function) = &self.pub_fn {
            return function(key_ref);
        }
        Ok(self.pub_bytes.clone())
    }

    fn sign(&self, key_ref: &KeyRef, message: &[u8]) -> Result<Vec<u8>, SignerAdapterError> {
        if let Some(function) = &self.sign_fn {
            return function(key_ref, message);
        }
        if let Some(function) = &self.classical_sign {
            return Ok(function(message));
        }
        if let Some(function) = &self.pqc_sign {
            return Ok(function(message));
        }
        Err(SignerAdapterError::new("no test signer configured"))
    }
}

fn backend_for(keypair: &Arc<HybridKeyPair>, half: &str) -> TestBackend {
    if half == "classical" {
        let keypair = Arc::clone(keypair);
        TestBackend {
            pub_bytes: keypair.public().classical.clone(),
            role: Some("classical"),
            classical_sign: Some(Arc::new(move |message| {
                keypair.classical_key().sign(message)
            })),
            ..TestBackend::default()
        }
    } else {
        let keypair = Arc::clone(keypair);
        TestBackend {
            pub_bytes: keypair.public().pqc.clone(),
            role: Some("pqc"),
            pqc_sign: Some(Arc::new(move |message| {
                keypair
                    .pqc_key()
                    .sign(message)
                    .expect("ML-DSA-65 test sign")
            })),
            ..TestBackend::default()
        }
    }
}

fn expect_signer_error<T>(result: Result<T, SignerAdapterError>, contains: &str) {
    match result {
        Err(error) => assert!(
            error.message.contains(contains),
            "error {:?} does not contain {:?}",
            error.message,
            contains
        ),
        Ok(_) => panic!("expected SignerAdapterError containing {contains:?}, got Ok"),
    }
}

fn fixture_keypair(section: &Object) -> HybridKeyPair {
    HybridKeyPair::from_private_seeds(
        &must_hex_to_bytes(common::as_str(
            section.get("classical_seed").expect("classical_seed"),
        )),
        &must_hex_to_bytes(common::as_str(section.get("pqc_seed").expect("pqc_seed"))),
    )
    .expect("fixture keypair")
}

fn statement_object(value: &Value) -> &Object {
    match value {
        Value::Object(map) => map,
        _ => panic!("statement must be an object"),
    }
}

#[test]
fn signer_adapter_matches_python() {
    let fx = common::fixture();
    let s = common::as_map(fx.get("signer_adapter").expect("signer_adapter"));
    let kp = fixture_keypair(s);
    let key_id = common::as_str(s.get("key_id").expect("key_id"));
    let key_version = common::as_str(s.get("key_version").expect("key_version"));
    let signer = SoftwareSigner::with_version(key_id, &kp, key_version).expect("signer");
    assert_eq!(signer.key_id(), key_id);
    assert_eq!(signer.key_ref().key_id(), key_id);
    assert_eq!(signer.key_ref().version(), key_version);
    assert_eq!(signer.algorithm_id(), SIGNER_ALGORITHM);
    assert_eq!(
        signer.algorithm_id(),
        common::as_str(s.get("algorithm_id").expect("algorithm_id"))
    );
    common::assert_canon_equal(
        &Value::Object(signer.public().to_dict()),
        s.get("public").expect("public"),
    );
    assert!(signer.health());
    assert_eq!(
        signer.to_string(),
        "SoftwareSigner(<private material hidden>)"
    );

    let message = must_hex_to_bytes(common::as_str(s.get("message").expect("message")));
    let statement = signer.sign(&message).expect("sign");
    let fixture_statement = statement_object(s.get("statement").expect("statement"));
    assert_eq!(
        statement.get("classical_signature"),
        fixture_statement.get("classical_signature")
    );
    assert_eq!(statement.get("era"), Some(&Value::Int(0)));
    common::assert_canon_equal(
        statement.get("payload").expect("payload"),
        fixture_statement.get("payload").expect("payload"),
    );
    assert!(verify_signed_statement(
        fixture_statement,
        signer.public(),
        &VerifyOptions {
            expected_era: 0,
            expected_suite: None,
        }
    ));
    assert!(verify_signed_statement(
        &statement,
        signer.public(),
        &VerifyOptions {
            expected_era: 0,
            expected_suite: None,
        }
    ));

    expect_signer_error(signer.sign(&[]), "message must be non-empty bytes");
    expect_signer_error(
        SoftwareSigner::new("bad id!", &kp),
        "key_id must be a bounded token",
    );
    expect_signer_error(
        SoftwareSigner::with_version("key-1", &kp, &"x".repeat(33)),
        "key version must be a bounded token",
    );
    expect_signer_error(KeyRef::new("-bad"), "key_id must be a bounded token");
    expect_signer_error(
        KeyRef::with_version("key-1", ""),
        "key version must be a bounded token",
    );
    let default_version = SoftwareSigner::new("key-1", &kp).expect("default version");
    assert_eq!(default_version.key_ref().version(), "1");
    let long_ok = "a".repeat(64);
    let long_bad = "a".repeat(65);
    assert!(KeyRef::new(&long_ok).is_ok());
    expect_signer_error(KeyRef::new(&long_bad), "key_id must be a bounded token");
    let version_ok = "a".repeat(32);
    let version_bad = "a".repeat(33);
    assert!(KeyRef::with_version("key-1", &version_ok).is_ok());
    expect_signer_error(
        KeyRef::with_version("key-1", &version_bad),
        "key version must be a bounded token",
    );
    assert!(KeyRef::new("A0_.:-z").is_ok());
}

#[test]
fn composite_signer_matches_python() {
    let fx = common::fixture();
    let c = common::as_map(fx.get("composite_signer").expect("composite_signer"));
    let kp = Arc::new(fixture_keypair(c));
    let key_ref = KeyRef::with_version("comp-1", "1").expect("key ref");
    let classical =
        PKCS11SigningHalf::new(backend_for(&kp, "classical"), &key_ref).expect("classical half");
    let pqc = KmsSigningHalf::new(backend_for(&kp, "pqc"), &key_ref).expect("pqc half");
    let composite = CompositeHybridSigner::new("comp-1", classical.clone(), pqc.clone())
        .expect("composite signer");
    common::assert_canon_equal(
        &Value::Object(composite.public().to_dict()),
        c.get("public").expect("public"),
    );
    assert!(composite.health());
    assert_eq!(
        composite.to_string(),
        "CompositeHybridSigner(<provider handles and private material hidden>)"
    );
    let message = must_hex_to_bytes(common::as_str(c.get("message").expect("message")));
    let statement = composite.sign(&message).expect("sign");
    assert_eq!(statement.get("era"), Some(&Value::Int(0)));
    let payload = statement_object(statement.get("payload").expect("payload"));
    assert_eq!(
        payload.get("message_hex").and_then(Value::as_str),
        Some(bytes_to_hex(&message).as_str())
    );
    let fixture_statement = statement_object(c.get("statement").expect("statement"));
    assert_eq!(
        statement.get("classical_signature"),
        fixture_statement.get("classical_signature")
    );
    common::assert_canon_equal(
        statement.get("payload").expect("payload"),
        fixture_statement.get("payload").expect("payload"),
    );
    assert!(verify_signed_statement(
        fixture_statement,
        composite.public(),
        &VerifyOptions {
            expected_era: 0,
            expected_suite: None,
        }
    ));
    assert!(verify_signed_statement(
        &statement,
        composite.public(),
        &VerifyOptions {
            expected_era: 0,
            expected_suite: None,
        }
    ));
    let half_message = b"composite half message";
    assert!(classical.health());
    assert!(pqc.health());
    assert!(!classical.sign(half_message).expect("half sign").is_empty());
    assert!(!pqc.sign(half_message).expect("half sign").is_empty());
}

#[test]
fn composite_signer_refusals() {
    let kp = Arc::new(HybridKeyPair::generate().expect("generate"));
    let key_ref = KeyRef::with_version("comp-1", "1").expect("key ref");
    let base_classical = BackendSigningHalf::new(
        backend_for(&kp, "classical"),
        &key_ref,
        HalfConfig::new("classical", 32),
    )
    .expect("classical half");
    let base_pqc = BackendSigningHalf::new(
        backend_for(&kp, "pqc"),
        &key_ref,
        HalfConfig::new("pqc", 1952),
    )
    .expect("pqc half");
    assert!(base_classical.health());
    assert!(base_pqc.health());

    let classical =
        PKCS11SigningHalf::new(backend_for(&kp, "classical"), &key_ref).expect("pkcs11");
    let pqc = KmsSigningHalf::new(backend_for(&kp, "pqc"), &key_ref).expect("kms");

    expect_signer_error(
        PKCS11SigningHalf::with_role(backend_for(&kp, "classical"), &key_ref, "bogus"),
        "PKCS#11 half role must be",
    );
    expect_signer_error(
        KmsSigningHalf::with_role(backend_for(&kp, "pqc"), &key_ref, "bogus"),
        "KMS half role must be",
    );
    expect_signer_error(
        CompositeHybridSigner::new("comp-1", pqc.clone(), classical.clone()),
        "classical half has the wrong role",
    );
    expect_signer_error(
        CompositeHybridSigner::new("comp-1", classical.clone(), classical.clone()),
        "PQC half has the wrong role",
    );

    let bad_classical = BackendSigningHalf::new(
        TestBackend {
            pub_bytes: vec![0u8; 32],
            ..TestBackend::default()
        },
        &key_ref,
        HalfConfig::new("classical", 32),
    )
    .expect("bad classical half");
    let bad_pqc = BackendSigningHalf::new(
        TestBackend {
            pub_bytes: vec![0u8; 32],
            ..TestBackend::default()
        },
        &key_ref,
        HalfConfig::new("pqc", 32),
    )
    .expect("bad pqc half");
    expect_signer_error(
        CompositeHybridSigner::new("comp-1", bad_classical, bad_pqc),
        "hybrid public key is invalid",
    );

    let mut cap_false = backend_for(&kp, "classical");
    cap_false.cap_fn = Some(Arc::new(|_, _| Ok(false)));
    expect_signer_error(
        PKCS11SigningHalf::new(cap_false, &key_ref),
        "does not support the required half",
    );

    let mut cap_panic = backend_for(&kp, "classical");
    cap_panic.cap_fn = Some(Arc::new(|_, _| -> Result<bool, SignerAdapterError> {
        panic!("caps exploded");
    }));
    expect_signer_error(
        PKCS11SigningHalf::new(cap_panic, &key_ref),
        "capability check failed",
    );

    let mut wrong_len = backend_for(&kp, "classical");
    wrong_len.pub_fn = Some(Arc::new(|_| Ok(vec![0u8; 31])));
    expect_signer_error(
        PKCS11SigningHalf::new(wrong_len, &key_ref),
        "public key has wrong length",
    );

    let mut unavailable_pub = backend_for(&kp, "classical");
    unavailable_pub.pub_fn = Some(Arc::new(|_| Err(SignerAdapterError::new("no key"))));
    expect_signer_error(
        PKCS11SigningHalf::new(unavailable_pub, &key_ref),
        "public key unavailable",
    );

    expect_signer_error(
        base_classical.sign(&[]),
        "half signing message must be non-empty bytes",
    );

    let mut failing_sign = backend_for(&kp, "classical");
    failing_sign.sign_fn = Some(Arc::new(|_, _| Err(SignerAdapterError::new("hsm gone"))));
    let failing_half =
        BackendSigningHalf::new(failing_sign, &key_ref, HalfConfig::new("classical", 32))
            .expect("failing half");
    expect_signer_error(
        failing_half.sign(b"message"),
        "signing provider unavailable",
    );

    let mut sick_backend = backend_for(&kp, "classical");
    sick_backend.health_fn = Some(Arc::new(|| Ok(false)));
    let sick_classical =
        PKCS11SigningHalf::new(sick_backend, &key_ref).expect("sick classical half");
    let sick =
        CompositeHybridSigner::new("comp-1", sick_classical, pqc.clone()).expect("sick composite");
    assert!(!sick.health());
    expect_signer_error(sick.sign(b"message"), "sign provider unavailable");

    let healthy = CompositeHybridSigner::new("comp-1", classical.clone(), pqc.clone())
        .expect("healthy composite");
    expect_signer_error(healthy.sign(&[]), "message must be non-empty bytes");

    let mut panicking_sign = backend_for(&kp, "classical");
    panicking_sign.sign_fn = Some(Arc::new(|_, _| -> Result<Vec<u8>, SignerAdapterError> {
        panic!("sign exploded");
    }));
    let panicking_half =
        BackendSigningHalf::new(panicking_sign, &key_ref, HalfConfig::new("classical", 32))
            .expect("panicking half");
    expect_signer_error(
        panicking_half.sign(b"message"),
        "signing provider unavailable",
    );

    // A 32-byte PQC half is admitted as a half but refused by the composite
    // because a PQ public key must be 1952 bytes.
    let short_pqc = BackendSigningHalf::new(
        TestBackend {
            pub_bytes: vec![0u8; 32],
            role: Some("pqc"),
            ..TestBackend::default()
        },
        &key_ref,
        HalfConfig::new("pqc", 32),
    )
    .expect("short pqc half");
    expect_signer_error(
        CompositeHybridSigner::new("comp-1", base_classical, short_pqc),
        "hybrid public key is invalid",
    );
}
