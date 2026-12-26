// SPDX-License-Identifier: Apache-2.0
mod common;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use algovoi_bubble_production::composite_signer::{
    CompositeHybridSigner, KmsSigningHalf, PKCS11SigningHalf, SigningBackend,
};
use algovoi_bubble_production::core::bytes::bytes_to_hex;
use algovoi_bubble_production::core::canon::Value;
use algovoi_bubble_production::pkcs11_backend::{
    PKCS11Attributes, PKCS11BackendOptions, PKCS11KeySpec, PKCS11KeySpecEntry, PKCS11Lib,
    PKCS11LibLoader, PKCS11Mechanism, PKCS11Object, PKCS11Session, PKCS11Slot, PKCS11Token,
    PKCS11TokenBackend, PKCS11Value, PKCS11API,
};
use algovoi_bubble_production::production_common::{
    verify_signed_statement, HybridKeyPair, VerifyOptions, PRODUCTION_SUITE,
};
use algovoi_bubble_production::signer_adapter::{KeyRef, SignerAdapterError, SignerProvider};

type GetAttrFn = Arc<dyn Fn(&str) -> PKCS11Value + Send + Sync>;
type SignFn = Arc<dyn Fn(&[u8], &PKCS11Mechanism) -> PKCS11Value + Send + Sync>;
type RawSignFn = Arc<dyn Fn(&[u8]) -> Vec<u8> + Send + Sync>;

struct FakeObject {
    get_attr: Option<GetAttrFn>,
    sign_fn: Option<SignFn>,
}

impl PKCS11Object for FakeObject {
    fn get_attribute(&self, attribute: &str) -> PKCS11Value {
        match &self.get_attr {
            Some(function) => function(attribute),
            None => PKCS11Value::Null,
        }
    }

    fn sign(&self, message: &[u8], mechanism: &PKCS11Mechanism) -> PKCS11Value {
        match &self.sign_fn {
            Some(function) => function(message, mechanism),
            None => PKCS11Value::Null,
        }
    }
}

struct FakeInner {
    mechanisms: Mutex<Vec<PKCS11Mechanism>>,
    objects: Mutex<BTreeMap<String, Arc<dyn PKCS11Object>>>,
    signer: Mutex<Option<RawSignFn>>,
    no_token: AtomicBool,
    sign_fail: AtomicBool,
    signature: Mutex<Vec<u8>>,
    sign_calls: AtomicUsize,
    opened: AtomicUsize,
    closed: AtomicUsize,
    point: Mutex<Vec<u8>>,
}

impl FakeInner {
    fn sign_message(&self, message: &[u8]) -> Vec<u8> {
        self.sign_calls.fetch_add(1, Ordering::SeqCst);
        if self.sign_fail.load(Ordering::SeqCst) {
            panic!("PIN=1234 TOP-SECRET");
        }
        let signer = self.signer.lock().expect("signer lock").clone();
        if let Some(signer) = signer {
            return signer(message);
        }
        self.signature.lock().expect("signature lock").clone()
    }
}

struct FakeSlot {
    fake: Arc<FakeInner>,
}

impl PKCS11Slot for FakeSlot {
    fn get_mechanisms(&self) -> Vec<PKCS11Mechanism> {
        self.fake.mechanisms.lock().expect("mechanisms").clone()
    }
}

struct FakeSession {
    fake: Arc<FakeInner>,
    token: Arc<dyn PKCS11Token>,
}

impl PKCS11Session for FakeSession {
    fn token(&self) -> Option<Arc<dyn PKCS11Token>> {
        Some(Arc::clone(&self.token))
    }

    fn get_objects(&self, attributes: &PKCS11Attributes) -> Vec<Arc<dyn PKCS11Object>> {
        let class = attributes
            .get("class")
            .and_then(PKCS11Value::as_str)
            .unwrap_or("");
        let label = attributes
            .get("label")
            .and_then(PKCS11Value::as_str)
            .unwrap_or("");
        let id = attributes
            .get("id")
            .and_then(PKCS11Value::as_bytes)
            .unwrap_or(&[]);
        let key = format!("{class}|{label}|{}", bytes_to_hex(id));
        if let Some(object) = self.fake.objects.lock().expect("objects").get(&key) {
            return vec![Arc::clone(object)];
        }
        Vec::new()
    }

    fn close(&self) {
        self.fake.closed.fetch_add(1, Ordering::SeqCst);
    }
}

struct FakeToken {
    fake: Arc<FakeInner>,
}

impl PKCS11Token for FakeToken {
    fn slot(&self) -> Option<Arc<dyn PKCS11Slot>> {
        Some(Arc::new(FakeSlot {
            fake: Arc::clone(&self.fake),
        }))
    }

    fn open(&self, user_pin: &str, _rw: bool) -> Option<Arc<dyn PKCS11Session>> {
        if user_pin != "1234" {
            panic!("bad pin");
        }
        self.fake.opened.fetch_add(1, Ordering::SeqCst);
        let token: Arc<dyn PKCS11Token> = Arc::new(FakeToken {
            fake: Arc::clone(&self.fake),
        });
        Some(Arc::new(FakeSession {
            fake: Arc::clone(&self.fake),
            token,
        }))
    }
}

struct FakeLib {
    fake: Arc<FakeInner>,
}

impl PKCS11Lib for FakeLib {
    fn get_tokens(&self, token_label: &str) -> Vec<Arc<dyn PKCS11Token>> {
        if self.fake.no_token.load(Ordering::SeqCst) || token_label != "bubble" {
            return Vec::new();
        }
        vec![Arc::new(FakeToken {
            fake: Arc::clone(&self.fake),
        })]
    }
}

fn make_fake() -> (Arc<FakeInner>, PKCS11LibLoader) {
    let fake = Arc::new(FakeInner {
        mechanisms: Mutex::new(vec![PKCS11Mechanism::named("EDDSA")]),
        objects: Mutex::new(BTreeMap::new()),
        signer: Mutex::new(None),
        no_token: AtomicBool::new(false),
        sign_fail: AtomicBool::new(false),
        signature: Mutex::new(vec![1, 2, 3]),
        sign_calls: AtomicUsize::new(0),
        opened: AtomicUsize::new(0),
        closed: AtomicUsize::new(0),
        point: Mutex::new(Vec::new()),
    });
    let loader_fake = Arc::clone(&fake);
    let loader: PKCS11LibLoader = Arc::new(move |_module_path: &str| {
        Some(Arc::new(FakeLib {
            fake: Arc::clone(&loader_fake),
        }) as Arc<dyn PKCS11Lib>)
    });
    (fake, loader)
}

fn test_api() -> PKCS11API {
    PKCS11API::new("class", "label", "id", "point", "PUBLIC_KEY", "PRIVATE_KEY")
        .with_mechanism(Arc::new(|value: i64| PKCS11Mechanism::new(value)))
}

fn install_objects(fake: &Arc<FakeInner>, label: &str, id_hex: &str, expected_mechanism: i64) {
    let fake_public = Arc::clone(fake);
    let public = FakeObject {
        get_attr: Some(Arc::new(move |attribute: &str| {
            if attribute == "point" {
                PKCS11Value::Bytes(fake_public.point.lock().expect("point").clone())
            } else {
                panic!("no attr");
            }
        })),
        sign_fn: Some(Arc::new(|_, _| PKCS11Value::Null)),
    };
    let fake_private = Arc::clone(fake);
    let private = FakeObject {
        get_attr: Some(Arc::new(|_| PKCS11Value::Null)),
        sign_fn: Some(Arc::new(move |message, mechanism| {
            assert_eq!(mechanism.value, Some(expected_mechanism));
            PKCS11Value::Bytes(fake_private.sign_message(message))
        })),
    };
    let mut objects = fake.objects.lock().expect("objects");
    objects.insert(
        format!("PUBLIC_KEY|{label}|{id_hex}"),
        Arc::new(public) as Arc<dyn PKCS11Object>,
    );
    objects.insert(
        format!("PRIVATE_KEY|{label}|{id_hex}"),
        Arc::new(private) as Arc<dyn PKCS11Object>,
    );
}

fn must_ref(key_id: &str, version: &str) -> KeyRef {
    KeyRef::with_version(key_id, version).expect("key ref")
}

fn must_spec(label: &str, id: &[u8], role: &str, mechanism: Option<i64>) -> PKCS11KeySpec {
    PKCS11KeySpec::new(label, id, role, mechanism).expect("key spec")
}

fn backend_with(point: Option<Vec<u8>>) -> (PKCS11TokenBackend, Arc<FakeInner>) {
    let (fake, loader) = make_fake();
    let resolved = point.unwrap_or_else(|| {
        let mut value = vec![0x04, 0x20];
        value.extend_from_slice(&[0x11u8; 32]);
        value
    });
    *fake.point.lock().expect("point") = resolved;
    let spec = must_spec("ed", &[1], "classical", Some(4183));
    let key_ref = must_ref("ed-k1", "1");
    let backend = PKCS11TokenBackend::new(PKCS11BackendOptions {
        module_path: "/fake.so".to_owned(),
        token_label: "bubble".to_owned(),
        user_pin: "1234".to_owned(),
        key_specs: vec![PKCS11KeySpecEntry::new(key_ref, spec)],
        lib_loader: Some(loader),
        api: Some(test_api()),
    })
    .expect("backend");
    install_objects(&fake, "ed", "01", 4183);
    (backend, fake)
}

fn expect_err<T>(result: Result<T, SignerAdapterError>, want: &str) -> SignerAdapterError {
    let Err(error) = result else {
        panic!("expected SignerAdapterError {want:?}");
    };
    assert!(
        error.message.contains(want),
        "error {:?} missing {want:?}",
        error.message
    );
    error
}

#[test]
fn pkcs11_capability_health_and_point_decoding() {
    let (backend, fake) = backend_with(None);
    let ref_key = must_ref("ed-k1", "1");
    assert!(backend.capability(&ref_key, "classical").expect("cap"));
    assert!(!backend.capability(&ref_key, "pqc").expect("cap"));
    assert!(backend.health().expect("health"));
    let raw = backend.public_bytes(&ref_key).expect("public bytes");
    assert_eq!(raw, vec![0x11u8; 32]);
    assert_eq!(
        backend.to_string(),
        "PKCS11TokenBackend(<PIN, session and private objects hidden>)"
    );
    assert!(!backend.to_string().contains("1234"));
    assert_eq!(
        format!("{backend:?}"),
        "PKCS11TokenBackend(<PIN, session and private objects hidden>)"
    );
    assert_eq!(
        fake.opened.load(Ordering::SeqCst),
        fake.closed.load(Ordering::SeqCst)
    );

    let (raw_backend, _) = backend_with(Some(vec![0x22u8; 32]));
    let raw_point = raw_backend.public_bytes(&ref_key).expect("raw point");
    assert_eq!(raw_point, vec![0x22u8; 32]);

    let (missing, missing_fake) = backend_with(None);
    missing_fake.no_token.store(true, Ordering::SeqCst);
    assert!(!missing.health().expect("health"));
    assert!(!missing.capability(&ref_key, "classical").expect("cap"));

    let (no_objects, no_objects_fake) = backend_with(None);
    no_objects_fake.objects.lock().expect("objects").clear();
    assert!(!no_objects.capability(&ref_key, "classical").expect("cap"));

    let (no_mech, no_mech_fake) = backend_with(None);
    no_mech_fake.mechanisms.lock().expect("mechanisms").clear();
    assert!(!no_mech.capability(&ref_key, "classical").expect("cap"));

    // Session lifetime: a single health check opens and closes one session.
    let (fresh, fresh_fake) = backend_with(None);
    let opened = fresh_fake.opened.load(Ordering::SeqCst);
    let closed = fresh_fake.closed.load(Ordering::SeqCst);
    assert!(fresh.health().expect("health"));
    assert_eq!(fresh_fake.opened.load(Ordering::SeqCst), opened + 1);
    assert_eq!(fresh_fake.closed.load(Ordering::SeqCst), closed + 1);
}

struct PqcBackend {
    keypair: HybridKeyPair,
}

impl SigningBackend for PqcBackend {
    fn capability(&self, _key_ref: &KeyRef, role: &str) -> Result<bool, SignerAdapterError> {
        Ok(role == "pqc")
    }

    fn health(&self) -> Result<bool, SignerAdapterError> {
        Ok(true)
    }

    fn public_bytes(&self, _key_ref: &KeyRef) -> Result<Vec<u8>, SignerAdapterError> {
        Ok(self.keypair.public().pqc.clone())
    }

    fn sign(&self, _key_ref: &KeyRef, message: &[u8]) -> Result<Vec<u8>, SignerAdapterError> {
        self.keypair
            .pqc_key()
            .sign(message)
            .map_err(|error| SignerAdapterError::new(error.to_string()))
    }
}

#[test]
fn pkcs11_signs_through_composite_hybrid_signer() {
    let kp = HybridKeyPair::from_private_seeds(&[0x00u8; 32], &[0x11u8; 32]).expect("keypair");
    let mut classical_point = vec![0x04, 0x20];
    classical_point.extend_from_slice(&kp.public().classical);
    let (fake, loader) = make_fake();
    *fake.point.lock().expect("point") = classical_point;
    let signer_kp = kp.clone();
    *fake.signer.lock().expect("signer") = Some(Arc::new(move |message: &[u8]| {
        signer_kp.classical_key().sign(message)
    }));
    let spec = must_spec("ed", &[1], "classical", Some(4183));
    let ref_key = must_ref("ed-k1", "1");
    let backend = PKCS11TokenBackend::new(PKCS11BackendOptions {
        module_path: "/fake.so".to_owned(),
        token_label: "bubble".to_owned(),
        user_pin: "1234".to_owned(),
        key_specs: vec![PKCS11KeySpecEntry::new(ref_key.clone(), spec)],
        lib_loader: Some(loader),
        api: Some(test_api()),
    })
    .expect("backend");
    install_objects(&fake, "ed", "01", 4183);
    let classical_half = PKCS11SigningHalf::new(backend, &ref_key).expect("classical half");
    let pqc_ref = must_ref("pqc-k1", "1");
    let pqc_half = KmsSigningHalf::new(PqcBackend { keypair: kp }, &pqc_ref).expect("pqc half");
    let signer = CompositeHybridSigner::new("hybrid-k1", classical_half, pqc_half).expect("signer");
    let statement = signer.sign(b"hello").expect("sign");
    assert_eq!(
        statement.get("suite_id"),
        Some(&Value::Str(PRODUCTION_SUITE.to_owned()))
    );
    assert!(verify_signed_statement(
        &statement,
        signer.public(),
        &VerifyOptions {
            expected_suite: None,
            expected_era: 0,
        }
    ));
    assert_eq!(fake.sign_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        fake.opened.load(Ordering::SeqCst),
        fake.closed.load(Ordering::SeqCst)
    );
}

#[test]
fn pkcs11_failures_fail_closed_without_leaking_secrets() {
    let (backend, fake) = backend_with(None);
    let ref_key = must_ref("ed-k1", "1");
    fake.sign_fail.store(true, Ordering::SeqCst);
    let error = expect_err(backend.sign(&ref_key, b"message"), "PKCS#11 signing failed");
    assert!(!error.message.contains("TOP-SECRET"));
    assert!(!error.message.contains("1234"));
    expect_err(
        backend.sign(&ref_key, &[]),
        "PKCS#11 signing message must be non-empty",
    );
    expect_err(
        backend.sign(&must_ref("other", "1"), &[1]),
        "not provisioned",
    );

    let (malformed, _) = backend_with(Some(vec![0x01, 0x02]));
    expect_err(
        malformed.public_bytes(&ref_key),
        "PKCS#11 public key unavailable",
    );
    assert!(!malformed
        .capability(&must_ref("other", "1"), "classical")
        .expect("cap"));

    let (empty_sig, empty_fake) = backend_with(None);
    empty_fake.signature.lock().expect("signature").clear();
    expect_err(
        empty_sig.sign(&ref_key, &[1]),
        "PKCS#11 returned no signature",
    );

    let (no_api_mech, _no_api_fake) = {
        let (fake, loader) = make_fake();
        let spec = must_spec("ed", &[1], "classical", Some(4183));
        let key_ref = must_ref("ed-k1", "1");
        let api = PKCS11API::new("class", "label", "id", "point", "PUBLIC_KEY", "PRIVATE_KEY");
        let backend = PKCS11TokenBackend::new(PKCS11BackendOptions {
            module_path: "/fake.so".to_owned(),
            token_label: "bubble".to_owned(),
            user_pin: "1234".to_owned(),
            key_specs: vec![PKCS11KeySpecEntry::new(key_ref, spec)],
            lib_loader: Some(loader),
            api: Some(api),
        })
        .expect("backend");
        (backend, fake)
    };
    expect_err(no_api_mech.sign(&ref_key, &[1]), "PKCS#11 signing failed");

    let (panicking_mech, panic_fake) = {
        let (fake, loader) = make_fake();
        let spec = must_spec("ed", &[1], "classical", Some(4183));
        let key_ref = must_ref("ed-k1", "1");
        let api = PKCS11API::new("class", "label", "id", "point", "PUBLIC_KEY", "PRIVATE_KEY")
            .with_mechanism(Arc::new(|_: i64| -> PKCS11Mechanism {
                panic!("TOP-SECRET mechanism");
            }));
        let backend = PKCS11TokenBackend::new(PKCS11BackendOptions {
            module_path: "/fake.so".to_owned(),
            token_label: "bubble".to_owned(),
            user_pin: "1234".to_owned(),
            key_specs: vec![PKCS11KeySpecEntry::new(key_ref, spec)],
            lib_loader: Some(loader),
            api: Some(api),
        })
        .expect("backend");
        (backend, fake)
    };
    let error = expect_err(
        panicking_mech.sign(&ref_key, &[1]),
        "PKCS#11 signing failed",
    );
    assert!(!error.message.contains("TOP-SECRET"));
    assert_eq!(panic_fake.sign_calls.load(Ordering::SeqCst), 0);

    // A bad PIN panics inside the injected token and is mapped fail-closed.
    let (fake, loader) = make_fake();
    let spec = must_spec("ed", &[1], "classical", Some(4183));
    let key_ref = must_ref("ed-k1", "1");
    let bad_pin = PKCS11TokenBackend::new(PKCS11BackendOptions {
        module_path: "/fake.so".to_owned(),
        token_label: "bubble".to_owned(),
        user_pin: "9999".to_owned(),
        key_specs: vec![PKCS11KeySpecEntry::new(key_ref, spec)],
        lib_loader: Some(loader),
        api: Some(test_api()),
    })
    .expect("backend");
    assert!(!bad_pin.health().expect("health"));
    let error = expect_err(
        bad_pin.public_bytes(&ref_key),
        "PKCS#11 public key unavailable",
    );
    assert!(!error.message.contains("9999"));
    let error = expect_err(bad_pin.sign(&ref_key, &[1]), "PKCS#11 token unavailable");
    assert!(!error.message.contains("9999"));
    assert!(!format!("{bad_pin:?}").contains("9999"));
    assert_eq!(fake.opened.load(Ordering::SeqCst), 0);
}

#[test]
fn pkcs11_constructor_and_key_spec_validation() {
    expect_err(
        PKCS11KeySpec::new("", &[1], "classical", Some(4183)),
        "label must be non-empty",
    );
    expect_err(
        PKCS11KeySpec::new("lbl", &[], "classical", Some(4183)),
        "key id must be non-empty",
    );
    expect_err(
        PKCS11KeySpec::new("lbl", &[1], "other", Some(4183)),
        "role must be classical or pqc",
    );
    let spec = must_spec("lbl", &[1], "classical", Some(4183));
    assert_eq!(spec.label, "lbl");
    assert_eq!(spec.object_id, vec![1]);
    assert_eq!(spec.role, "classical");
    assert_eq!(spec.mechanism, Some(4183));

    let ref_key = must_ref("k", "1");
    let empty_lib: PKCS11LibLoader = Arc::new(|_path: &str| None);
    let base = || PKCS11BackendOptions {
        module_path: "/m.so".to_owned(),
        token_label: "bubble".to_owned(),
        user_pin: "1234".to_owned(),
        key_specs: vec![PKCS11KeySpecEntry::new(ref_key.clone(), spec.clone())],
        lib_loader: Some(Arc::clone(&empty_lib)),
        api: Some(test_api()),
    };
    let expect_backend_err = |options: PKCS11BackendOptions, want: &str| {
        let Err(error) = PKCS11TokenBackend::new(options) else {
            panic!("expected backend error {want:?}");
        };
        assert!(
            error.message.contains(want),
            "error {:?} missing {want:?}",
            error.message
        );
    };
    let mut options = base();
    options.module_path.clear();
    expect_backend_err(options, "module path must be non-empty");
    let mut options = base();
    options.token_label.clear();
    expect_backend_err(options, "token label must be non-empty");
    let mut options = base();
    options.user_pin.clear();
    expect_backend_err(options, "user PIN must be non-empty");
    let mut options = base();
    options.key_specs.clear();
    expect_backend_err(options, "key specs must be a mapping");
    let mut options = base();
    options.key_specs = vec![PKCS11KeySpecEntry {
        key_ref: None,
        spec: Some(spec.clone()),
    }];
    expect_backend_err(options, "invalid PKCS#11 key spec entry");
    let mut options = base();
    options.key_specs = vec![PKCS11KeySpecEntry {
        key_ref: Some(ref_key.clone()),
        spec: None,
    }];
    expect_backend_err(options, "invalid PKCS#11 key spec entry");
    let mut options = base();
    options.lib_loader = None;
    expect_backend_err(options, "native binding is not installed");
    let mut options = base();
    options.api = None;
    expect_backend_err(options, "binding API is required");

    // Empty lib loader fails closed on health and capability.
    let backend = PKCS11TokenBackend::new(base()).expect("backend with loader");
    assert!(!backend.health().expect("health"));
    assert!(!backend.capability(&ref_key, "classical").expect("cap"));
}

#[test]
fn pkcs11_ml_dsa_mechanism_only_when_supplied_and_supported() {
    let (fake, loader) = make_fake();
    *fake.mechanisms.lock().expect("mechanisms") = vec![PKCS11Mechanism::named("ml_dsa")];
    *fake.point.lock().expect("point") = vec![0x33u8; 32];
    let spec = must_spec("ml", &[1], "pqc", Some(9999));
    let key_ref = must_ref("ml-k1", "1");
    let backend = PKCS11TokenBackend::new(PKCS11BackendOptions {
        module_path: "/fake.so".to_owned(),
        token_label: "bubble".to_owned(),
        user_pin: "1234".to_owned(),
        key_specs: vec![PKCS11KeySpecEntry::new(key_ref.clone(), spec)],
        lib_loader: Some(loader),
        api: Some(test_api()),
    })
    .expect("backend");
    install_objects(&fake, "ml", "01", 9999);
    assert!(backend.capability(&key_ref, "pqc").expect("cap"));
    assert!(!backend.capability(&key_ref, "classical").expect("cap"));
    let signature = backend.sign(&key_ref, &[1, 2, 3]).expect("sign");
    assert_eq!(signature, vec![1, 2, 3]);
    assert_eq!(
        backend.public_bytes(&key_ref).expect("public"),
        vec![0x33u8; 32]
    );

    // A supplied ML-DSA spec is refused when the slot only advertises EDDSA.
    let (ed_only_fake, ed_loader) = make_fake();
    *ed_only_fake.point.lock().expect("point") = vec![0x33u8; 32];
    let ed_backend = PKCS11TokenBackend::new(PKCS11BackendOptions {
        module_path: "/fake.so".to_owned(),
        token_label: "bubble".to_owned(),
        user_pin: "1234".to_owned(),
        key_specs: vec![PKCS11KeySpecEntry::new(
            key_ref.clone(),
            must_spec("ml", &[1], "pqc", Some(9999)),
        )],
        lib_loader: Some(ed_loader),
        api: Some(test_api()),
    })
    .expect("backend");
    install_objects(&ed_only_fake, "ml", "01", 9999);
    assert!(!ed_backend.capability(&key_ref, "pqc").expect("cap"));
    assert!(ed_backend.health().expect("health"));
}

#[test]
fn pkcs11_key_spec_entry_conversion() {
    let spec = must_spec("ed", &[1], "classical", Some(4183));
    let ref_key = must_ref("ed-k1", "1");
    let entry: PKCS11KeySpecEntry = (ref_key.clone(), spec).into();
    assert_eq!(entry.key_ref.as_ref().map(KeyRef::key_id), Some("ed-k1"));
    assert!(entry.spec.is_some());
}
