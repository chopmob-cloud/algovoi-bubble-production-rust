// SPDX-License-Identifier: Apache-2.0
mod common;

use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use algovoi_bubble_production::core::canon;
use algovoi_bubble_production::core::era_destroy::{
    DestroyableEraStore, EraDestroyCustodian, EraDestroyError, PruneIncompleteError,
    ReferenceCustodian, ReferenceCustodianOptions, REQUIRED_CAPABILITIES, STATUS_ALIVE,
    STATUS_DESTROYED, STATUS_PENDING, STATUS_UNKNOWN,
};

const SEAL_MAGIC: &[u8] = b"BUBBLE-ERA-DESTROY-V1\0";

fn sandbox() -> ReferenceCustodian {
    ReferenceCustodian::new(ReferenceCustodianOptions {
        allow_insecure_sandbox: true,
    })
    .expect("sandbox custodian")
}

fn new_store(
    root: &str,
    custodian: Arc<dyn EraDestroyCustodian>,
    window: Option<i64>,
) -> DestroyableEraStore {
    DestroyableEraStore::new(root, custodian, window).expect("destroyable era store")
}

struct MissingCapabilityCustodian {
    inner: ReferenceCustodian,
}

impl EraDestroyCustodian for MissingCapabilityCustodian {
    fn capabilities(&self) -> Vec<&'static str> {
        vec!["era-bound-key"]
    }
    fn create(&self, store_id: &[u8], era: i64) -> Result<(), EraDestroyError> {
        self.inner.create(store_id, era)
    }
    fn seal(
        &self,
        store_id: &[u8],
        era: i64,
        plaintext: &[u8],
        epoch: i64,
        habitat: &[u8],
    ) -> Result<Vec<u8>, EraDestroyError> {
        self.inner.seal(store_id, era, plaintext, epoch, habitat)
    }
    fn open(
        &self,
        store_id: &[u8],
        era: i64,
        blob: &[u8],
        epoch: i64,
        habitat: &[u8],
    ) -> Result<Vec<u8>, EraDestroyError> {
        self.inner.open(store_id, era, blob, epoch, habitat)
    }
    fn destroy(&self, store_id: &[u8], era: i64) -> Result<bool, EraDestroyError> {
        self.inner.destroy(store_id, era)
    }
    fn status(&self, store_id: &[u8], era: i64) -> Result<String, EraDestroyError> {
        self.inner.status(store_id, era)
    }
    fn close(&self) -> Result<(), EraDestroyError> {
        self.inner.close()
    }
}

struct FlakyCustodian {
    inner: ReferenceCustodian,
    fail_destroy: AtomicBool,
    fail_era: i64,
}

impl FlakyCustodian {
    fn new(inner: ReferenceCustodian, fail_destroy: bool, fail_era: i64) -> Self {
        Self {
            inner,
            fail_destroy: AtomicBool::new(fail_destroy),
            fail_era,
        }
    }
}

impl EraDestroyCustodian for FlakyCustodian {
    fn capabilities(&self) -> Vec<&'static str> {
        self.inner.capabilities()
    }
    fn create(&self, store_id: &[u8], era: i64) -> Result<(), EraDestroyError> {
        self.inner.create(store_id, era)
    }
    fn seal(
        &self,
        store_id: &[u8],
        era: i64,
        plaintext: &[u8],
        epoch: i64,
        habitat: &[u8],
    ) -> Result<Vec<u8>, EraDestroyError> {
        self.inner.seal(store_id, era, plaintext, epoch, habitat)
    }
    fn open(
        &self,
        store_id: &[u8],
        era: i64,
        blob: &[u8],
        epoch: i64,
        habitat: &[u8],
    ) -> Result<Vec<u8>, EraDestroyError> {
        self.inner.open(store_id, era, blob, epoch, habitat)
    }
    fn destroy(&self, store_id: &[u8], era: i64) -> Result<bool, EraDestroyError> {
        if self.fail_destroy.load(Ordering::SeqCst) {
            return Err(EraDestroyError::Custodian("custodian refused".to_owned()));
        }
        if self.fail_era != 0 && era == self.fail_era {
            return Err(EraDestroyError::Custodian(
                "custodian refused era 1".to_owned(),
            ));
        }
        self.inner.destroy(store_id, era)
    }
    fn status(&self, store_id: &[u8], era: i64) -> Result<String, EraDestroyError> {
        self.inner.status(store_id, era)
    }
    fn close(&self) -> Result<(), EraDestroyError> {
        self.inner.close()
    }
}

struct UnconfirmedCustodian {
    inner: ReferenceCustodian,
}

impl EraDestroyCustodian for UnconfirmedCustodian {
    fn capabilities(&self) -> Vec<&'static str> {
        self.inner.capabilities()
    }
    fn create(&self, store_id: &[u8], era: i64) -> Result<(), EraDestroyError> {
        self.inner.create(store_id, era)
    }
    fn seal(
        &self,
        store_id: &[u8],
        era: i64,
        plaintext: &[u8],
        epoch: i64,
        habitat: &[u8],
    ) -> Result<Vec<u8>, EraDestroyError> {
        self.inner.seal(store_id, era, plaintext, epoch, habitat)
    }
    fn open(
        &self,
        store_id: &[u8],
        era: i64,
        blob: &[u8],
        epoch: i64,
        habitat: &[u8],
    ) -> Result<Vec<u8>, EraDestroyError> {
        self.inner.open(store_id, era, blob, epoch, habitat)
    }
    fn destroy(&self, _store_id: &[u8], _era: i64) -> Result<bool, EraDestroyError> {
        Ok(false)
    }
    fn status(&self, _store_id: &[u8], _era: i64) -> Result<String, EraDestroyError> {
        Ok(STATUS_UNKNOWN.to_owned())
    }
    fn close(&self) -> Result<(), EraDestroyError> {
        self.inner.close()
    }
}

struct LyingDestroyCustodian {
    inner: ReferenceCustodian,
}

impl EraDestroyCustodian for LyingDestroyCustodian {
    fn capabilities(&self) -> Vec<&'static str> {
        self.inner.capabilities()
    }
    fn create(&self, store_id: &[u8], era: i64) -> Result<(), EraDestroyError> {
        self.inner.create(store_id, era)
    }
    fn seal(
        &self,
        store_id: &[u8],
        era: i64,
        plaintext: &[u8],
        epoch: i64,
        habitat: &[u8],
    ) -> Result<Vec<u8>, EraDestroyError> {
        self.inner.seal(store_id, era, plaintext, epoch, habitat)
    }
    fn open(
        &self,
        store_id: &[u8],
        era: i64,
        blob: &[u8],
        epoch: i64,
        habitat: &[u8],
    ) -> Result<Vec<u8>, EraDestroyError> {
        self.inner.open(store_id, era, blob, epoch, habitat)
    }
    fn destroy(&self, _store_id: &[u8], _era: i64) -> Result<bool, EraDestroyError> {
        Ok(true)
    }
    fn status(&self, store_id: &[u8], era: i64) -> Result<String, EraDestroyError> {
        self.inner.status(store_id, era)
    }
    fn close(&self) -> Result<(), EraDestroyError> {
        self.inner.close()
    }
}

struct PendingStatusCustodian {
    inner: ReferenceCustodian,
    alive_as_pending: AtomicBool,
}

impl PendingStatusCustodian {
    fn new(inner: ReferenceCustodian, alive_as_pending: bool) -> Self {
        Self {
            inner,
            alive_as_pending: AtomicBool::new(alive_as_pending),
        }
    }
}

impl EraDestroyCustodian for PendingStatusCustodian {
    fn capabilities(&self) -> Vec<&'static str> {
        self.inner.capabilities()
    }
    fn create(&self, store_id: &[u8], era: i64) -> Result<(), EraDestroyError> {
        self.inner.create(store_id, era)
    }
    fn seal(
        &self,
        store_id: &[u8],
        era: i64,
        plaintext: &[u8],
        epoch: i64,
        habitat: &[u8],
    ) -> Result<Vec<u8>, EraDestroyError> {
        self.inner.seal(store_id, era, plaintext, epoch, habitat)
    }
    fn open(
        &self,
        store_id: &[u8],
        era: i64,
        blob: &[u8],
        epoch: i64,
        habitat: &[u8],
    ) -> Result<Vec<u8>, EraDestroyError> {
        self.inner.open(store_id, era, blob, epoch, habitat)
    }
    fn destroy(&self, store_id: &[u8], era: i64) -> Result<bool, EraDestroyError> {
        self.inner.destroy(store_id, era)
    }
    fn status(&self, store_id: &[u8], era: i64) -> Result<String, EraDestroyError> {
        if self.alive_as_pending.load(Ordering::SeqCst) {
            return Ok(STATUS_PENDING.to_owned());
        }
        let status = self.inner.status(store_id, era)?;
        if status == STATUS_ALIVE {
            return Ok(STATUS_PENDING.to_owned());
        }
        Ok(status)
    }
    fn close(&self) -> Result<(), EraDestroyError> {
        self.inner.close()
    }
}

struct UnknownStatusCustodian {
    inner: ReferenceCustodian,
    raise_unknown: AtomicBool,
}

impl UnknownStatusCustodian {
    fn new(inner: ReferenceCustodian) -> Self {
        Self {
            inner,
            raise_unknown: AtomicBool::new(false),
        }
    }
}

impl EraDestroyCustodian for UnknownStatusCustodian {
    fn capabilities(&self) -> Vec<&'static str> {
        self.inner.capabilities()
    }
    fn create(&self, store_id: &[u8], era: i64) -> Result<(), EraDestroyError> {
        self.inner.create(store_id, era)
    }
    fn seal(
        &self,
        store_id: &[u8],
        era: i64,
        plaintext: &[u8],
        epoch: i64,
        habitat: &[u8],
    ) -> Result<Vec<u8>, EraDestroyError> {
        self.inner.seal(store_id, era, plaintext, epoch, habitat)
    }
    fn open(
        &self,
        store_id: &[u8],
        era: i64,
        blob: &[u8],
        epoch: i64,
        habitat: &[u8],
    ) -> Result<Vec<u8>, EraDestroyError> {
        self.inner.open(store_id, era, blob, epoch, habitat)
    }
    fn destroy(&self, store_id: &[u8], era: i64) -> Result<bool, EraDestroyError> {
        self.inner.destroy(store_id, era)
    }
    fn status(&self, store_id: &[u8], era: i64) -> Result<String, EraDestroyError> {
        if self.raise_unknown.load(Ordering::SeqCst) {
            return Err(EraDestroyError::Unknown("key reported lost".to_owned()));
        }
        self.inner.status(store_id, era)
    }
    fn close(&self) -> Result<(), EraDestroyError> {
        self.inner.close()
    }
}

struct UnknownAfterDestroyCustodian {
    inner: ReferenceCustodian,
}

impl EraDestroyCustodian for UnknownAfterDestroyCustodian {
    fn capabilities(&self) -> Vec<&'static str> {
        self.inner.capabilities()
    }
    fn create(&self, store_id: &[u8], era: i64) -> Result<(), EraDestroyError> {
        self.inner.create(store_id, era)
    }
    fn seal(
        &self,
        store_id: &[u8],
        era: i64,
        plaintext: &[u8],
        epoch: i64,
        habitat: &[u8],
    ) -> Result<Vec<u8>, EraDestroyError> {
        self.inner.seal(store_id, era, plaintext, epoch, habitat)
    }
    fn open(
        &self,
        store_id: &[u8],
        era: i64,
        blob: &[u8],
        epoch: i64,
        habitat: &[u8],
    ) -> Result<Vec<u8>, EraDestroyError> {
        self.inner.open(store_id, era, blob, epoch, habitat)
    }
    fn destroy(&self, store_id: &[u8], era: i64) -> Result<bool, EraDestroyError> {
        self.inner.destroy(store_id, era)
    }
    fn status(&self, store_id: &[u8], era: i64) -> Result<String, EraDestroyError> {
        let status = self.inner.status(store_id, era)?;
        if status == STATUS_DESTROYED {
            return Ok(STATUS_UNKNOWN.to_owned());
        }
        Ok(status)
    }
    fn close(&self) -> Result<(), EraDestroyError> {
        self.inner.close()
    }
}

struct UnknownOnDestroyCustodian {
    inner: ReferenceCustodian,
}

impl EraDestroyCustodian for UnknownOnDestroyCustodian {
    fn capabilities(&self) -> Vec<&'static str> {
        self.inner.capabilities()
    }
    fn create(&self, store_id: &[u8], era: i64) -> Result<(), EraDestroyError> {
        self.inner.create(store_id, era)
    }
    fn seal(
        &self,
        store_id: &[u8],
        era: i64,
        plaintext: &[u8],
        epoch: i64,
        habitat: &[u8],
    ) -> Result<Vec<u8>, EraDestroyError> {
        self.inner.seal(store_id, era, plaintext, epoch, habitat)
    }
    fn open(
        &self,
        store_id: &[u8],
        era: i64,
        blob: &[u8],
        epoch: i64,
        habitat: &[u8],
    ) -> Result<Vec<u8>, EraDestroyError> {
        self.inner.open(store_id, era, blob, epoch, habitat)
    }
    fn destroy(&self, _store_id: &[u8], _era: i64) -> Result<bool, EraDestroyError> {
        Err(EraDestroyError::Unknown("key reported lost".to_owned()))
    }
    fn status(&self, store_id: &[u8], era: i64) -> Result<String, EraDestroyError> {
        self.inner.status(store_id, era)
    }
    fn close(&self) -> Result<(), EraDestroyError> {
        self.inner.close()
    }
}

fn expect_custodian(err: EraDestroyError, label: &str) -> String {
    assert!(
        err.is_custodian(),
        "{label}: expected CustodianError, got {err:?}"
    );
    err.message().to_owned()
}

fn expect_unknown(err: EraDestroyError, label: &str) -> String {
    match err {
        EraDestroyError::Unknown(message) => message,
        other => panic!("{label}: expected EraUnknownError, got {other:?}"),
    }
}

fn expect_destroyed(err: EraDestroyError, label: &str) -> String {
    match err {
        EraDestroyError::Destroyed(message) => message,
        other => panic!("{label}: expected EraDestroyedError, got {other:?}"),
    }
}

#[test]
fn era_destroy_reference_custodian_requires_sandbox_flag() {
    let err = ReferenceCustodian::new(ReferenceCustodianOptions::default())
        .err()
        .expect("unsupported custodian");
    assert!(err.is_custodian());
    assert!(err.message().contains("test double"));
    let cust = sandbox();
    let caps = cust.capabilities();
    assert!(caps.contains(&"terminal-destroy"));
    assert!(caps.contains(&"era-bound-key"));
    assert!(REQUIRED_CAPABILITIES.contains(&"terminal-destroy"));
    assert!(REQUIRED_CAPABILITIES.contains(&"era-bound-key"));
    cust.close().expect("close");
}

#[test]
fn era_destroy_store_refuses_unsupported_custodian() {
    let temp = common::temp_dir();
    let root = temp.to_string_lossy().into_owned();
    let cust = Arc::new(MissingCapabilityCustodian { inner: sandbox() });
    let err = DestroyableEraStore::new(&root, cust, None)
        .err()
        .expect("unsupported");
    assert!(matches!(err, EraDestroyError::Unsupported(_)));
    assert!(err.message().contains("terminal-destroy"));

    let cust: Arc<dyn EraDestroyCustodian> = Arc::new(sandbox());
    let err = DestroyableEraStore::new(&root, cust.clone(), Some(0))
        .err()
        .expect("window zero");
    assert_eq!(err.message(), "window must be an integer >= 1");
    let store = new_store(&root, cust, None);
    assert_eq!(store.window, 64);
}

#[test]
fn era_destroy_store_seal_open_destroy_and_idempotent_destroy() {
    let cust = Arc::new(sandbox());
    let temp = common::temp_dir();
    let root = temp.join("store");
    let root_text = root.to_string_lossy().into_owned();
    let store = new_store(&root_text, cust.clone(), Some(3));
    let habitat = b"habitat-a";
    let store_id = store.store_id().expect("store id");
    assert_eq!(store_id.len(), 32);
    store.create(1).expect("create");
    let plaintext = b"terminal secret";
    let blob = store.seal(1, plaintext, 1, habitat).expect("seal");
    let opened = store.open(1, &blob, 1, habitat).expect("open");
    assert_eq!(opened, plaintext);
    assert_eq!(store.status(1).expect("status"), STATUS_ALIVE);
    assert_eq!(store.eras().expect("eras"), vec![1]);
    expect_custodian(
        store.open(1, &blob, 1, b"other").unwrap_err(),
        "wrong habitat",
    );
    expect_custodian(store.open(1, &blob, 2, habitat).unwrap_err(), "wrong epoch");
    let raw = fs::read(root.join("index.json")).expect("read index");
    assert!(!raw.windows(plaintext.len()).any(|w| w == plaintext));
    assert!(store.destroy(1).expect("destroy"));
    assert!(!store.destroy(1).expect("second destroy"));
    assert_eq!(store.status(1).expect("status"), STATUS_DESTROYED);
    expect_destroyed(
        store.open(1, &blob, 1, habitat).unwrap_err(),
        "open after destroy",
    );
    expect_destroyed(
        store.seal(1, b"x", 1, habitat).unwrap_err(),
        "seal after destroy",
    );
    expect_destroyed(store.create(1).unwrap_err(), "create after destroy");
    assert!(store.eras().expect("eras after destroy").is_empty());
}

#[test]
fn era_destroy_store_independent_ids_and_cross_open_refused() {
    let cust: Arc<dyn EraDestroyCustodian> = Arc::new(sandbox());
    let temp = common::temp_dir();
    let habitat = b"habitat-a";
    let store = new_store(&temp.join("one").to_string_lossy(), cust.clone(), Some(3));
    let other = new_store(&temp.join("two").to_string_lossy(), cust, Some(3));
    let id1 = store.store_id().expect("id1");
    let id2 = other.store_id().expect("id2");
    assert_ne!(id1, id2);
    store.create(7).expect("create 7");
    let blob = store
        .seal(7, b"terminal era payload", 1, habitat)
        .expect("seal");
    other.create(7).expect("other create");
    expect_custodian(
        other.open(7, &blob, 1, habitat).unwrap_err(),
        "cross-store open",
    );
}

#[test]
fn era_destroy_store_unknown_and_duplicate_era() {
    let cust: Arc<dyn EraDestroyCustodian> = Arc::new(sandbox());
    let temp = common::temp_dir();
    let store = new_store(&temp.to_string_lossy(), cust, Some(3));
    let habitat = b"habitat-a";
    store.create(1).expect("create 1");
    let err = store.create(1).unwrap_err();
    assert_eq!(err.message(), "era already exists");
    expect_unknown(
        store.open(9, b"blob", 1, habitat).unwrap_err(),
        "unknown open",
    );
    expect_unknown(store.seal(9, b"x", 1, habitat).unwrap_err(), "unknown seal");
    expect_unknown(store.destroy(9).unwrap_err(), "unknown destroy");
    assert_eq!(store.status(9).expect("status 9"), STATUS_UNKNOWN);
}

#[test]
fn era_destroy_store_tampered_blob_and_wrong_era_refused() {
    let cust: Arc<dyn EraDestroyCustodian> = Arc::new(sandbox());
    let temp = common::temp_dir();
    let store = new_store(&temp.to_string_lossy(), cust, Some(3));
    let habitat = b"habitat-a";
    store.create(7).expect("create 7");
    let blob = store
        .seal(7, b"terminal era payload", 1, habitat)
        .expect("seal");
    let mut bad = blob.clone();
    bad[0] ^= 1;
    expect_custodian(store.open(7, &bad, 1, habitat).unwrap_err(), "tampered");
    expect_custodian(
        store
            .open(7, &blob[..blob.len() - 1], 1, habitat)
            .unwrap_err(),
        "truncated",
    );
    store.create(8).expect("create 8");
    expect_custodian(store.open(8, &blob, 1, habitat).unwrap_err(), "wrong era");
}

#[test]
fn era_destroy_store_backup_cannot_resurrect_destroyed_era() {
    let cust: Arc<dyn EraDestroyCustodian> = Arc::new(sandbox());
    let temp = common::temp_dir();
    let root = temp.join("store");
    let root_text = root.to_string_lossy().into_owned();
    let store = new_store(&root_text, cust.clone(), Some(3));
    let habitat = b"habitat-a";
    let index_path = root.join("index.json");
    store.create(2).expect("create 2");
    let blob = store.seal(2, b"backup secret", 2, habitat).expect("seal");
    let backup = fs::read(&index_path).expect("read backup");
    assert!(store.destroy(2).expect("destroy"));
    fs::write(&index_path, &backup).expect("restore index");
    let restored = new_store(&root_text, cust, Some(3));
    expect_destroyed(
        restored.open(2, &blob, 2, habitat).unwrap_err(),
        "restored open",
    );
    assert_eq!(restored.status(2).expect("status"), STATUS_DESTROYED);
    assert!(!restored.destroy(2).expect("restored destroy"));
    let raw = fs::read(&index_path).expect("read repaired index");
    let parsed = canon::loads(&String::from_utf8(raw).expect("utf8")).expect("parse index");
    let destroyed = common::as_list(parsed.get("destroyed").expect("destroyed"));
    assert!(destroyed.iter().any(|v| common::as_i64(v) == 2));
    let eras = common::as_list(parsed.get("eras").expect("eras"));
    assert!(!eras.iter().any(|v| common::as_i64(v) == 2));
}

#[test]
fn era_destroy_store_status_repairs_tombstone_after_backup_restore() {
    let cust: Arc<dyn EraDestroyCustodian> = Arc::new(sandbox());
    let temp = common::temp_dir();
    let root = temp.join("store");
    let root_text = root.to_string_lossy().into_owned();
    let store = new_store(&root_text, cust.clone(), Some(3));
    let habitat = b"habitat-a";
    let index_path = root.join("index.json");
    store.create(7).expect("create 7");
    let blob = store
        .seal(7, b"terminal era payload", 1, habitat)
        .expect("seal");
    let backup = fs::read(&index_path).expect("read backup");
    assert!(store.destroy(7).expect("destroy"));
    fs::write(&index_path, &backup).expect("restore index");
    let restored = new_store(&root_text, cust, Some(3));
    assert_eq!(restored.status(7).expect("status"), STATUS_DESTROYED);
    assert!(restored.eras().expect("eras").is_empty());
    let raw = fs::read(&index_path).expect("read repaired");
    let parsed = canon::loads(&String::from_utf8(raw).expect("utf8")).expect("parse");
    let destroyed = common::as_list(parsed.get("destroyed").expect("destroyed"));
    assert!(destroyed.iter().any(|v| common::as_i64(v) == 7));
    let eras = common::as_list(parsed.get("eras").expect("eras"));
    assert!(!eras.iter().any(|v| common::as_i64(v) == 7));
    expect_destroyed(
        restored.open(7, &blob, 1, habitat).unwrap_err(),
        "restored open",
    );
    expect_destroyed(restored.create(7).unwrap_err(), "restored create");
}

#[test]
fn era_destroy_store_wrong_custodian_does_not_brick_live_era() {
    let owner: Arc<dyn EraDestroyCustodian> = Arc::new(sandbox());
    let other: Arc<dyn EraDestroyCustodian> = Arc::new(sandbox());
    let temp = common::temp_dir();
    let root = temp.join("store");
    let root_text = root.to_string_lossy().into_owned();
    let habitat = b"habitat-a";
    let store = new_store(&root_text, owner, Some(3));
    store.create(3).expect("create 3");
    let plaintext = b"still alive";
    let blob = store.seal(3, plaintext, 3, habitat).expect("seal");
    let wrong = new_store(&root_text, other, Some(3));
    assert_eq!(wrong.status(3).expect("wrong status"), STATUS_UNKNOWN);
    assert!(wrong.eras().expect("wrong eras").is_empty());
    let raw = fs::read(root.join("index.json")).expect("read index");
    let parsed = canon::loads(&String::from_utf8(raw).expect("utf8")).expect("parse");
    let destroyed = common::as_list(parsed.get("destroyed").expect("destroyed"));
    assert!(!destroyed.iter().any(|v| common::as_i64(v) == 3));
    assert_eq!(store.status(3).expect("owner status"), STATUS_ALIVE);
    assert_eq!(
        store.open(3, &blob, 3, habitat).expect("owner open"),
        plaintext
    );
    assert!(store.destroy(3).expect("owner destroy"));
}

#[test]
fn era_destroy_store_rolled_back_index_still_destroys_hidden_era() {
    let cust: Arc<dyn EraDestroyCustodian> = Arc::new(sandbox());
    let temp = common::temp_dir();
    let root = temp.join("store");
    let root_text = root.to_string_lossy().into_owned();
    let store = new_store(&root_text, cust.clone(), Some(3));
    let habitat = b"habitat-a";
    let index_path = root.join("index.json");
    store.create(4).expect("create 4");
    let backup = fs::read(&index_path).expect("read backup");
    store.create(5).expect("create 5");
    let blob = store.seal(5, b"hidden", 5, habitat).expect("seal 5");
    fs::write(&index_path, &backup).expect("restore backup");
    let restored = new_store(&root_text, cust, Some(3));
    assert_eq!(restored.status(5).expect("status 5"), STATUS_UNKNOWN);
    assert!(restored.destroy(5).expect("destroy hidden"));
    assert_eq!(restored.status(5).expect("status after"), STATUS_DESTROYED);
    expect_destroyed(
        restored.open(5, &blob, 5, habitat).unwrap_err(),
        "open hidden",
    );
}

#[test]
fn era_destroy_store_unlisted_era_pending_in_custodian_can_be_destroyed() {
    let cust = Arc::new(PendingStatusCustodian::new(sandbox(), false));
    let temp = common::temp_dir();
    let root = temp.join("store");
    let root_text = root.to_string_lossy().into_owned();
    let store = new_store(&root_text, cust.clone(), Some(3));
    let habitat = b"habitat-a";
    let index_path = root.join("index.json");
    store.create(1).expect("create 1");
    let backup = fs::read(&index_path).expect("read backup");
    store.create(9).expect("create 9");
    let blob9 = store.seal(9, b"nine", 1, habitat).expect("seal 9");
    fs::write(&index_path, &backup).expect("restore backup");
    let restored = new_store(&root_text, cust, Some(3));
    assert_eq!(restored.status(9).expect("status 9"), STATUS_UNKNOWN);
    assert!(restored.destroy(9).expect("destroy 9"));
    assert_eq!(restored.status(9).expect("status after"), STATUS_DESTROYED);
    expect_destroyed(restored.open(9, &blob9, 1, habitat).unwrap_err(), "open 9");
}

#[test]
fn era_destroy_store_failed_destroy_stays_pending_and_retries() {
    let cust = Arc::new(FlakyCustodian::new(sandbox(), true, 0));
    let temp = common::temp_dir();
    let store = new_store(&temp.to_string_lossy(), cust.clone(), Some(3));
    let habitat = b"habitat-a";
    store.create(7).expect("create 7");
    let blob = store.seal(7, b"pending guard", 7, habitat).expect("seal");
    let err = store.destroy(7).unwrap_err();
    assert_eq!(
        expect_custodian(err, "flaky destroy"),
        "custodian destroy failed"
    );
    assert_eq!(store.status(7).expect("status"), STATUS_PENDING);
    let err = store.open(7, &blob, 7, habitat).unwrap_err();
    assert!(matches!(err, EraDestroyError::Pending(_)));
    cust.fail_destroy.store(false, Ordering::SeqCst);
    assert!(store.destroy(7).expect("retry destroy"));
    assert_eq!(store.status(7).expect("status after"), STATUS_DESTROYED);
    expect_destroyed(
        store.open(7, &blob, 7, habitat).unwrap_err(),
        "open destroyed",
    );
}

#[test]
fn era_destroy_store_unconfirmed_destroy_stays_pending() {
    let cust: Arc<dyn EraDestroyCustodian> = Arc::new(UnconfirmedCustodian { inner: sandbox() });
    let temp = common::temp_dir();
    let store = new_store(&temp.to_string_lossy(), cust, Some(3));
    let habitat = b"habitat-a";
    store.create(8).expect("create 8");
    store.seal(8, b"unconfirmed", 8, habitat).expect("seal");
    let message = expect_custodian(store.destroy(8).unwrap_err(), "unconfirmed");
    assert!(message.contains("did not confirm destruction"));
    assert_eq!(store.status(8).expect("status"), STATUS_PENDING);
    assert!(store.eras().expect("eras").is_empty());
}

#[test]
fn era_destroy_store_lying_destroy_only_refused() {
    let cust: Arc<dyn EraDestroyCustodian> = Arc::new(LyingDestroyCustodian { inner: sandbox() });
    let temp = common::temp_dir();
    let store = new_store(&temp.to_string_lossy(), cust, Some(3));
    store.create(1).expect("create 1");
    let message = expect_custodian(store.destroy(1).unwrap_err(), "lying destroy");
    assert!(message.contains("did not report the era as destroyed"));
    assert_eq!(store.status(1).expect("status"), STATUS_PENDING);
}

#[test]
fn era_destroy_store_destroy_with_status_unknown_after_success() {
    let cust: Arc<dyn EraDestroyCustodian> =
        Arc::new(UnknownAfterDestroyCustodian { inner: sandbox() });
    let temp = common::temp_dir();
    let store = new_store(&temp.to_string_lossy(), cust, Some(3));
    let habitat = b"habitat-a";
    store.create(1).expect("create 1");
    let blob = store.seal(1, b"x", 1, habitat).expect("seal");
    assert!(store.destroy(1).expect("destroy"));
    assert_eq!(store.status(1).expect("status"), STATUS_DESTROYED);
    expect_destroyed(store.open(1, &blob, 1, habitat).unwrap_err(), "open");
}

#[test]
fn era_destroy_store_inconsistent_custodian_leaves_pending() {
    let cust: Arc<dyn EraDestroyCustodian> =
        Arc::new(UnknownOnDestroyCustodian { inner: sandbox() });
    let temp = common::temp_dir();
    let store = new_store(&temp.to_string_lossy(), cust, Some(3));
    store.create(1).expect("create 1");
    expect_custodian(store.destroy(1).unwrap_err(), "inconsistent destroy");
    assert_eq!(store.status(1).expect("status"), STATUS_PENDING);
}

#[test]
fn era_destroy_store_status_custodian_pending_mapped() {
    let cust = Arc::new(PendingStatusCustodian::new(sandbox(), true));
    let temp = common::temp_dir();
    let store = new_store(&temp.to_string_lossy(), cust, Some(3));
    store.create(1).expect("create 1");
    assert_eq!(store.status(1).expect("status"), STATUS_PENDING);
    store.eras().expect("eras ok");
}

#[test]
fn era_destroy_store_status_unknown_does_not_tombstone() {
    let cust = Arc::new(UnknownStatusCustodian::new(sandbox()));
    let temp = common::temp_dir();
    let root = temp.join("store");
    let root_text = root.to_string_lossy().into_owned();
    let store = new_store(&root_text, cust.clone(), Some(3));
    store.create(1).expect("create 1");
    cust.raise_unknown.store(true, Ordering::SeqCst);
    assert_eq!(store.status(1).expect("status"), STATUS_UNKNOWN);
    assert!(store.eras().expect("eras").is_empty());
    let raw = fs::read(root.join("index.json")).expect("read index");
    let parsed = canon::loads(&String::from_utf8(raw).expect("utf8")).expect("parse");
    let destroyed = common::as_list(parsed.get("destroyed").expect("destroyed"));
    assert!(!destroyed.iter().any(|v| common::as_i64(v) == 1));
    let eras = common::as_list(parsed.get("eras").expect("eras"));
    assert!(eras.iter().any(|v| common::as_i64(v) == 1));
    cust.raise_unknown.store(false, Ordering::SeqCst);
    assert_eq!(store.status(1).expect("status restored"), STATUS_ALIVE);
}

#[test]
fn era_destroy_store_prune_destroys_only_old_eras() {
    let cust: Arc<dyn EraDestroyCustodian> = Arc::new(sandbox());
    let temp = common::temp_dir();
    let store = new_store(&temp.to_string_lossy(), cust, Some(2));
    let habitat = b"habitat-a";
    for era in [1, 2, 3, 4] {
        store.create(era).expect("create era");
    }
    let blob3 = store.seal(3, b"three", 1, habitat).expect("seal 3");
    assert_eq!(store.prune(5).expect("prune 5"), vec![1, 2]);
    assert_eq!(store.eras().expect("eras"), vec![3, 4]);
    assert_eq!(store.open(3, &blob3, 1, habitat).expect("open 3"), b"three");
    assert_eq!(store.status(1).expect("status 1"), STATUS_DESTROYED);
    assert!(store.prune(2).expect("prune 2").is_empty());
    assert_eq!(
        store.prune(-1).unwrap_err().message(),
        "current must be a non-negative integer"
    );
}

#[test]
fn era_destroy_store_prune_continues_past_stuck_era_and_reports() {
    let cust = Arc::new(FlakyCustodian::new(sandbox(), false, 1));
    let temp = common::temp_dir();
    let store = new_store(&temp.to_string_lossy(), cust, Some(2));
    for era in [1, 2, 3] {
        store.create(era).expect("create era");
    }
    let err = store.prune(5).unwrap_err();
    let EraDestroyError::PruneIncomplete(detail) = err else {
        panic!("expected PruneIncompleteError");
    };
    let detail: Box<PruneIncompleteError> = detail;
    assert_eq!(detail.destroyed, vec![2]);
    assert_eq!(detail.failures.len(), 1);
    assert!(detail.failures.contains_key(&1));
    assert_eq!(
        detail.message,
        "prune incomplete: destroyed 2; failed 1 (CustodianError)"
    );
    assert_eq!(store.status(1).expect("status 1"), STATUS_PENDING);
    assert_eq!(store.status(2).expect("status 2"), STATUS_DESTROYED);
    assert_eq!(store.eras().expect("eras"), vec![3]);
}

#[test]
fn era_destroy_store_validation_and_corrupt_index() {
    let cust: Arc<dyn EraDestroyCustodian> = Arc::new(sandbox());
    let temp = common::temp_dir();
    let root = temp.join("store");
    let root_text = root.to_string_lossy().into_owned();
    let store = new_store(&root_text, cust, Some(3));
    let habitat = b"habitat-a";
    store.create(1).expect("create 1");
    for bad in [0, -1] {
        assert_eq!(
            store.create(bad).unwrap_err().message(),
            "era must be an integer in [1, 2**64 - 1]"
        );
        assert_eq!(
            store.open(bad, b"blob", 1, habitat).unwrap_err().message(),
            "era must be an integer in [1, 2**64 - 1]"
        );
    }
    assert_eq!(
        store.seal(1, b"x", 0, habitat).unwrap_err().message(),
        "epoch must be an integer in [1, MAX_EPOCH]"
    );
    let index_path = root.join("index.json");
    fs::write(&index_path, b"{not json").expect("write corrupt index");
    let err = store.eras().unwrap_err();
    assert_eq!(err.message(), "store index is corrupt");
    let zeros = "0".repeat(64);
    let bad_indexes: Vec<(String, &str)> = vec![
        (
            r#"{"version":1,"store_id":"abc","eras":[],"destroyed":[],"pending":[]}"#.to_owned(),
            "store index has an invalid store_id",
        ),
        (
            format!(
                r#"{{"version":2,"store_id":"{zeros}","eras":[],"destroyed":[],"pending":[]}}"#
            ),
            "store index has an unsupported version",
        ),
        (
            format!(
                r#"{{"version":1,"store_id":"{zeros}","eras":[1],"destroyed":[1],"pending":[]}}"#
            ),
            "store index has inconsistent era sets",
        ),
        (
            format!(
                r#"{{"version":1,"store_id":"{zeros}","eras":[],"destroyed":[],"pending":[1]}}"#
            ),
            "store index has inconsistent era sets",
        ),
        (
            format!(
                r#"{{"version":1,"store_id":"{zeros}","eras":[1,1],"destroyed":[],"pending":[]}}"#
            ),
            "store index field eras has a duplicate",
        ),
        ("[]".to_owned(), "store index has an unsupported version"),
    ];
    for (raw, message) in bad_indexes {
        fs::write(&index_path, raw.as_bytes()).expect("write bad index");
        let err = store.eras().unwrap_err();
        assert_eq!(err.message(), message);
    }
}

#[test]
fn era_destroy_store_symlink_root_refused() {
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
    let cust: Arc<dyn EraDestroyCustodian> = Arc::new(sandbox());
    let link_text = link.to_string_lossy().into_owned();
    let err = DestroyableEraStore::new(&link_text, cust, None)
        .err()
        .expect("symlink root refused");
    assert_eq!(err.message(), "store root must not be a symlink");
}

#[test]
fn era_destroy_store_closed_custodian_refuses_calls() {
    let cust = Arc::new(sandbox());
    let temp = common::temp_dir();
    let habitat = b"habitat-a";
    let store = new_store(&temp.to_string_lossy(), cust.clone(), Some(3));
    store.create(1).expect("create 1");
    let blob = store.seal(1, b"x", 1, habitat).expect("seal");
    let store_id = store.store_id().expect("store id");
    cust.close().expect("close");
    cust.close().expect("close again");
    let err = cust.status(&store_id, 1).unwrap_err();
    assert_eq!(
        expect_custodian(err, "closed status"),
        "custodian is closed"
    );
    expect_custodian(store.open(1, &blob, 1, habitat).unwrap_err(), "closed open");
    expect_custodian(store.seal(1, b"x", 1, habitat).unwrap_err(), "closed seal");
}

#[test]
fn reference_custodian_validation_and_seal_format() {
    let cust = sandbox();
    let id: Vec<u8> = (1u8..=32).collect();
    let habitat = b"habitat-a";
    let err = cust.create(b"short", 1).unwrap_err();
    assert_eq!(err.message(), "store_id must be exactly 32 bytes");
    expect_unknown(cust.destroy(&[0u8; 32], 1).unwrap_err(), "unknown destroy");
    let err = cust.create(&id, 0).unwrap_err();
    assert_eq!(err.message(), "era must be an integer in [1, 2**64 - 1]");
    cust.create(&id, 1).expect("create");
    cust.create(&id, 1).expect("idempotent create");
    let err = cust.seal(&id, 1, b"x", 0, habitat).unwrap_err();
    assert!(expect_custodian(err, "bad epoch").starts_with("seal refused: "));
    let err = cust.open(&id, 1, b"short", 1, habitat).unwrap_err();
    assert_eq!(
        expect_custodian(err, "short blob"),
        "open refused: blob is not a valid era-destroy seal"
    );
    let blob = cust.seal(&id, 1, b"payload", 1, habitat).expect("seal");
    assert!(blob.starts_with(SEAL_MAGIC));
    let mut tampered = blob.clone();
    tampered[SEAL_MAGIC.len() + 12] ^= 1;
    let err = cust.open(&id, 1, &tampered, 1, habitat).unwrap_err();
    assert_eq!(
        expect_custodian(err, "tampered"),
        "open refused: decryption failed"
    );
    let empty_blob = cust.seal(&id, 1, b"", 1, habitat).expect("seal empty");
    let empty_opened = cust
        .open(&id, 1, &empty_blob, 1, habitat)
        .expect("open empty");
    assert!(empty_opened.is_empty());
    assert!(cust.destroy(&id, 1).expect("destroy"));
    assert!(!cust.destroy(&id, 1).expect("second destroy"));
    expect_destroyed(cust.create(&id, 1).unwrap_err(), "recreate destroyed");
    assert_eq!(cust.status(&id, 1).expect("status"), STATUS_DESTROYED);
    assert_eq!(cust.status(&id, 2).expect("unknown status"), STATUS_UNKNOWN);
}

#[test]
fn era_destroy_store_concurrent_operations() {
    let cust: Arc<dyn EraDestroyCustodian> = Arc::new(sandbox());
    let temp = common::temp_dir();
    let store = Arc::new(new_store(&temp.to_string_lossy(), cust, Some(3)));
    let habitat = b"habitat-a";
    store.create(7).expect("create 7");
    let errors = Arc::new(Mutex::new(Vec::new()));
    let mut handles = Vec::new();
    for n in 0..4 {
        let store = store.clone();
        let errors = errors.clone();
        handles.push(thread::spawn(move || {
            let era = 100 + n;
            let plaintext = format!("p{n}");
            if let Err(error) = store.create(era) {
                errors
                    .lock()
                    .expect("lock")
                    .push(error.message().to_owned());
                return;
            }
            let blob = match store.seal(era, plaintext.as_bytes(), 1, habitat) {
                Ok(blob) => blob,
                Err(error) => {
                    errors
                        .lock()
                        .expect("lock")
                        .push(error.message().to_owned());
                    return;
                }
            };
            match store.open(era, &blob, 1, habitat) {
                Ok(opened) if opened == plaintext.as_bytes() => {}
                Ok(_) => {
                    errors
                        .lock()
                        .expect("lock")
                        .push("round trip mismatch".to_owned());
                    return;
                }
                Err(error) => {
                    errors
                        .lock()
                        .expect("lock")
                        .push(error.message().to_owned());
                    return;
                }
            }
            match store.destroy(era) {
                Ok(true) => {}
                _ => errors
                    .lock()
                    .expect("lock")
                    .push("destroy failed".to_owned()),
            }
        }));
    }
    for handle in handles {
        handle.join().expect("worker join");
    }
    assert!(errors.lock().expect("lock").is_empty());
    assert_eq!(store.eras().expect("eras"), vec![7]);
}

#[test]
fn terminal_vault_core_interaction_copied_store_and_explicit_epoch() {
    let cust: Arc<dyn EraDestroyCustodian> = Arc::new(sandbox());
    let temp = common::temp_dir();
    let dir = temp.join("store");
    let dir_text = dir.to_string_lossy().into_owned();
    let store = new_store(&dir_text, cust.clone(), Some(2));
    for era in [1, 2, 3] {
        store.create(era).expect("create era");
        store
            .seal(era, format!("era-{era}").as_bytes(), era, b"h")
            .expect("seal era");
    }
    assert!(store.prune(3).expect("prune 3").is_empty());
    let copied = temp.join("copied");
    common::copy_dir_all(&dir, &copied);
    let copied_store = new_store(&copied.to_string_lossy(), cust, Some(2));
    let blob = copied_store
        .seal(9, b"scratch", 9, b"h")
        .unwrap_or_else(|_| {
            copied_store.create(9).expect("create 9");
            copied_store.seal(9, b"scratch", 9, b"h").expect("seal 9")
        });
    assert_eq!(
        copied_store.open(9, &blob, 9, b"h").expect("open"),
        b"scratch"
    );
    assert_eq!(store.prune(10).expect("prune 10"), vec![1, 2, 3]);

    // Explicit epoch differs from era.
    let temp2 = common::temp_dir();
    let store2 = new_store(&temp2.to_string_lossy(), Arc::new(sandbox()), Some(3));
    store2.create(1).expect("create 1");
    let blob2 = store2.seal(1, b"secret", 2, b"h").expect("seal epoch 2");
    assert_eq!(
        store2.open(1, &blob2, 2, b"h").expect("open epoch 2"),
        b"secret"
    );
    expect_custodian(
        store2.open(1, &blob2, 1, b"h").unwrap_err(),
        "default epoch mismatch",
    );
}
