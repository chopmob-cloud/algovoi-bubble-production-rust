// SPDX-License-Identifier: Apache-2.0
mod common;

use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use algovoi_bubble_production::core::canon::{loads, Value};
use algovoi_bubble_production::core::era_destroy::{
    EraDestroyCustodian, EraDestroyError, ReferenceCustodian, ReferenceCustodianOptions,
    STATUS_ALIVE, STATUS_DESTROYED, STATUS_PENDING, STATUS_UNKNOWN,
};
use algovoi_bubble_production::era_vault::{EraVaultError, TerminalEraVault, VAULT_WINDOW};

use common::as_list;

struct FlakyCustodian {
    inner: ReferenceCustodian,
    fail_destroy: AtomicBool,
    fail_era: Option<i64>,
}

impl FlakyCustodian {
    fn new(fail_destroy: bool, fail_era: Option<i64>) -> Self {
        let inner = ReferenceCustodian::new(ReferenceCustodianOptions {
            allow_insecure_sandbox: true,
        })
        .expect("sandbox custodian");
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
        if self.fail_era == Some(era) {
            return Err(EraDestroyError::Custodian(format!(
                "custodian refused era {era}"
            )));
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

struct NoCapCustodian;

impl EraDestroyCustodian for NoCapCustodian {
    fn capabilities(&self) -> Vec<&'static str> {
        Vec::new()
    }

    fn create(&self, _: &[u8], _: i64) -> Result<(), EraDestroyError> {
        Err(EraDestroyError::Unsupported("not supported".to_owned()))
    }

    fn seal(
        &self,
        _: &[u8],
        _: i64,
        _: &[u8],
        _: i64,
        _: &[u8],
    ) -> Result<Vec<u8>, EraDestroyError> {
        Err(EraDestroyError::Unsupported("not supported".to_owned()))
    }

    fn open(
        &self,
        _: &[u8],
        _: i64,
        _: &[u8],
        _: i64,
        _: &[u8],
    ) -> Result<Vec<u8>, EraDestroyError> {
        Err(EraDestroyError::Unsupported("not supported".to_owned()))
    }

    fn destroy(&self, _: &[u8], _: i64) -> Result<bool, EraDestroyError> {
        Err(EraDestroyError::Unsupported("not supported".to_owned()))
    }

    fn status(&self, _: &[u8], _: i64) -> Result<String, EraDestroyError> {
        Err(EraDestroyError::Unsupported("not supported".to_owned()))
    }

    fn close(&self) -> Result<(), EraDestroyError> {
        Ok(())
    }
}

fn sandbox() -> Arc<ReferenceCustodian> {
    Arc::new(
        ReferenceCustodian::new(ReferenceCustodianOptions {
            allow_insecure_sandbox: true,
        })
        .expect("sandbox custodian"),
    )
}

fn as_custodian(cust: Arc<ReferenceCustodian>) -> Arc<dyn EraDestroyCustodian> {
    cust
}

fn expect_vault_error<T>(result: Result<T, EraVaultError>) -> EraVaultError {
    match result {
        Ok(_) => panic!("expected EraVaultError"),
        Err(error) => error,
    }
}

#[test]
fn terminal_era_vault_seal_open_destroy_and_refuse() {
    let temp = common::temp_dir();
    let dir = temp.path().to_string_lossy().into_owned();
    let cust = sandbox();
    let habitat = b"terminal-habitat";
    let vault = TerminalEraVault::new(&dir, as_custodian(cust), Some(3)).expect("new vault");
    assert_eq!(vault.window, 3);
    let plaintext = b"terminal vault secret";
    let blob = vault.seal(plaintext, 1, habitat, None).expect("seal");
    let opened = vault.open(&blob, 1, habitat, None).expect("open");
    assert_eq!(opened, plaintext);
    assert_eq!(vault.eras().expect("eras"), vec![1]);
    assert_eq!(vault.status(1).expect("status"), STATUS_ALIVE);
    let store_id = vault.store_id().expect("store id");
    assert_eq!(store_id.len(), 32);
    assert_eq!(vault.store_id().expect("store id 2"), store_id);
    let raw = fs::read(temp.join("index.json")).expect("read index");
    assert!(!raw
        .windows(plaintext.len())
        .any(|window| window == plaintext));
    let _ = expect_vault_error(vault.open(&blob, 1, b"wrong", None));
    let error = expect_vault_error(vault.open(&blob, 2, habitat, None));
    assert!(error.message.contains("unknown era"));
    assert!(vault.destroy(1).expect("destroy"));
    assert!(!vault.destroy(1).expect("second destroy"));
    assert_eq!(vault.status(1).expect("status after"), STATUS_DESTROYED);
    let error = expect_vault_error(vault.open(&blob, 1, habitat, None));
    assert!(error.message.contains("destroyed"));
}

#[test]
fn terminal_era_vault_store_id_wraps_index_errors() {
    let temp = common::temp_dir();
    let dir = temp.path().to_string_lossy().into_owned();
    let vault = TerminalEraVault::new(&dir, as_custodian(sandbox()), Some(3)).expect("new vault");
    fs::write(temp.join("index.json"), b"{not-json").expect("write corrupt index");
    let error = expect_vault_error(vault.store_id());
    assert!(error.message.contains("store index is corrupt"));
    let error = expect_vault_error(vault.eras());
    assert!(error.message.contains("era vault eras failed"));
    let error = expect_vault_error(vault.status(1));
    assert!(error.message.contains("era vault status failed"));
}

#[test]
fn terminal_era_vault_restoring_backup_cannot_reopen_destroyed_era() {
    let temp = common::temp_dir();
    let dir = temp.path().to_string_lossy().into_owned();
    let cust = sandbox();
    let habitat = b"terminal-habitat";
    let vault =
        TerminalEraVault::new(&dir, as_custodian(cust.clone()), Some(3)).expect("new vault");
    let plaintext = b"backup protected";
    let blob = vault.seal(plaintext, 2, habitat, None).expect("seal");
    let index_backup = fs::read(temp.join("index.json")).expect("read backup");
    assert!(vault.destroy(2).expect("destroy"));
    fs::write(temp.join("index.json"), &index_backup).expect("restore backup");
    let restored =
        TerminalEraVault::new(&dir, as_custodian(cust), Some(3)).expect("new restored vault");
    let error = expect_vault_error(restored.open(&blob, 2, habitat, None));
    assert!(error.message.contains("destroyed"));
    assert_eq!(
        restored.status(2).expect("restored status"),
        STATUS_DESTROYED
    );
}

#[test]
fn terminal_era_vault_wrong_custodian_does_not_tombstone_live_era() {
    let temp = common::temp_dir();
    let dir = temp.path().to_string_lossy().into_owned();
    let owner = sandbox();
    let other = sandbox();
    let habitat = b"terminal-habitat";
    let vault = TerminalEraVault::new(&dir, as_custodian(owner), Some(3)).expect("new vault");
    let plaintext = b"owned";
    let blob = vault.seal(plaintext, 3, habitat, None).expect("seal");
    let wrong = TerminalEraVault::new(&dir, as_custodian(other), Some(3)).expect("wrong vault");
    assert_eq!(wrong.status(3).expect("wrong status"), STATUS_UNKNOWN);
    assert!(wrong.eras().expect("wrong eras").is_empty());
    let raw = fs::read(temp.join("index.json")).expect("read index");
    let parsed = loads(std::str::from_utf8(&raw).expect("utf8 index")).expect("parse index");
    if let Some(destroyed) = parsed.get("destroyed") {
        assert!(!as_list(destroyed).contains(&Value::Int(3)));
    }
    let opened = vault.open(&blob, 3, habitat, None).expect("owner open");
    assert_eq!(opened, plaintext);
    assert!(vault.destroy(3).expect("owner destroy"));
}

#[test]
fn terminal_era_vault_constructor_refuses_invalid_custodian_or_window() {
    let temp = common::temp_dir();
    let dir = temp.path().to_string_lossy().into_owned();
    let no_cap: Arc<dyn EraDestroyCustodian> = Arc::new(NoCapCustodian);
    let error = expect_vault_error(TerminalEraVault::new(&dir, no_cap, Some(3)));
    assert!(error.message.contains("store refused"));
    let error = expect_vault_error(TerminalEraVault::new(
        &dir,
        as_custodian(sandbox()),
        Some(0),
    ));
    assert!(error.message.contains("store refused"));
    let vault = TerminalEraVault::new(&dir, as_custodian(sandbox()), None).expect("default vault");
    assert_eq!(vault.window, VAULT_WINDOW);
    assert_eq!(VAULT_WINDOW, 64);
}

#[test]
fn terminal_era_vault_destroy_failure_leaves_pending_and_retries() {
    let cust = Arc::new(FlakyCustodian::new(true, None));
    let dyn_cust: Arc<dyn EraDestroyCustodian> = cust.clone();
    let temp = common::temp_dir();
    let dir = temp.path().to_string_lossy().into_owned();
    let habitat = b"h";
    let vault = TerminalEraVault::new(&dir, dyn_cust, Some(3)).expect("new vault");
    let blob = vault
        .seal(b"pending guard", 7, habitat, None)
        .expect("seal");
    let error = expect_vault_error(vault.destroy(7));
    assert!(error.message.contains("destroy failed"));
    assert_eq!(vault.status(7).expect("status pending"), STATUS_PENDING);
    let error = expect_vault_error(vault.open(&blob, 7, habitat, None));
    assert!(error.message.contains("pending"));
    cust.fail_destroy.store(false, Ordering::SeqCst);
    assert!(vault.destroy(7).expect("retry destroy"));
    assert_eq!(vault.status(7).expect("status destroyed"), STATUS_DESTROYED);
    let error = expect_vault_error(vault.open(&blob, 7, habitat, None));
    assert!(error.message.contains("destroyed"));
}

#[test]
fn terminal_era_vault_prune_and_copied_store() {
    let cust = sandbox();
    let temp = common::temp_dir();
    let dir = temp.path().to_string_lossy().into_owned();
    let vault =
        TerminalEraVault::new(&dir, as_custodian(cust.clone()), Some(2)).expect("new vault");
    for era in [1, 2, 3] {
        vault
            .seal(format!("era-{era}").as_bytes(), era, b"h", None)
            .expect("seal era");
    }
    assert!(vault.prune(3).expect("prune 3").is_empty());
    let copied_temp = common::temp_dir();
    let copied = copied_temp.join("copied");
    common::copy_dir_all(temp.path(), &copied);
    let copied_str = copied.to_string_lossy().into_owned();
    let copied_vault =
        TerminalEraVault::new(&copied_str, as_custodian(cust), Some(2)).expect("copied vault");
    let blob = copied_vault
        .seal(b"scratch", 9, b"h", None)
        .expect("copied seal");
    let opened = copied_vault
        .open(&blob, 9, b"h", None)
        .expect("copied open");
    assert_eq!(opened, b"scratch");
    assert_eq!(vault.prune(10).expect("prune 10"), vec![1, 2, 3]);
}

#[test]
fn terminal_era_vault_prune_maps_incomplete_error() {
    let cust = Arc::new(FlakyCustodian::new(false, Some(1)));
    let dyn_cust: Arc<dyn EraDestroyCustodian> = cust;
    let temp = common::temp_dir();
    let dir = temp.path().to_string_lossy().into_owned();
    let vault = TerminalEraVault::new(&dir, dyn_cust, Some(2)).expect("new vault");
    for era in [1, 2, 3] {
        vault
            .seal(format!("era-{era}").as_bytes(), era, b"h", None)
            .expect("seal era");
    }
    let error = expect_vault_error(vault.prune(10));
    let want =
        "era vault prune failed: prune incomplete: destroyed 2, 3; failed 1 (CustodianError)";
    assert_eq!(error.message, want);
    assert_eq!(error.destroyed.as_deref(), Some(&[2, 3][..]));
    assert_eq!(vault.status(1).expect("status 1"), STATUS_PENDING);
    assert_eq!(vault.status(2).expect("status 2"), STATUS_DESTROYED);
}

#[test]
fn terminal_era_vault_explicit_epoch_and_create() {
    let temp = common::temp_dir();
    let dir = temp.path().to_string_lossy().into_owned();
    let habitat = b"h";
    let vault = TerminalEraVault::new(&dir, as_custodian(sandbox()), Some(3)).expect("new vault");
    vault.create(1).expect("create");
    let error = expect_vault_error(vault.create(1));
    assert!(error.message.contains("era vault create failed"));
    assert!(error.message.contains("era already exists"));
    let blob = vault
        .seal(b"secret", 1, habitat, Some(2))
        .expect("seal epoch 2");
    let opened = vault
        .open(&blob, 1, habitat, Some(2))
        .expect("open epoch 2");
    assert_eq!(opened, b"secret");
    let error = expect_vault_error(vault.open(&blob, 1, habitat, None));
    assert!(error.message.contains("era vault open failed"));
}
