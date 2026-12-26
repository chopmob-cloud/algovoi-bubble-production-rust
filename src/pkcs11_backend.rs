// SPDX-License-Identifier: Apache-2.0
//! PKCS#11 token backend for the composite hybrid signer ported from
//! `pkcs11_backend.go`, the Python reference `pkcs11_backend.py` and the
//! TypeScript reference `pkcs11_backend.ts`.
//!
//! The backend keeps the user PIN and token session inside this object. It
//! looks up private and public key objects by pinned label and CKA_ID, never
//! exports private key material, and supports Ed25519 through CKM_EDDSA. An
//! ML-DSA-65 mechanism is used only when the deployment explicitly supplies a
//! supported mechanism value; SoftHSM 2.6.1 does not advertise one, so
//! capability returns false rather than pretending the token can sign the PQC
//! half.
//!
//! No native PKCS#11 binding is loaded by this crate and no `unsafe` is used.
//! The binding API and library loader are injected through
//! [`PKCS11BackendOptions`], mirroring the Go injected interfaces. A missing
//! loader fails closed with `PKCS#11 native binding is not installed`.

use std::collections::BTreeMap;
use std::fmt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;

use zeroize::Zeroizing;

use crate::composite_signer::SigningBackend;
use crate::signer_adapter::{KeyRef, SignerAdapterError};

/// One injected attribute or signature value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PKCS11Value {
    /// Raw bytes (`[]byte` in Go).
    Bytes(Vec<u8>),
    /// Text value (`string` in Go).
    Str(String),
    /// Integer value.
    Int(i64),
    /// Boolean value.
    Bool(bool),
    /// Null/absent value (Go `nil`).
    Null,
}

impl PKCS11Value {
    /// Returns the byte slice when this value carries bytes.
    #[must_use]
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(bytes) => Some(bytes),
            _ => None,
        }
    }

    /// Returns the string when this value carries text.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(text) => Some(text),
            _ => None,
        }
    }
}

/// Injected PKCS#11 mechanism description.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PKCS11Mechanism {
    /// Numeric mechanism constant when supplied.
    pub value: Option<i64>,
    /// Advertised mechanism name when supplied.
    pub name: Option<String>,
}

impl PKCS11Mechanism {
    /// Constructs a mechanism from a numeric constant.
    #[must_use]
    pub fn new(value: i64) -> Self {
        Self {
            value: Some(value),
            name: None,
        }
    }

    /// Constructs a mechanism from an advertised name.
    #[must_use]
    pub fn named(name: impl Into<String>) -> Self {
        Self {
            value: None,
            name: Some(name.into()),
        }
    }

    /// Constructs a mechanism carrying both a constant and a name.
    #[must_use]
    pub fn with_value_and_name(value: i64, name: impl Into<String>) -> Self {
        Self {
            value: Some(value),
            name: Some(name.into()),
        }
    }

    /// Returns the upper-cased mechanism name used for capability matching.
    #[must_use]
    pub fn mechanism_name(&self) -> String {
        if let Some(name) = &self.name {
            return name.to_uppercase();
        }
        match self.value {
            Some(value) => value.to_string(),
            None => String::new(),
        }
    }
}

/// One token object.
pub trait PKCS11Object: Send + Sync {
    /// Returns one object attribute (`GetAttribute`).
    fn get_attribute(&self, attribute: &str) -> PKCS11Value;
    /// Signs `message` with `mechanism` (`Sign`).
    fn sign(&self, message: &[u8], mechanism: &PKCS11Mechanism) -> PKCS11Value;
}

/// Exposes the token mechanisms.
pub trait PKCS11Slot: Send + Sync {
    /// Returns the mechanisms advertised by the slot.
    fn get_mechanisms(&self) -> Vec<PKCS11Mechanism>;
}

/// An opened token handle.
pub trait PKCS11Token: Send + Sync {
    /// Returns the token slot.
    fn slot(&self) -> Option<Arc<dyn PKCS11Slot>>;
    /// Opens a session for `user_pin`.
    fn open(&self, user_pin: &str, rw: bool) -> Option<Arc<dyn PKCS11Session>>;
}

/// A logged-in session over a token.
pub trait PKCS11Session: Send + Sync {
    /// Returns the session token.
    fn token(&self) -> Option<Arc<dyn PKCS11Token>>;
    /// Returns objects matching the label and CKA_ID lookup attributes.
    fn get_objects(&self, attributes: &PKCS11Attributes) -> Vec<Arc<dyn PKCS11Object>>;
    /// Closes the session.
    fn close(&self);
}

/// A loaded PKCS#11 module.
pub trait PKCS11Lib: Send + Sync {
    /// Returns tokens matching `token_label`.
    fn get_tokens(&self, token_label: &str) -> Vec<Arc<dyn PKCS11Token>>;
}

/// Loads a PKCS#11 module by path (`PKCS11LibLoader`).
pub type PKCS11LibLoader = Arc<dyn Fn(&str) -> Option<Arc<dyn PKCS11Lib>> + Send + Sync>;

/// Lookup attributes passed to `GetObjects`.
pub type PKCS11Attributes = BTreeMap<String, PKCS11Value>;

/// Mechanism constructor (`PKCS11API.Mechanism`).
pub type PKCS11MechanismConstructor = Arc<dyn Fn(i64) -> PKCS11Mechanism + Send + Sync>;

/// Names the binding attribute/object-class keys and mechanism constructor,
/// mirroring the Go [`PKCS11API`] and TypeScript injected API object.
#[derive(Clone)]
pub struct PKCS11API {
    /// CKA_CLASS attribute name.
    pub attribute_class: String,
    /// CKA_LABEL attribute name.
    pub attribute_label: String,
    /// CKA_ID attribute name.
    pub attribute_id: String,
    /// CKA_EC_POINT attribute name.
    pub attribute_ec_point: String,
    /// Public-key class value.
    pub public_key_class: String,
    /// Private-key class value.
    pub private_key_class: String,
    /// Numeric mechanism constructor.
    pub mechanism: Option<PKCS11MechanismConstructor>,
}

impl fmt::Debug for PKCS11API {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PKCS11API")
            .field("attribute_class", &self.attribute_class)
            .field("attribute_label", &self.attribute_label)
            .field("attribute_id", &self.attribute_id)
            .field("attribute_ec_point", &self.attribute_ec_point)
            .field("public_key_class", &self.public_key_class)
            .field("private_key_class", &self.private_key_class)
            .field("mechanism", &self.mechanism.is_some())
            .finish()
    }
}

impl PKCS11API {
    /// Builds an API descriptor with the supplied key names.
    #[must_use]
    pub fn new(
        attribute_class: impl Into<String>,
        attribute_label: impl Into<String>,
        attribute_id: impl Into<String>,
        attribute_ec_point: impl Into<String>,
        public_key_class: impl Into<String>,
        private_key_class: impl Into<String>,
    ) -> Self {
        Self {
            attribute_class: attribute_class.into(),
            attribute_label: attribute_label.into(),
            attribute_id: attribute_id.into(),
            attribute_ec_point: attribute_ec_point.into(),
            public_key_class: public_key_class.into(),
            private_key_class: private_key_class.into(),
            mechanism: None,
        }
    }

    /// Attaches a numeric mechanism constructor.
    #[must_use]
    pub fn with_mechanism(mut self, constructor: PKCS11MechanismConstructor) -> Self {
        self.mechanism = Some(constructor);
        self
    }
}

/// Pins the token objects of one signing half.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PKCS11KeySpec {
    /// Object label (CKA_LABEL).
    pub label: String,
    /// Object CKA_ID bytes.
    pub object_id: Vec<u8>,
    /// `classical` or `pqc`.
    pub role: String,
    /// Optional numeric mechanism.
    pub mechanism: Option<i64>,
}

impl PKCS11KeySpec {
    /// Validates and constructs a pinned key spec.
    pub fn new(
        label: &str,
        object_id: &[u8],
        role: &str,
        mechanism: Option<i64>,
    ) -> Result<Self, SignerAdapterError> {
        if label.is_empty() {
            return Err(SignerAdapterError::new(
                "PKCS#11 key label must be non-empty",
            ));
        }
        if object_id.is_empty() {
            return Err(SignerAdapterError::new(
                "PKCS#11 key id must be non-empty bytes",
            ));
        }
        if role != "classical" && role != "pqc" {
            return Err(SignerAdapterError::new(
                "PKCS#11 role must be classical or pqc",
            ));
        }
        Ok(Self {
            label: label.to_owned(),
            object_id: object_id.to_vec(),
            role: role.to_owned(),
            mechanism,
        })
    }
}

/// One keyRef/spec pair for slice-form key specs.
#[derive(Debug, Clone)]
pub struct PKCS11KeySpecEntry {
    /// Opaque key reference.
    pub key_ref: Option<KeyRef>,
    /// Pinned key spec.
    pub spec: Option<PKCS11KeySpec>,
}

impl PKCS11KeySpecEntry {
    /// Constructs a complete entry.
    #[must_use]
    pub fn new(key_ref: KeyRef, spec: PKCS11KeySpec) -> Self {
        Self {
            key_ref: Some(key_ref),
            spec: Some(spec),
        }
    }
}

impl From<(KeyRef, PKCS11KeySpec)> for PKCS11KeySpecEntry {
    fn from((key_ref, spec): (KeyRef, PKCS11KeySpec)) -> Self {
        Self::new(key_ref, spec)
    }
}

/// Configures [`PKCS11TokenBackend::new`].
#[derive(Clone, Default)]
pub struct PKCS11BackendOptions {
    /// PKCS#11 module path.
    pub module_path: String,
    /// Token label.
    pub token_label: String,
    /// User PIN used to open token sessions.
    pub user_pin: String,
    /// Pinned key specs.
    pub key_specs: Vec<PKCS11KeySpecEntry>,
    /// Module loader; absent fails closed.
    pub lib_loader: Option<PKCS11LibLoader>,
    /// Binding API descriptor; required.
    pub api: Option<PKCS11API>,
}

impl fmt::Debug for PKCS11BackendOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PKCS11BackendOptions")
            .field("module_path", &self.module_path)
            .field("token_label", &self.token_label)
            .field("user_pin", &"<redacted>")
            .field("key_specs", &self.key_specs.len())
            .field("lib_loader", &self.lib_loader.is_some())
            .field("api", &self.api.is_some())
            .finish()
    }
}

struct SessionGuard {
    session: Arc<dyn PKCS11Session>,
}

impl SessionGuard {
    fn new(session: Arc<dyn PKCS11Session>) -> Self {
        Self { session }
    }

    fn session(&self) -> &Arc<dyn PKCS11Session> {
        &self.session
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        let _ = catch_unwind(AssertUnwindSafe(|| self.session.close()));
    }
}

/// PKCS#11 token backend implementing [`SigningBackend`].
pub struct PKCS11TokenBackend {
    module_path: String,
    token_label: String,
    pin: Zeroizing<String>,
    specs: Vec<(KeyRef, PKCS11KeySpec)>,
    load_lib: PKCS11LibLoader,
    api: PKCS11API,
}

impl fmt::Debug for PKCS11TokenBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PKCS11TokenBackend(<PIN, session and private objects hidden>)")
    }
}

impl fmt::Display for PKCS11TokenBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PKCS11TokenBackend(<PIN, session and private objects hidden>)")
    }
}

fn token_unavailable() -> SignerAdapterError {
    SignerAdapterError::new("PKCS#11 token unavailable")
}

impl PKCS11TokenBackend {
    /// Validates options and binds the token backend.
    pub fn new(options: PKCS11BackendOptions) -> Result<Self, SignerAdapterError> {
        if options.module_path.is_empty() {
            return Err(SignerAdapterError::new(
                "PKCS#11 module path must be non-empty",
            ));
        }
        if options.token_label.is_empty() {
            return Err(SignerAdapterError::new(
                "PKCS#11 token label must be non-empty",
            ));
        }
        if options.user_pin.is_empty() {
            return Err(SignerAdapterError::new(
                "PKCS#11 user PIN must be non-empty",
            ));
        }
        if options.key_specs.is_empty() {
            return Err(SignerAdapterError::new(
                "PKCS#11 key specs must be a mapping",
            ));
        }
        let mut specs = Vec::with_capacity(options.key_specs.len());
        for entry in options.key_specs {
            let (Some(key_ref), Some(spec)) = (entry.key_ref, entry.spec) else {
                return Err(SignerAdapterError::new("invalid PKCS#11 key spec entry"));
            };
            specs.push((key_ref, spec));
        }
        let Some(load_lib) = options.lib_loader else {
            return Err(SignerAdapterError::new(
                "PKCS#11 native binding is not installed",
            ));
        };
        let Some(api) = options.api else {
            return Err(SignerAdapterError::new("PKCS#11 binding API is required"));
        };
        Ok(Self {
            module_path: options.module_path,
            token_label: options.token_label,
            pin: Zeroizing::new(options.user_pin),
            specs,
            load_lib,
            api,
        })
    }

    fn spec(&self, key_ref: &KeyRef, role: &str) -> Result<&PKCS11KeySpec, SignerAdapterError> {
        for (reference, spec) in &self.specs {
            if reference.key_id() == key_ref.key_id() && reference.version() == key_ref.version() {
                if spec.role != role {
                    return Err(SignerAdapterError::new(
                        "PKCS#11 key reference is not provisioned",
                    ));
                }
                return Ok(spec);
            }
        }
        Err(SignerAdapterError::new(
            "PKCS#11 key reference is not provisioned",
        ))
    }

    fn open(&self) -> Result<SessionGuard, SignerAdapterError> {
        match catch_unwind(AssertUnwindSafe(|| self.open_inner())) {
            Ok(Ok(session)) => Ok(SessionGuard::new(session)),
            Ok(Err(error)) => Err(error),
            Err(_) => Err(token_unavailable()),
        }
    }

    fn open_inner(&self) -> Result<Arc<dyn PKCS11Session>, SignerAdapterError> {
        let Some(lib) = (self.load_lib)(&self.module_path) else {
            return Err(token_unavailable());
        };
        let tokens = lib.get_tokens(&self.token_label);
        let Some(token) = tokens.into_iter().next() else {
            return Err(token_unavailable());
        };
        let Some(session) = token.open(self.pin.as_str(), false) else {
            return Err(token_unavailable());
        };
        Ok(session)
    }

    fn supported_mechanisms(&self) -> Result<Vec<PKCS11Mechanism>, SignerAdapterError> {
        let guard = self.open()?;
        let result = catch_unwind(AssertUnwindSafe(
            || -> Result<Vec<PKCS11Mechanism>, SignerAdapterError> {
                let Some(token) = guard.session().token() else {
                    return Err(token_unavailable());
                };
                let Some(slot) = token.slot() else {
                    return Err(token_unavailable());
                };
                Ok(slot.get_mechanisms())
            },
        ));
        match result {
            Ok(outcome) => outcome,
            Err(_) => Err(token_unavailable()),
        }
    }

    fn find_object(
        &self,
        session: &Arc<dyn PKCS11Session>,
        spec: &PKCS11KeySpec,
        object_class: &str,
    ) -> Result<Arc<dyn PKCS11Object>, SignerAdapterError> {
        let result = catch_unwind(AssertUnwindSafe(
            || -> Result<Arc<dyn PKCS11Object>, SignerAdapterError> {
                let class = if object_class == "PUBLIC_KEY" {
                    &self.api.public_key_class
                } else {
                    &self.api.private_key_class
                };
                let mut attributes = PKCS11Attributes::new();
                attributes.insert(
                    self.api.attribute_class.clone(),
                    PKCS11Value::Str(class.clone()),
                );
                attributes.insert(
                    self.api.attribute_label.clone(),
                    PKCS11Value::Str(spec.label.clone()),
                );
                attributes.insert(
                    self.api.attribute_id.clone(),
                    PKCS11Value::Bytes(spec.object_id.clone()),
                );
                let objects = session.get_objects(&attributes);
                objects
                    .into_iter()
                    .next()
                    .ok_or_else(|| SignerAdapterError::new("PKCS#11 key object unavailable"))
            },
        ));
        match result {
            Ok(outcome) => outcome,
            Err(_) => Err(SignerAdapterError::new("PKCS#11 key object unavailable")),
        }
    }

    fn objects_available(&self, spec: &PKCS11KeySpec) -> bool {
        let Ok(guard) = self.open() else {
            return false;
        };
        if self
            .find_object(guard.session(), spec, "PUBLIC_KEY")
            .is_err()
        {
            return false;
        }
        if self
            .find_object(guard.session(), spec, "PRIVATE_KEY")
            .is_err()
        {
            return false;
        }
        true
    }

    fn public_for(&self, key_ref: &KeyRef, role: &str) -> Result<Vec<u8>, SignerAdapterError> {
        let spec = self.spec(key_ref, role)?;
        let guard = self.open()?;
        let result = catch_unwind(AssertUnwindSafe(
            || -> Result<Vec<u8>, SignerAdapterError> {
                let object = self.find_object(guard.session(), spec, "PUBLIC_KEY")?;
                let point = object.get_attribute(&self.api.attribute_ec_point);
                let Some(raw) = point.as_bytes() else {
                    return Err(SignerAdapterError::new("PKCS#11 public key is malformed"));
                };
                // PKCS#11 returns the Ed25519 point wrapped in a DER OCTET STRING.
                if raw.len() == 34 && raw[0] == 0x04 && raw[1] == 0x20 {
                    return Ok(raw[2..].to_vec());
                }
                if raw.len() == 32 {
                    return Ok(raw.to_vec());
                }
                Err(SignerAdapterError::new(
                    "PKCS#11 public key has wrong length",
                ))
            },
        ));
        match result {
            Ok(outcome) => outcome,
            Err(_) => Err(SignerAdapterError::new("PKCS#11 public key unavailable")),
        }
    }

    fn build_mechanism(api: &PKCS11API, value: i64) -> Result<PKCS11Mechanism, SignerAdapterError> {
        let Some(constructor) = &api.mechanism else {
            return Err(SignerAdapterError::new("pkcs11 mechanism unavailable"));
        };
        match catch_unwind(AssertUnwindSafe(|| constructor(value))) {
            Ok(mechanism) => Ok(mechanism),
            Err(_) => Err(SignerAdapterError::new("pkcs11 mechanism call failed")),
        }
    }
}

impl SigningBackend for PKCS11TokenBackend {
    fn capability(&self, key_ref: &KeyRef, role: &str) -> Result<bool, SignerAdapterError> {
        let Ok(spec) = self.spec(key_ref, role) else {
            return Ok(false);
        };
        if spec.mechanism.is_none() {
            return Ok(false);
        }
        let Ok(supported) = self.supported_mechanisms() else {
            return Ok(false);
        };
        let want = if role == "classical" {
            "EDDSA"
        } else {
            "ML_DSA"
        };
        if !supported
            .iter()
            .any(|mechanism| mechanism.mechanism_name() == want)
        {
            return Ok(false);
        }
        if !self.objects_available(spec) {
            return Ok(false);
        }
        Ok(true)
    }

    fn health(&self) -> Result<bool, SignerAdapterError> {
        match self.open() {
            Ok(guard) => {
                drop(guard);
                Ok(true)
            }
            Err(_) => Ok(false),
        }
    }

    fn public_bytes(&self, key_ref: &KeyRef) -> Result<Vec<u8>, SignerAdapterError> {
        for role in ["classical", "pqc"] {
            if let Ok(raw) = self.public_for(key_ref, role) {
                return Ok(raw);
            }
        }
        Err(SignerAdapterError::new("PKCS#11 public key unavailable"))
    }

    fn sign(&self, key_ref: &KeyRef, message: &[u8]) -> Result<Vec<u8>, SignerAdapterError> {
        if message.is_empty() {
            return Err(SignerAdapterError::new(
                "PKCS#11 signing message must be non-empty",
            ));
        }
        let mut selected: Option<&PKCS11KeySpec> = None;
        for role in ["classical", "pqc"] {
            if let Ok(spec) = self.spec(key_ref, role) {
                selected = Some(spec);
                break;
            }
        }
        let Some(spec) = selected else {
            return Err(SignerAdapterError::new(
                "PKCS#11 key reference is not provisioned",
            ));
        };
        let Some(mechanism_value) = spec.mechanism else {
            return Err(SignerAdapterError::new(
                "PKCS#11 key reference is not provisioned",
            ));
        };
        let mechanism = match Self::build_mechanism(&self.api, mechanism_value) {
            Ok(mechanism) => mechanism,
            Err(_) => {
                return Err(SignerAdapterError::new("PKCS#11 signing failed"));
            }
        };
        let guard = self.open()?;
        let result = catch_unwind(AssertUnwindSafe(
            || -> Result<Vec<u8>, SignerAdapterError> {
                let object = self.find_object(guard.session(), spec, "PRIVATE_KEY")?;
                let signature = object.sign(message, &mechanism);
                match signature {
                    PKCS11Value::Bytes(raw) if !raw.is_empty() => Ok(raw),
                    _ => Err(SignerAdapterError::new("PKCS#11 returned no signature")),
                }
            },
        ));
        match result {
            Ok(outcome) => outcome,
            Err(_) => Err(SignerAdapterError::new("PKCS#11 signing failed")),
        }
    }
}
