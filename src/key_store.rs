// SPDX-License-Identifier: Apache-2.0
//! Owner-only hybrid key seed store ported from `key_store.go`, `fs_unix.go`,
//! `fs_windows.go` and the Python/TypeScript references.
//!
//! Key files are refused inside the project tree (comparing real paths with
//! symlinks and existing ancestors resolved), refused when the target is a
//! symlink, created exclusively with mode `0600` on POSIX, and loaded only as
//! regular single-link owner-only files read with `O_NOFOLLOW | O_NONBLOCK`.

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};
use std::sync::{OnceLock, RwLock};

use thiserror::Error;

use crate::core::bytes::{bytes_to_hex, hex_to_bytes};
use crate::core::canon::{loads, Value};
use crate::production_common::HybridKeyPair;
use crate::write_all::{write_all_sync, WriteAllError};

/// Key file schema identifier.
pub const KEY_STORE_SCHEMA: &str = "bubble-production-key-v1";
/// Redacted representation of a hybrid key pair.
pub const KEY_REPR: &str = "<hybrid key pair: private material hidden>";

const ERR_OUTSIDE_PROJECT: &str = "key file must be outside the project tree and not a symlink";
const ERR_OVERWRITE: &str = "refusing to overwrite existing key file";
const ERR_CREATE: &str = "cannot create owner-only key file";
const ERR_WRITE: &str = "cannot write key file";
const ERR_SHORT_WRITE: &str = "short key file write";
const ERR_MISSING: &str = "key file is missing or unsafe";
const ERR_MALFORMED: &str = "key file is unreadable or malformed";
const ERR_REGULAR: &str = "key file must be a regular single-link file";
const ERR_OWNER_ONLY: &str = "key file must be owner-only (0600)";
const ERR_TOO_LARGE: &str = "key file is too large";
const ERR_FIELDS: &str = "key file has unexpected fields";
const ERR_SCHEMA: &str = "key file schema is not supported";
const ERR_SEED_HEX: &str = "key seeds must be hex";
const ERR_SEED_LEN: &str = "key seeds must be 32 bytes each";
const MAX_KEY_FILE_BYTES: usize = 65536;

static PROJECT_ROOT: OnceLock<RwLock<PathBuf>> = OnceLock::new();

/// Key-store refusal.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{message}")]
pub struct KeyStoreError {
    /// Human-readable refusal message.
    pub message: String,
}

impl KeyStoreError {
    /// Constructs a key-store refusal.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

fn project_root_lock() -> &'static RwLock<PathBuf> {
    PROJECT_ROOT.get_or_init(|| RwLock::new(real_resolve(Path::new(env!("CARGO_MANIFEST_DIR")))))
}

/// Returns the repository root used for the project-tree guard.
///
/// Defaults to the crate directory with symlinks in the source path resolved;
/// [`set_project_root`] overrides it (used by tests and embedders that move
/// the tree through a symlink).
#[must_use]
pub fn project_root() -> PathBuf {
    project_root_lock()
        .read()
        .unwrap_or_else(|poison| poison.into_inner())
        .clone()
}

/// Sets the repository root used for the project-tree guard.
///
/// The stored value is resolved through [`real_resolve`] at every containment
/// check, so a symlinked root still resolves to the real project tree.
pub fn set_project_root(root: impl AsRef<Path>) {
    let mut guard = project_root_lock()
        .write()
        .unwrap_or_else(|poison| poison.into_inner());
    *guard = root.as_ref().to_path_buf();
}

#[cfg(windows)]
fn strip_verbatim(path: PathBuf) -> PathBuf {
    let text = path.to_string_lossy();
    if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{rest}"));
    }
    if let Some(rest) = text.strip_prefix(r"\\?\") {
        return PathBuf::from(rest);
    }
    path
}

#[cfg(not(windows))]
fn strip_verbatim(path: PathBuf) -> PathBuf {
    path
}

fn lexical_clean(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() && !out.has_root() {
                    out.push(Component::ParentDir.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn absolute_path(path: &Path) -> PathBuf {
    if path.is_absolute() {
        return lexical_clean(path);
    }
    match std::env::current_dir() {
        Ok(cwd) => lexical_clean(&cwd.join(path)),
        Err(_) => lexical_clean(path),
    }
}

/// Resolves every existing path component through symlinks while keeping
/// non-existent tail components verbatim, mirroring Python `Path.resolve()`.
#[must_use]
pub fn real_resolve(target: impl AsRef<Path>) -> PathBuf {
    let target = target.as_ref();
    let mut current = absolute_path(target);
    let mut tail: Vec<OsString> = Vec::new();
    loop {
        if let Ok(real) = fs::canonicalize(&current) {
            let mut out = strip_verbatim(real);
            for name in tail.iter().rev() {
                out.push(name);
            }
            return out;
        }
        let Some(parent) = current.parent() else {
            return absolute_path(target);
        };
        if parent == current {
            return absolute_path(target);
        }
        let Some(name) = current.file_name() else {
            return absolute_path(target);
        };
        tail.push(name.to_os_string());
        current = parent.to_path_buf();
    }
}

/// Reports whether `target` resolves inside the project tree or the current
/// working directory.
#[must_use]
pub fn is_inside_project(target: impl AsRef<Path>) -> bool {
    let resolved = real_resolve(target);
    let root = real_resolve(project_root());
    let cwd = match std::env::current_dir() {
        Ok(cwd) => real_resolve(cwd),
        Err(_) => project_root(),
    };
    resolved.starts_with(&root) || resolved.starts_with(&cwd)
}

fn is_symlink(target: &Path) -> bool {
    fs::symlink_metadata(target)
        .map(|metadata| metadata.file_type().is_symlink())
        .unwrap_or(false)
}

fn exists(target: &Path) -> bool {
    fs::symlink_metadata(target).is_ok()
}

#[cfg(unix)]
fn open_read_only(path: &Path) -> std::io::Result<File> {
    use rustix::fs::OFlags;
    let flags = (OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32;
    OpenOptions::new().read(true).custom_flags(flags).open(path)
}

#[cfg(not(unix))]
fn open_read_only(path: &Path) -> std::io::Result<File> {
    OpenOptions::new().read(true).open(path)
}

#[cfg(unix)]
fn single_link(metadata: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    metadata.nlink() == 1
}

#[cfg(not(unix))]
fn single_link(_metadata: &fs::Metadata) -> bool {
    true
}

#[cfg(unix)]
fn owner_only(metadata: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    metadata.mode() & 0o077 == 0
}

#[cfg(not(unix))]
fn owner_only(_metadata: &fs::Metadata) -> bool {
    true
}

/// Returns the redacted key pair representation.
#[must_use]
pub fn key_repr(_keypair: &HybridKeyPair) -> &'static str {
    KEY_REPR
}

/// Writes an owner-only key file outside the project tree.
///
/// The key file is created with `O_CREAT | O_EXCL` and POSIX mode `0600`;
/// existing files, symlinks, project-tree paths and creation failures are
/// refused without writing.
pub fn save_hybrid_keypair(
    keypair: &HybridKeyPair,
    file_path: impl AsRef<Path>,
) -> Result<(), KeyStoreError> {
    let target = absolute_path(file_path.as_ref());
    if is_symlink(&target) || is_inside_project(&target) {
        return Err(KeyStoreError::new(ERR_OUTSIDE_PROJECT));
    }
    if exists(&target) {
        return Err(KeyStoreError::new(ERR_OVERWRITE));
    }
    let payload = format!(
        "{{\"classical_seed\":\"{}\",\"pqc_seed\":\"{}\",\"schema\":\"{}\"}}\n",
        bytes_to_hex(&keypair.classical_key().private_bytes_raw()),
        bytes_to_hex(&keypair.pqc_key().private_bytes_raw()),
        KEY_STORE_SCHEMA
    );
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        options.mode(0o600);
    }
    let mut file = options
        .open(&target)
        .map_err(|_| KeyStoreError::new(ERR_CREATE))?;
    let result = (|| -> Result<(), KeyStoreError> {
        write_all_sync(&mut file, payload.as_bytes()).map_err(|error| match error {
            WriteAllError::ShortWrite => KeyStoreError::new(ERR_SHORT_WRITE),
            WriteAllError::Io(_) => KeyStoreError::new(ERR_WRITE),
        })?;
        file.sync_all().map_err(|_| KeyStoreError::new(ERR_WRITE))?;
        Ok(())
    })();
    drop(file);
    result
}

/// Reads and validates an owner-only key file.
pub fn load_hybrid_keypair(file_path: impl AsRef<Path>) -> Result<HybridKeyPair, KeyStoreError> {
    let target = absolute_path(file_path.as_ref());
    if is_symlink(&target) || is_inside_project(&target) {
        return Err(KeyStoreError::new(ERR_OUTSIDE_PROJECT));
    }
    let mut file = open_read_only(&target).map_err(|_| KeyStoreError::new(ERR_MISSING))?;
    let metadata = file
        .metadata()
        .map_err(|_| KeyStoreError::new(ERR_MALFORMED))?;
    if !metadata.file_type().is_file() || !single_link(&metadata) {
        return Err(KeyStoreError::new(ERR_REGULAR));
    }
    if !owner_only(&metadata) {
        return Err(KeyStoreError::new(ERR_OWNER_ONLY));
    }
    let mut raw: Vec<u8> = Vec::new();
    let mut buffer = [0u8; 65536];
    loop {
        match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => {
                if raw.len() + count > MAX_KEY_FILE_BYTES {
                    return Err(KeyStoreError::new(ERR_TOO_LARGE));
                }
                raw.extend_from_slice(&buffer[..count]);
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(KeyStoreError::new(ERR_MALFORMED)),
        }
    }
    drop(file);
    let text = String::from_utf8(raw).map_err(|_| KeyStoreError::new(ERR_MALFORMED))?;
    let record = match loads(&text) {
        Ok(object) => object,
        Err(error) => {
            if error.message == "top level JSON value must be an object" {
                return Err(KeyStoreError::new(ERR_FIELDS));
            }
            return Err(KeyStoreError::new(ERR_MALFORMED));
        }
    };
    if record.len() != 3
        || !record.contains_key("schema")
        || !record.contains_key("classical_seed")
        || !record.contains_key("pqc_seed")
    {
        return Err(KeyStoreError::new(ERR_FIELDS));
    }
    let schema_ok =
        matches!(record.get("schema"), Some(Value::Str(schema)) if schema == KEY_STORE_SCHEMA);
    if !schema_ok {
        return Err(KeyStoreError::new(ERR_SCHEMA));
    }
    let (Some(Value::Str(classical_text)), Some(Value::Str(pqc_text))) =
        (record.get("classical_seed"), record.get("pqc_seed"))
    else {
        return Err(KeyStoreError::new(ERR_SEED_HEX));
    };
    let classical = hex_to_bytes(classical_text).map_err(|_| KeyStoreError::new(ERR_SEED_HEX))?;
    let pqc = hex_to_bytes(pqc_text).map_err(|_| KeyStoreError::new(ERR_SEED_HEX))?;
    if classical.len() != 32 || pqc.len() != 32 {
        return Err(KeyStoreError::new(ERR_SEED_LEN));
    }
    HybridKeyPair::from_private_seeds(&classical, &pqc)
        .map_err(|error| KeyStoreError::new(error.message()))
}
