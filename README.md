# AlgoVoi Bubble production overlays (Rust port)

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![Rust 1.95.0](https://img.shields.io/badge/Rust-1.95.0-orange?logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![Bubble core v1.0.1](https://img.shields.io/badge/Bubble%20core-v1.0.1-238636)](https://github.com/chopmob-cloud/algovoi-bubble/releases/tag/v1.0.1)
[![Tag v0.1.2](https://img.shields.io/github/v/tag/chopmob-cloud/algovoi-bubble-production-rust?label=tag)](https://github.com/chopmob-cloud/algovoi-bubble-production-rust/releases/tag/v0.1.2)

Rust port of the `algovoi-bubble-production` 0.1.2 control overlay. It consumes
the pinned AlgoVoi Bubble v1.0.1 core without changing the ERA KDF, the seal
format, or the independent destruction path. Modules carry the same names as
the Python reference. The `core` module ports the ten v1.0.0 modules and the
v1.0.1 `era_destroy` module, and `era_vault` exports both the legacy
share-derived functions and the custodian-bound `TerminalEraVault`;
`run_era_flow` accepts an optional `terminal_custodian` for the custodian-bound
checks.

**Status:** 0.1.2. Source-only and not published to crates.io.

## Terminal era path

`TerminalEraVault` keeps per-era keys only inside an injected
`EraDestroyCustodian` (`destroy` is terminal only with a real non-exportable
custodian and no restorable key backup). The store directory holds a random
store id, the era numbers and pending/destroyed tombstones, never key
material. `ReferenceCustodian` is an in-process test double and must be
constructed with `allow_insecure_sandbox: true`.

## Binding

- Core source commit `da3bfef5aa67e67dfbf50ac3f0cd66c77f6cc530`
- Core tag point `c6ee5bac64cd466317650e0c80614005a11085db` (v1.0.1)
- Core wheel sha256 `c946526a2059ad481806e6a0a938bc60236a2c6ba74536f9b3dde627b6f24147`
- Core `src` digest `b20ffb376701d8adc9f1547c6830799993163932a6dc975dd81231679140c4fc`

## Build and test

Requires Rust 1.95.0.

```sh
cargo test --locked
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
```

On Windows, nine Unix-only tests are `#[ignore]` placeholders; on Linux the real
Unix tests run.

## Package layout

The library crate is `algovoi_bubble_production` from package
`algovoi-bubble-production` (`src/lib.rs`). The frozen Bubble core primitives
live in the `core` module (`algovoi_bubble_production::core`); the crate also
builds the `algovoi-ceremony-launcher` and `algovoi-ceremony-worker` binaries
from `src/bin/`.

```rust
use algovoi_bubble_production::core::canon::{dumps, loads, Value};
use algovoi_bubble_production::production_common::PRODUCTION_SUITE;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let object = loads(r#"{"b": 1, "a": "x"}"#)?;
    println!("{}", dumps(&Value::Object(object))?); // {"a": "x", "b": 1}
    assert_eq!(PRODUCTION_SUITE, "bubble-production-v1");
    Ok(())
}
```

Root modules: `amphibious_quorum`, `audit_log`, `broker_client`,
`broker_launcher`, `broker_service`, `ceremony`, `ceremony_launcher`,
`ceremony_worker`, `composite_signer`, `era_production_flow`, `era_vault`,
`germline_soma`, `helpers`, `key_store`, `metrics_http`, `pkcs11_backend`,
`production_common`, `production_metrics`, `production_profile`, `rotation`,
`signer_adapter`, `surfacing`, `tls_channel`, `tls_der`, `tls_revocation`,
`transport_tls`, `witness`, `witness_client`, `witness_launcher`,
`witness_service` and `write_all`. `broker_service` contains the
`#[cfg(unix)]` `unix_server` submodule.

`core` contains `bubble_life`, `bytes` helpers, `canon`, `chain_context`,
`epoch_store`, `era_custody`, `era_destroy`, `era_kdf`, `era_verify`,
`shamir_split` and `sign_binding`.

## Deviations from the Python reference

- **Rotation state MAC binds item records:** the Rust `RotationManager`
  authenticates `plan_id`, the sorted `expected_items` list and every item
  record keyed by its id (`habitat`, `new_blob`, `old_blob`). A rotation state
  written by Python 0.1.0, 0.1.1 or 0.1.2 (whose MAC covers only `plan_id` and
  `expected_items`) is refused as `rotation expected item set is
  unauthenticated` and cannot be resumed in Rust; there is no automatic
  migration. Python 0.1.0, 0.1.1 and 0.1.2 likewise refuse a state written by
  this port. `scripts/make_fixtures.py` writes the bound MAC into the rotation
  fixture it generates so the port's fixtures remain loadable. The reference
  broker launcher always passes `allowed_uids`, which the Unix-socket broker
  refuses on platforms without `SO_PEERCRED`, so that launcher cannot start by
  design there and fails closed.
- **Numbers in canonical JSON:** Rust distinguishes integers from floats:
  `Value::Int`/`Value::BigInt` and `Value::Float(PyFloat)`. Integer payload
  values serialise as Python integers; `Float` and `PyFloat` serialise through
  Python float `repr` rules. `core::canon::loads` returns integer tokens as
  `Int` (or `BigInt`) and float tokens as `Float(PyFloat)`.
- **Concurrency and synchronous clients:** Rust servers and clients use
  `std::thread` and blocking sockets/rustls rather than JavaScript promises and
  Node helper-process shims. CLI entry points are ordinary Rust `main`
  functions in the `src/bin/` targets.
- **Memory locking:** the witness and broker launchers fail closed on POSIX
  with `memory locking failed; refusing to start` when `mlockall` is required;
  setting `BUBBLE_WITNESS_MEMLOCK=0` or `BUBBLE_BROKER_MEMLOCK=0` starts
  without memory locking. The Rust port does not invoke `mlockall` itself.
- **TLS and revocation:** rustls is pinned to TLS 1.3 with mTLS and
  session-ticket resumption disabled. OCSP/CRL DER handling uses the port's
  own DER codec and supports RSA PKCS#1 v1.5, ECDSA (P-256, P-384 and P-521)
  and Ed25519 signatures; unsupported key or signature types fail closed.
  OCSP failure never falls back to CRL. A Rust-specific limit is that the DER
  codec does not support P-224 ECDSA public keys (`parse_spki_public_key`
  returns `unsupported public key`).
- **Metrics HTTP:** each connection serves one request and the response always
  sends `Connection: close`; the header read deadline is absolute and responses
  are written under a socket timeout.
- **TLS configuration errors:** configuration failures are reported with the
  base broker error type; there is no distinct broker TLS configuration error
  class.
- **Witness liveness:** on Windows the witness lock liveness probe runs
  `tasklist` to test whether the recorded pid exists; on Unix it uses a process
  existence probe (`kill(pid, 0)` semantics).
- **Timeout bounds:** configured timeouts (client, request, OCSP and broker
  connection) are capped at 31536000 seconds; larger finite values are refused
  at configuration time instead of overflowing `std::time::Duration`.
- **Locks:** the witness uses an exclusive sidecar `<state>.lock.go`; the
  ceremony `<state>.lock` marker is held with an OS file lock (`std::fs::File`
  locking) plus an in-process per-path mutex. `with_store_lock` serialises
  threads and cooperating processes and is not reentrant; callers must not nest
  it on the same store root. Unix socket transport is available on Unix; on
  Linux `allowed_uids` is enforced with `SO_PEERCRED`, other non-Windows Unix
  platforms refuse non-empty `allowed_uids` fail-closed, and Windows refuses
  AF_UNIX.
- **Key files:** private key files must be owner-only on POSIX; tests copy key
  fixtures into a temporary directory with mode 0600 where needed.
- **PKCS#11:** the backend is defined over injected interfaces
  (`PKCS11LibLoader` and `PKCS11API`). A real PKCS#11 module is not bundled and
  the native loader fails closed with `PKCS#11 native binding is not installed`
  when no loader is supplied; no native binding is used and the crate remains
  `#![forbid(unsafe_code)]`.
- **Ceremony worker:** the default worker command is the current executable
  with the `--algovoi-ceremony-worker` marker. An embedding binary must call
  `run_ceremony_worker_cli(&args)` before normal startup, or supply an explicit
  `worker_command`.

## Related

<!-- related:begin -->
Part of the AlgoVoi **security** category: [browse the security category](https://github.com/chopmob-cloud?tab=repositories&q=topic%3Asecurity).

- [`algovoi-bubble`](https://github.com/chopmob-cloud/algovoi-bubble): the Bubble v1.0.1 protocol reference release
- [`algovoi-bubble-production`](https://github.com/chopmob-cloud/algovoi-bubble-production): the Python reference this port is bound to
- [`algovoi-bubble-production-ts`](https://github.com/chopmob-cloud/algovoi-bubble-production-ts): the completed TypeScript sibling port
- [`algovoi-bubble-production-go`](https://github.com/chopmob-cloud/algovoi-bubble-production-go): the completed Go sibling port
- [`algovoi-bubble-production-dotnet`](https://github.com/chopmob-cloud/algovoi-bubble-production-dotnet): the completed C#/.NET sibling port
- [`algovoi-agent-trust-bench`](https://github.com/chopmob-cloud/algovoi-agent-trust-bench): the open adversarial x402 security test suite
- [`algovoi-secure-hub`](https://github.com/chopmob-cloud/algovoi-secure-hub): the self-hosted security and trust hub
- [`algovoi-advisories`](https://github.com/chopmob-cloud/algovoi-advisories): Public security advisories for AlgoVoi software and services
- [`algovoi-fabric`](https://github.com/chopmob-cloud/algovoi-fabric): Security composition core for agentic commerce
- [`algovoi-keystone`](https://github.com/chopmob-cloud/algovoi-keystone): the Keystone L2 SDK
- [`algovoi-substrate`](https://github.com/chopmob-cloud/algovoi-substrate): the JCS (RFC 8785) canonicalisation substrate underneath

_Foundation: [`algovoi-keystone`](https://github.com/chopmob-cloud/algovoi-keystone) (Keystone L2 SDK), [`algovoi-substrate`](https://github.com/chopmob-cloud/algovoi-substrate) (JCS substrate)._
<!-- related:end -->

## License

Apache-2.0. See `LICENSE`.
