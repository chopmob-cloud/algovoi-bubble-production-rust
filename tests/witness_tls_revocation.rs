// SPDX-License-Identifier: Apache-2.0
//! Witness TLS revocation tests ported from `witness_tls_revocation_test.go`
//! plus negative CRL cases requested by the witness transport contract.

mod common;
mod support;

use std::fs;
use std::sync::Arc;
use std::time::{Duration, Instant};

use algovoi_bubble_production::core::canon::Value;
use algovoi_bubble_production::production_common::HybridPublicKey;
use algovoi_bubble_production::tls_revocation::WitnessRevocationChecker;
use algovoi_bubble_production::witness::Witness;
use algovoi_bubble_production::witness_client::{WitnessClient, WitnessClientOptions};
use algovoi_bubble_production::witness_service::{WitnessTlsServer, WitnessTlsServerOptions};

use support::{
    allow_all, fixture_bytes, fixture_path, grants, new_witness, tls_policy, witness_keypair,
    witness_options, Keys, StalledServer, D1,
};

fn server_with(
    dir: &std::path::Path,
    keys: &Keys,
    mutate: impl FnOnce(&mut WitnessTlsServerOptions),
) -> (WitnessTlsServer, u16, HybridPublicKey) {
    let keypair = witness_keypair();
    let witness =
        Witness::new(&keypair, dir.join("witness.json"), witness_options()).expect("witness");
    let public = witness.public().clone();
    let mut options = WitnessTlsServerOptions {
        cert_file: fixture_path("server.pem"),
        key_file: keys.path("server.key"),
        client_ca_file: fixture_path("ca.pem"),
        allowed_callers: vec!["app-a".to_owned()],
        stream_grants: Some(grants()),
        max_request_bytes: None,
        request_timeout: Some(5.0),
        max_connections: Some(16),
        revocation: Some(allow_all()),
    };
    mutate(&mut options);
    let server = WitnessTlsServer::new(Arc::new(witness), "127.0.0.1", 0, options).expect("server");
    server.start().expect("start");
    let port = u16::try_from(server.port().expect("port")).expect("port");
    (server, port, public)
}

fn client_options(keys: &Keys, public: &HybridPublicKey) -> WitnessClientOptions {
    WitnessClientOptions {
        server_name: None,
        ca_file: fixture_path("ca.pem"),
        cert_file: fixture_path("client.pem"),
        key_file: keys.path("client.key"),
        anchor_public: public.clone(),
        caller_id: "app-a".to_owned(),
        timeout: None,
        revocation: Some(allow_all()),
    }
}

fn client_with(
    port: u16,
    keys: &Keys,
    public: &HybridPublicKey,
    mutate: impl FnOnce(&mut WitnessClientOptions),
) -> WitnessClient {
    let mut options = client_options(keys, public);
    mutate(&mut options);
    WitnessClient::new("127.0.0.1", i64::from(port), options).expect("client")
}

#[test]
fn witness_tls_revocation_default_policy_wiring() {
    let dir = common::temp_dir();
    let ca_path = dir.join("ca.pem");
    fs::write(&ca_path, fixture_bytes("ca.pem")).expect("write ca");
    fs::write(dir.join("ca.pem.crl"), fixture_bytes("crl-good.pem")).expect("write crl");
    let keys = Keys::new();
    let (server, port, public) = server_with(dir.path(), &keys, |options| {
        options.client_ca_file = ca_path.clone();
        options.revocation = None;
    });
    let client = client_with(port, &keys, &public, |options| {
        options.ca_file = ca_path.clone();
        options.revocation = None;
    });
    let receipt = client
        .anchor("broker-audit", 1, D1)
        .expect("anchor with default revocation policy");
    assert_eq!(receipt.get("sequence").and_then(Value::as_i64), Some(1));
    server.stop().expect("stop");
}

#[test]
fn witness_tls_revocation_refuses_revoked_server_and_client() {
    let dir = common::temp_dir();
    let keys = Keys::new();
    let (running, port, public) = server_with(dir.path(), &keys, |_| {});
    let revoked_server = tls_policy("crl-revoked.pem", |_| {});
    let client = client_with(port, &keys, &public, |options| {
        options.revocation = Some(revoked_server.clone());
    });
    let error = client
        .anchor("broker-audit", 1, D1)
        .expect_err("revoked server certificate");
    assert!(error.message().contains("witness TLS transport failed"));
    running.stop().expect("stop");

    let second_dir = common::temp_dir();
    let revoked_client = tls_policy("crl-revoked-client.pem", |_| {});
    let (second, second_port, second_public) = server_with(second_dir.path(), &keys, |options| {
        options.revocation = Some(revoked_client.clone());
    });
    let live_client = client_with(second_port, &keys, &second_public, |_| {});
    let error = live_client
        .anchor("broker-audit", 1, D1)
        .expect_err("revoked client certificate");
    assert!(error.message().contains("witness TLS transport failed"));
    second.stop().expect("stop");
    let store = new_witness(second_dir.path());
    assert!(store.head("broker-audit").expect("head absent").is_none());
}

#[test]
fn witness_tls_revocation_deadlines_bound_slow_ocsp() {
    let stall = StalledServer::start();
    let hang_policy = tls_policy("crl-good.pem", |init| {
        init.ocsp_url = Some(stall.url());
        init.ocsp_timeout = Some(5.0);
    });
    let keys = Keys::new();
    let dir = common::temp_dir();
    let (running, port, public) = server_with(dir.path(), &keys, |_| {});
    let slow_client = client_with(port, &keys, &public, |options| {
        options.timeout = Some(0.8);
        options.revocation = Some(hang_policy.clone());
    });
    let started = Instant::now();
    let error = slow_client
        .anchor("broker-audit", 1, D1)
        .expect_err("slow OCSP refusal");
    assert!(error.message().contains("witness TLS transport failed"));
    assert!(started.elapsed() < Duration::from_secs(2));
    running.stop().expect("stop");

    let server_dir = common::temp_dir();
    let (slow_server, server_port, server_public) =
        server_with(server_dir.path(), &keys, |options| {
            options.request_timeout = Some(0.8);
            options.revocation = Some(hang_policy.clone());
        });
    let client = client_with(server_port, &keys, &server_public, |_| {});
    let started = Instant::now();
    let error = client
        .anchor("broker-audit", 1, D1)
        .expect_err("slow server OCSP refusal");
    assert!(error.message().contains("witness TLS transport failed"));
    assert!(started.elapsed() < Duration::from_secs(2));
    slow_server.stop().expect("stop");
    let store = new_witness(server_dir.path());
    assert!(store.head("broker-audit").expect("head absent").is_none());
}

#[test]
fn witness_tls_revocation_missing_crl_fails_construction() {
    let dir = common::temp_dir();
    let ca_path = dir.join("ca.pem");
    fs::write(&ca_path, fixture_bytes("ca.pem")).expect("write ca");
    let keys = Keys::new();
    let public = witness_keypair().public().clone();
    let mut options = client_options(&keys, &public);
    options.ca_file = ca_path.clone();
    options.revocation = None;
    let error =
        WitnessClient::new("127.0.0.1", 443, options).expect_err("missing CRL client error");
    assert!(error
        .message()
        .contains("witness TLS client revocation configuration failed"));
    let witness = Arc::new(new_witness(dir.path()));
    let server_options = WitnessTlsServerOptions {
        cert_file: fixture_path("server.pem"),
        key_file: keys.path("server.key"),
        client_ca_file: ca_path.clone(),
        allowed_callers: vec!["app-a".to_owned()],
        stream_grants: Some(grants()),
        max_request_bytes: None,
        request_timeout: None,
        max_connections: None,
        revocation: None,
    };
    let error = WitnessTlsServer::new(witness, "127.0.0.1", 0, server_options)
        .expect_err("missing CRL server error");
    assert!(error
        .message()
        .contains("witness TLS server revocation configuration failed"));
}

#[test]
fn witness_tls_revocation_refuses_stale_future_wrong_issuer_and_bad_signature_crl() {
    let keys = Keys::new();
    for crl in [
        "crl-stale.pem",
        "crl-future.pem",
        "crl-wrong-issuer.pem",
        "crl-bad-sig.pem",
    ] {
        let dir = common::temp_dir();
        let (running, port, public) = server_with(dir.path(), &keys, |_| {});
        let policy: Arc<dyn WitnessRevocationChecker> = tls_policy(crl, |_| {});
        let client = client_with(port, &keys, &public, |options| {
            options.revocation = Some(policy.clone());
        });
        let error = client
            .anchor("broker-audit", 1, D1)
            .expect_err("bad CRL refusal");
        assert!(
            error.message().contains("witness TLS transport failed"),
            "{crl}: {:?}",
            error.message()
        );
        running.stop().expect("stop");
        let store = new_witness(dir.path());
        assert!(store.head("broker-audit").expect("head absent").is_none());
    }

    let dir = common::temp_dir();
    let stale = tls_policy("crl-stale.pem", |_| {});
    let (running, port, public) = server_with(dir.path(), &keys, |options| {
        options.revocation = Some(stale.clone());
    });
    let client = client_with(port, &keys, &public, |_| {});
    let error = client
        .anchor("broker-audit", 1, D1)
        .expect_err("stale server CRL refusal");
    assert!(error.message().contains("witness TLS transport failed"));
    running.stop().expect("stop");
    let store = new_witness(dir.path());
    assert!(store.head("broker-audit").expect("head absent").is_none());
}
