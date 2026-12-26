// SPDX-License-Identifier: Apache-2.0
mod common;

use std::fs;

use algovoi_bubble_production::core::bytes::bytes_to_hex;
use algovoi_bubble_production::tls_der::{
    assert_cert_key_match, children, content_of, decode_bit_string, decode_integer, decode_oid,
    encode_bit_string, encode_integer, encode_octet_string, encode_oid, encode_sequence,
    encode_tlv, load_certificates_pem, load_private_key_pem, load_root_store_pem,
    parse_certificate, parse_time, pem_to_der, raw_node, read_node, EcCurve, TlsPublicKey,
    MAX_TLS_CERT_BYTES, MAX_TLS_CLOCK_SKEW_SECONDS, MAX_TLS_CRL_BYTES, MAX_TLS_OCSP_RESPONSE_BYTES,
};
use num_bigint::BigInt;

fn fixture_bytes(name: &str) -> Vec<u8> {
    fs::read(common::fixture_dir("tls").join(name)).expect("read tls fixture")
}

fn expect_der_error(
    result: Result<impl std::fmt::Debug, algovoi_bubble_production::tls_der::DerError>,
    want: &str,
) {
    let error = result.expect_err("expected DER error");
    assert_eq!(error.message(), want);
}

#[test]
fn bounds_match_reference_constants() {
    assert_eq!(MAX_TLS_CERT_BYTES, 1_048_576);
    assert_eq!(MAX_TLS_CRL_BYTES, 4_194_304);
    assert_eq!(MAX_TLS_OCSP_RESPONSE_BYTES, 65_536);
    assert_eq!(MAX_TLS_CLOCK_SKEW_SECONDS, 60.0);
}

#[test]
fn encode_decode_round_trip() {
    let zero = encode_integer(&BigInt::from(0)).expect("encode 0");
    assert_eq!(bytes_to_hex(&zero), "020100");
    let high = encode_integer(&BigInt::from(128)).expect("encode 128");
    assert_eq!(bytes_to_hex(&high), "02020080");
    let negative = encode_integer(&BigInt::from(-1)).expect_err("negative refused");
    assert_eq!(negative.message(), "negative DER integer unsupported");

    let oid = encode_oid("1.2.840.113549.1.1.11").expect("encode oid");
    assert_eq!(bytes_to_hex(&oid), "06092a864886f70d01010b");
    expect_der_error(encode_oid("1"), "bad OID");
    expect_der_error(encode_oid("1.x.2"), "bad OID");

    let encoded = encode_sequence(&[
        zero.clone(),
        high.clone(),
        oid,
        encode_octet_string(b"abc"),
        encode_bit_string(&[1, 2, 3], 0),
    ]);
    let root = read_node(&encoded, 0, encoded.len()).expect("read root");
    assert_eq!(root.tag, 0x30);
    assert_eq!(root.end, encoded.len());
    let nodes = children(&encoded, root).expect("children");
    assert_eq!(nodes.len(), 5);
    assert_eq!(
        decode_integer(&encoded, nodes[0]).expect("decode 0"),
        BigInt::from(0)
    );
    assert_eq!(
        decode_integer(&encoded, nodes[1]).expect("decode 128"),
        BigInt::from(128)
    );
    assert_eq!(
        decode_oid(&encoded, nodes[2]).expect("decode oid"),
        "1.2.840.113549.1.1.11"
    );
    assert_eq!(content_of(&encoded, nodes[3]), b"abc");
    assert_eq!(
        decode_bit_string(&encoded, nodes[4]).expect("bits"),
        vec![1, 2, 3]
    );
    assert_eq!(raw_node(&encoded, nodes[0]), zero);
    let long_tlv = encode_tlv(0x04, &[0xaa; 128]);
    assert_eq!(bytes_to_hex(&long_tlv[..3]), "048180");
}

#[test]
fn refuses_malformed_der() {
    expect_der_error(read_node(&[0x30], 0, 1), "truncated DER header");
    expect_der_error(
        read_node(&[0x1f, 0x01], 0, 2),
        "high-tag-number DER unsupported",
    );
    expect_der_error(read_node(&[0x30, 0x80], 0, 2), "indefinite DER length");
    expect_der_error(read_node(&[0x30, 0x85, 0x01], 0, 3), "DER length too large");
    expect_der_error(read_node(&[0x30, 0x82, 0x01], 0, 3), "truncated DER length");
    expect_der_error(
        read_node(&[0x30, 0x03, 0x01, 0x02], 0, 4),
        "DER value past end of buffer",
    );
    let primitive = read_node(&[0x02, 0x01, 0x00], 0, 3).expect("primitive");
    expect_der_error(
        children(&[0x02, 0x01, 0x00], primitive),
        "primitive DER node has no children",
    );
    let empty_int = [0x02, 0x00];
    let empty_node = read_node(&empty_int, 0, 2).expect("node");
    expect_der_error(decode_integer(&empty_int, empty_node), "bad DER integer");
    let negative = [0x02, 0x01, 0x80];
    let negative_node = read_node(&negative, 0, 3).expect("node");
    expect_der_error(
        decode_integer(&negative, negative_node),
        "negative DER integer",
    );
    let not_oid = [0x04, 0x01, 0x00];
    let not_oid_node = read_node(&not_oid, 0, 3).expect("node");
    expect_der_error(decode_oid(&not_oid, not_oid_node), "bad DER OID");
    let empty_bits = [0x03, 0x00];
    let empty_bits_node = read_node(&empty_bits, 0, 2).expect("node");
    expect_der_error(
        decode_bit_string(&empty_bits, empty_bits_node),
        "bad BIT STRING",
    );
    let bad_padding = [0x03, 0x02, 0x08, 0x00];
    let bad_padding_node = read_node(&bad_padding, 0, 4).expect("node");
    expect_der_error(
        decode_bit_string(&bad_padding, bad_padding_node),
        "bad BIT STRING padding",
    );
    let bad_seq = [0x30, 0x03, 0x05, 0x00, 0x05];
    let bad_root = read_node(&bad_seq, 0, bad_seq.len()).expect("root");
    assert!(children(&bad_seq, bad_root).is_err());
}

#[test]
fn parses_times_with_reference_cases() {
    let cases: &[(u8, &str, i64)] = &[
        (0x17, "231123123456Z", 1_700_742_896_000),
        (0x17, "991231235959Z", 946_684_799_000),
        (0x17, "500101000000Z", -631_152_000_000),
        (0x17, "491231000000Z", 2_524_521_600_000),
        (0x17, "2311231234Z", 1_700_742_840_000),
        (0x18, "20231123123456Z", 1_700_742_896_000),
        (0x18, "20231123123456.789Z", 1_700_742_896_789),
        (0x18, "20231123123456.7Z", 1_700_742_896_700),
        (0x18, "20231123123456+0200", 1_700_735_696_000),
        (0x18, "20231123123456-0130", 1_700_748_296_000),
        (0x18, "202311231234.5Z", 1_700_742_840_500),
    ];
    for (tag, text, want) in cases {
        let raw = encode_tlv(*tag, text.as_bytes());
        let node = read_node(&raw, 0, raw.len()).expect("time node");
        let got = parse_time(&raw, node).expect("parse time");
        assert_eq!(got.unix_millis(), *want, "time {text}");
    }
    let bad: &[(u8, &str, &str)] = &[
        (0x17, "20231123123456", "bad UTCTime"),
        (0x17, "231123123456", "bad UTCTime"),
        (0x18, "not-a-time", "bad GeneralizedTime"),
        (0x18, "20260231000000Z", "time out of range"),
        (0x18, "20231301000000Z", "time out of range"),
        (0x16, "20231123123456Z", "bad time tag"),
        (0x18, "20231123123456.Z", "bad GeneralizedTime"),
    ];
    for (tag, text, want) in bad {
        let raw = encode_tlv(*tag, text.as_bytes());
        let node = read_node(&raw, 0, raw.len()).expect("time node");
        let result = parse_time(&raw, node).map(|value| value.unix_millis());
        expect_der_error(result, want);
    }
}

#[test]
fn pem_and_certificate_fixtures_parse() {
    let ca_pem = fixture_bytes("ca.pem");
    let ca_der = fixture_bytes("ca.der");
    assert_eq!(pem_to_der(&ca_pem, "CERTIFICATE").expect("ca pem"), ca_der);
    assert!(pem_to_der(&ca_pem, "X509 CRL").is_none());
    assert!(pem_to_der(
        b"-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----",
        "CERTIFICATE"
    )
    .is_none());

    let server_der = fixture_bytes("server.der");
    let server = parse_certificate(&server_der).expect("server cert");
    assert_eq!(server.der, server_der);
    assert_ne!(server.issuer_der, server.subject_der);
    assert!(!server.spki_der.is_empty());
    assert!(server.spki_der.len() < server.der.len());
    assert!(!server.subject_der.is_empty());
    assert!(matches!(
        server.public_key,
        TlsPublicKey::Ec {
            curve: EcCurve::P256,
            ..
        }
    ));
    assert_eq!(
        algovoi_bubble_production::tls_der::parse_spki_public_key(&server.spki_der).expect("spki"),
        server.public_key
    );
    let client = parse_certificate(&fixture_bytes("client.der")).expect("client cert");
    assert_eq!(
        bytes_to_hex(&client.issuer_der),
        bytes_to_hex(&server.issuer_der)
    );
    assert_ne!(client.serial, server.serial);

    expect_der_error(
        parse_certificate(&[1, 2, 3]),
        "DER value past end of buffer",
    );
    expect_der_error(
        parse_certificate(&[0x05, 0x00]),
        "certificate is not a single SEQUENCE",
    );
    expect_der_error(parse_certificate(&[0x30, 0x00]), "certificate shape");
}

#[test]
fn certificate_loading_and_key_pairing() {
    let cert = fixture_bytes("client.pem");
    let key = fixture_bytes("client.key");
    let certs = load_certificates_pem(&cert).expect("cert chain");
    assert_eq!(certs.len(), 1);
    assert!(load_private_key_pem(&key).is_ok());
    assert!(load_root_store_pem(&fixture_bytes("ca.pem")).is_ok());
    assert!(load_certificates_pem(b"junk").is_err());
    assert!(load_private_key_pem(b"junk").is_err());
    assert!(load_root_store_pem(b"junk").is_err());

    assert_cert_key_match(&cert, &key).expect("matching pair");
    let wrong =
        assert_cert_key_match(&cert, &fixture_bytes("server.key")).expect_err("mismatched pair");
    assert_eq!(wrong.message(), "private key does not match certificate");
    let malformed = assert_cert_key_match(b"junk", &key).expect_err("malformed cert");
    assert_eq!(
        malformed.message(),
        "private key does not match certificate"
    );
}
