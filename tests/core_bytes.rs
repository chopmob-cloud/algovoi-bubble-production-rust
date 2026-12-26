// SPDX-License-Identifier: Apache-2.0
mod common;

use algovoi_bubble_production::core::bytes::{
    bytes_to_hex, concat_bytes, constant_time_equal, hex_to_bytes, must_hex_to_bytes, random_bytes,
    uint32_be, uint64_be, utf8, zeroize_bytes, BytesError,
};

#[test]
fn utf8_and_hex_helpers_match_reference() {
    assert_eq!(utf8("café"), vec![b'c', b'a', b'f', 0xc3, 0xa9]);
    assert_eq!(bytes_to_hex(&[0x00, 0x01, 0x0a, 0xff]), "00010aff");
    assert_eq!(bytes_to_hex(&[]), "");
    assert_eq!(
        hex_to_bytes("00010aff").unwrap(),
        vec![0x00, 0x01, 0x0a, 0xff]
    );
    assert_eq!(
        hex_to_bytes("00010AFF").unwrap(),
        vec![0x00, 0x01, 0x0a, 0xff]
    );
    assert_eq!(hex_to_bytes("").unwrap(), Vec::<u8>::new());

    let odd = hex_to_bytes("abc").unwrap_err();
    assert_eq!(odd, BytesError::OddHexLength);
    assert_eq!(odd.to_string(), "hex string must have even length");
    let bad = hex_to_bytes("zz").unwrap_err();
    assert_eq!(bad, BytesError::InvalidHex);
    assert_eq!(bad.to_string(), "invalid hex");
    for invalid in [" 0", "0 ", "0g", "g0", "0x"] {
        assert_eq!(hex_to_bytes(invalid).unwrap_err(), BytesError::InvalidHex);
    }

    assert_eq!(must_hex_to_bytes("0a0b"), vec![0x0a, 0x0b]);
}

#[test]
#[should_panic(expected = "invalid hex")]
fn must_hex_to_bytes_panics_on_invalid_hex() {
    let _ = must_hex_to_bytes("zz");
}

#[test]
fn concat_bytes_and_integers_match_reference() {
    let a = vec![1u8, 2];
    let b = vec![3u8];
    let out = concat_bytes(&[&a, &b, &[]]);
    assert_eq!(out, vec![1, 2, 3]);
    assert_eq!(a, vec![1, 2]);
    assert_eq!(b, vec![3]);
    assert_eq!(concat_bytes(&[]), Vec::<u8>::new());
    assert_eq!(uint32_be(0x01020304), [1, 2, 3, 4]);
    assert_eq!(uint32_be(u32::MAX), [0xff, 0xff, 0xff, 0xff]);
    assert_eq!(uint64_be(0x0102030405060708), [1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(uint64_be(u64::MAX), [0xff; 8]);
}

#[test]
fn random_bytes_returns_requested_length() {
    assert_eq!(random_bytes(0).unwrap(), Vec::<u8>::new());
    let a = random_bytes(32).unwrap();
    let b = random_bytes(32).unwrap();
    assert_eq!(a.len(), 32);
    assert_eq!(b.len(), 32);
    assert_ne!(a, b, "two 32-byte draws should not collide");
}

#[test]
fn constant_time_equal_matches_reference() {
    assert!(constant_time_equal(b"", b""));
    assert!(constant_time_equal(b"abc", b"abc"));
    assert!(!constant_time_equal(b"abc", b"abd"));
    assert!(!constant_time_equal(b"abc", b"ab"));
    assert!(!constant_time_equal(b"", b"a"));
}

#[test]
fn zeroize_wipes_buffer() {
    let mut secret = [0xabu8; 32];
    zeroize_bytes(&mut secret);
    assert_eq!(secret, [0u8; 32]);
}
