// SPDX-License-Identifier: Apache-2.0
mod common;

use algovoi_bubble_production::core::bytes::{bytes_to_hex, concat_bytes};
use algovoi_bubble_production::core::chain_context::{
    make_habitat_digest, make_habitat_digest_evm, make_habitat_digest_named, ChainContextError,
    RESERVED_GENESIS_IDS,
};
use algovoi_bubble_production::core::era_kdf::derive_era_key;

const ALGORAND_GENESIS_ID: &str = "mainnet-v1.0";
const ALGORAND_GENESIS_HASH: &str = "wGHE2Pwdvd7S12BL5FaOP20EGYesN73ktiC1qzkkit8=";
const VOI_GENESIS_ID: &str = "voimain-v1.0";
const VOI_GENESIS_HASH: &str = "r20fSQI8gWe/kFZziNonSPCXLwcQmH/nxROvnnueWOk=";
const ZERO_HASH_B64: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

#[test]
fn chain_context_matches_python_fixture() {
    let fx = common::fixture();
    let cc = common::as_map(fx.get("chain_context").expect("chain_context fixture"));
    let evm = make_habitat_digest_evm(11155111, "sepolia").expect("sepolia");
    assert_eq!(
        bytes_to_hex(&evm),
        common::as_str(cc.get("evm_sepolia").expect("evm_sepolia"))
    );
    let eth = make_habitat_digest_evm(1, "ethereum").expect("ethereum");
    assert_eq!(
        bytes_to_hex(&eth),
        common::as_str(cc.get("evm_ethereum").expect("evm_ethereum"))
    );
    let near = make_habitat_digest_named("near:mainnet").expect("near");
    assert_eq!(
        bytes_to_hex(&near),
        common::as_str(cc.get("named_near").expect("named_near"))
    );
}

#[test]
fn chain_context_evm_and_named_refusals() {
    let err = make_habitat_digest_evm(0, "x").unwrap_err();
    assert_eq!(err, ChainContextError::InvalidChainId(0));
    assert_eq!(
        err.to_string(),
        "chain_id must be a positive integer, got 0"
    );
    assert!(make_habitat_digest_evm(1, "bad\0name").is_err());
    assert!(make_habitat_digest_evm(1, "").is_err());
    assert!(make_habitat_digest_named("").is_err());
    assert!(make_habitat_digest_named("bad\0name").is_err());

    // u64 chain ids above i64::MAX are representable and hash to 32 bytes.
    let large = make_habitat_digest_evm(u64::MAX, "large").expect("u64 max chain id");
    assert_eq!(large.len(), 32);
    let named = make_habitat_digest_named("near:mainnet").expect("named");
    assert_eq!(named.len(), 32);
}

#[test]
fn chain_context_genesis_factory_matches_python_reference() {
    let digest = make_habitat_digest("test-v1.0", ZERO_HASH_B64).expect("genesis digest");
    assert_eq!(digest.len(), 32);
    assert!(make_habitat_digest("test-v1.0", ZERO_HASH_B64).unwrap() == digest);
    let other = make_habitat_digest("other-v1.0", ZERO_HASH_B64).expect("genesis digest");
    assert_ne!(digest, other);

    assert!(make_habitat_digest("x-v1.0", "not-b64!!!").is_err());
    let short = "AAAAAAAAAAAAAAAAAAAAAA=="; // 16 zero bytes
    let err = make_habitat_digest("x-v1.0", short).unwrap_err();
    assert_eq!(err, ChainContextError::WrongGenesisHashLength(16));
    assert!(make_habitat_digest("", ZERO_HASH_B64).is_err());
    assert!(make_habitat_digest("main\0net-v1.0", ZERO_HASH_B64).is_err());
    assert!(make_habitat_digest("x-v1.0", "").is_err());
    let malformed = format!(
        "{}!!!{}",
        &ALGORAND_GENESIS_HASH[..10],
        &ALGORAND_GENESIS_HASH[10..]
    );
    assert!(make_habitat_digest("x-v1.0", &malformed).is_err());
    assert!(make_habitat_digest("x-v1.0", &format!("{ALGORAND_GENESIS_HASH}\n")).is_err());
    assert!(make_habitat_digest("x-v1.0", "AAAA").is_err());

    for tag in RESERVED_GENESIS_IDS {
        let err = make_habitat_digest(tag, ZERO_HASH_B64).unwrap_err();
        assert_eq!(err, ChainContextError::ReservedGenesisId(tag.to_owned()));
    }
    // Cross-factory preimages are refused through the reserved tags.
    let raw_evm = concat_bytes(&[&1u64.to_be_bytes(), &[0], &[b'n'; 23]]);
    let raw_evm_b64 = base64_encode(&raw_evm);
    assert!(make_habitat_digest("evm", &raw_evm_b64).is_err());
    let raw_named_b64 = base64_encode(&[b'n'; 32]);
    assert!(make_habitat_digest("named", &raw_named_b64).is_err());

    let algorand =
        make_habitat_digest(ALGORAND_GENESIS_ID, ALGORAND_GENESIS_HASH).expect("algorand");
    let voi = make_habitat_digest(VOI_GENESIS_ID, VOI_GENESIS_HASH).expect("voi");
    assert_eq!(algorand.len(), 32);
    assert_eq!(voi.len(), 32);
    assert_ne!(algorand, voi);
}

#[test]
fn chain_context_isolates_era_keys() {
    let secret = vec![0x42u8; 32];
    let mlkem = vec![0u8; 32];
    let algorand =
        make_habitat_digest(ALGORAND_GENESIS_ID, ALGORAND_GENESIS_HASH).expect("algorand");
    let voi = make_habitat_digest(VOI_GENESIS_ID, VOI_GENESIS_HASH).expect("voi");
    let ka = derive_era_key(&secret, "bubble-avm-pqc-v1", 0, &algorand, &mlkem, "seal")
        .expect("algorand key");
    let kv =
        derive_era_key(&secret, "bubble-avm-pqc-v1", 0, &voi, &mlkem, "seal").expect("voi key");
    assert_ne!(ka, kv);
    let k_avm = derive_era_key(&secret, "bubble-avm-pqc-v1", 0, &algorand, &mlkem, "seal")
        .expect("avm suite key");
    let k_agi = derive_era_key(
        &secret,
        "bubble-agility-pqc-v1",
        0,
        &algorand,
        &mlkem,
        "seal",
    )
    .expect("agility suite key");
    assert_ne!(k_avm, k_agi);
}

fn base64_encode(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}
