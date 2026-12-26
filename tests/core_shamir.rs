// SPDX-License-Identifier: Apache-2.0
mod common;

use algovoi_bubble_production::core::bytes::bytes_to_hex;
use algovoi_bubble_production::core::shamir_split::{
    combine_shards, combine_verified, shamir_commitment, split_secret, verify_shamir_commitment,
    ShamirError, SHAMIR_MAX_SHARES,
};
use sha2::{Digest, Sha256};

#[test]
fn shamir_matches_python_fixture_and_go_reference_test() {
    let fx = common::fixture();
    let custody = common::as_map(fx.get("era_custody").expect("era_custody fixture"));
    let shards = common::hex_list(custody.get("shards").expect("shards"));
    assert_eq!(
        shamir_commitment(&shards[0]),
        common::as_str(fx.get("shamir_commitment").expect("shamir_commitment"))
    );

    let metadata = common::as_map(custody.get("metadata").expect("metadata"));
    let threshold = usize::try_from(common::as_i64(metadata.get("k").expect("k"))).expect("k");
    let root = combine_shards(&shards[..2], threshold).expect("combine fixture shards");
    assert_eq!(
        bytes_to_hex(&root),
        common::as_str(custody.get("root").expect("root"))
    );
    let commitments = common::as_list(metadata.get("commitments").expect("commitments"))
        .iter()
        .map(common::as_str)
        .collect::<Vec<_>>();
    let verified = combine_verified(&shards[..2], threshold, &commitments).expect("verified");
    assert_eq!(verified, root);

    let secret = b"00112233445566778899aabbccddeeff";
    let parts = split_secret(secret, 2, 3).expect("split");
    let rec = combine_shards(&parts.shards[..2], 2).expect("combine");
    assert_eq!(rec, secret);
    let err = combine_verified(
        &parts.shards[..2],
        2,
        &[parts.commitments[1].clone(), parts.commitments[0].clone()],
    )
    .unwrap_err();
    assert!(err.message().contains("commitment mismatch"));
    let ok = combine_verified(&parts.shards[..2], 2, &parts.commitments).expect("verified combine");
    assert_eq!(ok, secret);
}

#[test]
fn shamir_all_threshold_subsets_and_order_independence() {
    let secret: Vec<u8> = (0u8..32).collect();
    let split = split_secret(&secret, 3, 5).expect("split");
    assert_eq!(split.k, 3);
    assert_eq!(split.n, 5);
    assert_eq!(split.version, 1);
    assert_eq!(split.shards.len(), 5);
    assert_eq!(split.commitments.len(), 5);
    for shard in &split.shards {
        assert_eq!(shard.len(), 33);
        assert!((1..=5).contains(&shard[0]));
    }
    for a in 0..5 {
        for b in (a + 1)..5 {
            for c in (b + 1)..5 {
                let subset = vec![
                    split.shards[a].clone(),
                    split.shards[b].clone(),
                    split.shards[c].clone(),
                ];
                assert_eq!(combine_shards(&subset, 3).expect("combine subset"), secret);
            }
        }
    }
    assert_eq!(
        combine_shards(&split.shards, 3).expect("combine all"),
        secret
    );
    assert_eq!(
        combine_shards(&split.shards[..4], 3).expect("combine four"),
        secret
    );

    let secret2 = b"order-independent";
    let split2 = split_secret(secret2, 2, 4).expect("split");
    let mut reversed = split2.shards.clone();
    reversed.reverse();
    assert_eq!(
        combine_shards(&reversed, 2).expect("reverse combine"),
        secret2
    );
    assert_eq!(
        combine_shards(&reversed[1..3], 2).expect("inner combine"),
        secret2
    );

    let secret3 = b"k1-secret";
    let split1 = split_secret(secret3, 1, 3).expect("1-of-3 split");
    for shard in &split1.shards {
        assert_eq!(
            combine_shards(std::slice::from_ref(shard), 1).expect("1-of-1 combine"),
            secret3
        );
    }
    let split_all = split_secret(secret3, 4, 4).expect("4-of-4 split");
    assert_eq!(
        combine_shards(&split_all.shards, 4).expect("4-of-4 combine"),
        secret3
    );

    let secret4 = b"fresh-coefficients";
    let a = split_secret(secret4, 2, 3).expect("split a");
    let b = split_secret(secret4, 2, 3).expect("split b");
    assert_ne!(a.shards[0], b.shards[0]);
    assert_eq!(
        combine_shards(&a.shards[..2], 2).expect("combine a"),
        secret4
    );
    assert_eq!(
        combine_shards(&b.shards[..2], 2).expect("combine b"),
        secret4
    );

    let split5 = split_secret(b"range", 3, 5).expect("split range");
    let xs: Vec<u8> = split5.shards.iter().map(|s| s[0]).collect();
    assert_eq!(xs, vec![1, 2, 3, 4, 5]);
    let payloads: std::collections::BTreeSet<&[u8]> =
        split5.shards.iter().map(|s| &s[1..]).collect();
    assert!(payloads.len() > 1);
}

#[test]
fn shamir_split_refusals_match_reference() {
    assert_eq!(
        split_secret(b"", 2, 3).unwrap_err().message(),
        "secret must not be empty"
    );
    for (threshold, shares) in [
        (0usize, 3usize),
        (4, 3),
        (256, 256),
        (1, 256),
        (1, 0),
        (0, 0),
    ] {
        let err = split_secret(b"secret", threshold, shares).unwrap_err();
        assert_eq!(
            err.message(),
            "invalid parameters: require 1 <= threshold <= shares <= 255",
            "threshold={threshold} shares={shares}"
        );
        assert!(matches!(err, ShamirError::Validation(_)));
    }
    assert_eq!(SHAMIR_MAX_SHARES, 255);
}

#[test]
fn shamir_combine_refusals_match_reference() {
    let secret = b"combine-refusals";
    let split = split_secret(secret, 3, 5).expect("split");
    let shards = &split.shards;

    let err = combine_shards(&shards[..2], 3).unwrap_err();
    assert_eq!(
        err.message(),
        "need at least 3 shards to reconstruct, got 2"
    );

    let mut duplicate_extra = shards[..3].to_vec();
    duplicate_extra.push(shards[0].clone());
    let err = combine_shards(&duplicate_extra, 3).unwrap_err();
    assert!(
        err.message().contains("duplicate x-coordinate"),
        "error = {err}"
    );

    let mut bad = shards[0].clone();
    bad[0] = 0;
    let mut with_zero = shards[..2].to_vec();
    with_zero.push(bad);
    let err = combine_shards(&with_zero, 3).unwrap_err();
    assert!(err.message().contains("x-coordinate 0"), "error = {err}");

    let mut too_short = shards[..2].to_vec();
    too_short.push(vec![9u8]);
    let err = combine_shards(&too_short, 3).unwrap_err();
    assert!(err.message().contains("too short"), "error = {err}");

    let mut short_payload = shards[2].clone();
    short_payload.pop();
    let mut inconsistent = shards[..2].to_vec();
    inconsistent.push(short_payload);
    let err = combine_shards(&inconsistent, 3).unwrap_err();
    assert!(
        err.message().contains("inconsistent shard sizes"),
        "error = {err}"
    );

    assert_eq!(
        combine_shards(&shards[..3], 0).unwrap_err().message(),
        "threshold must be between 1 and 255"
    );
    let too_many = vec![vec![1u8, 2u8]; 256];
    let err = combine_shards(&too_many, 3).unwrap_err();
    assert!(
        err.message()
            .contains("too many shards supplied: 256 > 255"),
        "error = {err}"
    );

    let mut tampered = shards[0].clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    let mut tampered_set = vec![tampered];
    tampered_set.push(shards[1].clone());
    tampered_set.push(shards[2].clone());
    let got = combine_shards(&tampered_set, 3).expect("combine tampered");
    assert_ne!(got, secret);
}

#[test]
fn shamir_commitment_and_verified_combine() {
    let secret = b"commitment-bound";
    let split = split_secret(secret, 2, 4).expect("split");
    let shards = &split.shards;
    let commitments = &split.commitments;

    let plain_sha = bytes_to_hex(&Sha256::digest(&shards[0]));
    assert_eq!(shamir_commitment(&shards[0]), commitments[0]);
    assert_ne!(shamir_commitment(&shards[0]), plain_sha);
    assert_eq!(commitments[0].len(), 64);

    assert!(verify_shamir_commitment(&shards[0], &commitments[0]));
    assert!(verify_shamir_commitment(
        &shards[0],
        &commitments[0].to_uppercase()
    ));
    let mut tampered = shards[0].clone();
    tampered[1] ^= 0x80;
    assert!(!verify_shamir_commitment(&tampered, &commitments[0]));
    assert!(!verify_shamir_commitment(&shards[0], &"0".repeat(64)));

    let verified = combine_verified(&shards[..2], 2, commitments).expect("verified combine");
    assert_eq!(verified, secret);

    let mut tampered_shard = shards[0].clone();
    let last = tampered_shard.len() - 1;
    tampered_shard[last] ^= 0x01;
    let err = combine_verified(&[tampered_shard, shards[1].clone()], 2, commitments).unwrap_err();
    assert_eq!(err.message(), "commitment mismatch for shard 1");

    // Shard 2 presented with shifted commitment positions is checked by x.
    let shifted = vec![
        commitments[1].clone(),
        commitments[0].clone(),
        commitments[2].clone(),
        commitments[3].clone(),
    ];
    let err = combine_verified(&shards[1..3], 2, &shifted).unwrap_err();
    assert_eq!(err.message(), "commitment mismatch for shard 2");

    let err = combine_verified(&shards[..2], 2, &commitments[..1]).unwrap_err();
    assert!(
        err.message().contains("no matching commitment"),
        "error = {err}"
    );

    let empty: [&str; 0] = [];
    let err = combine_verified(&shards[..2], 2, &empty).unwrap_err();
    assert_eq!(err.message(), "commitments must not be empty");
}
