// Copyright (c) 2026 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0 or MIT

//! Constraints on the extensions of an end-entity leaf.

#![cfg(all(feature = "mut-auth", feature = "hashed-transcript-data"))]

use spdmlib::crypto::check_leaf_certificate;
use spdmlib::error::{SpdmStatus, SPDM_STATUS_INVALID_CERT};
use spdmlib_test::common::signed_cert::*;

type BothResults = (Result<(), SpdmStatus>, Result<(), SpdmStatus>);

const REJECTED: BothResults = (Err(SPDM_STATUS_INVALID_CERT), Err(SPDM_STATUS_INVALID_CERT));

/// Signs root -> intermediate -> leaf, with the given leaf extensions.
fn chain_with_leaf(leaf_exts: &[Vec<u8>]) -> [Vec<u8>; 3] {
    let root_key = gen_p256_key();
    let inter_key = gen_p256_key();
    let leaf_key = gen_p256_key();
    let ca_exts = [ext_bc(true, true, None), ext_ku(true, KU_KEY_CERT_SIGN)];
    let root = sign_cert(1, "Leaf Root", "Leaf Root", &root_key, &root_key, &ca_exts);
    let inter = sign_cert(
        2,
        "Leaf Root",
        "Leaf Inter",
        &inter_key,
        &root_key,
        &ca_exts,
    );
    let leaf = sign_cert(3, "Leaf Inter", "Leaf", &leaf_key, &inter_key, leaf_exts);
    [root, inter, leaf]
}

/// Verifies the chain from [`chain_with_leaf`] in both directions.
fn verify_leaf(leaf_exts: &[Vec<u8>]) -> BothResults {
    let [root, inter, leaf] = chain_with_leaf(leaf_exts);
    verify_both(&root, &[&root, &inter, &leaf])
}

#[test]
fn leaf_with_key_cert_sign_rejected_in_both_directions() {
    let bc = ext_bc(true, false, None);
    assert_eq!(
        verify_leaf(&[bc.clone(), ext_ku(true, KU_DIGITAL_SIGNATURE)]),
        (Ok(()), Ok(()))
    );
    assert_eq!(
        verify_leaf(&[bc, ext_ku(true, KU_DIGITAL_SIGNATURE | KU_KEY_CERT_SIGN)]),
        REJECTED
    );
}

#[test]
fn leaf_with_path_len_constraint_rejected() {
    let ku = ext_ku(true, KU_DIGITAL_SIGNATURE);
    let [_, _, good_leaf] = chain_with_leaf(&[ext_bc(true, false, None), ku.clone()]);
    for is_requester_cert in [false, true] {
        assert_eq!(
            check_leaf_certificate(&good_leaf, false, is_requester_cert),
            Ok(())
        );
    }

    for critical in [true, false] {
        let leaf_exts = [ext_bc(critical, false, Some(0)), ku.clone()];
        // Checked on its own too: a registered verify_cert_chain_cb may not reject it.
        let [_, _, leaf] = chain_with_leaf(&leaf_exts);
        for is_requester_cert in [false, true] {
            assert_eq!(
                check_leaf_certificate(&leaf, false, is_requester_cert),
                Err(SPDM_STATUS_INVALID_CERT)
            );
        }
        assert_eq!(verify_leaf(&leaf_exts), REJECTED);
    }
}
