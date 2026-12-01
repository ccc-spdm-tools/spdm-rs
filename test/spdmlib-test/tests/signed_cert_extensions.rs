// Copyright (c) 2026 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0 or MIT

//! Recognized X.509 extensions are validated whether or not they are critical.

#![cfg(all(feature = "mut-auth", feature = "hashed-transcript-data"))]

use spdmlib::error::SPDM_STATUS_INVALID_CERT;
use spdmlib_test::common::signed_cert::*;

#[test]
fn malformed_non_critical_extensions_rejected_in_both_directions() {
    let root_key = gen_p256_key();
    let inter_key = gen_p256_key();
    let leaf_key = gen_p256_key();

    let root = sign_cert(
        1,
        "Ext Root",
        "Ext Root",
        &root_key,
        &root_key,
        &[ext_bc(true, true, None), ext_ku(true, KU_KEY_CERT_SIGN)],
    );
    let inter = sign_cert(
        2,
        "Ext Root",
        "Ext Inter",
        &inter_key,
        &root_key,
        &[ext_bc(true, true, None), ext_ku(true, KU_KEY_CERT_SIGN)],
    );
    let good_leaf = sign_cert(
        3,
        "Ext Inter",
        "Good Leaf",
        &leaf_key,
        &inter_key,
        &[
            ext_bc(true, false, None),
            ext_ku(true, KU_DIGITAL_SIGNATURE),
        ],
    );
    assert_eq!(
        verify_both(&root, &[&root, &inter, &good_leaf]),
        (Ok(()), Ok(()))
    );

    // Malformed non-critical BasicConstraints, KeyUsage, and empty or malformed EKU.
    let malformed_exts = [
        der_ext(OID_BC, false, &[0x05, 0x00]),
        der_ext(OID_KU, false, &[0x05, 0x00]),
        der_ext(OID_EKU, false, &[0x30, 0x00]),
        der_ext(OID_EKU, false, &[0x30, 0x01, 0xff]),
    ];
    for (idx, bad_ext) in malformed_exts.iter().enumerate() {
        let bad_leaf = sign_cert(
            10 + idx as u8,
            "Ext Inter",
            "Bad Ext Leaf",
            &leaf_key,
            &inter_key,
            std::slice::from_ref(bad_ext),
        );
        assert_eq!(
            verify_both(&root, &[&root, &inter, &bad_leaf]),
            (Err(SPDM_STATUS_INVALID_CERT), Err(SPDM_STATUS_INVALID_CERT)),
            "malformed leaf extension #{} must be rejected",
            idx
        );

        let bad_inter = sign_cert(
            20 + idx as u8,
            "Ext Root",
            "Ext Inter",
            &inter_key,
            &root_key,
            &[
                ext_bc(true, true, None),
                ext_ku(true, KU_KEY_CERT_SIGN),
                bad_ext.clone(),
            ],
        );
        assert_eq!(
            verify_both(&root, &[&root, &bad_inter, &good_leaf]),
            (Err(SPDM_STATUS_INVALID_CERT), Err(SPDM_STATUS_INVALID_CERT)),
            "malformed intermediate extension #{} must be rejected",
            idx
        );
    }
}
