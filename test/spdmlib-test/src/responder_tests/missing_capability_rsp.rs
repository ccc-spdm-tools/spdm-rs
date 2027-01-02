// Copyright (c) 2027 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0 or MIT

// A Responder answers ERROR(UnsupportedRequest) to a request that needs a capability which was
// not negotiated.

use crate::common::algo;
use crate::common::crypto_callback::{FAKE_HMAC, FAKE_RAND};
use crate::common::device_io::{FakeSpdmDeviceIoReceve, SharedBuffer};
use crate::common::secret_callback::*;
use crate::common::transport::PciDoeTransportEncap;
use crate::common::util::{create_info, get_rsp_cert_chain_buff};
use codec::Writer;
use spdmlib::common::session::SpdmSessionState;
use spdmlib::common::SpdmConnectionState;
use spdmlib::config::MAX_SPDM_MSG_SIZE;
use spdmlib::message::*;
use spdmlib::protocol::*;
use spdmlib::responder::ResponderContext;
use spdmlib::{crypto, secret};
use spin::Mutex;
extern crate alloc;
use alloc::sync::Arc;

const SESSION_ID: u32 = 0xFFFE_FFFE;

// A Responder after NEGOTIATE_ALGORITHMS, with an established session.
fn new_context(
    req_capabilities: SpdmRequestCapabilityFlags,
    rsp_capabilities: SpdmResponseCapabilityFlags,
) -> ResponderContext {
    secret::asym_sign::register(SECRET_ASYM_IMPL_INSTANCE.clone());
    secret::pqc_asym_sign::register(SECRET_PQC_ASYM_IMPL_INSTANCE.clone());
    secret::measurement::register(SECRET_MEASUREMENT_IMPL_INSTANCE.clone());
    crypto::hmac::register(FAKE_HMAC.clone());
    crypto::rand::register(FAKE_RAND.clone());

    let (config_info, provision_info) = create_info();
    let mut context = ResponderContext::new(
        Arc::new(Mutex::new(FakeSpdmDeviceIoReceve::new(Arc::new(
            SharedBuffer::new(),
        )))),
        Arc::new(Mutex::new(PciDoeTransportEncap {})),
        config_info,
        provision_info,
    );
    context.common.provision_info.my_cert_chain[0] = Some(get_rsp_cert_chain_buff());

    let negotiate_info = &mut context.common.negotiate_info;
    negotiate_info.spdm_version_sel = SpdmVersion::SpdmVersion12;
    negotiate_info.base_hash_sel = SpdmBaseHashAlgo::TPM_ALG_SHA_384;
    negotiate_info.base_asym_sel = algo::base_asym_algo();
    negotiate_info.pqc_asym_sel = algo::pqc_asym_algo();
    negotiate_info.measurement_hash_sel = SpdmMeasurementHashAlgo::TPM_ALG_SHA_384;
    negotiate_info.measurement_specification_sel = SpdmMeasurementSpecification::DMTF;
    negotiate_info.req_capabilities_sel = req_capabilities;
    negotiate_info.rsp_capabilities_sel = rsp_capabilities;

    context.common.reset_runtime_info();
    context
        .common
        .runtime_info
        .set_connection_state(SpdmConnectionState::SpdmConnectionNegotiated);

    let session = &mut context.common.session[0];
    session.setup(SESSION_ID).unwrap();
    session.set_crypto_param(
        SpdmBaseHashAlgo::TPM_ALG_SHA_384,
        algo::dhe_algo(),
        algo::kem_algo(),
        SpdmAeadAlgo::AES_256_GCM,
        SpdmKeyScheduleAlgo::SPDM_KEY_SCHEDULE,
    );
    let shared_secret = SpdmSharedSecretFinalKeyStruct {
        data_size: 48,
        data: Box::new([0; SPDM_MAX_SHARED_SECRET_SIZE]),
    };
    session
        .set_shared_secret(SpdmVersion::SpdmVersion12, shared_secret)
        .unwrap();
    let th = SpdmDigestStruct {
        data_size: 48,
        data: Box::new([0; SPDM_MAX_HASH_SIZE]),
    };
    session
        .generate_handshake_secret(SpdmVersion::SpdmVersion12, &th)
        .unwrap();
    session
        .generate_data_secret(SpdmVersion::SpdmVersion12, &th)
        .unwrap();
    session.set_session_state(SpdmSessionState::SpdmSessionEstablished);

    context
}

// Returns the code and the two parameters of the response.
fn send_request(
    req_capabilities: SpdmRequestCapabilityFlags,
    rsp_capabilities: SpdmResponseCapabilityFlags,
    request: &[u8],
) -> (u8, u8, u8) {
    let mut context = new_context(req_capabilities, rsp_capabilities);
    let mut response_buffer = [0u8; MAX_SPDM_MSG_SIZE];
    let mut writer = Writer::init(&mut response_buffer);

    let (status, response) = if request[1] == SpdmRequestResponseCode::SpdmRequestHeartbeat.get_u8()
    {
        context.handle_spdm_heartbeat(SESSION_ID, request, &mut writer)
    } else if request[1] == SpdmRequestResponseCode::SpdmRequestKeyUpdate.get_u8() {
        context.handle_spdm_key_update(SESSION_ID, request, &mut writer)
    } else {
        context.dispatch_message(request, &mut writer)
    };
    let response = response.unwrap();

    assert_eq!(
        status.is_err(),
        response[1] == SpdmRequestResponseCode::SpdmResponseError.get_u8()
    );
    (response[1], response[2], response[3])
}

fn request(code: SpdmRequestResponseCode, param1: u8, param2: u8, body: &[u8]) -> Vec<u8> {
    let mut request = vec![
        u8::from(SpdmVersion::SpdmVersion12),
        code.get_u8(),
        param1,
        param2,
    ];
    request.extend_from_slice(body);
    request
}

// Every other capability is negotiated, so that only the missing one can refuse the request.
fn assert_needs_capability(
    request: &[u8],
    response_code: SpdmRequestResponseCode,
    req_capability: SpdmRequestCapabilityFlags,
    rsp_capability: SpdmResponseCapabilityFlags,
) {
    let req_all = SpdmRequestCapabilityFlags::HBEAT_CAP | SpdmRequestCapabilityFlags::KEY_UPD_CAP;
    let rsp_all = SpdmResponseCapabilityFlags::CERT_CAP
        | SpdmResponseCapabilityFlags::CHAL_CAP
        | SpdmResponseCapabilityFlags::MEAS_CAP_SIG
        | SpdmResponseCapabilityFlags::HBEAT_CAP
        | SpdmResponseCapabilityFlags::KEY_UPD_CAP;
    let refused = (
        SpdmRequestResponseCode::SpdmResponseError.get_u8(),
        SpdmErrorCode::SpdmErrorUnsupportedRequest.get_u8(),
        request[1],
    );

    assert_eq!(
        send_request(req_all, rsp_all, request).0,
        response_code.get_u8()
    );
    assert_eq!(
        send_request(req_all, rsp_all - rsp_capability, request),
        refused
    );
    if !req_capability.is_empty() {
        assert_eq!(
            send_request(req_all - req_capability, rsp_all, request),
            refused
        );
    }
}

#[test]
fn test_get_digests_needs_cert_cap() {
    assert_needs_capability(
        &request(SpdmRequestResponseCode::SpdmRequestGetDigests, 0, 0, &[]),
        SpdmRequestResponseCode::SpdmResponseDigests,
        SpdmRequestCapabilityFlags::empty(),
        SpdmResponseCapabilityFlags::CERT_CAP,
    );
}

#[test]
fn test_get_certificate_needs_cert_cap() {
    assert_needs_capability(
        &request(
            SpdmRequestResponseCode::SpdmRequestGetCertificate,
            0,
            0,
            &[0, 0, 0x40, 0],
        ),
        SpdmRequestResponseCode::SpdmResponseCertificate,
        SpdmRequestCapabilityFlags::empty(),
        SpdmResponseCapabilityFlags::CERT_CAP,
    );
}

#[test]
#[cfg(feature = "hashed-transcript-data")]
fn test_challenge_needs_chal_cap() {
    assert_needs_capability(
        &request(
            SpdmRequestResponseCode::SpdmRequestChallenge,
            0,
            0,
            &[0xaa; SPDM_NONCE_SIZE],
        ),
        SpdmRequestResponseCode::SpdmResponseChallengeAuth,
        SpdmRequestCapabilityFlags::empty(),
        SpdmResponseCapabilityFlags::CHAL_CAP,
    );
}

#[test]
fn test_get_measurements_needs_meas_cap() {
    let number_of_measurements = request(
        SpdmRequestResponseCode::SpdmRequestGetMeasurements,
        0,
        0,
        &[],
    );
    assert_needs_capability(
        &number_of_measurements,
        SpdmRequestResponseCode::SpdmResponseMeasurements,
        SpdmRequestCapabilityFlags::empty(),
        SpdmResponseCapabilityFlags::MEAS_CAP_SIG,
    );

    // MEAS_CAP_NO_SIG is enough for measurements without a signature.
    assert_eq!(
        send_request(
            SpdmRequestCapabilityFlags::empty(),
            SpdmResponseCapabilityFlags::MEAS_CAP_NO_SIG,
            &number_of_measurements,
        )
        .0,
        SpdmRequestResponseCode::SpdmResponseMeasurements.get_u8()
    );
}

#[test]
#[cfg(feature = "hashed-transcript-data")]
fn test_signed_measurements_need_meas_cap_sig() {
    let mut body = vec![0xaa; SPDM_NONCE_SIZE];
    body.push(0); // SlotIDParam
    let signed_measurements = request(
        SpdmRequestResponseCode::SpdmRequestGetMeasurements,
        SpdmMeasurementAttributes::SIGNATURE_REQUESTED.bits(),
        0xff,
        &body,
    );

    assert_eq!(
        send_request(
            SpdmRequestCapabilityFlags::empty(),
            SpdmResponseCapabilityFlags::CERT_CAP | SpdmResponseCapabilityFlags::MEAS_CAP_SIG,
            &signed_measurements,
        )
        .0,
        SpdmRequestResponseCode::SpdmResponseMeasurements.get_u8()
    );
    assert_eq!(
        send_request(
            SpdmRequestCapabilityFlags::empty(),
            SpdmResponseCapabilityFlags::CERT_CAP | SpdmResponseCapabilityFlags::MEAS_CAP_NO_SIG,
            &signed_measurements,
        ),
        (
            SpdmRequestResponseCode::SpdmResponseError.get_u8(),
            SpdmErrorCode::SpdmErrorInvalidRequest.get_u8(),
            0
        )
    );
}

#[test]
fn test_heartbeat_needs_hbeat_cap() {
    assert_needs_capability(
        &request(SpdmRequestResponseCode::SpdmRequestHeartbeat, 0, 0, &[]),
        SpdmRequestResponseCode::SpdmResponseHeartbeatAck,
        SpdmRequestCapabilityFlags::HBEAT_CAP,
        SpdmResponseCapabilityFlags::HBEAT_CAP,
    );
}

#[test]
fn test_key_update_needs_key_upd_cap() {
    assert_needs_capability(
        &request(
            SpdmRequestResponseCode::SpdmRequestKeyUpdate,
            SpdmKeyUpdateOperation::SpdmUpdateSingleKey.get_u8(),
            1,
            &[],
        ),
        SpdmRequestResponseCode::SpdmResponseKeyUpdateAck,
        SpdmRequestCapabilityFlags::KEY_UPD_CAP,
        SpdmResponseCapabilityFlags::KEY_UPD_CAP,
    );
}
