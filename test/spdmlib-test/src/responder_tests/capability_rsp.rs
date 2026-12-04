// Copyright (c) 2020, 2026 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0 or MIT

use crate::common::device_io::{FakeSpdmDeviceIoReceve, SharedBuffer};
use crate::common::secret_callback::*;
use crate::common::transport::PciDoeTransportEncap;
use crate::common::util::create_info;
#[cfg(not(feature = "chunk-cap"))]
use crate::common::util::TestSpdmMessage;
use codec::{Codec, Reader, Writer};
use spdmlib::common::*;
use spdmlib::config::MAX_SPDM_MSG_SIZE;
use spdmlib::message::*;
use spdmlib::protocol::*;
use spdmlib::{responder, secret};
use spin::Mutex;
extern crate alloc;
use alloc::sync::Arc;

#[test]
fn test_case0_handle_spdm_capability() {
    let future = async {
        let (config_info, provision_info) = create_info();
        let pcidoe_transport_encap = Arc::new(Mutex::new(PciDoeTransportEncap {}));
        let shared_buffer = SharedBuffer::new();
        let socket_io_transport = Arc::new(Mutex::new(FakeSpdmDeviceIoReceve::new(Arc::new(
            shared_buffer,
        ))));
        secret::asym_sign::register(SECRET_ASYM_IMPL_INSTANCE.clone());
        secret::pqc_asym_sign::register(SECRET_PQC_ASYM_IMPL_INSTANCE.clone());
        let mut context = responder::ResponderContext::new(
            socket_io_transport,
            pcidoe_transport_encap,
            config_info,
            provision_info,
        );
        context.common.negotiate_info.spdm_version_sel = SpdmVersion::SpdmVersion11;
        context
            .common
            .runtime_info
            .set_connection_state(SpdmConnectionState::SpdmConnectionAfterVersion);

        let spdm_message_header = &mut [0u8; 1024];
        let mut writer = Writer::init(spdm_message_header);
        let value = SpdmMessageHeader {
            version: SpdmVersion::SpdmVersion11,
            request_response_code: SpdmRequestResponseCode::SpdmRequestGetCapabilities,
        };
        assert!(value.encode(&mut writer).is_ok());
        let capabilities = &mut [0u8; 1024];
        let mut writer = Writer::init(capabilities);
        let value = SpdmGetCapabilitiesRequestPayload {
            ct_exponent: 7,
            flags: SpdmRequestCapabilityFlags::CERT_CAP | SpdmRequestCapabilityFlags::CHAL_CAP,
            data_transfer_size: 0,
            max_spdm_msg_size: 0,
            ex_flags: SpdmRequestCapabilityExFlags::default(),
            supported_algos_requested: false,
        };
        assert!(value.spdm_encode(&mut context.common, &mut writer).is_ok());
        let bytes = &mut [0u8; 1024];
        bytes.copy_from_slice(&spdm_message_header[0..]);
        bytes[2..].copy_from_slice(&capabilities[0..1022]);

        let mut response_buffer = [0u8; MAX_SPDM_MSG_SIZE];
        let mut writer = Writer::init(&mut response_buffer);
        let _result = context.handle_spdm_capability(bytes, &mut writer);

        let rsp_capabilities = SpdmResponseCapabilityFlags::CERT_CAP
            | SpdmResponseCapabilityFlags::CHAL_CAP
            | SpdmResponseCapabilityFlags::MEAS_CAP_SIG
            | SpdmResponseCapabilityFlags::MEAS_FRESH_CAP
            | SpdmResponseCapabilityFlags::ENCRYPT_CAP
            | SpdmResponseCapabilityFlags::MAC_CAP
            | SpdmResponseCapabilityFlags::KEY_EX_CAP
            | SpdmResponseCapabilityFlags::PSK_CAP_WITH_CONTEXT
            | SpdmResponseCapabilityFlags::ENCAP_CAP
            | SpdmResponseCapabilityFlags::MUT_AUTH_CAP
            | SpdmResponseCapabilityFlags::HBEAT_CAP
            | SpdmResponseCapabilityFlags::KEY_UPD_CAP
            | SpdmResponseCapabilityFlags::EP_INFO_CAP_NO_SIG
            | SpdmResponseCapabilityFlags::MEL_CAP
            | SpdmResponseCapabilityFlags::EVENT_CAP
            | SpdmResponseCapabilityFlags::MULTI_KEY_CAP_ONLY
            | SpdmResponseCapabilityFlags::GET_KEY_PAIR_INFO_CAP
            | SpdmResponseCapabilityFlags::SET_KEY_PAIR_INFO_CAP
            | SpdmResponseCapabilityFlags::CHUNK_CAP;
        let data = context.common.runtime_info.message_a.as_ref();
        let u8_slice = &mut [0u8; 2048];
        for (i, data) in data.iter().enumerate() {
            u8_slice[i] = *data;
        }
        let mut reader = Reader::init(u8_slice);
        let spdm_message_header = SpdmMessageHeader::read(&mut reader).unwrap();
        assert_eq!(spdm_message_header.version, SpdmVersion::SpdmVersion11);
        assert_eq!(
            spdm_message_header.request_response_code,
            SpdmRequestResponseCode::SpdmRequestGetCapabilities
        );
        let capabilities_slice = &u8_slice[2..];
        let mut reader = Reader::init(capabilities_slice);
        let capabilities_request =
            SpdmGetCapabilitiesRequestPayload::spdm_read(&mut context.common, &mut reader).unwrap();
        assert_eq!(capabilities_request.ct_exponent, 7);
        assert_eq!(
            capabilities_request.flags,
            SpdmRequestCapabilityFlags::CERT_CAP | SpdmRequestCapabilityFlags::CHAL_CAP
        );
        let spdm_message_slice = &u8_slice[12..];
        let mut reader = Reader::init(spdm_message_slice);
        let spdm_message: SpdmMessage =
            SpdmMessage::spdm_read(&mut context.common, &mut reader).unwrap();
        assert_eq!(spdm_message.header.version, SpdmVersion::SpdmVersion11);
        assert_eq!(
            spdm_message.header.request_response_code,
            SpdmRequestResponseCode::SpdmResponseCapabilities
        );
        if let SpdmMessagePayload::SpdmCapabilitiesResponse(payload) = &spdm_message.payload {
            assert_eq!(payload.ct_exponent, 0);
            assert_eq!(payload.flags, rsp_capabilities);
        }
    };
    executor::block_on(future);
}

#[test]
fn test_case1_handle_spdm_capability_version_not_advertised() {
    let (mut config_info, provision_info) = create_info();
    // Report SPDM 1.3 only in VERSION.
    config_info.spdm_version = [None; MAX_SPDM_VERSION_COUNT];
    config_info.spdm_version[0] = Some(SpdmVersion::SpdmVersion13);

    let pcidoe_transport_encap = Arc::new(Mutex::new(PciDoeTransportEncap {}));
    let shared_buffer = Arc::new(SharedBuffer::new());
    let socket_io_transport = Arc::new(Mutex::new(FakeSpdmDeviceIoReceve::new(shared_buffer)));

    let mut context = responder::ResponderContext::new(
        socket_io_transport,
        pcidoe_transport_encap,
        config_info,
        provision_info,
    );
    context.common.negotiate_info.spdm_version_sel = SpdmVersion::SpdmVersion13;
    context
        .common
        .runtime_info
        .set_connection_state(SpdmConnectionState::SpdmConnectionAfterVersion);

    // GET_CAPABILITIES selecting SPDM 1.0, a version that was never reported in VERSION.
    let mut request = [0u8; 16];
    {
        let mut writer = Writer::init(&mut request);
        let value = SpdmMessageHeader {
            version: SpdmVersion::SpdmVersion10,
            request_response_code: SpdmRequestResponseCode::SpdmRequestGetCapabilities,
        };
        assert!(value.encode(&mut writer).is_ok());
    }

    let mut response_buffer = [0u8; MAX_SPDM_MSG_SIZE];
    let mut writer = Writer::init(&mut response_buffer);
    let (result, response) = context.handle_spdm_capability(&request, &mut writer);

    assert!(result.is_err());
    assert_eq!(
        context.common.negotiate_info.spdm_version_sel,
        SpdmVersion::SpdmVersion13
    );

    let response = response.unwrap();
    let mut reader = Reader::init(response);
    let header = SpdmMessageHeader::read(&mut reader).unwrap();
    assert_eq!(
        header.request_response_code,
        SpdmRequestResponseCode::SpdmResponseError
    );
    let error_rsp = SpdmErrorResponsePayload::spdm_read(&mut context.common, &mut reader).unwrap();
    assert_eq!(
        error_rsp.error_code,
        SpdmErrorCode::SpdmErrorVersionMismatch
    );
}

#[cfg(not(feature = "chunk-cap"))]
pub fn consturct_capability_positive() -> (TestSpdmMessage, TestSpdmMessage) {
    use crate::protocol;
    let (config_info, _provision_info) = create_info();
    let get_capabilities_msg = TestSpdmMessage {
        message: protocol::Message::GET_CAPABILITIES(protocol::capability::GET_CAPABILITIES {
            SPDMVersion: 0x12,
            RequestResponseCode: 0xE1,
            Param1: 0,
            Param2: 0,
            _Reserved: 0,
            CTExponent: config_info.req_ct_exponent,
            _Reserved2: 0,
            Flags: config_info.req_capabilities.bits(),
            DataTransferSize: config_info.data_transfer_size,
            MaxSPDMmsgSize: config_info.max_spdm_msg_size,
        }),
        secure: 0,
    };

    let capabilities_msg = TestSpdmMessage {
        message: protocol::Message::CAPABILITIES(protocol::capability::CAPABILITIES {
            SPDMVersion: 0x12,
            RequestResponseCode: 0x61,
            Param1: 0,
            Param2: 0,
            _Reserved: 0,
            CTExponent: config_info.rsp_ct_exponent,
            _Reserved2: 0,
            Flags: config_info.rsp_capabilities.bits(),
            DataTransferSize: config_info.data_transfer_size,
            MaxSPDMmsgSize: config_info.max_spdm_msg_size,
        }),
        secure: 0,
    };
    (get_capabilities_msg, capabilities_msg)
}
