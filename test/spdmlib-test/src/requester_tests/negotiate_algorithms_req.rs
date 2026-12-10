// Copyright (c) 2020 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0 or MIT

use crate::common::algo;
use crate::common::device_io::{FakeSpdmDeviceIo, FakeSpdmDeviceIoReceve, SharedBuffer};
use crate::common::secret_callback::*;
use crate::common::transport::PciDoeTransportEncap;
use crate::common::util::{create_info, req_create_info, rsp_create_info};
use spdmlib::common::SpdmConnectionState;
#[cfg(feature = "chunk-cap")]
use spdmlib::config;
use spdmlib::protocol::{
    SpdmAeadAlgo, SpdmAlgoOtherParams, SpdmMelSpecification, SpdmRequestCapabilityFlags,
    SpdmResponseCapabilityFlags, SpdmVersion,
};
use spdmlib::requester::RequesterContext;
use spdmlib::{responder, secret};
use spin::Mutex;
extern crate alloc;
use alloc::sync::Arc;

#[test]
fn test_case0_send_receive_spdm_algorithm() {
    let future = async {
        let (rsp_config_info, rsp_provision_info) = create_info();
        let (req_config_info, req_provision_info) = create_info();

        let shared_buffer = SharedBuffer::new();
        let device_io_responder = Arc::new(Mutex::new(FakeSpdmDeviceIoReceve::new(Arc::new(
            shared_buffer,
        ))));
        let pcidoe_transport_encap = Arc::new(Mutex::new(PciDoeTransportEncap {}));

        secret::asym_sign::register(SECRET_ASYM_IMPL_INSTANCE.clone());
        secret::pqc_asym_sign::register(SECRET_PQC_ASYM_IMPL_INSTANCE.clone());

        let mut responder = responder::ResponderContext::new(
            device_io_responder,
            pcidoe_transport_encap,
            rsp_config_info,
            rsp_provision_info,
        );
        responder
            .common
            .runtime_info
            .set_connection_state(SpdmConnectionState::SpdmConnectionAfterCapabilities);
        responder.common.negotiate_info.spdm_version_sel =
            algo::spdm_version(responder.common.negotiate_info.spdm_version_sel);
        // The capabilities that SPDM 1.3 and later negotiation looks at, as test_case1 sets them.
        responder
            .common
            .negotiate_info
            .rsp_capabilities_sel
            .insert(SpdmResponseCapabilityFlags::MULTI_KEY_CAP_ONLY);
        #[cfg(feature = "chunk-cap")]
        {
            responder.common.negotiate_info.req_capabilities_sel |=
                SpdmRequestCapabilityFlags::CHUNK_CAP;
            responder.common.negotiate_info.rsp_capabilities_sel |=
                SpdmResponseCapabilityFlags::CHUNK_CAP;
            responder.common.negotiate_info.rsp_data_transfer_size_sel =
                config::SPDM_DATA_TRANSFER_SIZE as u32;
            responder.common.negotiate_info.req_data_transfer_size_sel =
                config::SPDM_DATA_TRANSFER_SIZE as u32;
        }

        let pcidoe_transport_encap2 = Arc::new(Mutex::new(PciDoeTransportEncap {}));
        let shared_buffer = SharedBuffer::new();
        let device_io_requester = Arc::new(Mutex::new(FakeSpdmDeviceIo::new(
            Arc::new(shared_buffer),
            Arc::new(Mutex::new(responder)),
        )));

        let mut requester = RequesterContext::new(
            device_io_requester,
            pcidoe_transport_encap2,
            req_config_info,
            req_provision_info,
        );

        requester.common.negotiate_info.spdm_version_sel =
            algo::spdm_version(requester.common.negotiate_info.spdm_version_sel);
        requester
            .common
            .negotiate_info
            .rsp_capabilities_sel
            .insert(SpdmResponseCapabilityFlags::MULTI_KEY_CAP_ONLY);
        requester
            .common
            .negotiate_info
            .rsp_capabilities_sel
            .insert(SpdmResponseCapabilityFlags::MEL_CAP);
        #[cfg(feature = "chunk-cap")]
        {
            requester.common.negotiate_info.req_capabilities_sel |=
                SpdmRequestCapabilityFlags::CHUNK_CAP;
            requester.common.negotiate_info.rsp_capabilities_sel |=
                SpdmResponseCapabilityFlags::CHUNK_CAP;
            requester.common.negotiate_info.rsp_data_transfer_size_sel =
                config::SPDM_DATA_TRANSFER_SIZE as u32;
            requester.common.negotiate_info.req_data_transfer_size_sel =
                config::SPDM_DATA_TRANSFER_SIZE as u32;
        }
        let status = requester.send_receive_spdm_algorithm().await.is_ok();
        assert!(status);
    };
    executor::block_on(future);
}

#[test]
fn test_case1_send_receive_spdm_algorithm() {
    let future = async {
        let (rsp_config_info, rsp_provision_info) = create_info();
        let (req_config_info, req_provision_info) = create_info();

        let shared_buffer = SharedBuffer::new();
        let device_io_responder = Arc::new(Mutex::new(FakeSpdmDeviceIoReceve::new(Arc::new(
            shared_buffer,
        ))));
        let pcidoe_transport_encap = Arc::new(Mutex::new(PciDoeTransportEncap {}));

        secret::asym_sign::register(SECRET_ASYM_IMPL_INSTANCE.clone());
        secret::pqc_asym_sign::register(SECRET_PQC_ASYM_IMPL_INSTANCE.clone());

        let mut responder = responder::ResponderContext::new(
            device_io_responder,
            pcidoe_transport_encap,
            rsp_config_info,
            rsp_provision_info,
        );
        responder
            .common
            .runtime_info
            .set_connection_state(SpdmConnectionState::SpdmConnectionAfterCapabilities);

        responder.common.negotiate_info.spdm_version_sel =
            algo::spdm_version(SpdmVersion::SpdmVersion13);
        responder
            .common
            .negotiate_info
            .rsp_capabilities_sel
            .insert(SpdmResponseCapabilityFlags::MULTI_KEY_CAP_ONLY);

        #[cfg(feature = "chunk-cap")]
        {
            responder.common.negotiate_info.req_capabilities_sel |=
                SpdmRequestCapabilityFlags::CHUNK_CAP;
            responder.common.negotiate_info.rsp_capabilities_sel |=
                SpdmResponseCapabilityFlags::CHUNK_CAP;
            responder.common.negotiate_info.rsp_data_transfer_size_sel =
                config::SPDM_DATA_TRANSFER_SIZE as u32;
            responder.common.negotiate_info.req_data_transfer_size_sel =
                config::SPDM_DATA_TRANSFER_SIZE as u32;
        }

        let pcidoe_transport_encap2 = Arc::new(Mutex::new(PciDoeTransportEncap {}));
        let shared_buffer = SharedBuffer::new();
        let device_io_requester = Arc::new(Mutex::new(FakeSpdmDeviceIo::new(
            Arc::new(shared_buffer),
            Arc::new(Mutex::new(responder)),
        )));

        let mut requester = RequesterContext::new(
            device_io_requester,
            pcidoe_transport_encap2,
            req_config_info,
            req_provision_info,
        );

        requester.common.negotiate_info.spdm_version_sel =
            algo::spdm_version(SpdmVersion::SpdmVersion13);
        requester
            .common
            .negotiate_info
            .rsp_capabilities_sel
            .insert(SpdmResponseCapabilityFlags::MULTI_KEY_CAP_ONLY);
        requester
            .common
            .negotiate_info
            .rsp_capabilities_sel
            .insert(SpdmResponseCapabilityFlags::MEL_CAP);

        #[cfg(feature = "chunk-cap")]
        {
            requester.common.negotiate_info.req_capabilities_sel |=
                SpdmRequestCapabilityFlags::CHUNK_CAP;
            requester.common.negotiate_info.rsp_capabilities_sel |=
                SpdmResponseCapabilityFlags::CHUNK_CAP;
            requester.common.negotiate_info.rsp_data_transfer_size_sel =
                config::SPDM_DATA_TRANSFER_SIZE as u32;
            requester.common.negotiate_info.req_data_transfer_size_sel =
                config::SPDM_DATA_TRANSFER_SIZE as u32;
        }

        let status = requester.send_receive_spdm_algorithm().await.is_ok();
        assert!(status);
        assert!(requester.common.negotiate_info.multi_key_conn_req);
        assert!(requester.common.negotiate_info.multi_key_conn_rsp);
        assert_eq!(
            requester.common.negotiate_info.mel_specification_sel,
            SpdmMelSpecification::DMTF_MEL_SPEC
        );
    };
    executor::block_on(future);
}

#[test]
fn test_case2_send_receive_spdm_algorithm() {
    let future = async {
        let (rsp_config_info, rsp_provision_info) = create_info();
        let (req_config_info, req_provision_info) = create_info();

        let shared_buffer = SharedBuffer::new();
        let device_io_responder = Arc::new(Mutex::new(FakeSpdmDeviceIoReceve::new(Arc::new(
            shared_buffer,
        ))));
        let pcidoe_transport_encap = Arc::new(Mutex::new(PciDoeTransportEncap {}));

        secret::asym_sign::register(SECRET_ASYM_IMPL_INSTANCE.clone());
        secret::pqc_asym_sign::register(SECRET_PQC_ASYM_IMPL_INSTANCE.clone());

        let mut responder = responder::ResponderContext::new(
            device_io_responder,
            pcidoe_transport_encap,
            rsp_config_info,
            rsp_provision_info,
        );
        responder
            .common
            .runtime_info
            .set_connection_state(SpdmConnectionState::SpdmConnectionAfterCapabilities);

        responder.common.negotiate_info.spdm_version_sel =
            algo::spdm_version(SpdmVersion::SpdmVersion13);
        responder
            .common
            .negotiate_info
            .rsp_capabilities_sel
            .insert(SpdmResponseCapabilityFlags::MULTI_KEY_CAP_CONN_SEL);
        responder
            .common
            .config_info
            .other_params_support
            .remove(SpdmAlgoOtherParams::MULTI_KEY_CONN);
        responder
            .common
            .config_info
            .rsp_capabilities
            .remove(SpdmResponseCapabilityFlags::MULTI_KEY_CAP_ONLY);
        responder
            .common
            .config_info
            .rsp_capabilities
            .insert(SpdmResponseCapabilityFlags::MULTI_KEY_CAP_CONN_SEL);
        responder
            .common
            .config_info
            .rsp_capabilities
            .remove(SpdmResponseCapabilityFlags::MEL_CAP);

        #[cfg(feature = "chunk-cap")]
        {
            responder.common.negotiate_info.req_capabilities_sel |=
                SpdmRequestCapabilityFlags::CHUNK_CAP;
            responder.common.negotiate_info.rsp_capabilities_sel |=
                SpdmResponseCapabilityFlags::CHUNK_CAP;
            responder.common.negotiate_info.rsp_data_transfer_size_sel =
                config::SPDM_DATA_TRANSFER_SIZE as u32;
            responder.common.negotiate_info.req_data_transfer_size_sel =
                config::SPDM_DATA_TRANSFER_SIZE as u32;
        }

        let pcidoe_transport_encap2 = Arc::new(Mutex::new(PciDoeTransportEncap {}));
        let shared_buffer = SharedBuffer::new();
        let device_io_requester = Arc::new(Mutex::new(FakeSpdmDeviceIo::new(
            Arc::new(shared_buffer),
            Arc::new(Mutex::new(responder)),
        )));

        let mut requester = RequesterContext::new(
            device_io_requester,
            pcidoe_transport_encap2,
            req_config_info,
            req_provision_info,
        );

        requester.common.negotiate_info.spdm_version_sel =
            algo::spdm_version(SpdmVersion::SpdmVersion13);
        requester
            .common
            .negotiate_info
            .rsp_capabilities_sel
            .insert(SpdmResponseCapabilityFlags::MULTI_KEY_CAP_CONN_SEL);
        requester
            .common
            .config_info
            .other_params_support
            .remove(SpdmAlgoOtherParams::MULTI_KEY_CONN);
        requester
            .common
            .config_info
            .req_capabilities
            .remove(SpdmRequestCapabilityFlags::MULTI_KEY_CAP_ONLY);
        requester
            .common
            .config_info
            .req_capabilities
            .insert(SpdmRequestCapabilityFlags::MULTI_KEY_CAP_CONN_SEL);

        #[cfg(feature = "chunk-cap")]
        {
            requester.common.negotiate_info.req_capabilities_sel |=
                SpdmRequestCapabilityFlags::CHUNK_CAP;
            requester.common.negotiate_info.rsp_capabilities_sel |=
                SpdmResponseCapabilityFlags::CHUNK_CAP;
            requester.common.negotiate_info.rsp_data_transfer_size_sel =
                config::SPDM_DATA_TRANSFER_SIZE as u32;
            requester.common.negotiate_info.req_data_transfer_size_sel =
                config::SPDM_DATA_TRANSFER_SIZE as u32;
        }

        let status = requester.send_receive_spdm_algorithm().await.is_ok();
        assert!(status);
        assert!(!requester.common.negotiate_info.multi_key_conn_req);
        assert!(!requester.common.negotiate_info.multi_key_conn_rsp);
        assert_eq!(
            requester.common.negotiate_info.mel_specification_sel,
            SpdmMelSpecification::empty()
        );
    };
    executor::block_on(future);
}

#[test]
fn test_case3_init_connection_rejects_algorithms_without_aead() {
    let future = async {
        let (mut rsp_config_info, rsp_provision_info) = rsp_create_info();
        let (req_config_info, req_provision_info) = req_create_info();
        // With no AEAD configured, the responder omits the AEAD structure from
        // ALGORITHMS even though ENCRYPT_CAP and MAC_CAP are negotiated.
        rsp_config_info.aead_algo = SpdmAeadAlgo::empty();

        let shared_buffer = SharedBuffer::new();
        let device_io_responder = Arc::new(Mutex::new(FakeSpdmDeviceIoReceve::new(Arc::new(
            shared_buffer,
        ))));
        let pcidoe_transport_encap = Arc::new(Mutex::new(PciDoeTransportEncap {}));

        secret::asym_sign::register(SECRET_ASYM_IMPL_INSTANCE.clone());
        secret::pqc_asym_sign::register(SECRET_PQC_ASYM_IMPL_INSTANCE.clone());

        let responder = responder::ResponderContext::new(
            device_io_responder,
            pcidoe_transport_encap,
            rsp_config_info,
            rsp_provision_info,
        );

        let pcidoe_transport_encap2 = Arc::new(Mutex::new(PciDoeTransportEncap {}));
        let shared_buffer = SharedBuffer::new();
        let device_io_requester = Arc::new(Mutex::new(FakeSpdmDeviceIo::new(
            Arc::new(shared_buffer),
            Arc::new(Mutex::new(responder)),
        )));

        let mut requester = RequesterContext::new(
            device_io_requester,
            pcidoe_transport_encap2,
            req_config_info,
            req_provision_info,
        );

        let mut transcript_vca = None;
        assert!(requester
            .init_connection(&mut transcript_vca)
            .await
            .is_err());
    };
    executor::block_on(future);
}
