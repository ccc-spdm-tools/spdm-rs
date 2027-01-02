// Copyright (c) 2027 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0 or MIT

// A device hosts several TDIs. Each request must reach the one which its INTERFACE_ID addresses.

use codec::{Codec, Writer};
use spdmlib::error::{SpdmResult, SPDM_STATUS_INVALID_MSG_FIELD};
use spdmlib::message::{VendorDefinedReqPayloadStruct, MAX_SPDM_VENDOR_DEFINED_PAYLOAD_SIZE};
use std::sync::Mutex;
use tdisp::pci_tdisp::*;
use tdisp::pci_tdisp_responder::pci_tdisp_rsp_bind_p2p_stream_request::{
    self, PciTdispDeviceBindP2pStream,
};
use tdisp::pci_tdisp_responder::pci_tdisp_rsp_device_interface_report::{
    self, PciTdispDeviceInterfaceReport,
};
use tdisp::pci_tdisp_responder::pci_tdisp_rsp_device_interface_state::{
    self, PciTdispDeviceInterfaceState,
};
use tdisp::pci_tdisp_responder::pci_tdisp_rsp_dispatcher::pci_tdisp_rsp_dispatcher;
use tdisp::pci_tdisp_responder::pci_tdisp_rsp_lock_interface_request::{
    self, PciTdispDeviceLockInterface,
};
use tdisp::pci_tdisp_responder::pci_tdisp_rsp_set_mmio_attribute_request::{
    self, PciTdispDeviceSetMmioAttribute,
};
use tdisp::pci_tdisp_responder::pci_tdisp_rsp_start_interface_request::{
    self, PciTdispDeviceStartInterface,
};
use tdisp::pci_tdisp_responder::pci_tdisp_rsp_stop_interface_request::{
    self, PciTdispDeviceStopInterface,
};
use tdisp::pci_tdisp_responder::pci_tdisp_rsp_tdisp_capabilities::{
    self, PciTdispDeviceCapabilities,
};
use tdisp::pci_tdisp_responder::pci_tdisp_rsp_tdisp_error::{self, PciTdispDeviceError};
use tdisp::pci_tdisp_responder::pci_tdisp_rsp_tdisp_version::{self, PciTdispDeviceVersion};
use tdisp::pci_tdisp_responder::pci_tdisp_rsp_unbind_p2p_stream_request::{
    self, PciTdispDeviceUnBindP2pStream,
};

const TDI_A: u16 = 0xbee0;
const TDI_B: u16 = 0xbee1;
const NOT_HOSTED: u16 = 0xbeef;

static TDI_STATES: Mutex<[(u16, TdiState); 2]> = Mutex::new([
    (TDI_A, TdiState::CONFIG_UNLOCKED),
    (TDI_B, TdiState::CONFIG_UNLOCKED),
]);

fn interface(requester_id: u16) -> InterfaceId {
    InterfaceId {
        function_id: FunctionId {
            requester_id,
            requester_segment: 0,
            requester_segment_valid: false,
        },
    }
}

// Runs the function on the state of the addressed TDI.
fn with_tdi(
    interface_id: &InterfaceId,
    tdisp_error_code: &mut Option<TdispErrorCode>,
    f: impl FnOnce(&mut TdiState),
) -> SpdmResult {
    let mut states = TDI_STATES.lock().unwrap();
    match states
        .iter_mut()
        .find(|(requester_id, _)| interface(*requester_id) == *interface_id)
    {
        Some((_, state)) => f(state),
        None => *tdisp_error_code = Some(TdispErrorCode::INVALID_INTERFACE),
    }
    Ok(())
}

fn register_device() {
    pci_tdisp_rsp_tdisp_version::register(PciTdispDeviceVersion {
        pci_tdisp_device_version_cb: |_, interface_id, count, entry| {
            let mut error_code = None;
            with_tdi(interface_id, &mut error_code, |_| {})?;
            if error_code.is_some() {
                return Err(SPDM_STATUS_INVALID_MSG_FIELD);
            }
            *count = 1;
            entry[0] = VERSION;
            Ok(())
        },
    });
    pci_tdisp_rsp_tdisp_capabilities::register(PciTdispDeviceCapabilities {
        pci_tdisp_device_capabilities_cb: |_, _, interface_id, _, _, _, _, _, _, error_code| {
            with_tdi(interface_id, error_code, |_| {})
        },
    });
    pci_tdisp_rsp_lock_interface_request::register(PciTdispDeviceLockInterface {
        pci_tdisp_device_lock_interface_cb: |_, _, _, _, _, interface_id, _, error_code| {
            with_tdi(interface_id, error_code, |state| {
                *state = TdiState::CONFIG_LOCKED
            })
        },
    });
    pci_tdisp_rsp_device_interface_report::register(PciTdispDeviceInterfaceReport {
        pci_tdisp_device_interface_report_cb: |_, interface_id, _, report_size, error_code| {
            with_tdi(interface_id, error_code, |_| *report_size = 16)
        },
    });
    pci_tdisp_rsp_device_interface_state::register(PciTdispDeviceInterfaceState {
        pci_tdisp_device_interface_state_cb: |_, interface_id, tdi_state, error_code| {
            with_tdi(interface_id, error_code, |state| *tdi_state = *state)
        },
    });
    pci_tdisp_rsp_start_interface_request::register(PciTdispDeviceStartInterface {
        pci_tdisp_device_start_interface_cb: |_, _, interface_id, error_code| {
            with_tdi(interface_id, error_code, |state| *state = TdiState::RUN)
        },
    });
    pci_tdisp_rsp_stop_interface_request::register(PciTdispDeviceStopInterface {
        pci_tdisp_device_stop_interface_cb: |_, interface_id, error_code| {
            with_tdi(interface_id, error_code, |state| {
                *state = TdiState::CONFIG_UNLOCKED
            })
        },
    });
    pci_tdisp_rsp_bind_p2p_stream_request::register(PciTdispDeviceBindP2pStream {
        pci_tdisp_device_bind_p2p_stream_cb: |_, _, interface_id, error_code| {
            with_tdi(interface_id, error_code, |_| {})
        },
    });
    pci_tdisp_rsp_unbind_p2p_stream_request::register(PciTdispDeviceUnBindP2pStream {
        pci_tdisp_device_unbind_p2p_stream_cb: |_, _, interface_id, error_code| {
            with_tdi(interface_id, error_code, |_| {})
        },
    });
    pci_tdisp_rsp_set_mmio_attribute_request::register(PciTdispDeviceSetMmioAttribute {
        pci_tdisp_device_set_mmio_attribute_cb: |_, _, interface_id, error_code| {
            with_tdi(interface_id, error_code, |_| {})
        },
    });
    pci_tdisp_rsp_tdisp_error::register(PciTdispDeviceError {
        pci_tdisp_device_error_cb: |_, _| Ok(()),
    });
}

const VERSION: TdispVersion = TdispVersion {
    major_version: 1,
    minor_version: 0,
};

fn header(message_type: TdispRequestResponseCode, requester_id: u16) -> TdispMessageHeader {
    TdispMessageHeader {
        tdisp_version: VERSION,
        message_type,
        interface_id: interface(requester_id),
    }
}

// Sends the request and returns the payload of the response.
fn send(request: &dyn Fn(&mut Writer) -> usize) -> SpdmResult<Vec<u8>> {
    let mut payload = VendorDefinedReqPayloadStruct {
        req_length: 0,
        vendor_defined_req_payload: [0u8; MAX_SPDM_VENDOR_DEFINED_PAYLOAD_SIZE],
    };
    payload.req_length = request(&mut Writer::init(&mut payload.vendor_defined_req_payload)) as u32;

    let response = pci_tdisp_rsp_dispatcher(0, Some(0xffff_ffff), &vendor_id(), &payload)?;
    Ok(response.vendor_defined_rsp_payload[..response.rsp_length as usize].to_vec())
}

// Checks that the TDI answers the request and that a request for another device is refused.
fn check(
    requester_id: u16,
    message_type: TdispRequestResponseCode,
    response_type: TdispRequestResponseCode,
    body: &dyn Fn(TdispMessageHeader, &mut Writer) -> usize,
) {
    let response = send(&|writer| body(header(message_type, requester_id), writer)).unwrap();
    let response_header = TdispMessageHeader::read_bytes(&response).unwrap();
    assert_eq!(response_header.message_type, response_type);
    assert_eq!(response_header.interface_id, interface(requester_id));

    let response = send(&|writer| body(header(message_type, NOT_HOSTED), writer)).unwrap();
    let error = RspTdispError::read_bytes(&response).unwrap();
    assert_eq!(error.error_code, TdispErrorCode::INVALID_INTERFACE);
    assert_eq!(error.message_header.interface_id, interface(NOT_HOSTED));
}

fn states() -> (TdiState, TdiState) {
    let states = TDI_STATES.lock().unwrap();
    (states[0].1, states[1].1)
}

#[test]
fn test_requests_reach_the_addressed_interface() {
    use TdispRequestResponseCode::*;

    register_device();

    let response = send(&|writer| {
        ReqGetTdispVersion {
            interface_id: interface(TDI_B),
        }
        .encode(writer)
        .unwrap()
    })
    .unwrap();
    assert_eq!(
        RspTdispVersion::read_bytes(&response).unwrap().interface_id,
        interface(TDI_B)
    );
    assert!(send(&|writer| {
        ReqGetTdispVersion {
            interface_id: interface(NOT_HOSTED),
        }
        .encode(writer)
        .unwrap()
    })
    .is_err());

    check(
        TDI_B,
        GET_TDISP_CAPABILITIES,
        TDISP_CAPABILITIES,
        &|message_header, writer| {
            ReqGetTdispCapabilities {
                message_header,
                tsm_caps: 0,
            }
            .encode(writer)
            .unwrap()
        },
    );

    let lock = |message_header, writer: &mut Writer| {
        ReqLockInterfaceRequest {
            message_header,
            flags: LockInterfaceFlag::empty(),
            default_stream_id: 0,
            mmio_reporting_offset: 0,
            bind_p2p_address_mask: 0,
        }
        .encode(writer)
        .unwrap()
    };
    check(
        TDI_B,
        LOCK_INTERFACE_REQUEST,
        LOCK_INTERFACE_RESPONSE,
        &lock,
    );
    assert_eq!(
        states(),
        (TdiState::CONFIG_UNLOCKED, TdiState::CONFIG_LOCKED)
    );

    check(
        TDI_B,
        GET_DEVICE_INTERFACE_REPORT,
        DEVICE_INTERFACE_REPORT,
        &|message_header, writer| {
            ReqGetDeviceInterfaceReport {
                message_header,
                offset: 0,
                length: 16,
            }
            .encode(writer)
            .unwrap()
        },
    );

    check(
        TDI_B,
        START_INTERFACE_REQUEST,
        START_INTERFACE_RESPONSE,
        &|message_header, writer| {
            ReqStartInterfaceRequest {
                message_header,
                start_interface_nonce: [0u8; START_INTERFACE_NONCE_LEN],
            }
            .encode(writer)
            .unwrap()
        },
    );
    assert_eq!(states(), (TdiState::CONFIG_UNLOCKED, TdiState::RUN));

    for (requester_id, state) in [(TDI_A, TdiState::CONFIG_UNLOCKED), (TDI_B, TdiState::RUN)] {
        let response = send(&|writer| {
            ReqGetDeviceInterfaceState {
                message_header: header(GET_DEVICE_INTERFACE_STATE, requester_id),
            }
            .encode(writer)
            .unwrap()
        })
        .unwrap();
        let response = RspDeviceInterfaceState::read_bytes(&response).unwrap();
        assert_eq!(
            response.message_header.interface_id,
            interface(requester_id)
        );
        assert_eq!(response.tdi_state, state);
    }

    check(
        TDI_B,
        BIND_P2P_STREAM_REQUEST,
        BIND_P2P_STREAM_RESPONSE,
        &|message_header, writer| {
            ReqBindP2PStreamRequest {
                message_header,
                p2p_stream_id: 1,
            }
            .encode(writer)
            .unwrap()
        },
    );
    check(
        TDI_B,
        UNBIND_P2P_STREAM_REQUEST,
        UNBIND_P2P_STREAM_RESPONSE,
        &|message_header, writer| {
            ReqUnBindP2PStreamRequest {
                message_header,
                p2p_stream_id: 1,
            }
            .encode(writer)
            .unwrap()
        },
    );
    check(
        TDI_B,
        SET_MMIO_ATTRIBUTE_REQUEST,
        SET_MMIO_ATTRIBUTE_RESPONSE,
        &|message_header, writer| {
            ReqSetMmioAttributeRequest {
                message_header,
                mmio_range: TdispMmioRange::default(),
            }
            .encode(writer)
            .unwrap()
        },
    );

    // Stopping one TDI leaves the other one alone.
    check(
        TDI_A,
        LOCK_INTERFACE_REQUEST,
        LOCK_INTERFACE_RESPONSE,
        &lock,
    );
    check(
        TDI_A,
        STOP_INTERFACE_REQUEST,
        STOP_INTERFACE_RESPONSE,
        &|message_header, writer| {
            ReqStopInterfaceRequest { message_header }
                .encode(writer)
                .unwrap()
        },
    );
    assert_eq!(states(), (TdiState::CONFIG_UNLOCKED, TdiState::RUN));
}
