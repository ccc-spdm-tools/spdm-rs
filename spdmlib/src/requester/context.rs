// Copyright (c) 2020, 2026 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0 or MIT

#[cfg(feature = "chunk-cap")]
use crate::common::SpdmCodec;
use crate::common::{self, SpdmDeviceIo, SpdmTransportEncap};
use crate::common::{ManagedBufferA, ST1};
use crate::config;
use crate::error::*;
#[cfg(any(feature = "chunk-cap", feature = "mut-auth"))]
use crate::message::*;
use crate::protocol::*;

#[cfg(feature = "chunk-cap")]
use codec::{Codec, Reader, Writer};
use spin::Mutex;
extern crate alloc;
use alloc::sync::Arc;
use core::ops::DerefMut;

pub struct RequesterContext {
    pub common: common::SpdmContext,
}

impl RequesterContext {
    pub fn new(
        device_io: Arc<Mutex<dyn SpdmDeviceIo + Send + Sync>>,
        transport_encap: Arc<Mutex<dyn SpdmTransportEncap + Send + Sync>>,
        config_info: common::SpdmConfigInfo,
        provision_info: common::SpdmProvisionInfo,
    ) -> Self {
        RequesterContext {
            common: common::SpdmContext::new(
                device_io,
                transport_encap,
                config_info,
                provision_info,
            ),
        }
    }

    #[maybe_async::maybe_async]
    pub async fn init_connection(
        &mut self,
        transcript_vca: &mut Option<ManagedBufferA>,
    ) -> SpdmResult {
        *transcript_vca = None;
        self.send_receive_spdm_version().await?;
        self.send_receive_spdm_capability().await?;
        self.send_receive_spdm_algorithm().await?;
        *transcript_vca = Some(self.common.runtime_info.message_a.clone());
        Ok(())
    }

    #[maybe_async::maybe_async]
    pub async fn start_session(
        &mut self,
        use_psk: bool,
        slot_id: u8,
        measurement_summary_hash_type: SpdmMeasurementSummaryHashType,
    ) -> SpdmResult<u32> {
        if !use_psk {
            let session_id = self
                .send_receive_spdm_key_exchange(slot_id, measurement_summary_hash_type)
                .await?;
            #[cfg(not(feature = "mut-auth"))]
            let req_slot_id: Option<u8> = None;
            #[cfg(feature = "mut-auth")]
            let req_slot_id = {
                if self
                    .common
                    .negotiate_info
                    .rsp_capabilities_sel
                    .contains(SpdmResponseCapabilityFlags::MUT_AUTH_CAP)
                    && self
                        .common
                        .negotiate_info
                        .req_capabilities_sel
                        .contains(SpdmRequestCapabilityFlags::MUT_AUTH_CAP)
                {
                    let session = self
                        .common
                        .get_session_via_id(session_id)
                        .ok_or(SPDM_STATUS_INVALID_MSG_FIELD)?;
                    let mut_auth_requested = session.get_mut_auth_requested();
                    if mut_auth_requested == SpdmKeyExchangeMutAuthAttributes::MUT_AUTH_REQ {
                        if self.common.runtime_info.get_local_used_cert_chain_slot_id()
                            < SPDM_MAX_SLOT_NUMBER as u8
                        {
                            Some(self.common.runtime_info.get_local_used_cert_chain_slot_id())
                        } else if self.common.runtime_info.get_local_used_cert_chain_slot_id()
                            == SPDM_PUB_KEY_SLOT_ID_KEY_EXCHANGE_RSP
                        {
                            Some(SPDM_PUB_KEY_SLOT_ID_FINISH)
                        } else {
                            None
                        }
                    } else {
                        self.session_based_mutual_authenticate(session_id).await?;
                        Some(self.common.runtime_info.get_local_used_cert_chain_slot_id())
                    }
                } else {
                    None
                }
            };

            self.send_receive_spdm_finish(req_slot_id, session_id)
                .await?;
            Ok(session_id)
        } else {
            let session_id = self
                .send_receive_spdm_psk_exchange(measurement_summary_hash_type, None)
                .await?;
            // When PSK_CAP_WITH_CONTEXT is negotiated, PSK_FINISH is required.
            if self
                .common
                .negotiate_info
                .rsp_capabilities_sel
                .contains(SpdmResponseCapabilityFlags::PSK_CAP_WITH_CONTEXT)
            {
                self.send_receive_spdm_psk_finish(session_id).await?;
            }
            Ok(session_id)
        }
    }

    #[maybe_async::maybe_async]
    pub async fn end_session(&mut self, session_id: u32) -> SpdmResult {
        self.send_receive_spdm_end_session(session_id).await
    }

    #[maybe_async::maybe_async]
    pub async fn send_message(
        &mut self,
        session_id: Option<u32>,
        send_buffer: &[u8],
        is_app_message: bool,
    ) -> SpdmResult {
        // A new request ends any RESPOND_IF_READY left over from a restored checkpoint.
        #[cfg(feature = "respond-if-ready")]
        {
            self.common.respond_if_ready = None;
        }

        // It also ends any chunk transfer left over from a restored checkpoint, so a
        // pending CHUNK_SEND_ACK of an abandoned large request is never resumed.
        #[cfg(feature = "chunk-cap")]
        if self.common.chunk_context.chunk_status != common::SpdmChunkStatus::Idle {
            self.common.chunk_context = common::SpdmChunkContext::default();
        }

        if self.common.negotiate_info.rsp_max_spdm_msg_size_sel != 0
            && send_buffer.len() > self.common.negotiate_info.rsp_max_spdm_msg_size_sel as usize
        {
            return Err(SPDM_STATUS_SEND_FAIL);
        }

        if send_buffer.len() > config::MAX_SPDM_MSG_SIZE {
            return Err(SPDM_STATUS_SEND_FAIL);
        }

        if is_app_message {
            self.send_single_message(session_id, send_buffer, is_app_message)
                .await
        } else if (self.common.negotiate_info.rsp_data_transfer_size_sel != 0
            && send_buffer.len() > self.common.negotiate_info.rsp_data_transfer_size_sel as usize)
            || send_buffer.len() > config::SPDM_SENDER_DATA_TRANSFER_SIZE
        {
            if self
                .common
                .negotiate_info
                .rsp_capabilities_sel
                .contains(SpdmResponseCapabilityFlags::CHUNK_CAP)
                && self
                    .common
                    .negotiate_info
                    .req_capabilities_sel
                    .contains(SpdmRequestCapabilityFlags::CHUNK_CAP)
                && self.common.negotiate_info.spdm_version_sel >= SpdmVersion::SpdmVersion12
            {
                // If the request is too large, we need to send it in chunks.
                #[cfg(feature = "chunk-cap")]
                {
                    self.common.chunk_req_handle =
                        self.common.chunk_req_handle.overflowing_add(1).0;
                    self.common.chunk_context.chunk_seq_num = 0;
                    self.common.chunk_context.chunk_message_size = send_buffer.len();
                    self.common.chunk_context.chunk_message_data[..send_buffer.len()]
                        .copy_from_slice(send_buffer);
                    self.common.chunk_context.transferred_size = 0;
                    self.common.chunk_context.chunk_status =
                        common::SpdmChunkStatus::ChunkSendAndAck;
                    self.common.chunk_context.response_pending = false;
                    self.common.chunk_context.session_id = session_id;
                    self.complete_large_request(session_id).await
                }
                #[cfg(not(feature = "chunk-cap"))]
                Err(SPDM_STATUS_SEND_FAIL)
            } else {
                error!("!!! send_message: chunking is not supported, resquest too large !!!\n");
                // If chunking is not supported, we cannot send the message.
                Err(SPDM_STATUS_SEND_FAIL)
            }
        } else {
            self.send_single_message(session_id, send_buffer, is_app_message)
                .await
        }
    }

    #[maybe_async::maybe_async]
    pub(crate) async fn send_single_message(
        &mut self,
        session_id: Option<u32>,
        send_buffer: &[u8],
        is_app_message: bool,
    ) -> SpdmResult {
        if (self.common.negotiate_info.rsp_data_transfer_size_sel != 0
            && send_buffer.len() > self.common.negotiate_info.rsp_data_transfer_size_sel as usize)
            || send_buffer.len() > config::SPDM_SENDER_DATA_TRANSFER_SIZE
        {
            return Err(SPDM_STATUS_SEND_FAIL);
        }

        if is_app_message && session_id.is_none() {
            return Err(SPDM_STATUS_SEND_FAIL);
        }

        let mut transport_buffer = [0u8; config::SENDER_BUFFER_SIZE];
        let used = if let Some(session_id) = session_id {
            self.common
                .encode_secured_message(
                    session_id,
                    send_buffer,
                    &mut transport_buffer,
                    true,
                    is_app_message,
                )
                .await?
        } else {
            self.common
                .encap(send_buffer, &mut transport_buffer)
                .await?
        };

        let mut device_io = self.common.device_io.lock();
        let device_io: &mut (dyn SpdmDeviceIo + Send + Sync) = device_io.deref_mut();

        device_io.send(Arc::new(&transport_buffer[..used])).await
    }

    #[maybe_async::maybe_async]
    pub async fn receive_message(
        &mut self,
        session_id: Option<u32>,
        receive_buffer: &mut [u8],
        crypto_request: bool,
    ) -> SpdmResult<usize> {
        info!("receive_message!\n");

        #[cfg(feature = "chunk-cap")]
        if self.common.chunk_context.chunk_status == common::SpdmChunkStatus::ChunkGetAndResponse {
            return self
                .complete_large_response(session_id, receive_buffer, crypto_request)
                .await;
        }

        #[cfg(not(feature = "chunk-cap"))]
        {
            self.receive_single_message(session_id, receive_buffer, crypto_request)
                .await
        }

        #[cfg(feature = "chunk-cap")]
        let len = if self.common.chunk_context.chunk_status
            == common::SpdmChunkStatus::ChunkSendAndAck
        {
            // A checkpoint taken while a CHUNK_SEND was outstanding resumes here with
            // that chunk's CHUNK_SEND_ACK: finish sending the large request first.
            // Checkpoints from before the ACK was marked pending show this as the
            // staged message still being the request (codes 0x80-0xFF); the last
            // ACK replaces it with the response.
            let request_staged = self.common.chunk_context.chunk_message_size > 1
                && self.common.chunk_context.chunk_message_data[1] & 0x80 != 0;
            if self.common.chunk_context.response_pending || request_staged {
                self.common.chunk_context.response_pending = true;
                self.complete_large_request(session_id).await?;
            }
            let response_size = self.common.chunk_context.transferred_size;
            receive_buffer[..response_size]
                .copy_from_slice(&self.common.chunk_context.chunk_message_data[..response_size]);
            self.common.chunk_context = common::SpdmChunkContext::default();
            Ok(response_size)
        } else {
            self.receive_single_message(session_id, receive_buffer, crypto_request)
                .await
        };

        #[cfg(feature = "chunk-cap")]
        {
            let mut reader = Reader::init(receive_buffer);
            match SpdmMessageHeader::read(&mut reader) {
                Some(message_header) => {
                    if message_header.request_response_code
                        == SpdmRequestResponseCode::SpdmResponseError
                    {
                        let spdm_message_general_payload =
                            SpdmMessageGeneralPayload::read(&mut reader);
                        if let Some(spdm_message_general_payload) = spdm_message_general_payload {
                            if spdm_message_general_payload.param1
                                == SpdmErrorCode::SpdmErrorLargeResponse.get_u8()
                            {
                                // The CAPABILITIES response itself may be chunked when the
                                // Requester queried SupportedAlgorithms (DSP0274 1.3, GET_
                                // CAPABILITIES Param1[0]); see DSP0274 clause on the Extended
                                // capabilities GET_CAPABILITIES request. At that point capability
                                // negotiation has not completed yet, so the negotiated *_sel
                                // flags are still empty. Fall back to the locally configured
                                // capability: the Requester only set Param1[0] when it advertised
                                // CHUNK_CAP, and a LargeResponse from the Responder implies the
                                // Responder supports chunking, so it is safe to proceed.
                                let req_chunk_cap =
                                    if self.common.negotiate_info.req_capabilities_sel.is_empty() {
                                        self.common
                                            .config_info
                                            .req_capabilities
                                            .contains(SpdmRequestCapabilityFlags::CHUNK_CAP)
                                    } else {
                                        self.common
                                            .negotiate_info
                                            .req_capabilities_sel
                                            .contains(SpdmRequestCapabilityFlags::CHUNK_CAP)
                                    };
                                // rsp_capabilities_sel is only meaningful once CAPABILITIES has
                                // been processed; before that, receiving LargeResponse is itself
                                // the Responder asserting chunk support.
                                let rsp_chunk_cap =
                                    self.common.negotiate_info.rsp_capabilities_sel.is_empty()
                                        || self
                                            .common
                                            .negotiate_info
                                            .rsp_capabilities_sel
                                            .contains(SpdmResponseCapabilityFlags::CHUNK_CAP);
                                if !req_chunk_cap || !rsp_chunk_cap {
                                    return Err(SPDM_STATUS_ERROR_PEER);
                                }
                                if message_header.version
                                    != self.common.negotiate_info.spdm_version_sel
                                    || message_header.version < SpdmVersion::SpdmVersion12
                                {
                                    return Err(SPDM_STATUS_INVALID_MSG_FIELD);
                                }
                                let handle = u8::read(&mut reader);
                                if let Some(handle) = handle {
                                    // Initialize the chunk context to receive large response
                                    self.common.chunk_rsp_handle = handle; // The handle of large response
                                    self.common.chunk_context.chunk_seq_num = 0;
                                    self.common.chunk_context.chunk_message_size = 0;
                                    self.common.chunk_context.chunk_message_data.fill(0);
                                    self.common.chunk_context.transferred_size = 0;
                                    self.common.chunk_context.chunk_status =
                                        common::SpdmChunkStatus::ChunkGetAndResponse;
                                    self.common.chunk_context.response_pending = false;
                                    self.common.chunk_context.session_id = session_id;
                                    self.complete_large_response(
                                        session_id,
                                        receive_buffer,
                                        crypto_request,
                                    )
                                    .await
                                } else {
                                    error!("!!! receive_large_response: handle not found !!!\n");
                                    Err(SPDM_STATUS_INVALID_MSG_SIZE)
                                }
                            } else {
                                // If the error is not a large response error, return the error for further process.
                                Ok(len?)
                            }
                        } else {
                            error!("!!! chunk send ack : spdm message general payload fail !!!\n");
                            Err(SPDM_STATUS_INVALID_MSG_SIZE)
                        }
                    } else {
                        // If the spdm message is not an error response, return the message.
                        Ok(len?)
                    }
                }
                None => {
                    // Receive message may receive app message, so return success even spdm message header is not found.
                    Ok(len?)
                }
            }
        }
    }

    #[maybe_async::maybe_async]
    async fn receive_single_message(
        &mut self,
        session_id: Option<u32>,
        receive_buffer: &mut [u8],
        crypto_request: bool,
    ) -> SpdmResult<usize> {
        let timeout: usize = if crypto_request {
            2usize
                .checked_shl(self.common.negotiate_info.rsp_ct_exponent_sel as u32)
                .unwrap_or(usize::MAX)
        } else {
            ST1
        };

        let mut transport_buffer = [0u8; config::RECEIVER_BUFFER_SIZE];

        let used = {
            let mut device_io = self.common.device_io.lock();
            let device_io: &mut (dyn SpdmDeviceIo + Send + Sync) = device_io.deref_mut();

            device_io
                .receive(Arc::new(Mutex::new(&mut transport_buffer)), timeout)
                .await
                .map_err(|_| SPDM_STATUS_RECEIVE_FAIL)?
        };

        if let Some(session_id) = session_id {
            self.common
                .decode_secured_message(
                    session_id,
                    &transport_buffer[..used],
                    &mut receive_buffer[..config::SPDM_DATA_TRANSFER_SIZE],
                )
                .await
        } else {
            self.common
                .decap(
                    &transport_buffer[..used],
                    &mut receive_buffer[..config::SPDM_DATA_TRANSFER_SIZE],
                )
                .await
        }
    }

    #[cfg(feature = "chunk-cap")]
    #[maybe_async::maybe_async]
    async fn complete_large_response(
        &mut self,
        session_id: Option<u32>,
        receive_buffer: &mut [u8],
        crypto_request: bool,
    ) -> SpdmResult<usize> {
        let result = if self.common.chunk_context.session_id != session_id {
            Err(SPDM_STATUS_INVALID_STATE_LOCAL)
        } else {
            self.receive_large_response(session_id, crypto_request)
                .await
                .and_then(|used| {
                    let output = receive_buffer
                        .get_mut(..used)
                        .ok_or(SPDM_STATUS_BUFFER_FULL)?;
                    output.copy_from_slice(&self.common.chunk_context.chunk_message_data[..used]);
                    Ok(used)
                })
        };
        self.common.chunk_rsp_handle = 0;
        self.common.chunk_context = common::SpdmChunkContext::default();
        result
    }

    #[cfg(feature = "chunk-cap")]
    #[maybe_async::maybe_async]
    async fn receive_large_response(
        &mut self,
        session_id: Option<u32>,
        crypto_request: bool,
    ) -> SpdmResult<usize> {
        loop {
            let mut send_buffer = [0u8; config::SENDER_BUFFER_SIZE];
            let mut writer = Writer::init(&mut send_buffer);

            let chunk_get_request = SpdmMessage {
                header: SpdmMessageHeader {
                    version: self.common.negotiate_info.spdm_version_sel,
                    request_response_code: SpdmRequestResponseCode::SpdmRequestChunkGet,
                },
                payload: SpdmMessagePayload::SpdmChunkGetRequest(SpdmChunkGetRequestPayload {
                    handle: self.common.chunk_rsp_handle,
                    chunk_seq_num: self.common.chunk_context.chunk_seq_num,
                }),
            };
            let used = chunk_get_request.spdm_encode(&mut self.common, &mut writer)?;
            if !self.common.chunk_context.response_pending {
                self.common.chunk_context.response_pending = true;
                self.send_single_message(session_id, &send_buffer[..used], false)
                    .await?;
            }

            let mut receive_buffer = [0u8; config::SPDM_DATA_TRANSFER_SIZE];
            let used = self
                .receive_single_message(session_id, &mut receive_buffer, crypto_request)
                .await?;

            self.handle_spdm_chunk_response(&receive_buffer[..used], session_id)
                .map_err(|_| SPDM_STATUS_RECEIVE_FAIL)?;
            self.common.chunk_context.response_pending = false;

            if self.common.chunk_context.transferred_size
                >= self.common.chunk_context.chunk_message_size
            {
                return Ok(self.common.chunk_context.transferred_size);
            }
        }
    }

    #[cfg(feature = "chunk-cap")]
    fn handle_spdm_chunk_response(
        &mut self,
        receive_buffer: &[u8],
        session_id: Option<u32>,
    ) -> SpdmResult {
        let offset_of_response_of_large_request_in_chunk_send_ack =
            if self.common.negotiate_info.spdm_version_sel >= SpdmVersion::SpdmVersion14 {
                SPDM_VERSION_1_4_OFFSET_OF_RESPONSE_OF_LARGE_REQUEST_IN_CHUNK_SEND_ACK
            } else {
                SPDM_VERSION_1_2_OFFSET_OF_RESPONSE_OF_LARGE_REQUEST_IN_CHUNK_SEND_ACK
            };
        let max_chunk_seq_num =
            if self.common.negotiate_info.spdm_version_sel >= SpdmVersion::SpdmVersion14 {
                u32::MAX
            } else {
                u16::MAX as u32
            };
        let mut reader = Reader::init(receive_buffer);

        match SpdmMessageHeader::read(&mut reader) {
            Some(message_header) => {
                if message_header.version != self.common.negotiate_info.spdm_version_sel {
                    return Err(SPDM_STATUS_INVALID_MSG_FIELD);
                }
                match message_header.request_response_code {
                    SpdmRequestResponseCode::SpdmResponseChunkResponse => {
                        let chunk_response =
                            SpdmChunkResponsePayload::spdm_read(&mut self.common, &mut reader);
                        if let Some(chunk_response) = chunk_response {
                            if chunk_response.handle != self.common.chunk_rsp_handle {
                                error!("!!! receive_large_response: handle mismatch !!!\n");
                                return Err(SPDM_STATUS_INVALID_MSG_FIELD);
                            }
                            if chunk_response.chunk_seq_num == 0
                                && self.common.chunk_context.chunk_seq_num == 0
                            {
                                if chunk_response.chunk_size < (config::SPDM_MIN_DATA_TRANSFER_SIZE -
                                    SPDM_VERSION_1_2_OFFSET_OF_SPDM_CHUNK_IN_FIRST_CHUNK_RESPONSE) as u32
                                {
                                    error!("!!! receive_large_response: chunk size too small !!!\n");
                                    return Err(SPDM_STATUS_INVALID_MSG_FIELD);
                                };
                                if let Some(large_message_size) = chunk_response.large_message_size
                                {
                                    if large_message_size > config::MAX_SPDM_MSG_SIZE as u32 {
                                        error!("!!! receive_large_response: large message size exceeds max size !!!\n");
                                        return Err(SPDM_STATUS_INVALID_MSG_FIELD);
                                    }
                                    // Check the large message size. Since the large message could be chunked because it
                                    // is in last chunk ack message, so it could be smaller than min data transfer size.
                                    if large_message_size
                                        < (config::SPDM_MIN_DATA_TRANSFER_SIZE
                                            - offset_of_response_of_large_request_in_chunk_send_ack)
                                            as u32
                                    {
                                        error!("!!! receive_large_response: large message size too small !!!\n");
                                        return Err(SPDM_STATUS_INVALID_MSG_FIELD);
                                    }

                                    // Early check whether large message size is too large to be received in chunks.
                                    let data_transfer_size = config::SPDM_DATA_TRANSFER_SIZE;
                                    let max_large_response_size = (data_transfer_size
                                        - SPDM_VERSION_1_2_OFFSET_OF_SPDM_CHUNK_IN_CHUNK_RESPONSE)
                                        * (u16::MAX as usize - 1)
                                        + data_transfer_size
                                        - offset_of_response_of_large_request_in_chunk_send_ack;
                                    if large_message_size as usize > max_large_response_size {
                                        error!("!!! receive_large_response: request too large to receive in chunks !!!\n");
                                        return Err(SPDM_STATUS_INVALID_MSG_FIELD);
                                    }

                                    self.common.chunk_context.chunk_message_size =
                                        large_message_size as usize;
                                } else {
                                    error!("!!! receive_large_response: large message size not found !!!\n");
                                    return Err(SPDM_STATUS_INVALID_MSG_FIELD);
                                };
                                self.common.chunk_context.chunk_seq_num += 1;
                            } else if chunk_response.chunk_seq_num
                                == self.common.chunk_context.chunk_seq_num
                            {
                                if chunk_response.chunk_size
                                    < (config::SPDM_MIN_DATA_TRANSFER_SIZE
                                        - SPDM_VERSION_1_2_OFFSET_OF_SPDM_CHUNK_IN_CHUNK_RESPONSE)
                                        as u32
                                    && !chunk_response
                                        .response_attributes
                                        .contains(SpdmChunkSenderAttributes::LAST_CHUNK)
                                {
                                    error!(
                                        "!!! receive_large_response: chunk size too small !!!\n"
                                    );
                                    return Err(SPDM_STATUS_INVALID_MSG_FIELD);
                                };
                                if self.common.chunk_context.chunk_seq_num < max_chunk_seq_num {
                                    self.common.chunk_context.chunk_seq_num += 1;
                                } else {
                                    error!(
                                        "!!! receive_large_response: chunk seq num overflow !!!\n"
                                    );
                                    return Err(SPDM_STATUS_INVALID_MSG_FIELD);
                                }
                            } else {
                                error!("!!! receive_large_response: chunk seq num mismatch !!!\n");
                                return Err(SPDM_STATUS_INVALID_MSG_FIELD);
                            }
                            if chunk_response
                                .response_attributes
                                .contains(SpdmChunkSenderAttributes::LAST_CHUNK)
                            {
                                if self.common.chunk_context.transferred_size
                                    != self.common.chunk_context.chunk_message_size
                                {
                                    error!("!!! receive_large_response: last chunk received but response size not match !!!\n");
                                    return Err(SPDM_STATUS_INVALID_MSG_FIELD);
                                }
                            } else if self.common.chunk_context.transferred_size
                                >= self.common.chunk_context.chunk_message_size
                            {
                                error!("!!! receive_large_response: transferred size reaches response size without last chunk not received !!!\n");
                                return Err(SPDM_STATUS_ERROR_PEER);
                            }
                        } else {
                            error!("!!! receive_large_response: invalid chunk response !!!\n");
                            return Err(SPDM_STATUS_INVALID_MSG_FIELD);
                        };
                        Ok(())
                    }
                    SpdmRequestResponseCode::SpdmResponseError => self
                        .spdm_handle_error_response_main(
                            session_id,
                            receive_buffer,
                            SpdmRequestResponseCode::SpdmRequestChunkSend,
                            SpdmRequestResponseCode::SpdmResponseChunkSendAck,
                        ),
                    _ => Err(SPDM_STATUS_ERROR_PEER),
                }
            }
            None => Err(SPDM_STATUS_INVALID_MSG_FIELD),
        }
    }

    /// Send the large request staged in the chunk context, or finish sending it after
    /// a checkpoint restore. The chunk state is cleared on failure.
    #[cfg(feature = "chunk-cap")]
    #[maybe_async::maybe_async]
    async fn complete_large_request(&mut self, session_id: Option<u32>) -> SpdmResult {
        let result = if self.common.chunk_context.session_id != session_id {
            Err(SPDM_STATUS_INVALID_STATE_LOCAL)
        } else {
            self.send_large_request(session_id).await
        };
        if result.is_err() {
            self.common.chunk_context = common::SpdmChunkContext::default();
        }
        result
    }

    #[cfg(feature = "chunk-cap")]
    #[maybe_async::maybe_async]
    async fn send_large_request(&mut self, session_id: Option<u32>) -> SpdmResult {
        // Check and fail if the request is so large that it cannot be send in chunks
        let data_transfer_size = core::cmp::min(
            config::SPDM_SENDER_DATA_TRANSFER_SIZE,
            self.common.negotiate_info.rsp_data_transfer_size_sel as usize,
        );
        let max_large_request_size = (data_transfer_size
            - SPDM_VERSION_1_2_OFFSET_OF_SPDM_CHUNK_IN_CHUNK_SEND)
            * (u16::MAX as usize - 1)
            + data_transfer_size
            - SPDM_VERSION_1_2_OFFSET_OF_SPDM_CHUNK_IN_FIRST_CHUNK_SEND;
        if self.common.chunk_context.chunk_message_size > max_large_request_size {
            error!("!!! send_large_request: request too large to send in chunks !!!\n");
            return Err(SPDM_STATUS_SEND_FAIL);
        }

        loop {
            // With an ACK pending, the last CHUNK_SEND (already counted in
            // transferred_size) went out before a checkpoint: consume its ACK
            // instead of sending the chunk again.
            if !self.common.chunk_context.response_pending {
                if self.common.chunk_context.transferred_size
                    >= self.common.chunk_context.chunk_message_size
                {
                    break;
                }

                let mut send_buffer = [0u8; config::SENDER_BUFFER_SIZE];
                let mut writer = Writer::init(&mut send_buffer);

                let chunk_seq_num = self.common.chunk_context.chunk_seq_num;
                let max_chunk_size = if chunk_seq_num == 0 {
                    data_transfer_size - SPDM_VERSION_1_2_OFFSET_OF_SPDM_CHUNK_IN_FIRST_CHUNK_SEND
                } else {
                    data_transfer_size - SPDM_VERSION_1_2_OFFSET_OF_SPDM_CHUNK_IN_CHUNK_SEND
                };
                let remaining_bytes = self.common.chunk_context.chunk_message_size
                    - self.common.chunk_context.transferred_size;
                let (chunk_sender_attributes, chunk_size) = if remaining_bytes > max_chunk_size {
                    (SpdmChunkSenderAttributes::default(), max_chunk_size as u32)
                } else {
                    (
                        SpdmChunkSenderAttributes::LAST_CHUNK,
                        remaining_bytes as u32,
                    )
                };
                let large_message_size = if chunk_seq_num == 0 {
                    Some(self.common.chunk_context.chunk_message_size as u32)
                } else {
                    None
                };

                let request = SpdmMessage {
                    header: SpdmMessageHeader {
                        version: self.common.negotiate_info.spdm_version_sel,
                        request_response_code: SpdmRequestResponseCode::SpdmRequestChunkSend,
                    },
                    payload: SpdmMessagePayload::SpdmChunkSendRequest(
                        SpdmChunkSendRequestPayload {
                            chunk_sender_attributes,
                            handle: self.common.chunk_req_handle,
                            chunk_seq_num,
                            chunk_size,
                            large_message_size,
                        },
                    ),
                };
                let send_used = request.spdm_encode(&mut self.common, &mut writer)?;

                // Mark the ACK pending before sending, so that a checkpoint taken
                // by the send path resumes by consuming the supplied ACK.
                self.common.chunk_context.response_pending = true;
                self.send_single_message(session_id, &send_buffer[..send_used], false)
                    .await?;
            }

            let mut receive_buffer = [0u8; config::SPDM_DATA_TRANSFER_SIZE];
            let used = self
                .receive_single_message(session_id, &mut receive_buffer, false)
                .await?;

            let mut early_error_detected = false;
            self.handle_spdm_chunk_send_ack_response(
                &receive_buffer[..used],
                &mut early_error_detected,
            )
            .map_err(|_| SPDM_STATUS_SEND_FAIL)?;
            self.common.chunk_context.response_pending = false;
            if early_error_detected {
                // Early error detected and been saved to chunk_context, stop sending chunks.
                break;
            }
        }

        Ok(())
    }

    #[cfg(feature = "chunk-cap")]
    fn handle_spdm_chunk_send_ack_response(
        &mut self,
        receive_buffer: &[u8],
        early_error_detected: &mut bool,
    ) -> SpdmResult {
        let max_chunk_seq_num =
            if self.common.negotiate_info.spdm_version_sel >= SpdmVersion::SpdmVersion14 {
                u32::MAX
            } else {
                u16::MAX as u32
            };
        let mut reader = Reader::init(receive_buffer);
        match SpdmMessageHeader::read(&mut reader) {
            Some(message_header) => {
                if message_header.version != self.common.negotiate_info.spdm_version_sel {
                    return Err(SPDM_STATUS_INVALID_MSG_FIELD);
                }
                match message_header.request_response_code {
                    SpdmRequestResponseCode::SpdmResponseChunkSendAck => {
                        let chunk_send_ack = SpdmChunkSendAckResponsePayload::spdm_read(
                            &mut self.common,
                            &mut reader,
                        );
                        if let Some(chunk_send_ack) = chunk_send_ack {
                            if chunk_send_ack
                                .chunk_receiver_attributes
                                .contains(SpdmChunkReceiverAttributes::EARLY_ERROR_DETECTED)
                            {
                                let mut reader = Reader::init(
                                    &self.common.chunk_context.chunk_message_data
                                        [..chunk_send_ack.response_to_large_request_size],
                                );
                                return match SpdmMessageHeader::read(&mut reader) {
                                    Some(message_header) => {
                                        if message_header.request_response_code
                                            == SpdmRequestResponseCode::SpdmResponseError
                                            && message_header.version
                                                == self.common.negotiate_info.spdm_version_sel
                                        {
                                            // The trailer length is device-controlled; a
                                            // 2-3 byte trailer must fail cleanly, not panic.
                                            let Some(spdm_message_general_payload) =
                                                SpdmMessageGeneralPayload::read(&mut reader)
                                            else {
                                                error!("!!! chunk send ack : early error detected but truncated error payload !!!\n");
                                                return Err(SPDM_STATUS_INVALID_MSG_SIZE);
                                            };
                                            if spdm_message_general_payload.param1
                                                != SpdmErrorCode::SpdmErrorLargeResponse.get_u8()
                                            {
                                                *early_error_detected = true;
                                                Ok(())
                                            } else {
                                                error!("!!! chunk send ack : early error detected but invalid error payload !!!\n");
                                                return Err(SPDM_STATUS_INVALID_MSG_FIELD);
                                            }
                                        } else {
                                            error!("!!! chunk send ack : early error detected but payload is not an error response !!!\n");
                                            Err(SPDM_STATUS_INVALID_MSG_FIELD)
                                        }
                                    }
                                    None => {
                                        error!("!!! chunk send ack : early error detected but invalid message received !!!\n");
                                        Err(SPDM_STATUS_INVALID_MSG_SIZE)
                                    }
                                };
                            }
                            if chunk_send_ack.handle != self.common.chunk_req_handle {
                                error!("!!! chunk send ack : handle mismatch !!!\n");
                                return Err(SPDM_STATUS_INVALID_MSG_FIELD);
                            }
                            if chunk_send_ack.chunk_seq_num
                                != self.common.chunk_context.chunk_seq_num
                            {
                                error!("!!! chunk send ack : chunk seq num mismatch !!!\n");
                                return Err(SPDM_STATUS_INVALID_MSG_FIELD);
                            } else {
                                assert!(
                                    self.common.chunk_context.chunk_seq_num < max_chunk_seq_num
                                );
                                self.common.chunk_context.chunk_seq_num += 1;
                            }
                            Ok(())
                        } else {
                            error!("!!! chunk send ack : fail !!!\n");
                            Err(SPDM_STATUS_INVALID_MSG_FIELD)
                        }
                    }
                    SpdmRequestResponseCode::SpdmResponseError => {
                        let spdm_message_general_payload =
                            SpdmMessageGeneralPayload::read(&mut reader);
                        if let Some(spdm_message_general_payload) = spdm_message_general_payload {
                            if spdm_message_general_payload.param1
                                == SpdmErrorCode::SpdmErrorLargeResponse.get_u8()
                            {
                                // Store the large response error and let receive message to handle
                                let len = receive_buffer.len();
                                if len > config::RECEIVER_BUFFER_SIZE {
                                    error!("!!! chunk send ack : received large response error with unexpected size !!!\n");
                                    return Err(SPDM_STATUS_INVALID_MSG_FIELD);
                                }
                                self.common.chunk_context.chunk_message_data[..len]
                                    .copy_from_slice(&receive_buffer[..len]);
                                self.common.chunk_context.chunk_message_size = len;
                                self.common.chunk_context.transferred_size = len;
                                Ok(())
                            } else {
                                error!("!!! chunk send ack : error response received but error is not large response for chunk send !!!\n");
                                Err(SPDM_STATUS_INVALID_MSG_FIELD)
                            }
                        } else {
                            error!("!!! chunk send ack : spdm message general payload fail !!!\n");
                            Err(SPDM_STATUS_INVALID_MSG_FIELD)
                        }
                    }
                    _ => Err(SPDM_STATUS_ERROR_PEER),
                }
            }
            None => Err(SPDM_STATUS_ERROR_PEER),
        }
    }
}
