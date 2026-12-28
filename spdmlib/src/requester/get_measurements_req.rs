// Copyright (c) 2020 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0 or MIT

use crate::crypto;
#[cfg(feature = "hashed-transcript-data")]
use crate::error::SPDM_STATUS_INVALID_STATE_LOCAL;
use crate::error::{
    SpdmResult, SPDM_STATUS_BUFFER_FULL, SPDM_STATUS_CRYPTO_ERROR, SPDM_STATUS_ERROR_PEER,
    SPDM_STATUS_INVALID_MSG_FIELD, SPDM_STATUS_INVALID_PARAMETER, SPDM_STATUS_NOT_READY_PEER,
    SPDM_STATUS_VERIF_FAIL,
};
use crate::message::*;
use crate::protocol::*;
use crate::requester::*;

impl RequesterContext {
    pub fn encode_spdm_measurement_record(
        &mut self,
        measurement_attributes: SpdmMeasurementAttributes,
        measurement_operation: SpdmMeasurementOperation,
        spdm_nonce_struct: Option<SpdmNonceStruct>,
        slot_id: u8,
        requester_context: &SpdmMeasurementContextStruct,
        buf: &mut [u8],
    ) -> SpdmResult<usize> {
        let mut writer = Writer::init(buf);
        let mut nonce = [0u8; SPDM_NONCE_SIZE];

        if let Some(n) = spdm_nonce_struct {
            nonce.copy_from_slice(&n.data)
        } else {
            crypto::rand::get_random(&mut nonce)?;
        }

        let request = SpdmMessage {
            header: SpdmMessageHeader {
                version: self.common.negotiate_info.spdm_version_sel,
                request_response_code: SpdmRequestResponseCode::SpdmRequestGetMeasurements,
            },
            payload: SpdmMessagePayload::SpdmGetMeasurementsRequest(
                SpdmGetMeasurementsRequestPayload {
                    measurement_attributes,
                    measurement_operation,
                    nonce: SpdmNonceStruct { data: nonce },
                    slot_id,
                    context: requester_context.clone(),
                },
            ),
        };
        request.spdm_encode(&mut self.common, &mut writer)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_spdm_measurement_record_response(
        &mut self,
        session_id: Option<u32>,
        slot_id: u8,
        measurement_attributes: SpdmMeasurementAttributes,
        measurement_operation: SpdmMeasurementOperation,
        requester_context: SpdmMeasurementContextStruct,
        content_changed: &mut Option<SpdmMeasurementContentChanged>,
        spdm_measurement_record_structure: &mut SpdmMeasurementRecordStructure,
        send_buffer: &[u8],
        receive_buffer: &[u8],
        transcript_meas: &mut Option<ManagedBufferM>,
    ) -> SpdmResult<u8> {
        self.common.runtime_info.need_measurement_signature =
            measurement_attributes.contains(SpdmMeasurementAttributes::SIGNATURE_REQUESTED);

        let mut reader = Reader::init(receive_buffer);
        match SpdmMessageHeader::read(&mut reader) {
            Some(message_header) => {
                if message_header.version != self.common.negotiate_info.spdm_version_sel {
                    return Err(SPDM_STATUS_INVALID_MSG_FIELD);
                }
                match message_header.request_response_code {
                    SpdmRequestResponseCode::SpdmResponseMeasurements => {
                        let measurements = SpdmMeasurementsResponsePayload::spdm_read(
                            &mut self.common,
                            &mut reader,
                        )
                        .ok_or(SPDM_STATUS_INVALID_MSG_FIELD)?;
                        if measurement_operation
                            == SpdmMeasurementOperation::SpdmMeasurementQueryTotalNumber
                            && measurements.measurement_record.number_of_blocks != 0
                        {
                            error!("measurement_operation == SpdmMeasurementOperation::SpdmMeasurementQueryTotalNumber &&
                            measurements.measurement_record.number_of_blocks != 0");
                            return Err(SPDM_STATUS_INVALID_MSG_FIELD);
                        }

                        // DSP0274: a GET_MEASUREMENTS that selects a single measurement
                        // index (Param2 other than 0x0 and 0xFF) is answered with exactly
                        // that one measurement block. Unchecked, a Responder can return a
                        // block for an index of its own choosing and the Requester reports
                        // it as the measurement that was asked for.
                        let measurement_index = measurement_operation.get_u8();
                        if measurement_index
                            != SpdmMeasurementOperation::SpdmMeasurementQueryTotalNumber.get_u8()
                            && measurement_index
                                != SpdmMeasurementOperation::SpdmMeasurementRequestAll.get_u8()
                            && (measurements.measurement_record.number_of_blocks != 1
                                || measurements.measurement_record.measurement_record_data[0]
                                    != measurement_index)
                        {
                            error!("!!! measurements : the measurement record does not hold the requested measurement index !!!\n");
                            return Err(SPDM_STATUS_INVALID_MSG_FIELD);
                        }

                        let used = reader.used();

                        debug!("!!! measurements : {:02x?}\n", measurements);

                        if self.common.negotiate_info.spdm_version_sel >= SpdmVersion::SpdmVersion12
                        {
                            self.common.runtime_info.content_changed = measurements.content_changed;
                            *content_changed = Some(measurements.content_changed);
                        } else {
                            *content_changed = None;
                        }

                        let signature_size = self.common.get_asym_sig_size() as usize;
                        let temp_used = used
                            - if self.common.runtime_info.need_measurement_signature {
                                signature_size
                            } else {
                                0
                            };

                        self.common.append_message_m(session_id, send_buffer)?;
                        self.common
                            .append_message_m(session_id, &receive_buffer[..temp_used])?;
                        if let Some(ret_message_m) = transcript_meas {
                            ret_message_m
                                .append_message(send_buffer)
                                .ok_or(SPDM_STATUS_BUFFER_FULL)?;
                            ret_message_m
                                .append_message(&receive_buffer[..temp_used])
                                .ok_or(SPDM_STATUS_BUFFER_FULL)?;

                            if measurement_attributes
                                .contains(SpdmMeasurementAttributes::SIGNATURE_REQUESTED)
                            {
                                if measurements.signature.as_ref().is_empty() {
                                    return Err(SPDM_STATUS_INVALID_MSG_FIELD);
                                } else {
                                    ret_message_m
                                        .append_message(measurements.signature.as_ref())
                                        .ok_or(SPDM_STATUS_BUFFER_FULL)?;
                                }
                            }
                        }

                        //verify context
                        if self.common.negotiate_info.spdm_version_sel >= SpdmVersion::SpdmVersion13
                            && measurements.requester_context.data != requester_context.data
                        {
                            return Err(SPDM_STATUS_INVALID_MSG_FIELD);
                        }
                        // verify signature
                        if measurement_attributes
                            .contains(SpdmMeasurementAttributes::SIGNATURE_REQUESTED)
                        {
                            if self
                                .verify_measurement_signature(
                                    slot_id,
                                    session_id,
                                    &measurements.signature,
                                )
                                .is_err()
                            {
                                error!("verify_measurement_signature fail");
                                self.common.reset_message_m(session_id);
                                return Err(SPDM_STATUS_VERIF_FAIL);
                            } else {
                                self.common.reset_message_m(session_id);
                                info!("verify_measurement_signature pass");
                            }
                        }

                        *spdm_measurement_record_structure = SpdmMeasurementRecordStructure {
                            ..measurements.measurement_record
                        };

                        match measurement_operation {
                            SpdmMeasurementOperation::SpdmMeasurementQueryTotalNumber => {
                                Ok(measurements.number_of_measurement)
                            }
                            SpdmMeasurementOperation::SpdmMeasurementRequestAll => {
                                Ok(measurements.measurement_record.number_of_blocks)
                            }
                            _ => Ok(measurements.measurement_record.number_of_blocks),
                        }
                    }
                    SpdmRequestResponseCode::SpdmResponseError => {
                        let status = self.spdm_handle_error_response_main(
                            session_id,
                            receive_buffer,
                            SpdmRequestResponseCode::SpdmRequestGetMeasurements,
                            SpdmRequestResponseCode::SpdmResponseMeasurements,
                        );
                        match status {
                            Err(status) => Err(status),
                            Ok(()) => Err(SPDM_STATUS_ERROR_PEER),
                        }
                    }
                    _ => Err(SPDM_STATUS_ERROR_PEER),
                }
            }
            None => Err(SPDM_STATUS_INVALID_MSG_FIELD),
        }
    }

    #[allow(clippy::too_many_arguments)]
    #[maybe_async::maybe_async]
    pub async fn send_spdm_measurement(
        &mut self,
        session_id: Option<u32>,
        slot_id: u8,
        spdm_measuremente_attributes: SpdmMeasurementAttributes,
        measurement_operation: SpdmMeasurementOperation,
        spdm_nonce_struct: Option<SpdmNonceStruct>,
        requester_context: &SpdmMeasurementContextStruct,
        transcript_meas: &mut Option<ManagedBufferM>,
        send_buffer: &mut [u8],
    ) -> SpdmResult<usize> {
        if transcript_meas.is_none() {
            *transcript_meas = Some(ManagedBufferM::default());
        }

        info!("!!! send measurement !!!");

        if slot_id >= SPDM_MAX_SLOT_NUMBER as u8 && slot_id != SPDM_PUB_KEY_SLOT_ID_MEASUREMENT {
            return Err(SPDM_STATUS_INVALID_PARAMETER);
        }

        self.common.reset_buffer_via_request_code(
            SpdmRequestResponseCode::SpdmRequestGetMeasurements,
            session_id,
        );

        let send_used = self.encode_spdm_measurement_record(
            spdm_measuremente_attributes,
            measurement_operation,
            spdm_nonce_struct,
            slot_id,
            requester_context,
            send_buffer,
        )?;
        self.send_message(session_id, &send_buffer[..send_used], false)
            .await?;
        Ok(send_used)
    }

    #[allow(clippy::too_many_arguments)]
    #[maybe_async::maybe_async]
    pub async fn receive_spdm_measurement(
        &mut self,
        session_id: Option<u32>,
        slot_id: u8,
        spdm_measuremente_attributes: SpdmMeasurementAttributes,
        measurement_operation: SpdmMeasurementOperation,
        requester_context: SpdmMeasurementContextStruct,
        content_changed: &mut Option<SpdmMeasurementContentChanged>,
        out_total_number: &mut u8,
        spdm_measurement_record_structure: &mut SpdmMeasurementRecordStructure,
        transcript_meas: &mut Option<ManagedBufferM>,
        send_buffer: &[u8],
    ) -> SpdmResult {
        info!("!!! receive measurement !!!");
        let mut receive_buffer = [0u8; config::MAX_SPDM_MSG_SIZE];
        let used = self
            .receive_message(session_id, &mut receive_buffer, true)
            .await?;

        let result = match self
            .spdm_handle_response_not_ready(
                session_id,
                SpdmRequestResponseCode::SpdmRequestGetMeasurements,
                &mut receive_buffer,
                used,
                true,
            )
            .await
        {
            Ok(used) => self.handle_spdm_measurement_record_response(
                session_id,
                slot_id,
                spdm_measuremente_attributes,
                measurement_operation,
                requester_context,
                content_changed,
                spdm_measurement_record_structure,
                send_buffer,
                &receive_buffer[..used],
                transcript_meas,
            ),
            Err(e) => Err(e),
        };

        if let Err(e) = &result {
            if *e != SPDM_STATUS_NOT_READY_PEER {
                self.common.reset_message_m(session_id);
                *transcript_meas = None;
            }
        }

        *out_total_number = result?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    #[maybe_async::maybe_async]
    pub async fn send_receive_spdm_measurement(
        &mut self,
        session_id: Option<u32>,
        slot_id: u8,
        spdm_measuremente_attributes: SpdmMeasurementAttributes,
        measurement_operation: SpdmMeasurementOperation,
        spdm_nonce_struct: Option<SpdmNonceStruct>,
        requester_context_struct: Option<SpdmMeasurementContextStruct>, // requester context, this is only used if spdm version >= 0x13
        content_changed: &mut Option<SpdmMeasurementContentChanged>, // out, None if spdm version < 0x12
        out_total_number: &mut u8, // out, total number when measurement_operation = SpdmMeasurementQueryTotalNumber
        //      number of blocks got measured.
        spdm_measurement_record_structure: &mut SpdmMeasurementRecordStructure, // out
        transcript_meas: &mut Option<ManagedBufferM>,                           // out
    ) -> SpdmResult {
        let requester_context = requester_context_struct.unwrap_or_default();
        let mut send_buffer = [0u8; config::MAX_SPDM_MSG_SIZE];
        let send_used = self
            .send_spdm_measurement(
                session_id,
                slot_id,
                spdm_measuremente_attributes,
                measurement_operation,
                spdm_nonce_struct,
                &requester_context,
                transcript_meas,
                &mut send_buffer,
            )
            .await?;
        self.receive_spdm_measurement(
            session_id,
            slot_id,
            spdm_measuremente_attributes,
            measurement_operation,
            requester_context,
            content_changed,
            out_total_number,
            spdm_measurement_record_structure,
            transcript_meas,
            &send_buffer[..send_used],
        )
        .await
    }

    #[cfg(feature = "hashed-transcript-data")]
    pub fn verify_measurement_signature(
        &self,
        slot_id: u8,
        session_id: Option<u32>,
        signature: &SpdmSignatureStruct,
    ) -> SpdmResult {
        let message_l1l2_hash = match session_id {
            None => {
                let ctx = self
                    .common
                    .runtime_info
                    .digest_context_l1l2
                    .as_ref()
                    .cloned()
                    .ok_or(SPDM_STATUS_CRYPTO_ERROR)?;
                crypto::hash::hash_ctx_finalize(ctx).ok_or(SPDM_STATUS_CRYPTO_ERROR)?
            }
            Some(session_id) => {
                let session = if let Some(s) = self.common.get_immutable_session_via_id(session_id)
                {
                    s
                } else {
                    return Err(SPDM_STATUS_INVALID_MSG_FIELD);
                };
                let ctx = session
                    .runtime_info
                    .digest_context_l1l2
                    .as_ref()
                    .cloned()
                    .ok_or(SPDM_STATUS_CRYPTO_ERROR)?;
                crypto::hash::hash_ctx_finalize(ctx).ok_or(SPDM_STATUS_CRYPTO_ERROR)?
            }
        };

        debug!("message_l1l2_hash - {:02x?}", message_l1l2_hash.as_ref());

        let (cert_chain_data_buf, der);
        if slot_id == SPDM_PUB_KEY_SLOT_ID_MEASUREMENT {
            let peer_pub_key = self
                .common
                .provision_info
                .peer_pub_key
                .as_ref()
                .ok_or(SPDM_STATUS_INVALID_PARAMETER)?;
            cert_chain_data_buf = peer_pub_key.data[..peer_pub_key.data_size as usize].to_vec();
            der = SpdmDer::SpdmDerPubKeyRfc7250(&cert_chain_data_buf);
        } else {
            if self.common.peer_info.peer_cert_chain[slot_id as usize].is_none() {
                error!("peer_cert_chain is not populated!\n");
                return Err(SPDM_STATUS_INVALID_PARAMETER);
            }
            let chain_ref = self.common.peer_info.peer_cert_chain[slot_id as usize]
                .as_ref()
                .ok_or(SPDM_STATUS_INVALID_PARAMETER)?;
            cert_chain_data_buf = chain_ref.data
                [(4usize + self.common.get_hash_size() as usize)..(chain_ref.data_size as usize)]
                .to_vec();
            der = SpdmDer::SpdmDerCertChain(&cert_chain_data_buf);
        }

        let mut message_sign = ManagedBuffer12Sign::default();
        if self.common.negotiate_info.spdm_version_sel >= SpdmVersion::SpdmVersion12 {
            message_sign.reset_message();
            message_sign
                .append_message(&self.common.get_signing_prefix_context())
                .ok_or(SPDM_STATUS_BUFFER_FULL)?;
            message_sign
                .append_message(&SPDM_VERSION_SIGNING_CONTEXT_ZEROPAD_6)
                .ok_or(SPDM_STATUS_BUFFER_FULL)?;
            message_sign
                .append_message(&SPDM_MEASUREMENTS_SIGN_CONTEXT)
                .ok_or(SPDM_STATUS_BUFFER_FULL)?;
            message_sign
                .append_message(message_l1l2_hash.as_ref())
                .ok_or(SPDM_STATUS_BUFFER_FULL)?;
        } else {
            error!("hashed-transcript-data is unsupported in SPDM 1.0/1.1 signing verification!\n");
            return Err(SPDM_STATUS_INVALID_STATE_LOCAL);
        }

        crypto::spdm_asym_verify(
            self.common.negotiate_info.base_hash_sel,
            self.common.negotiate_info.base_asym_sel,
            self.common.negotiate_info.pqc_asym_sel,
            der,
            message_sign.as_ref(),
            signature,
        )
    }

    #[cfg(not(feature = "hashed-transcript-data"))]
    pub fn verify_measurement_signature(
        &self,
        slot_id: u8,
        session_id: Option<u32>,
        signature: &SpdmSignatureStruct,
    ) -> SpdmResult {
        let mut message_l1l2 = ManagedBufferL1L2::default();

        if self.common.negotiate_info.spdm_version_sel >= SpdmVersion::SpdmVersion12 {
            let message_a = self.common.runtime_info.message_a.clone();
            message_l1l2
                .append_message(message_a.as_ref())
                .map_or_else(|| Err(SPDM_STATUS_BUFFER_FULL), |_| Ok(()))?;
        }

        match session_id {
            None => {
                message_l1l2
                    .append_message(self.common.runtime_info.message_m.as_ref())
                    .ok_or(SPDM_STATUS_BUFFER_FULL)?;
            }
            Some(session_id) => {
                let session = if let Some(s) = self.common.get_immutable_session_via_id(session_id)
                {
                    s
                } else {
                    return Err(SPDM_STATUS_INVALID_PARAMETER);
                };
                message_l1l2
                    .append_message(session.runtime_info.message_m.as_ref())
                    .ok_or(SPDM_STATUS_BUFFER_FULL)?;
            }
        }

        // we dont need create message hash for verify
        // we just print message hash for debug purpose
        debug!("message_l1l2 - {:02x?}", message_l1l2.as_ref());
        let message_l1l2_hash = crypto::hash::hash_all(
            self.common.negotiate_info.base_hash_sel,
            message_l1l2.as_ref(),
        )
        .ok_or(SPDM_STATUS_CRYPTO_ERROR)?;
        debug!("message_l1l2_hash - {:02x?}", message_l1l2_hash.as_ref());

        let (cert_chain_data_buf, der);
        if slot_id == SPDM_PUB_KEY_SLOT_ID_MEASUREMENT {
            let peer_pub_key = self
                .common
                .provision_info
                .peer_pub_key
                .as_ref()
                .ok_or(SPDM_STATUS_INVALID_PARAMETER)?;
            cert_chain_data_buf = peer_pub_key.data[..peer_pub_key.data_size as usize].to_vec();
            der = SpdmDer::SpdmDerPubKeyRfc7250(&cert_chain_data_buf);
        } else {
            if self.common.peer_info.peer_cert_chain[slot_id as usize].is_none() {
                error!("peer_cert_chain is not populated!\n");
                return Err(SPDM_STATUS_INVALID_PARAMETER);
            }
            let chain_ref = self.common.peer_info.peer_cert_chain[slot_id as usize]
                .as_ref()
                .ok_or(SPDM_STATUS_INVALID_PARAMETER)?;
            cert_chain_data_buf = chain_ref.data
                [(4usize + self.common.get_hash_size() as usize)..(chain_ref.data_size as usize)]
                .to_vec();
            der = SpdmDer::SpdmDerCertChain(&cert_chain_data_buf);
        }

        if self.common.negotiate_info.spdm_version_sel >= SpdmVersion::SpdmVersion12 {
            message_l1l2.reset_message();
            message_l1l2
                .append_message(&self.common.get_signing_prefix_context())
                .ok_or(SPDM_STATUS_BUFFER_FULL)?;
            message_l1l2
                .append_message(&SPDM_VERSION_SIGNING_CONTEXT_ZEROPAD_6)
                .ok_or(SPDM_STATUS_BUFFER_FULL)?;
            message_l1l2
                .append_message(&SPDM_MEASUREMENTS_SIGN_CONTEXT)
                .ok_or(SPDM_STATUS_BUFFER_FULL)?;
            message_l1l2
                .append_message(message_l1l2_hash.as_ref())
                .ok_or(SPDM_STATUS_BUFFER_FULL)?;
        }

        crypto::spdm_asym_verify(
            self.common.negotiate_info.base_hash_sel,
            self.common.negotiate_info.base_asym_sel,
            self.common.negotiate_info.pqc_asym_sel,
            der,
            message_l1l2.as_ref(),
            signature,
        )
    }
}
