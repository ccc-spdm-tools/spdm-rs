// Copyright (c) 2020 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0 or MIT

use crate::common::session::SpdmSession;
#[cfg(feature = "hashed-transcript-data")]
use crate::common::ManagedBuffer12Sign;
use crate::common::SecuredMessageVersion;
use crate::common::SpdmCodec;
use crate::common::SpdmConnectionState;
use crate::common::SpdmTransportEncap;
use crate::common::{secured_message_version_has_aead_limit, SMVersionSelOpaque};
use crate::crypto;
use crate::error::{
    SpdmResult, SPDM_STATUS_BUFFER_FULL, SPDM_STATUS_CRYPTO_ERROR, SPDM_STATUS_INVALID_MSG_FIELD,
    SPDM_STATUS_INVALID_STATE_LOCAL, SPDM_STATUS_INVALID_STATE_PEER, SPDM_STATUS_UNSUPPORTED_CAP,
};
use crate::message::*;
use crate::protocol::*;
use crate::responder::*;
extern crate alloc;
use crate::common::opaque::SpdmOpaqueStruct;
use crate::secret;
use alloc::boxed::Box;
use core::convert::TryFrom;
use core::ops::DerefMut;

impl ResponderContext {
    pub fn handle_spdm_key_exchange<'a>(
        &mut self,
        bytes: &[u8],
        writer: &'a mut Writer,
    ) -> (SpdmResult, Option<&'a [u8]>) {
        let mut target_session_id = None;
        let (result, rsp_slice) =
            self.write_spdm_key_exchange_response(bytes, writer, &mut target_session_id);
        if result.is_err() {
            if let Some(session_id) = target_session_id {
                if let Some(session) = self.common.get_session_via_id(session_id) {
                    session.teardown();
                }
            }
        }

        (result, rsp_slice)
    }

    pub fn write_spdm_key_exchange_response<'a>(
        &mut self,
        bytes: &[u8],
        writer: &'a mut Writer,
        target_session_id: &mut Option<u32>,
    ) -> (SpdmResult, Option<&'a [u8]>) {
        if self.common.runtime_info.get_connection_state().get_u8()
            < SpdmConnectionState::SpdmConnectionNegotiated.get_u8()
        {
            self.write_spdm_error(SpdmErrorCode::SpdmErrorUnexpectedRequest, 0, writer);
            return (
                Err(SPDM_STATUS_INVALID_STATE_PEER),
                Some(writer.used_slice()),
            );
        }
        if !self
            .common
            .negotiate_info
            .rsp_capabilities_sel
            .contains(SpdmResponseCapabilityFlags::KEY_EX_CAP)
        {
            self.write_spdm_error(
                SpdmErrorCode::SpdmErrorUnsupportedRequest,
                SpdmRequestResponseCode::SpdmRequestKeyExchange.get_u8(),
                writer,
            );
            return (Err(SPDM_STATUS_UNSUPPORTED_CAP), Some(writer.used_slice()));
        }
        let mut reader = Reader::init(bytes);
        let message_header = SpdmMessageHeader::read(&mut reader);
        if let Some(message_header) = message_header {
            if message_header.version != self.common.negotiate_info.spdm_version_sel {
                self.write_spdm_error(SpdmErrorCode::SpdmErrorVersionMismatch, 0, writer);
                return (
                    Err(SPDM_STATUS_INVALID_MSG_FIELD),
                    Some(writer.used_slice()),
                );
            }
            if message_header.version < SpdmVersion::SpdmVersion11 {
                self.write_spdm_error(SpdmErrorCode::SpdmErrorUnsupportedRequest, 0, writer);
                return (
                    Err(SPDM_STATUS_INVALID_MSG_FIELD),
                    Some(writer.used_slice()),
                );
            }
        } else {
            self.write_spdm_error(SpdmErrorCode::SpdmErrorInvalidRequest, 0, writer);
            return (
                Err(SPDM_STATUS_INVALID_MSG_FIELD),
                Some(writer.used_slice()),
            );
        }

        self.common
            .reset_buffer_via_request_code(SpdmRequestResponseCode::SpdmRequestKeyExchange, None);

        let key_exchange_req =
            SpdmKeyExchangeRequestPayload::spdm_read(&mut self.common, &mut reader);

        let mut return_opaque = SpdmOpaqueStruct::default();
        let mut selected_secure_version: Option<SecuredMessageVersion> = None;
        let mut aead_limit_exponent: Option<u8> = None;

        let measurement_summary_hash;
        if let Some(key_exchange_req) = &key_exchange_req {
            debug!("!!! key_exchange req : {:02x?}\n", key_exchange_req);

            if (key_exchange_req.measurement_summary_hash_type
                == SpdmMeasurementSummaryHashType::SpdmMeasurementSummaryHashTypeTcb)
                || (key_exchange_req.measurement_summary_hash_type
                    == SpdmMeasurementSummaryHashType::SpdmMeasurementSummaryHashTypeAll)
            {
                self.common.runtime_info.need_measurement_summary_hash = true;
                let measurement_summary_hash_res =
                    secret::measurement::generate_measurement_summary_hash(
                        self.common.negotiate_info.spdm_version_sel,
                        self.common.negotiate_info.base_hash_sel,
                        self.common.negotiate_info.measurement_specification_sel,
                        self.common.negotiate_info.measurement_hash_sel,
                        key_exchange_req.measurement_summary_hash_type,
                    );
                if measurement_summary_hash_res.is_none() {
                    self.write_spdm_error(SpdmErrorCode::SpdmErrorUnspecified, 0, writer);
                    return (
                        Err(SPDM_STATUS_INVALID_MSG_FIELD),
                        Some(writer.used_slice()),
                    );
                }
                measurement_summary_hash = measurement_summary_hash_res.unwrap();
                if measurement_summary_hash.data_size == 0 {
                    self.write_spdm_error(SpdmErrorCode::SpdmErrorUnspecified, 0, writer);
                    return (
                        Err(SPDM_STATUS_INVALID_MSG_FIELD),
                        Some(writer.used_slice()),
                    );
                }
            } else {
                self.common.runtime_info.need_measurement_summary_hash = false;
                measurement_summary_hash = SpdmDigestStruct::default();
            }

            self.common.negotiate_info.termination_policy_set = key_exchange_req.session_policy
                & KEY_EXCHANGE_REQUESTER_SESSION_POLICY_TERMINATION_POLICY_MASK
                == KEY_EXCHANGE_REQUESTER_SESSION_POLICY_TERMINATION_POLICY_VALUE;

            // The Event all policy needs EVENT_CAP, so a Responder that did not
            // advertise it cannot honour the policy and rejects the request.
            if (key_exchange_req.session_policy
                & KEY_EXCHANGE_REQUESTER_SESSION_POLICY_EVENT_ALL_POLICY_MASK
                == KEY_EXCHANGE_REQUESTER_SESSION_POLICY_EVENT_ALL_POLICY_VALUE)
                && !self
                    .common
                    .negotiate_info
                    .rsp_capabilities_sel
                    .contains(SpdmResponseCapabilityFlags::EVENT_CAP)
            {
                self.write_spdm_error(SpdmErrorCode::SpdmErrorInvalidRequest, 0, writer);
                return (
                    Err(SPDM_STATUS_INVALID_MSG_FIELD),
                    Some(writer.used_slice()),
                );
            }

            // A malformed opaque data, or a duplicated SMDataID, rejects the whole request.
            if key_exchange_req
                .opaque
                .check_secured_message_opaque_data(&self.common)
                .is_err()
            {
                self.write_spdm_error(SpdmErrorCode::SpdmErrorInvalidRequest, 0, writer);
                return (
                    Err(SPDM_STATUS_INVALID_MSG_FIELD),
                    Some(writer.used_slice()),
                );
            }

            if let Some(secured_message_version_list) = key_exchange_req
                .opaque
                .rsp_get_dmtf_supported_secure_spdm_version_list(&mut self.common)
            {
                if secured_message_version_list.version_count
                    > crate::common::opaque::MAX_SECURE_SPDM_VERSION_COUNT as u8
                {
                    self.write_spdm_error(SpdmErrorCode::SpdmErrorInvalidRequest, 0, writer);
                    return (
                        Err(SPDM_STATUS_INVALID_MSG_FIELD),
                        Some(writer.used_slice()),
                    );
                }
                let mut selected_version: Option<SecuredMessageVersion> = None;
                for index in 0..secured_message_version_list.version_count as usize {
                    for local_version in
                        self.common.config_info.secure_spdm_version.iter().flatten()
                    {
                        if secured_message_version_list.versions_list[index] == *local_version {
                            selected_version = Some(*local_version);
                        }
                    }
                }

                if let Some(selected_version) = selected_version {
                    if let Ok(opaque) = SpdmOpaqueStruct::from_sm_version_sel_opaque(
                        &mut self.common,
                        &SMVersionSelOpaque {
                            secured_message_version: selected_version,
                        },
                    ) {
                        return_opaque = opaque;
                        selected_secure_version = Some(selected_version);

                        // DSP0277 1.3: the session ends at the smaller AEAD limit of the
                        // Requester and the Responder.
                        if secured_message_version_has_aead_limit(&selected_version) {
                            let peer_exponent = match key_exchange_req
                                .opaque
                                .get_aead_limit_exponent(&self.common)
                            {
                                Ok(peer_exponent) => peer_exponent,
                                Err(_) => {
                                    self.write_spdm_error(
                                        SpdmErrorCode::SpdmErrorInvalidRequest,
                                        0,
                                        writer,
                                    );
                                    return (
                                        Err(SPDM_STATUS_INVALID_MSG_FIELD),
                                        Some(writer.used_slice()),
                                    );
                                }
                            };
                            if let Err(e) = self.common.advertise_aead_limit(&mut return_opaque) {
                                self.write_spdm_error(
                                    SpdmErrorCode::SpdmErrorUnspecified,
                                    0,
                                    writer,
                                );
                                return (Err(e), Some(writer.used_slice()));
                            }
                            aead_limit_exponent =
                                Some(self.common.session_aead_limit_exponent(peer_exponent));
                        }
                    } else {
                        self.write_spdm_error(
                            SpdmErrorCode::SpdmErrorUnsupportedRequest,
                            0,
                            writer,
                        );
                        return (
                            Err(SPDM_STATUS_INVALID_MSG_FIELD),
                            Some(writer.used_slice()),
                        );
                    }
                } else {
                    error!("secure message version not selected!");
                    self.write_spdm_error(SpdmErrorCode::SpdmErrorInvalidRequest, 0, writer);
                    return (
                        Err(SPDM_STATUS_INVALID_MSG_FIELD),
                        Some(writer.used_slice()),
                    );
                }
            }
        } else {
            error!("!!! key_exchange req : fail !!!\n");
            self.write_spdm_error(SpdmErrorCode::SpdmErrorInvalidRequest, 0, writer);
            return (
                Err(SPDM_STATUS_INVALID_MSG_FIELD),
                Some(writer.used_slice()),
            );
        }

        let key_exchange_req = key_exchange_req.unwrap();

        let slot_id = key_exchange_req.slot_id as usize;
        if slot_id >= SPDM_MAX_SLOT_NUMBER && slot_id != SPDM_PUB_KEY_SLOT_ID_KEY_EXCHANGE as usize
        {
            self.write_spdm_error(SpdmErrorCode::SpdmErrorInvalidRequest, 0, writer);
            return (
                Err(SPDM_STATUS_INVALID_MSG_FIELD),
                Some(writer.used_slice()),
            );
        };
        if slot_id < SPDM_MAX_SLOT_NUMBER
            && self.common.provision_info.my_cert_chain[slot_id].is_none()
        {
            self.write_spdm_error(SpdmErrorCode::SpdmErrorInvalidRequest, 0, writer);
            return (
                Err(SPDM_STATUS_INVALID_MSG_FIELD),
                Some(writer.used_slice()),
            );
        }
        if !self.local_key_usage_allowed(slot_id, SpdmKeyUsageMask::KEY_USAGE_MASK_KEY_EX_USE) {
            self.write_spdm_error(SpdmErrorCode::SpdmErrorInvalidRequest, 0, writer);
            return (
                Err(SPDM_STATUS_INVALID_MSG_FIELD),
                Some(writer.used_slice()),
            );
        }

        self.common
            .runtime_info
            .set_local_used_cert_chain_slot_id(slot_id as u8);

        debug!(
            "!!! exchange data (peer) : {:02x?}\n",
            &key_exchange_req.exchange
        );

        let (final_key, exchange) = if self.common.negotiate_info.kem_sel != SpdmKemAlgo::empty() {
            let peer_kem_encap_key = key_exchange_req.exchange.to_kem();
            let kem_key_exchange_context =
                crypto::kem_encap::new_key(self.common.negotiate_info.kem_sel, &peer_kem_encap_key);
            if kem_key_exchange_context.is_none() {
                self.write_spdm_error(SpdmErrorCode::SpdmErrorUnspecified, 0, writer);
                return (Err(SPDM_STATUS_CRYPTO_ERROR), Some(writer.used_slice()));
            }
            let kem_key_exchange_context = kem_key_exchange_context.unwrap();

            let (my_kem_cipher_text, my_final_key) =
                if let Some(kp) = kem_key_exchange_context.encap_key() {
                    kp
                } else {
                    self.write_spdm_error(SpdmErrorCode::SpdmErrorUnspecified, 0, writer);
                    return (Err(SPDM_STATUS_CRYPTO_ERROR), Some(writer.used_slice()));
                };
            (
                Some(my_final_key),
                SpdmRspExchangeStruct::from_kem(my_kem_cipher_text),
            )
        } else {
            let (my_dhe_exchange, dhe_key_exchange_context) = if let Some(kp) =
                crypto::dhe::generate_key_pair(self.common.negotiate_info.dhe_sel)
            {
                kp
            } else {
                self.write_spdm_error(SpdmErrorCode::SpdmErrorUnspecified, 0, writer);
                return (Err(SPDM_STATUS_CRYPTO_ERROR), Some(writer.used_slice()));
            };
            let peer_dhe_exchange = key_exchange_req.exchange.to_dhe();
            (
                dhe_key_exchange_context.compute_final_key(&peer_dhe_exchange),
                SpdmRspExchangeStruct::from_dhe(my_dhe_exchange),
            )
        };

        debug!("!!! exchange data : {:02x?}\n", exchange);

        if final_key.is_none() {
            self.write_spdm_error(SpdmErrorCode::SpdmErrorUnspecified, 0, writer);
            return (Err(SPDM_STATUS_CRYPTO_ERROR), Some(writer.used_slice()));
        }
        let final_key = final_key.unwrap();
        debug!("!!! final_key : {:02x?}\n", final_key.as_ref());

        let rsp_session_id = self.common.get_next_half_session_id(false);
        if rsp_session_id.is_err() {
            self.write_spdm_error(SpdmErrorCode::SpdmErrorSessionLimitExceeded, 0, writer);
            return (
                Err(SPDM_STATUS_INVALID_STATE_LOCAL),
                Some(writer.used_slice()),
            );
        }
        let rsp_session_id = rsp_session_id.unwrap();

        // create session structure
        let hash_algo = self.common.negotiate_info.base_hash_sel;
        let dhe_algo = self.common.negotiate_info.dhe_sel;
        let kem_algo = self.common.negotiate_info.kem_sel;
        let aead_algo = self.common.negotiate_info.aead_sel;
        let key_schedule_algo = self.common.negotiate_info.key_schedule_sel;
        let sequence_number_count = {
            let mut transport_encap = self.common.transport_encap.lock();
            let transport_encap: &mut (dyn SpdmTransportEncap + Send + Sync) =
                transport_encap.deref_mut();
            transport_encap.get_sequence_number_count()
        };
        let max_random_count = {
            let mut transport_encap = self.common.transport_encap.lock();
            let transport_encap: &mut (dyn SpdmTransportEncap + Send + Sync) =
                transport_encap.deref_mut();
            transport_encap.get_max_random_count()
        };

        let spdm_version_sel = self.common.negotiate_info.spdm_version_sel;
        let message_a = self.common.runtime_info.message_a.clone();

        #[cfg(feature = "mut-auth")]
        let mut_auth_req = match self.common.encap_context.mut_auth_requested {
            SpdmKeyExchangeMutAuthAttributes::MUT_AUTH_REQ => {
                SpdmKeyExchangeMutAuthAttributes::MUT_AUTH_REQ
            }
            _ => SpdmKeyExchangeMutAuthAttributes::MUT_AUTH_REQ_WITH_GET_DIGESTS,
        };
        #[cfg(feature = "mut-auth")]
        let req_slot_id = if mut_auth_req == SpdmKeyExchangeMutAuthAttributes::MUT_AUTH_REQ {
            if self.common.encap_context.req_slot_id >= SPDM_MAX_SLOT_NUMBER as u8
                && self.common.encap_context.req_slot_id != SPDM_PUB_KEY_SLOT_ID_KEY_EXCHANGE_RSP
            {
                self.write_spdm_error(SpdmErrorCode::SpdmErrorUnspecified, 0, writer);
                return (
                    Err(SPDM_STATUS_INVALID_MSG_FIELD),
                    Some(writer.used_slice()),
                );
            }
            self.common.encap_context.req_slot_id
        } else {
            0
        };
        #[cfg(feature = "mut-auth")]
        if mut_auth_req == SpdmKeyExchangeMutAuthAttributes::MUT_AUTH_REQ {
            self.common
                .runtime_info
                .set_peer_used_cert_chain_slot_id(self.common.encap_context.req_slot_id);
        }
        #[cfg(not(feature = "mut-auth"))]
        let mut_auth_req = SpdmKeyExchangeMutAuthAttributes::empty();
        #[cfg(not(feature = "mut-auth"))]
        let req_slot_id = 0;

        let cert_chain_hash = if slot_id == SPDM_PUB_KEY_SLOT_ID_KEY_EXCHANGE as usize {
            if let Some(my_pub_key) = &self.common.provision_info.my_pub_key {
                crypto::hash::hash_all(
                    self.common.negotiate_info.base_hash_sel,
                    my_pub_key.data[..my_pub_key.data_size as usize].as_ref(),
                )
            } else {
                error!("responder public key not provisioned!\n");
                None
            }
        } else if slot_id < SPDM_MAX_SLOT_NUMBER {
            self.common.get_certchain_hash_local(false, slot_id)
        } else {
            error!("invalid requested slot!\n");
            None
        };
        if cert_chain_hash.is_none() {
            self.write_spdm_error(SpdmErrorCode::SpdmErrorInvalidRequest, 0, writer);
            return (
                Err(SPDM_STATUS_INVALID_MSG_FIELD),
                Some(writer.used_slice()),
            );
        }

        let session = self.common.get_next_avaiable_session();
        if session.is_none() {
            error!("!!! too many sessions : fail !!!\n");
            self.write_spdm_error(SpdmErrorCode::SpdmErrorSessionLimitExceeded, 0, writer);
            return (
                Err(SPDM_STATUS_INVALID_STATE_LOCAL),
                Some(writer.used_slice()),
            );
        }

        let session = session.unwrap();
        let session_id = ((rsp_session_id as u32) << 16) + key_exchange_req.req_session_id as u32;
        *target_session_id = Some(session_id);
        session.setup(session_id).unwrap();
        session.set_use_psk(false);
        session.set_crypto_param(hash_algo, dhe_algo, kem_algo, aead_algo, key_schedule_algo);
        session.set_mut_auth_requested(mut_auth_req);
        session.set_transport_param(sequence_number_count, max_random_count);
        if session
            .set_shared_secret(spdm_version_sel, final_key)
            .is_err()
        {
            session.teardown();
            self.write_spdm_error(SpdmErrorCode::SpdmErrorUnspecified, 0, writer);
            return (Err(SPDM_STATUS_CRYPTO_ERROR), Some(writer.used_slice()));
        }
        session.runtime_info.message_a = message_a;
        session.runtime_info.rsp_cert_hash = cert_chain_hash;
        session.runtime_info.req_cert_hash = None;

        let mut random = [0u8; SPDM_RANDOM_SIZE];
        let res = crypto::rand::get_random(&mut random);
        if res.is_err() {
            self.write_spdm_error(SpdmErrorCode::SpdmErrorUnspecified, 0, writer);
            return (Err(SPDM_STATUS_CRYPTO_ERROR), Some(writer.used_slice()));
        }

        let in_clear_text = self
            .common
            .negotiate_info
            .req_capabilities_sel
            .contains(SpdmRequestCapabilityFlags::HANDSHAKE_IN_THE_CLEAR_CAP)
            && self
                .common
                .negotiate_info
                .rsp_capabilities_sel
                .contains(SpdmResponseCapabilityFlags::HANDSHAKE_IN_THE_CLEAR_CAP);
        info!("in_clear_text {:?}\n", in_clear_text);

        info!("send spdm key_exchange rsp\n");

        // prepare response
        let response = SpdmMessage {
            header: SpdmMessageHeader {
                version: self.common.negotiate_info.spdm_version_sel,
                request_response_code: SpdmRequestResponseCode::SpdmResponseKeyExchangeRsp,
            },
            payload: SpdmMessagePayload::SpdmKeyExchangeResponse(SpdmKeyExchangeResponsePayload {
                heartbeat_period: self.common.config_info.heartbeat_period,
                rsp_session_id,
                mut_auth_req,
                req_slot_id,
                random: SpdmRandomStruct { data: random },
                exchange,
                measurement_summary_hash,
                opaque: return_opaque,
                signature: SpdmSignatureStruct {
                    data_size: self.common.get_asym_sig_size(),
                    data: [0xbb; SPDM_MAX_ASYM_SIG_SIZE],
                },
                verify_data: SpdmDigestStruct {
                    data_size: self.common.get_hash_size(),
                    data: Box::new([0xcc; SPDM_MAX_HASH_SIZE]),
                },
            }),
        };

        let res = response.spdm_encode(&mut self.common, writer);
        if res.is_err() {
            self.write_spdm_error(SpdmErrorCode::SpdmErrorUnspecified, 0, writer);
            return (
                Err(SPDM_STATUS_INVALID_STATE_LOCAL),
                Some(writer.used_slice()),
            );
        }

        // generate signature
        let signature_size = self.common.get_asym_sig_size() as usize;
        let base_hash_size = self.common.get_hash_size() as usize;
        let mut temp_used = if in_clear_text {
            writer.used() - signature_size
        } else {
            writer.used() - signature_size - base_hash_size
        };

        if self
            .common
            .append_message_k(session_id, &bytes[..reader.used()])
            .is_err()
        {
            self.write_spdm_error(SpdmErrorCode::SpdmErrorUnspecified, 0, writer);
            return (Err(SPDM_STATUS_CRYPTO_ERROR), Some(writer.used_slice()));
        }
        if self
            .common
            .append_message_k(session_id, &writer.used_slice()[..temp_used])
            .is_err()
        {
            self.write_spdm_error(SpdmErrorCode::SpdmErrorUnspecified, 0, writer);
            return (
                Err(SPDM_STATUS_INVALID_STATE_LOCAL),
                Some(writer.used_slice()),
            );
        }

        let session = if let Some(session) = self.common.get_immutable_session_via_id(session_id) {
            session
        } else {
            self.write_spdm_error(SpdmErrorCode::SpdmErrorUnspecified, 0, writer);
            return (
                Err(SPDM_STATUS_INVALID_STATE_LOCAL),
                Some(writer.used_slice()),
            );
        };

        let signature = self.generate_key_exchange_rsp_signature(slot_id as u8, session);
        if signature.is_err() {
            self.write_spdm_error(SpdmErrorCode::SpdmErrorUnspecified, 0, writer);
            return (Err(SPDM_STATUS_CRYPTO_ERROR), Some(writer.used_slice()));
        }
        let signature = signature.unwrap();

        if self
            .common
            .append_message_k(session_id, signature.as_ref())
            .is_err()
        {
            self.write_spdm_error(SpdmErrorCode::SpdmErrorUnspecified, 0, writer);
            return (
                Err(SPDM_STATUS_INVALID_STATE_LOCAL),
                Some(writer.used_slice()),
            );
        }

        // patch the signature before send
        writer.mut_used_slice()[temp_used..(temp_used + signature_size)]
            .copy_from_slice(signature.as_ref());
        temp_used += signature_size;

        let session = if let Some(session) = self.common.get_immutable_session_via_id(session_id) {
            session
        } else {
            self.write_spdm_error(SpdmErrorCode::SpdmErrorUnspecified, 0, writer);
            return (
                Err(SPDM_STATUS_INVALID_STATE_LOCAL),
                Some(writer.used_slice()),
            );
        };

        // generate the handshake secret (including finished_key) before generate HMAC
        let th1 = self.common.calc_rsp_transcript_hash(false, false, session);
        if th1.is_err() {
            self.write_spdm_error(SpdmErrorCode::SpdmErrorUnspecified, 0, writer);
            return (Err(SPDM_STATUS_CRYPTO_ERROR), Some(writer.used_slice()));
        }
        let th1 = th1.unwrap();
        debug!("!!! th1 : {:02x?}\n", th1.as_ref());

        let session = if let Some(session) = self.common.get_session_via_id(session_id) {
            session
        } else {
            self.write_spdm_error(SpdmErrorCode::SpdmErrorUnspecified, 0, writer);
            return (
                Err(SPDM_STATUS_INVALID_STATE_LOCAL),
                Some(writer.used_slice()),
            );
        };
        session.set_th1(th1.clone());
        if let Err(e) = session.generate_handshake_secret(spdm_version_sel, &th1) {
            self.write_spdm_error(SpdmErrorCode::SpdmErrorUnspecified, 0, writer);
            return (Err(e), Some(writer.used_slice()));
        }

        if !in_clear_text {
            let session =
                if let Some(session) = self.common.get_immutable_session_via_id(session_id) {
                    session
                } else {
                    self.write_spdm_error(SpdmErrorCode::SpdmErrorUnspecified, 0, writer);
                    return (
                        Err(SPDM_STATUS_INVALID_STATE_LOCAL),
                        Some(writer.used_slice()),
                    );
                };

            // generate HMAC with finished_key
            let transcript_hash = self.common.calc_rsp_transcript_hash(false, false, session);
            if transcript_hash.is_err() {
                self.write_spdm_error(SpdmErrorCode::SpdmErrorUnspecified, 0, writer);
                return (Err(SPDM_STATUS_CRYPTO_ERROR), Some(writer.used_slice()));
            }
            let transcript_hash = transcript_hash.unwrap();

            let session = if let Some(session) = self.common.get_session_via_id(session_id) {
                session
            } else {
                self.write_spdm_error(SpdmErrorCode::SpdmErrorUnspecified, 0, writer);
                return (
                    Err(SPDM_STATUS_INVALID_STATE_LOCAL),
                    Some(writer.used_slice()),
                );
            };

            let hmac = session.generate_hmac_with_response_finished_key(transcript_hash.as_ref());
            if hmac.is_err() {
                session.teardown();
                self.write_spdm_error(SpdmErrorCode::SpdmErrorUnspecified, 0, writer);
                return (Err(SPDM_STATUS_CRYPTO_ERROR), Some(writer.used_slice()));
            }
            let hmac = hmac.unwrap();

            // append verify_data after TH1
            if self
                .common
                .append_message_k(session_id, hmac.as_ref())
                .is_err()
            {
                let session = if let Some(session) = self.common.get_session_via_id(session_id) {
                    session
                } else {
                    self.write_spdm_error(SpdmErrorCode::SpdmErrorUnspecified, 0, writer);
                    return (
                        Err(SPDM_STATUS_INVALID_STATE_LOCAL),
                        Some(writer.used_slice()),
                    );
                };
                session.teardown();
                self.write_spdm_error(SpdmErrorCode::SpdmErrorUnspecified, 0, writer);
                return (
                    Err(SPDM_STATUS_INVALID_STATE_LOCAL),
                    Some(writer.used_slice()),
                );
            }

            // patch the hmac before send
            writer.mut_used_slice()[temp_used..(temp_used + base_hash_size)]
                .copy_from_slice(hmac.as_ref());
        }

        let heartbeat_period = self.common.config_info.heartbeat_period;
        let session = if let Some(session) = self.common.get_session_via_id(session_id) {
            session
        } else {
            self.write_spdm_error(SpdmErrorCode::SpdmErrorUnspecified, 0, writer);
            return (
                Err(SPDM_STATUS_INVALID_STATE_LOCAL),
                Some(writer.used_slice()),
            );
        };

        session.heartbeat_period = heartbeat_period;
        if let Some(selected_version) = selected_secure_version {
            session.secure_spdm_version_sel =
                if let Ok(svs) = SecuredMessageVersion::try_from(u8::from(&selected_version)) {
                    svs
                } else {
                    self.write_spdm_error(SpdmErrorCode::SpdmErrorInvalidRequest, 0, writer);
                    return (
                        Err(SPDM_STATUS_INVALID_MSG_FIELD),
                        Some(writer.used_slice()),
                    );
                };
            if let Some(exponent) = aead_limit_exponent {
                session.set_aead_limit_exponent(exponent);
            }
        }

        session.set_session_state(crate::common::session::SpdmSessionState::SpdmSessionHandshaking);

        if in_clear_text {
            self.common
                .runtime_info
                .set_last_session_id(Some(session_id));
        }

        (Ok(()), Some(writer.used_slice()))
    }

    #[cfg(feature = "hashed-transcript-data")]
    pub fn generate_key_exchange_rsp_signature(
        &self,
        _slot_id: u8,
        session: &SpdmSession,
    ) -> SpdmResult<SpdmSignatureStruct> {
        let transcript_hash = self
            .common
            .calc_rsp_transcript_hash(false, false, session)?;

        debug!("message_hash - {:02x?}", transcript_hash.as_ref());

        let mut message_sign = ManagedBuffer12Sign::default();
        if self.common.negotiate_info.spdm_version_sel >= SpdmVersion::SpdmVersion12 {
            message_sign.reset_message();
            message_sign
                .append_message(&self.common.get_signing_prefix_context())
                .ok_or(SPDM_STATUS_BUFFER_FULL)?;
            message_sign
                .append_message(&SPDM_VERSION_SIGNING_CONTEXT_ZEROPAD_2)
                .ok_or(SPDM_STATUS_BUFFER_FULL)?;
            message_sign
                .append_message(&SPDM_KEY_EXCHANGE_RESPONSE_SIGN_CONTEXT)
                .ok_or(SPDM_STATUS_BUFFER_FULL)?;
            message_sign
                .append_message(transcript_hash.as_ref())
                .ok_or(SPDM_STATUS_BUFFER_FULL)?;
        } else {
            error!("hashed-transcript-data is unsupported in SPDM 1.0/1.1 signing!\n");
            return Err(SPDM_STATUS_INVALID_STATE_LOCAL);
        }

        crate::secret::spdm_asym_sign(
            &self.common,
            self.common.negotiate_info.base_hash_sel,
            self.common.negotiate_info.base_asym_sel,
            self.common.negotiate_info.pqc_asym_sel,
            message_sign.as_ref(),
        )
        .ok_or(SPDM_STATUS_CRYPTO_ERROR)
    }

    #[cfg(not(feature = "hashed-transcript-data"))]
    pub fn generate_key_exchange_rsp_signature(
        &self,
        _slot_id: u8,
        session: &SpdmSession,
    ) -> SpdmResult<SpdmSignatureStruct> {
        let message_hash = self
            .common
            .calc_rsp_transcript_hash(false, false, session)?;
        // we dont need create message hash for verify
        // we just print message hash for debug purpose
        debug!("message_hash - {:02x?}", message_hash.as_ref());

        let mut message = self.common.calc_rsp_transcript_data(
            false,
            false,
            &session.runtime_info.message_k,
            None,
            None,
        )?;
        if self.common.negotiate_info.spdm_version_sel >= SpdmVersion::SpdmVersion12 {
            message.reset_message();
            message
                .append_message(&self.common.get_signing_prefix_context())
                .ok_or(SPDM_STATUS_BUFFER_FULL)?;
            message
                .append_message(&SPDM_VERSION_SIGNING_CONTEXT_ZEROPAD_2)
                .ok_or(SPDM_STATUS_BUFFER_FULL)?;
            message
                .append_message(&SPDM_KEY_EXCHANGE_RESPONSE_SIGN_CONTEXT)
                .ok_or(SPDM_STATUS_BUFFER_FULL)?;
            message
                .append_message(message_hash.as_ref())
                .ok_or(SPDM_STATUS_BUFFER_FULL)?;
        }

        crate::secret::spdm_asym_sign(
            &self.common,
            self.common.negotiate_info.base_hash_sel,
            self.common.negotiate_info.base_asym_sel,
            self.common.negotiate_info.pqc_asym_sel,
            message.as_ref(),
        )
        .ok_or(SPDM_STATUS_CRYPTO_ERROR)
    }
}
