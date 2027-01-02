// Copyright (c) 2020 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0 or MIT

use crate::common::opaque::{SpdmOpaqueStruct, MAX_SPDM_OPAQUE_SIZE};
#[cfg(feature = "hashed-transcript-data")]
use crate::common::ManagedBuffer12Sign;
#[cfg(not(feature = "hashed-transcript-data"))]
use crate::common::ManagedBufferM1M2;
use crate::common::SpdmCodec;
use crate::common::SpdmConnectionState;
use crate::crypto;
use crate::error::SpdmResult;
use crate::error::SPDM_STATUS_INVALID_MSG_FIELD;
use crate::error::SPDM_STATUS_INVALID_STATE_LOCAL;
use crate::error::SPDM_STATUS_INVALID_STATE_PEER;
use crate::error::SPDM_STATUS_UNSUPPORTED_CAP;
use crate::error::{SPDM_STATUS_BUFFER_FULL, SPDM_STATUS_CRYPTO_ERROR};
use crate::message::*;
use crate::protocol::*;
use crate::responder::*;
use crate::secret;

impl ResponderContext {
    pub fn handle_spdm_challenge<'a>(
        &mut self,
        bytes: &[u8],
        writer: &'a mut Writer,
    ) -> (SpdmResult, Option<&'a [u8]>) {
        self.write_spdm_challenge_response(bytes, writer)
    }

    pub fn write_spdm_challenge_response<'a>(
        &mut self,
        bytes: &[u8],
        writer: &'a mut Writer,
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
            .contains(SpdmResponseCapabilityFlags::CHAL_CAP)
        {
            self.write_spdm_error(
                SpdmErrorCode::SpdmErrorUnsupportedRequest,
                SpdmRequestResponseCode::SpdmRequestChallenge.get_u8(),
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
        } else {
            self.write_spdm_error(SpdmErrorCode::SpdmErrorInvalidRequest, 0, writer);
            return (
                Err(SPDM_STATUS_INVALID_MSG_FIELD),
                Some(writer.used_slice()),
            );
        }

        self.common
            .reset_buffer_via_request_code(SpdmRequestResponseCode::SpdmRequestChallenge, None);

        let measurement_summary_hash;
        let challenge = SpdmChallengeRequestPayload::spdm_read(&mut self.common, &mut reader);
        if let Some(challenge) = &challenge {
            debug!("!!! challenge : {:02x?}\n", challenge);

            if (challenge.measurement_summary_hash_type
                == SpdmMeasurementSummaryHashType::SpdmMeasurementSummaryHashTypeTcb)
                || (challenge.measurement_summary_hash_type
                    == SpdmMeasurementSummaryHashType::SpdmMeasurementSummaryHashTypeAll)
            {
                self.common.runtime_info.need_measurement_summary_hash = true;
                let measurement_summary_hash_res =
                    secret::measurement::generate_measurement_summary_hash(
                        self.common.negotiate_info.spdm_version_sel,
                        self.common.negotiate_info.base_hash_sel,
                        self.common.negotiate_info.measurement_specification_sel,
                        self.common.negotiate_info.measurement_hash_sel,
                        challenge.measurement_summary_hash_type,
                    );
                if measurement_summary_hash_res.is_none() {
                    self.write_spdm_error(SpdmErrorCode::SpdmErrorUnspecified, 0, writer);
                    return (
                        Err(SPDM_STATUS_INVALID_STATE_LOCAL),
                        Some(writer.used_slice()),
                    );
                }
                measurement_summary_hash = measurement_summary_hash_res.unwrap();
                if measurement_summary_hash.data_size == 0 {
                    self.write_spdm_error(SpdmErrorCode::SpdmErrorUnspecified, 0, writer);
                    return (
                        Err(SPDM_STATUS_INVALID_STATE_LOCAL),
                        Some(writer.used_slice()),
                    );
                }
            } else {
                self.common.runtime_info.need_measurement_summary_hash = false;
                measurement_summary_hash = SpdmDigestStruct::default();
            }
        } else {
            error!("!!! challenge : fail !!!\n");
            self.write_spdm_error(SpdmErrorCode::SpdmErrorInvalidRequest, 0, writer);
            return (
                Err(SPDM_STATUS_INVALID_MSG_FIELD),
                Some(writer.used_slice()),
            );
        }

        let challenge = challenge.unwrap();
        let slot_id = challenge.slot_id as usize;
        let is_pub_key_id = slot_id == SPDM_PUB_KEY_SLOT_ID_CHALLENGE as usize;
        if !is_pub_key_id {
            if slot_id >= SPDM_MAX_SLOT_NUMBER {
                self.write_spdm_error(SpdmErrorCode::SpdmErrorInvalidRequest, 0, writer);
                return (
                    Err(SPDM_STATUS_INVALID_MSG_FIELD),
                    Some(writer.used_slice()),
                );
            }
            if self.common.provision_info.my_cert_chain[slot_id].is_none() {
                self.write_spdm_error(SpdmErrorCode::SpdmErrorInvalidRequest, 0, writer);
                return (
                    Err(SPDM_STATUS_INVALID_STATE_LOCAL),
                    Some(writer.used_slice()),
                );
            }
            if !self
                .local_key_usage_allowed(slot_id, SpdmKeyUsageMask::KEY_USAGE_MASK_CHALLENGE_USE)
            {
                self.write_spdm_error(SpdmErrorCode::SpdmErrorInvalidRequest, 0, writer);
                return (
                    Err(SPDM_STATUS_INVALID_MSG_FIELD),
                    Some(writer.used_slice()),
                );
            }
        } else if self.common.provision_info.my_pub_key.is_none() {
            self.write_spdm_error(SpdmErrorCode::SpdmErrorInvalidRequest, 0, writer);
            return (
                Err(SPDM_STATUS_INVALID_STATE_LOCAL),
                Some(writer.used_slice()),
            );
        }

        if self
            .common
            .append_message_c(&bytes[..reader.used()])
            .is_err()
        {
            self.write_spdm_error(SpdmErrorCode::SpdmErrorUnspecified, 0, writer);
            return (
                Err(SPDM_STATUS_INVALID_STATE_LOCAL),
                Some(writer.used_slice()),
            );
        }

        let cert_chain_hash = if is_pub_key_id {
            let my_pub_key = self.common.provision_info.my_pub_key.as_ref().unwrap();
            crypto::hash::hash_all(
                self.common.negotiate_info.base_hash_sel,
                my_pub_key.as_ref(),
            )
        } else {
            let my_cert_chain = self.common.provision_info.my_cert_chain[slot_id]
                .as_ref()
                .unwrap();
            crypto::hash::hash_all(
                self.common.negotiate_info.base_hash_sel,
                my_cert_chain.as_ref(),
            )
        };
        let cert_chain_hash = if let Some(hash) = cert_chain_hash {
            hash
        } else {
            self.write_spdm_error(SpdmErrorCode::SpdmErrorUnspecified, 0, writer);
            return (Err(SPDM_STATUS_CRYPTO_ERROR), Some(writer.used_slice()));
        };

        let mut nonce = [0u8; SPDM_NONCE_SIZE];
        let res = crypto::rand::get_random(&mut nonce);
        if res.is_err() {
            self.write_spdm_error(SpdmErrorCode::SpdmErrorUnspecified, 0, writer);
            return (
                Err(SPDM_STATUS_INVALID_STATE_LOCAL),
                Some(writer.used_slice()),
            );
        }

        let requester_context =
            if self.common.negotiate_info.spdm_version_sel >= SpdmVersion::SpdmVersion13 {
                challenge.context.data
            } else {
                [0u8; SPDM_CHALLENGE_CONTEXT_SIZE]
            };

        info!("send spdm challenge_auth\n");

        let response = SpdmMessage {
            header: SpdmMessageHeader {
                version: self.common.negotiate_info.spdm_version_sel,
                request_response_code: SpdmRequestResponseCode::SpdmResponseChallengeAuth,
            },
            payload: SpdmMessagePayload::SpdmChallengeAuthResponse(
                SpdmChallengeAuthResponsePayload {
                    slot_id: if is_pub_key_id {
                        SPDM_PUB_KEY_SLOT_ID_CHALLENGE_AUTH
                    } else {
                        slot_id as u8
                    },
                    slot_mask: if is_pub_key_id {
                        0x00
                    } else {
                        let mut mask = 0u8;
                        for i in 0..SPDM_MAX_SLOT_NUMBER {
                            if self.common.provision_info.my_cert_chain[i].is_some() {
                                mask |= 1 << i;
                            }
                        }
                        mask
                    },
                    challenge_auth_attribute: SpdmChallengeAuthAttribute::empty(),
                    cert_chain_hash,
                    nonce: SpdmNonceStruct { data: nonce },
                    measurement_summary_hash,
                    opaque: SpdmOpaqueStruct {
                        data_size: 0,
                        data: [0u8; MAX_SPDM_OPAQUE_SIZE],
                    },
                    requester_context: SpdmChallengeContextStruct {
                        data: requester_context,
                    },
                    signature: SpdmSignatureStruct {
                        data_size: self.common.get_asym_sig_size(),
                        data: [0xbb; SPDM_MAX_ASYM_SIG_SIZE],
                    },
                },
            ),
        };
        let res = response.spdm_encode(&mut self.common, writer);
        if res.is_err() {
            self.write_spdm_error(SpdmErrorCode::SpdmErrorUnspecified, 0, writer);
            return (
                Err(SPDM_STATUS_INVALID_STATE_LOCAL),
                Some(writer.used_slice()),
            );
        }
        let used = writer.used();

        // generate signature
        let signature_size = self.common.get_asym_sig_size() as usize;
        let temp_used = used - signature_size;

        if self
            .common
            .append_message_c(&writer.used_slice()[..temp_used])
            .is_err()
        {
            self.write_spdm_error(SpdmErrorCode::SpdmErrorUnspecified, 0, writer);
            return (
                Err(SPDM_STATUS_INVALID_STATE_LOCAL),
                Some(writer.used_slice()),
            );
        }

        let signature = self.generate_challenge_auth_signature();
        if signature.is_err() {
            self.write_spdm_error(SpdmErrorCode::SpdmErrorUnspecified, 0, writer);
            return (
                Err(SPDM_STATUS_INVALID_STATE_LOCAL),
                Some(writer.used_slice()),
            );
        }
        let signature = signature.unwrap();
        // patch the message before send
        writer.mut_used_slice()[(used - signature_size)..used].copy_from_slice(signature.as_ref());

        self.common.reset_message_b();
        self.common.reset_message_c();

        (Ok(()), Some(writer.used_slice()))
    }

    #[cfg(feature = "hashed-transcript-data")]
    pub fn generate_challenge_auth_signature(&self) -> SpdmResult<SpdmSignatureStruct> {
        let message_m1m2_hash = crypto::hash::hash_ctx_finalize(
            self.common
                .runtime_info
                .digest_context_m1m2
                .as_ref()
                .cloned()
                .ok_or(SPDM_STATUS_INVALID_STATE_LOCAL)?,
        )
        .ok_or(SPDM_STATUS_CRYPTO_ERROR)?;

        debug!("message_m1m2_hash - {:02x?}", message_m1m2_hash.as_ref());

        let mut message_sign = ManagedBuffer12Sign::default();
        if self.common.negotiate_info.spdm_version_sel >= SpdmVersion::SpdmVersion12 {
            message_sign.reset_message();
            message_sign
                .append_message(&self.common.get_signing_prefix_context())
                .ok_or(SPDM_STATUS_BUFFER_FULL)?;
            message_sign
                .append_message(&SPDM_VERSION_SIGNING_CONTEXT_ZEROPAD_4)
                .ok_or(SPDM_STATUS_BUFFER_FULL)?;
            message_sign
                .append_message(&SPDM_CHALLENGE_AUTH_SIGN_CONTEXT)
                .ok_or(SPDM_STATUS_BUFFER_FULL)?;
            message_sign
                .append_message(message_m1m2_hash.as_ref())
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
    pub fn generate_challenge_auth_signature(&self) -> SpdmResult<SpdmSignatureStruct> {
        let mut message_m1m2 = ManagedBufferM1M2::default();
        message_m1m2
            .append_message(self.common.runtime_info.message_a.as_ref())
            .ok_or(SPDM_STATUS_BUFFER_FULL)?;
        message_m1m2
            .append_message(self.common.runtime_info.message_b.as_ref())
            .ok_or(SPDM_STATUS_BUFFER_FULL)?;
        message_m1m2
            .append_message(self.common.runtime_info.message_c.as_ref())
            .ok_or(SPDM_STATUS_BUFFER_FULL)?;
        // we dont need create message hash for verify
        // we just print message hash for debug purpose
        let message_m1m2_hash = crypto::hash::hash_all(
            self.common.negotiate_info.base_hash_sel,
            message_m1m2.as_ref(),
        )
        .ok_or(SPDM_STATUS_CRYPTO_ERROR)?;
        debug!("message_m1m2_hash - {:02x?}", message_m1m2_hash.as_ref());

        if self.common.negotiate_info.spdm_version_sel >= SpdmVersion::SpdmVersion12 {
            message_m1m2.reset_message();
            message_m1m2
                .append_message(&self.common.get_signing_prefix_context())
                .ok_or(SPDM_STATUS_BUFFER_FULL)?;
            message_m1m2
                .append_message(&SPDM_VERSION_SIGNING_CONTEXT_ZEROPAD_4)
                .ok_or(SPDM_STATUS_BUFFER_FULL)?;
            message_m1m2
                .append_message(&SPDM_CHALLENGE_AUTH_SIGN_CONTEXT)
                .ok_or(SPDM_STATUS_BUFFER_FULL)?;
            message_m1m2
                .append_message(message_m1m2_hash.as_ref())
                .ok_or(SPDM_STATUS_BUFFER_FULL)?;
        }

        crate::secret::spdm_asym_sign(
            &self.common,
            self.common.negotiate_info.base_hash_sel,
            self.common.negotiate_info.base_asym_sel,
            self.common.negotiate_info.pqc_asym_sel,
            message_m1m2.as_ref(),
        )
        .ok_or(SPDM_STATUS_CRYPTO_ERROR)
    }
}
