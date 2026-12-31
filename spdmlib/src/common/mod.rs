// Copyright (c) 2020, 2026 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0 or MIT

pub mod key_schedule;
pub mod opaque;
pub mod session;
pub mod spdm_codec;

#[cfg(feature = "mut-auth")]
use crate::message::SpdmKeyExchangeMutAuthAttributes;
use crate::message::SpdmRequestResponseCode;
use crate::message::SpdmSupportedAlgorithmsBlock;
use crate::{crypto, protocol::*};
use spin::Mutex;
extern crate alloc;
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::{convert::TryFrom, ops::DerefMut};

pub use opaque::*;
pub use spdm_codec::SpdmCodec;

use crate::config::{self, MAX_ROOT_CERT_SUPPORT, MAX_SPDM_SESSION_COUNT};
use crate::error::{
    SpdmResult, SPDM_STATUS_BUFFER_FULL, SPDM_STATUS_CRYPTO_ERROR, SPDM_STATUS_DECAP_FAIL,
    SPDM_STATUS_INVALID_CERT, SPDM_STATUS_INVALID_PARAMETER, SPDM_STATUS_INVALID_STATE_LOCAL,
    SPDM_STATUS_SESSION_NUMBER_EXCEED,
};

use codec::{enum_builder, Codec, Reader, Writer};
use session::*;

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

enum_builder! {
    @U8
    EnumName: SpdmConnectionState;
    EnumVal{
        // Before GET_VERSION/VERSION
        SpdmConnectionNotStarted => 0x0,
        // After GET_VERSION/VERSION
        SpdmConnectionAfterVersion => 0x1,
        // After GET_CAPABILITIES/CAPABILITIES
        SpdmConnectionAfterCapabilities => 0x2,
        // After NEGOTIATE_ALGORITHMS/ALGORITHMS
        SpdmConnectionNegotiated => 0x3,
        // After GET_DIGESTS/DIGESTS
        SpdmConnectionAfterDigest => 0x4,
        // After GET_CERTIFICATE/CERTIFICATE
        SpdmConnectionAfterCertificate => 0x5,
        // After CHALLENGE/CHALLENGE_AUTH,
        // and ENCAP CHALLENGE/CHALLENGE_AUTH if MUT_AUTH is enabled.
        SpdmConnectionAuthenticated => 0x6
    }
}
#[allow(clippy::derivable_impls)]
impl Default for SpdmConnectionState {
    fn default() -> SpdmConnectionState {
        SpdmConnectionState::SpdmConnectionNotStarted
    }
}

#[cfg(feature = "hashed-transcript-data")]
pub use crate::crypto::SpdmHashCtx;

#[cfg(feature = "downcast")]
use core::any::Any;

/// The maximum amount of time the Responder has to provide a
/// response to requests that do not require cryptographic processing, such
/// as the GET_CAPABILITIES , GET_VERSION , or NEGOTIATE_ALGORITHMS
/// request messages. See SPDM spec. 1.1.0  Page 29 for more information:
/// https://www.dmtf.org/sites/default/files/standards/documents/DSP0274_1.1.0.pdf
pub const ST1: usize = 1_000_000;

/// used to as the first next_half_session_id
pub const INITIAL_SESSION_ID: u16 = 0xFFFD;
pub const INVALID_HALF_SESSION_ID: u16 = 0x0;
pub const INVALID_SESSION_ID: u32 = 0x0;

#[maybe_async::maybe_async]
pub trait SpdmDeviceIo {
    async fn send(&mut self, buffer: Arc<&[u8]>) -> SpdmResult;

    async fn receive(
        &mut self,
        buffer: Arc<Mutex<&mut [u8]>>,
        timeout: usize,
    ) -> Result<usize, usize>;

    async fn flush_all(&mut self) -> SpdmResult;

    #[cfg(feature = "downcast")]
    fn as_any(&mut self) -> &mut dyn Any;
}

use core::fmt::Debug;

#[maybe_async::maybe_async]
pub trait SpdmTransportEncap {
    async fn encap(
        &mut self,
        spdm_buffer: Arc<&[u8]>,
        transport_buffer: Arc<Mutex<&mut [u8]>>,
        secured_message: bool,
    ) -> SpdmResult<usize>;

    async fn decap(
        &mut self,
        transport_buffer: Arc<&[u8]>,
        spdm_buffer: Arc<Mutex<&mut [u8]>>,
    ) -> SpdmResult<(usize, bool)>;

    async fn encap_app(
        &mut self,
        spdm_buffer: Arc<&[u8]>,
        app_buffer: Arc<Mutex<&mut [u8]>>,
        is_app_message: bool,
    ) -> SpdmResult<usize>;

    async fn decap_app(
        &mut self,
        app_buffer: Arc<&[u8]>,
        spdm_buffer: Arc<Mutex<&mut [u8]>>,
    ) -> SpdmResult<(usize, bool)>;

    // for session
    fn get_sequence_number_count(&mut self) -> u8;
    fn get_max_random_count(&mut self) -> u16;
}

pub const SPDM_CONTEXT_APP_DATA_BUFFER_SIZE: usize = 1024;

pub struct SpdmContext {
    pub device_io: Arc<Mutex<dyn SpdmDeviceIo + Send + Sync>>,
    pub transport_encap: Arc<Mutex<dyn SpdmTransportEncap + Send + Sync>>,

    pub config_info: SpdmConfigInfo,
    pub negotiate_info: SpdmNegotiateInfo,
    pub runtime_info: SpdmRuntimeInfo,

    pub provision_info: SpdmProvisionInfo,
    pub peer_info: SpdmPeerInfo,

    #[cfg(feature = "mut-auth")]
    pub encap_context: SpdmEncapContext,

    #[cfg(feature = "mandatory-mut-auth")]
    pub mut_auth_done: bool,

    pub app_context_data_buffer: [u8; SPDM_CONTEXT_APP_DATA_BUFFER_SIZE],

    #[cfg(feature = "chunk-cap")]
    pub chunk_context: SpdmChunkContext,
    #[cfg(feature = "chunk-cap")]
    pub chunk_req_handle: u8,
    #[cfg(feature = "chunk-cap")]
    pub chunk_rsp_handle: u8,

    #[cfg(feature = "respond-if-ready")]
    pub respond_if_ready: Option<SpdmRespondIfReadyContext>,

    pub session: [SpdmSession; config::MAX_SPDM_SESSION_COUNT],
}

impl SpdmContext {
    pub fn new(
        device_io: Arc<Mutex<dyn SpdmDeviceIo + Send + Sync>>,
        transport_encap: Arc<Mutex<dyn SpdmTransportEncap + Send + Sync>>,
        config_info: SpdmConfigInfo,
        provision_info: SpdmProvisionInfo,
    ) -> Self {
        SpdmContext {
            device_io,
            transport_encap,
            config_info,
            negotiate_info: SpdmNegotiateInfo::default(),
            runtime_info: SpdmRuntimeInfo::default(),
            provision_info,
            peer_info: SpdmPeerInfo::default(),
            #[cfg(feature = "mut-auth")]
            encap_context: SpdmEncapContext::default(),
            #[cfg(feature = "mandatory-mut-auth")]
            mut_auth_done: false,
            app_context_data_buffer: [0u8; SPDM_CONTEXT_APP_DATA_BUFFER_SIZE],
            session: gen_array(config::MAX_SPDM_SESSION_COUNT),
            #[cfg(feature = "chunk-cap")]
            chunk_context: SpdmChunkContext::default(),
            #[cfg(feature = "chunk-cap")]
            chunk_req_handle: 0,
            #[cfg(feature = "chunk-cap")]
            chunk_rsp_handle: 0,
            #[cfg(feature = "respond-if-ready")]
            respond_if_ready: None,
        }
    }

    pub fn get_hash_size(&self) -> u16 {
        self.negotiate_info.base_hash_sel.get_size()
    }

    /// The certificate model of the peer's certificate slot `slot_id`.
    ///
    /// With a multi-key connection each slot has its own model, reported in
    /// DIGESTS. Otherwise a Responder uses the AliasCert model when it sets
    /// ALIAS_CERT_CAP and the DeviceCert model when not, and a Requester uses
    /// the DeviceCert model.
    pub(crate) fn peer_cert_model(
        &self,
        slot_id: u8,
        is_requester_cert: bool,
    ) -> SpdmCertificateModelType {
        let multi_key = if is_requester_cert {
            self.negotiate_info.multi_key_conn_req
        } else {
            self.negotiate_info.multi_key_conn_rsp
        };
        if multi_key {
            self.peer_info
                .peer_cert_info
                .get(slot_id as usize)
                .copied()
                .flatten()
                .unwrap_or(SpdmCertificateModelType::SpdmCertModelTypeNone)
        } else if !is_requester_cert
            && self
                .negotiate_info
                .rsp_capabilities_sel
                .contains(SpdmResponseCapabilityFlags::ALIAS_CERT_CAP)
        {
            SpdmCertificateModelType::SpdmCertModelTypeAliasCert
        } else {
            SpdmCertificateModelType::SpdmCertModelTypeDeviceCert
        }
    }

    /// Check the DSP0274 1.4.0 Table 48 mandatory fields of every supplied
    /// certificate of slot `slot_id`. Earlier versions are not checked.
    fn check_peer_certificate_fields(
        &self,
        certs: &[u8],
        slot_id: u8,
        is_requester_cert: bool,
    ) -> SpdmResult {
        use spdm_x509::x509::spdm_validator::{
            validate_spdm14_certificate_chain_fields, SpdmCertificateModel,
        };

        if self.negotiate_info.spdm_version_sel < SpdmVersion::SpdmVersion14 {
            return Ok(());
        }
        let model = match self.peer_cert_model(slot_id, is_requester_cert) {
            SpdmCertificateModelType::SpdmCertModelTypeDeviceCert => {
                SpdmCertificateModel::DeviceCert
            }
            SpdmCertificateModelType::SpdmCertModelTypeAliasCert => SpdmCertificateModel::AliasCert,
            SpdmCertificateModelType::SpdmCertModelTypeGenericCert if slot_id != 0 => {
                SpdmCertificateModel::GenericCert
            }
            _ => {
                error!(
                    "Missing or invalid peer certificate model for slot {}\n",
                    slot_id
                );
                return Err(SPDM_STATUS_INVALID_CERT);
            }
        };
        validate_spdm14_certificate_chain_fields(certs, model).map_err(|e| {
            error!("SPDM 1.4 peer certificate fields failed: {:?}\n", e);
            SPDM_STATUS_INVALID_CERT
        })
    }

    /// Verify `peer_info.peer_cert_chain_temp`, the certificate chain the peer
    /// returned for slot `slot_id` in GET_CERTIFICATE (`is_requester_cert ==
    /// false`) or in the encapsulated GET_CERTIFICATE (`is_requester_cert ==
    /// true`).
    pub(crate) fn verify_peer_certificate_chain(
        &self,
        slot_id: u8,
        is_requester_cert: bool,
    ) -> SpdmResult {
        let peer_cert_chain = self
            .peer_info
            .peer_cert_chain_temp
            .as_ref()
            .ok_or_else(|| {
                error!("peer_cert_chain is not populated!\n");
                SPDM_STATUS_INVALID_PARAMETER
            })?;

        let hash_size = self.get_hash_size() as usize;
        let total_len = peer_cert_chain.data_size as usize;
        if hash_size == 0 || total_len > peer_cert_chain.data.len() || total_len <= 4 + hash_size {
            return Err(SPDM_STATUS_INVALID_CERT);
        }

        // CertificateChain header: Length (2 bytes) and Reserved (2 bytes) before
        // SPDM 1.4, a 4-byte Length from SPDM 1.4 on.
        let length = u32::from_le_bytes([
            peer_cert_chain.data[0],
            peer_cert_chain.data[1],
            peer_cert_chain.data[2],
            peer_cert_chain.data[3],
        ]);
        if length != peer_cert_chain.data_size {
            return Err(SPDM_STATUS_INVALID_CERT);
        }
        if self.negotiate_info.spdm_version_sel < SpdmVersion::SpdmVersion14
            && length > u16::MAX as u32
        {
            return Err(SPDM_STATUS_INVALID_CERT);
        }

        let wire_root_hash = &peer_cert_chain.data[4..(4 + hash_size)];
        let certs = &peer_cert_chain.data[(4 + hash_size)..total_len];
        self.check_peer_certificate_fields(certs, slot_id, is_requester_cert)?;

        let (asym_sel, pqc_sel) = if is_requester_cert {
            (
                self.negotiate_info.req_asym_sel.to_base(),
                self.negotiate_info.pqc_req_asym_sel.to_base(),
            )
        } else {
            (
                self.negotiate_info.base_asym_sel,
                self.negotiate_info.pqc_asym_sel,
            )
        };
        let anchors = self
            .provision_info
            .peer_root_cert_data
            .iter()
            .flatten()
            .filter_map(|root| root.data.get(..root.data_size as usize));
        let anchors_provisioned = anchors.clone().next().is_some();

        let (first_begin, first_end) = crypto::cert_operation::get_cert_from_cert_chain(certs, 0)?;
        let first_cert = &certs[first_begin..first_end];
        let mut full_chain: Option<Vec<u8>> = None;
        if crypto::is_root_certificate(first_cert).is_ok() {
            let root_hash = crypto::hash::hash_all(self.negotiate_info.base_hash_sel, first_cert)
                .ok_or(SPDM_STATUS_CRYPTO_ERROR)?;
            if !ct_eq(root_hash.as_ref(), wire_root_hash) {
                error!("root_hash - fail!\n");
                return Err(SPDM_STATUS_INVALID_CERT);
            }
            if anchors_provisioned && !anchors.clone().any(|root| root == first_cert) {
                error!("Root certificate does not match any provisioned trust anchor\n");
                return Err(SPDM_STATUS_INVALID_CERT);
            }
        } else {
            // DSP0274: the chain may omit the root; RootHash is then the hash
            // of the root that signed the first certificate.
            let mut matched = None;
            for root in anchors {
                let hash = crypto::hash::hash_all(self.negotiate_info.base_hash_sel, root)
                    .ok_or(SPDM_STATUS_CRYPTO_ERROR)?;
                if ct_eq(hash.as_ref(), wire_root_hash) {
                    matched = Some(root);
                    break;
                }
            }
            match matched {
                Some(root) => {
                    if crypto::is_root_certificate(root).is_err() {
                        error!("Provisioned trust anchor is not a self-signed root\n");
                        return Err(SPDM_STATUS_INVALID_CERT);
                    }
                    full_chain = Some([root, certs].concat());
                }
                None if anchors_provisioned => {
                    error!("Omitted root does not match any provisioned trust anchor\n");
                    return Err(SPDM_STATUS_INVALID_CERT);
                }
                // The first certificate is then verified as a partial-chain anchor.
                None => {}
            }
        }
        if !anchors_provisioned {
            // Devices may be assigned at runtime, so the trust anchor can be
            // unknown here. The integrator verifies the authority later.
            warn!("No trust anchor provisioned - cert chain authority not verified\n");
        }

        // From SPDM 1.2 the leaf key must match the peer's negotiated
        // algorithm; issuer signatures need not use that algorithm or hash.
        let verification = if self.negotiate_info.spdm_version_sel >= SpdmVersion::SpdmVersion12 {
            spdm_x509::x509::spdm_validator::validate_spdm_certificate_chain_algorithms(
                certs,
                asym_sel.bits(),
                pqc_sel.bits(),
            )
            .map_err(|e| {
                error!(
                    "Peer leaf key does not match the negotiated algorithm: {:?}\n",
                    e
                );
                SPDM_STATUS_INVALID_CERT
            })?;
            crypto::cert_operation::verify_cert_chain(
                full_chain.as_deref().unwrap_or(certs),
                SpdmBaseAsymAlgo::empty(),
                SpdmPqcAsymAlgo::empty(),
                SpdmBaseHashAlgo::empty(),
            )
        } else {
            crypto::cert_operation::verify_cert_chain(
                full_chain.as_deref().unwrap_or(certs),
                asym_sel,
                pqc_sel,
                self.negotiate_info.base_hash_sel,
            )
        };
        if verification.is_err() {
            error!("cert_chain verification - fail!\n");
            return Err(SPDM_STATUS_INVALID_CERT);
        }
        info!("integrity of cert_chain is verified!\n");

        let (leaf_begin, leaf_end) = crypto::cert_operation::get_cert_from_cert_chain(certs, -1)?;
        let model = self.peer_cert_model(slot_id, is_requester_cert);
        let is_alias_cert = model == SpdmCertificateModelType::SpdmCertModelTypeAliasCert;
        if crypto::check_chain_hardware_identity(certs, model).is_err() {
            error!("Hardware Identity verification - fail!\n");
            return Err(SPDM_STATUS_INVALID_CERT);
        }
        if crypto::check_leaf_certificate(
            &certs[leaf_begin..leaf_end],
            is_alias_cert,
            is_requester_cert,
        )
        .is_err()
        {
            error!("Leaf cert verification - fail!\n");
            return Err(SPDM_STATUS_INVALID_CERT);
        }
        info!("Leaf cert is verified\n");

        info!("cert_chain verification - pass!\n");
        Ok(())
    }

    pub fn get_asym_sig_size(&self) -> u16 {
        if self.negotiate_info.pqc_asym_sel != SpdmPqcAsymAlgo::empty() {
            self.negotiate_info.pqc_asym_sel.get_sig_size()
        } else {
            self.negotiate_info.base_asym_sel.get_sig_size()
        }
    }
    pub fn get_req_asym_sig_size(&self) -> u16 {
        if self.negotiate_info.pqc_req_asym_sel != SpdmPqcReqAsymAlgo::empty() {
            self.negotiate_info.pqc_req_asym_sel.get_sig_size()
        } else {
            self.negotiate_info.req_asym_sel.get_sig_size()
        }
    }
    /// Size of a signature generated by this endpoint. The Requester signs with
    /// ReqBaseAsymAlg or ReqPqcAsymAlg, the Responder with BaseAsymSel or PqcAsymSel.
    pub fn get_local_sig_size(&self) -> u16 {
        if self.runtime_info.is_requester {
            self.get_req_asym_sig_size()
        } else {
            self.get_asym_sig_size()
        }
    }
    /// Size of a signature generated by the peer. The Responder only receives
    /// signatures generated by the Requester, once a Requester signing algorithm
    /// is negotiated. The Requester only receives signatures from the Responder.
    pub fn get_peer_sig_size(&self) -> u16 {
        if !self.runtime_info.is_requester
            && (!self.negotiate_info.req_asym_sel.is_empty()
                || !self.negotiate_info.pqc_req_asym_sel.is_empty())
        {
            self.get_req_asym_sig_size()
        } else {
            self.get_asym_sig_size()
        }
    }
    pub fn get_req_key_exchange_size(&self) -> u16 {
        if self.negotiate_info.kem_sel != SpdmKemAlgo::empty() {
            self.negotiate_info.kem_sel.get_encap_key_size()
        } else {
            self.negotiate_info.dhe_sel.get_key_size()
        }
    }
    pub fn get_rsp_key_exchange_size(&self) -> u16 {
        if self.negotiate_info.kem_sel != SpdmKemAlgo::empty() {
            self.negotiate_info.kem_sel.get_cipher_text_size()
        } else {
            self.negotiate_info.dhe_sel.get_key_size()
        }
    }

    pub fn reset_runtime_info(&mut self) {
        self.runtime_info = SpdmRuntimeInfo::default();
    }

    pub fn reset_negotiate_info(&mut self) {
        self.negotiate_info = SpdmNegotiateInfo::default();
    }

    pub fn reset_peer_info(&mut self) {
        self.peer_info = SpdmPeerInfo::default();
    }

    pub fn reset_context(&mut self) {
        self.reset_runtime_info();
        self.reset_negotiate_info();
        self.reset_peer_info();

        #[cfg(feature = "mut-auth")]
        {
            self.encap_context = if self.encap_context.mut_auth_requested
                == SpdmKeyExchangeMutAuthAttributes::MUT_AUTH_REQ
            {
                SpdmEncapContext {
                    mut_auth_requested: SpdmKeyExchangeMutAuthAttributes::MUT_AUTH_REQ,
                    req_slot_id: self.encap_context.req_slot_id,
                    request_id: 0,
                    encap_cert_size: 0,
                }
            } else {
                SpdmEncapContext::default()
            };
        }

        #[cfg(feature = "mandatory-mut-auth")]
        {
            self.mut_auth_done = false;
        }

        for s in &mut self.session {
            s.set_default();
        }
    }

    pub fn get_immutable_session_via_id(&self, session_id: u32) -> Option<&SpdmSession> {
        self.session
            .iter()
            .find(|&session| session.get_session_id() == session_id)
    }

    pub fn get_session_via_id(&mut self, session_id: u32) -> Option<&mut SpdmSession> {
        self.session
            .iter_mut()
            .find(|session| session.get_session_id() == session_id)
    }

    pub fn get_next_avaiable_session(&mut self) -> Option<&mut SpdmSession> {
        self.get_session_via_id(0)
    }

    pub fn get_session_status(&self) -> [(u32, SpdmSessionState); config::MAX_SPDM_SESSION_COUNT] {
        let mut status =
            [(0u32, SpdmSessionState::SpdmSessionNotStarted); config::MAX_SPDM_SESSION_COUNT];
        for (i, it) in status
            .iter_mut()
            .enumerate()
            .take(config::MAX_SPDM_SESSION_COUNT)
        {
            it.0 = self.session[i].get_session_id();
            it.1 = self.session[i].get_session_state();
        }
        status
    }

    pub fn get_next_half_session_id(&self, is_requester: bool) -> SpdmResult<u16> {
        let shift = if is_requester { 0 } else { 16 };

        for (index, s) in self.session.iter().enumerate().take(MAX_SPDM_SESSION_COUNT) {
            if ((s.get_session_id() & (0xFFFF << shift)) >> shift) as u16 == INVALID_HALF_SESSION_ID
            {
                return Ok(INITIAL_SESSION_ID - index as u16);
            }
        }

        Err(SPDM_STATUS_SESSION_NUMBER_EXCEED)
    }

    pub fn construct_my_cert_chain(&mut self) -> SpdmResult {
        for slot_id in 0..SPDM_MAX_SLOT_NUMBER {
            if self.provision_info.my_cert_chain[slot_id].is_none()
                && self.provision_info.my_cert_chain_data[slot_id].is_some()
            {
                let cert_chain = self.provision_info.my_cert_chain_data[slot_id]
                    .as_ref()
                    .unwrap();
                let (root_cert_begin, root_cert_end) =
                    crypto::cert_operation::get_cert_from_cert_chain(
                        &cert_chain.data[..(cert_chain.data_size as usize)],
                        0,
                    )?;
                let root_cert = &cert_chain.data[root_cert_begin..root_cert_end];
                if let Some(root_hash) =
                    crypto::hash::hash_all(self.negotiate_info.base_hash_sel, root_cert)
                {
                    let data_size = 4 + root_hash.data_size as u32 + cert_chain.data_size;
                    let mut data = SpdmCertChainBuffer::default().data;
                    data[0] = (data_size & 0xFF) as u8;
                    data[1] = (data_size >> 8) as u8;
                    data[2] = (data_size >> 16) as u8;
                    data[3] = (data_size >> 24) as u8;
                    data[4..(4 + root_hash.data_size as usize)]
                        .copy_from_slice(&root_hash.data[..(root_hash.data_size as usize)]);
                    data[(4 + root_hash.data_size as usize)..(data_size as usize)]
                        .copy_from_slice(&cert_chain.data[..(cert_chain.data_size as usize)]);
                    debug!("my_cert_chain - {:02x?}\n", &data[..(data_size as usize)]);
                    self.provision_info.my_cert_chain[slot_id] =
                        Some(SpdmCertChainBuffer { data_size, data });
                } else {
                    return Err(SPDM_STATUS_CRYPTO_ERROR);
                }
            }
        }

        Ok(())
    }

    pub fn get_signing_prefix_context(&self) -> [u8; 64] {
        let spdm_version = u8::from(self.negotiate_info.spdm_version_sel);
        let mut signing_prefix = SPDM_VERSION_1_X_SIGNING_PREFIX_CONTEXT;
        for i in 0..SPDM_VERSION_SIGNING_PREFIX_NUMBER {
            signing_prefix[SPDM_VERSION_SIGNING_PREFIX_LENGTH * i
                + SPDM_VERSION_SIGNING_PREFIX_MAJOR_VER_INDEX] = 0x30 + ((spdm_version >> 4) & 0xF);
            signing_prefix[SPDM_VERSION_SIGNING_PREFIX_LENGTH * i
                + SPDM_VERSION_SIGNING_PREFIX_MINOR_VER_INDEX] = 0x30 + (spdm_version & 0xF);
        }
        signing_prefix
    }

    pub fn append_message_a(&mut self, new_message: &[u8]) -> SpdmResult {
        self.runtime_info
            .message_a
            .append_message(new_message)
            .ok_or(SPDM_STATUS_BUFFER_FULL)?;
        Ok(())
    }
    pub fn reset_message_a(&mut self) {
        self.runtime_info.message_a.reset_message();
    }

    pub fn append_message_b(&mut self, new_message: &[u8]) -> SpdmResult {
        #[cfg(not(feature = "hashed-transcript-data"))]
        {
            self.runtime_info
                .message_b
                .append_message(new_message)
                .ok_or(SPDM_STATUS_BUFFER_FULL)?;
        }

        #[cfg(feature = "hashed-transcript-data")]
        {
            let is_empty_context = self.runtime_info.digest_context_m1m2.is_none();
            if is_empty_context {
                self.runtime_info.digest_context_m1m2 =
                    crypto::hash::hash_ctx_init(self.negotiate_info.base_hash_sel);
                if self.runtime_info.digest_context_m1m2.is_none() {
                    return Err(SPDM_STATUS_INVALID_STATE_LOCAL);
                }
            }

            if let Some(ctx) = self.runtime_info.digest_context_m1m2.as_mut() {
                if is_empty_context {
                    crypto::hash::hash_ctx_update(ctx, self.runtime_info.message_a.as_ref())?;
                }
                crypto::hash::hash_ctx_update(ctx, new_message)?;
            }
        }

        Ok(())
    }
    pub fn reset_message_b(&mut self) {
        #[cfg(not(feature = "hashed-transcript-data"))]
        {
            self.runtime_info.message_b.reset_message();
        }

        #[cfg(feature = "hashed-transcript-data")]
        {
            self.runtime_info.digest_context_m1m2 = None;
        }
    }

    pub fn append_message_c(&mut self, new_message: &[u8]) -> SpdmResult {
        #[cfg(not(feature = "hashed-transcript-data"))]
        {
            self.runtime_info
                .message_c
                .append_message(new_message)
                .ok_or(SPDM_STATUS_BUFFER_FULL)?;
        }

        #[cfg(feature = "hashed-transcript-data")]
        {
            let is_empty_context = self.runtime_info.digest_context_m1m2.is_none();
            if is_empty_context {
                self.runtime_info.digest_context_m1m2 =
                    crypto::hash::hash_ctx_init(self.negotiate_info.base_hash_sel);
                if self.runtime_info.digest_context_m1m2.is_none() {
                    return Err(SPDM_STATUS_CRYPTO_ERROR);
                }
            }

            if let Some(ctx) = self.runtime_info.digest_context_m1m2.as_mut() {
                if is_empty_context {
                    crypto::hash::hash_ctx_update(ctx, self.runtime_info.message_a.as_ref())?;
                }
                crypto::hash::hash_ctx_update(ctx, new_message)?;
            }
        }

        Ok(())
    }
    pub fn reset_message_c(&mut self) {
        #[cfg(not(feature = "hashed-transcript-data"))]
        {
            self.runtime_info.message_c.reset_message();
        }

        #[cfg(feature = "hashed-transcript-data")]
        {
            self.runtime_info.digest_context_m1m2 = None;
        }
    }

    pub fn append_message_m(&mut self, session_id: Option<u32>, new_message: &[u8]) -> SpdmResult {
        #[cfg(not(feature = "hashed-transcript-data"))]
        match session_id {
            None => self
                .runtime_info
                .message_m
                .append_message(new_message)
                .ok_or(SPDM_STATUS_BUFFER_FULL)?,
            Some(session_id) => {
                let session = if let Some(s) = self.get_session_via_id(session_id) {
                    s
                } else {
                    return Err(SPDM_STATUS_INVALID_STATE_LOCAL);
                };
                session
                    .runtime_info
                    .message_m
                    .append_message(new_message)
                    .ok_or(SPDM_STATUS_BUFFER_FULL)?
            }
        };

        #[cfg(feature = "hashed-transcript-data")]
        {
            match session_id {
                Some(session_id) => {
                    let base_hash_sel = self.negotiate_info.base_hash_sel;
                    let spdm_version_sel = self.negotiate_info.spdm_version_sel;
                    let message_a = self.runtime_info.message_a.clone();

                    let session = if let Some(s) = self.get_session_via_id(session_id) {
                        s
                    } else {
                        return Err(SPDM_STATUS_INVALID_STATE_LOCAL);
                    };
                    let is_empty_context = session.runtime_info.digest_context_l1l2.is_none();
                    if is_empty_context {
                        session.runtime_info.digest_context_l1l2 =
                            crypto::hash::hash_ctx_init(base_hash_sel);
                        if session.runtime_info.digest_context_l1l2.is_none() {
                            return Err(SPDM_STATUS_CRYPTO_ERROR);
                        }
                    }

                    if let Some(ctx) = session.runtime_info.digest_context_l1l2.as_mut() {
                        if is_empty_context && spdm_version_sel >= SpdmVersion::SpdmVersion12 {
                            crypto::hash::hash_ctx_update(ctx, message_a.as_ref())?;
                        }
                        crypto::hash::hash_ctx_update(ctx, new_message)?;
                    }
                }
                None => {
                    let is_empty_context = self.runtime_info.digest_context_l1l2.is_none();
                    if is_empty_context {
                        self.runtime_info.digest_context_l1l2 =
                            crypto::hash::hash_ctx_init(self.negotiate_info.base_hash_sel);
                        if self.runtime_info.digest_context_l1l2.is_none() {
                            return Err(SPDM_STATUS_CRYPTO_ERROR);
                        }
                    }

                    if let Some(ctx) = self.runtime_info.digest_context_l1l2.as_mut() {
                        if is_empty_context
                            && self.negotiate_info.spdm_version_sel >= SpdmVersion::SpdmVersion12
                        {
                            crypto::hash::hash_ctx_update(
                                ctx,
                                self.runtime_info.message_a.as_ref(),
                            )?;
                        }
                        crypto::hash::hash_ctx_update(ctx, new_message)?;
                    }
                }
            }
        }

        Ok(())
    }
    pub fn reset_message_m(&mut self, session_id: Option<u32>) {
        #[cfg(not(feature = "hashed-transcript-data"))]
        match session_id {
            None => self.runtime_info.message_m.reset_message(),
            Some(session_id) => {
                let session = if let Some(s) = self.get_session_via_id(session_id) {
                    s
                } else {
                    return;
                };
                session.runtime_info.message_m.reset_message();
            }
        }

        #[cfg(feature = "hashed-transcript-data")]
        {
            match session_id {
                Some(session_id) => {
                    let session = if let Some(s) = self.get_session_via_id(session_id) {
                        s
                    } else {
                        return;
                    };
                    session.runtime_info.digest_context_l1l2 = None;
                }
                None => {
                    self.runtime_info.digest_context_l1l2 = None;
                }
            }
        }
    }

    pub fn append_message_k(&mut self, session_id: u32, new_message: &[u8]) -> SpdmResult {
        #[cfg(feature = "hashed-transcript-data")]
        let vdm_transcript = self
            .runtime_info
            .vdm_message_transcript_before_key_exchange
            .clone();

        let session = self
            .get_session_via_id(session_id)
            .ok_or(SPDM_STATUS_INVALID_STATE_LOCAL)?;

        #[cfg(not(feature = "hashed-transcript-data"))]
        {
            session
                .runtime_info
                .message_k
                .append_message(new_message)
                .ok_or(SPDM_STATUS_BUFFER_FULL)?;
        }

        #[cfg(feature = "hashed-transcript-data")]
        {
            let mut first_update = false;
            if session.runtime_info.digest_context_th.is_none() {
                session.runtime_info.digest_context_th =
                    crypto::hash::hash_ctx_init(session.get_crypto_param().base_hash_algo);
                if session.runtime_info.digest_context_th.is_none() {
                    return Err(SPDM_STATUS_CRYPTO_ERROR);
                }
                first_update = true;
            }

            if first_update {
                crypto::hash::hash_ctx_update(
                    session.runtime_info.digest_context_th.as_mut().unwrap(),
                    session.runtime_info.message_a.as_ref(),
                )?;
                if let Some(vdm_transcript) = vdm_transcript {
                    crypto::hash::hash_ctx_update(
                        session.runtime_info.digest_context_th.as_mut().unwrap(),
                        &vdm_transcript.1[..vdm_transcript.0],
                    )?;
                } else if let Some(cert_hash) = &session.runtime_info.rsp_cert_hash {
                    crypto::hash::hash_ctx_update(
                        session.runtime_info.digest_context_th.as_mut().unwrap(),
                        cert_hash.as_ref(),
                    )?;
                }
            }

            crypto::hash::hash_ctx_update(
                session.runtime_info.digest_context_th.as_mut().unwrap(),
                new_message,
            )?;
        }

        Ok(())
    }
    pub fn reset_message_k(&mut self, session_id: u32) {
        let session = self.get_session_via_id(session_id).unwrap();

        #[cfg(not(feature = "hashed-transcript-data"))]
        {
            session.runtime_info.message_f.reset_message();
        }

        #[cfg(feature = "hashed-transcript-data")]
        {
            session.runtime_info.digest_context_th = None;
        }
    }

    #[cfg(not(feature = "hashed-transcript-data"))]
    pub fn append_message_f(
        &mut self,
        _is_requester: bool,
        session_id: u32,
        new_message: &[u8],
    ) -> SpdmResult {
        let session = self
            .get_session_via_id(session_id)
            .ok_or(SPDM_STATUS_INVALID_STATE_LOCAL)?;
        let _ = session
            .runtime_info
            .message_f
            .append_message(new_message)
            .ok_or(SPDM_STATUS_BUFFER_FULL)?;
        Ok(())
    }

    #[cfg(feature = "hashed-transcript-data")]
    pub fn append_message_f(
        &mut self,
        is_requester: bool,
        session_id: u32,
        new_message: &[u8],
    ) -> SpdmResult {
        let session = self
            .get_immutable_session_via_id(session_id)
            .ok_or(SPDM_STATUS_INVALID_STATE_LOCAL)?;
        if session.runtime_info.digest_context_th.is_none() {
            return Err(SPDM_STATUS_INVALID_STATE_LOCAL);
        }

        if !session.runtime_info.message_f_initialized {
            if !session.get_use_psk() && !session.get_mut_auth_requested().is_empty() {
                let vdm_transcript = session
                    .runtime_info
                    .vdm_message_transcript_before_finish
                    .clone();

                if let Some(vdm_transcript) = vdm_transcript {
                    let session = self
                        .get_session_via_id(session_id)
                        .ok_or(SPDM_STATUS_INVALID_STATE_LOCAL)?;
                    crypto::hash::hash_ctx_update(
                        session.runtime_info.digest_context_th.as_mut().unwrap(),
                        &vdm_transcript.1[..vdm_transcript.0],
                    )?;
                } else {
                    let mut_cert_digest = if is_requester {
                        let slot_id = self.runtime_info.get_local_used_cert_chain_slot_id();
                        if slot_id == SPDM_PUB_KEY_SLOT_ID_KEY_EXCHANGE_RSP {
                            let my_pub_key = self
                                .provision_info
                                .my_pub_key
                                .as_ref()
                                .ok_or(SPDM_STATUS_INVALID_PARAMETER)?;
                            crypto::hash::hash_all(
                                self.negotiate_info.base_hash_sel,
                                my_pub_key.data[..my_pub_key.data_size as usize].as_ref(),
                            )
                        } else if let Some(cert_chain) =
                            &self.provision_info.my_cert_chain[slot_id as usize]
                        {
                            Some(
                                crypto::hash::hash_all(
                                    self.negotiate_info.base_hash_sel,
                                    &cert_chain.data[..cert_chain.data_size as usize],
                                )
                                .ok_or(SPDM_STATUS_CRYPTO_ERROR)?,
                            )
                        } else {
                            return Err(SPDM_STATUS_INVALID_STATE_LOCAL);
                        }
                    } else {
                        let slot_id = self.runtime_info.get_peer_used_cert_chain_slot_id();
                        if slot_id == SPDM_PUB_KEY_SLOT_ID_KEY_EXCHANGE_RSP {
                            let peer_pub_key = self
                                .provision_info
                                .peer_pub_key
                                .as_ref()
                                .ok_or(SPDM_STATUS_INVALID_PARAMETER)?;
                            crypto::hash::hash_all(
                                self.negotiate_info.base_hash_sel,
                                peer_pub_key.data[..peer_pub_key.data_size as usize].as_ref(),
                            )
                        } else if let Some(cert_chain) =
                            &self.peer_info.peer_cert_chain[slot_id as usize]
                        {
                            Some(
                                crypto::hash::hash_all(
                                    self.negotiate_info.base_hash_sel,
                                    cert_chain.as_ref(),
                                )
                                .ok_or(SPDM_STATUS_CRYPTO_ERROR)?,
                            )
                        } else {
                            return Err(SPDM_STATUS_INVALID_STATE_LOCAL);
                        }
                    };
                    if let Some(mut_cert_digest) = mut_cert_digest {
                        let session = self
                            .get_session_via_id(session_id)
                            .ok_or(SPDM_STATUS_INVALID_STATE_LOCAL)?;
                        crypto::hash::hash_ctx_update(
                            session.runtime_info.digest_context_th.as_mut().unwrap(),
                            &mut_cert_digest.data[..mut_cert_digest.data_size as usize],
                        )?;
                    }
                }
            };

            let session = self
                .get_session_via_id(session_id)
                .ok_or(SPDM_STATUS_INVALID_STATE_LOCAL)?;
            session.runtime_info.message_f_initialized = true;
        }

        let session = self
            .get_session_via_id(session_id)
            .ok_or(SPDM_STATUS_INVALID_STATE_LOCAL)?;
        crypto::hash::hash_ctx_update(
            session.runtime_info.digest_context_th.as_mut().unwrap(),
            new_message,
        )
    }

    pub fn reset_message_f(&mut self, session_id: u32) {
        let session = self.get_session_via_id(session_id).unwrap();

        #[cfg(not(feature = "hashed-transcript-data"))]
        {
            session.runtime_info.message_f.reset_message();
        }

        #[cfg(feature = "hashed-transcript-data")]
        {
            session.runtime_info.digest_context_th = None;
        }
    }

    #[cfg(not(feature = "hashed-transcript-data"))]
    pub fn calc_req_transcript_data(
        &self,
        use_psk: bool,
        is_mut_auth: bool,
        message_k: &ManagedBufferK,
        message_f: Option<&ManagedBufferF>,
        vdm_transcript_before_finish: Option<&ManagedVdmBuffer>,
    ) -> SpdmResult<ManagedBufferTH> {
        let mut message = ManagedBufferTH::default();
        message
            .append_message(self.runtime_info.message_a.as_ref())
            .ok_or(SPDM_STATUS_BUFFER_FULL)?;
        debug!("message_a - {:02x?}", self.runtime_info.message_a.as_ref());

        if !use_psk {
            let vdm_transcript = self
                .runtime_info
                .vdm_message_transcript_before_key_exchange
                .clone();
            if let Some(vdm_transcript) = vdm_transcript {
                message
                    .append_message(&vdm_transcript.1[..vdm_transcript.0])
                    .ok_or(SPDM_STATUS_BUFFER_FULL)?;
            } else {
                let slot_id = self.runtime_info.get_peer_used_cert_chain_slot_id();
                let cert_chain_hash = if slot_id == SPDM_PUB_KEY_SLOT_ID_KEY_EXCHANGE {
                    if self.provision_info.peer_pub_key.is_none() {
                        error!("peer_pub_key is not populated!\n");
                        return Err(SPDM_STATUS_INVALID_PARAMETER);
                    }

                    let pub_key = self.provision_info.peer_pub_key.as_ref().unwrap();
                    crypto::hash::hash_all(
                        self.negotiate_info.base_hash_sel,
                        pub_key.data[..pub_key.data_size as usize].as_ref(),
                    )
                    .ok_or(SPDM_STATUS_CRYPTO_ERROR)?
                } else {
                    if self.peer_info.peer_cert_chain[slot_id as usize].is_none() {
                        error!("peer_cert_chain is not populated!\n");
                        return Err(SPDM_STATUS_INVALID_PARAMETER);
                    }

                    let cert_chain_data = &self.peer_info.peer_cert_chain[slot_id as usize]
                        .as_ref()
                        .ok_or(SPDM_STATUS_INVALID_PARAMETER)?
                        .data[..(self.peer_info.peer_cert_chain
                        [slot_id as usize]
                        .as_ref()
                        .ok_or(SPDM_STATUS_INVALID_PARAMETER)?
                        .data_size as usize)];
                    debug!("cert_chain_data - {:02x?}", cert_chain_data);
                    crypto::hash::hash_all(self.negotiate_info.base_hash_sel, cert_chain_data)
                        .ok_or(SPDM_STATUS_CRYPTO_ERROR)?
                };
                message
                    .append_message(cert_chain_hash.as_ref())
                    .ok_or(SPDM_STATUS_BUFFER_FULL)?;
            }
        }
        message
            .append_message(message_k.as_ref())
            .ok_or(SPDM_STATUS_BUFFER_FULL)?;
        debug!("message_k - {:02x?}", message_k.as_ref());

        if !use_psk && is_mut_auth {
            if let Some(vdm_transcript) = vdm_transcript_before_finish {
                message
                    .append_message(&vdm_transcript.1[..vdm_transcript.0])
                    .ok_or(SPDM_STATUS_BUFFER_FULL)?;
            } else {
                let slot_id = self.runtime_info.get_local_used_cert_chain_slot_id();
                let cert_chain_hash = if slot_id == SPDM_PUB_KEY_SLOT_ID_KEY_EXCHANGE_RSP {
                    if self.provision_info.my_pub_key.is_none() {
                        error!("my_pub_key is not populated!\n");
                        return Err(SPDM_STATUS_INVALID_PARAMETER);
                    }

                    let pub_key = self.provision_info.my_pub_key.as_ref().unwrap();
                    crypto::hash::hash_all(
                        self.negotiate_info.base_hash_sel,
                        pub_key.data[..pub_key.data_size as usize].as_ref(),
                    )
                    .ok_or(SPDM_STATUS_CRYPTO_ERROR)?
                } else {
                    if self.provision_info.my_cert_chain[slot_id as usize].is_none() {
                        error!("mut cert_chain is not populated!\n");
                        return Err(SPDM_STATUS_INVALID_PARAMETER);
                    }

                    let cert_chain_data = &self.provision_info.my_cert_chain[slot_id as usize]
                        .as_ref()
                        .ok_or(SPDM_STATUS_INVALID_PARAMETER)?
                        .data[..(self.provision_info.my_cert_chain
                        [slot_id as usize]
                        .as_ref()
                        .ok_or(SPDM_STATUS_INVALID_PARAMETER)?
                        .data_size as usize)];
                    debug!("my_cert_chain_data - {:02x?}", cert_chain_data);
                    crypto::hash::hash_all(self.negotiate_info.base_hash_sel, cert_chain_data)
                        .ok_or(SPDM_STATUS_CRYPTO_ERROR)?
                };
                message
                    .append_message(cert_chain_hash.as_ref())
                    .ok_or(SPDM_STATUS_BUFFER_FULL)?;
            }
        }

        if let Some(message_f) = message_f {
            message
                .append_message(message_f.as_ref())
                .ok_or(SPDM_STATUS_BUFFER_FULL)?;
            debug!("message_f - {:02x?}", message_f.as_ref());
        }

        Ok(message)
    }

    #[cfg(not(feature = "hashed-transcript-data"))]
    pub fn calc_rsp_transcript_data(
        &self,
        use_psk: bool,
        is_mut_auth: bool,
        message_k: &ManagedBufferK,
        message_f: Option<&ManagedBufferF>,
        vdm_transcript_before_finish: Option<&ManagedVdmBuffer>,
    ) -> SpdmResult<ManagedBufferTH> {
        let mut message = ManagedBufferTH::default();
        message
            .append_message(self.runtime_info.message_a.as_ref())
            .ok_or(SPDM_STATUS_BUFFER_FULL)?;
        debug!("message_a - {:02x?}", self.runtime_info.message_a.as_ref());
        if !use_psk {
            let vdm_transcript = self
                .runtime_info
                .vdm_message_transcript_before_key_exchange
                .clone();
            if let Some(vdm_transcript) = vdm_transcript {
                message
                    .append_message(&vdm_transcript.1[..vdm_transcript.0])
                    .ok_or(SPDM_STATUS_BUFFER_FULL)?;
            } else {
                let slot_id = self.runtime_info.get_local_used_cert_chain_slot_id();
                let cert_chain_hash = if slot_id == SPDM_PUB_KEY_SLOT_ID_KEY_EXCHANGE {
                    if self.provision_info.my_pub_key.is_none() {
                        error!("my_pub_key is not populated!\n");
                        return Err(SPDM_STATUS_INVALID_PARAMETER);
                    }

                    let pub_key = self.provision_info.my_pub_key.as_ref().unwrap();
                    crypto::hash::hash_all(
                        self.negotiate_info.base_hash_sel,
                        pub_key.data[..pub_key.data_size as usize].as_ref(),
                    )
                    .ok_or(SPDM_STATUS_CRYPTO_ERROR)?
                } else {
                    if self.provision_info.my_cert_chain[slot_id as usize].is_none() {
                        error!("my_cert_chain is not populated!\n");
                        return Err(SPDM_STATUS_INVALID_STATE_LOCAL);
                    }

                    let my_cert_chain_data = self.provision_info.my_cert_chain[slot_id as usize]
                        .as_ref()
                        .ok_or(SPDM_STATUS_INVALID_STATE_LOCAL)?;
                    let cert_chain_data = my_cert_chain_data.as_ref();
                    debug!("cert_chain_data - {:02x?}", cert_chain_data);
                    crypto::hash::hash_all(self.negotiate_info.base_hash_sel, cert_chain_data)
                        .ok_or(SPDM_STATUS_CRYPTO_ERROR)?
                };

                message
                    .append_message(cert_chain_hash.as_ref())
                    .ok_or(SPDM_STATUS_BUFFER_FULL)?;
            }
        }
        message
            .append_message(message_k.as_ref())
            .ok_or(SPDM_STATUS_BUFFER_FULL)?;
        debug!("message_k - {:02x?}", message_k.as_ref());

        if !use_psk && is_mut_auth {
            if let Some(vdm_transcript) = vdm_transcript_before_finish {
                message
                    .append_message(&vdm_transcript.1[..vdm_transcript.0])
                    .ok_or(SPDM_STATUS_BUFFER_FULL)?;
            } else {
                let slot_id = self.runtime_info.get_peer_used_cert_chain_slot_id();
                let cert_chain_hash = if slot_id == SPDM_PUB_KEY_SLOT_ID_KEY_EXCHANGE_RSP {
                    if self.provision_info.peer_pub_key.is_none() {
                        error!("peer_pub_key is not populated!\n");
                        return Err(SPDM_STATUS_INVALID_PARAMETER);
                    }

                    let pub_key = self.provision_info.peer_pub_key.as_ref().unwrap();
                    crypto::hash::hash_all(
                        self.negotiate_info.base_hash_sel,
                        pub_key.data[..pub_key.data_size as usize].as_ref(),
                    )
                    .ok_or(SPDM_STATUS_CRYPTO_ERROR)?
                } else {
                    if self.peer_info.peer_cert_chain[slot_id as usize].is_none() {
                        error!("peer_cert_chain is not populated!\n");
                        return Err(SPDM_STATUS_INVALID_PARAMETER);
                    }

                    let cert_chain_data = &self.peer_info.peer_cert_chain[slot_id as usize]
                        .as_ref()
                        .ok_or(SPDM_STATUS_INVALID_PARAMETER)?
                        .as_ref();
                    debug!("peer_cert_chain_data - {:02x?}", cert_chain_data);
                    crypto::hash::hash_all(self.negotiate_info.base_hash_sel, cert_chain_data)
                        .ok_or(SPDM_STATUS_CRYPTO_ERROR)?
                };
                message
                    .append_message(cert_chain_hash.as_ref())
                    .ok_or(SPDM_STATUS_BUFFER_FULL)?;
            }
        }

        if let Some(message_f) = message_f {
            message
                .append_message(message_f.as_ref())
                .ok_or(SPDM_STATUS_BUFFER_FULL)?;
            debug!("message_f - {:02x?}", message_f.as_ref());
        }

        Ok(message)
    }

    #[cfg(not(feature = "hashed-transcript-data"))]
    pub fn calc_req_transcript_hash(
        &self,
        use_psk: bool,
        is_mut_auth: bool,
        session: &SpdmSession,
    ) -> SpdmResult<SpdmDigestStruct> {
        let message_k = &session.runtime_info.message_k;
        let message_f = Some(&session.runtime_info.message_f);
        let vdm_transcript_before_finish =
            &session.runtime_info.vdm_message_transcript_before_finish;
        let message = self.calc_req_transcript_data(
            use_psk,
            is_mut_auth,
            message_k,
            message_f,
            vdm_transcript_before_finish.as_ref(),
        )?;

        let transcript_hash =
            crypto::hash::hash_all(self.negotiate_info.base_hash_sel, message.as_ref())
                .ok_or(SPDM_STATUS_CRYPTO_ERROR)?;
        Ok(transcript_hash)
    }

    #[cfg(not(feature = "hashed-transcript-data"))]
    pub fn calc_rsp_transcript_hash(
        &self,
        use_psk: bool,
        is_mut_auth: bool,
        session: &SpdmSession,
    ) -> SpdmResult<SpdmDigestStruct> {
        let message_k = &session.runtime_info.message_k;
        let message_f = Some(&session.runtime_info.message_f);
        let vdm_transcript_before_finish =
            &session.runtime_info.vdm_message_transcript_before_finish;
        let message = self.calc_rsp_transcript_data(
            use_psk,
            is_mut_auth,
            message_k,
            message_f,
            vdm_transcript_before_finish.as_ref(),
        )?;

        let transcript_hash =
            crypto::hash::hash_all(self.negotiate_info.base_hash_sel, message.as_ref())
                .ok_or(SPDM_STATUS_CRYPTO_ERROR)?;
        Ok(transcript_hash)
    }

    #[cfg(feature = "hashed-transcript-data")]
    pub fn calc_req_transcript_hash(
        &self,
        _use_psk: bool,
        _is_mut_auth: bool,
        session: &SpdmSession,
    ) -> SpdmResult<SpdmDigestStruct> {
        let transcript_hash = crypto::hash::hash_ctx_finalize(
            session
                .runtime_info
                .digest_context_th
                .as_ref()
                .cloned()
                .ok_or(SPDM_STATUS_INVALID_STATE_LOCAL)?,
        )
        .ok_or(SPDM_STATUS_CRYPTO_ERROR)?;
        Ok(transcript_hash)
    }

    #[cfg(feature = "hashed-transcript-data")]
    pub fn calc_rsp_transcript_hash(
        &self,
        _use_psk: bool,
        _is_mut_auth: bool,
        session: &SpdmSession,
    ) -> SpdmResult<SpdmDigestStruct> {
        let transcript_hash = crypto::hash::hash_ctx_finalize(
            session
                .runtime_info
                .digest_context_th
                .as_ref()
                .cloned()
                .ok_or(SPDM_STATUS_INVALID_STATE_LOCAL)?,
        )
        .ok_or(SPDM_STATUS_CRYPTO_ERROR)?;
        Ok(transcript_hash)
    }

    pub fn get_certchain_hash_local(
        &self,
        use_psk: bool,
        slot_id: usize,
    ) -> Option<SpdmDigestStruct> {
        if !use_psk {
            if self.provision_info.my_cert_chain[slot_id].is_none() {
                error!("my_cert_chain is not populated!\n");
                return None;
            }

            let my_cert_chain_data = self.provision_info.my_cert_chain[slot_id].as_ref()?;
            let cert_chain_data = my_cert_chain_data.as_ref();
            let cert_chain_hash =
                crypto::hash::hash_all(self.negotiate_info.base_hash_sel, cert_chain_data)
                    .ok_or(None::<SpdmDigestStruct>);
            if let Ok(hash) = cert_chain_hash {
                Some(SpdmDigestStruct::from(hash.as_ref()))
            } else {
                None
            }
        } else {
            None
        }
    }

    pub fn get_certchain_hash_peer(
        &self,
        use_psk: bool,
        slot_id: usize,
    ) -> Option<SpdmDigestStruct> {
        if !use_psk {
            if self.peer_info.peer_cert_chain[slot_id].is_none() {
                error!("peer_cert_chain is not populated!\n");
                return None;
            }

            let cert_chain_data = &self.peer_info.peer_cert_chain[slot_id].as_ref()?.data
                [..(self.peer_info.peer_cert_chain[slot_id].as_ref()?.data_size as usize)];
            let cert_chain_hash =
                crypto::hash::hash_all(self.negotiate_info.base_hash_sel, cert_chain_data)
                    .ok_or(None::<SpdmDigestStruct>);

            if let Ok(hash) = cert_chain_hash {
                Some(SpdmDigestStruct::from(hash.as_ref()))
            } else {
                None
            }
        } else {
            None
        }
    }

    pub fn reset_buffer_via_request_code(
        &mut self,
        opcode: SpdmRequestResponseCode,
        session_id: Option<u32>,
    ) {
        if opcode != SpdmRequestResponseCode::SpdmRequestGetMeasurements {
            self.reset_message_m(session_id)
        }
        match opcode {
            SpdmRequestResponseCode::SpdmRequestGetMeasurements
            | SpdmRequestResponseCode::SpdmRequestKeyExchange
            | SpdmRequestResponseCode::SpdmRequestFinish
            | SpdmRequestResponseCode::SpdmRequestPskExchange
            | SpdmRequestResponseCode::SpdmRequestPskFinish
            | SpdmRequestResponseCode::SpdmRequestKeyUpdate
            | SpdmRequestResponseCode::SpdmRequestHeartbeat
            | SpdmRequestResponseCode::SpdmRequestEndSession => {
                if self.runtime_info.connection_state.get_u8()
                    < SpdmConnectionState::SpdmConnectionAuthenticated.get_u8()
                {
                    self.reset_message_b();
                    self.reset_message_c();
                }
            }
            SpdmRequestResponseCode::SpdmRequestGetDigests => {
                self.reset_message_b();
            }
            _ => {}
        }
    }

    #[maybe_async::maybe_async]
    pub async fn encap(
        &mut self,
        send_buffer: &[u8],
        transport_buffer: &mut [u8],
    ) -> SpdmResult<usize> {
        let mut transport_encap = self.transport_encap.lock();
        let transport_encap: &mut (dyn SpdmTransportEncap + Send + Sync) =
            transport_encap.deref_mut();
        let send_buffer = Arc::new(send_buffer);
        let transport_buffer = Mutex::new(transport_buffer);
        let transport_buffer = Arc::new(transport_buffer);
        transport_encap
            .encap(send_buffer, transport_buffer, false)
            .await
    }

    #[maybe_async::maybe_async]
    pub async fn encode_secured_message(
        &mut self,
        session_id: u32,
        send_buffer: &[u8],
        transport_buffer: &mut [u8],
        is_requester: bool,
        is_app_message: bool,
    ) -> SpdmResult<usize> {
        let mut app_buffer = [0u8; config::SENDER_BUFFER_SIZE];
        let used = {
            let mut transport_encap = self.transport_encap.lock();
            let transport_encap: &mut (dyn SpdmTransportEncap + Send + Sync) =
                transport_encap.deref_mut();
            let send_buffer = Arc::new(send_buffer);
            let app_buffer = Mutex::new(&mut app_buffer[..]);
            let app_buffer = Arc::new(app_buffer);
            transport_encap
                .encap_app(send_buffer, app_buffer, is_app_message)
                .await?
        };

        let spdm_session = self
            .get_session_via_id(session_id)
            .ok_or(SPDM_STATUS_INVALID_PARAMETER)?;

        let mut encoded_send_buffer = [0u8; config::SENDER_BUFFER_SIZE];
        let encode_size = spdm_session.encode_spdm_secured_message(
            &app_buffer[0..used],
            &mut encoded_send_buffer,
            is_requester,
        )?;

        let mut transport_encap = self.transport_encap.lock();
        let transport_encap: &mut (dyn SpdmTransportEncap + Send + Sync) =
            transport_encap.deref_mut();
        transport_encap
            .encap(
                Arc::new(&encoded_send_buffer[..encode_size]),
                Arc::new(Mutex::new(transport_buffer)),
                true,
            )
            .await
    }

    #[maybe_async::maybe_async]
    pub async fn decap(
        &mut self,
        transport_buffer: &[u8],
        receive_buffer: &mut [u8],
    ) -> SpdmResult<usize> {
        let mut transport_encap = self.transport_encap.lock();
        let transport_encap: &mut (dyn SpdmTransportEncap + Send + Sync) =
            transport_encap.deref_mut();

        let (used, secured_message) = transport_encap
            .decap(
                Arc::new(transport_buffer),
                Arc::new(Mutex::new(receive_buffer)),
            )
            .await?;

        if secured_message {
            return Err(SPDM_STATUS_DECAP_FAIL); //need check
        }

        Ok(used)
    }

    #[maybe_async::maybe_async]
    pub async fn decode_secured_message(
        &mut self,
        session_id: u32,
        transport_buffer: &[u8],
        receive_buffer: &mut [u8],
    ) -> SpdmResult<usize> {
        let mut encoded_receive_buffer = [0u8; config::RECEIVER_BUFFER_SIZE];

        let (used, secured_message) = {
            let mut transport_encap = self.transport_encap.lock();
            let transport_encap: &mut (dyn SpdmTransportEncap + Send + Sync) =
                transport_encap.deref_mut();

            transport_encap
                .decap(
                    Arc::new(transport_buffer),
                    Arc::new(Mutex::new(&mut encoded_receive_buffer)),
                )
                .await?
        };

        if !secured_message {
            return Err(SPDM_STATUS_DECAP_FAIL);
        }

        let spdm_session = self
            .get_session_via_id(session_id)
            .ok_or(SPDM_STATUS_INVALID_PARAMETER)?;

        let mut app_buffer = [0u8; config::RECEIVER_BUFFER_SIZE];
        let decode_size = match spdm_session.decode_spdm_secured_message(
            &encoded_receive_buffer[..used],
            &mut app_buffer,
            false,
        ) {
            Ok(decode_size) => decode_size,
            Err(e) => {
                // Only an AEAD decrypt failure ends the session. A decode error,
                // such as a bad length, leaves it open.
                if e == SPDM_STATUS_CRYPTO_ERROR {
                    spdm_session.teardown();
                }
                return Err(e);
            }
        };

        let mut transport_encap = self.transport_encap.lock();
        let transport_encap: &mut (dyn SpdmTransportEncap + Send + Sync) =
            transport_encap.deref_mut();

        let used = transport_encap
            .decap_app(
                Arc::new(&app_buffer[0..decode_size]),
                Arc::new(Mutex::new(receive_buffer)),
            )
            .await?;

        Ok(used.0)
    }

    fn encode_checkpoint_data(&self, writer: &mut Writer) -> Result<usize, codec::EncodeErr> {
        // Serialize core data structures
        self.config_info.encode(writer)?;
        self.negotiate_info.encode(writer)?;
        self.runtime_info.encode(writer)?;
        self.provision_info.encode(writer)?;
        self.peer_info.encode(writer)?;

        #[cfg(feature = "mut-auth")]
        {
            self.encap_context.encode(writer)?;
        }

        #[cfg(feature = "mandatory-mut-auth")]
        {
            (self.mut_auth_done as u8).encode(writer)?;
        }

        // Serialize sessions
        for session in &self.session {
            session.encode(writer)?;
        }

        #[cfg(feature = "chunk-cap")]
        {
            self.chunk_req_handle.encode(writer)?;
            self.chunk_rsp_handle.encode(writer)?;
            self.chunk_context.encode(writer)?;
        }

        #[cfg(feature = "respond-if-ready")]
        {
            match &self.respond_if_ready {
                Some(context) => {
                    1u8.encode(writer)?;
                    context.encode(writer)?;
                }
                None => {
                    0u8.encode(writer)?;
                }
            }
        }

        Ok(writer.used())
    }

    /// Export all serializable data components of the SpdmContext
    pub fn export(&self) -> SpdmResult<Vec<u8>> {
        #[cfg(feature = "chunk-cap")]
        if self.chunk_context.transferred_size > self.chunk_context.chunk_message_size
            || self.chunk_context.chunk_message_size > self.chunk_context.chunk_message_data.len()
        {
            return Err(SPDM_STATUS_INVALID_PARAMETER);
        }
        let mut size = config::MAX_SPDM_MSG_SIZE;
        loop {
            // Zeroizing erases abandoned and partial encodings of session secrets.
            let mut buffer = zeroize::Zeroizing::new(Vec::new());
            buffer
                .try_reserve_exact(size)
                .map_err(|_| SPDM_STATUS_BUFFER_FULL)?;
            buffer.resize(size, 0);

            let encode_result = {
                let mut writer = Writer::init(&mut buffer[..]);
                self.encode_checkpoint_data(&mut writer)
            };

            match encode_result {
                Ok(used_size) => {
                    buffer.truncate(used_size);
                    return Ok(core::mem::take(&mut *buffer));
                }
                Err(codec::EncodeErr) => {
                    size = size.checked_mul(2).ok_or(SPDM_STATUS_BUFFER_FULL)?;
                }
            }
        }
    }

    /// Import serializable data components into the SpdmContext
    /// Note: device_io and transport_encap are not serialized and must be set separately
    pub fn import(&mut self, data: &[u8]) -> SpdmResult<()> {
        let mut reader = Reader::init(data);

        // Deserialize core data structures
        self.config_info =
            SpdmConfigInfo::read(&mut reader).ok_or(SPDM_STATUS_INVALID_PARAMETER)?;
        self.negotiate_info =
            SpdmNegotiateInfo::read(&mut reader).ok_or(SPDM_STATUS_INVALID_PARAMETER)?;
        self.runtime_info =
            SpdmRuntimeInfo::read(&mut reader).ok_or(SPDM_STATUS_INVALID_PARAMETER)?;
        self.provision_info =
            SpdmProvisionInfo::read(&mut reader).ok_or(SPDM_STATUS_INVALID_PARAMETER)?;
        self.peer_info = SpdmPeerInfo::read(&mut reader).ok_or(SPDM_STATUS_INVALID_PARAMETER)?;

        #[cfg(feature = "mut-auth")]
        {
            self.encap_context =
                SpdmEncapContext::read(&mut reader).ok_or(SPDM_STATUS_INVALID_PARAMETER)?;
        }

        #[cfg(feature = "mandatory-mut-auth")]
        {
            let mut_auth_done = u8::read(&mut reader).ok_or(SPDM_STATUS_INVALID_PARAMETER)?;
            self.mut_auth_done = mut_auth_done != 0;
        }

        // Deserialize sessions
        for session in &mut self.session {
            *session = SpdmSession::read(&mut reader).ok_or(SPDM_STATUS_INVALID_PARAMETER)?;
        }

        #[cfg(feature = "chunk-cap")]
        {
            self.chunk_req_handle = 0;
            self.chunk_rsp_handle = 0;
            self.chunk_context = SpdmChunkContext::default();
            if reader.left() != 0 {
                self.chunk_req_handle =
                    u8::read(&mut reader).ok_or(SPDM_STATUS_INVALID_PARAMETER)?;
                self.chunk_rsp_handle =
                    u8::read(&mut reader).ok_or(SPDM_STATUS_INVALID_PARAMETER)?;
                self.chunk_context =
                    SpdmChunkContext::read(&mut reader).ok_or(SPDM_STATUS_INVALID_PARAMETER)?;
            }
        }

        // Older checkpoints end before this field.
        #[cfg(feature = "respond-if-ready")]
        {
            self.respond_if_ready = None;
            if reader.left() != 0 {
                self.respond_if_ready = match u8::read(&mut reader) {
                    Some(0) => None,
                    Some(1) => Some(
                        SpdmRespondIfReadyContext::read(&mut reader)
                            .ok_or(SPDM_STATUS_INVALID_PARAMETER)?,
                    ),
                    _ => return Err(SPDM_STATUS_INVALID_PARAMETER),
                };
            }
        }

        Ok(())
    }
}

#[derive(Debug, Default, Eq, PartialEq)]
pub struct SpdmConfigInfo {
    pub spdm_version: [Option<SpdmVersion>; MAX_SPDM_VERSION_COUNT],
    pub req_capabilities: SpdmRequestCapabilityFlags,
    pub rsp_capabilities: SpdmResponseCapabilityFlags,
    pub req_ct_exponent: u8,
    pub rsp_ct_exponent: u8,
    pub measurement_specification: SpdmMeasurementSpecification,
    pub measurement_hash_algo: SpdmMeasurementHashAlgo,
    pub base_hash_algo: SpdmBaseHashAlgo,
    pub base_asym_algo: SpdmBaseAsymAlgo,
    pub dhe_algo: SpdmDheAlgo,
    pub aead_algo: SpdmAeadAlgo,
    pub req_asym_algo: SpdmReqAsymAlgo,
    pub key_schedule_algo: SpdmKeyScheduleAlgo,
    pub other_params_support: SpdmAlgoOtherParams,
    pub session_policy: u8,
    pub runtime_content_change_support: bool,
    pub data_transfer_size: u32,
    pub max_spdm_msg_size: u32,
    pub heartbeat_period: u8, // used by responder only
    pub secure_spdm_version: [Option<SecuredMessageVersion>; MAX_SECURE_SPDM_VERSION_COUNT],
    pub mel_specification: SpdmMelSpecification, // spdm 1.3
    pub pqc_asym_algo: SpdmPqcAsymAlgo,          // spdm 1.4
    pub pqc_req_asym_algo: SpdmPqcReqAsymAlgo,   // spdm 1.4
    pub kem_algo: SpdmKemAlgo,                   // spdm 1.4
    // spdm 1.3: requester asks for SupportedAlgorithms in GET_CAPABILITIES (needs CHUNK_CAP).
    pub supported_algos_ext_cap: bool,
    // DSP0277 1.3: this endpoint ends a session when its sequence number reaches the AEAD
    // limit 2^aead_limit_exponent. 0 (or more than 64) is the default, 64.
    pub aead_limit_exponent: u8,
}

impl Codec for SpdmConfigInfo {
    fn encode(&self, writer: &mut Writer) -> Result<usize, codec::EncodeErr> {
        let mut size = 0;

        let spdm_version_count = self.spdm_version.iter().flatten().count() as u8;
        size += spdm_version_count.encode(writer)?;
        for version in self.spdm_version.iter().flatten() {
            size += version.encode(writer)?;
        }

        size += self.req_capabilities.encode(writer)?;
        size += self.rsp_capabilities.encode(writer)?;
        size += self.req_ct_exponent.encode(writer)?;
        size += self.rsp_ct_exponent.encode(writer)?;
        size += self.measurement_specification.encode(writer)?;
        size += self.measurement_hash_algo.encode(writer)?;
        size += self.base_hash_algo.encode(writer)?;
        size += self.base_asym_algo.encode(writer)?;
        size += self.dhe_algo.encode(writer)?;
        size += self.aead_algo.encode(writer)?;
        size += self.req_asym_algo.encode(writer)?;
        size += self.key_schedule_algo.encode(writer)?;
        size += self.other_params_support.encode(writer)?;
        size += self.session_policy.encode(writer)?;
        size += (self.runtime_content_change_support as u8).encode(writer)?;
        size += self.data_transfer_size.encode(writer)?;
        size += self.max_spdm_msg_size.encode(writer)?;
        size += self.heartbeat_period.encode(writer)?;

        let secure_spdm_version_count = self.secure_spdm_version.iter().flatten().count() as u8;
        size += secure_spdm_version_count.encode(writer)?;
        for version in self.secure_spdm_version.iter().flatten() {
            size += version.encode(writer)?;
        }

        size += self.mel_specification.encode(writer)?;
        size += self.pqc_asym_algo.encode(writer)?;
        size += self.pqc_req_asym_algo.encode(writer)?;
        size += self.kem_algo.encode(writer)?;
        size += (self.supported_algos_ext_cap as u8).encode(writer)?;
        size += self.aead_limit_exponent.encode(writer)?;
        Ok(size)
    }

    fn read(reader: &mut Reader) -> Option<Self> {
        let spdm_version_count = u8::read(reader)? as usize;
        let mut spdm_version = [None; MAX_SPDM_VERSION_COUNT];
        for slot in spdm_version
            .iter_mut()
            .take(spdm_version_count.min(MAX_SPDM_VERSION_COUNT))
        {
            *slot = Some(SpdmVersion::read(reader)?);
        }

        let req_capabilities = SpdmRequestCapabilityFlags::read(reader)?;
        let rsp_capabilities = SpdmResponseCapabilityFlags::read(reader)?;
        let req_ct_exponent = u8::read(reader)?;
        let rsp_ct_exponent = u8::read(reader)?;
        let measurement_specification = SpdmMeasurementSpecification::read(reader)?;
        let measurement_hash_algo = SpdmMeasurementHashAlgo::read(reader)?;
        let base_hash_algo = SpdmBaseHashAlgo::read(reader)?;
        let base_asym_algo = SpdmBaseAsymAlgo::read(reader)?;
        let dhe_algo = SpdmDheAlgo::read(reader)?;
        let aead_algo = SpdmAeadAlgo::read(reader)?;
        let req_asym_algo = SpdmReqAsymAlgo::read(reader)?;
        let key_schedule_algo = SpdmKeyScheduleAlgo::read(reader)?;
        let other_params_support = SpdmAlgoOtherParams::read(reader)?;
        let session_policy = u8::read(reader)?;
        let runtime_content_change_support = u8::read(reader)? != 0;
        let data_transfer_size = u32::read(reader)?;
        let max_spdm_msg_size = u32::read(reader)?;
        let heartbeat_period = u8::read(reader)?;

        let secure_spdm_version_count = u8::read(reader)? as usize;
        let mut secure_spdm_version = [None; MAX_SECURE_SPDM_VERSION_COUNT];
        for slot in secure_spdm_version
            .iter_mut()
            .take(secure_spdm_version_count.min(MAX_SECURE_SPDM_VERSION_COUNT))
        {
            *slot = Some(SecuredMessageVersion::read(reader)?);
        }

        let mel_specification = SpdmMelSpecification::read(reader)?;
        let pqc_asym_algo = SpdmPqcAsymAlgo::read(reader)?;
        let pqc_req_asym_algo = SpdmPqcReqAsymAlgo::read(reader)?;
        let kem_algo = SpdmKemAlgo::read(reader)?;
        let supported_algos_ext_cap = u8::read(reader)? != 0;
        let aead_limit_exponent = u8::read(reader)?;

        Some(Self {
            spdm_version,
            req_capabilities,
            rsp_capabilities,
            req_ct_exponent,
            rsp_ct_exponent,
            measurement_specification,
            measurement_hash_algo,
            base_hash_algo,
            base_asym_algo,
            dhe_algo,
            aead_algo,
            req_asym_algo,
            key_schedule_algo,
            other_params_support,
            session_policy,
            runtime_content_change_support,
            data_transfer_size,
            max_spdm_msg_size,
            heartbeat_period,
            secure_spdm_version,
            mel_specification,
            pqc_asym_algo,
            pqc_req_asym_algo,
            kem_algo,
            supported_algos_ext_cap,
            aead_limit_exponent,
        })
    }
}

#[derive(Debug, Default, Eq, PartialEq)]
pub struct SpdmNegotiateInfo {
    pub spdm_version_sel: SpdmVersion,
    pub req_capabilities_sel: SpdmRequestCapabilityFlags,
    pub rsp_capabilities_sel: SpdmResponseCapabilityFlags,
    pub req_ct_exponent_sel: u8,
    pub rsp_ct_exponent_sel: u8,
    pub measurement_specification_sel: SpdmMeasurementSpecification,
    pub measurement_hash_sel: SpdmMeasurementHashAlgo,
    pub base_hash_sel: SpdmBaseHashAlgo,
    pub base_asym_sel: SpdmBaseAsymAlgo,
    pub dhe_sel: SpdmDheAlgo,
    pub aead_sel: SpdmAeadAlgo,
    pub req_asym_sel: SpdmReqAsymAlgo,
    pub key_schedule_sel: SpdmKeyScheduleAlgo,
    pub other_params_support: SpdmAlgoOtherParams,
    pub termination_policy_set: bool, // used by responder to take action when code or configuration changed.
    pub req_data_transfer_size_sel: u32, // spdm 1.2
    pub req_max_spdm_msg_size_sel: u32, // spdm 1.2
    pub rsp_data_transfer_size_sel: u32, // spdm 1.2
    pub rsp_max_spdm_msg_size_sel: u32, // spdm 1.2
    pub mel_specification_sel: SpdmMelSpecification, // spdm 1.3
    pub multi_key_conn_req: bool,     // spdm 1.3
    pub multi_key_conn_rsp: bool,     // spdm 1.3
    pub pqc_asym_sel: SpdmPqcAsymAlgo,
    pub pqc_req_asym_sel: SpdmPqcReqAsymAlgo,
    pub kem_sel: SpdmKemAlgo,
}

impl Codec for SpdmNegotiateInfo {
    fn encode(&self, writer: &mut Writer) -> Result<usize, codec::EncodeErr> {
        let mut size = 0;
        size += self.spdm_version_sel.encode(writer)?;
        size += self.req_capabilities_sel.encode(writer)?;
        size += self.rsp_capabilities_sel.encode(writer)?;
        size += self.req_ct_exponent_sel.encode(writer)?;
        size += self.rsp_ct_exponent_sel.encode(writer)?;
        size += self.measurement_specification_sel.encode(writer)?;
        size += self.measurement_hash_sel.encode(writer)?;
        size += self.base_hash_sel.encode(writer)?;
        size += self.base_asym_sel.encode(writer)?;
        size += self.dhe_sel.encode(writer)?;
        size += self.aead_sel.encode(writer)?;
        size += self.req_asym_sel.encode(writer)?;
        size += self.key_schedule_sel.encode(writer)?;
        size += self.other_params_support.encode(writer)?;
        size += (self.termination_policy_set as u8).encode(writer)?;
        size += self.req_data_transfer_size_sel.encode(writer)?;
        size += self.req_max_spdm_msg_size_sel.encode(writer)?;
        size += self.rsp_data_transfer_size_sel.encode(writer)?;
        size += self.rsp_max_spdm_msg_size_sel.encode(writer)?;
        size += self.mel_specification_sel.encode(writer)?;
        size += (self.multi_key_conn_req as u8).encode(writer)?;
        size += (self.multi_key_conn_rsp as u8).encode(writer)?;
        size += self.pqc_asym_sel.encode(writer)?;
        size += self.pqc_req_asym_sel.encode(writer)?;
        size += self.kem_sel.encode(writer)?;
        Ok(size)
    }

    fn read(reader: &mut Reader) -> Option<Self> {
        Some(Self {
            spdm_version_sel: SpdmVersion::read(reader)?,
            req_capabilities_sel: SpdmRequestCapabilityFlags::read(reader)?,
            rsp_capabilities_sel: SpdmResponseCapabilityFlags::read(reader)?,
            req_ct_exponent_sel: u8::read(reader)?,
            rsp_ct_exponent_sel: u8::read(reader)?,
            measurement_specification_sel: SpdmMeasurementSpecification::read(reader)?,
            measurement_hash_sel: SpdmMeasurementHashAlgo::read(reader)?,
            base_hash_sel: SpdmBaseHashAlgo::read(reader)?,
            base_asym_sel: SpdmBaseAsymAlgo::read(reader)?,
            dhe_sel: SpdmDheAlgo::read(reader)?,
            aead_sel: SpdmAeadAlgo::read(reader)?,
            req_asym_sel: SpdmReqAsymAlgo::read(reader)?,
            key_schedule_sel: SpdmKeyScheduleAlgo::read(reader)?,
            other_params_support: SpdmAlgoOtherParams::read(reader)?,
            termination_policy_set: u8::read(reader)? != 0,
            req_data_transfer_size_sel: u32::read(reader)?,
            req_max_spdm_msg_size_sel: u32::read(reader)?,
            rsp_data_transfer_size_sel: u32::read(reader)?,
            rsp_max_spdm_msg_size_sel: u32::read(reader)?,
            mel_specification_sel: SpdmMelSpecification::read(reader)?,
            multi_key_conn_req: u8::read(reader)? != 0,
            multi_key_conn_rsp: u8::read(reader)? != 0,
            pqc_asym_sel: SpdmPqcAsymAlgo::read(reader)?,
            pqc_req_asym_sel: SpdmPqcReqAsymAlgo::read(reader)?,
            kem_sel: SpdmKemAlgo::read(reader)?,
        })
    }
}

pub const MAX_MANAGED_BUFFER_A_SIZE: usize = 300;
pub const MAX_MANAGED_BUFFER_B_SIZE: usize =
    40 + (SPDM_MAX_HASH_SIZE + 4) * SPDM_MAX_SLOT_NUMBER + config::MAX_SPDM_CERT_CHAIN_DATA_SIZE;
pub const MAX_MANAGED_BUFFER_C_SIZE: usize =
    90 + SPDM_MAX_HASH_SIZE * 2 + SPDM_MAX_ASYM_SIG_SIZE + MAX_SPDM_OPAQUE_SIZE;
pub const MAX_MANAGED_BUFFER_M_SIZE: usize = 63
    + SPDM_NONCE_SIZE
    + config::MAX_SPDM_MEASUREMENT_RECORD_SIZE
    + SPDM_MAX_ASYM_SIG_SIZE
    + MAX_SPDM_OPAQUE_SIZE;
pub const MAX_MANAGED_BUFFER_K_SIZE: usize = 84
    + SPDM_MAX_REQ_KEY_EXCHANGE_SIZE
    + SPDM_MAX_RSP_KEY_EXCHANGE_SIZE
    + SPDM_MAX_HASH_SIZE * 2
    + SPDM_MAX_ASYM_SIG_SIZE
    + MAX_SPDM_OPAQUE_SIZE * 2;
pub const MAX_MANAGED_BUFFER_F_SIZE: usize =
    12 + SPDM_MAX_HASH_SIZE * 2 + SPDM_MAX_ASYM_SIG_SIZE + MAX_SPDM_OPAQUE_SIZE * 2;
pub const MAX_MANAGED_BUFFER_M1M2_SIZE: usize =
    MAX_MANAGED_BUFFER_A_SIZE + MAX_MANAGED_BUFFER_B_SIZE + MAX_MANAGED_BUFFER_C_SIZE;
pub const MAX_MANAGED_BUFFER_L1L2_SIZE: usize =
    MAX_MANAGED_BUFFER_A_SIZE + MAX_MANAGED_BUFFER_M_SIZE;
pub const MAX_MANAGED_BUFFER_TH_SIZE: usize = MAX_MANAGED_BUFFER_A_SIZE
    + SPDM_MAX_HASH_SIZE
    + MAX_MANAGED_BUFFER_K_SIZE
    + SPDM_MAX_HASH_SIZE
    + MAX_MANAGED_BUFFER_F_SIZE;

pub const MAX_MANAGED_BUFFER_VDM_MESSAGE_TRANSCRIPT_SIZE: usize = 128;

pub const SPDM_VERSION_1_X_SIGNING_PREFIX_CONTEXT_SIZE: usize =
    SPDM_VERSION_SIGNING_PREFIX_LENGTH * SPDM_VERSION_SIGNING_PREFIX_NUMBER;
pub const SPDM_VERSION_1_X_SIGN_CONTEXT_SIZE: usize = 36;

pub const MAX_MANAGED_BUFFER_12SIGN_SIZE: usize = SPDM_VERSION_1_X_SIGNING_PREFIX_CONTEXT_SIZE
    + SPDM_VERSION_1_X_SIGN_CONTEXT_SIZE
    + SPDM_MAX_HASH_SIZE;

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ManagedBufferA(usize, [u8; MAX_MANAGED_BUFFER_A_SIZE]);

impl ManagedBufferA {
    pub fn append_message(&mut self, bytes: &[u8]) -> Option<usize> {
        let used = self.0;
        let mut writer = Writer::init(&mut self.1[used..]);
        let write_len = writer.extend_from_slice(bytes)?;
        self.0 = used + write_len;
        Some(writer.used())
    }
    pub fn reset_message(&mut self) {
        self.0 = 0;
    }
}

impl AsRef<[u8]> for ManagedBufferA {
    fn as_ref(&self) -> &[u8] {
        &self.1[0..self.0]
    }
}

impl Default for ManagedBufferA {
    fn default() -> Self {
        ManagedBufferA(0usize, [0u8; MAX_MANAGED_BUFFER_A_SIZE])
    }
}

impl Codec for ManagedBufferA {
    fn encode(&self, writer: &mut Writer) -> Result<usize, codec::EncodeErr> {
        let mut size = 0;
        size += (self.0 as u64).encode(writer)?;
        size += writer
            .extend_from_slice(&self.1[..self.0])
            .ok_or(codec::EncodeErr)?;
        Ok(size)
    }

    fn read(reader: &mut Reader) -> Option<Self> {
        let data_size = u64::read(reader)? as usize;
        if data_size > MAX_MANAGED_BUFFER_A_SIZE {
            return None;
        }
        let mut data = [0u8; MAX_MANAGED_BUFFER_A_SIZE];
        for byte in data.iter_mut().take(data_size) {
            *byte = u8::read(reader)?;
        }
        Some(ManagedBufferA(data_size, data))
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ManagedBufferB(usize, [u8; MAX_MANAGED_BUFFER_B_SIZE]);

impl ManagedBufferB {
    pub fn append_message(&mut self, bytes: &[u8]) -> Option<usize> {
        let used = self.0;
        let mut writer = Writer::init(&mut self.1[used..]);
        let write_len = writer.extend_from_slice(bytes)?;
        self.0 = used + write_len;
        Some(writer.used())
    }
    pub fn reset_message(&mut self) {
        self.0 = 0;
    }
}

impl AsRef<[u8]> for ManagedBufferB {
    fn as_ref(&self) -> &[u8] {
        &self.1[0..self.0]
    }
}

impl Default for ManagedBufferB {
    fn default() -> Self {
        ManagedBufferB(0usize, [0u8; MAX_MANAGED_BUFFER_B_SIZE])
    }
}

impl Codec for ManagedBufferB {
    fn encode(&self, writer: &mut Writer) -> Result<usize, codec::EncodeErr> {
        let mut size = 0;
        size += (self.0 as u64).encode(writer)?;
        size += writer
            .extend_from_slice(&self.1[..self.0])
            .ok_or(codec::EncodeErr)?;
        Ok(size)
    }

    fn read(reader: &mut Reader) -> Option<Self> {
        let data_size = u64::read(reader)? as usize;
        if data_size > MAX_MANAGED_BUFFER_B_SIZE {
            return None;
        }
        let mut data = [0u8; MAX_MANAGED_BUFFER_B_SIZE];
        for byte in data.iter_mut().take(data_size) {
            *byte = u8::read(reader)?;
        }
        Some(ManagedBufferB(data_size, data))
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ManagedBufferC(usize, [u8; MAX_MANAGED_BUFFER_C_SIZE]);

impl ManagedBufferC {
    pub fn append_message(&mut self, bytes: &[u8]) -> Option<usize> {
        let used = self.0;
        let mut writer = Writer::init(&mut self.1[used..]);
        let write_len = writer.extend_from_slice(bytes)?;
        self.0 = used + write_len;
        Some(writer.used())
    }
    pub fn reset_message(&mut self) {
        self.0 = 0;
    }
}

impl AsRef<[u8]> for ManagedBufferC {
    fn as_ref(&self) -> &[u8] {
        &self.1[0..self.0]
    }
}

impl Default for ManagedBufferC {
    fn default() -> Self {
        ManagedBufferC(0usize, [0u8; MAX_MANAGED_BUFFER_C_SIZE])
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ManagedBufferM(usize, [u8; MAX_MANAGED_BUFFER_M_SIZE]);

impl ManagedBufferM {
    pub fn append_message(&mut self, bytes: &[u8]) -> Option<usize> {
        let used = self.0;
        let mut writer = Writer::init(&mut self.1[used..]);
        let write_len = writer.extend_from_slice(bytes)?;
        self.0 = used + write_len;
        Some(writer.used())
    }
    pub fn reset_message(&mut self) {
        self.0 = 0;
    }
}

impl AsRef<[u8]> for ManagedBufferM {
    fn as_ref(&self) -> &[u8] {
        &self.1[0..self.0]
    }
}

impl Default for ManagedBufferM {
    fn default() -> Self {
        ManagedBufferM(0usize, [0u8; MAX_MANAGED_BUFFER_M_SIZE])
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ManagedBufferK(usize, [u8; MAX_MANAGED_BUFFER_K_SIZE]);

impl ManagedBufferK {
    pub fn append_message(&mut self, bytes: &[u8]) -> Option<usize> {
        let used = self.0;
        let mut writer = Writer::init(&mut self.1[used..]);
        let write_len = writer.extend_from_slice(bytes)?;
        self.0 = used + write_len;
        Some(writer.used())
    }
    pub fn reset_message(&mut self) {
        self.0 = 0;
    }
}

impl AsRef<[u8]> for ManagedBufferK {
    fn as_ref(&self) -> &[u8] {
        &self.1[0..self.0]
    }
}

impl Default for ManagedBufferK {
    fn default() -> Self {
        ManagedBufferK(0usize, [0u8; MAX_MANAGED_BUFFER_K_SIZE])
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ManagedBufferF(usize, [u8; MAX_MANAGED_BUFFER_F_SIZE]);

impl ManagedBufferF {
    pub fn append_message(&mut self, bytes: &[u8]) -> Option<usize> {
        let used = self.0;
        let mut writer = Writer::init(&mut self.1[used..]);
        let write_len = writer.extend_from_slice(bytes)?;
        self.0 = used + write_len;
        Some(writer.used())
    }
    pub fn reset_message(&mut self) {
        self.0 = 0;
    }
}

impl AsRef<[u8]> for ManagedBufferF {
    fn as_ref(&self) -> &[u8] {
        &self.1[0..self.0]
    }
}

impl Default for ManagedBufferF {
    fn default() -> Self {
        ManagedBufferF(0usize, [0u8; MAX_MANAGED_BUFFER_F_SIZE])
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ManagedBufferM1M2(usize, [u8; MAX_MANAGED_BUFFER_M1M2_SIZE]);

impl ManagedBufferM1M2 {
    pub fn append_message(&mut self, bytes: &[u8]) -> Option<usize> {
        let used = self.0;
        let mut writer = Writer::init(&mut self.1[used..]);
        let write_len = writer.extend_from_slice(bytes)?;
        self.0 = used + write_len;
        Some(writer.used())
    }
    pub fn reset_message(&mut self) {
        self.0 = 0;
    }
}

impl AsRef<[u8]> for ManagedBufferM1M2 {
    fn as_ref(&self) -> &[u8] {
        &self.1[0..self.0]
    }
}

impl Default for ManagedBufferM1M2 {
    fn default() -> Self {
        ManagedBufferM1M2(0usize, [0u8; MAX_MANAGED_BUFFER_M1M2_SIZE])
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ManagedBufferL1L2(usize, [u8; MAX_MANAGED_BUFFER_L1L2_SIZE]);

impl ManagedBufferL1L2 {
    pub fn append_message(&mut self, bytes: &[u8]) -> Option<usize> {
        let used = self.0;
        let mut writer = Writer::init(&mut self.1[used..]);
        let write_len = writer.extend_from_slice(bytes)?;
        self.0 = used + write_len;
        Some(writer.used())
    }
    pub fn reset_message(&mut self) {
        self.0 = 0;
    }
}

impl AsRef<[u8]> for ManagedBufferL1L2 {
    fn as_ref(&self) -> &[u8] {
        &self.1[0..self.0]
    }
}

impl Default for ManagedBufferL1L2 {
    fn default() -> Self {
        ManagedBufferL1L2(0usize, [0u8; MAX_MANAGED_BUFFER_L1L2_SIZE])
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ManagedBufferTH(usize, [u8; MAX_MANAGED_BUFFER_TH_SIZE]);

impl ManagedBufferTH {
    pub fn append_message(&mut self, bytes: &[u8]) -> Option<usize> {
        let used = self.0;
        let mut writer = Writer::init(&mut self.1[used..]);
        let write_len = writer.extend_from_slice(bytes)?;
        self.0 = used + write_len;
        Some(writer.used())
    }
    pub fn reset_message(&mut self) {
        self.0 = 0;
    }
}

impl AsRef<[u8]> for ManagedBufferTH {
    fn as_ref(&self) -> &[u8] {
        &self.1[0..self.0]
    }
}

impl Default for ManagedBufferTH {
    fn default() -> Self {
        ManagedBufferTH(0usize, [0u8; MAX_MANAGED_BUFFER_TH_SIZE])
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ManagedBuffer12Sign(usize, [u8; MAX_MANAGED_BUFFER_12SIGN_SIZE]);

impl ManagedBuffer12Sign {
    pub fn append_message(&mut self, bytes: &[u8]) -> Option<usize> {
        let used = self.0;
        let mut writer = Writer::init(&mut self.1[used..]);
        let write_len = writer.extend_from_slice(bytes)?;
        self.0 = used + write_len;
        Some(writer.used())
    }
    pub fn reset_message(&mut self) {
        self.0 = 0;
    }
}

impl AsRef<[u8]> for ManagedBuffer12Sign {
    fn as_ref(&self) -> &[u8] {
        &self.1[0..self.0]
    }
}

impl Default for ManagedBuffer12Sign {
    fn default() -> Self {
        ManagedBuffer12Sign(0usize, [0u8; MAX_MANAGED_BUFFER_12SIGN_SIZE])
    }
}

impl Codec for ManagedBufferC {
    fn encode(&self, writer: &mut Writer) -> Result<usize, codec::EncodeErr> {
        let mut size = 0;
        size += (self.0 as u64).encode(writer)?;
        size += writer
            .extend_from_slice(&self.1[..self.0])
            .ok_or(codec::EncodeErr)?;
        Ok(size)
    }

    fn read(reader: &mut Reader) -> Option<Self> {
        let data_size = u64::read(reader)? as usize;
        if data_size > MAX_MANAGED_BUFFER_C_SIZE {
            return None;
        }
        let mut data = [0u8; MAX_MANAGED_BUFFER_C_SIZE];
        for byte in data.iter_mut().take(data_size) {
            *byte = u8::read(reader)?;
        }
        Some(ManagedBufferC(data_size, data))
    }
}

impl Codec for ManagedBufferM {
    fn encode(&self, writer: &mut Writer) -> Result<usize, codec::EncodeErr> {
        let mut size = 0;
        size += (self.0 as u64).encode(writer)?;
        size += writer
            .extend_from_slice(&self.1[..self.0])
            .ok_or(codec::EncodeErr)?;
        Ok(size)
    }

    fn read(reader: &mut Reader) -> Option<Self> {
        let data_size = u64::read(reader)? as usize;
        if data_size > MAX_MANAGED_BUFFER_M_SIZE {
            return None;
        }
        let mut data = [0u8; MAX_MANAGED_BUFFER_M_SIZE];
        for byte in data.iter_mut().take(data_size) {
            *byte = u8::read(reader)?;
        }
        Some(ManagedBufferM(data_size, data))
    }
}

impl Codec for ManagedBufferK {
    fn encode(&self, writer: &mut Writer) -> Result<usize, codec::EncodeErr> {
        let mut size = 0;
        size += (self.0 as u64).encode(writer)?;
        size += writer
            .extend_from_slice(&self.1[..self.0])
            .ok_or(codec::EncodeErr)?;
        Ok(size)
    }

    fn read(reader: &mut Reader) -> Option<Self> {
        let data_size = u64::read(reader)? as usize;
        if data_size > MAX_MANAGED_BUFFER_K_SIZE {
            return None;
        }
        let mut data = [0u8; MAX_MANAGED_BUFFER_K_SIZE];
        for byte in data.iter_mut().take(data_size) {
            *byte = u8::read(reader)?;
        }
        Some(ManagedBufferK(data_size, data))
    }
}

impl Codec for ManagedBufferF {
    fn encode(&self, writer: &mut Writer) -> Result<usize, codec::EncodeErr> {
        let mut size = 0;
        size += (self.0 as u64).encode(writer)?;
        size += writer
            .extend_from_slice(&self.1[..self.0])
            .ok_or(codec::EncodeErr)?;
        Ok(size)
    }

    fn read(reader: &mut Reader) -> Option<Self> {
        let data_size = u64::read(reader)? as usize;
        if data_size > MAX_MANAGED_BUFFER_F_SIZE {
            return None;
        }
        let mut data = [0u8; MAX_MANAGED_BUFFER_F_SIZE];
        for byte in data.iter_mut().take(data_size) {
            *byte = u8::read(reader)?;
        }
        Some(ManagedBufferF(data_size, data))
    }
}

impl Codec for ManagedBufferM1M2 {
    fn encode(&self, writer: &mut Writer) -> Result<usize, codec::EncodeErr> {
        let mut size = 0;
        size += (self.0 as u64).encode(writer)?;
        size += writer
            .extend_from_slice(&self.1[..self.0])
            .ok_or(codec::EncodeErr)?;
        Ok(size)
    }

    fn read(reader: &mut Reader) -> Option<Self> {
        let data_size = u64::read(reader)? as usize;
        if data_size > MAX_MANAGED_BUFFER_M1M2_SIZE {
            return None;
        }
        let mut data = [0u8; MAX_MANAGED_BUFFER_M1M2_SIZE];
        for byte in data.iter_mut().take(data_size) {
            *byte = u8::read(reader)?;
        }
        Some(ManagedBufferM1M2(data_size, data))
    }
}

impl Codec for ManagedBufferL1L2 {
    fn encode(&self, writer: &mut Writer) -> Result<usize, codec::EncodeErr> {
        let mut size = 0;
        size += (self.0 as u64).encode(writer)?;
        size += writer
            .extend_from_slice(&self.1[..self.0])
            .ok_or(codec::EncodeErr)?;
        Ok(size)
    }

    fn read(reader: &mut Reader) -> Option<Self> {
        let data_size = u64::read(reader)? as usize;
        if data_size > MAX_MANAGED_BUFFER_L1L2_SIZE {
            return None;
        }
        let mut data = [0u8; MAX_MANAGED_BUFFER_L1L2_SIZE];
        for byte in data.iter_mut().take(data_size) {
            *byte = u8::read(reader)?;
        }
        Some(ManagedBufferL1L2(data_size, data))
    }
}

impl Codec for ManagedBufferTH {
    fn encode(&self, writer: &mut Writer) -> Result<usize, codec::EncodeErr> {
        let mut size = 0;
        size += (self.0 as u64).encode(writer)?;
        size += writer
            .extend_from_slice(&self.1[..self.0])
            .ok_or(codec::EncodeErr)?;
        Ok(size)
    }

    fn read(reader: &mut Reader) -> Option<Self> {
        let data_size = u64::read(reader)? as usize;
        if data_size > MAX_MANAGED_BUFFER_TH_SIZE {
            return None;
        }
        let mut data = [0u8; MAX_MANAGED_BUFFER_TH_SIZE];
        for byte in data.iter_mut().take(data_size) {
            *byte = u8::read(reader)?;
        }
        Some(ManagedBufferTH(data_size, data))
    }
}

impl Codec for ManagedBuffer12Sign {
    fn encode(&self, writer: &mut Writer) -> Result<usize, codec::EncodeErr> {
        let mut size = 0;
        size += (self.0 as u64).encode(writer)?;
        size += writer
            .extend_from_slice(&self.1[..self.0])
            .ok_or(codec::EncodeErr)?;
        Ok(size)
    }

    fn read(reader: &mut Reader) -> Option<Self> {
        let data_size = u64::read(reader)? as usize;
        if data_size > MAX_MANAGED_BUFFER_12SIGN_SIZE {
            return None;
        }
        let mut data = [0u8; MAX_MANAGED_BUFFER_12SIGN_SIZE];
        for byte in data.iter_mut().take(data_size) {
            *byte = u8::read(reader)?;
        }
        Some(ManagedBuffer12Sign(data_size, data))
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ManagedVdmBuffer(usize, [u8; MAX_MANAGED_BUFFER_VDM_MESSAGE_TRANSCRIPT_SIZE]);

impl ManagedVdmBuffer {
    pub fn append_message(&mut self, bytes: &[u8]) -> Option<usize> {
        let used = self.0;
        let mut writer = Writer::init(&mut self.1[used..]);
        let write_len = writer.extend_from_slice(bytes)?;
        self.0 = used + write_len;
        Some(writer.used())
    }
    pub fn reset_message(&mut self) {
        self.0 = 0;
    }
}

impl AsRef<[u8]> for ManagedVdmBuffer {
    fn as_ref(&self) -> &[u8] {
        &self.1[0..self.0]
    }
}

impl Default for ManagedVdmBuffer {
    fn default() -> Self {
        ManagedVdmBuffer(
            0usize,
            [0u8; MAX_MANAGED_BUFFER_VDM_MESSAGE_TRANSCRIPT_SIZE],
        )
    }
}

impl Codec for ManagedVdmBuffer {
    fn encode(&self, writer: &mut Writer) -> Result<usize, codec::EncodeErr> {
        let mut size = 0;
        size += (self.0 as u64).encode(writer)?;
        size += writer
            .extend_from_slice(&self.1[..self.0])
            .ok_or(codec::EncodeErr)?;
        Ok(size)
    }

    fn read(reader: &mut Reader) -> Option<Self> {
        let data_size = u64::read(reader)? as usize;
        if data_size > MAX_MANAGED_BUFFER_VDM_MESSAGE_TRANSCRIPT_SIZE {
            return None;
        }
        let mut data = [0u8; MAX_MANAGED_BUFFER_VDM_MESSAGE_TRANSCRIPT_SIZE];
        for byte in data.iter_mut().take(data_size) {
            *byte = u8::read(reader)?;
        }
        Some(ManagedVdmBuffer(data_size, data))
    }
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Clone, Copy, Default)]
pub enum SpdmMeasurementContentChanged {
    #[default]
    NotSupported,
    DetectedChange,
    NoChange,
}

impl Codec for SpdmMeasurementContentChanged {
    fn encode(&self, writer: &mut Writer) -> Result<usize, codec::EncodeErr> {
        let value: u8 = (*self).into();
        value.encode(writer)
    }

    fn read(reader: &mut Reader) -> Option<Self> {
        let value = u8::read(reader)?;
        Self::try_from(value).ok()
    }
}

impl TryFrom<u8> for SpdmMeasurementContentChanged {
    type Error = ();
    fn try_from(content_changed: u8) -> Result<Self, <Self as TryFrom<u8>>::Error> {
        if content_changed == 0b0000_0000 {
            Ok(Self::NotSupported)
        } else if content_changed == 0b0001_0000 {
            Ok(Self::DetectedChange)
        } else if content_changed == 0b0010_0000 {
            Ok(Self::NoChange)
        } else {
            Err(())
        }
    }
}

impl From<SpdmMeasurementContentChanged> for u8 {
    fn from(content_changed: SpdmMeasurementContentChanged) -> Self {
        match content_changed {
            SpdmMeasurementContentChanged::NotSupported => 0b0000_0000,
            SpdmMeasurementContentChanged::DetectedChange => 0b0001_0000,
            SpdmMeasurementContentChanged::NoChange => 0b0010_0000,
        }
    }
}

#[cfg(not(feature = "hashed-transcript-data"))]
#[derive(Debug, Clone, Default, Eq, PartialEq)]
pub struct SpdmRuntimeInfo {
    // Role of this endpoint: set on GET_VERSION (the sender is the Requester).
    pub is_requester: bool,
    connection_state: SpdmConnectionState,
    last_session_id: Option<u32>,
    local_used_cert_chain_slot_id: u8,
    peer_used_cert_chain_slot_id: u8,
    pub need_measurement_summary_hash: bool,
    pub need_measurement_signature: bool,
    pub message_a: ManagedBufferA,
    pub message_b: ManagedBufferB,
    pub message_c: ManagedBufferC,
    pub message_m: ManagedBufferM,
    pub content_changed: SpdmMeasurementContentChanged, // used by responder, set when content changed and spdm version is 1.2.
    // used by requester, consume when measurement response report content changed.
    pub vdm_message_transcript_before_key_exchange: Option<ManagedVdmBuffer>, // for transcript that to be appended before key exchange to replace hash of cert chain
}

#[cfg(feature = "hashed-transcript-data")]
#[derive(Debug, Clone, Default, Eq, PartialEq)]
pub struct SpdmRuntimeInfo {
    // Role of this endpoint: set on GET_VERSION (the sender is the Requester).
    pub is_requester: bool,
    connection_state: SpdmConnectionState,
    last_session_id: Option<u32>,
    local_used_cert_chain_slot_id: u8,
    peer_used_cert_chain_slot_id: u8,
    pub need_measurement_summary_hash: bool,
    pub need_measurement_signature: bool,
    pub message_a: ManagedBufferA,
    pub digest_context_m1m2: Option<SpdmHashCtx>, // for M1/M2
    pub digest_context_l1l2: Option<SpdmHashCtx>, // for out of session get measurement/measurement
    pub content_changed: SpdmMeasurementContentChanged, // used by responder, set when content changed and spdm version is 1.2.
    // used by requester, consume when measurement response report content changed.
    pub vdm_message_transcript_before_key_exchange: Option<ManagedVdmBuffer>, // for transcript that to be appended before key exchange to replace hash of cert chain
}

impl SpdmRuntimeInfo {
    pub fn set_connection_state(&mut self, connection_state: SpdmConnectionState) {
        self.connection_state = connection_state;
    }

    pub fn get_connection_state(&self) -> SpdmConnectionState {
        self.connection_state
    }

    pub fn set_last_session_id(&mut self, last_session_id: Option<u32>) {
        self.last_session_id = last_session_id;
    }

    pub fn get_last_session_id(&self) -> Option<u32> {
        self.last_session_id
    }

    pub fn set_peer_used_cert_chain_slot_id(&mut self, slot_id: u8) {
        self.peer_used_cert_chain_slot_id = slot_id;
    }

    pub fn get_peer_used_cert_chain_slot_id(&self) -> u8 {
        self.peer_used_cert_chain_slot_id
    }

    pub fn set_local_used_cert_chain_slot_id(&mut self, slot_id: u8) {
        self.local_used_cert_chain_slot_id = slot_id;
    }

    pub fn get_local_used_cert_chain_slot_id(&self) -> u8 {
        self.local_used_cert_chain_slot_id
    }
}

#[cfg(not(feature = "hashed-transcript-data"))]
impl Codec for SpdmRuntimeInfo {
    fn encode(&self, writer: &mut Writer) -> Result<usize, codec::EncodeErr> {
        let mut size = 0;
        size += (self.is_requester as u8).encode(writer)?;
        size += self.connection_state.encode(writer)?;
        // Option<u32> with presence flag
        match &self.last_session_id {
            Some(val) => {
                size += 1u8.encode(writer)?;
                size += val.encode(writer)?;
            }
            None => {
                size += 0u8.encode(writer)?;
            }
        }
        size += self.local_used_cert_chain_slot_id.encode(writer)?;
        size += self.peer_used_cert_chain_slot_id.encode(writer)?;
        size += (self.need_measurement_summary_hash as u8).encode(writer)?;
        size += (self.need_measurement_signature as u8).encode(writer)?;
        size += self.message_a.encode(writer)?;
        size += self.message_b.encode(writer)?;
        size += self.message_c.encode(writer)?;
        size += self.message_m.encode(writer)?;
        size += self.content_changed.encode(writer)?;
        size += match &self.vdm_message_transcript_before_key_exchange {
            Some(ctx) => 1u8.encode(writer)? + ctx.encode(writer)?,
            None => 0u8.encode(writer)?,
        };
        Ok(size)
    }

    fn read(reader: &mut Reader) -> Option<Self> {
        Some(Self {
            is_requester: u8::read(reader)? != 0,
            connection_state: SpdmConnectionState::read(reader)?,
            last_session_id: {
                if u8::read(reader)? != 0 {
                    Some(u32::read(reader)?)
                } else {
                    None
                }
            },
            local_used_cert_chain_slot_id: u8::read(reader)?,
            peer_used_cert_chain_slot_id: u8::read(reader)?,
            need_measurement_summary_hash: u8::read(reader)? != 0,
            need_measurement_signature: u8::read(reader)? != 0,
            message_a: ManagedBufferA::read(reader)?,
            message_b: ManagedBufferB::read(reader)?,
            message_c: ManagedBufferC::read(reader)?,
            message_m: ManagedBufferM::read(reader)?,
            content_changed: SpdmMeasurementContentChanged::read(reader)?,
            vdm_message_transcript_before_key_exchange: {
                let present = u8::read(reader)?;
                if present != 0 {
                    Some(ManagedVdmBuffer::read(reader)?)
                } else {
                    None
                }
            },
        })
    }
}

#[cfg(feature = "hashed-transcript-data")]
impl Codec for SpdmRuntimeInfo {
    fn encode(&self, writer: &mut Writer) -> Result<usize, codec::EncodeErr> {
        let mut size = 0;
        size += (self.is_requester as u8).encode(writer)?;
        size += self.connection_state.encode(writer)?;
        match &self.last_session_id {
            Some(val) => {
                size += 1u8.encode(writer)?;
                size += val.encode(writer)?;
            }
            None => {
                size += 0u8.encode(writer)?;
            }
        }
        size += self.local_used_cert_chain_slot_id.encode(writer)?;
        size += self.peer_used_cert_chain_slot_id.encode(writer)?;
        size += (self.need_measurement_summary_hash as u8).encode(writer)?;
        size += (self.need_measurement_signature as u8).encode(writer)?;
        size += self.message_a.encode(writer)?;
        // Option<SpdmHashCtx>
        size += match &self.digest_context_m1m2 {
            Some(ctx) => 1u8.encode(writer)? + ctx.encode(writer)?,
            None => 0u8.encode(writer)?,
        };
        size += match &self.digest_context_l1l2 {
            Some(ctx) => 1u8.encode(writer)? + ctx.encode(writer)?,
            None => 0u8.encode(writer)?,
        };
        size += self.content_changed.encode(writer)?;
        size += match &self.vdm_message_transcript_before_key_exchange {
            Some(ctx) => 1u8.encode(writer)? + ctx.encode(writer)?,
            None => 0u8.encode(writer)?,
        };
        Ok(size)
    }

    fn read(reader: &mut Reader) -> Option<Self> {
        Some(Self {
            is_requester: u8::read(reader)? != 0,
            connection_state: SpdmConnectionState::read(reader)?,
            last_session_id: {
                if u8::read(reader)? != 0 {
                    Some(u32::read(reader)?)
                } else {
                    None
                }
            },
            local_used_cert_chain_slot_id: u8::read(reader)?,
            peer_used_cert_chain_slot_id: u8::read(reader)?,
            need_measurement_summary_hash: u8::read(reader)? != 0,
            need_measurement_signature: u8::read(reader)? != 0,
            message_a: ManagedBufferA::read(reader)?,
            digest_context_m1m2: {
                let present = u8::read(reader)?;
                if present != 0 {
                    Some(SpdmHashCtx::read(reader)?)
                } else {
                    None
                }
            },
            digest_context_l1l2: {
                let present = u8::read(reader)?;
                if present != 0 {
                    Some(SpdmHashCtx::read(reader)?)
                } else {
                    None
                }
            },
            content_changed: SpdmMeasurementContentChanged::read(reader)?,
            vdm_message_transcript_before_key_exchange: {
                let present = u8::read(reader)?;
                if present != 0 {
                    Some(ManagedVdmBuffer::read(reader)?)
                } else {
                    None
                }
            },
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpdmProvisionInfo {
    pub my_cert_chain_data: [Option<SpdmCertChainData>; SPDM_MAX_SLOT_NUMBER],
    pub my_cert_chain: [Option<SpdmCertChainBuffer>; SPDM_MAX_SLOT_NUMBER],
    pub peer_root_cert_data: [Option<SpdmCertChainData>; MAX_ROOT_CERT_SUPPORT],
    pub my_pub_key: Option<SpdmCertChainData>,
    pub peer_pub_key: Option<SpdmCertChainData>,
    pub local_supported_slot_mask: u8,
    pub local_key_pair_id: [Option<u8>; SPDM_MAX_SLOT_NUMBER],
    pub local_cert_info: [Option<SpdmCertificateModelType>; SPDM_MAX_SLOT_NUMBER],
    pub local_key_usage_bit_mask: [Option<SpdmKeyUsageMask>; SPDM_MAX_SLOT_NUMBER],
}

impl Codec for SpdmProvisionInfo {
    fn encode(&self, writer: &mut Writer) -> Result<usize, codec::EncodeErr> {
        let mut size = 0;
        let mut bitmap = 0u32;
        for (i, v) in self.my_cert_chain_data.iter().enumerate() {
            if v.is_some() {
                bitmap |= 1u32 << i;
            }
        }
        size += bitmap.encode(writer)?;
        for val in self.my_cert_chain_data.iter().flatten() {
            size += val.encode(writer)?;
        }
        let mut bitmap = 0u32;
        for (i, v) in self.my_cert_chain.iter().enumerate() {
            if v.is_some() {
                bitmap |= 1u32 << i;
            }
        }
        size += bitmap.encode(writer)?;
        for val in self.my_cert_chain.iter().flatten() {
            size += val.encode(writer)?;
        }
        let mut bitmap = 0u32;
        for (i, v) in self.peer_root_cert_data.iter().enumerate() {
            if v.is_some() {
                bitmap |= 1u32 << i;
            }
        }
        size += bitmap.encode(writer)?;
        for val in self.peer_root_cert_data.iter().flatten() {
            size += val.encode(writer)?;
        }
        let is_my_pub_key_present = if self.my_pub_key.is_some() { 1u8 } else { 0u8 };
        size += is_my_pub_key_present.encode(writer)?;
        if let Some(val) = &self.my_pub_key {
            size += val.encode(writer)?;
        }
        let is_peer_pub_key_present = if self.peer_pub_key.is_some() {
            1u8
        } else {
            0u8
        };
        size += is_peer_pub_key_present.encode(writer)?;
        if let Some(val) = &self.peer_pub_key {
            size += val.encode(writer)?;
        }
        size += self.local_supported_slot_mask.encode(writer)?;
        let mut bitmap = 0u32;
        for (i, v) in self.local_key_pair_id.iter().enumerate() {
            if v.is_some() {
                bitmap |= 1u32 << i;
            }
        }
        size += bitmap.encode(writer)?;
        for val in self.local_key_pair_id.iter().flatten() {
            size += val.encode(writer)?;
        }
        let mut bitmap = 0u32;
        for (i, v) in self.local_cert_info.iter().enumerate() {
            if v.is_some() {
                bitmap |= 1u32 << i;
            }
        }
        size += bitmap.encode(writer)?;
        for val in self.local_cert_info.iter().flatten() {
            size += val.encode(writer)?;
        }
        let mut bitmap = 0u32;
        for (i, v) in self.local_key_usage_bit_mask.iter().enumerate() {
            if v.is_some() {
                bitmap |= 1u32 << i;
            }
        }
        size += bitmap.encode(writer)?;
        for val in self.local_key_usage_bit_mask.iter().flatten() {
            size += val.encode(writer)?;
        }
        Ok(size)
    }

    fn read(reader: &mut Reader) -> Option<Self> {
        let mut my_cert_chain_data = [const { None }; SPDM_MAX_SLOT_NUMBER];
        let bitmap = u32::read(reader)?;
        for (i, slot) in my_cert_chain_data
            .iter_mut()
            .enumerate()
            .take(SPDM_MAX_SLOT_NUMBER)
        {
            if (bitmap & (1u32 << i)) != 0 {
                *slot = Some(SpdmCertChainData::read(reader)?);
            } else {
                *slot = None;
            }
        }
        let mut my_cert_chain = [const { None }; SPDM_MAX_SLOT_NUMBER];
        let bitmap = u32::read(reader)?;
        for (i, slot) in my_cert_chain
            .iter_mut()
            .enumerate()
            .take(SPDM_MAX_SLOT_NUMBER)
        {
            if (bitmap & (1u32 << i)) != 0 {
                *slot = Some(SpdmCertChainBuffer::read(reader)?);
            } else {
                *slot = None;
            }
        }
        let mut peer_root_cert_data = [const { None }; MAX_ROOT_CERT_SUPPORT];
        let bitmap = u32::read(reader)?;
        for (i, slot) in peer_root_cert_data
            .iter_mut()
            .enumerate()
            .take(MAX_ROOT_CERT_SUPPORT)
        {
            if (bitmap & (1u32 << i)) != 0 {
                *slot = Some(SpdmCertChainData::read(reader)?);
            } else {
                *slot = None;
            }
        }
        let is_my_pub_key_present = u8::read(reader)?;
        let my_pub_key = if is_my_pub_key_present != 0 {
            Some(SpdmCertChainData::read(reader)?)
        } else {
            None
        };
        let is_peer_pub_key_present = u8::read(reader)?;
        let peer_pub_key = if is_peer_pub_key_present != 0 {
            Some(SpdmCertChainData::read(reader)?)
        } else {
            None
        };
        let local_supported_slot_mask = u8::read(reader)?;
        let mut local_key_pair_id = [None; SPDM_MAX_SLOT_NUMBER];
        let bitmap = u32::read(reader)?;
        for (i, slot) in local_key_pair_id
            .iter_mut()
            .enumerate()
            .take(SPDM_MAX_SLOT_NUMBER)
        {
            if (bitmap & (1u32 << i)) != 0 {
                *slot = Some(u8::read(reader)?);
            } else {
                *slot = None;
            }
        }
        let mut local_cert_info = [None; SPDM_MAX_SLOT_NUMBER];
        let bitmap = u32::read(reader)?;
        for (i, slot) in local_cert_info
            .iter_mut()
            .enumerate()
            .take(SPDM_MAX_SLOT_NUMBER)
        {
            if (bitmap & (1u32 << i)) != 0 {
                *slot = Some(SpdmCertificateModelType::read(reader)?);
            } else {
                *slot = None;
            }
        }
        let mut local_key_usage_bit_mask = [None; SPDM_MAX_SLOT_NUMBER];
        let bitmap = u32::read(reader)?;
        for (i, slot) in local_key_usage_bit_mask
            .iter_mut()
            .enumerate()
            .take(SPDM_MAX_SLOT_NUMBER)
        {
            if (bitmap & (1u32 << i)) != 0 {
                *slot = Some(SpdmKeyUsageMask::read(reader)?);
            } else {
                *slot = None;
            }
        }
        Some(Self {
            my_cert_chain_data,
            my_cert_chain,
            peer_root_cert_data,
            my_pub_key,
            peer_pub_key,
            local_supported_slot_mask,
            local_key_pair_id,
            local_cert_info,
            local_key_usage_bit_mask,
        })
    }
}

impl Default for SpdmProvisionInfo {
    fn default() -> Self {
        SpdmProvisionInfo {
            my_cert_chain_data: [const { None }; SPDM_MAX_SLOT_NUMBER],
            my_cert_chain: [const { None }; SPDM_MAX_SLOT_NUMBER],
            peer_root_cert_data: [const { None }; MAX_ROOT_CERT_SUPPORT],
            my_pub_key: None,
            peer_pub_key: None,
            local_supported_slot_mask: 0xff,
            local_key_pair_id: [None; SPDM_MAX_SLOT_NUMBER],
            local_cert_info: [None; SPDM_MAX_SLOT_NUMBER],
            local_key_usage_bit_mask: [None; SPDM_MAX_SLOT_NUMBER],
        }
    }
}

#[derive(Default, Debug, Eq, PartialEq)]
pub struct SpdmPeerInfo {
    pub peer_cert_chain: [Option<SpdmCertChainBuffer>; SPDM_MAX_SLOT_NUMBER],
    pub peer_cert_chain_temp: Option<SpdmCertChainBuffer>,
    pub peer_supported_slot_mask: u8,
    pub peer_provisioned_slot_mask: u8,
    pub peer_key_pair_id: [Option<u8>; SPDM_MAX_SLOT_NUMBER],
    pub peer_cert_info: [Option<SpdmCertificateModelType>; SPDM_MAX_SLOT_NUMBER],
    pub peer_key_usage_bit_mask: [Option<SpdmKeyUsageMask>; SPDM_MAX_SLOT_NUMBER],
    // spdm 1.3: SupportedAlgorithms block reported by the peer Responder in its CAPABILITIES
    // response (GET_CAPABILITIES SUPPORTED_ALGOS_EXT_CAP). None if the peer did not include it.
    pub peer_supported_algorithms: Option<SpdmSupportedAlgorithmsBlock>,
}

impl Codec for SpdmPeerInfo {
    fn encode(&self, writer: &mut Writer) -> Result<usize, codec::EncodeErr> {
        let mut size = 0;
        let mut bitmap = 0u32;
        for (i, v) in self.peer_cert_chain.iter().enumerate() {
            if v.is_some() {
                bitmap |= 1u32 << i;
            }
        }
        size += bitmap.encode(writer)?;
        for val in self.peer_cert_chain.iter().flatten() {
            size += val.encode(writer)?;
        }
        match &self.peer_cert_chain_temp {
            Some(val) => {
                size += 1u8.encode(writer)?;
                size += val.encode(writer)?;
            }
            None => {
                size += 0u8.encode(writer)?;
            }
        }
        size += self.peer_supported_slot_mask.encode(writer)?;
        size += self.peer_provisioned_slot_mask.encode(writer)?;
        let mut bitmap = 0u32;
        for (i, v) in self.peer_key_pair_id.iter().enumerate() {
            if v.is_some() {
                bitmap |= 1u32 << i;
            }
        }
        size += bitmap.encode(writer)?;
        for val in self.peer_key_pair_id.iter().flatten() {
            size += val.encode(writer)?;
        }
        let mut bitmap = 0u32;
        for (i, v) in self.peer_cert_info.iter().enumerate() {
            if v.is_some() {
                bitmap |= 1u32 << i;
            }
        }
        size += bitmap.encode(writer)?;
        for val in self.peer_cert_info.iter().flatten() {
            size += val.encode(writer)?;
        }
        let mut bitmap = 0u32;
        for (i, v) in self.peer_key_usage_bit_mask.iter().enumerate() {
            if v.is_some() {
                bitmap |= 1u32 << i;
            }
        }
        size += bitmap.encode(writer)?;
        for val in self.peer_key_usage_bit_mask.iter().flatten() {
            size += val.encode(writer)?;
        }
        match &self.peer_supported_algorithms {
            Some(val) => {
                size += 1u8.encode(writer)?;
                size += val.encode(writer)?;
            }
            None => {
                size += 0u8.encode(writer)?;
            }
        }
        Ok(size)
    }

    fn read(reader: &mut Reader) -> Option<Self> {
        let mut peer_cert_chain = [const { None }; SPDM_MAX_SLOT_NUMBER];
        let bitmap = u32::read(reader)?;
        for (i, slot) in peer_cert_chain
            .iter_mut()
            .enumerate()
            .take(SPDM_MAX_SLOT_NUMBER)
        {
            if (bitmap & (1u32 << i)) != 0 {
                *slot = Some(SpdmCertChainBuffer::read(reader)?);
            } else {
                *slot = None;
            }
        }
        let peer_cert_chain_temp = if u8::read(reader)? != 0 {
            Some(SpdmCertChainBuffer::read(reader)?)
        } else {
            None
        };
        let peer_supported_slot_mask = u8::read(reader)?;
        let peer_provisioned_slot_mask = u8::read(reader)?;
        let mut peer_key_pair_id = [None; SPDM_MAX_SLOT_NUMBER];
        let bitmap = u32::read(reader)?;
        for (i, slot) in peer_key_pair_id
            .iter_mut()
            .enumerate()
            .take(SPDM_MAX_SLOT_NUMBER)
        {
            if (bitmap & (1u32 << i)) != 0 {
                *slot = Some(u8::read(reader)?);
            } else {
                *slot = None;
            }
        }
        let mut peer_cert_info = [None; SPDM_MAX_SLOT_NUMBER];
        let bitmap = u32::read(reader)?;
        for (i, slot) in peer_cert_info
            .iter_mut()
            .enumerate()
            .take(SPDM_MAX_SLOT_NUMBER)
        {
            if (bitmap & (1u32 << i)) != 0 {
                *slot = Some(SpdmCertificateModelType::read(reader)?);
            } else {
                *slot = None;
            }
        }
        let mut peer_key_usage_bit_mask = [None; SPDM_MAX_SLOT_NUMBER];
        let bitmap = u32::read(reader)?;
        for (i, slot) in peer_key_usage_bit_mask
            .iter_mut()
            .enumerate()
            .take(SPDM_MAX_SLOT_NUMBER)
        {
            if (bitmap & (1u32 << i)) != 0 {
                *slot = Some(SpdmKeyUsageMask::read(reader)?);
            } else {
                *slot = None;
            }
        }
        let peer_supported_algorithms = if u8::read(reader)? != 0 {
            Some(SpdmSupportedAlgorithmsBlock::read(reader)?)
        } else {
            None
        };
        Some(Self {
            peer_cert_chain,
            peer_cert_chain_temp,
            peer_supported_slot_mask,
            peer_provisioned_slot_mask,
            peer_key_pair_id,
            peer_cert_info,
            peer_key_usage_bit_mask,
            peer_supported_algorithms,
        })
    }
}

#[cfg(feature = "mut-auth")]
#[derive(Default, Debug, Eq, PartialEq)]
pub struct SpdmEncapContext {
    pub mut_auth_requested: SpdmKeyExchangeMutAuthAttributes,
    pub req_slot_id: u8,
    pub request_id: u8,
    pub encap_cert_size: u32,
}

#[cfg(feature = "mut-auth")]
impl Codec for SpdmEncapContext {
    fn encode(&self, writer: &mut Writer) -> Result<usize, codec::EncodeErr> {
        let mut size = 0;
        size += self.mut_auth_requested.encode(writer)?;
        size += self.req_slot_id.encode(writer)?;
        size += self.request_id.encode(writer)?;
        size += self.encap_cert_size.encode(writer)?;
        Ok(size)
    }

    fn read(reader: &mut Reader) -> Option<Self> {
        Some(Self {
            mut_auth_requested: SpdmKeyExchangeMutAuthAttributes::read(reader)?,
            req_slot_id: u8::read(reader)?,
            request_id: u8::read(reader)?,
            encap_cert_size: u32::read(reader)?,
        })
    }
}

/// A RESPOND_IF_READY that was sent and is not answered yet.
#[cfg(feature = "respond-if-ready")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SpdmRespondIfReadyContext {
    pub request_code: u8,
    pub token: u8,
    pub retry_count: u8,
    pub session_id: Option<u32>,
}

#[cfg(feature = "respond-if-ready")]
impl Codec for SpdmRespondIfReadyContext {
    fn encode(&self, writer: &mut Writer) -> Result<usize, codec::EncodeErr> {
        let mut size = 0;
        size += self.request_code.encode(writer)?;
        size += self.token.encode(writer)?;
        size += self.retry_count.encode(writer)?;
        size += match self.session_id {
            Some(session_id) => 1u8.encode(writer)? + session_id.encode(writer)?,
            None => 0u8.encode(writer)?,
        };
        Ok(size)
    }

    fn read(reader: &mut Reader) -> Option<Self> {
        Some(Self {
            request_code: u8::read(reader)?,
            token: u8::read(reader)?,
            retry_count: u8::read(reader)?,
            session_id: match u8::read(reader)? {
                0 => None,
                1 => Some(u32::read(reader)?),
                _ => return None,
            },
        })
    }
}

#[cfg(feature = "chunk-cap")]
#[derive(Debug, Default, PartialEq, Eq)]
pub enum SpdmChunkStatus {
    #[default]
    Idle,
    ChunkSendAndAck,
    ChunkGetAndResponse,
}

#[cfg(feature = "chunk-cap")]
pub struct SpdmChunkContext {
    pub chunk_status: SpdmChunkStatus,
    // The last CHUNK_GET or CHUNK_SEND was sent and its CHUNK_RESPONSE or
    // CHUNK_SEND_ACK has not been processed yet, so a restored checkpoint
    // receives it instead of sending the chunk request again.
    pub response_pending: bool,
    pub chunk_seq_num: u32,
    pub chunk_message_size: usize,
    pub chunk_message_data: [u8; config::MAX_SPDM_MSG_SIZE],
    pub transferred_size: usize,
    // Session the staged large request or response belongs to (`None` when
    // unsecured), so a chunk transfer cannot continue on a different session.
    pub session_id: Option<u32>,
}

#[cfg(feature = "chunk-cap")]
impl Default for SpdmChunkContext {
    fn default() -> Self {
        SpdmChunkContext {
            chunk_status: SpdmChunkStatus::Idle,
            response_pending: false,
            chunk_seq_num: 0,
            chunk_message_size: 0,
            chunk_message_data: [0u8; config::MAX_SPDM_MSG_SIZE],
            transferred_size: 0,
            session_id: None,
        }
    }
}

#[cfg(feature = "chunk-cap")]
impl core::fmt::Debug for SpdmChunkContext {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("SpdmChunkContext")
            .field("chunk_status", &self.chunk_status)
            .field("chunk_seq_num", &self.chunk_seq_num)
            .field("chunk_message_size", &self.chunk_message_size)
            .field("transferred_size", &self.transferred_size)
            .field("response_pending", &self.response_pending)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "chunk-cap")]
impl Codec for SpdmChunkContext {
    fn encode(&self, writer: &mut Writer) -> Result<usize, codec::EncodeErr> {
        let start = writer.used();
        if self.transferred_size > self.chunk_message_size
            || self.chunk_message_size > self.chunk_message_data.len()
        {
            return Err(codec::EncodeErr);
        }
        let status = match self.chunk_status {
            SpdmChunkStatus::Idle => 0u8,
            SpdmChunkStatus::ChunkSendAndAck => 1u8,
            SpdmChunkStatus::ChunkGetAndResponse => 2u8,
        };
        status.encode(writer)?;
        (self.response_pending as u8).encode(writer)?;
        self.chunk_seq_num.encode(writer)?;
        (self.chunk_message_size as u32).encode(writer)?;
        (self.transferred_size as u32).encode(writer)?;
        (self.session_id.is_some() as u8).encode(writer)?;
        if let Some(session_id) = self.session_id {
            session_id.encode(writer)?;
        }
        writer
            .extend_from_slice(&self.chunk_message_data[..self.chunk_message_size])
            .ok_or(codec::EncodeErr)?;
        Ok(writer.used() - start)
    }

    fn read(reader: &mut Reader) -> Option<Self> {
        let chunk_status = match u8::read(reader)? {
            0 => SpdmChunkStatus::Idle,
            1 => SpdmChunkStatus::ChunkSendAndAck,
            2 => SpdmChunkStatus::ChunkGetAndResponse,
            _ => return None,
        };
        let response_pending = match u8::read(reader)? {
            0 => false,
            1 => true,
            _ => return None,
        };
        let chunk_seq_num = u32::read(reader)?;
        let chunk_message_size = u32::read(reader)? as usize;
        let transferred_size = u32::read(reader)? as usize;
        if transferred_size > chunk_message_size || chunk_message_size > config::MAX_SPDM_MSG_SIZE {
            return None;
        }
        let session_id = match u8::read(reader)? {
            0 => None,
            1 => Some(u32::read(reader)?),
            _ => return None,
        };
        let mut context = Self {
            chunk_status,
            response_pending,
            chunk_seq_num,
            chunk_message_size,
            transferred_size,
            session_id,
            ..Self::default()
        };
        context.chunk_message_data[..chunk_message_size]
            .copy_from_slice(reader.take(chunk_message_size)?);
        Some(context)
    }
}
