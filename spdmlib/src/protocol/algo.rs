// Copyright (c) 2020, 2026 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0 or MIT

use crate::config;
use crate::crypto::bytes_mut_scrubbed::BytesMutStrubbed;
use bytes::BytesMut;
use codec::{enum_builder, u24, Codec, Reader, Writer};
extern crate alloc;
use alloc::boxed::Box;
use core::convert::TryInto;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const SHA256_DIGEST_SIZE: usize = 32;
pub const SHA384_DIGEST_SIZE: usize = 48;
pub const SHA512_DIGEST_SIZE: usize = 64;

pub const RSASSA_2048_SIG_SIZE: usize = 256;
pub const RSASSA_3072_SIG_SIZE: usize = 384;
pub const RSASSA_4096_SIG_SIZE: usize = 512;
pub const RSAPSS_2048_SIG_SIZE: usize = 256;
pub const RSAPSS_3072_SIG_SIZE: usize = 384;
pub const RSAPSS_4096_SIG_SIZE: usize = 512;

pub const ECDSA_ECC_NIST_P256_SIG_SIZE: usize = 32 * 2;
pub const ECDSA_ECC_NIST_P384_SIG_SIZE: usize = 48 * 2;

pub const SECP_256_R1_KEY_SIZE: usize = 32 * 2;
pub const SECP_384_R1_KEY_SIZE: usize = 48 * 2;
pub const SECP_256_R1_SHARED_SECRET_SIZE: usize = 32;
pub const SECP_384_R1_SHARED_SECRET_SIZE: usize = 48;

pub const AEAD_AES_128_GCM_KEY_SIZE: usize = 16;
pub const AEAD_AES_256_GCM_KEY_SIZE: usize = 32;
pub const AEAD_CHACHA20_POLY1305_KEY_SIZE: usize = 32;

pub const AEAD_AES_128_GCM_BLOCK_SIZE: usize = 16;
pub const AEAD_AES_256_GCM_BLOCK_SIZE: usize = 16;
pub const AEAD_CHACHA20_POLY1305_BLOCK_SIZE: usize = 16;

pub const AEAD_AES_128_GCM_IV_SIZE: usize = 12;
pub const AEAD_AES_256_GCM_IV_SIZE: usize = 12;
pub const AEAD_CHACHA20_POLY1305_IV_SIZE: usize = 12;

pub const AEAD_AES_128_GCM_TAG_SIZE: usize = 16;
pub const AEAD_AES_256_GCM_TAG_SIZE: usize = 16;
pub const AEAD_CHACHA20_POLY1305_TAG_SIZE: usize = 16;

pub const SPDM_NONCE_SIZE: usize = 32;
pub const SPDM_CHALLENGE_CONTEXT_SIZE: usize = 8;
pub const SPDM_MEASUREMENTS_CONTEXT_SIZE: usize = 8;
pub const SPDM_RANDOM_SIZE: usize = 32;
pub const SPDM_MAX_HASH_SIZE: usize = 64;
pub const SPDM_MAX_DHE_KEY_SIZE: usize = SECP_384_R1_KEY_SIZE;
pub const SPDM_MAX_AEAD_KEY_SIZE: usize = 32;
pub const SPDM_MAX_AEAD_IV_SIZE: usize = 12;
pub const SPDM_MAX_HKDF_OKM_SIZE: usize = SPDM_MAX_HASH_SIZE;

pub const MLDSA_44_SIG_SIZE: usize = 2420;
pub const MLDSA_65_SIG_SIZE: usize = 3309;
pub const MLDSA_87_SIG_SIZE: usize = 4627;

pub const SPDM_MAX_BASE_ASYM_SIG_SIZE: usize = RSASSA_4096_SIG_SIZE;
pub const SPDM_MAX_PQC_ASYM_SIG_SIZE: usize = MLDSA_87_SIG_SIZE;
pub const SPDM_MAX_ASYM_SIG_SIZE: usize =
    if SPDM_MAX_BASE_ASYM_SIG_SIZE > SPDM_MAX_PQC_ASYM_SIG_SIZE {
        SPDM_MAX_BASE_ASYM_SIG_SIZE
    } else {
        SPDM_MAX_PQC_ASYM_SIG_SIZE
    };

pub const MLKEM_512_ENCAP_KEY_SIZE: usize = 800;
pub const MLKEM_768_ENCAP_KEY_SIZE: usize = 1184;
pub const MLKEM_1024_ENCAP_KEY_SIZE: usize = 1568;

pub const MLKEM_512_DECAP_KEY_SIZE: usize = 1632;
pub const MLKEM_768_DECAP_KEY_SIZE: usize = 2400;
pub const MLKEM_1024_DECAP_KEY_SIZE: usize = 3168;

pub const MLKEM_512_CIPHER_TEXT_SIZE: usize = 768;
pub const MLKEM_768_CIPHER_TEXT_SIZE: usize = 1088;
pub const MLKEM_1024_CIPHER_TEXT_SIZE: usize = 1568;

pub const SPDM_MAX_KEM_ENCAP_KEY_SIZE: usize = MLKEM_1024_ENCAP_KEY_SIZE;
pub const SPDM_MAX_KEM_CIPHER_TEXT_SIZE: usize = MLKEM_1024_CIPHER_TEXT_SIZE;
pub const SPDM_MAX_REQ_KEY_EXCHANGE_SIZE: usize =
    if SPDM_MAX_DHE_KEY_SIZE > SPDM_MAX_KEM_ENCAP_KEY_SIZE {
        SPDM_MAX_DHE_KEY_SIZE
    } else {
        SPDM_MAX_KEM_ENCAP_KEY_SIZE
    };
pub const SPDM_MAX_RSP_KEY_EXCHANGE_SIZE: usize =
    if SPDM_MAX_DHE_KEY_SIZE > SPDM_MAX_KEM_CIPHER_TEXT_SIZE {
        SPDM_MAX_DHE_KEY_SIZE
    } else {
        SPDM_MAX_KEM_CIPHER_TEXT_SIZE
    };

pub const MLKEM_512_SHARED_SECRET_SIZE: usize = 32;
pub const MLKEM_768_SHARED_SECRET_SIZE: usize = 32;
pub const MLKEM_1024_SHARED_SECRET_SIZE: usize = 32;

pub const SPDM_MAX_DHE_SHARED_SECRET_SIZE: usize = SECP_384_R1_SHARED_SECRET_SIZE;
pub const SPDM_MAX_KEM_SHARED_SECRET_SIZE: usize = MLKEM_1024_SHARED_SECRET_SIZE;
pub const SPDM_MAX_SHARED_SECRET_SIZE: usize =
    if SPDM_MAX_DHE_SHARED_SECRET_SIZE > SPDM_MAX_KEM_SHARED_SECRET_SIZE {
        SPDM_MAX_DHE_SHARED_SECRET_SIZE
    } else {
        SPDM_MAX_KEM_SHARED_SECRET_SIZE
    };

bitflags! {
    #[derive(Default)]
    pub struct SpdmMeasurementSpecification: u8 {
        const DMTF = 0b0000_0001;
        const VALID_MASK = Self::DMTF.bits;
    }
}

impl Codec for SpdmMeasurementSpecification {
    fn encode(&self, bytes: &mut Writer) -> Result<usize, codec::EncodeErr> {
        self.bits().encode(bytes)
    }

    fn read(r: &mut Reader) -> Option<SpdmMeasurementSpecification> {
        let bits = u8::read(r)?;
        SpdmMeasurementSpecification::from_bits(
            bits & SpdmMeasurementSpecification::VALID_MASK.bits,
        )
    }
}
impl SpdmMeasurementSpecification {
    pub fn prioritize(&mut self, peer: SpdmMeasurementSpecification) {
        let prio_table = [SpdmMeasurementSpecification::DMTF];

        *self &= peer;
        for v in prio_table.iter() {
            if self.bits() & v.bits() != 0 {
                *self = *v;
                return;
            }
        }
        *self = SpdmMeasurementSpecification::empty();
    }

    /// return true if no more than one is selected
    /// return false if two or more is selected
    pub fn is_no_more_than_one_selected(&self) -> bool {
        self.bits() == 0 || self.bits() & (self.bits() - 1) == 0
    }

    pub fn is_valid(&self) -> bool {
        (self.bits & Self::VALID_MASK.bits) != 0
    }

    pub fn is_valid_one_select(&self) -> bool {
        self.is_no_more_than_one_selected() && self.is_valid()
    }
}

bitflags! {
    #[derive(Default)]
    pub struct SpdmAlgoOtherParams: u8 {
        const OPAQUE_DATA_FMT1 = 0b0000_0010;
        const MULTI_KEY_CONN   = 0b0001_0000;
        const VALID_MASK = Self::OPAQUE_DATA_FMT1.bits
            | Self::MULTI_KEY_CONN.bits;
    }
}

impl Codec for SpdmAlgoOtherParams {
    fn encode(&self, bytes: &mut Writer) -> Result<usize, codec::EncodeErr> {
        self.bits().encode(bytes)
    }

    fn read(r: &mut Reader) -> Option<SpdmAlgoOtherParams> {
        let bits = u8::read(r)?;
        SpdmAlgoOtherParams::from_bits(bits & SpdmAlgoOtherParams::VALID_MASK.bits)
    }
}

bitflags! {
    #[derive(Default)]
    pub struct SpdmMeasurementHashAlgo: u32 {
        const RAW_BIT_STREAM   = 0b0000_0001;
        const TPM_ALG_SHA_256  = 0b0000_0010;
        const TPM_ALG_SHA_384  = 0b0000_0100;
        const TPM_ALG_SHA_512  = 0b0000_1000;
        const TPM_ALG_SHA3_256 = 0b0001_0000;
        const TPM_ALG_SHA3_384 = 0b0010_0000;
        const TPM_ALG_SHA3_512 = 0b0100_0000;
        const TPM_ALG_SM3      = 0b1000_0000;
        const VALID_MASK = Self::RAW_BIT_STREAM.bits
            | Self::TPM_ALG_SHA_256.bits
            | Self::TPM_ALG_SHA_384.bits
            | Self::TPM_ALG_SHA_512.bits
            | Self::TPM_ALG_SHA3_256.bits
            | Self::TPM_ALG_SHA3_384.bits
            | Self::TPM_ALG_SHA3_512.bits
            | Self::TPM_ALG_SM3.bits;
    }
}

impl SpdmMeasurementHashAlgo {
    pub fn get_size(&self) -> u16 {
        match *self {
            SpdmMeasurementHashAlgo::RAW_BIT_STREAM => 0u16,
            SpdmMeasurementHashAlgo::TPM_ALG_SHA_256 => SHA256_DIGEST_SIZE as u16,
            SpdmMeasurementHashAlgo::TPM_ALG_SHA_384 => SHA384_DIGEST_SIZE as u16,
            SpdmMeasurementHashAlgo::TPM_ALG_SHA_512 => SHA512_DIGEST_SIZE as u16,
            SpdmMeasurementHashAlgo::TPM_ALG_SHA3_256 => 32,
            SpdmMeasurementHashAlgo::TPM_ALG_SHA3_384 => 48,
            SpdmMeasurementHashAlgo::TPM_ALG_SHA3_512 => 64,
            SpdmMeasurementHashAlgo::TPM_ALG_SM3 => 32,
            _ => {
                panic!("invalid MeasurementHashAlgo");
            }
        }
    }

    /// return true if no more than one is selected
    /// return false if two or more is selected
    pub fn is_no_more_than_one_selected(&self) -> bool {
        self.bits() == 0 || self.bits() & (self.bits() - 1) == 0
    }

    pub fn is_valid(&self) -> bool {
        (self.bits & Self::VALID_MASK.bits) != 0
    }

    pub fn is_valid_one_select(&self) -> bool {
        self.is_no_more_than_one_selected() && self.is_valid()
    }
}
impl Codec for SpdmMeasurementHashAlgo {
    fn encode(&self, bytes: &mut Writer) -> Result<usize, codec::EncodeErr> {
        self.bits().encode(bytes)
    }

    fn read(r: &mut Reader) -> Option<SpdmMeasurementHashAlgo> {
        let bits = u32::read(r)?;

        SpdmMeasurementHashAlgo::from_bits(bits & SpdmMeasurementHashAlgo::VALID_MASK.bits)
    }
}

bitflags! {
    #[derive(Default)]
    pub struct SpdmBaseAsymAlgo: u32 {
        const TPM_ALG_RSASSA_2048         = 0b0000_0001;
        const TPM_ALG_RSAPSS_2048         = 0b0000_0010;
        const TPM_ALG_RSASSA_3072         = 0b0000_0100;
        const TPM_ALG_RSAPSS_3072         = 0b0000_1000;
        const TPM_ALG_ECDSA_ECC_NIST_P256 = 0b0001_0000;
        const TPM_ALG_RSASSA_4096         = 0b0010_0000;
        const TPM_ALG_RSAPSS_4096         = 0b0100_0000;
        const TPM_ALG_ECDSA_ECC_NIST_P384 = 0b1000_0000;
        const VALID_MASK = Self::TPM_ALG_RSASSA_2048.bits
            | Self::TPM_ALG_RSAPSS_2048.bits
            | Self::TPM_ALG_RSASSA_3072.bits
            | Self::TPM_ALG_RSAPSS_3072.bits
            | Self::TPM_ALG_ECDSA_ECC_NIST_P256.bits
            | Self::TPM_ALG_RSASSA_4096.bits
            | Self::TPM_ALG_RSAPSS_4096.bits
            | Self::TPM_ALG_ECDSA_ECC_NIST_P384.bits;
    }
}

impl SpdmBaseAsymAlgo {
    pub fn prioritize(&mut self, peer: SpdmBaseAsymAlgo) {
        let prio_table = [
            SpdmBaseAsymAlgo::TPM_ALG_ECDSA_ECC_NIST_P384,
            SpdmBaseAsymAlgo::TPM_ALG_ECDSA_ECC_NIST_P256,
            SpdmBaseAsymAlgo::TPM_ALG_RSAPSS_4096,
            SpdmBaseAsymAlgo::TPM_ALG_RSAPSS_3072,
            SpdmBaseAsymAlgo::TPM_ALG_RSAPSS_2048,
            SpdmBaseAsymAlgo::TPM_ALG_RSASSA_4096,
            SpdmBaseAsymAlgo::TPM_ALG_RSASSA_3072,
            SpdmBaseAsymAlgo::TPM_ALG_RSASSA_2048,
        ];

        *self &= peer;
        for v in prio_table.iter() {
            if self.bits() & v.bits() != 0 {
                *self = *v;
                return;
            }
        }
        *self = SpdmBaseAsymAlgo::empty();
    }
    pub fn get_sig_size(&self) -> u16 {
        match *self {
            SpdmBaseAsymAlgo::TPM_ALG_RSASSA_2048 => RSASSA_2048_SIG_SIZE as u16,
            SpdmBaseAsymAlgo::TPM_ALG_RSAPSS_2048 => RSAPSS_2048_SIG_SIZE as u16,
            SpdmBaseAsymAlgo::TPM_ALG_RSASSA_3072 => RSASSA_3072_SIG_SIZE as u16,
            SpdmBaseAsymAlgo::TPM_ALG_RSAPSS_3072 => RSAPSS_3072_SIG_SIZE as u16,
            SpdmBaseAsymAlgo::TPM_ALG_RSASSA_4096 => RSASSA_4096_SIG_SIZE as u16,
            SpdmBaseAsymAlgo::TPM_ALG_RSAPSS_4096 => RSAPSS_4096_SIG_SIZE as u16,
            SpdmBaseAsymAlgo::TPM_ALG_ECDSA_ECC_NIST_P256 => ECDSA_ECC_NIST_P256_SIG_SIZE as u16,
            SpdmBaseAsymAlgo::TPM_ALG_ECDSA_ECC_NIST_P384 => ECDSA_ECC_NIST_P384_SIG_SIZE as u16,
            _ => {
                panic!("invalid AsymAlgo");
            }
        }
    }

    /// return true if no more than one is selected
    /// return false if two or more is selected
    pub fn is_no_more_than_one_selected(&self) -> bool {
        self.bits() == 0 || self.bits() & (self.bits() - 1) == 0
    }

    pub fn is_valid(&self) -> bool {
        (self.bits & Self::VALID_MASK.bits) != 0
    }

    pub fn is_valid_one_select(&self) -> bool {
        self.is_no_more_than_one_selected() && self.is_valid()
    }
}

impl Codec for SpdmBaseAsymAlgo {
    fn encode(&self, bytes: &mut Writer) -> Result<usize, codec::EncodeErr> {
        self.bits().encode(bytes)
    }

    fn read(r: &mut Reader) -> Option<SpdmBaseAsymAlgo> {
        let bits = u32::read(r)?;

        SpdmBaseAsymAlgo::from_bits(bits & SpdmBaseAsymAlgo::VALID_MASK.bits)
    }
}

bitflags! {
    #[derive(Default)]
    pub struct SpdmPqcAsymAlgo: u32 {
        const ALG_MLDSA_44         = 0b0000_0001;
        const ALG_MLDSA_65         = 0b0000_0010;
        const ALG_MLDSA_87         = 0b0000_0100;
        const VALID_MASK = Self::ALG_MLDSA_44.bits
            | Self::ALG_MLDSA_65.bits
            | Self::ALG_MLDSA_87.bits;
    }
}

impl SpdmPqcAsymAlgo {
    pub fn prioritize(&mut self, peer: SpdmPqcAsymAlgo) {
        let prio_table = [
            SpdmPqcAsymAlgo::ALG_MLDSA_87,
            SpdmPqcAsymAlgo::ALG_MLDSA_65,
            SpdmPqcAsymAlgo::ALG_MLDSA_44,
        ];

        *self &= peer;
        for v in prio_table.iter() {
            if self.bits() & v.bits() != 0 {
                *self = *v;
                return;
            }
        }
        *self = SpdmPqcAsymAlgo::empty();
    }
    pub fn get_sig_size(&self) -> u16 {
        match *self {
            SpdmPqcAsymAlgo::ALG_MLDSA_44 => MLDSA_44_SIG_SIZE as u16,
            SpdmPqcAsymAlgo::ALG_MLDSA_65 => MLDSA_65_SIG_SIZE as u16,
            SpdmPqcAsymAlgo::ALG_MLDSA_87 => MLDSA_87_SIG_SIZE as u16,
            _ => {
                panic!("invalid PqcAsymAlgo");
            }
        }
    }

    /// return true if no more than one is selected
    /// return false if two or more is selected
    pub fn is_no_more_than_one_selected(&self) -> bool {
        self.bits() == 0 || self.bits() & (self.bits() - 1) == 0
    }

    pub fn is_valid(&self) -> bool {
        (self.bits & Self::VALID_MASK.bits) != 0
    }

    pub fn is_valid_one_select(&self) -> bool {
        self.is_no_more_than_one_selected() && self.is_valid()
    }
}

impl Codec for SpdmPqcAsymAlgo {
    fn encode(&self, bytes: &mut Writer) -> Result<usize, codec::EncodeErr> {
        self.bits().encode(bytes)
    }

    fn read(r: &mut Reader) -> Option<SpdmPqcAsymAlgo> {
        let bits = u32::read(r)?;

        SpdmPqcAsymAlgo::from_bits(bits & SpdmPqcAsymAlgo::VALID_MASK.bits)
    }
}

bitflags! {
    #[derive(Default)]
    pub struct SpdmBaseHashAlgo: u32 {
        const TPM_ALG_SHA_256 = 0b0000_0001;
        const TPM_ALG_SHA_384 = 0b0000_0010;
        const TPM_ALG_SHA_512 = 0b0000_0100;
        const VALID_MASK = Self::TPM_ALG_SHA_256.bits
            | Self::TPM_ALG_SHA_384.bits
            | Self::TPM_ALG_SHA_512.bits;
    }
}

impl SpdmBaseHashAlgo {
    pub fn prioritize(&mut self, peer: SpdmBaseHashAlgo) {
        let prio_table = [
            SpdmBaseHashAlgo::TPM_ALG_SHA_512,
            SpdmBaseHashAlgo::TPM_ALG_SHA_384,
            SpdmBaseHashAlgo::TPM_ALG_SHA_256,
        ];

        *self &= peer;
        for v in prio_table.iter() {
            if self.bits() & v.bits() != 0 {
                *self = *v;
                return;
            }
        }
        *self = SpdmBaseHashAlgo::empty();
    }
    pub fn get_size(&self) -> u16 {
        match *self {
            SpdmBaseHashAlgo::TPM_ALG_SHA_256 => SHA256_DIGEST_SIZE as u16,
            SpdmBaseHashAlgo::TPM_ALG_SHA_384 => SHA384_DIGEST_SIZE as u16,
            SpdmBaseHashAlgo::TPM_ALG_SHA_512 => SHA512_DIGEST_SIZE as u16,
            _ => {
                panic!("invalid HashAlgo");
            }
        }
    }

    /// return true if no more than one is selected
    /// return false if two or more is selected
    pub fn is_no_more_than_one_selected(&self) -> bool {
        self.bits() == 0 || self.bits() & (self.bits() - 1) == 0
    }

    pub fn is_valid(&self) -> bool {
        (self.bits & Self::VALID_MASK.bits) != 0
    }

    pub fn is_valid_one_select(&self) -> bool {
        self.is_no_more_than_one_selected() && self.is_valid()
    }
}

impl Codec for SpdmBaseHashAlgo {
    fn encode(&self, bytes: &mut Writer) -> Result<usize, codec::EncodeErr> {
        self.bits().encode(bytes)
    }

    fn read(r: &mut Reader) -> Option<SpdmBaseHashAlgo> {
        let bits = u32::read(r)?;

        SpdmBaseHashAlgo::from_bits(bits & SpdmBaseHashAlgo::VALID_MASK.bits)
    }
}

bitflags! {
    #[derive(Default)]
    pub struct SpdmMelSpecification: u8 {
        const DMTF_MEL_SPEC = 0b0000_0001;
        const VALID_MASK = Self::DMTF_MEL_SPEC.bits;
    }
}

impl Codec for SpdmMelSpecification {
    fn encode(&self, bytes: &mut Writer) -> Result<usize, codec::EncodeErr> {
        self.bits().encode(bytes)
    }

    fn read(r: &mut Reader) -> Option<SpdmMelSpecification> {
        let bits = u8::read(r)?;

        SpdmMelSpecification::from_bits(bits & SpdmMelSpecification::VALID_MASK.bits)
    }
}

impl SpdmMelSpecification {
    pub fn prioritize(&mut self, peer: SpdmMelSpecification) {
        let prio_table = [SpdmMelSpecification::DMTF_MEL_SPEC];

        *self &= peer;
        for v in prio_table.iter() {
            if self.bits() & v.bits() != 0 {
                *self = *v;
                return;
            }
        }
        *self = SpdmMelSpecification::empty();
    }

    /// return true if no more than one is selected
    /// return false if two or more is selected
    pub fn is_no_more_than_one_selected(&self) -> bool {
        self.bits() == 0 || self.bits() & (self.bits() - 1) == 0
    }

    pub fn is_valid(&self) -> bool {
        (self.bits & Self::VALID_MASK.bits) != 0
    }

    pub fn is_valid_one_select(&self) -> bool {
        self.is_no_more_than_one_selected() && self.is_valid()
    }
}

enum_builder! {
    @U8
    EnumName: SpdmStandardId;
    EnumVal{
        SpdmStandardIdDMTF => 0x0,
        SpdmStandardIdTCG => 0x1,
        SpdmStandardIdUSB => 0x2,
        SpdmStandardIdPCISIG => 0x3,
        SpdmStandardIdIANA => 0x4,
        SpdmStandardIdHDBaseT => 0x5,
        SpdmStandardIdMIPI => 0x6,
        SpdmStandardIdCXL => 0x7,
        SpdmStandardIdJDEC => 0x8
    }
}

bitflags! {
    #[derive(Default)]
    pub struct SpdmDheAlgo: u16 {
        const SECP_256_R1 = 0b0000_1000;
        const SECP_384_R1 = 0b0001_0000;
        const VALID_MASK = Self::SECP_256_R1.bits
            | Self::SECP_384_R1.bits;
    }
}

impl SpdmDheAlgo {
    pub fn prioritize(&mut self, peer: SpdmDheAlgo) {
        let prio_table = [SpdmDheAlgo::SECP_384_R1, SpdmDheAlgo::SECP_256_R1];

        *self &= peer;
        for v in prio_table.iter() {
            if self.bits() & v.bits() != 0 {
                *self = *v;
                return;
            }
        }
        *self = SpdmDheAlgo::empty();
    }
    pub fn get_key_size(&self) -> u16 {
        match *self {
            SpdmDheAlgo::SECP_256_R1 => SECP_256_R1_KEY_SIZE as u16,
            SpdmDheAlgo::SECP_384_R1 => SECP_384_R1_KEY_SIZE as u16,
            _ => {
                panic!("invalid DheAlgo");
            }
        }
    }

    /// return true if no more than one is selected
    /// return false if two or more is selected
    pub fn is_no_more_than_one_selected(&self) -> bool {
        self.bits() == 0 || self.bits() & (self.bits() - 1) == 0
    }

    pub fn is_valid(&self) -> bool {
        (self.bits & Self::VALID_MASK.bits) != 0
    }

    pub fn is_valid_one_select(&self) -> bool {
        self.is_no_more_than_one_selected() && self.is_valid()
    }
}

impl Codec for SpdmDheAlgo {
    fn encode(&self, bytes: &mut Writer) -> Result<usize, codec::EncodeErr> {
        self.bits().encode(bytes)
    }

    fn read(r: &mut Reader) -> Option<SpdmDheAlgo> {
        let bits = u16::read(r)?;

        SpdmDheAlgo::from_bits(bits & SpdmDheAlgo::VALID_MASK.bits)
    }
}

bitflags! {
    #[derive(Default)]
    pub struct SpdmKemAlgo: u16 {
        const ALG_MLKEM_512 = 0b0000_0001;
        const ALG_MLKEM_768 = 0b0000_0010;
        const ALG_MLKEM_1024 = 0b0000_0100;
        const VALID_MASK = Self::ALG_MLKEM_512.bits
            | Self::ALG_MLKEM_768.bits
            | Self::ALG_MLKEM_1024.bits;
    }
}

impl SpdmKemAlgo {
    pub fn prioritize(&mut self, peer: SpdmKemAlgo) {
        let prio_table = [
            SpdmKemAlgo::ALG_MLKEM_1024,
            SpdmKemAlgo::ALG_MLKEM_768,
            SpdmKemAlgo::ALG_MLKEM_512,
        ];

        *self &= peer;
        for v in prio_table.iter() {
            if self.bits() & v.bits() != 0 {
                *self = *v;
                return;
            }
        }
        *self = SpdmKemAlgo::empty();
    }
    pub fn get_encap_key_size(&self) -> u16 {
        match *self {
            SpdmKemAlgo::ALG_MLKEM_512 => MLKEM_512_ENCAP_KEY_SIZE as u16,
            SpdmKemAlgo::ALG_MLKEM_768 => MLKEM_768_ENCAP_KEY_SIZE as u16,
            SpdmKemAlgo::ALG_MLKEM_1024 => MLKEM_1024_ENCAP_KEY_SIZE as u16,
            _ => {
                panic!("invalid KemAlgo");
            }
        }
    }
    pub fn get_decap_key_size(&self) -> u16 {
        match *self {
            SpdmKemAlgo::ALG_MLKEM_512 => MLKEM_512_DECAP_KEY_SIZE as u16,
            SpdmKemAlgo::ALG_MLKEM_768 => MLKEM_768_DECAP_KEY_SIZE as u16,
            SpdmKemAlgo::ALG_MLKEM_1024 => MLKEM_1024_DECAP_KEY_SIZE as u16,
            _ => panic!("invalid KemAlgo"),
        }
    }
    pub fn get_cipher_text_size(&self) -> u16 {
        match *self {
            SpdmKemAlgo::ALG_MLKEM_512 => MLKEM_512_CIPHER_TEXT_SIZE as u16,
            SpdmKemAlgo::ALG_MLKEM_768 => MLKEM_768_CIPHER_TEXT_SIZE as u16,
            SpdmKemAlgo::ALG_MLKEM_1024 => MLKEM_1024_CIPHER_TEXT_SIZE as u16,
            _ => {
                panic!("invalid KemAlgo");
            }
        }
    }

    /// return true if no more than one is selected
    /// return false if two or more is selected
    pub fn is_no_more_than_one_selected(&self) -> bool {
        self.bits() == 0 || self.bits() & (self.bits() - 1) == 0
    }

    pub fn is_valid(&self) -> bool {
        (self.bits & Self::VALID_MASK.bits) != 0
    }

    pub fn is_valid_one_select(&self) -> bool {
        self.is_no_more_than_one_selected() && self.is_valid()
    }
}

impl Codec for SpdmKemAlgo {
    fn encode(&self, bytes: &mut Writer) -> Result<usize, codec::EncodeErr> {
        self.bits().encode(bytes)
    }

    fn read(r: &mut Reader) -> Option<SpdmKemAlgo> {
        let bits = u16::read(r)?;

        SpdmKemAlgo::from_bits(bits & SpdmKemAlgo::VALID_MASK.bits)
    }
}

bitflags! {
    #[derive(Default)]
    pub struct SpdmAeadAlgo: u16 {
        const AES_128_GCM       = 0b0000_0001;
        const AES_256_GCM       = 0b0000_0010;
        const CHACHA20_POLY1305 = 0b0000_0100;
        const VALID_MASK = Self::AES_128_GCM.bits
            | Self::AES_256_GCM.bits
            | Self::CHACHA20_POLY1305.bits;
    }
}

impl SpdmAeadAlgo {
    pub fn prioritize(&mut self, peer: SpdmAeadAlgo) {
        let prio_table = [
            SpdmAeadAlgo::AES_256_GCM,
            SpdmAeadAlgo::AES_128_GCM,
            SpdmAeadAlgo::CHACHA20_POLY1305,
        ];

        *self &= peer;
        for v in prio_table.iter() {
            if self.bits() & v.bits() != 0 {
                *self = *v;
                return;
            }
        }
        *self = SpdmAeadAlgo::empty();
    }
    pub fn get_key_size(&self) -> u16 {
        match *self {
            SpdmAeadAlgo::AES_128_GCM => AEAD_AES_128_GCM_KEY_SIZE as u16,
            SpdmAeadAlgo::AES_256_GCM => AEAD_AES_256_GCM_KEY_SIZE as u16,
            SpdmAeadAlgo::CHACHA20_POLY1305 => AEAD_CHACHA20_POLY1305_KEY_SIZE as u16,
            _ => {
                panic!("invalid AeadAlgo");
            }
        }
    }
    pub fn get_iv_size(&self) -> u16 {
        match *self {
            SpdmAeadAlgo::AES_128_GCM => AEAD_AES_128_GCM_IV_SIZE as u16,
            SpdmAeadAlgo::AES_256_GCM => AEAD_AES_256_GCM_IV_SIZE as u16,
            SpdmAeadAlgo::CHACHA20_POLY1305 => AEAD_CHACHA20_POLY1305_IV_SIZE as u16,
            _ => {
                panic!("invalid AeadAlgo");
            }
        }
    }
    pub fn get_tag_size(&self) -> u16 {
        match *self {
            SpdmAeadAlgo::AES_128_GCM => AEAD_AES_128_GCM_TAG_SIZE as u16,
            SpdmAeadAlgo::AES_256_GCM => AEAD_AES_256_GCM_TAG_SIZE as u16,
            SpdmAeadAlgo::CHACHA20_POLY1305 => AEAD_CHACHA20_POLY1305_TAG_SIZE as u16,
            _ => {
                panic!("invalid AeadAlgo");
            }
        }
    }

    /// return true if no more than one is selected
    /// return false if two or more is selected
    pub fn is_no_more_than_one_selected(&self) -> bool {
        self.bits() == 0 || self.bits() & (self.bits() - 1) == 0
    }

    pub fn is_valid(&self) -> bool {
        (self.bits & Self::VALID_MASK.bits) != 0
    }

    pub fn is_valid_one_select(&self) -> bool {
        self.is_no_more_than_one_selected() && self.is_valid()
    }
}

impl Codec for SpdmAeadAlgo {
    fn encode(&self, bytes: &mut Writer) -> Result<usize, codec::EncodeErr> {
        self.bits().encode(bytes)
    }

    fn read(r: &mut Reader) -> Option<SpdmAeadAlgo> {
        let bits = u16::read(r)?;

        SpdmAeadAlgo::from_bits(bits & SpdmAeadAlgo::VALID_MASK.bits)
    }
}

bitflags! {
    #[derive(Default)]
    pub struct SpdmReqAsymAlgo: u16 {
        const TPM_ALG_RSASSA_2048         = 0b0000_0001;
        const TPM_ALG_RSAPSS_2048         = 0b0000_0010;
        const TPM_ALG_RSASSA_3072         = 0b0000_0100;
        const TPM_ALG_RSAPSS_3072         = 0b0000_1000;
        const TPM_ALG_ECDSA_ECC_NIST_P256 = 0b0001_0000;
        const TPM_ALG_RSASSA_4096         = 0b0010_0000;
        const TPM_ALG_RSAPSS_4096         = 0b0100_0000;
        const TPM_ALG_ECDSA_ECC_NIST_P384 = 0b1000_0000;
        const VALID_MASK = Self::TPM_ALG_RSASSA_2048.bits
            | Self::TPM_ALG_RSAPSS_2048.bits
            | Self::TPM_ALG_RSASSA_3072.bits
            | Self::TPM_ALG_RSAPSS_3072.bits
            | Self::TPM_ALG_ECDSA_ECC_NIST_P256.bits
            | Self::TPM_ALG_RSASSA_4096.bits
            | Self::TPM_ALG_RSAPSS_4096.bits
            | Self::TPM_ALG_ECDSA_ECC_NIST_P384.bits;
    }
}

impl SpdmReqAsymAlgo {
    pub fn prioritize(&mut self, peer: SpdmReqAsymAlgo) {
        let prio_table = [
            SpdmReqAsymAlgo::TPM_ALG_ECDSA_ECC_NIST_P384,
            SpdmReqAsymAlgo::TPM_ALG_ECDSA_ECC_NIST_P256,
            SpdmReqAsymAlgo::TPM_ALG_RSAPSS_4096,
            SpdmReqAsymAlgo::TPM_ALG_RSAPSS_3072,
            SpdmReqAsymAlgo::TPM_ALG_RSAPSS_2048,
            SpdmReqAsymAlgo::TPM_ALG_RSASSA_4096,
            SpdmReqAsymAlgo::TPM_ALG_RSASSA_3072,
            SpdmReqAsymAlgo::TPM_ALG_RSASSA_2048,
        ];

        *self &= peer;
        for v in prio_table.iter() {
            if self.bits() & v.bits() != 0 {
                *self = *v;
                return;
            }
        }
        *self = SpdmReqAsymAlgo::empty();
    }
    pub fn get_sig_size(&self) -> u16 {
        match *self {
            SpdmReqAsymAlgo::TPM_ALG_RSASSA_2048 => RSASSA_2048_SIG_SIZE as u16,
            SpdmReqAsymAlgo::TPM_ALG_RSAPSS_2048 => RSAPSS_2048_SIG_SIZE as u16,
            SpdmReqAsymAlgo::TPM_ALG_RSASSA_3072 => RSASSA_3072_SIG_SIZE as u16,
            SpdmReqAsymAlgo::TPM_ALG_RSAPSS_3072 => RSAPSS_3072_SIG_SIZE as u16,
            SpdmReqAsymAlgo::TPM_ALG_RSASSA_4096 => RSASSA_4096_SIG_SIZE as u16,
            SpdmReqAsymAlgo::TPM_ALG_RSAPSS_4096 => RSAPSS_4096_SIG_SIZE as u16,
            SpdmReqAsymAlgo::TPM_ALG_ECDSA_ECC_NIST_P256 => ECDSA_ECC_NIST_P256_SIG_SIZE as u16,
            SpdmReqAsymAlgo::TPM_ALG_ECDSA_ECC_NIST_P384 => ECDSA_ECC_NIST_P384_SIG_SIZE as u16,
            _ => {
                panic!("invalid ReqAsymAlgo");
            }
        }
    }

    /// return true if no more than one is selected
    /// return false if two or more is selected
    pub fn is_no_more_than_one_selected(&self) -> bool {
        self.bits() == 0 || self.bits() & (self.bits() - 1) == 0
    }

    pub fn is_valid(&self) -> bool {
        (self.bits & Self::VALID_MASK.bits) != 0
    }

    pub fn is_valid_one_select(&self) -> bool {
        self.is_no_more_than_one_selected() && self.is_valid()
    }
}

impl Codec for SpdmReqAsymAlgo {
    fn encode(&self, bytes: &mut Writer) -> Result<usize, codec::EncodeErr> {
        self.bits().encode(bytes)
    }

    fn read(r: &mut Reader) -> Option<SpdmReqAsymAlgo> {
        let bits = u16::read(r)?;

        SpdmReqAsymAlgo::from_bits(bits & SpdmReqAsymAlgo::VALID_MASK.bits)
    }
}

impl SpdmReqAsymAlgo {
    pub fn to_base(&self) -> SpdmBaseAsymAlgo {
        SpdmBaseAsymAlgo::from_bits(self.bits() as u32).unwrap_or(SpdmBaseAsymAlgo::empty())
    }

    pub fn from_base(base: SpdmBaseAsymAlgo) -> Self {
        SpdmReqAsymAlgo::from_bits(base.bits() as u16).unwrap_or(SpdmReqAsymAlgo::empty())
    }
}

bitflags! {
    #[derive(Default)]
    pub struct SpdmPqcReqAsymAlgo: u16 {
        const ALG_MLDSA_44         = 0b0000_0001;
        const ALG_MLDSA_65         = 0b0000_0010;
        const ALG_MLDSA_87         = 0b0000_0100;
        const VALID_MASK = Self::ALG_MLDSA_44.bits
            | Self::ALG_MLDSA_65.bits
            | Self::ALG_MLDSA_87.bits;
    }
}

impl SpdmPqcReqAsymAlgo {
    pub fn prioritize(&mut self, peer: SpdmPqcReqAsymAlgo) {
        let prio_table = [
            SpdmPqcReqAsymAlgo::ALG_MLDSA_87,
            SpdmPqcReqAsymAlgo::ALG_MLDSA_65,
            SpdmPqcReqAsymAlgo::ALG_MLDSA_44,
        ];

        *self &= peer;
        for v in prio_table.iter() {
            if self.bits() & v.bits() != 0 {
                *self = *v;
                return;
            }
        }
        *self = SpdmPqcReqAsymAlgo::empty();
    }
    pub fn get_sig_size(&self) -> u16 {
        match *self {
            SpdmPqcReqAsymAlgo::ALG_MLDSA_44 => MLDSA_44_SIG_SIZE as u16,
            SpdmPqcReqAsymAlgo::ALG_MLDSA_65 => MLDSA_65_SIG_SIZE as u16,
            SpdmPqcReqAsymAlgo::ALG_MLDSA_87 => MLDSA_87_SIG_SIZE as u16,
            _ => {
                panic!("invalid PqcReqAsymAlgo");
            }
        }
    }

    /// return true if no more than one is selected
    /// return false if two or more is selected
    pub fn is_no_more_than_one_selected(&self) -> bool {
        self.bits() == 0 || self.bits() & (self.bits() - 1) == 0
    }

    pub fn is_valid(&self) -> bool {
        (self.bits & Self::VALID_MASK.bits) != 0
    }

    pub fn is_valid_one_select(&self) -> bool {
        self.is_no_more_than_one_selected() && self.is_valid()
    }
}

impl Codec for SpdmPqcReqAsymAlgo {
    fn encode(&self, bytes: &mut Writer) -> Result<usize, codec::EncodeErr> {
        self.bits().encode(bytes)
    }

    fn read(r: &mut Reader) -> Option<SpdmPqcReqAsymAlgo> {
        let bits = u16::read(r)?;

        SpdmPqcReqAsymAlgo::from_bits(bits & SpdmPqcReqAsymAlgo::VALID_MASK.bits)
    }
}

impl SpdmPqcReqAsymAlgo {
    pub fn to_base(&self) -> SpdmPqcAsymAlgo {
        SpdmPqcAsymAlgo::from_bits(self.bits() as u32).unwrap_or(SpdmPqcAsymAlgo::empty())
    }

    pub fn from_base(base: SpdmPqcAsymAlgo) -> Self {
        SpdmPqcReqAsymAlgo::from_bits(base.bits() as u16).unwrap_or(SpdmPqcReqAsymAlgo::empty())
    }
}

bitflags! {
    #[derive(Default)]
    pub struct SpdmKeyScheduleAlgo: u16 {
        const SPDM_KEY_SCHEDULE = 0b0000_0001;
        const VALID_MASK = Self::SPDM_KEY_SCHEDULE.bits;
    }
}

impl SpdmKeyScheduleAlgo {
    pub fn prioritize(&mut self, peer: SpdmKeyScheduleAlgo) {
        let prio_table = [SpdmKeyScheduleAlgo::SPDM_KEY_SCHEDULE];

        *self &= peer;
        for v in prio_table.iter() {
            if self.bits() & v.bits() != 0 {
                *self = *v;
                return;
            }
        }
        *self = SpdmKeyScheduleAlgo::empty();
    }

    /// return true if no more than one is selected
    /// return false if two or more is selected
    pub fn is_no_more_than_one_selected(&self) -> bool {
        self.bits() == 0 || self.bits() & (self.bits() - 1) == 0
    }

    pub fn is_valid(&self) -> bool {
        (self.bits & Self::VALID_MASK.bits) != 0
    }

    pub fn is_valid_one_select(&self) -> bool {
        self.is_no_more_than_one_selected() && self.is_valid()
    }
}

impl Codec for SpdmKeyScheduleAlgo {
    fn encode(&self, bytes: &mut Writer) -> Result<usize, codec::EncodeErr> {
        self.bits().encode(bytes)
    }

    fn read(r: &mut Reader) -> Option<SpdmKeyScheduleAlgo> {
        let bits = u16::read(r)?;

        SpdmKeyScheduleAlgo::from_bits(bits & SpdmKeyScheduleAlgo::VALID_MASK.bits)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SpdmUnknownAlgo {}
impl Codec for SpdmUnknownAlgo {
    fn encode(&self, _bytes: &mut Writer) -> Result<usize, codec::EncodeErr> {
        Ok(0)
    }

    fn read(_r: &mut Reader) -> Option<SpdmUnknownAlgo> {
        Some(SpdmUnknownAlgo {})
    }
}

enum_builder! {
    @U8
    EnumName: SpdmAlgType;
    EnumVal{
        SpdmAlgTypeDHE => 0x2,
        SpdmAlgTypeAEAD => 0x3,
        SpdmAlgTypeReqAsym => 0x4,
        SpdmAlgTypeKeySchedule => 0x5,
        SpdmAlgTypePqcReqAsym => 0x6,
        SpdmAlgTypeKEM => 0x7
    }
}
impl Default for SpdmAlgType {
    fn default() -> SpdmAlgType {
        SpdmAlgType::Unknown(0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpdmAlg {
    SpdmAlgoDhe(SpdmDheAlgo),
    SpdmAlgoAead(SpdmAeadAlgo),
    SpdmAlgoReqAsym(SpdmReqAsymAlgo),
    SpdmAlgoKeySchedule(SpdmKeyScheduleAlgo),
    SpdmAlgoKem(SpdmKemAlgo),
    SpdmAlgoPqcReqAsym(SpdmPqcReqAsymAlgo),
    // TBD: Need consider how to handle this SpdmAlgoUnknown
    SpdmAlgoUnknown(SpdmUnknownAlgo),
}
impl Default for SpdmAlg {
    fn default() -> SpdmAlg {
        SpdmAlg::SpdmAlgoUnknown(SpdmUnknownAlgo {})
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SpdmAlgStruct {
    pub alg_type: SpdmAlgType,
    pub alg_supported: SpdmAlg,
}

impl Codec for SpdmAlgStruct {
    fn encode(&self, bytes: &mut Writer) -> Result<usize, codec::EncodeErr> {
        let mut cnt = 0usize;
        // DSP0274 Table: Algorithm request structure
        let alg_fixed_count = 2u8;
        cnt += self.alg_type.encode(bytes)?;
        let alg_count = ((alg_fixed_count as u32) << 4) as u8;
        cnt += alg_count.encode(bytes)?;

        match &self.alg_supported {
            SpdmAlg::SpdmAlgoDhe(alg_supported) => {
                cnt += alg_supported.encode(bytes)?;
            }
            SpdmAlg::SpdmAlgoAead(alg_supported) => {
                cnt += alg_supported.encode(bytes)?;
            }
            SpdmAlg::SpdmAlgoReqAsym(alg_supported) => {
                cnt += alg_supported.encode(bytes)?;
            }
            SpdmAlg::SpdmAlgoKeySchedule(alg_supported) => {
                cnt += alg_supported.encode(bytes)?;
            }
            SpdmAlg::SpdmAlgoKem(alg_supported) => {
                cnt += alg_supported.encode(bytes)?;
            }
            SpdmAlg::SpdmAlgoPqcReqAsym(alg_supported) => {
                cnt += alg_supported.encode(bytes)?;
            }
            SpdmAlg::SpdmAlgoUnknown(alg_supported) => {
                cnt += alg_supported.encode(bytes)?;
            }
        }
        Ok(cnt)
    }

    fn read(r: &mut Reader) -> Option<SpdmAlgStruct> {
        let alg_type = SpdmAlgType::read(r)?;
        let alg_count = u8::read(r)?;
        let alg_fixed_count = ((alg_count as u32 >> 4) & 0xF) as u8;
        let alg_ext_count = alg_count & 0xF;
        if alg_fixed_count != 2 {
            return None;
        }
        if alg_ext_count != 0 {
            return None;
        }

        let alg_supported = match alg_type {
            SpdmAlgType::SpdmAlgTypeDHE => Some(SpdmAlg::SpdmAlgoDhe(SpdmDheAlgo::read(r)?)),
            SpdmAlgType::SpdmAlgTypeAEAD => Some(SpdmAlg::SpdmAlgoAead(SpdmAeadAlgo::read(r)?)),
            SpdmAlgType::SpdmAlgTypeReqAsym => {
                Some(SpdmAlg::SpdmAlgoReqAsym(SpdmReqAsymAlgo::read(r)?))
            }
            SpdmAlgType::SpdmAlgTypeKeySchedule => {
                Some(SpdmAlg::SpdmAlgoKeySchedule(SpdmKeyScheduleAlgo::read(r)?))
            }
            SpdmAlgType::SpdmAlgTypeKEM => Some(SpdmAlg::SpdmAlgoKem(SpdmKemAlgo::read(r)?)),
            SpdmAlgType::SpdmAlgTypePqcReqAsym => {
                Some(SpdmAlg::SpdmAlgoPqcReqAsym(SpdmPqcReqAsymAlgo::read(r)?))
            }
            _ => return None,
        };

        let alg_supported = alg_supported?;

        Some(SpdmAlgStruct {
            alg_type,
            alg_supported,
        })
    }
}

pub const SPDM_MAX_SLOT_NUMBER: usize = 8;

pub const SPDM_PUB_KEY_SLOT_ID_KEY_EXCHANGE: u8 = 0xFF;
pub const SPDM_PUB_KEY_SLOT_ID_KEY_EXCHANGE_RSP: u8 = 0xF;
pub const SPDM_PUB_KEY_SLOT_ID_CHALLENGE: u8 = 0xFF;
pub const SPDM_PUB_KEY_SLOT_ID_CHALLENGE_AUTH: u8 = 0xF;
pub const SPDM_PUB_KEY_SLOT_ID_FINISH: u8 = 0xFF;
pub const SPDM_PUB_KEY_SLOT_ID_MEASUREMENT: u8 = 0xF;

enum_builder! {
    @U8
    EnumName: SpdmCertificateModelType;
    EnumVal{
        SpdmCertModelTypeNone         => 0x0,
        SpdmCertModelTypeDeviceCert   => 0x1,
        SpdmCertModelTypeAliasCert    => 0x2,
        SpdmCertModelTypeGenericCert  => 0x3
    }
}
#[allow(clippy::derivable_impls)]
impl Default for SpdmCertificateModelType {
    fn default() -> SpdmCertificateModelType {
        SpdmCertificateModelType::SpdmCertModelTypeNone
    }
}

bitflags! {
    #[derive(Default)]
    pub struct SpdmKeyUsageMask: u16 {
        const KEY_USAGE_MASK_KEY_EX_USE          =           0b0000_0001;
        const KEY_USAGE_MASK_CHALLENGE_USE       =           0b0000_0010;
        const KEY_USAGE_MASK_MEASUREMENT_USE     =           0b0000_0100;
        const KEY_USAGE_MASK_ENDPOINT_INFO_USE   =           0b0000_1000;
        const KEY_USAGE_MASK_STANDARDS_KEY_USE   = 0b0100_0000_0000_0000;
        const KEY_USAGE_MASK_VENDER_KEY_USE      = 0b1000_0000_0000_0000;
        const VALID_MASK = Self::KEY_USAGE_MASK_KEY_EX_USE.bits
        | Self::KEY_USAGE_MASK_CHALLENGE_USE.bits
        | Self::KEY_USAGE_MASK_MEASUREMENT_USE.bits
        | Self::KEY_USAGE_MASK_ENDPOINT_INFO_USE.bits
        | Self::KEY_USAGE_MASK_STANDARDS_KEY_USE.bits
        | Self::KEY_USAGE_MASK_VENDER_KEY_USE.bits;
    }
}

impl Codec for SpdmKeyUsageMask {
    fn encode(&self, bytes: &mut Writer) -> Result<usize, codec::EncodeErr> {
        self.bits().encode(bytes)
    }

    fn read(r: &mut Reader) -> Option<SpdmKeyUsageMask> {
        let bits = u16::read(r)?;

        SpdmKeyUsageMask::from_bits(bits & SpdmKeyUsageMask::VALID_MASK.bits)
    }
}

enum_builder! {
    @U8
    EnumName: SpdmMeasurementSummaryHashType;
    EnumVal{
        SpdmMeasurementSummaryHashTypeNone => 0x0,
        SpdmMeasurementSummaryHashTypeTcb => 0x1,
        SpdmMeasurementSummaryHashTypeAll => 0xFF
    }
}
#[allow(clippy::derivable_impls)]
impl Default for SpdmMeasurementSummaryHashType {
    fn default() -> SpdmMeasurementSummaryHashType {
        SpdmMeasurementSummaryHashType::SpdmMeasurementSummaryHashTypeNone
    }
}

#[derive(Debug, Clone, Default)]
pub struct SpdmNonceStruct {
    pub data: [u8; SPDM_NONCE_SIZE],
}

impl Codec for SpdmNonceStruct {
    fn encode(&self, bytes: &mut Writer) -> Result<usize, codec::EncodeErr> {
        for d in self.data.iter() {
            d.encode(bytes)?;
        }
        Ok(SPDM_NONCE_SIZE)
    }
    fn read(r: &mut Reader) -> Option<SpdmNonceStruct> {
        let mut data = [0u8; SPDM_NONCE_SIZE];
        for d in data.iter_mut() {
            *d = u8::read(r)?;
        }
        Some(SpdmNonceStruct { data })
    }
}

#[derive(Debug, Clone, Default)]
pub struct SpdmChallengeContextStruct {
    pub data: [u8; SPDM_CHALLENGE_CONTEXT_SIZE],
}

impl Codec for SpdmChallengeContextStruct {
    fn encode(&self, bytes: &mut Writer) -> Result<usize, codec::EncodeErr> {
        for d in self.data.iter() {
            d.encode(bytes)?;
        }
        Ok(SPDM_CHALLENGE_CONTEXT_SIZE)
    }
    fn read(r: &mut Reader) -> Option<SpdmChallengeContextStruct> {
        let mut data = [0u8; SPDM_CHALLENGE_CONTEXT_SIZE];
        for d in data.iter_mut() {
            *d = u8::read(r)?;
        }
        Some(SpdmChallengeContextStruct { data })
    }
}

#[derive(Debug, Clone, Default)]
pub struct SpdmMeasurementContextStruct {
    pub data: [u8; SPDM_MEASUREMENTS_CONTEXT_SIZE],
}

impl Codec for SpdmMeasurementContextStruct {
    fn encode(&self, bytes: &mut Writer) -> Result<usize, codec::EncodeErr> {
        for d in self.data.iter() {
            d.encode(bytes)?;
        }
        Ok(SPDM_MEASUREMENTS_CONTEXT_SIZE)
    }
    fn read(r: &mut Reader) -> Option<SpdmMeasurementContextStruct> {
        let mut data = [0u8; SPDM_MEASUREMENTS_CONTEXT_SIZE];
        for d in data.iter_mut() {
            *d = u8::read(r)?;
        }
        Some(SpdmMeasurementContextStruct { data })
    }
}

#[derive(Debug, Clone, Default)]
pub struct SpdmRandomStruct {
    pub data: [u8; SPDM_RANDOM_SIZE],
}

impl Codec for SpdmRandomStruct {
    fn encode(&self, bytes: &mut Writer) -> Result<usize, codec::EncodeErr> {
        for d in self.data.iter() {
            d.encode(bytes)?;
        }
        Ok(SPDM_RANDOM_SIZE)
    }
    fn read(r: &mut Reader) -> Option<SpdmRandomStruct> {
        let mut data = [0u8; SPDM_RANDOM_SIZE];
        for d in data.iter_mut() {
            *d = u8::read(r)?;
        }
        Some(SpdmRandomStruct { data })
    }
}

#[derive(Debug, Clone)]
pub struct SpdmSignatureStruct {
    pub data_size: u16,
    pub data: [u8; SPDM_MAX_ASYM_SIG_SIZE],
}
impl Default for SpdmSignatureStruct {
    fn default() -> SpdmSignatureStruct {
        SpdmSignatureStruct {
            data_size: 0,
            data: [0u8; SPDM_MAX_ASYM_SIG_SIZE],
        }
    }
}

impl AsRef<[u8]> for SpdmSignatureStruct {
    fn as_ref(&self) -> &[u8] {
        &self.data[0..(self.data_size as usize)]
    }
}

impl From<BytesMut> for SpdmSignatureStruct {
    fn from(value: BytesMut) -> Self {
        assert!(value.as_ref().len() <= SPDM_MAX_ASYM_SIG_SIZE);
        let data_size = value.as_ref().len() as u16;
        let mut data = [0u8; SPDM_MAX_ASYM_SIG_SIZE];
        data[0..value.as_ref().len()].copy_from_slice(value.as_ref());
        Self { data_size, data }
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct SpdmCertChainData {
    pub data_size: u32,
    pub data: Box<[u8; config::MAX_SPDM_CERT_CHAIN_DATA_SIZE]>,
}

impl Default for SpdmCertChainData {
    fn default() -> Self {
        SpdmCertChainData {
            data_size: 0u32,
            data: alloc::vec![0u8; config::MAX_SPDM_CERT_CHAIN_DATA_SIZE]
                .into_boxed_slice()
                .try_into()
                .unwrap(),
        }
    }
}
impl AsRef<[u8]> for SpdmCertChainData {
    fn as_ref(&self) -> &[u8] {
        &self.data[0..(self.data_size as usize)]
    }
}

impl Codec for SpdmCertChainData {
    fn encode(&self, writer: &mut Writer) -> Result<usize, codec::EncodeErr> {
        if self.data_size as usize > config::MAX_SPDM_CERT_CHAIN_DATA_SIZE {
            return Err(codec::EncodeErr);
        }
        let mut size = 0usize;
        size += self.data_size.encode(writer)?;
        for d in self.data.iter().take(self.data_size as usize) {
            size += d.encode(writer)?;
        }
        Ok(size)
    }

    fn read(reader: &mut Reader) -> Option<SpdmCertChainData> {
        let data_size = u32::read(reader)?;
        if data_size > config::MAX_SPDM_CERT_CHAIN_DATA_SIZE as u32 {
            return None;
        }
        let mut data = Self::default().data;
        for d in data.iter_mut().take(data_size as usize) {
            *d = u8::read(reader)?;
        }
        Some(SpdmCertChainData { data_size, data })
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct SpdmCertChainBuffer {
    pub data_size: u32,
    pub data: Box<[u8; 4 + SPDM_MAX_HASH_SIZE + config::MAX_SPDM_CERT_CHAIN_DATA_SIZE]>,
}

impl Default for SpdmCertChainBuffer {
    fn default() -> Self {
        SpdmCertChainBuffer {
            data_size: 0u32,
            data: alloc::vec![0u8; 4 + SPDM_MAX_HASH_SIZE + config::MAX_SPDM_CERT_CHAIN_DATA_SIZE]
                .into_boxed_slice()
                .try_into()
                .unwrap(),
        }
    }
}
impl AsRef<[u8]> for SpdmCertChainBuffer {
    fn as_ref(&self) -> &[u8] {
        &self.data[0..(self.data_size as usize)]
    }
}

impl SpdmCertChainBuffer {
    ///
    /// Table 28 — Certificate chain format
    /// This function generate the SpdmCertChainBuffer from a x509 certificates chain.
    ///
    pub fn new(cert_chain: &[u8], root_cert_hash: &[u8]) -> Option<Self> {
        if cert_chain.len() + 4 + root_cert_hash.len() > u16::MAX as usize {
            return None;
        }

        let total_len = (cert_chain.len() + root_cert_hash.len() + 4) as u16;
        let mut buff = Self::default();
        let mut pos;
        pos = 0;

        // Length
        let len = 2;
        buff.data[pos..(pos + len)].copy_from_slice(&total_len.to_le_bytes());
        pos += len;

        // Reserved
        buff.data[pos] = 0;
        buff.data[pos + 1] = 0;
        pos += 2;

        // RootHash HashLen
        let len = root_cert_hash.len();
        buff.data[pos..(pos + len)].copy_from_slice(root_cert_hash);
        pos += len;

        // Certificates
        let len = cert_chain.len();
        buff.data[pos..(pos + len)].copy_from_slice(cert_chain);
        pos += len;

        buff.data_size = pos as u32;
        Some(buff)
    }
}

impl Codec for SpdmCertChainBuffer {
    fn encode(&self, bytes: &mut Writer) -> Result<usize, codec::EncodeErr> {
        let mut size = 0usize;
        size += self.data_size.encode(bytes)?;
        for d in self.data.iter().take(self.data_size as usize) {
            size += d.encode(bytes)?;
        }
        Ok(size)
    }

    fn read(r: &mut Reader) -> Option<SpdmCertChainBuffer> {
        let data_size = u32::read(r)?;
        if data_size > (4 + SPDM_MAX_HASH_SIZE + config::MAX_SPDM_CERT_CHAIN_DATA_SIZE) as u32 {
            return None;
        }
        let mut data = Self::default().data;
        for d in data.iter_mut().take(data_size as usize) {
            *d = u8::read(r)?;
        }
        Some(SpdmCertChainBuffer { data_size, data })
    }
}

pub enum SpdmDer<'a> {
    SpdmDerCertChain(&'a [u8]),
    SpdmDerPubKeyRfc7250(&'a [u8]),
}

enum_builder! {
    @U8
    EnumName: SpdmDmtfMeasurementType;
    EnumVal{
        SpdmDmtfMeasurementRom => 0x0,
        SpdmDmtfMeasurementFirmware => 0x1,
        SpdmDmtfMeasurementHardwareConfig => 0x2,
        SpdmDmtfMeasurementFirmwareConfig => 0x3,
        SpdmDmtfMeasurementManifest => 0x4,
        SpdmDmtfMeasurementStructuredRepresentationMode => 0x5,
        SpdmDmtfMeasurementMutableFirmwareVersionNumber => 0x6,
        SpdmDmtfMeasurementMutableFirmwareSecurityVersionNumber => 0x7,
        SpdmDmtfMeasurementHashExtendMeasurement => 0x8,
        SpdmDmtfMeasurementInformational => 0x9,
        SpdmDmtfMeasurementStructuredManifest => 0xA
    }
}

enum_builder! {
    @U8
    EnumName: SpdmDmtfMeasurementRepresentation;
    EnumVal{
        SpdmDmtfMeasurementDigest => 0x0,
        SpdmDmtfMeasurementRawBit => 0x80
    }
}

#[derive(Debug, Clone)]
pub struct SpdmDmtfMeasurementStructure {
    pub r#type: SpdmDmtfMeasurementType,
    pub representation: SpdmDmtfMeasurementRepresentation,
    pub value_size: u16,
    pub value: [u8; config::MAX_SPDM_MEASUREMENT_VALUE_LEN],
}
impl Default for SpdmDmtfMeasurementStructure {
    fn default() -> SpdmDmtfMeasurementStructure {
        SpdmDmtfMeasurementStructure {
            r#type: SpdmDmtfMeasurementType::SpdmDmtfMeasurementRom,
            representation: SpdmDmtfMeasurementRepresentation::SpdmDmtfMeasurementDigest,
            value_size: 0,
            value: [0u8; config::MAX_SPDM_MEASUREMENT_VALUE_LEN],
        }
    }
}
impl Codec for SpdmDmtfMeasurementStructure {
    fn encode(&self, bytes: &mut Writer) -> Result<usize, codec::EncodeErr> {
        let mut cnt = 0usize;
        let type_value = self.r#type.get_u8();
        let representation_value = self.representation.get_u8();
        let final_value = type_value + representation_value;
        cnt += final_value.encode(bytes)?;

        // TBD: Check measurement_hash

        cnt += self.value_size.encode(bytes)?;
        for v in self.value.iter().take(self.value_size as usize) {
            cnt += v.encode(bytes)?;
        }
        Ok(cnt)
    }
    fn read(r: &mut Reader) -> Option<SpdmDmtfMeasurementStructure> {
        let final_value = u8::read(r)?;
        let type_value = final_value & 0x7f;
        let representation_value = final_value & 0x80;
        let representation = match representation_value {
            0 => SpdmDmtfMeasurementRepresentation::SpdmDmtfMeasurementDigest,
            0x80 => SpdmDmtfMeasurementRepresentation::SpdmDmtfMeasurementRawBit,
            val => SpdmDmtfMeasurementRepresentation::Unknown(val),
        };
        let r#type = match type_value {
            0 => SpdmDmtfMeasurementType::SpdmDmtfMeasurementRom,
            1 => SpdmDmtfMeasurementType::SpdmDmtfMeasurementFirmware,
            2 => SpdmDmtfMeasurementType::SpdmDmtfMeasurementHardwareConfig,
            3 => SpdmDmtfMeasurementType::SpdmDmtfMeasurementFirmwareConfig,
            4 => SpdmDmtfMeasurementType::SpdmDmtfMeasurementManifest,
            5 => match representation {
                SpdmDmtfMeasurementRepresentation::SpdmDmtfMeasurementRawBit => {
                    SpdmDmtfMeasurementType::SpdmDmtfMeasurementStructuredRepresentationMode
                }
                _ => SpdmDmtfMeasurementType::Unknown(5),
            },
            6 => match representation {
                SpdmDmtfMeasurementRepresentation::SpdmDmtfMeasurementRawBit => {
                    SpdmDmtfMeasurementType::SpdmDmtfMeasurementMutableFirmwareVersionNumber
                }
                _ => SpdmDmtfMeasurementType::Unknown(6),
            },
            7 => match representation {
                SpdmDmtfMeasurementRepresentation::SpdmDmtfMeasurementRawBit => {
                    SpdmDmtfMeasurementType::SpdmDmtfMeasurementMutableFirmwareSecurityVersionNumber
                }
                _ => SpdmDmtfMeasurementType::Unknown(7),
            },
            val => SpdmDmtfMeasurementType::Unknown(val),
        };

        // TBD: Check measurement_hash

        let value_size = u16::read(r)?;
        let mut value = [0u8; config::MAX_SPDM_MEASUREMENT_VALUE_LEN];
        for v in value.iter_mut().take(value_size as usize) {
            *v = u8::read(r)?;
        }
        Some(SpdmDmtfMeasurementStructure {
            r#type,
            representation,
            value_size,
            value,
        })
    }
}

#[derive(Debug, Clone, Default)]
pub struct SpdmMeasurementBlockStructure {
    pub index: u8,
    pub measurement_specification: SpdmMeasurementSpecification,
    pub measurement_size: u16,
    pub measurement: SpdmDmtfMeasurementStructure,
}
impl Codec for SpdmMeasurementBlockStructure {
    fn encode(&self, bytes: &mut Writer) -> Result<usize, codec::EncodeErr> {
        let mut cnt = 0usize;
        cnt += self.index.encode(bytes)?;
        cnt += self.measurement_specification.encode(bytes)?;
        cnt += self.measurement_size.encode(bytes)?;
        cnt += self.measurement.encode(bytes)?;
        Ok(cnt)
    }
    fn read(r: &mut Reader) -> Option<SpdmMeasurementBlockStructure> {
        let index = u8::read(r)?;
        let measurement_specification = SpdmMeasurementSpecification::read(r)?;
        let measurement_size = u16::read(r)?;
        let measurement = SpdmDmtfMeasurementStructure::read(r)?;
        Some(SpdmMeasurementBlockStructure {
            index,
            measurement_specification,
            measurement_size,
            measurement,
        })
    }
}

#[derive(Debug, Clone)]
pub struct SpdmMeasurementRecordStructure {
    pub number_of_blocks: u8,
    pub measurement_record_length: u24,
    pub measurement_record_data: [u8; config::MAX_SPDM_MEASUREMENT_RECORD_SIZE],
}
impl Default for SpdmMeasurementRecordStructure {
    fn default() -> SpdmMeasurementRecordStructure {
        SpdmMeasurementRecordStructure {
            number_of_blocks: 0,
            measurement_record_length: u24::new(0),
            measurement_record_data: [0u8; config::MAX_SPDM_MEASUREMENT_RECORD_SIZE],
        }
    }
}

#[derive(Debug, Clone)]
pub struct SpdmDheExchangeStruct {
    pub data_size: u16,
    pub data: [u8; SPDM_MAX_DHE_KEY_SIZE],
}
impl Default for SpdmDheExchangeStruct {
    fn default() -> SpdmDheExchangeStruct {
        SpdmDheExchangeStruct {
            data_size: 0,
            data: [0u8; SPDM_MAX_DHE_KEY_SIZE],
        }
    }
}

impl AsRef<[u8]> for SpdmDheExchangeStruct {
    fn as_ref(&self) -> &[u8] {
        &self.data[0..(self.data_size as usize)]
    }
}

impl From<BytesMut> for SpdmDheExchangeStruct {
    fn from(value: BytesMut) -> Self {
        assert!(value.as_ref().len() <= SPDM_MAX_DHE_KEY_SIZE);
        let data_size = value.as_ref().len() as u16;
        let mut data = [0u8; SPDM_MAX_DHE_KEY_SIZE];
        data[0..value.as_ref().len()].copy_from_slice(value.as_ref());
        Self { data_size, data }
    }
}

#[derive(Debug, Clone)]
pub struct SpdmKemEncapKeyStruct {
    pub data_size: u16,
    pub data: [u8; SPDM_MAX_KEM_ENCAP_KEY_SIZE],
}
impl Default for SpdmKemEncapKeyStruct {
    fn default() -> SpdmKemEncapKeyStruct {
        SpdmKemEncapKeyStruct {
            data_size: 0,
            data: [0u8; SPDM_MAX_KEM_ENCAP_KEY_SIZE],
        }
    }
}

impl AsRef<[u8]> for SpdmKemEncapKeyStruct {
    fn as_ref(&self) -> &[u8] {
        &self.data[0..(self.data_size as usize)]
    }
}

impl From<BytesMut> for SpdmKemEncapKeyStruct {
    fn from(value: BytesMut) -> Self {
        assert!(value.as_ref().len() <= SPDM_MAX_KEM_ENCAP_KEY_SIZE);
        let data_size = value.as_ref().len() as u16;
        let mut data = [0u8; SPDM_MAX_KEM_ENCAP_KEY_SIZE];
        data[0..value.as_ref().len()].copy_from_slice(value.as_ref());
        Self { data_size, data }
    }
}

#[derive(Debug, Clone)]
pub struct SpdmKemCipherTextStruct {
    pub data_size: u16,
    pub data: [u8; SPDM_MAX_KEM_CIPHER_TEXT_SIZE],
}
impl Default for SpdmKemCipherTextStruct {
    fn default() -> SpdmKemCipherTextStruct {
        SpdmKemCipherTextStruct {
            data_size: 0,
            data: [0u8; SPDM_MAX_KEM_CIPHER_TEXT_SIZE],
        }
    }
}

impl AsRef<[u8]> for SpdmKemCipherTextStruct {
    fn as_ref(&self) -> &[u8] {
        &self.data[0..(self.data_size as usize)]
    }
}

impl From<BytesMut> for SpdmKemCipherTextStruct {
    fn from(value: BytesMut) -> Self {
        assert!(value.as_ref().len() <= SPDM_MAX_KEM_CIPHER_TEXT_SIZE);
        let data_size = value.as_ref().len() as u16;
        let mut data = [0u8; SPDM_MAX_KEM_CIPHER_TEXT_SIZE];
        data[0..value.as_ref().len()].copy_from_slice(value.as_ref());
        Self { data_size, data }
    }
}

#[derive(Debug, Clone)]
pub struct SpdmReqExchangeStruct {
    pub data_size: u16,
    pub data: [u8; SPDM_MAX_REQ_KEY_EXCHANGE_SIZE],
}
impl Default for SpdmReqExchangeStruct {
    fn default() -> SpdmReqExchangeStruct {
        SpdmReqExchangeStruct {
            data_size: 0,
            data: [0u8; SPDM_MAX_REQ_KEY_EXCHANGE_SIZE],
        }
    }
}

impl AsRef<[u8]> for SpdmReqExchangeStruct {
    fn as_ref(&self) -> &[u8] {
        &self.data[0..(self.data_size as usize)]
    }
}

impl From<BytesMut> for SpdmReqExchangeStruct {
    fn from(value: BytesMut) -> Self {
        assert!(value.as_ref().len() <= SPDM_MAX_REQ_KEY_EXCHANGE_SIZE);
        let data_size = value.as_ref().len() as u16;
        let mut data = [0u8; SPDM_MAX_REQ_KEY_EXCHANGE_SIZE];
        data[0..value.as_ref().len()].copy_from_slice(value.as_ref());
        Self { data_size, data }
    }
}

impl SpdmReqExchangeStruct {
    pub fn from_dhe(dhe: SpdmDheExchangeStruct) -> Self {
        assert!(dhe.data_size <= SPDM_MAX_REQ_KEY_EXCHANGE_SIZE as u16);
        let data_size = dhe.data_size;
        let mut data = [0u8; SPDM_MAX_REQ_KEY_EXCHANGE_SIZE];
        data[..(dhe.data_size as usize)].copy_from_slice(&dhe.data[..(dhe.data_size as usize)]);
        Self { data_size, data }
    }
    pub fn to_dhe(self) -> SpdmDheExchangeStruct {
        assert!(self.data_size <= SPDM_MAX_DHE_KEY_SIZE as u16);
        let data_size = self.data_size;
        let mut data = [0u8; SPDM_MAX_DHE_KEY_SIZE];
        data[..(self.data_size as usize)].copy_from_slice(&self.data[..(self.data_size as usize)]);
        SpdmDheExchangeStruct { data_size, data }
    }
    pub fn from_kem(kem: SpdmKemEncapKeyStruct) -> Self {
        assert!(kem.data_size <= SPDM_MAX_REQ_KEY_EXCHANGE_SIZE as u16);
        let data_size = kem.data_size;
        let mut data = [0u8; SPDM_MAX_REQ_KEY_EXCHANGE_SIZE];
        data[..(kem.data_size as usize)].copy_from_slice(&kem.data[..(kem.data_size as usize)]);
        Self { data_size, data }
    }
    pub fn to_kem(self) -> SpdmKemEncapKeyStruct {
        assert!(self.data_size <= SPDM_MAX_KEM_ENCAP_KEY_SIZE as u16);
        let data_size = self.data_size;
        let mut data = [0u8; SPDM_MAX_KEM_ENCAP_KEY_SIZE];
        data[..(self.data_size as usize)].copy_from_slice(&self.data[..(self.data_size as usize)]);
        SpdmKemEncapKeyStruct { data_size, data }
    }
}

#[derive(Debug, Clone)]
pub struct SpdmRspExchangeStruct {
    pub data_size: u16,
    pub data: [u8; SPDM_MAX_RSP_KEY_EXCHANGE_SIZE],
}
impl Default for SpdmRspExchangeStruct {
    fn default() -> SpdmRspExchangeStruct {
        SpdmRspExchangeStruct {
            data_size: 0,
            data: [0u8; SPDM_MAX_RSP_KEY_EXCHANGE_SIZE],
        }
    }
}

impl AsRef<[u8]> for SpdmRspExchangeStruct {
    fn as_ref(&self) -> &[u8] {
        &self.data[0..(self.data_size as usize)]
    }
}

impl From<BytesMut> for SpdmRspExchangeStruct {
    fn from(value: BytesMut) -> Self {
        assert!(value.as_ref().len() <= SPDM_MAX_RSP_KEY_EXCHANGE_SIZE);
        let data_size = value.as_ref().len() as u16;
        let mut data = [0u8; SPDM_MAX_RSP_KEY_EXCHANGE_SIZE];
        data[0..value.as_ref().len()].copy_from_slice(value.as_ref());
        Self { data_size, data }
    }
}

impl SpdmRspExchangeStruct {
    pub fn from_dhe(dhe: SpdmDheExchangeStruct) -> Self {
        assert!(dhe.data_size <= SPDM_MAX_RSP_KEY_EXCHANGE_SIZE as u16);
        let data_size = dhe.data_size;
        let mut data = [0u8; SPDM_MAX_RSP_KEY_EXCHANGE_SIZE];
        data[..(dhe.data_size as usize)].copy_from_slice(&dhe.data[..(dhe.data_size as usize)]);
        Self { data_size, data }
    }
    pub fn to_dhe(self) -> SpdmDheExchangeStruct {
        assert!(self.data_size <= SPDM_MAX_DHE_KEY_SIZE as u16);
        let data_size = self.data_size;
        let mut data = [0u8; SPDM_MAX_DHE_KEY_SIZE];
        data[..(self.data_size as usize)].copy_from_slice(&self.data[..(self.data_size as usize)]);
        SpdmDheExchangeStruct { data_size, data }
    }
    pub fn from_kem(kem: SpdmKemCipherTextStruct) -> Self {
        assert!(kem.data_size <= SPDM_MAX_REQ_KEY_EXCHANGE_SIZE as u16);
        let data_size = kem.data_size;
        let mut data = [0u8; SPDM_MAX_REQ_KEY_EXCHANGE_SIZE];
        data[..(kem.data_size as usize)].copy_from_slice(&kem.data[..(kem.data_size as usize)]);
        Self { data_size, data }
    }
    pub fn to_kem(self) -> SpdmKemCipherTextStruct {
        assert!(self.data_size <= SPDM_MAX_KEM_CIPHER_TEXT_SIZE as u16);
        let data_size = self.data_size;
        let mut data = [0u8; SPDM_MAX_KEM_CIPHER_TEXT_SIZE];
        data[..(self.data_size as usize)].copy_from_slice(&self.data[..(self.data_size as usize)]);
        SpdmKemCipherTextStruct { data_size, data }
    }
}

#[derive(Debug, Clone)]
pub struct SpdmPskContextStruct {
    pub data_size: u16,
    pub data: [u8; config::MAX_SPDM_PSK_CONTEXT_SIZE],
}
impl Default for SpdmPskContextStruct {
    fn default() -> SpdmPskContextStruct {
        SpdmPskContextStruct {
            data_size: 0,
            data: [0u8; config::MAX_SPDM_PSK_CONTEXT_SIZE],
        }
    }
}
impl AsRef<[u8]> for SpdmPskContextStruct {
    fn as_ref(&self) -> &[u8] {
        &self.data[0..(self.data_size as usize)]
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct SpdmPskHintStruct {
    pub data_size: u16,
    pub data: [u8; config::MAX_SPDM_PSK_HINT_SIZE],
}
impl Default for SpdmPskHintStruct {
    fn default() -> SpdmPskHintStruct {
        SpdmPskHintStruct {
            data_size: 0,
            data: [0u8; config::MAX_SPDM_PSK_HINT_SIZE],
        }
    }
}
impl AsRef<[u8]> for SpdmPskHintStruct {
    fn as_ref(&self) -> &[u8] {
        &self.data[0..(self.data_size as usize)]
    }
}

impl Codec for SpdmPskHintStruct {
    fn encode(&self, bytes: &mut Writer) -> Result<usize, codec::EncodeErr> {
        let mut size = 0usize;
        size += self.data_size.encode(bytes)?;
        for d in self.data.iter().take(self.data_size as usize) {
            size += d.encode(bytes)?;
        }
        Ok(size)
    }

    fn read(r: &mut Reader) -> Option<SpdmPskHintStruct> {
        let data_size = u16::read(r)?;
        if data_size > config::MAX_SPDM_PSK_HINT_SIZE as u16 {
            return None;
        }
        let mut data = [0u8; config::MAX_SPDM_PSK_HINT_SIZE];
        for d in data.iter_mut().take(data_size as usize) {
            *d = u8::read(r)?;
        }
        Some(SpdmPskHintStruct { data_size, data })
    }
}

macro_rules! create_sensitive_datatype {
    (Name: $name:ident, Size: $size:expr) => {
        #[derive(Debug, Clone, Zeroize, ZeroizeOnDrop, Eq, PartialEq)]
        pub struct $name {
            pub data_size: u16,
            pub data: Box<[u8; $size]>,
        }

        impl Default for $name {
            fn default() -> $name {
                $name {
                    data_size: 0,
                    data: Box::new([0u8; $size]),
                }
            }
        }

        impl AsRef<[u8]> for $name {
            fn as_ref(&self) -> &[u8] {
                &self.data[0..(self.data_size as usize)]
            }
        }

        impl From<BytesMutStrubbed> for $name {
            fn from(value: BytesMutStrubbed) -> Self {
                assert!(value.as_ref().len() <= $size);
                let data_size = value.as_ref().len() as u16;
                let mut data = Box::new([0u8; $size]);
                data[0..value.as_ref().len()].copy_from_slice(value.as_ref());
                Self { data_size, data }
            }
        }

        impl From<&[u8]> for $name {
            fn from(value: &[u8]) -> Self {
                assert!(value.len() <= $size);
                let data_size = value.len() as u16;
                let mut data = Box::new([0u8; $size]);
                data[0..value.len()].copy_from_slice(value.as_ref());
                Self { data_size, data }
            }
        }

        impl Codec for $name {
            fn encode(&self, bytes: &mut Writer) -> Result<usize, codec::EncodeErr> {
                let mut size = 0usize;
                size += self.data_size.encode(bytes)?;
                for d in self.data.iter().take(self.data_size as usize) {
                    size += d.encode(bytes)?;
                }
                Ok(size)
            }

            fn read(r: &mut Reader) -> Option<$name> {
                let data_size = u16::read(r)?;
                if data_size > $size as u16 {
                    return None;
                }
                let mut data = Box::new([0u8; $size]);
                for d in data.iter_mut().take(data_size as usize) {
                    *d = u8::read(r)?;
                }
                Some($name { data_size, data })
            }
        }
    };
}

create_sensitive_datatype!(Name: SpdmDigestStruct, Size: SPDM_MAX_HASH_SIZE);
create_sensitive_datatype!(Name: SpdmSharedSecretFinalKeyStruct, Size: SPDM_MAX_SHARED_SECRET_SIZE);
create_sensitive_datatype!(Name: SpdmHandshakeSecretStruct, Size: SPDM_MAX_HASH_SIZE);
create_sensitive_datatype!(
    Name: SpdmDirectionHandshakeSecretStruct,
    Size: SPDM_MAX_HASH_SIZE
);
create_sensitive_datatype!(Name: SpdmFinishedKeyStruct, Size: SPDM_MAX_HASH_SIZE);
create_sensitive_datatype!(Name: SpdmMasterSecretStruct, Size: SPDM_MAX_HASH_SIZE);
create_sensitive_datatype!(
    Name: SpdmDirectionDataSecretStruct,
    Size: SPDM_MAX_HASH_SIZE
);
create_sensitive_datatype!(Name: SpdmAeadKeyStruct, Size: SPDM_MAX_AEAD_KEY_SIZE);
create_sensitive_datatype!(Name: SpdmAeadIvStruct, Size: SPDM_MAX_AEAD_IV_SIZE);
create_sensitive_datatype!(Name: SpdmExportMasterSecretStruct, Size: SPDM_MAX_HASH_SIZE);
create_sensitive_datatype!(Name: SpdmZeroFilledStruct, Size: SPDM_MAX_HASH_SIZE);

create_sensitive_datatype!(Name: SpdmHkdfPseudoRandomKey, Size: SPDM_MAX_HASH_SIZE);
create_sensitive_datatype!(
    Name: SpdmHkdfOutputKeyingMaterial,
    Size: SPDM_MAX_HKDF_OKM_SIZE
);

#[derive(Debug, Clone)]
pub enum SpdmMajorSecret<'a> {
    SpdmDirectionHandshakeSecret(&'a SpdmDirectionHandshakeSecretStruct),
    SpdmDirectionDataSecret(&'a SpdmDirectionDataSecretStruct),
}

#[derive(Debug, Clone)]
pub enum SpdmHkdfInputKeyingMaterial<'a> {
    SpdmZeroFilled(&'a SpdmZeroFilledStruct),
    SpdmSharedSecretFinalKey(&'a SpdmSharedSecretFinalKeyStruct),
    SpdmHandshakeSecret(&'a SpdmHandshakeSecretStruct),
    SpdmDirectionHandshakeSecret(&'a SpdmDirectionHandshakeSecretStruct),
    SpdmFinishedKey(&'a SpdmFinishedKeyStruct),
    SpdmDigest(&'a SpdmDigestStruct),
    SpdmMasterSecret(&'a SpdmMasterSecretStruct),
    SpdmDirectionDataSecret(&'a SpdmDirectionDataSecretStruct),
}

impl AsRef<[u8]> for SpdmHkdfInputKeyingMaterial<'_> {
    fn as_ref(&self) -> &[u8] {
        match self {
            SpdmHkdfInputKeyingMaterial::SpdmZeroFilled(inner) => inner.as_ref(),
            SpdmHkdfInputKeyingMaterial::SpdmSharedSecretFinalKey(inner) => inner.as_ref(),
            SpdmHkdfInputKeyingMaterial::SpdmHandshakeSecret(inner) => inner.as_ref(),
            SpdmHkdfInputKeyingMaterial::SpdmDirectionHandshakeSecret(inner) => inner.as_ref(),
            SpdmHkdfInputKeyingMaterial::SpdmDigest(inner) => inner.as_ref(),
            SpdmHkdfInputKeyingMaterial::SpdmMasterSecret(inner) => inner.as_ref(),
            SpdmHkdfInputKeyingMaterial::SpdmDirectionDataSecret(inner) => inner.as_ref(),
            SpdmHkdfInputKeyingMaterial::SpdmFinishedKey(inner) => inner.as_ref(),
        }
    }
}

impl SpdmHkdfInputKeyingMaterial<'_> {
    pub fn get_data_size(&self) -> u16 {
        match self {
            SpdmHkdfInputKeyingMaterial::SpdmZeroFilled(inner) => inner.data_size,
            SpdmHkdfInputKeyingMaterial::SpdmSharedSecretFinalKey(inner) => inner.data_size,
            SpdmHkdfInputKeyingMaterial::SpdmHandshakeSecret(inner) => inner.data_size,
            SpdmHkdfInputKeyingMaterial::SpdmDirectionHandshakeSecret(inner) => inner.data_size,
            SpdmHkdfInputKeyingMaterial::SpdmDigest(inner) => inner.data_size,
            SpdmHkdfInputKeyingMaterial::SpdmMasterSecret(inner) => inner.data_size,
            SpdmHkdfInputKeyingMaterial::SpdmDirectionDataSecret(inner) => inner.data_size,
            SpdmHkdfInputKeyingMaterial::SpdmFinishedKey(inner) => inner.data_size,
        }
    }
}

impl SpdmHandshakeSecretStruct {
    pub fn from_spdm_hkdf_okm(
        okm: SpdmHkdfOutputKeyingMaterial,
    ) -> Option<SpdmHandshakeSecretStruct> {
        if okm.data_size == 0 || okm.data_size > SPDM_MAX_HASH_SIZE as u16 {
            None
        } else {
            let mut hds = SpdmHandshakeSecretStruct {
                data_size: okm.data_size,
                data: Box::new([0u8; SPDM_MAX_HASH_SIZE]),
            };
            hds.data[..okm.data_size as usize].copy_from_slice(&okm.data[..okm.data_size as usize]);
            Some(hds)
        }
    }
    pub fn from_spdm_hkdf_prk(prk: SpdmHkdfPseudoRandomKey) -> Option<SpdmHandshakeSecretStruct> {
        if prk.data_size == 0 || prk.data_size > SPDM_MAX_HASH_SIZE as u16 {
            None
        } else {
            let mut hds = SpdmHandshakeSecretStruct {
                data_size: prk.data_size,
                data: Box::new([0u8; SPDM_MAX_HASH_SIZE]),
            };
            hds.data[..prk.data_size as usize].copy_from_slice(&prk.data[..prk.data_size as usize]);
            Some(hds)
        }
    }
}

impl SpdmDirectionHandshakeSecretStruct {
    pub fn from_spdm_hkdf_okm(
        okm: SpdmHkdfOutputKeyingMaterial,
    ) -> Option<SpdmDirectionHandshakeSecretStruct> {
        if okm.data_size == 0 || okm.data_size > SPDM_MAX_HASH_SIZE as u16 {
            None
        } else {
            let mut dhds = SpdmDirectionHandshakeSecretStruct {
                data_size: okm.data_size,
                data: Box::new([0u8; SPDM_MAX_HASH_SIZE]),
            };
            dhds.data[..okm.data_size as usize]
                .copy_from_slice(&okm.data[..okm.data_size as usize]);
            Some(dhds)
        }
    }
    pub fn from_spdm_hkdf_prk(
        prk: SpdmHkdfPseudoRandomKey,
    ) -> Option<SpdmDirectionHandshakeSecretStruct> {
        if prk.data_size == 0 || prk.data_size > SPDM_MAX_HASH_SIZE as u16 {
            None
        } else {
            let mut dhds = SpdmDirectionHandshakeSecretStruct {
                data_size: prk.data_size,
                data: Box::new([0u8; SPDM_MAX_HASH_SIZE]),
            };
            dhds.data[..prk.data_size as usize]
                .copy_from_slice(&prk.data[..prk.data_size as usize]);
            Some(dhds)
        }
    }
}

impl SpdmMasterSecretStruct {
    pub fn from_spdm_hkdf_okm(okm: SpdmHkdfOutputKeyingMaterial) -> Option<SpdmMasterSecretStruct> {
        if okm.data_size == 0 || okm.data_size > SPDM_MAX_HASH_SIZE as u16 {
            None
        } else {
            let mut mts = SpdmMasterSecretStruct {
                data_size: okm.data_size,
                data: Box::new([0u8; SPDM_MAX_HASH_SIZE]),
            };
            mts.data[..okm.data_size as usize].copy_from_slice(&okm.data[..okm.data_size as usize]);
            Some(mts)
        }
    }
    pub fn from_spdm_hkdf_prk(prk: SpdmHkdfPseudoRandomKey) -> Option<SpdmMasterSecretStruct> {
        if prk.data_size == 0 || prk.data_size > SPDM_MAX_HASH_SIZE as u16 {
            None
        } else {
            let mut mts = SpdmMasterSecretStruct {
                data_size: prk.data_size,
                data: Box::new([0u8; SPDM_MAX_HASH_SIZE]),
            };
            mts.data[..prk.data_size as usize].copy_from_slice(&prk.data[..prk.data_size as usize]);
            Some(mts)
        }
    }
}

impl SpdmDirectionDataSecretStruct {
    pub fn from_spdm_hkdf_okm(
        okm: SpdmHkdfOutputKeyingMaterial,
    ) -> Option<SpdmDirectionDataSecretStruct> {
        if okm.data_size == 0 || okm.data_size > SPDM_MAX_HASH_SIZE as u16 {
            None
        } else {
            let mut dmts = SpdmDirectionDataSecretStruct {
                data_size: okm.data_size,
                data: Box::new([0u8; SPDM_MAX_HASH_SIZE]),
            };
            dmts.data[..okm.data_size as usize]
                .copy_from_slice(&okm.data[..okm.data_size as usize]);
            Some(dmts)
        }
    }
    pub fn from_spdm_hkdf_prk(
        prk: SpdmHkdfPseudoRandomKey,
    ) -> Option<SpdmDirectionDataSecretStruct> {
        if prk.data_size == 0 || prk.data_size > SPDM_MAX_HASH_SIZE as u16 {
            None
        } else {
            let mut dmts = SpdmDirectionDataSecretStruct {
                data_size: prk.data_size,
                data: Box::new([0u8; SPDM_MAX_HASH_SIZE]),
            };
            dmts.data[..prk.data_size as usize]
                .copy_from_slice(&prk.data[..prk.data_size as usize]);
            Some(dmts)
        }
    }
}

impl SpdmAeadKeyStruct {
    pub fn from_spdm_hkdf_okm(okm: SpdmHkdfOutputKeyingMaterial) -> Option<SpdmAeadKeyStruct> {
        if okm.data_size == 0 || okm.data_size > SPDM_MAX_AEAD_KEY_SIZE as u16 {
            None
        } else {
            let mut adk = SpdmAeadKeyStruct {
                data_size: okm.data_size,
                data: Box::new([0u8; SPDM_MAX_AEAD_KEY_SIZE]),
            };
            adk.data[..okm.data_size as usize].copy_from_slice(&okm.data[..okm.data_size as usize]);
            Some(adk)
        }
    }
    pub fn from_spdm_hkdf_prk(prk: SpdmHkdfPseudoRandomKey) -> Option<SpdmAeadKeyStruct> {
        if prk.data_size == 0 || prk.data_size > SPDM_MAX_AEAD_KEY_SIZE as u16 {
            None
        } else {
            let mut adk = SpdmAeadKeyStruct {
                data_size: prk.data_size,
                data: Box::new([0u8; SPDM_MAX_AEAD_KEY_SIZE]),
            };
            adk.data[..prk.data_size as usize].copy_from_slice(&prk.data[..prk.data_size as usize]);
            Some(adk)
        }
    }
}

impl SpdmAeadIvStruct {
    pub fn from_spdm_hkdf_okm(okm: SpdmHkdfOutputKeyingMaterial) -> Option<SpdmAeadIvStruct> {
        if okm.data_size == 0 || okm.data_size > SPDM_MAX_AEAD_IV_SIZE as u16 {
            None
        } else {
            let mut adv = SpdmAeadIvStruct {
                data_size: okm.data_size,
                data: Box::new([0u8; SPDM_MAX_AEAD_IV_SIZE]),
            };
            adv.data[..okm.data_size as usize].copy_from_slice(&okm.data[..okm.data_size as usize]);
            Some(adv)
        }
    }
    pub fn from_spdm_hkdf_prk(prk: SpdmHkdfPseudoRandomKey) -> Option<SpdmAeadIvStruct> {
        if prk.data_size == 0 || prk.data_size > SPDM_MAX_AEAD_IV_SIZE as u16 {
            None
        } else {
            let mut adv = SpdmAeadIvStruct {
                data_size: prk.data_size,
                data: Box::new([0u8; SPDM_MAX_AEAD_IV_SIZE]),
            };
            adv.data[..prk.data_size as usize].copy_from_slice(&prk.data[..prk.data_size as usize]);
            Some(adv)
        }
    }
}

impl SpdmFinishedKeyStruct {
    pub fn from_spdm_hkdf_okm(okm: SpdmHkdfOutputKeyingMaterial) -> Option<SpdmFinishedKeyStruct> {
        if okm.data_size == 0 || okm.data_size > SPDM_MAX_HASH_SIZE as u16 {
            None
        } else {
            let mut fdk = SpdmFinishedKeyStruct {
                data_size: okm.data_size,
                data: Box::new([0u8; SPDM_MAX_HASH_SIZE]),
            };
            fdk.data[..okm.data_size as usize].copy_from_slice(&okm.data[..okm.data_size as usize]);
            Some(fdk)
        }
    }
    pub fn from_spdm_hkdf_prk(prk: SpdmHkdfPseudoRandomKey) -> Option<SpdmFinishedKeyStruct> {
        if prk.data_size == 0 || prk.data_size > SPDM_MAX_HASH_SIZE as u16 {
            None
        } else {
            let mut fdk = SpdmFinishedKeyStruct {
                data_size: prk.data_size,
                data: Box::new([0u8; SPDM_MAX_HASH_SIZE]),
            };
            fdk.data[..prk.data_size as usize].copy_from_slice(&prk.data[..prk.data_size as usize]);
            Some(fdk)
        }
    }
}

impl SpdmExportMasterSecretStruct {
    pub fn from_spdm_hkdf_okm(
        okm: SpdmHkdfOutputKeyingMaterial,
    ) -> Option<SpdmExportMasterSecretStruct> {
        if okm.data_size == 0 || okm.data_size > SPDM_MAX_HASH_SIZE as u16 {
            None
        } else {
            let mut emk = SpdmExportMasterSecretStruct {
                data_size: okm.data_size,
                data: Box::new([0u8; SPDM_MAX_HASH_SIZE]),
            };
            emk.data[..okm.data_size as usize].copy_from_slice(&okm.data[..okm.data_size as usize]);
            Some(emk)
        }
    }
    pub fn from_spdm_hkdf_prk(
        prk: SpdmHkdfPseudoRandomKey,
    ) -> Option<SpdmExportMasterSecretStruct> {
        if prk.data_size == 0 || prk.data_size > SPDM_MAX_HASH_SIZE as u16 {
            None
        } else {
            let mut emk = SpdmExportMasterSecretStruct {
                data_size: prk.data_size,
                data: Box::new([0u8; SPDM_MAX_HASH_SIZE]),
            };
            emk.data[..prk.data_size as usize].copy_from_slice(&prk.data[..prk.data_size as usize]);
            Some(emk)
        }
    }
}

impl SpdmHkdfPseudoRandomKey {
    pub fn from_input_keying_material(
        ikm: &SpdmHkdfInputKeyingMaterial,
    ) -> Option<SpdmHkdfPseudoRandomKey> {
        if ikm.get_data_size() == 0 || ikm.get_data_size() > SPDM_MAX_HASH_SIZE as u16 {
            None
        } else {
            let mut prk = SpdmHkdfPseudoRandomKey {
                data_size: ikm.get_data_size(),
                data: Box::new([0u8; SPDM_MAX_HASH_SIZE]),
            };
            match ikm {
                SpdmHkdfInputKeyingMaterial::SpdmZeroFilled(inner) => prk.data
                    [..inner.data_size as usize]
                    .copy_from_slice(&inner.data[..inner.data_size as usize]),
                SpdmHkdfInputKeyingMaterial::SpdmSharedSecretFinalKey(inner) => prk.data
                    [..inner.data_size as usize]
                    .copy_from_slice(&inner.data[..inner.data_size as usize]),
                SpdmHkdfInputKeyingMaterial::SpdmHandshakeSecret(inner) => prk.data
                    [..inner.data_size as usize]
                    .copy_from_slice(&inner.data[..inner.data_size as usize]),
                SpdmHkdfInputKeyingMaterial::SpdmDirectionHandshakeSecret(inner) => prk.data
                    [..inner.data_size as usize]
                    .copy_from_slice(&inner.data[..inner.data_size as usize]),
                SpdmHkdfInputKeyingMaterial::SpdmFinishedKey(inner) => prk.data
                    [..inner.data_size as usize]
                    .copy_from_slice(&inner.data[..inner.data_size as usize]),
                SpdmHkdfInputKeyingMaterial::SpdmDigest(inner) => prk.data
                    [..inner.data_size as usize]
                    .copy_from_slice(&inner.data[..inner.data_size as usize]),
                SpdmHkdfInputKeyingMaterial::SpdmMasterSecret(inner) => prk.data
                    [..inner.data_size as usize]
                    .copy_from_slice(&inner.data[..inner.data_size as usize]),
                SpdmHkdfInputKeyingMaterial::SpdmDirectionDataSecret(inner) => prk.data
                    [..inner.data_size as usize]
                    .copy_from_slice(&inner.data[..inner.data_size as usize]),
            }
            Some(prk)
        }
    }
}

/// Algorithm selection for KEY_EXCHANGE context serialization.
#[derive(Clone, PartialEq, Eq)]
pub enum KeyExchangeAlgo {
    /// DHE-based key exchange
    Dhe(SpdmDheAlgo),
    /// KEM-based key exchange
    Kem(SpdmKemAlgo),
}

impl core::fmt::Debug for KeyExchangeAlgo {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            KeyExchangeAlgo::Dhe(algo) => write!(f, "Dhe({:?})", algo),
            KeyExchangeAlgo::Kem(algo) => write!(f, "Kem({:?})", algo),
        }
    }
}

impl Zeroize for KeyExchangeAlgo {
    fn zeroize(&mut self) {
        match self {
            KeyExchangeAlgo::Dhe(algo) => {
                // SpdmDheAlgo is a bitflags u16 — overwrite with empty
                *algo = SpdmDheAlgo::empty();
            }
            KeyExchangeAlgo::Kem(algo) => {
                *algo = SpdmKemAlgo::empty();
            }
        }
    }
}

/// Serializable representation of KEY_EXCHANGE cryptographic context.
/// Stores the ephemeral private key data needed to resume KEY_EXCHANGE after checkpoint.
#[derive(Clone, PartialEq, Eq)]
pub struct KeyExchangeContextData {
    /// Algorithm used for key exchange
    pub algo: KeyExchangeAlgo,
    /// Private key data (raw bytes for DHE, implementation-specific for KEM)
    pub private_key_data: alloc::vec::Vec<u8>,
}

impl core::fmt::Debug for KeyExchangeContextData {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KeyExchangeContextData")
            .field("algo", &self.algo)
            .field(
                "private_key_data",
                &format_args!("[REDACTED, {} bytes]", self.private_key_data.len()),
            )
            .finish()
    }
}

impl Zeroize for KeyExchangeContextData {
    fn zeroize(&mut self) {
        self.algo.zeroize();
        self.private_key_data.zeroize();
    }
}

impl Drop for KeyExchangeContextData {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl Codec for KeyExchangeContextData {
    /// Wire format: [algo_type: u8] [algo_bits: u16] [len: u32] [private_key_data: u8*len]
    fn encode(&self, bytes: &mut Writer) -> Result<usize, codec::EncodeErr> {
        let used = bytes.used();
        match &self.algo {
            KeyExchangeAlgo::Dhe(dhe_algo) => {
                0u8.encode(bytes)?;
                dhe_algo.bits().encode(bytes)?;
            }
            KeyExchangeAlgo::Kem(kem_algo) => {
                1u8.encode(bytes)?;
                kem_algo.bits().encode(bytes)?;
            }
        }
        let len = self.private_key_data.len() as u32;
        len.encode(bytes)?;
        bytes
            .extend_from_slice(&self.private_key_data)
            .ok_or(codec::EncodeErr)?;
        Ok(bytes.used() - used)
    }

    fn read(r: &mut Reader) -> Option<Self> {
        let algo_type = u8::read(r)?;
        let algo_bits = u16::read(r)?;
        let algo = match algo_type {
            0 => KeyExchangeAlgo::Dhe(SpdmDheAlgo::from_bits(
                algo_bits & SpdmDheAlgo::VALID_MASK.bits,
            )?),
            1 => KeyExchangeAlgo::Kem(SpdmKemAlgo::from_bits(
                algo_bits & SpdmKemAlgo::VALID_MASK.bits,
            )?),
            _ => return None,
        };
        let len = u32::read(r)? as usize;
        let max_private_key_size = match algo {
            KeyExchangeAlgo::Dhe(_) => SPDM_MAX_DHE_KEY_SIZE,
            KeyExchangeAlgo::Kem(kem_algo) if kem_algo.is_valid_one_select() => {
                kem_algo.get_decap_key_size() as usize
            }
            KeyExchangeAlgo::Kem(_) => return None,
        };
        if len > max_private_key_size {
            return None;
        }
        if len > r.left() {
            return None;
        }
        let mut private_key_data = alloc::vec::Vec::with_capacity(len);
        for _ in 0..len {
            private_key_data.push(u8::read(r)?);
        }
        Some(KeyExchangeContextData {
            algo,
            private_key_data,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use codec::{Codec, Reader, Writer};

    #[test]
    fn test_spdm_cert_chain_heap_storage() {
        assert!(core::mem::size_of::<SpdmCertChainData>() <= 2 * core::mem::size_of::<usize>());
        assert!(core::mem::size_of::<SpdmCertChainBuffer>() <= 2 * core::mem::size_of::<usize>());

        let mut chain = SpdmCertChainData::default();
        assert_eq!(chain.data_size, 0);
        assert!(chain.data.iter().all(|byte| *byte == 0));
        chain.data_size = 1;
        chain.data[0] = 0x5a;
        let allocation = chain.data.as_ptr();
        let moved = Some(chain);
        let chain = moved.unwrap();
        assert_eq!(chain.data.as_ptr(), allocation);
        let mut cloned = chain.clone();
        assert_ne!(cloned.data.as_ptr(), allocation);
        cloned.data[0] = 0xa5;
        assert_eq!(chain.as_ref(), &[0x5a]);

        let buffer = SpdmCertChainBuffer::default();
        assert_eq!(buffer.data_size, 0);
        assert!(buffer.data.iter().all(|byte| *byte == 0));
        let cloned = buffer.clone();
        assert_ne!(cloned.data.as_ptr(), buffer.data.as_ptr());
        assert_eq!(cloned, buffer);
    }

    #[test]
    fn test_spdm_cert_chain_buffer_codec() {
        for data_size in [0, 3, SpdmCertChainBuffer::default().data.len()] {
            let mut value = SpdmCertChainBuffer {
                data_size: data_size as u32,
                ..Default::default()
            };
            value.data[..data_size].fill(0x5a);
            let mut encoded = alloc::vec![0u8; 4 + data_size];
            assert_eq!(
                value.encode(&mut Writer::init(&mut encoded)),
                Ok(4 + data_size)
            );
            let mut reader = Reader::init(&encoded);
            assert_eq!(SpdmCertChainBuffer::read(&mut reader), Some(value));
            assert_eq!(reader.left(), 0);
            assert!(
                SpdmCertChainBuffer::read(&mut Reader::init(&encoded[..encoded.len() - 1]))
                    .is_none()
            );
        }

        let oversized = (4 + SPDM_MAX_HASH_SIZE + config::MAX_SPDM_CERT_CHAIN_DATA_SIZE + 1) as u32;
        assert!(SpdmCertChainBuffer::read(&mut Reader::init(&oversized.to_le_bytes())).is_none());
    }

    #[test]
    fn test_spdm_cert_chain_data_codec() {
        let mut value = SpdmCertChainData {
            data_size: 3,
            ..Default::default()
        };
        value.data[..3].copy_from_slice(&[1, 2, 3]);

        let mut encoded = [0u8; 7];
        let mut writer = Writer::init(&mut encoded);
        assert_eq!(value.encode(&mut writer), Ok(encoded.len()));

        let mut reader = Reader::init(&encoded);
        assert_eq!(SpdmCertChainData::read(&mut reader), Some(value.clone()));
        assert_eq!(reader.left(), 0);

        let oversized = (config::MAX_SPDM_CERT_CHAIN_DATA_SIZE as u32) + 1;
        value.data_size = oversized;
        let mut encoded = [0u8; 4];
        assert!(value.encode(&mut Writer::init(&mut encoded)).is_err());

        oversized.encode(&mut Writer::init(&mut encoded)).unwrap();
        assert_eq!(SpdmCertChainData::read(&mut Reader::init(&encoded)), None);
    }

    #[test]
    fn test_case0_spdm_measurement_specification() {
        let u8_slice = &mut [0u8; 4];
        let mut writer = Writer::init(u8_slice);
        let value = SpdmMeasurementSpecification::all();
        assert!(value.encode(&mut writer).is_ok());

        let mut reader = Reader::init(u8_slice);
        assert_eq!(4, reader.left());
        assert_eq!(
            SpdmMeasurementSpecification::read(&mut reader).unwrap(),
            SpdmMeasurementSpecification::DMTF
        );
        assert_eq!(3, reader.left());
    }
    #[test]
    fn test_case0_spdm_algo_other_params_selection() {
        let u8_slice = &mut [0u8; 1];
        let mut writer = Writer::init(u8_slice);
        let value = SpdmAlgoOtherParams::OPAQUE_DATA_FMT1 | SpdmAlgoOtherParams::MULTI_KEY_CONN;
        assert!(value.encode(&mut writer).is_ok());

        let mut reader = Reader::init(u8_slice);
        assert_eq!(1, reader.left());

        let other_params_support = SpdmAlgoOtherParams::read(&mut reader).unwrap();
        assert_eq!(
            other_params_support,
            SpdmAlgoOtherParams::OPAQUE_DATA_FMT1 | SpdmAlgoOtherParams::MULTI_KEY_CONN
        );
        assert_eq!(0, reader.left());
    }
    #[test]
    fn test_case0_spdm_measurement_hash_algo() {
        let u8_slice = &mut [0u8; 4];
        let mut writer = Writer::init(u8_slice);
        let value = SpdmMeasurementHashAlgo::RAW_BIT_STREAM;
        assert!(value.encode(&mut writer).is_ok());

        let mut reader = Reader::init(u8_slice);
        assert_eq!(4, reader.left());
        assert_eq!(
            SpdmMeasurementHashAlgo::read(&mut reader).unwrap(),
            SpdmMeasurementHashAlgo::RAW_BIT_STREAM
        );
        assert_eq!(0, reader.left());
    }
    #[test]
    fn test_case0_spdm_base_asym_algo() {
        let u8_slice = &mut [0u8; 4];
        let mut writer = Writer::init(u8_slice);
        let value = SpdmBaseAsymAlgo::TPM_ALG_RSASSA_2048;
        assert!(value.encode(&mut writer).is_ok());
        let mut reader = Reader::init(u8_slice);
        assert_eq!(4, reader.left());
        assert_eq!(
            SpdmBaseAsymAlgo::read(&mut reader).unwrap(),
            SpdmBaseAsymAlgo::TPM_ALG_RSASSA_2048
        );
        assert_eq!(0, reader.left());
    }
    #[test]
    fn test_case0_spdm_base_hash_algo() {
        let u8_slice = &mut [0u8; 4];
        let mut writer = Writer::init(u8_slice);
        let value = SpdmBaseHashAlgo::TPM_ALG_SHA_256;
        assert!(value.encode(&mut writer).is_ok());
        let mut reader = Reader::init(u8_slice);
        assert_eq!(4, reader.left());
        assert_eq!(
            SpdmBaseHashAlgo::read(&mut reader).unwrap(),
            SpdmBaseHashAlgo::TPM_ALG_SHA_256
        );
        assert_eq!(0, reader.left());
    }
    #[test]
    fn test_case0_spdm_dhe_algo() {
        let u8_slice = &mut [0u8; 4];
        let mut writer = Writer::init(u8_slice);
        let value = SpdmDheAlgo::SECP_256_R1;
        assert!(value.encode(&mut writer).is_ok());
        let mut reader = Reader::init(u8_slice);
        assert_eq!(4, reader.left());
        assert_eq!(
            SpdmDheAlgo::read(&mut reader).unwrap(),
            SpdmDheAlgo::SECP_256_R1
        );
        assert_eq!(2, reader.left());
    }

    #[test]
    fn test_case0_spdm_aead_algo() {
        let u8_slice = &mut [0u8; 4];
        let mut writer = Writer::init(u8_slice);
        let value = SpdmAeadAlgo::AES_128_GCM;
        assert!(value.encode(&mut writer).is_ok());
        let mut reader = Reader::init(u8_slice);
        assert_eq!(4, reader.left());
        assert_eq!(
            SpdmAeadAlgo::read(&mut reader).unwrap(),
            SpdmAeadAlgo::AES_128_GCM
        );
        assert_eq!(2, reader.left());
    }
    #[test]
    fn test_case0_spdm_req_asym_algo() {
        let u8_slice = &mut [0u8; 4];
        let mut writer = Writer::init(u8_slice);
        let value = SpdmReqAsymAlgo::TPM_ALG_RSASSA_2048;
        assert!(value.encode(&mut writer).is_ok());
        let mut reader = Reader::init(u8_slice);
        assert_eq!(4, reader.left());
        assert_eq!(
            SpdmReqAsymAlgo::read(&mut reader).unwrap(),
            SpdmReqAsymAlgo::TPM_ALG_RSASSA_2048
        );
        assert_eq!(2, reader.left());
    }
    #[test]
    fn test_case0_spdm_key_schedule_algo() {
        let u8_slice = &mut [0u8; 4];
        let mut writer = Writer::init(u8_slice);
        let value = SpdmKeyScheduleAlgo::SPDM_KEY_SCHEDULE;
        assert!(value.encode(&mut writer).is_ok());
        let mut reader = Reader::init(u8_slice);
        assert_eq!(4, reader.left());
        assert_eq!(
            SpdmKeyScheduleAlgo::read(&mut reader).unwrap(),
            SpdmKeyScheduleAlgo::SPDM_KEY_SCHEDULE
        );
        assert_eq!(2, reader.left());
    }
    #[test]
    fn test_case0_spdm_nonce_struct() {
        let u8_slice = &mut [0u8; SPDM_NONCE_SIZE];
        let mut writer = Writer::init(u8_slice);
        let value = SpdmNonceStruct {
            data: [100u8; SPDM_NONCE_SIZE],
        };
        assert!(value.encode(&mut writer).is_ok());
        let mut reader = Reader::init(u8_slice);
        assert_eq!(SPDM_NONCE_SIZE, reader.left());
        let spdm_nonce_struct = SpdmNonceStruct::read(&mut reader).unwrap();

        for i in 0..SPDM_NONCE_SIZE {
            assert_eq!(spdm_nonce_struct.data[i], 100);
        }
        assert_eq!(0, reader.left());
    }

    #[test]
    fn test_case0_spdm_challenge_context_struct() {
        let u8_slice = &mut [0u8; SPDM_CHALLENGE_CONTEXT_SIZE];
        let mut writer = Writer::init(u8_slice);
        let value = SpdmChallengeContextStruct {
            data: [100u8; SPDM_CHALLENGE_CONTEXT_SIZE],
        };
        assert!(value.encode(&mut writer).is_ok());
        let mut reader = Reader::init(u8_slice);
        assert_eq!(SPDM_CHALLENGE_CONTEXT_SIZE, reader.left());
        let spdm_challenge_context_struct = SpdmChallengeContextStruct::read(&mut reader).unwrap();

        for i in 0..SPDM_CHALLENGE_CONTEXT_SIZE {
            assert_eq!(spdm_challenge_context_struct.data[i], 100);
        }
        assert_eq!(0, reader.left());

        let spdm_challenge_context_struct = SpdmChallengeContextStruct::default();
        for i in 0..SPDM_CHALLENGE_CONTEXT_SIZE {
            assert_eq!(spdm_challenge_context_struct.data[i], 0);
        }
    }

    #[test]
    fn test_case0_spdm_measurement_context_struct() {
        let u8_slice = &mut [0u8; SPDM_MEASUREMENTS_CONTEXT_SIZE];
        let mut writer = Writer::init(u8_slice);
        let value = SpdmMeasurementContextStruct {
            data: [100u8; SPDM_MEASUREMENTS_CONTEXT_SIZE],
        };
        assert!(value.encode(&mut writer).is_ok());
        let mut reader = Reader::init(u8_slice);
        assert_eq!(SPDM_MEASUREMENTS_CONTEXT_SIZE, reader.left());
        let spdm_measurement_context_struct =
            SpdmMeasurementContextStruct::read(&mut reader).unwrap();

        for i in 0..SPDM_MEASUREMENTS_CONTEXT_SIZE {
            assert_eq!(spdm_measurement_context_struct.data[i], 100);
        }
        assert_eq!(0, reader.left());

        let spdm_measurement_context_struct = SpdmMeasurementContextStruct::default();
        for i in 0..SPDM_MEASUREMENTS_CONTEXT_SIZE {
            assert_eq!(spdm_measurement_context_struct.data[i], 0);
        }
    }

    #[test]
    fn test_case0_spdm_random_struct() {
        let u8_slice = &mut [0u8; SPDM_RANDOM_SIZE];
        let mut writer = Writer::init(u8_slice);
        let value = SpdmRandomStruct {
            data: [100u8; SPDM_RANDOM_SIZE],
        };
        assert!(value.encode(&mut writer).is_ok());
        let mut reader = Reader::init(u8_slice);
        assert_eq!(SPDM_RANDOM_SIZE, reader.left());
        let spdm_random_struct = SpdmRandomStruct::read(&mut reader).unwrap();

        for i in 0..SPDM_RANDOM_SIZE {
            assert_eq!(spdm_random_struct.data[i], 100);
        }
        assert_eq!(0, reader.left());
    }
    #[test]
    fn test_case0_spdm_alg_struct() {
        let u8_slice = &mut [0u8; 8];
        let mut writer = Writer::init(u8_slice);
        let value = SpdmAlgStruct {
            alg_type: SpdmAlgType::SpdmAlgTypeDHE,
            alg_supported: SpdmAlg::SpdmAlgoDhe(SpdmDheAlgo::SECP_256_R1),
        };
        assert!(value.encode(&mut writer).is_ok());

        let mut reader = Reader::init(u8_slice);
        assert_eq!(8, reader.left());
        let spdm_alg_struct = SpdmAlgStruct::read(&mut reader).unwrap();
        assert_eq!(4, reader.left());
        assert_eq!(spdm_alg_struct.alg_type, SpdmAlgType::SpdmAlgTypeDHE);
        assert_eq!(
            spdm_alg_struct.alg_supported,
            SpdmAlg::SpdmAlgoDhe(SpdmDheAlgo::SECP_256_R1)
        );
    }

    #[test]
    fn test_case3_spdm_alg_struct() {
        let u8_slice = &mut [0u8; 8];
        let mut writer = Writer::init(u8_slice);
        let value = SpdmAlgStruct {
            alg_type: SpdmAlgType::Unknown(1),
            alg_supported: SpdmAlg::SpdmAlgoUnknown(SpdmUnknownAlgo {}),
        };
        assert!(value.encode(&mut writer).is_ok());

        let mut reader = Reader::init(u8_slice);
        assert_eq!(8, reader.left());
        let spdm_alg_struct = SpdmAlgStruct::read(&mut reader);

        assert!(spdm_alg_struct.is_none());
    }
    #[test]
    fn test_case0_spdm_digest_struct() {
        let bytes_mut = BytesMutStrubbed::new();
        let u8_slice = &mut [0u8; 68];
        let mut _writer = Writer::init(u8_slice);
        let _value = SpdmDigestStruct {
            data_size: 64,
            data: Box::new([100u8; SPDM_MAX_HASH_SIZE]),
        };

        // TODO: assert should use should_panic
        let spdm_digest_struct = SpdmDigestStruct::from(bytes_mut);
        assert_eq!(spdm_digest_struct.data_size, 0);
    }
    #[test]
    fn test_case1_spdm_measurement_specification() {
        let value = SpdmMeasurementSpecification::DMTF;
        let mut spdm_measurement_specification = SpdmMeasurementSpecification::empty();
        spdm_measurement_specification.prioritize(value);
    }
    #[test]
    fn test_case1_spdm_signature_struct() {
        let bytes_mut = BytesMut::new();
        let spdm_signature_struct = SpdmSignatureStruct::from(bytes_mut);
        assert_eq!(spdm_signature_struct.data_size, 0);
        for i in 0..SPDM_MAX_ASYM_SIG_SIZE {
            assert_eq!(spdm_signature_struct.data[i], 0);
        }
    }

    #[test]
    #[should_panic(expected = "invalid MeasurementHashAlgo")]
    fn test_case1_spdm_measurement_hash_algo() {
        let mut value = SpdmMeasurementHashAlgo::TPM_ALG_SHA_256;
        assert_eq!(value.get_size(), SHA256_DIGEST_SIZE as u16);

        value = SpdmMeasurementHashAlgo::TPM_ALG_SHA_384;
        assert_eq!(value.get_size(), SHA384_DIGEST_SIZE as u16);

        value = SpdmMeasurementHashAlgo::TPM_ALG_SHA_512;
        assert_eq!(value.get_size(), SHA512_DIGEST_SIZE as u16);

        value = SpdmMeasurementHashAlgo::RAW_BIT_STREAM;
        assert_eq!(value.get_size(), 0u16);

        value = SpdmMeasurementHashAlgo::empty();
        value.get_size();
    }
    #[test]
    #[should_panic(expected = "invalid AsymAlgo")]
    fn test_case1_spdm_base_asym_algo() {
        let mut value = SpdmBaseAsymAlgo::TPM_ALG_RSASSA_2048;
        assert_eq!(value.get_sig_size(), RSASSA_2048_SIG_SIZE as u16);

        value = SpdmBaseAsymAlgo::TPM_ALG_RSAPSS_2048;
        assert_eq!(value.get_sig_size(), RSAPSS_2048_SIG_SIZE as u16);

        value = SpdmBaseAsymAlgo::TPM_ALG_RSASSA_3072;
        assert_eq!(value.get_sig_size(), RSASSA_3072_SIG_SIZE as u16);

        value = SpdmBaseAsymAlgo::TPM_ALG_RSAPSS_3072;
        assert_eq!(value.get_sig_size(), RSAPSS_3072_SIG_SIZE as u16);

        value = SpdmBaseAsymAlgo::TPM_ALG_RSASSA_4096;
        assert_eq!(value.get_sig_size(), RSASSA_4096_SIG_SIZE as u16);

        value = SpdmBaseAsymAlgo::TPM_ALG_RSAPSS_4096;
        assert_eq!(value.get_sig_size(), RSAPSS_4096_SIG_SIZE as u16);

        value = SpdmBaseAsymAlgo::TPM_ALG_ECDSA_ECC_NIST_P256;
        assert_eq!(value.get_sig_size(), ECDSA_ECC_NIST_P256_SIG_SIZE as u16);

        value = SpdmBaseAsymAlgo::TPM_ALG_ECDSA_ECC_NIST_P384;
        assert_eq!(value.get_sig_size(), ECDSA_ECC_NIST_P384_SIG_SIZE as u16);

        value = SpdmBaseAsymAlgo::empty();
        value.get_sig_size();
    }
    #[test]
    #[should_panic(expected = "invalid DheAlgo")]
    fn test_case1_spdm_dhe_algo() {
        let mut value = SpdmDheAlgo::SECP_256_R1;
        assert_eq!(value.get_key_size(), SECP_256_R1_KEY_SIZE as u16);

        value = SpdmDheAlgo::SECP_384_R1;
        assert_eq!(value.get_key_size(), SECP_384_R1_KEY_SIZE as u16);

        value = SpdmDheAlgo::empty();
        value.get_key_size();
    }
    #[test]
    #[should_panic(expected = "invalid AeadAlgo")]
    fn test_case1_spdm_aead_algo() {
        let mut value = SpdmAeadAlgo::AES_128_GCM;
        assert_eq!(value.get_key_size(), AEAD_AES_128_GCM_KEY_SIZE as u16);

        value = SpdmAeadAlgo::AES_256_GCM;
        assert_eq!(value.get_key_size(), AEAD_AES_256_GCM_KEY_SIZE as u16);

        value = SpdmAeadAlgo::CHACHA20_POLY1305;
        assert_eq!(value.get_key_size(), AEAD_CHACHA20_POLY1305_KEY_SIZE as u16);

        value = SpdmAeadAlgo::empty();
        value.get_key_size();
    }
    #[test]
    #[should_panic(expected = "invalid AeadAlgo")]
    fn test_case2_spdm_aead_algo() {
        let mut value = SpdmAeadAlgo::AES_128_GCM;
        assert_eq!(value.get_key_size(), AEAD_AES_128_GCM_KEY_SIZE as u16);

        value = SpdmAeadAlgo::AES_256_GCM;
        assert_eq!(value.get_key_size(), AEAD_AES_256_GCM_KEY_SIZE as u16);

        value = SpdmAeadAlgo::CHACHA20_POLY1305;
        assert_eq!(value.get_key_size(), AEAD_CHACHA20_POLY1305_KEY_SIZE as u16);

        value = SpdmAeadAlgo::empty();
        value.get_key_size();
    }
    #[test]
    #[should_panic(expected = "invalid AeadAlgo")]
    fn test_case3_spdm_aead_algo() {
        let mut value = SpdmAeadAlgo::AES_128_GCM;
        assert_eq!(value.get_iv_size(), AEAD_AES_128_GCM_IV_SIZE as u16);

        value = SpdmAeadAlgo::AES_256_GCM;
        assert_eq!(value.get_iv_size(), AEAD_AES_256_GCM_IV_SIZE as u16);

        value = SpdmAeadAlgo::CHACHA20_POLY1305;
        assert_eq!(value.get_iv_size(), AEAD_CHACHA20_POLY1305_IV_SIZE as u16);

        value = SpdmAeadAlgo::empty();
        value.get_iv_size();
    }
    #[test]
    #[should_panic(expected = "invalid AeadAlgo")]
    fn test_case4_spdm_aead_algo() {
        let mut value = SpdmAeadAlgo::AES_128_GCM;
        assert_eq!(value.get_tag_size(), AEAD_AES_128_GCM_TAG_SIZE as u16);

        value = SpdmAeadAlgo::AES_256_GCM;
        assert_eq!(value.get_tag_size(), AEAD_AES_256_GCM_TAG_SIZE as u16);

        value = SpdmAeadAlgo::CHACHA20_POLY1305;
        assert_eq!(value.get_tag_size(), AEAD_CHACHA20_POLY1305_TAG_SIZE as u16);

        value = SpdmAeadAlgo::empty();
        value.get_tag_size();
    }
    #[test]
    #[should_panic(expected = "invalid ReqAsymAlgo")]
    fn test_case1_spdm_req_asym_algo() {
        let mut value = SpdmReqAsymAlgo::TPM_ALG_RSASSA_2048;
        assert_eq!(value.get_sig_size(), RSASSA_2048_SIG_SIZE as u16);

        value = SpdmReqAsymAlgo::TPM_ALG_RSAPSS_2048;
        assert_eq!(value.get_sig_size(), RSAPSS_2048_SIG_SIZE as u16);

        value = SpdmReqAsymAlgo::TPM_ALG_RSASSA_3072;
        assert_eq!(value.get_sig_size(), RSASSA_3072_SIG_SIZE as u16);

        value = SpdmReqAsymAlgo::TPM_ALG_RSAPSS_3072;
        assert_eq!(value.get_sig_size(), RSAPSS_3072_SIG_SIZE as u16);

        value = SpdmReqAsymAlgo::TPM_ALG_RSASSA_4096;
        assert_eq!(value.get_sig_size(), RSASSA_4096_SIG_SIZE as u16);

        value = SpdmReqAsymAlgo::TPM_ALG_RSAPSS_4096;
        assert_eq!(value.get_sig_size(), RSAPSS_4096_SIG_SIZE as u16);

        value = SpdmReqAsymAlgo::TPM_ALG_ECDSA_ECC_NIST_P256;
        assert_eq!(value.get_sig_size(), ECDSA_ECC_NIST_P256_SIG_SIZE as u16);

        value = SpdmReqAsymAlgo::TPM_ALG_ECDSA_ECC_NIST_P384;
        assert_eq!(value.get_sig_size(), ECDSA_ECC_NIST_P384_SIG_SIZE as u16);

        value = SpdmReqAsymAlgo::empty();
        value.get_sig_size();
    }
    #[test]
    fn test_case0_spdm_pqc_req_asym_algo_prioritize() {
        // The strongest ML-DSA level that both sides support is selected.
        let mut value = SpdmPqcReqAsymAlgo::VALID_MASK;
        value.prioritize(SpdmPqcReqAsymAlgo::VALID_MASK);
        assert_eq!(value, SpdmPqcReqAsymAlgo::ALG_MLDSA_87);

        value = SpdmPqcReqAsymAlgo::VALID_MASK;
        value.prioritize(SpdmPqcReqAsymAlgo::ALG_MLDSA_44 | SpdmPqcReqAsymAlgo::ALG_MLDSA_65);
        assert_eq!(value, SpdmPqcReqAsymAlgo::ALG_MLDSA_65);

        value = SpdmPqcReqAsymAlgo::VALID_MASK;
        value.prioritize(SpdmPqcReqAsymAlgo::ALG_MLDSA_44);
        assert_eq!(value, SpdmPqcReqAsymAlgo::ALG_MLDSA_44);

        value = SpdmPqcReqAsymAlgo::ALG_MLDSA_87;
        value.prioritize(SpdmPqcReqAsymAlgo::ALG_MLDSA_65);
        assert_eq!(value, SpdmPqcReqAsymAlgo::empty());
    }
    #[test]
    fn test_case0_spdm_unknown_algo() {
        let u8_slice = &mut [0u8; 8];
        let mut writer = Writer::init(u8_slice);
        let value = SpdmUnknownAlgo {};
        assert!(value.encode(&mut writer).is_ok());
        let mut reader = Reader::init(u8_slice);
        SpdmUnknownAlgo::read(&mut reader);
    }

    #[test]
    fn test_key_exchange_context_data_rejects_oversized_len() {
        // algo_type=0 (DHE), algo_bits=SECP_256_R1, len=u32::MAX
        let mut buf = [0u8; 7];
        buf[0] = 0; // algo_type = DHE
        let algo_bits = SpdmDheAlgo::SECP_256_R1.bits().to_le_bytes();
        buf[1] = algo_bits[0];
        buf[2] = algo_bits[1];
        buf[3..7].copy_from_slice(&u32::MAX.to_le_bytes());

        let mut reader = Reader::init(&buf);
        assert!(
            KeyExchangeContextData::read(&mut reader).is_none(),
            "decode must reject an oversized private-key length"
        );
    }

    #[test]
    fn test_key_exchange_context_data_rejects_truncated_payload() {
        let claimed_len = core::cmp::max(1u32, SPDM_MAX_REQ_KEY_EXCHANGE_SIZE as u32);
        let mut buf = [0u8; 7];
        buf[0] = 0; // algo_type = DHE
        let algo_bits = SpdmDheAlgo::SECP_256_R1.bits().to_le_bytes();
        buf[1] = algo_bits[0];
        buf[2] = algo_bits[1];
        buf[3..7].copy_from_slice(&claimed_len.to_le_bytes());

        let mut reader = Reader::init(&buf);
        assert!(
            KeyExchangeContextData::read(&mut reader).is_none(),
            "decode must reject a length larger than the remaining buffer"
        );
    }

    #[test]
    fn test_key_exchange_context_data_rejects_invalid_algo_type() {
        let mut buf = [0u8; 7];
        buf[0] = 99; // invalid algo_type
        buf[1] = 0x08;
        buf[2] = 0x00;
        buf[3..7].copy_from_slice(&0u32.to_le_bytes());

        let mut reader = Reader::init(&buf);
        assert!(
            KeyExchangeContextData::read(&mut reader).is_none(),
            "decode must reject unknown algo_type"
        );
    }

    #[test]
    fn test_key_exchange_context_data_roundtrip_dhe() {
        let original = KeyExchangeContextData {
            algo: KeyExchangeAlgo::Dhe(SpdmDheAlgo::SECP_384_R1),
            private_key_data: alloc::vec![0xAAu8; 48],
        };

        let mut buf = [0u8; 256];
        let mut writer = Writer::init(&mut buf);
        let used = original.encode(&mut writer).expect("encode");
        let mut reader = Reader::init(&buf[..used]);
        let decoded = KeyExchangeContextData::read(&mut reader).expect("decode");
        assert_eq!(decoded.algo, original.algo);
        assert_eq!(decoded.private_key_data, original.private_key_data);
    }

    #[test]
    fn test_key_exchange_context_data_roundtrip_kem() {
        let original = KeyExchangeContextData {
            algo: KeyExchangeAlgo::Kem(SpdmKemAlgo::ALG_MLKEM_768),
            private_key_data: alloc::vec![0xBBu8; 64],
        };

        let mut buf = [0u8; 256];
        let mut writer = Writer::init(&mut buf);
        let used = original.encode(&mut writer).expect("encode");
        let mut reader = Reader::init(&buf[..used]);
        let decoded = KeyExchangeContextData::read(&mut reader).expect("decode");
        assert_eq!(decoded.algo, original.algo);
        assert_eq!(decoded.private_key_data, original.private_key_data);
    }
}
