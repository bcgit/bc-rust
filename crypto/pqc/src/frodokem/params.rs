//! This module's view of the eight FrodoKEM parameter sets.
//!
//! The values, the algorithm metadata, the sizes and the buffer types live on [`FrodoKEMParams`]
//! in the crate-private `frodokem_common`, shared with the low-memory module.

pub use crate::frodokem_common::params::{
    CiphertextLen, EncapsRandomnessLen, FrodoKEM976AESParams, FrodoKEM976SHAKEParams,
    FrodoKEM1344AESParams, FrodoKEM1344SHAKEParams, FrodoKEMParams, KeyGenRandomnessLen,
    PrivateKeyLen, PublicKeyLen, SharedSecretLen, eFrodoKEM976AESParams, eFrodoKEM976SHAKEParams,
    eFrodoKEM1344AESParams, eFrodoKEM1344SHAKEParams,
};
