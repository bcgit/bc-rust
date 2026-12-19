//! The 18 Composite ML-DSA algorithms of RFC 10073 Section 6, and [`CompositeMLDSA`], the trait
//! they share.

use crate::mldsa_composite::engine::{
    CompositeEngine, MLDSAComponent, PreHashFunction, TradComponent,
};
use crate::mldsa_composite::mldsa_component::{
    MLDSA44Component, MLDSA65Component, MLDSA87Component,
};
use crate::mldsa_composite::prehash::SHAKE256_64;
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::signature_key::SignatureAlgorithm;
use bouncycastle_core::traits::{Algorithm, AlgorithmOID};
use bouncycastle_digest::sha2::{SHA256, SHA384, SHA512};
use bouncycastle_ec::ecdsa::ECDSA;
use bouncycastle_ec::ed448::Ed448;
use bouncycastle_ec::ed25519::Ed25519;
use bouncycastle_ec::{Bp256r1, Bp384r1, P256, P384, P521};
use bouncycastle_modexp::rsa::{RSA2048, RSA3072, RSA4096, RSASSA_PKCS1_v1_5, RSASSA_PSS};
use bouncycastle_pqc::mldsa::MLDSA_SEED_LEN;

/// A Composite ML-DSA algorithm: one of the 18 pairings RFC 10073 Section 6 fixes of an ML-DSA
/// parameter set, a traditional signature algorithm and a pre-hash function PH, each a marker
/// type in this module ([`MLDSA65_ECDSA_P256_SHA512`] and so on). Sealed: those markers are the
/// only implementations.
///
/// The keys of an algorithm are [`CompositeMLDSAPublicKey<A>`](super::CompositeMLDSAPublicKey)
/// and [`CompositeMLDSAPrivateKey<A>`](super::CompositeMLDSAPrivateKey), whose encodings are
/// [`PK_LEN`](Self::PK_LEN) and [`SK_LEN`](Self::SK_LEN) bytes. A signature is at most
/// [`SIG_MAX_LEN`](Self::SIG_MAX_LEN) bytes, and is exactly that long except where the
/// traditional component is ECDSA, whose DER `Ecdsa-Sig-Value` varies. A signature's context is
/// the application context `ctx` of Sections 3.2 and 3.3, at most 255 bytes, empty where the
/// application has none.
///
/// [`MAX_SECURITY_STRENGTH`](bouncycastle_core::traits::Algorithm::MAX_SECURITY_STRENGTH) is
/// the ML-DSA parameter set's, the level Section 10.1 pairs the algorithms by: the algorithm's
/// ceiling, not a key's strength. The traditional component's can be lower (RSA-2048's is 112
/// bits, beside ML-DSA-44's 128), and nothing here reports the strength of a keyed instance.
pub trait CompositeMLDSA:
    AlgorithmOID + CompositeEngine + for<'c> SignatureAlgorithm<Context<'c> = &'c [u8]>
{
    /// The traditional algorithm, Section 6's "Traditional algorithm", as its own crate names
    /// it: `RSASSA_PSS<RSA2048, SHA256>`, `RSASSA_PKCS1_v1_5<RSA3072, SHA256>`,
    /// `ECDSA<P256, SHA256>`, `Ed25519` or `Ed448`.
    type Traditional: TradComponent;

    /// The signature label of Section 2.2, which binds a signature to the algorithm, as bytes:
    /// Section 6 lists the labels as ASCII strings, and "implementers MUST convert them to byte
    /// strings according to their ASCII values".
    const LABEL: &'static [u8];

    /// The length of PH's output in bytes, the length of the digest `sign_ph` and `verify_ph`
    /// take: 32 for SHA-256, 64 for SHA-512 and for SHAKE256/64.
    const PH_LEN: usize = <Self::PH as PreHashFunction>::PH_LEN;

    /// The length of the ML-DSA public key, where a composite public key's encoding splits.
    const MLDSA_PK_LEN: usize = <Self::MLDSA as MLDSAComponent>::PK_LEN;

    /// The length of the ML-DSA signature, where a composite signature splits (Section 4.3).
    const MLDSA_SIG_LEN: usize = <Self::MLDSA as MLDSAComponent>::SIG_LEN;

    /// The length of a public key's encoding: the ML-DSA public key, then the traditional one,
    /// each in its own crate's encoding.
    const PK_LEN: usize = Self::MLDSA_PK_LEN + <Self::Traditional as TradComponent>::PK_LEN;

    /// The length of a private key's encoding: the 32-byte ML-DSA seed, then the traditional
    /// private key in its own crate's encoding.
    const SK_LEN: usize = MLDSA_SEED_LEN + <Self::Traditional as TradComponent>::SK_LEN;

    /// The longest signature (Section 4.3), the length of a buffer that takes any signature of
    /// the algorithm: exactly the length of every signature, except where the traditional
    /// component is ECDSA, whose DER `Ecdsa-Sig-Value` varies.
    const SIG_MAX_LEN: usize =
        Self::MLDSA_SIG_LEN + <Self::Traditional as TradComponent>::SIG_MAX_LEN;
}

/// An algorithm whose public keys are `PK_LEN` bytes, [`CompositeMLDSA::PK_LEN`] as a const
/// parameter, so that [`CompositeMLDSAPublicKey<A>`](super::CompositeMLDSAPublicKey) is a
/// `PublicKey<PK_LEN>` at its algorithm's length and no other. One impl per algorithm.
pub trait CompositePublicKeyLen<const PK_LEN: usize>: CompositeMLDSA {}

/// An algorithm whose private keys are `SK_LEN` bytes, [`CompositeMLDSA::SK_LEN`] as a const
/// parameter, so that [`CompositeMLDSAPrivateKey<A>`](super::CompositeMLDSAPrivateKey) is a
/// `PrivateKey<SK_LEN>` at its algorithm's length and no other. One impl per algorithm.
pub trait CompositePrivateKeyLen<const SK_LEN: usize>: CompositeMLDSA {}

/// An algorithm whose signatures are at most `MAX_SIG_LEN` bytes, [`CompositeMLDSA::SIG_MAX_LEN`]
/// as a const parameter, so that the private key is a
/// [`VariableLengthSigningKey`](bouncycastle_core::signature_key::VariableLengthSigningKey) and
/// the public key a [`VerifyingKey`](bouncycastle_core::signature_key::VerifyingKey) at that
/// length and no other. One impl per algorithm.
pub trait CompositeMaxSignatureLen<const MAX_SIG_LEN: usize>: CompositeMLDSA {}

/// An algorithm whose signatures are all `SIG_LEN` bytes, [`CompositeMLDSA::SIG_MAX_LEN`]: the 11
/// whose traditional component is RSA or EdDSA, whose private keys are also a
/// [`SigningKey`](bouncycastle_core::signature_key::SigningKey) of that length. An ECDSA
/// component's DER signature varies in length, so the other 7 have no impl.
pub trait CompositeSignatureLen<const SIG_LEN: usize>: CompositeMaxSignatureLen<SIG_LEN> {}

/// The DER of `1.3.6.1.5.5.7.6.<arc>`, the PKIX algorithms arc under which RFC 10073 Section 8.2
/// registered the 18 OIDs, `arc` 37 to 54: X.690 Section 8.19 packs the first two arcs into one
/// octet, `40 * 1 + 3`, and each later arc below 128 is one octet.
const fn composite_oid_der(arc: u8) -> [u8; 10] {
    assert!(arc < 0x80);
    [0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, arc]
}
/// `id-MLDSA44-RSA2048-PSS-SHA256` (RFC 10073 Section 6, OID `1.3.6.1.5.5.7.6.37`): ML-DSA-44 with
/// RSASSA-PSS with RSA-2048, SHA-256, MGF1-SHA-256 and a 32-byte salt (Table 2), pre-hashed with
/// SHA-256.
#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MLDSA44_RSA2048_PSS_SHA256;

impl Algorithm for MLDSA44_RSA2048_PSS_SHA256 {
    const ALG_NAME: &'static str = "MLDSA44-RSA2048-PSS-SHA256";
    const MAX_SECURITY_STRENGTH: SecurityStrength = <MLDSA44Component as MLDSAComponent>::STRENGTH;
}

impl SignatureAlgorithm for MLDSA44_RSA2048_PSS_SHA256 {
    type Context<'c> = &'c [u8];
}

impl AlgorithmOID for MLDSA44_RSA2048_PSS_SHA256 {
    const OID: &'static [u32] = &[1, 3, 6, 1, 5, 5, 7, 6, 37];
    const OID_DER: &'static [u8] = &composite_oid_der(37);
}

impl CompositeEngine for MLDSA44_RSA2048_PSS_SHA256 {
    type MLDSA = MLDSA44Component;
    type PH = SHA256;
}

impl CompositeMLDSA for MLDSA44_RSA2048_PSS_SHA256 {
    type Traditional = RSASSA_PSS<RSA2048, SHA256>;
    const LABEL: &'static [u8] = b"COMPSIG-MLDSA44-RSA2048-PSS-SHA256";
}

impl CompositePublicKeyLen<{ <MLDSA44_RSA2048_PSS_SHA256 as CompositeMLDSA>::PK_LEN }>
    for MLDSA44_RSA2048_PSS_SHA256
{
}
impl CompositePrivateKeyLen<{ <MLDSA44_RSA2048_PSS_SHA256 as CompositeMLDSA>::SK_LEN }>
    for MLDSA44_RSA2048_PSS_SHA256
{
}
impl CompositeMaxSignatureLen<{ <MLDSA44_RSA2048_PSS_SHA256 as CompositeMLDSA>::SIG_MAX_LEN }>
    for MLDSA44_RSA2048_PSS_SHA256
{
}
impl CompositeSignatureLen<{ <MLDSA44_RSA2048_PSS_SHA256 as CompositeMLDSA>::SIG_MAX_LEN }>
    for MLDSA44_RSA2048_PSS_SHA256
{
}

/// `id-MLDSA44-RSA2048-PKCS15-SHA256` (RFC 10073 Section 6, OID `1.3.6.1.5.5.7.6.38`): ML-DSA-44
/// with RSASSA-PKCS1-v1_5 with RSA-2048 and SHA-256 (`sha256WithRSAEncryption`), pre-hashed with
/// SHA-256.
#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MLDSA44_RSA2048_PKCS15_SHA256;

impl Algorithm for MLDSA44_RSA2048_PKCS15_SHA256 {
    const ALG_NAME: &'static str = "MLDSA44-RSA2048-PKCS15-SHA256";
    const MAX_SECURITY_STRENGTH: SecurityStrength = <MLDSA44Component as MLDSAComponent>::STRENGTH;
}

impl SignatureAlgorithm for MLDSA44_RSA2048_PKCS15_SHA256 {
    type Context<'c> = &'c [u8];
}

impl AlgorithmOID for MLDSA44_RSA2048_PKCS15_SHA256 {
    const OID: &'static [u32] = &[1, 3, 6, 1, 5, 5, 7, 6, 38];
    const OID_DER: &'static [u8] = &composite_oid_der(38);
}

impl CompositeEngine for MLDSA44_RSA2048_PKCS15_SHA256 {
    type MLDSA = MLDSA44Component;
    type PH = SHA256;
}

impl CompositeMLDSA for MLDSA44_RSA2048_PKCS15_SHA256 {
    type Traditional = RSASSA_PKCS1_v1_5<RSA2048, SHA256>;
    const LABEL: &'static [u8] = b"COMPSIG-MLDSA44-RSA2048-PKCS15-SHA256";
}

impl CompositePublicKeyLen<{ <MLDSA44_RSA2048_PKCS15_SHA256 as CompositeMLDSA>::PK_LEN }>
    for MLDSA44_RSA2048_PKCS15_SHA256
{
}
impl CompositePrivateKeyLen<{ <MLDSA44_RSA2048_PKCS15_SHA256 as CompositeMLDSA>::SK_LEN }>
    for MLDSA44_RSA2048_PKCS15_SHA256
{
}
impl CompositeMaxSignatureLen<{ <MLDSA44_RSA2048_PKCS15_SHA256 as CompositeMLDSA>::SIG_MAX_LEN }>
    for MLDSA44_RSA2048_PKCS15_SHA256
{
}
impl CompositeSignatureLen<{ <MLDSA44_RSA2048_PKCS15_SHA256 as CompositeMLDSA>::SIG_MAX_LEN }>
    for MLDSA44_RSA2048_PKCS15_SHA256
{
}

/// `id-MLDSA44-Ed25519-SHA512` (RFC 10073 Section 6, OID `1.3.6.1.5.5.7.6.39`): ML-DSA-44 with
/// Ed25519, pre-hashed with SHA-512.
#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MLDSA44_Ed25519_SHA512;

impl Algorithm for MLDSA44_Ed25519_SHA512 {
    const ALG_NAME: &'static str = "MLDSA44-Ed25519-SHA512";
    const MAX_SECURITY_STRENGTH: SecurityStrength = <MLDSA44Component as MLDSAComponent>::STRENGTH;
}

impl SignatureAlgorithm for MLDSA44_Ed25519_SHA512 {
    type Context<'c> = &'c [u8];
}

impl AlgorithmOID for MLDSA44_Ed25519_SHA512 {
    const OID: &'static [u32] = &[1, 3, 6, 1, 5, 5, 7, 6, 39];
    const OID_DER: &'static [u8] = &composite_oid_der(39);
}

impl CompositeEngine for MLDSA44_Ed25519_SHA512 {
    type MLDSA = MLDSA44Component;
    type PH = SHA512;
}

impl CompositeMLDSA for MLDSA44_Ed25519_SHA512 {
    type Traditional = Ed25519;
    const LABEL: &'static [u8] = b"COMPSIG-MLDSA44-Ed25519-SHA512";
}

impl CompositePublicKeyLen<{ <MLDSA44_Ed25519_SHA512 as CompositeMLDSA>::PK_LEN }>
    for MLDSA44_Ed25519_SHA512
{
}
impl CompositePrivateKeyLen<{ <MLDSA44_Ed25519_SHA512 as CompositeMLDSA>::SK_LEN }>
    for MLDSA44_Ed25519_SHA512
{
}
impl CompositeMaxSignatureLen<{ <MLDSA44_Ed25519_SHA512 as CompositeMLDSA>::SIG_MAX_LEN }>
    for MLDSA44_Ed25519_SHA512
{
}
impl CompositeSignatureLen<{ <MLDSA44_Ed25519_SHA512 as CompositeMLDSA>::SIG_MAX_LEN }>
    for MLDSA44_Ed25519_SHA512
{
}

/// `id-MLDSA44-ECDSA-P256-SHA256` (RFC 10073 Section 6, OID `1.3.6.1.5.5.7.6.40`): ML-DSA-44 with
/// ECDSA over secp256r1 with SHA-256 (`ecdsa-with-SHA256`), pre-hashed with SHA-256.
#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MLDSA44_ECDSA_P256_SHA256;

impl Algorithm for MLDSA44_ECDSA_P256_SHA256 {
    const ALG_NAME: &'static str = "MLDSA44-ECDSA-P256-SHA256";
    const MAX_SECURITY_STRENGTH: SecurityStrength = <MLDSA44Component as MLDSAComponent>::STRENGTH;
}

impl SignatureAlgorithm for MLDSA44_ECDSA_P256_SHA256 {
    type Context<'c> = &'c [u8];
}

impl AlgorithmOID for MLDSA44_ECDSA_P256_SHA256 {
    const OID: &'static [u32] = &[1, 3, 6, 1, 5, 5, 7, 6, 40];
    const OID_DER: &'static [u8] = &composite_oid_der(40);
}

impl CompositeEngine for MLDSA44_ECDSA_P256_SHA256 {
    type MLDSA = MLDSA44Component;
    type PH = SHA256;
}

impl CompositeMLDSA for MLDSA44_ECDSA_P256_SHA256 {
    type Traditional = ECDSA<P256, SHA256>;
    const LABEL: &'static [u8] = b"COMPSIG-MLDSA44-ECDSA-P256-SHA256";
}

impl CompositePublicKeyLen<{ <MLDSA44_ECDSA_P256_SHA256 as CompositeMLDSA>::PK_LEN }>
    for MLDSA44_ECDSA_P256_SHA256
{
}
impl CompositePrivateKeyLen<{ <MLDSA44_ECDSA_P256_SHA256 as CompositeMLDSA>::SK_LEN }>
    for MLDSA44_ECDSA_P256_SHA256
{
}
impl CompositeMaxSignatureLen<{ <MLDSA44_ECDSA_P256_SHA256 as CompositeMLDSA>::SIG_MAX_LEN }>
    for MLDSA44_ECDSA_P256_SHA256
{
}

/// `id-MLDSA65-RSA3072-PSS-SHA512` (RFC 10073 Section 6, OID `1.3.6.1.5.5.7.6.41`): ML-DSA-65 with
/// RSASSA-PSS with RSA-3072, SHA-256, MGF1-SHA-256 and a 32-byte salt (Table 2), pre-hashed with
/// SHA-512.
#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MLDSA65_RSA3072_PSS_SHA512;

impl Algorithm for MLDSA65_RSA3072_PSS_SHA512 {
    const ALG_NAME: &'static str = "MLDSA65-RSA3072-PSS-SHA512";
    const MAX_SECURITY_STRENGTH: SecurityStrength = <MLDSA65Component as MLDSAComponent>::STRENGTH;
}

impl SignatureAlgorithm for MLDSA65_RSA3072_PSS_SHA512 {
    type Context<'c> = &'c [u8];
}

impl AlgorithmOID for MLDSA65_RSA3072_PSS_SHA512 {
    const OID: &'static [u32] = &[1, 3, 6, 1, 5, 5, 7, 6, 41];
    const OID_DER: &'static [u8] = &composite_oid_der(41);
}

impl CompositeEngine for MLDSA65_RSA3072_PSS_SHA512 {
    type MLDSA = MLDSA65Component;
    type PH = SHA512;
}

impl CompositeMLDSA for MLDSA65_RSA3072_PSS_SHA512 {
    type Traditional = RSASSA_PSS<RSA3072, SHA256>;
    const LABEL: &'static [u8] = b"COMPSIG-MLDSA65-RSA3072-PSS-SHA512";
}

impl CompositePublicKeyLen<{ <MLDSA65_RSA3072_PSS_SHA512 as CompositeMLDSA>::PK_LEN }>
    for MLDSA65_RSA3072_PSS_SHA512
{
}
impl CompositePrivateKeyLen<{ <MLDSA65_RSA3072_PSS_SHA512 as CompositeMLDSA>::SK_LEN }>
    for MLDSA65_RSA3072_PSS_SHA512
{
}
impl CompositeMaxSignatureLen<{ <MLDSA65_RSA3072_PSS_SHA512 as CompositeMLDSA>::SIG_MAX_LEN }>
    for MLDSA65_RSA3072_PSS_SHA512
{
}
impl CompositeSignatureLen<{ <MLDSA65_RSA3072_PSS_SHA512 as CompositeMLDSA>::SIG_MAX_LEN }>
    for MLDSA65_RSA3072_PSS_SHA512
{
}

/// `id-MLDSA65-RSA3072-PKCS15-SHA512` (RFC 10073 Section 6, OID `1.3.6.1.5.5.7.6.42`): ML-DSA-65
/// with RSASSA-PKCS1-v1_5 with RSA-3072 and SHA-256 (`sha256WithRSAEncryption`), pre-hashed with
/// SHA-512.
#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MLDSA65_RSA3072_PKCS15_SHA512;

impl Algorithm for MLDSA65_RSA3072_PKCS15_SHA512 {
    const ALG_NAME: &'static str = "MLDSA65-RSA3072-PKCS15-SHA512";
    const MAX_SECURITY_STRENGTH: SecurityStrength = <MLDSA65Component as MLDSAComponent>::STRENGTH;
}

impl SignatureAlgorithm for MLDSA65_RSA3072_PKCS15_SHA512 {
    type Context<'c> = &'c [u8];
}

impl AlgorithmOID for MLDSA65_RSA3072_PKCS15_SHA512 {
    const OID: &'static [u32] = &[1, 3, 6, 1, 5, 5, 7, 6, 42];
    const OID_DER: &'static [u8] = &composite_oid_der(42);
}

impl CompositeEngine for MLDSA65_RSA3072_PKCS15_SHA512 {
    type MLDSA = MLDSA65Component;
    type PH = SHA512;
}

impl CompositeMLDSA for MLDSA65_RSA3072_PKCS15_SHA512 {
    type Traditional = RSASSA_PKCS1_v1_5<RSA3072, SHA256>;
    const LABEL: &'static [u8] = b"COMPSIG-MLDSA65-RSA3072-PKCS15-SHA512";
}

impl CompositePublicKeyLen<{ <MLDSA65_RSA3072_PKCS15_SHA512 as CompositeMLDSA>::PK_LEN }>
    for MLDSA65_RSA3072_PKCS15_SHA512
{
}
impl CompositePrivateKeyLen<{ <MLDSA65_RSA3072_PKCS15_SHA512 as CompositeMLDSA>::SK_LEN }>
    for MLDSA65_RSA3072_PKCS15_SHA512
{
}
impl CompositeMaxSignatureLen<{ <MLDSA65_RSA3072_PKCS15_SHA512 as CompositeMLDSA>::SIG_MAX_LEN }>
    for MLDSA65_RSA3072_PKCS15_SHA512
{
}
impl CompositeSignatureLen<{ <MLDSA65_RSA3072_PKCS15_SHA512 as CompositeMLDSA>::SIG_MAX_LEN }>
    for MLDSA65_RSA3072_PKCS15_SHA512
{
}

/// `id-MLDSA65-RSA4096-PSS-SHA512` (RFC 10073 Section 6, OID `1.3.6.1.5.5.7.6.43`): ML-DSA-65 with
/// RSASSA-PSS with RSA-4096, SHA-384, MGF1-SHA-384 and a 48-byte salt (Table 3), pre-hashed with
/// SHA-512.
#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MLDSA65_RSA4096_PSS_SHA512;

impl Algorithm for MLDSA65_RSA4096_PSS_SHA512 {
    const ALG_NAME: &'static str = "MLDSA65-RSA4096-PSS-SHA512";
    const MAX_SECURITY_STRENGTH: SecurityStrength = <MLDSA65Component as MLDSAComponent>::STRENGTH;
}

impl SignatureAlgorithm for MLDSA65_RSA4096_PSS_SHA512 {
    type Context<'c> = &'c [u8];
}

impl AlgorithmOID for MLDSA65_RSA4096_PSS_SHA512 {
    const OID: &'static [u32] = &[1, 3, 6, 1, 5, 5, 7, 6, 43];
    const OID_DER: &'static [u8] = &composite_oid_der(43);
}

impl CompositeEngine for MLDSA65_RSA4096_PSS_SHA512 {
    type MLDSA = MLDSA65Component;
    type PH = SHA512;
}

impl CompositeMLDSA for MLDSA65_RSA4096_PSS_SHA512 {
    type Traditional = RSASSA_PSS<RSA4096, SHA384>;
    const LABEL: &'static [u8] = b"COMPSIG-MLDSA65-RSA4096-PSS-SHA512";
}

impl CompositePublicKeyLen<{ <MLDSA65_RSA4096_PSS_SHA512 as CompositeMLDSA>::PK_LEN }>
    for MLDSA65_RSA4096_PSS_SHA512
{
}
impl CompositePrivateKeyLen<{ <MLDSA65_RSA4096_PSS_SHA512 as CompositeMLDSA>::SK_LEN }>
    for MLDSA65_RSA4096_PSS_SHA512
{
}
impl CompositeMaxSignatureLen<{ <MLDSA65_RSA4096_PSS_SHA512 as CompositeMLDSA>::SIG_MAX_LEN }>
    for MLDSA65_RSA4096_PSS_SHA512
{
}
impl CompositeSignatureLen<{ <MLDSA65_RSA4096_PSS_SHA512 as CompositeMLDSA>::SIG_MAX_LEN }>
    for MLDSA65_RSA4096_PSS_SHA512
{
}

/// `id-MLDSA65-RSA4096-PKCS15-SHA512` (RFC 10073 Section 6, OID `1.3.6.1.5.5.7.6.44`): ML-DSA-65
/// with RSASSA-PKCS1-v1_5 with RSA-4096 and SHA-384 (`sha384WithRSAEncryption`), pre-hashed with
/// SHA-512.
#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MLDSA65_RSA4096_PKCS15_SHA512;

impl Algorithm for MLDSA65_RSA4096_PKCS15_SHA512 {
    const ALG_NAME: &'static str = "MLDSA65-RSA4096-PKCS15-SHA512";
    const MAX_SECURITY_STRENGTH: SecurityStrength = <MLDSA65Component as MLDSAComponent>::STRENGTH;
}

impl SignatureAlgorithm for MLDSA65_RSA4096_PKCS15_SHA512 {
    type Context<'c> = &'c [u8];
}

impl AlgorithmOID for MLDSA65_RSA4096_PKCS15_SHA512 {
    const OID: &'static [u32] = &[1, 3, 6, 1, 5, 5, 7, 6, 44];
    const OID_DER: &'static [u8] = &composite_oid_der(44);
}

impl CompositeEngine for MLDSA65_RSA4096_PKCS15_SHA512 {
    type MLDSA = MLDSA65Component;
    type PH = SHA512;
}

impl CompositeMLDSA for MLDSA65_RSA4096_PKCS15_SHA512 {
    type Traditional = RSASSA_PKCS1_v1_5<RSA4096, SHA384>;
    const LABEL: &'static [u8] = b"COMPSIG-MLDSA65-RSA4096-PKCS15-SHA512";
}

impl CompositePublicKeyLen<{ <MLDSA65_RSA4096_PKCS15_SHA512 as CompositeMLDSA>::PK_LEN }>
    for MLDSA65_RSA4096_PKCS15_SHA512
{
}
impl CompositePrivateKeyLen<{ <MLDSA65_RSA4096_PKCS15_SHA512 as CompositeMLDSA>::SK_LEN }>
    for MLDSA65_RSA4096_PKCS15_SHA512
{
}
impl CompositeMaxSignatureLen<{ <MLDSA65_RSA4096_PKCS15_SHA512 as CompositeMLDSA>::SIG_MAX_LEN }>
    for MLDSA65_RSA4096_PKCS15_SHA512
{
}
impl CompositeSignatureLen<{ <MLDSA65_RSA4096_PKCS15_SHA512 as CompositeMLDSA>::SIG_MAX_LEN }>
    for MLDSA65_RSA4096_PKCS15_SHA512
{
}

/// `id-MLDSA65-ECDSA-P256-SHA512` (RFC 10073 Section 6, OID `1.3.6.1.5.5.7.6.45`): ML-DSA-65 with
/// ECDSA over secp256r1 with SHA-256 (`ecdsa-with-SHA256`), pre-hashed with SHA-512.
#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MLDSA65_ECDSA_P256_SHA512;

impl Algorithm for MLDSA65_ECDSA_P256_SHA512 {
    const ALG_NAME: &'static str = "MLDSA65-ECDSA-P256-SHA512";
    const MAX_SECURITY_STRENGTH: SecurityStrength = <MLDSA65Component as MLDSAComponent>::STRENGTH;
}

impl SignatureAlgorithm for MLDSA65_ECDSA_P256_SHA512 {
    type Context<'c> = &'c [u8];
}

impl AlgorithmOID for MLDSA65_ECDSA_P256_SHA512 {
    const OID: &'static [u32] = &[1, 3, 6, 1, 5, 5, 7, 6, 45];
    const OID_DER: &'static [u8] = &composite_oid_der(45);
}

impl CompositeEngine for MLDSA65_ECDSA_P256_SHA512 {
    type MLDSA = MLDSA65Component;
    type PH = SHA512;
}

impl CompositeMLDSA for MLDSA65_ECDSA_P256_SHA512 {
    type Traditional = ECDSA<P256, SHA256>;
    const LABEL: &'static [u8] = b"COMPSIG-MLDSA65-ECDSA-P256-SHA512";
}

impl CompositePublicKeyLen<{ <MLDSA65_ECDSA_P256_SHA512 as CompositeMLDSA>::PK_LEN }>
    for MLDSA65_ECDSA_P256_SHA512
{
}
impl CompositePrivateKeyLen<{ <MLDSA65_ECDSA_P256_SHA512 as CompositeMLDSA>::SK_LEN }>
    for MLDSA65_ECDSA_P256_SHA512
{
}
impl CompositeMaxSignatureLen<{ <MLDSA65_ECDSA_P256_SHA512 as CompositeMLDSA>::SIG_MAX_LEN }>
    for MLDSA65_ECDSA_P256_SHA512
{
}

/// `id-MLDSA65-ECDSA-P384-SHA512` (RFC 10073 Section 6, OID `1.3.6.1.5.5.7.6.46`): ML-DSA-65 with
/// ECDSA over secp384r1 with SHA-384 (`ecdsa-with-SHA384`), pre-hashed with SHA-512.
#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MLDSA65_ECDSA_P384_SHA512;

impl Algorithm for MLDSA65_ECDSA_P384_SHA512 {
    const ALG_NAME: &'static str = "MLDSA65-ECDSA-P384-SHA512";
    const MAX_SECURITY_STRENGTH: SecurityStrength = <MLDSA65Component as MLDSAComponent>::STRENGTH;
}

impl SignatureAlgorithm for MLDSA65_ECDSA_P384_SHA512 {
    type Context<'c> = &'c [u8];
}

impl AlgorithmOID for MLDSA65_ECDSA_P384_SHA512 {
    const OID: &'static [u32] = &[1, 3, 6, 1, 5, 5, 7, 6, 46];
    const OID_DER: &'static [u8] = &composite_oid_der(46);
}

impl CompositeEngine for MLDSA65_ECDSA_P384_SHA512 {
    type MLDSA = MLDSA65Component;
    type PH = SHA512;
}

impl CompositeMLDSA for MLDSA65_ECDSA_P384_SHA512 {
    type Traditional = ECDSA<P384, SHA384>;
    const LABEL: &'static [u8] = b"COMPSIG-MLDSA65-ECDSA-P384-SHA512";
}

impl CompositePublicKeyLen<{ <MLDSA65_ECDSA_P384_SHA512 as CompositeMLDSA>::PK_LEN }>
    for MLDSA65_ECDSA_P384_SHA512
{
}
impl CompositePrivateKeyLen<{ <MLDSA65_ECDSA_P384_SHA512 as CompositeMLDSA>::SK_LEN }>
    for MLDSA65_ECDSA_P384_SHA512
{
}
impl CompositeMaxSignatureLen<{ <MLDSA65_ECDSA_P384_SHA512 as CompositeMLDSA>::SIG_MAX_LEN }>
    for MLDSA65_ECDSA_P384_SHA512
{
}

/// `id-MLDSA65-ECDSA-brainpoolP256r1-SHA512` (RFC 10073 Section 6, OID `1.3.6.1.5.5.7.6.47`):
/// ML-DSA-65 with ECDSA over brainpoolP256r1 with SHA-256 (`ecdsa-with-SHA256`), pre-hashed with
/// SHA-512.
#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MLDSA65_ECDSA_brainpoolP256r1_SHA512;

impl Algorithm for MLDSA65_ECDSA_brainpoolP256r1_SHA512 {
    const ALG_NAME: &'static str = "MLDSA65-ECDSA-brainpoolP256r1-SHA512";
    const MAX_SECURITY_STRENGTH: SecurityStrength = <MLDSA65Component as MLDSAComponent>::STRENGTH;
}

impl SignatureAlgorithm for MLDSA65_ECDSA_brainpoolP256r1_SHA512 {
    type Context<'c> = &'c [u8];
}

impl AlgorithmOID for MLDSA65_ECDSA_brainpoolP256r1_SHA512 {
    const OID: &'static [u32] = &[1, 3, 6, 1, 5, 5, 7, 6, 47];
    const OID_DER: &'static [u8] = &composite_oid_der(47);
}

impl CompositeEngine for MLDSA65_ECDSA_brainpoolP256r1_SHA512 {
    type MLDSA = MLDSA65Component;
    type PH = SHA512;
}

impl CompositeMLDSA for MLDSA65_ECDSA_brainpoolP256r1_SHA512 {
    type Traditional = ECDSA<Bp256r1, SHA256>;
    const LABEL: &'static [u8] = b"COMPSIG-MLDSA65-ECDSA-BP256-SHA512";
}

impl CompositePublicKeyLen<{ <MLDSA65_ECDSA_brainpoolP256r1_SHA512 as CompositeMLDSA>::PK_LEN }>
    for MLDSA65_ECDSA_brainpoolP256r1_SHA512
{
}
impl CompositePrivateKeyLen<{ <MLDSA65_ECDSA_brainpoolP256r1_SHA512 as CompositeMLDSA>::SK_LEN }>
    for MLDSA65_ECDSA_brainpoolP256r1_SHA512
{
}
impl
    CompositeMaxSignatureLen<
        { <MLDSA65_ECDSA_brainpoolP256r1_SHA512 as CompositeMLDSA>::SIG_MAX_LEN },
    > for MLDSA65_ECDSA_brainpoolP256r1_SHA512
{
}

/// `id-MLDSA65-Ed25519-SHA512` (RFC 10073 Section 6, OID `1.3.6.1.5.5.7.6.48`): ML-DSA-65 with
/// Ed25519, pre-hashed with SHA-512.
#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MLDSA65_Ed25519_SHA512;

impl Algorithm for MLDSA65_Ed25519_SHA512 {
    const ALG_NAME: &'static str = "MLDSA65-Ed25519-SHA512";
    const MAX_SECURITY_STRENGTH: SecurityStrength = <MLDSA65Component as MLDSAComponent>::STRENGTH;
}

impl SignatureAlgorithm for MLDSA65_Ed25519_SHA512 {
    type Context<'c> = &'c [u8];
}

impl AlgorithmOID for MLDSA65_Ed25519_SHA512 {
    const OID: &'static [u32] = &[1, 3, 6, 1, 5, 5, 7, 6, 48];
    const OID_DER: &'static [u8] = &composite_oid_der(48);
}

impl CompositeEngine for MLDSA65_Ed25519_SHA512 {
    type MLDSA = MLDSA65Component;
    type PH = SHA512;
}

impl CompositeMLDSA for MLDSA65_Ed25519_SHA512 {
    type Traditional = Ed25519;
    const LABEL: &'static [u8] = b"COMPSIG-MLDSA65-Ed25519-SHA512";
}

impl CompositePublicKeyLen<{ <MLDSA65_Ed25519_SHA512 as CompositeMLDSA>::PK_LEN }>
    for MLDSA65_Ed25519_SHA512
{
}
impl CompositePrivateKeyLen<{ <MLDSA65_Ed25519_SHA512 as CompositeMLDSA>::SK_LEN }>
    for MLDSA65_Ed25519_SHA512
{
}
impl CompositeMaxSignatureLen<{ <MLDSA65_Ed25519_SHA512 as CompositeMLDSA>::SIG_MAX_LEN }>
    for MLDSA65_Ed25519_SHA512
{
}
impl CompositeSignatureLen<{ <MLDSA65_Ed25519_SHA512 as CompositeMLDSA>::SIG_MAX_LEN }>
    for MLDSA65_Ed25519_SHA512
{
}

/// `id-MLDSA87-ECDSA-P384-SHA512` (RFC 10073 Section 6, OID `1.3.6.1.5.5.7.6.49`): ML-DSA-87 with
/// ECDSA over secp384r1 with SHA-384 (`ecdsa-with-SHA384`), pre-hashed with SHA-512.
#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MLDSA87_ECDSA_P384_SHA512;

impl Algorithm for MLDSA87_ECDSA_P384_SHA512 {
    const ALG_NAME: &'static str = "MLDSA87-ECDSA-P384-SHA512";
    const MAX_SECURITY_STRENGTH: SecurityStrength = <MLDSA87Component as MLDSAComponent>::STRENGTH;
}

impl SignatureAlgorithm for MLDSA87_ECDSA_P384_SHA512 {
    type Context<'c> = &'c [u8];
}

impl AlgorithmOID for MLDSA87_ECDSA_P384_SHA512 {
    const OID: &'static [u32] = &[1, 3, 6, 1, 5, 5, 7, 6, 49];
    const OID_DER: &'static [u8] = &composite_oid_der(49);
}

impl CompositeEngine for MLDSA87_ECDSA_P384_SHA512 {
    type MLDSA = MLDSA87Component;
    type PH = SHA512;
}

impl CompositeMLDSA for MLDSA87_ECDSA_P384_SHA512 {
    type Traditional = ECDSA<P384, SHA384>;
    const LABEL: &'static [u8] = b"COMPSIG-MLDSA87-ECDSA-P384-SHA512";
}

impl CompositePublicKeyLen<{ <MLDSA87_ECDSA_P384_SHA512 as CompositeMLDSA>::PK_LEN }>
    for MLDSA87_ECDSA_P384_SHA512
{
}
impl CompositePrivateKeyLen<{ <MLDSA87_ECDSA_P384_SHA512 as CompositeMLDSA>::SK_LEN }>
    for MLDSA87_ECDSA_P384_SHA512
{
}
impl CompositeMaxSignatureLen<{ <MLDSA87_ECDSA_P384_SHA512 as CompositeMLDSA>::SIG_MAX_LEN }>
    for MLDSA87_ECDSA_P384_SHA512
{
}

/// `id-MLDSA87-ECDSA-brainpoolP384r1-SHA512` (RFC 10073 Section 6, OID `1.3.6.1.5.5.7.6.50`):
/// ML-DSA-87 with ECDSA over brainpoolP384r1 with SHA-384 (`ecdsa-with-SHA384`), pre-hashed with
/// SHA-512.
#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MLDSA87_ECDSA_brainpoolP384r1_SHA512;

impl Algorithm for MLDSA87_ECDSA_brainpoolP384r1_SHA512 {
    const ALG_NAME: &'static str = "MLDSA87-ECDSA-brainpoolP384r1-SHA512";
    const MAX_SECURITY_STRENGTH: SecurityStrength = <MLDSA87Component as MLDSAComponent>::STRENGTH;
}

impl SignatureAlgorithm for MLDSA87_ECDSA_brainpoolP384r1_SHA512 {
    type Context<'c> = &'c [u8];
}

impl AlgorithmOID for MLDSA87_ECDSA_brainpoolP384r1_SHA512 {
    const OID: &'static [u32] = &[1, 3, 6, 1, 5, 5, 7, 6, 50];
    const OID_DER: &'static [u8] = &composite_oid_der(50);
}

impl CompositeEngine for MLDSA87_ECDSA_brainpoolP384r1_SHA512 {
    type MLDSA = MLDSA87Component;
    type PH = SHA512;
}

impl CompositeMLDSA for MLDSA87_ECDSA_brainpoolP384r1_SHA512 {
    type Traditional = ECDSA<Bp384r1, SHA384>;
    const LABEL: &'static [u8] = b"COMPSIG-MLDSA87-ECDSA-BP384-SHA512";
}

impl CompositePublicKeyLen<{ <MLDSA87_ECDSA_brainpoolP384r1_SHA512 as CompositeMLDSA>::PK_LEN }>
    for MLDSA87_ECDSA_brainpoolP384r1_SHA512
{
}
impl CompositePrivateKeyLen<{ <MLDSA87_ECDSA_brainpoolP384r1_SHA512 as CompositeMLDSA>::SK_LEN }>
    for MLDSA87_ECDSA_brainpoolP384r1_SHA512
{
}
impl
    CompositeMaxSignatureLen<
        { <MLDSA87_ECDSA_brainpoolP384r1_SHA512 as CompositeMLDSA>::SIG_MAX_LEN },
    > for MLDSA87_ECDSA_brainpoolP384r1_SHA512
{
}

/// `id-MLDSA87-Ed448-SHAKE256` (RFC 10073 Section 6, OID `1.3.6.1.5.5.7.6.51`): ML-DSA-87 with
/// Ed448, pre-hashed with SHAKE256/64.
#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MLDSA87_Ed448_SHAKE256;

impl Algorithm for MLDSA87_Ed448_SHAKE256 {
    const ALG_NAME: &'static str = "MLDSA87-Ed448-SHAKE256";
    const MAX_SECURITY_STRENGTH: SecurityStrength = <MLDSA87Component as MLDSAComponent>::STRENGTH;
}

impl SignatureAlgorithm for MLDSA87_Ed448_SHAKE256 {
    type Context<'c> = &'c [u8];
}

impl AlgorithmOID for MLDSA87_Ed448_SHAKE256 {
    const OID: &'static [u32] = &[1, 3, 6, 1, 5, 5, 7, 6, 51];
    const OID_DER: &'static [u8] = &composite_oid_der(51);
}

impl CompositeEngine for MLDSA87_Ed448_SHAKE256 {
    type MLDSA = MLDSA87Component;
    type PH = SHAKE256_64;
}

impl CompositeMLDSA for MLDSA87_Ed448_SHAKE256 {
    type Traditional = Ed448;
    const LABEL: &'static [u8] = b"COMPSIG-MLDSA87-Ed448-SHAKE256";
}

impl CompositePublicKeyLen<{ <MLDSA87_Ed448_SHAKE256 as CompositeMLDSA>::PK_LEN }>
    for MLDSA87_Ed448_SHAKE256
{
}
impl CompositePrivateKeyLen<{ <MLDSA87_Ed448_SHAKE256 as CompositeMLDSA>::SK_LEN }>
    for MLDSA87_Ed448_SHAKE256
{
}
impl CompositeMaxSignatureLen<{ <MLDSA87_Ed448_SHAKE256 as CompositeMLDSA>::SIG_MAX_LEN }>
    for MLDSA87_Ed448_SHAKE256
{
}
impl CompositeSignatureLen<{ <MLDSA87_Ed448_SHAKE256 as CompositeMLDSA>::SIG_MAX_LEN }>
    for MLDSA87_Ed448_SHAKE256
{
}

/// `id-MLDSA87-RSA3072-PSS-SHA512` (RFC 10073 Section 6, OID `1.3.6.1.5.5.7.6.52`): ML-DSA-87 with
/// RSASSA-PSS with RSA-3072, SHA-256, MGF1-SHA-256 and a 32-byte salt (Table 2), pre-hashed with
/// SHA-512.
#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MLDSA87_RSA3072_PSS_SHA512;

impl Algorithm for MLDSA87_RSA3072_PSS_SHA512 {
    const ALG_NAME: &'static str = "MLDSA87-RSA3072-PSS-SHA512";
    const MAX_SECURITY_STRENGTH: SecurityStrength = <MLDSA87Component as MLDSAComponent>::STRENGTH;
}

impl SignatureAlgorithm for MLDSA87_RSA3072_PSS_SHA512 {
    type Context<'c> = &'c [u8];
}

impl AlgorithmOID for MLDSA87_RSA3072_PSS_SHA512 {
    const OID: &'static [u32] = &[1, 3, 6, 1, 5, 5, 7, 6, 52];
    const OID_DER: &'static [u8] = &composite_oid_der(52);
}

impl CompositeEngine for MLDSA87_RSA3072_PSS_SHA512 {
    type MLDSA = MLDSA87Component;
    type PH = SHA512;
}

impl CompositeMLDSA for MLDSA87_RSA3072_PSS_SHA512 {
    type Traditional = RSASSA_PSS<RSA3072, SHA256>;
    const LABEL: &'static [u8] = b"COMPSIG-MLDSA87-RSA3072-PSS-SHA512";
}

impl CompositePublicKeyLen<{ <MLDSA87_RSA3072_PSS_SHA512 as CompositeMLDSA>::PK_LEN }>
    for MLDSA87_RSA3072_PSS_SHA512
{
}
impl CompositePrivateKeyLen<{ <MLDSA87_RSA3072_PSS_SHA512 as CompositeMLDSA>::SK_LEN }>
    for MLDSA87_RSA3072_PSS_SHA512
{
}
impl CompositeMaxSignatureLen<{ <MLDSA87_RSA3072_PSS_SHA512 as CompositeMLDSA>::SIG_MAX_LEN }>
    for MLDSA87_RSA3072_PSS_SHA512
{
}
impl CompositeSignatureLen<{ <MLDSA87_RSA3072_PSS_SHA512 as CompositeMLDSA>::SIG_MAX_LEN }>
    for MLDSA87_RSA3072_PSS_SHA512
{
}

/// `id-MLDSA87-RSA4096-PSS-SHA512` (RFC 10073 Section 6, OID `1.3.6.1.5.5.7.6.53`): ML-DSA-87 with
/// RSASSA-PSS with RSA-4096, SHA-384, MGF1-SHA-384 and a 48-byte salt (Table 3), pre-hashed with
/// SHA-512.
#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MLDSA87_RSA4096_PSS_SHA512;

impl Algorithm for MLDSA87_RSA4096_PSS_SHA512 {
    const ALG_NAME: &'static str = "MLDSA87-RSA4096-PSS-SHA512";
    const MAX_SECURITY_STRENGTH: SecurityStrength = <MLDSA87Component as MLDSAComponent>::STRENGTH;
}

impl SignatureAlgorithm for MLDSA87_RSA4096_PSS_SHA512 {
    type Context<'c> = &'c [u8];
}

impl AlgorithmOID for MLDSA87_RSA4096_PSS_SHA512 {
    const OID: &'static [u32] = &[1, 3, 6, 1, 5, 5, 7, 6, 53];
    const OID_DER: &'static [u8] = &composite_oid_der(53);
}

impl CompositeEngine for MLDSA87_RSA4096_PSS_SHA512 {
    type MLDSA = MLDSA87Component;
    type PH = SHA512;
}

impl CompositeMLDSA for MLDSA87_RSA4096_PSS_SHA512 {
    type Traditional = RSASSA_PSS<RSA4096, SHA384>;
    const LABEL: &'static [u8] = b"COMPSIG-MLDSA87-RSA4096-PSS-SHA512";
}

impl CompositePublicKeyLen<{ <MLDSA87_RSA4096_PSS_SHA512 as CompositeMLDSA>::PK_LEN }>
    for MLDSA87_RSA4096_PSS_SHA512
{
}
impl CompositePrivateKeyLen<{ <MLDSA87_RSA4096_PSS_SHA512 as CompositeMLDSA>::SK_LEN }>
    for MLDSA87_RSA4096_PSS_SHA512
{
}
impl CompositeMaxSignatureLen<{ <MLDSA87_RSA4096_PSS_SHA512 as CompositeMLDSA>::SIG_MAX_LEN }>
    for MLDSA87_RSA4096_PSS_SHA512
{
}
impl CompositeSignatureLen<{ <MLDSA87_RSA4096_PSS_SHA512 as CompositeMLDSA>::SIG_MAX_LEN }>
    for MLDSA87_RSA4096_PSS_SHA512
{
}

/// `id-MLDSA87-ECDSA-P521-SHA512` (RFC 10073 Section 6, OID `1.3.6.1.5.5.7.6.54`): ML-DSA-87 with
/// ECDSA over secp521r1 with SHA-512 (`ecdsa-with-SHA512`), pre-hashed with SHA-512.
#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MLDSA87_ECDSA_P521_SHA512;

impl Algorithm for MLDSA87_ECDSA_P521_SHA512 {
    const ALG_NAME: &'static str = "MLDSA87-ECDSA-P521-SHA512";
    const MAX_SECURITY_STRENGTH: SecurityStrength = <MLDSA87Component as MLDSAComponent>::STRENGTH;
}

impl SignatureAlgorithm for MLDSA87_ECDSA_P521_SHA512 {
    type Context<'c> = &'c [u8];
}

impl AlgorithmOID for MLDSA87_ECDSA_P521_SHA512 {
    const OID: &'static [u32] = &[1, 3, 6, 1, 5, 5, 7, 6, 54];
    const OID_DER: &'static [u8] = &composite_oid_der(54);
}

impl CompositeEngine for MLDSA87_ECDSA_P521_SHA512 {
    type MLDSA = MLDSA87Component;
    type PH = SHA512;
}

impl CompositeMLDSA for MLDSA87_ECDSA_P521_SHA512 {
    type Traditional = ECDSA<P521, SHA512>;
    const LABEL: &'static [u8] = b"COMPSIG-MLDSA87-ECDSA-P521-SHA512";
}

impl CompositePublicKeyLen<{ <MLDSA87_ECDSA_P521_SHA512 as CompositeMLDSA>::PK_LEN }>
    for MLDSA87_ECDSA_P521_SHA512
{
}
impl CompositePrivateKeyLen<{ <MLDSA87_ECDSA_P521_SHA512 as CompositeMLDSA>::SK_LEN }>
    for MLDSA87_ECDSA_P521_SHA512
{
}
impl CompositeMaxSignatureLen<{ <MLDSA87_ECDSA_P521_SHA512 as CompositeMLDSA>::SIG_MAX_LEN }>
    for MLDSA87_ECDSA_P521_SHA512
{
}
