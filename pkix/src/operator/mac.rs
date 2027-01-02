//! Message authentication with a shared secret, for the structures that carry a MAC where
//! others carry a signature: a [`MACCalculator`] takes the bytes to authenticate and hands
//! back the MAC value with the algorithm identifier that goes beside it, and a
//! [`MACVerifierProvider`] hands out a verifier for the algorithm a structure names.
//!
//! The two here derive the MAC key from a password: [`PasswordBasedMACCalculator`] is
//! `id-PasswordBasedMac` (RFC 4211 Section 4.4, as RFC 9045 updates it) and
//! [`PBMAC1Calculator`] is PBMAC1 over PBKDF2 (RFC 8018 Section 7.1), the one RFC 9481
//! Section 6.1 has new deployments use; [`PasswordMACVerifierProvider`] verifies both. The
//! hashes are SHA-224, SHA-256, SHA-384, SHA-512 and SHA3-512, and the MAC is HMAC over one
//! of them (RFC 9481 Section 6.2.1 has the four of SHA-2).
//!
//! A CMS authenticated-data (RFC 5652 Section 9) is under a key made for the one message:
//! [`HMACOutputCalculator`] generates it and computes the MAC, as an
//! [`OutputMACCalculator`], and [`HMACInputVerifierProvider`] verifies under the key a
//! recipient recovered, as an [`InputMACVerifierProvider`]: under the same five HMACs and,
//! where it is allowed, for verification only, HMAC with SHA-1, which older peers send.
//!
//! # 🚨 Security Considerations 🚨
//!
//! A MAC from a password is as strong as the password: anyone who sees one protected message
//! can test guesses against it offline, at the cost the iteration count sets. Use a secret of
//! high entropy where the protocol allows one, a salt drawn afresh from an RNG, and as high
//! a count as the peer will bear.
//!
//! Where `bouncycastle-digest` is built with its `fips` feature, both calculators refuse a
//! password of fewer than 14 octets with [`PKIXError::KDF`], and the verifier takes one of any
//! length, since the message exists. `id-PasswordBasedMac` is not an approved algorithm in
//! any build. A CMP or CRMF party whose shared secret is shorter can therefore verify there and
//! cannot protect, with either MAC.
//!
//! The parameters a verifier works from are the message's own, and so are an attacker's to
//! choose: [`PasswordMACVerifierProvider`] refuses an iteration count above its limit, which
//! bounds the work one message can ask for, and below 100. Where a structure's MAC does not
//! cover them, a provider is also told to take a PBMAC1 key of the MAC's length only.

use core::marker::PhantomData;
use core::num::NonZeroU32;

use bouncycastle_core::hazmat::do_hazardous_operations;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::symmetric_key::FromAnyKeyMaterial;
use bouncycastle_core::traits::{Hash, HashOneShot, RNG};
use bouncycastle_digest::hmac::{HMACKey, HMACParams, hazmat as hmac_hazmat};
use bouncycastle_digest::pbkdf2::hazmat::derive_key_allow_weak_out;
use bouncycastle_digest::pbkdf2::{PBKDF2, admit_password};
use bouncycastle_digest::sha1::SHA1;
use bouncycastle_digest::sha2::{SHA224, SHA256, SHA384, SHA512};
use bouncycastle_digest::sha3::SHA3_512;
use bouncycastle_utils::ct::ct_eq_bytes;
use bouncycastle_utils::secret::Secret;

use crate::PKIXError;
use crate::asn1::{Any, Asn1, Config, Null, OID, OctetString, encode_to_slice, oid};
use crate::operator::oid::{ID_SHA3_512, ID_SHA224, ID_SHA256, ID_SHA384, ID_SHA512};
use crate::operator::{ContentVerifier, Password};
use crate::x509::{AlgorithmIdentifier, AlgorithmParameters};

/// `id-PasswordBasedMac ::= { iso(1) member-body(2) usa(840) nt(113533) nsn(7)
/// algorithms(66) 13 }` (RFC 4211 Section 4.4).
pub const ID_PASSWORD_BASED_MAC: OID<'static> = oid!("1.2.840.113533.7.66.13");

/// `id-PBMAC1 ::= { iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1) pkcs-5(5) 14 }`
/// (RFC 8018 Appendix A.5).
pub const ID_PBMAC1: OID<'static> = oid!("1.2.840.113549.1.5.14");

/// `id-PBKDF2 ::= { iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1) pkcs-5(5) 12 }`
/// (RFC 8018 Appendix A.2).
pub const ID_PBKDF2: OID<'static> = oid!("1.2.840.113549.1.5.12");

/// `id-hmacWithSHA1 ::= { iso(1) member-body(2) us(840) rsadsi(113549) digestAlgorithm(2)
/// 7 }` (RFC 8018 Appendix B.1.1), the `prf` an absent one stands for in
/// [`PBKDF2_params`].
pub const ID_HMAC_WITH_SHA1: OID<'static> = oid!("1.2.840.113549.2.7");
/// `hMAC-SHA1 ::= { iso(1) identified-organization(3) dod(6) internet(1) security(5)
/// mechanisms(5) 8 1 2 }` (RFC 3370 Section 6.1), the name CMS gives HMAC with SHA-1 as an
/// authenticated-data's MAC algorithm.
pub const ID_HMAC_SHA1: OID<'static> = oid!("1.3.6.1.5.5.8.1.2");
/// `id-hmacWithSHA224 ::= { iso(1) member-body(2) us(840) rsadsi(113549)
/// digestAlgorithm(2) 8 }` (RFC 4231 Section 3.1).
pub const ID_HMAC_WITH_SHA224: OID<'static> = oid!("1.2.840.113549.2.8");
/// `id-hmacWithSHA256 ::= { digestAlgorithm 9 }` (RFC 4231 Section 3.1).
pub const ID_HMAC_WITH_SHA256: OID<'static> = oid!("1.2.840.113549.2.9");
/// `id-hmacWithSHA384 ::= { digestAlgorithm 10 }` (RFC 4231 Section 3.1).
pub const ID_HMAC_WITH_SHA384: OID<'static> = oid!("1.2.840.113549.2.10");
/// `id-hmacWithSHA512 ::= { digestAlgorithm 11 }` (RFC 4231 Section 3.1).
pub const ID_HMAC_WITH_SHA512: OID<'static> = oid!("1.2.840.113549.2.11");
/// `id-hmacWithSHA3-512 ::= { hashAlgs 16 }`, with `hashAlgs ::= { joint-iso-itu-t(2)
/// country(16) us(840) organization(1) gov(101) csor(3) nistAlgorithm(4) 2 }` (NIST's
/// Computer Security Objects Register, "HMAC with SHA-3 family"; RFC 9688 Section 4). It
/// is written here without parameters, as RFC 9688 Section 4 has it for CMS ("the
/// parameters field MUST be absent, not NULL but absent"), and read with NULL or with
/// none.
pub const ID_HMAC_WITH_SHA3_512: OID<'static> = oid!("2.16.840.1.101.3.4.2.16");

/// The longest MAC value a calculator here writes, that of HMAC with SHA-512 or SHA3-512.
pub const MAX_MAC_LEN: usize = 64;

/// The fewest iterations a verifier here accepts: RFC 4211 Section 4.4, "The iterationCount
/// MUST be a minimum of 100".
pub const MIN_ITERATIONS: u32 = 100;

/// The most iterations a [`PasswordMACVerifierProvider`] accepts unless told otherwise. The
/// work is done before anything is authenticated, so this is what one message from anyone
/// can cost: a second or so of one core.
pub const DEFAULT_MAX_ITERATIONS: u32 = 1_000_000;

/// The shortest PBMAC1 key a verifier here derives: RFC 9879 Section 9, "It's RECOMMENDED
/// to reject any KDF parameters that specify key lengths less than 20 octets". The length
/// is the message's to name, and a MAC under a key of a few octets is forged by trying
/// each key.
pub const MIN_PBMAC1_KEY_LEN: usize = 20;

/// The longest PBMAC1 key a verifier here derives, where a PKCS #12 file's is taken at a
/// length that is not its HMAC's output length
/// (`pkcs12::PFX::verify_mac_allow_any_key_length`): the 256 octets of a
/// PKCS #12 file from Bouncy Castle Java 1.84 or 1.85, whose `PKCS12-PBMAC1` key store and
/// whose PBMAC1 parameter builder, left at its default, asked for them, or from a later
/// release that has read such a file and stored it again.
pub const MAX_PBMAC1_KEY_LEN: usize = 256;

/// A calculator for one MAC: the bytes to authenticate are streamed in, the MAC value is
/// written out, and the algorithm identifier that goes beside it, parameters included, is
/// reported.
///
/// `'s` is the lifetime of the identifier's parameters, which a calculator that derives its
/// key borrows from where they were encoded.
pub trait MACCalculator<'s> {
    /// The MAC algorithm's identifier, as the structure names it.
    fn algorithm_identifier(&self) -> AlgorithmIdentifier<'s>;

    /// The most octets [`do_final_out`](Self::do_final_out) writes.
    fn max_mac_len(&self) -> usize;

    /// Takes the next bytes to authenticate.
    fn do_update(&mut self, data: &[u8]);

    /// Writes the MAC value into the front of `out`, zeroized first and left so on an
    /// error, and returns its length.
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] with
    /// [`ErrorKind::InsufficientSize`](crate::asn1::ErrorKind::InsufficientSize) if `out` is
    /// shorter than [`max_mac_len`](Self::max_mac_len).
    fn do_final_out(self, out: &mut [u8]) -> Result<usize, PKIXError>;
}

/// A source of MAC verifiers, asked for one by the `AlgorithmIdentifier` a structure names.
/// The verifier is a [`ContentVerifier`] whose value is the MAC, which it is made with.
pub trait MACVerifierProvider {
    /// The verifier handed out.
    type Verifier<'p>: ContentVerifier
    where
        Self: 'p;

    /// A verifier of `value`, the MAC, under `algorithm`.
    ///
    /// # Errors
    /// [`PKIXError::AlgorithmMismatch`] if this provider does not verify `algorithm`,
    /// [`PKIXError::NotAcceptedByPolicy`] if it refuses the algorithm's parameters, and
    /// [`PKIXError::ASN1`] if they do not decode.
    fn verifier<'p>(
        &'p self,
        algorithm: &AlgorithmIdentifier<'_>,
        value: &'p [u8],
    ) -> Result<Self::Verifier<'p>, PKIXError>;

    /// Whether a value read in an encoding that is not DER, whose MAC is over its DER
    /// encoding and does not verify over that, is then checked over the encoding as it was
    /// read. `false` unless the provider says otherwise:
    /// [`AcceptAsRead`](crate::operator::AcceptAsRead) is the one that does.
    fn accepts_authenticated_as_read(&self) -> bool {
        false
    }
}

/// `PBMParameter ::= SEQUENCE { salt OCTET STRING, owf AlgorithmIdentifier, iterationCount
/// INTEGER, mac AlgorithmIdentifier }` (RFC 4211 Section 4.4), the parameters of
/// `id-PasswordBasedMac`.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct PBMParameter<'a> {
    /// "A randomly generated value used in computing the key of the MAC process".
    pub salt: OctetString<'a>,
    /// The one-way function the key is computed with.
    pub owf: AlgorithmIdentifier<'a>,
    /// "The number of times the hash is applied during the key computation process".
    pub iteration_count: u32,
    /// The MAC function.
    pub mac: AlgorithmIdentifier<'a>,
}

/// `PBMAC1-params ::= SEQUENCE { keyDerivationFunc AlgorithmIdentifier, messageAuthScheme
/// AlgorithmIdentifier }` (RFC 8018 Appendix A.5).
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
#[allow(non_camel_case_types)]
pub struct PBMAC1_params<'a> {
    /// The key derivation function, `id-PBKDF2` with [`PBKDF2_params`].
    pub key_derivation_func: PBKDF2AlgorithmIdentifier<'a>,
    /// "The underlying message authentication scheme".
    pub message_auth_scheme: AlgorithmIdentifier<'a>,
}

/// An `AlgorithmIdentifier` whose parameters are [`PBKDF2_params`].
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct PBKDF2AlgorithmIdentifier<'a> {
    /// The algorithm, `id-PBKDF2` for the parameters to be read as they are here.
    pub algorithm: OID<'a>,
    /// The parameters.
    pub parameters: PBKDF2_params<'a>,
}

/// `PBKDF2-params ::= SEQUENCE { salt CHOICE { specified OCTET STRING, otherSource
/// AlgorithmIdentifier }, iterationCount INTEGER (1..MAX), keyLength INTEGER (1..MAX)
/// OPTIONAL, prf AlgorithmIdentifier DEFAULT algid-hmacWithSHA1 }` (RFC 8018 Appendix A.2).
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
#[allow(non_camel_case_types)]
pub struct PBKDF2_params<'a> {
    /// The salt.
    pub salt: PBKDF2Salt<'a>,
    /// The iteration count.
    #[asn1(constraint = "1..MAX")]
    pub iteration_count: u32,
    /// "The length in octets of the derived key".
    #[asn1(constraint = "1..MAX")]
    pub key_length: Option<u32>,
    /// The pseudorandom function; absent, it is HMAC with SHA-1.
    pub prf: Option<AlgorithmIdentifier<'a>>,
}

/// The `salt` of [`PBKDF2_params`].
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub enum PBKDF2Salt<'a> {
    /// `specified OCTET STRING`: the salt itself.
    Specified(OctetString<'a>),
    /// `otherSource AlgorithmIdentifier`, which RFC 8018 reserves and nothing here reads.
    OtherSource(AlgorithmIdentifier<'a>),
}

mod sealed {
    pub trait Sealed {}
}

/// A hash a calculator here is made over, as the one-way function and under HMAC: SHA-224,
/// SHA-256, SHA-384, SHA-512 or SHA3-512.
pub trait MACHash: HMACParams + sealed::Sealed {
    /// The hash's identifier.
    const HASH_ID: OID<'static>;
    /// HMAC's over it.
    const HMAC_ID: OID<'static>;
    #[doc(hidden)]
    fn any_hmac(key: HMACKey<Self>) -> AnyHMAC;
}

impl sealed::Sealed for SHA224 {}
impl MACHash for SHA224 {
    const HASH_ID: OID<'static> = ID_SHA224;
    const HMAC_ID: OID<'static> = ID_HMAC_WITH_SHA224;
    fn any_hmac(key: HMACKey<Self>) -> AnyHMAC {
        AnyHMAC(Inner::SHA224(hmac_hazmat::inner_state(&key), key))
    }
}
impl sealed::Sealed for SHA256 {}
impl MACHash for SHA256 {
    const HASH_ID: OID<'static> = ID_SHA256;
    const HMAC_ID: OID<'static> = ID_HMAC_WITH_SHA256;
    fn any_hmac(key: HMACKey<Self>) -> AnyHMAC {
        AnyHMAC(Inner::SHA256(hmac_hazmat::inner_state(&key), key))
    }
}
impl sealed::Sealed for SHA384 {}
impl MACHash for SHA384 {
    const HASH_ID: OID<'static> = ID_SHA384;
    const HMAC_ID: OID<'static> = ID_HMAC_WITH_SHA384;
    fn any_hmac(key: HMACKey<Self>) -> AnyHMAC {
        AnyHMAC(Inner::SHA384(hmac_hazmat::inner_state(&key), key))
    }
}
impl sealed::Sealed for SHA512 {}
impl MACHash for SHA512 {
    const HASH_ID: OID<'static> = ID_SHA512;
    const HMAC_ID: OID<'static> = ID_HMAC_WITH_SHA512;
    fn any_hmac(key: HMACKey<Self>) -> AnyHMAC {
        AnyHMAC(Inner::SHA512(hmac_hazmat::inner_state(&key), key))
    }
}
impl sealed::Sealed for SHA3_512 {}
impl MACHash for SHA3_512 {
    const HASH_ID: OID<'static> = ID_SHA3_512;
    const HMAC_ID: OID<'static> = ID_HMAC_WITH_SHA3_512;
    fn any_hmac(key: HMACKey<Self>) -> AnyHMAC {
        AnyHMAC(Inner::SHA3_512(hmac_hazmat::inner_state(&key), key))
    }
}

/// An HMAC computation in progress over one of the five hashes, or over SHA-1 where an
/// [`HMACInputVerifierProvider`] made it: the inner hash, which takes the message, and the
/// key that finishes it. The key is held beside the state, not borrowed
/// by a worker, because the key is derived where the computation starts.
#[doc(hidden)]
pub struct AnyHMAC(Inner);

// One computation, held once: SHA3-512's states are twice the others', and boxing them
// would need an allocator.
#[allow(clippy::large_enum_variant)]
enum Inner {
    SHA224(SHA224, HMACKey<SHA224>),
    SHA256(SHA256, HMACKey<SHA256>),
    SHA384(SHA384, HMACKey<SHA384>),
    SHA512(SHA512, HMACKey<SHA512>),
    SHA3_512(SHA3_512, HMACKey<SHA3_512>),
    // Not a `MACHash`, so no calculator is made over it: verification only.
    SHA1(SHA1, HMACKey<SHA1>),
}

impl AnyHMAC {
    fn mac_len(&self) -> usize {
        match &self.0 {
            Inner::SHA224(..) => 28,
            Inner::SHA256(..) => 32,
            Inner::SHA384(..) => 48,
            Inner::SHA512(..) | Inner::SHA3_512(..) => 64,
            Inner::SHA1(..) => 20,
        }
    }

    pub(in crate::operator) fn do_update(&mut self, data: &[u8]) {
        match &mut self.0 {
            Inner::SHA224(inner, _) => inner.do_update(data),
            Inner::SHA256(inner, _) => inner.do_update(data),
            Inner::SHA384(inner, _) => inner.do_update(data),
            Inner::SHA512(inner, _) => inner.do_update(data),
            Inner::SHA3_512(inner, _) => inner.do_update(data),
            Inner::SHA1(inner, _) => inner.do_update(data),
        }
    }

    /// The MAC, at the front of `out`, and its length.
    pub(in crate::operator) fn finish_out(&mut self, out: &mut [u8; MAX_MAC_LEN]) -> usize {
        let len = self.mac_len();
        let out = out.get_mut(..len).unwrap_or_default();
        match &mut self.0 {
            Inner::SHA224(inner, key) => hmac_hazmat::finish_out(key, inner, out),
            Inner::SHA256(inner, key) => hmac_hazmat::finish_out(key, inner, out),
            Inner::SHA384(inner, key) => hmac_hazmat::finish_out(key, inner, out),
            Inner::SHA512(inner, key) => hmac_hazmat::finish_out(key, inner, out),
            Inner::SHA3_512(inner, key) => hmac_hazmat::finish_out(key, inner, out),
            Inner::SHA1(inner, key) => hmac_hazmat::finish_out(key, inner, out),
        }
    }

    /// The whole MAC, written to the front of `out`.
    fn do_final_out(mut self, out: &mut [u8]) -> Result<usize, PKIXError> {
        out.fill(0);
        let mut mac = Secret::<[u8; MAX_MAC_LEN]>::new();
        let len = self.finish_out(&mut mac);
        let dst = out.get_mut(..len).ok_or_else(|| {
            crate::asn1::Error::new(crate::asn1::ErrorKind::InsufficientSize { required: len }, 0)
        })?;
        dst.copy_from_slice(mac.get(..len).unwrap_or_default());
        Ok(len)
    }
}

/// HMAC over `H`, keyed with `dk`, a derived key.
fn hmac_from<H: MACHash>(dk: &mut dyn KeyMaterialTrait) -> Result<AnyHMAC, PKIXError> {
    // A key derived from a password claims no strength of its own, and is the MAC key the
    // algorithm says it is.
    do_hazardous_operations(dk, |dk| dk.set_key_type(KeyType::MACKey))
        .map_err(bouncycastle_core::errors::MACError::KeyMaterialError)?;
    Ok(H::any_hmac(HMACKey::<H>::from_key_material_allow_weak(dk)?))
}

/// RFC 4211 Section 4.4's key: `K = pw || salt`, then `K = HASH(K)`, `iterations` times in
/// all ("iterationCount identifies the number of times the hash is applied"; RFC 9810
/// Section 5.1.3.1: "The OWF is then applied iterationCount times, where the salted secret
/// is the input to the first iteration"). The result keys HMAC whole, which takes a key of
/// any length, so RFC 9810's expansion for a longer key does not arise.
fn password_based_key<H: MACHash>(
    password: &Password,
    salt: &[u8],
    iterations: u32,
) -> KeyMaterial<MAX_MAC_LEN> {
    let len = H::OUTPUT_LEN;
    let mut k = Secret::<[u8; MAX_MAC_LEN]>::new();
    let mut first = H::default();
    first.do_update(password.octets().ref_to_bytes());
    first.do_update(salt);
    first.do_final_out(k.get_mut(..len).unwrap_or_default());
    let mut next = Secret::<[u8; MAX_MAC_LEN]>::new();
    for _ in 1..iterations {
        H::hash_out(k.get(..len).unwrap_or_default(), next.get_mut(..len).unwrap_or_default());
        core::mem::swap(&mut *k, &mut *next);
    }
    let mut dk = KeyMaterial::<MAX_MAC_LEN>::new();
    // The key is no longer than the buffer it is copied into, and claims no strength: what
    // it has is the password's.
    let _ = dk.set_bytes_as_type(k.get(..len).unwrap_or_default(), KeyType::MACKey);
    let _ = dk.set_security_strength(SecurityStrength::None);
    dk
}

/// The hash of `secret` and then `after`, as the key of an HMAC that claims no strength: what it
/// has is the secret's.
fn digest_key_out<H: HMACParams>(
    secret: &[u8],
    after: &[u8],
    key: &mut KeyMaterial<MAX_MAC_LEN>,
) -> Result<(), PKIXError> {
    let mut digest = Secret::<[u8; MAX_MAC_LEN]>::new();
    let digest = digest.get_mut(..H::OUTPUT_LEN).unwrap_or_default();
    let mut hash = H::default();
    hash.do_update(secret);
    hash.do_update(after);
    hash.do_final_out(digest);
    key.set_bytes_as_type(digest, KeyType::MACKey)
        .and_then(|()| key.set_security_strength(SecurityStrength::None))
        .map_err(|e| PKIXError::MAC(bouncycastle_core::errors::MACError::KeyMaterialError(e)))
}

/// [`digest_key_out`] with SHA-1, for what is verified and never for what is made.
pub(crate) fn sha1_key_out(
    secret: &[u8],
    after: &[u8],
    key: &mut KeyMaterial<MAX_MAC_LEN>,
) -> Result<(), PKIXError> {
    digest_key_out::<SHA1>(secret, after, key)
}

/// PBKDF2 under HMAC with SHA-1, otherwise as [`NamedHash::pbkdf2_key_allow_weak_out`]: for what is
/// verified and never for what is made.
pub(crate) fn pbkdf2_sha1_key_allow_weak_out(
    octets: &dyn KeyMaterialTrait,
    salt: &[u8],
    iterations: NonZeroU32,
    len: usize,
    dk: &mut dyn KeyMaterialTrait,
) -> Result<(), PKIXError> {
    derive_key_allow_weak_out::<SHA1>(octets, salt, iterations, len, dk)?;
    Ok(())
}

/// HMAC with SHA-1 of `content` under `key`, at the front of `out`, and its length: for what is
/// verified and never for what is made.
pub(crate) fn hmac_sha1_out(
    key: &KeyMaterial<MAX_MAC_LEN>,
    content: &[u8],
    out: &mut [u8; MAX_MAC_LEN],
) -> Result<usize, PKIXError> {
    let key = HMACKey::<SHA1>::from_key_material_allow_weak(key)?;
    let mut hmac = AnyHMAC(Inner::SHA1(hmac_hazmat::inner_state(&key), key));
    hmac.do_update(content);
    Ok(hmac.finish_out(out))
}

/// [`pbkdf2_key`]'s rule for its password, asked of one that will key a new MAC by a
/// derivation that is not PBKDF2: `id-PasswordBasedMac`'s, and RFC 7292 Appendix B's of a
/// password given as UTF-8. What verifies does not ask.
pub(crate) fn admit_protecting_password(password: &Password) -> Result<(), PKIXError> {
    Ok(admit_password(password.octets().key_len())?)
}

/// RFC 8018 Section 7.1.1 step 3: `DK = KDF (P, S, c, dkLen)` with PBKDF2 under HMAC over
/// `H`, for a key that will encrypt, wrap or authenticate: where `bouncycastle-digest` is built
/// with its `fips` feature, a password under 14 octets is refused
/// (`bouncycastle_digest::pbkdf2`, "Using PBKDF2 in approved mode").
pub(crate) fn pbkdf2_key<H: HMACParams>(
    password: &Password,
    salt: &[u8],
    iterations: NonZeroU32,
    len: usize,
) -> Result<KeyMaterial<MAX_MAC_LEN>, PKIXError> {
    pbkdf2_key_from_octets::<H>(password.octets(), salt, iterations, len)
}

/// [`pbkdf2_key`] over the octets a format makes of its password, which are what the rule is
/// asked of.
pub(crate) fn pbkdf2_key_from_octets<H: HMACParams>(
    octets: &dyn KeyMaterialTrait,
    salt: &[u8],
    iterations: NonZeroU32,
    len: usize,
) -> Result<KeyMaterial<MAX_MAC_LEN>, PKIXError> {
    let mut dk = KeyMaterial::<MAX_MAC_LEN>::new();
    PBKDF2::<H>::derive_key_out(octets, salt, iterations, len, &mut dk)?;
    Ok(dk)
}

/// [`pbkdf2_key`], from a password's octets, for a key that decrypts, unwraps or verifies what
/// exists, which was made under whatever password it was: one of any length is taken, in every
/// build.
#[cfg(feature = "pbe")]
pub(crate) fn pbkdf2_key_allow_weak<H: HMACParams>(
    octets: &dyn KeyMaterialTrait,
    salt: &[u8],
    iterations: NonZeroU32,
    len: usize,
) -> Result<KeyMaterial<MAX_MAC_LEN>, PKIXError> {
    let mut dk = KeyMaterial::<MAX_MAC_LEN>::new();
    derive_key_allow_weak_out::<H>(octets, salt, iterations, len, &mut dk)?;
    Ok(dk)
}

/// The iteration count a PBKDF2 key is written with: `iterations`, if it is
/// [`MIN_ITERATIONS`] or more, which zero is not.
pub(crate) fn creation_iterations(iterations: u32) -> Result<NonZeroU32, PKIXError> {
    NonZeroU32::new(iterations)
        .filter(|count| count.get() >= MIN_ITERATIONS)
        .ok_or(PKIXError::InvalidForCreation("fewer than MIN_ITERATIONS iterations"))
}

/// `algorithm` with NULL parameters, the form RFC 4231 Section 3.1 has for HMAC ("the
/// 'parameter' component SHOULD be present but have type NULL").
pub(crate) const fn with_null(algorithm: OID<'static>) -> AlgorithmIdentifier<'static> {
    AlgorithmIdentifier { algorithm, parameters: Some(AlgorithmParameters::Null(Null)) }
}

/// The identifier written for the HMAC `algorithm` names: with NULL parameters for one
/// over SHA-2, as [`with_null`] has it, and without parameters for `id-hmacWithSHA3-512`,
/// as RFC 9688 Section 4 has it for CMS ("the parameters field MUST be absent, not NULL
/// but absent"). An identifier that was read, or that a caller gave, is written as it is.
pub(crate) fn hmac_identifier(algorithm: OID<'static>) -> AlgorithmIdentifier<'static> {
    if algorithm == ID_HMAC_WITH_SHA3_512 {
        AlgorithmIdentifier::new(algorithm)
    } else {
        with_null(algorithm)
    }
}

/// A length of `scratch` that serves the password-based operators that encode their
/// parameters into one, for a salt of `salt_len` octets: [`PasswordBasedMACCalculator`],
/// [`PBMAC1Calculator`], `PBES2Encryptor`, `PBES2ScryptEncryptor` and the
/// CMS password recipient wrappers. `[0u8; params_scratch_len(16)]` is an array of it.
pub const fn params_scratch_len(salt_len: usize) -> usize {
    // The largest, `PBES2-params` with scrypt and CCM, is 71 octets beside the salt and the
    // headers of the four values that hold it.
    salt_len.saturating_add(128)
}

/// `scratch` made [`params_scratch_len`] long for `salt`, if it is shorter.
#[cfg(feature = "alloc")]
pub(crate) fn params_scratch<'s>(
    salt: &[u8],
    scratch: &'s mut alloc::vec::Vec<u8>,
) -> &'s mut [u8] {
    let len = params_scratch_len(salt.len());
    if scratch.len() < len {
        scratch.resize(len, 0);
    }
    scratch
}

/// Encodes `parameters` into `scratch` and returns `algorithm` with them, borrowed from it.
pub(crate) fn identifier_in<'s>(
    algorithm: OID<'static>,
    parameters: &impl crate::asn1::Encode,
    scratch: &'s mut [u8],
) -> Result<AlgorithmIdentifier<'s>, PKIXError> {
    let len = encode_to_slice(parameters, &mut *scratch)?.len();
    let encoded: &'s [u8] = scratch;
    let parameters = Any::from_der(encoded.get(..len).unwrap_or_default())?;
    Ok(AlgorithmIdentifier {
        algorithm,
        parameters: Some(AlgorithmParameters::Unknown(parameters)),
    })
}

/// A [`MACCalculator`] for `id-PasswordBasedMac` (RFC 4211 Section 4.4) with `H` as the
/// one-way function and HMAC over `H` as the MAC.
///
/// ```
/// use bouncycastle_digest::sha2::SHA256;
/// use bouncycastle_pkix::operator::mac::{
///     MACCalculator, MACVerifierProvider, PasswordBasedMACCalculator,
///     PasswordMACVerifierProvider,
/// };
/// use bouncycastle_pkix::operator::{ContentVerifier, Password};
///
/// let password = Password::new("a shared secret")?;
/// let salt = [0x5A; 16]; // drawn from an RNG
/// let mut scratch = [0u8; 128];
/// let mut calculator =
///     PasswordBasedMACCalculator::<SHA256>::new(&password, &salt, 10_000, &mut scratch)?;
/// calculator.do_update(b"to be authenticated");
/// let algorithm = calculator.algorithm_identifier();
/// let mut mac = [0u8; 64];
/// let len = calculator.do_final_out(&mut mac)?;
///
/// let provider = PasswordMACVerifierProvider::new(&password);
/// let mut verifier = provider.verifier(&algorithm, &mac[..len])?;
/// verifier.do_update(b"to be authenticated");
/// verifier.do_verify_final()?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct PasswordBasedMACCalculator<'s, H: MACHash> {
    algorithm: AlgorithmIdentifier<'s>,
    hmac: AnyHMAC,
    _hash: PhantomData<H>,
}

impl<'s, H: MACHash> PasswordBasedMACCalculator<'s, H> {
    /// A calculator keyed from `password` with `salt`, which "SHOULD be at least 8 octets",
    /// and `iterations` applications of the hash. The parameters are encoded into `scratch`,
    /// which must hold them: [`params_scratch_len`] of the salt's length serves.
    ///
    /// # Errors
    /// [`PKIXError::InvalidForCreation`] for fewer than [`MIN_ITERATIONS`],
    /// [`PKIXError::ASN1`] if `scratch` is too small, and [`PKIXError::KDF`] for a password
    /// the build refuses to protect under (the module docs).
    pub fn new(
        password: &Password,
        salt: &[u8],
        iterations: u32,
        scratch: &'s mut [u8],
    ) -> Result<Self, PKIXError> {
        if iterations < MIN_ITERATIONS {
            return Err(PKIXError::InvalidForCreation(
                "PasswordBasedMac takes 100 iterations or more",
            ));
        }
        let parameters = PBMParameter {
            salt: OctetString::new(salt),
            owf: AlgorithmIdentifier::new(H::HASH_ID),
            iteration_count: iterations,
            mac: hmac_identifier(H::HMAC_ID),
        };
        let algorithm = identifier_in(ID_PASSWORD_BASED_MAC, &parameters, scratch)?;
        admit_protecting_password(password)?;
        let mut dk = password_based_key::<H>(password, salt, iterations);
        Ok(PasswordBasedMACCalculator {
            algorithm,
            hmac: hmac_from::<H>(&mut dk)?,
            _hash: PhantomData,
        })
    }

    /// [`new`](Self::new) with its parameters in a `Vec` that is lengthened to what they
    /// need: an empty one will do. What it held is overwritten.
    ///
    /// # Errors
    /// As [`new`](Self::new), less the scratch's.
    #[cfg(feature = "alloc")]
    pub fn new_vec_backed(
        password: &Password,
        salt: &[u8],
        iterations: u32,
        scratch: &'s mut alloc::vec::Vec<u8>,
    ) -> Result<Self, PKIXError> {
        Self::new(password, salt, iterations, crate::operator::mac::params_scratch(salt, scratch))
    }
}

impl<'s, H: MACHash> MACCalculator<'s> for PasswordBasedMACCalculator<'s, H> {
    fn algorithm_identifier(&self) -> AlgorithmIdentifier<'s> {
        self.algorithm.clone()
    }

    fn max_mac_len(&self) -> usize {
        self.hmac.mac_len()
    }

    fn do_update(&mut self, data: &[u8]) {
        self.hmac.do_update(data);
    }

    fn do_final_out(self, out: &mut [u8]) -> Result<usize, PKIXError> {
        self.hmac.do_final_out(out)
    }
}

/// A [`MACCalculator`] for PBMAC1 (RFC 8018 Section 7.1) with PBKDF2 under HMAC over `H` as
/// the key derivation function and HMAC over `H` as the message authentication scheme; the
/// derived key is one hash output long.
pub struct PBMAC1Calculator<'s, H: MACHash> {
    algorithm: AlgorithmIdentifier<'s>,
    hmac: AnyHMAC,
    _hash: PhantomData<H>,
}

impl<'s, H: MACHash> PBMAC1Calculator<'s, H> {
    /// A calculator keyed from `password` with `salt` and `iterations` of PBKDF2. The
    /// parameters are encoded into `scratch`, which must hold them: [`params_scratch_len`]
    /// of the salt's length serves.
    ///
    /// # Errors
    /// [`PKIXError::InvalidForCreation`] for fewer than [`MIN_ITERATIONS`], zero included,
    /// which the verifier here refuses for either MAC, [`PKIXError::KDF`] if the derivation refuses,
    /// and [`PKIXError::ASN1`] if `scratch` is too small.
    pub fn new(
        password: &Password,
        salt: &[u8],
        iterations: u32,
        scratch: &'s mut [u8],
    ) -> Result<Self, PKIXError> {
        let count = creation_iterations(iterations)?;
        let len = H::OUTPUT_LEN;
        let parameters = PBMAC1_params {
            key_derivation_func: PBKDF2AlgorithmIdentifier {
                algorithm: ID_PBKDF2,
                parameters: PBKDF2_params {
                    salt: PBKDF2Salt::Specified(OctetString::new(salt)),
                    iteration_count: iterations,
                    key_length: Some(len as u32),
                    prf: Some(hmac_identifier(H::HMAC_ID)),
                },
            },
            message_auth_scheme: hmac_identifier(H::HMAC_ID),
        };
        let algorithm = identifier_in(ID_PBMAC1, &parameters, scratch)?;
        let mut dk = pbkdf2_key::<H>(password, salt, count, len)?;
        Ok(PBMAC1Calculator { algorithm, hmac: hmac_from::<H>(&mut dk)?, _hash: PhantomData })
    }

    /// [`new`](Self::new) with its parameters in a `Vec` that is lengthened to what they
    /// need: an empty one will do. What it held is overwritten.
    ///
    /// # Errors
    /// As [`new`](Self::new), less the scratch's.
    #[cfg(feature = "alloc")]
    pub fn new_vec_backed(
        password: &Password,
        salt: &[u8],
        iterations: u32,
        scratch: &'s mut alloc::vec::Vec<u8>,
    ) -> Result<Self, PKIXError> {
        Self::new(password, salt, iterations, crate::operator::mac::params_scratch(salt, scratch))
    }
}

impl<'s, H: MACHash> MACCalculator<'s> for PBMAC1Calculator<'s, H> {
    fn algorithm_identifier(&self) -> AlgorithmIdentifier<'s> {
        self.algorithm.clone()
    }

    fn max_mac_len(&self) -> usize {
        self.hmac.mac_len()
    }

    fn do_update(&mut self, data: &[u8]) {
        self.hmac.do_update(data);
    }

    fn do_final_out(self, out: &mut [u8]) -> Result<usize, PKIXError> {
        self.hmac.do_final_out(out)
    }
}

/// The hash an identifier names, with absent or NULL parameters.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum NamedHash {
    SHA224,
    SHA256,
    SHA384,
    SHA512,
    SHA3_512,
}

impl NamedHash {
    fn named_by(
        algorithm: &AlgorithmIdentifier<'_>,
        ids: [&OID<'static>; 5],
    ) -> Result<Self, PKIXError> {
        if !matches!(algorithm.parameters, None | Some(AlgorithmParameters::Null(_))) {
            return Err(PKIXError::AlgorithmMismatch);
        }
        let hashes = [
            NamedHash::SHA224,
            NamedHash::SHA256,
            NamedHash::SHA384,
            NamedHash::SHA512,
            NamedHash::SHA3_512,
        ];
        ids.iter()
            .zip(hashes)
            .find_map(|(id, hash)| (**id == algorithm.algorithm).then_some(hash))
            .ok_or(PKIXError::AlgorithmMismatch)
    }

    pub(crate) fn hash(algorithm: &AlgorithmIdentifier<'_>) -> Result<Self, PKIXError> {
        Self::named_by(algorithm, [&ID_SHA224, &ID_SHA256, &ID_SHA384, &ID_SHA512, &ID_SHA3_512])
    }

    pub(crate) fn hmac(algorithm: &AlgorithmIdentifier<'_>) -> Result<Self, PKIXError> {
        Self::named_by(
            algorithm,
            [
                &ID_HMAC_WITH_SHA224, &ID_HMAC_WITH_SHA256, &ID_HMAC_WITH_SHA384,
                &ID_HMAC_WITH_SHA512, &ID_HMAC_WITH_SHA3_512,
            ],
        )
    }

    /// The hash's identifier.
    pub(crate) const fn hash_id(self) -> OID<'static> {
        match self {
            NamedHash::SHA224 => ID_SHA224,
            NamedHash::SHA256 => ID_SHA256,
            NamedHash::SHA384 => ID_SHA384,
            NamedHash::SHA512 => ID_SHA512,
            NamedHash::SHA3_512 => ID_SHA3_512,
        }
    }

    /// HMAC's over it.
    pub(crate) const fn hmac_id(self) -> OID<'static> {
        match self {
            NamedHash::SHA224 => ID_HMAC_WITH_SHA224,
            NamedHash::SHA256 => ID_HMAC_WITH_SHA256,
            NamedHash::SHA384 => ID_HMAC_WITH_SHA384,
            NamedHash::SHA512 => ID_HMAC_WITH_SHA512,
            NamedHash::SHA3_512 => ID_HMAC_WITH_SHA3_512,
        }
    }

    /// The hash of `data` at the front of `out`: returns its length.
    pub(crate) fn digest_out(self, data: &[u8], out: &mut [u8; MAX_MAC_LEN]) -> usize {
        match self {
            NamedHash::SHA224 => SHA224::hash_out(data, out),
            NamedHash::SHA256 => SHA256::hash_out(data, out),
            NamedHash::SHA384 => SHA384::hash_out(data, out),
            NamedHash::SHA512 => SHA512::hash_out(data, out),
            NamedHash::SHA3_512 => SHA3_512::hash_out(data, out),
        }
    }

    /// The hash of `secret` and then `after` into `key`, as [`digest_key_out`] has it.
    pub(crate) fn key_out(
        self,
        secret: &[u8],
        after: &[u8],
        key: &mut KeyMaterial<MAX_MAC_LEN>,
    ) -> Result<(), PKIXError> {
        match self {
            NamedHash::SHA224 => digest_key_out::<SHA224>(secret, after, key),
            NamedHash::SHA256 => digest_key_out::<SHA256>(secret, after, key),
            NamedHash::SHA384 => digest_key_out::<SHA384>(secret, after, key),
            NamedHash::SHA512 => digest_key_out::<SHA512>(secret, after, key),
            NamedHash::SHA3_512 => digest_key_out::<SHA3_512>(secret, after, key),
        }
    }

    /// PBKDF2 under HMAC over this hash into `dk`, which must hold `len` octets, for a key that
    /// makes something: the `fips` rule for a password is asked of `octets`.
    pub(crate) fn pbkdf2_key_out(
        self,
        octets: &dyn KeyMaterialTrait,
        salt: &[u8],
        iterations: NonZeroU32,
        len: usize,
        dk: &mut dyn KeyMaterialTrait,
    ) -> Result<(), PKIXError> {
        match self {
            NamedHash::SHA224 => {
                PBKDF2::<SHA224>::derive_key_out(octets, salt, iterations, len, dk)
            }
            NamedHash::SHA256 => {
                PBKDF2::<SHA256>::derive_key_out(octets, salt, iterations, len, dk)
            }
            NamedHash::SHA384 => {
                PBKDF2::<SHA384>::derive_key_out(octets, salt, iterations, len, dk)
            }
            NamedHash::SHA512 => {
                PBKDF2::<SHA512>::derive_key_out(octets, salt, iterations, len, dk)
            }
            NamedHash::SHA3_512 => {
                PBKDF2::<SHA3_512>::derive_key_out(octets, salt, iterations, len, dk)
            }
        }?;
        Ok(())
    }

    pub(crate) fn output_len(self) -> usize {
        match self {
            NamedHash::SHA224 => 28,
            NamedHash::SHA256 => 32,
            NamedHash::SHA384 => 48,
            NamedHash::SHA512 | NamedHash::SHA3_512 => 64,
        }
    }

    fn hmac_from(self, dk: &mut dyn KeyMaterialTrait) -> Result<AnyHMAC, PKIXError> {
        match self {
            NamedHash::SHA224 => hmac_from::<SHA224>(dk),
            NamedHash::SHA256 => hmac_from::<SHA256>(dk),
            NamedHash::SHA384 => hmac_from::<SHA384>(dk),
            NamedHash::SHA512 => hmac_from::<SHA512>(dk),
            NamedHash::SHA3_512 => hmac_from::<SHA3_512>(dk),
        }
    }

    /// [`pbkdf2_key_allow_weak`] under HMAC over this hash, from a password's octets.
    #[cfg(feature = "pbe")]
    pub(crate) fn pbkdf2_key_allow_weak(
        self,
        octets: &dyn KeyMaterialTrait,
        salt: &[u8],
        iterations: NonZeroU32,
        len: usize,
    ) -> Result<KeyMaterial<MAX_MAC_LEN>, PKIXError> {
        let mut dk = KeyMaterial::<MAX_MAC_LEN>::new();
        self.pbkdf2_key_allow_weak_out(octets, salt, iterations, len, &mut dk)?;
        Ok(dk)
    }

    /// [`pbkdf2_key_allow_weak`](Self::pbkdf2_key_allow_weak) into `dk`, which must hold
    /// `len` octets.
    pub(crate) fn pbkdf2_key_allow_weak_out(
        self,
        octets: &dyn KeyMaterialTrait,
        salt: &[u8],
        iterations: NonZeroU32,
        len: usize,
        dk: &mut dyn KeyMaterialTrait,
    ) -> Result<(), PKIXError> {
        match self {
            NamedHash::SHA224 => {
                derive_key_allow_weak_out::<SHA224>(octets, salt, iterations, len, dk)
            }
            NamedHash::SHA256 => {
                derive_key_allow_weak_out::<SHA256>(octets, salt, iterations, len, dk)
            }
            NamedHash::SHA384 => {
                derive_key_allow_weak_out::<SHA384>(octets, salt, iterations, len, dk)
            }
            NamedHash::SHA512 => {
                derive_key_allow_weak_out::<SHA512>(octets, salt, iterations, len, dk)
            }
            NamedHash::SHA3_512 => {
                derive_key_allow_weak_out::<SHA3_512>(octets, salt, iterations, len, dk)
            }
        }?;
        Ok(())
    }

    /// HMAC over this hash of `content` under `dk`, a derived key, at the front of `out`:
    /// returns its length.
    pub(crate) fn hmac_out(
        self,
        dk: &mut KeyMaterial<MAX_MAC_LEN>,
        content: &[u8],
        out: &mut [u8; MAX_MAC_LEN],
    ) -> Result<usize, PKIXError> {
        let mut hmac = self.hmac_from(dk)?;
        hmac.do_update(content);
        Ok(hmac.finish_out(out))
    }

    /// A verifier of `value` as HMAC over this hash under `dk`, a derived key.
    #[cfg(any(feature = "bcfks", feature = "kem"))]
    pub(crate) fn hmac_verifier<'v>(
        self,
        dk: &mut dyn KeyMaterialTrait,
        value: &'v [u8],
    ) -> Result<HMACVerifier<'v>, PKIXError> {
        Ok(HMACVerifier { hmac: self.hmac_from(dk)?, value })
    }

    /// A calculator of HMAC over this hash under `dk`, a derived key, for a MAC that `algorithm`
    /// names.
    #[cfg(feature = "kem")]
    pub(crate) fn hmac_calculator<'s>(
        self,
        dk: &mut dyn KeyMaterialTrait,
        algorithm: AlgorithmIdentifier<'s>,
    ) -> Result<DerivedKeyCalculator<'s>, PKIXError> {
        Ok(DerivedKeyCalculator { algorithm, hmac: self.hmac_from(dk)? })
    }
}

/// A [`MACCalculator`] for HMAC under a key that was derived elsewhere.
#[cfg(feature = "kem")]
pub(crate) struct DerivedKeyCalculator<'s> {
    algorithm: AlgorithmIdentifier<'s>,
    hmac: AnyHMAC,
}

#[cfg(feature = "kem")]
impl<'s> MACCalculator<'s> for DerivedKeyCalculator<'s> {
    fn algorithm_identifier(&self) -> AlgorithmIdentifier<'s> {
        self.algorithm.clone()
    }

    fn max_mac_len(&self) -> usize {
        self.hmac.mac_len()
    }

    fn do_update(&mut self, data: &[u8]) {
        self.hmac.do_update(data);
    }

    fn do_final_out(self, out: &mut [u8]) -> Result<usize, PKIXError> {
        self.hmac.do_final_out(out)
    }
}

/// A [`MACVerifierProvider`] over a password, for `id-PasswordBasedMac` and PBMAC1 with the
/// parameters the structure names: a [`MACHash`] as the one-way function, PBKDF2 under HMAC
/// over one, and HMAC over one as the MAC, which is compared whole. An iteration count below
/// [`MIN_ITERATIONS`] or above the provider's maximum is refused.
///
/// A PBMAC1 key is of the length the sender chose (RFC 8018 Section 7.1.1, step 2: "Select
/// a key length in octets"), from [`MIN_PBMAC1_KEY_LEN`] to [`MAX_MAC_LEN`], and of the
/// MAC's output length where `keyLength` is absent. That serves a structure whose MAC or
/// signature covers the parameters: a CMP message's are in its header (RFC 9810 Section
/// 5.1.3), and a CRMF `publicKeyMAC`'s in the `POPOSigningKeyInput` the proof of possession
/// signs (RFC 4211 Section 4.1). For one that leaves them outside the MAC, as a PKCS #12
/// file does, [`with_key_length_required`](Self::with_key_length_required) refuses an
/// absent `keyLength` and
/// [`with_output_key_length_required`](Self::with_output_key_length_required) one that is
/// not the MAC's output length.
pub struct PasswordMACVerifierProvider<'k> {
    password: &'k Password,
    max_iterations: u32,
    key_length_required: bool,
    key_lengths: KeyLengths,
}

/// The PBMAC1 key lengths a [`PasswordMACVerifierProvider`] takes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum KeyLengths {
    /// [`MIN_PBMAC1_KEY_LEN`] to [`MAX_MAC_LEN`].
    Chosen,
    /// The output length of the MAC's hash.
    Output,
    /// [`MIN_PBMAC1_KEY_LEN`] to [`MAX_PBMAC1_KEY_LEN`].
    #[cfg(feature = "pbe")]
    Any,
}

impl<'k> PasswordMACVerifierProvider<'k> {
    /// A provider over `password`, accepting up to [`DEFAULT_MAX_ITERATIONS`].
    pub const fn new(password: &'k Password) -> Self {
        PasswordMACVerifierProvider {
            password,
            max_iterations: DEFAULT_MAX_ITERATIONS,
            key_length_required: false,
            key_lengths: KeyLengths::Chosen,
        }
    }

    /// Refuses PBMAC1 whose PBKDF2 parameters leave out `keyLength`, as a PKCS #12 file's
    /// MAC must be refused (RFC 9879 Section 5: "Implementations MUST NOT accept PBKDF2 KDF
    /// with PBKDF2-params that omit the keyLength field").
    pub const fn with_key_length_required(mut self) -> Self {
        self.key_length_required = true;
        self
    }

    /// Refuses PBMAC1 whose `keyLength` is not the output length of the MAC's hash, which
    /// RFC 9879 Section 5 has a PKCS #12 file's be ("SHOULD be the same size as the HMAC
    /// function output size"): for parameters that are not under the MAC, where a changed
    /// `keyLength` may otherwise go unnoticed.
    ///
    /// HMAC pads a key shorter than its hash's block with zeros (FIPS 198-1 Section 4, step
    /// 3: "append zeros to the end of K to create a B-byte string K0"), so while both
    /// lengths are within the block, 64 octets for SHA-224 and SHA-256, 128 for SHA-384 and
    /// SHA-512 and 72 for SHA3-512, a key one octet longer is the same key whenever that
    /// octet of PBKDF2's output is zero, one time in 256, and a key one octet shorter
    /// whenever the octet dropped is. A key above the block is hashed first, and is no
    /// other length's. Nothing the MAC covers can be changed that way.
    pub const fn with_output_key_length_required(mut self) -> Self {
        self.key_lengths = KeyLengths::Output;
        self
    }

    /// Accepts a PBMAC1 `keyLength` from [`MIN_PBMAC1_KEY_LEN`] to [`MAX_PBMAC1_KEY_LEN`]
    /// octets, in place of either rule above. A key above [`MAX_MAC_LEN`] is refused if
    /// the iteration count times the blocks of PRF output it takes is above the provider's
    /// maximum.
    #[cfg(feature = "pbe")]
    pub(crate) const fn with_any_key_length_accepted(mut self) -> Self {
        self.key_lengths = KeyLengths::Any;
        self
    }

    /// Accepts up to `max_iterations`: the work a message may ask of this verifier.
    pub const fn with_max_iterations(mut self, max_iterations: u32) -> Self {
        self.max_iterations = max_iterations;
        self
    }

    fn check_iterations(&self, iterations: u32) -> Result<u32, PKIXError> {
        if iterations < MIN_ITERATIONS || iterations > self.max_iterations {
            return Err(PKIXError::NotAcceptedByPolicy);
        }
        Ok(iterations)
    }

    fn password_based_mac(&self, parameters: &Any<'_>) -> Result<AnyHMAC, PKIXError> {
        let parameters = parameters.decode_as::<PBMParameter<'_>>(&Config::BER)?;
        let iterations = self.check_iterations(parameters.iteration_count)?;
        let salt = parameters.salt.as_bytes();
        let mac = NamedHash::hmac(&parameters.mac)?;
        let mut dk = match NamedHash::hash(&parameters.owf)? {
            NamedHash::SHA224 => password_based_key::<SHA224>(self.password, salt, iterations),
            NamedHash::SHA256 => password_based_key::<SHA256>(self.password, salt, iterations),
            NamedHash::SHA384 => password_based_key::<SHA384>(self.password, salt, iterations),
            NamedHash::SHA512 => password_based_key::<SHA512>(self.password, salt, iterations),
            NamedHash::SHA3_512 => password_based_key::<SHA3_512>(self.password, salt, iterations),
        };
        mac.hmac_from(&mut dk)
    }

    fn pbmac1(&self, parameters: &Any<'_>) -> Result<AnyHMAC, PKIXError> {
        let parameters = parameters.decode_as::<PBMAC1_params<'_>>(&Config::BER)?;
        let kdf = &parameters.key_derivation_func;
        if kdf.algorithm != ID_PBKDF2 {
            return Err(PKIXError::AlgorithmMismatch);
        }
        let PBKDF2Salt::Specified(salt) = &kdf.parameters.salt else {
            return Err(PKIXError::AlgorithmMismatch);
        };
        // An absent prf is HMAC with SHA-1, which is not served for a MAC.
        let prf =
            NamedHash::hmac(kdf.parameters.prf.as_ref().ok_or(PKIXError::AlgorithmMismatch)?)?;
        let mac = NamedHash::hmac(&parameters.message_auth_scheme)?;
        let iterations = self.check_iterations(kdf.parameters.iteration_count)?;
        let iterations = NonZeroU32::new(iterations).ok_or(PKIXError::NotAcceptedByPolicy)?;
        // "The key length ... for the underlying message authentication scheme depend[s] on
        // the scheme": absent, it is the MAC's output length.
        let output_len = mac.output_len();
        let len = match kdf.parameters.key_length {
            None if self.key_length_required => return Err(PKIXError::NotAcceptedByPolicy),
            None => output_len,
            Some(len) => len as usize,
        };
        let accepted = match self.key_lengths {
            KeyLengths::Chosen => (MIN_PBMAC1_KEY_LEN..=MAX_MAC_LEN).contains(&len),
            KeyLengths::Output => len == output_len,
            #[cfg(feature = "pbe")]
            KeyLengths::Any => (MIN_PBMAC1_KEY_LEN..=MAX_PBMAC1_KEY_LEN).contains(&len),
        };
        if !accepted {
            return Err(PKIXError::NotAcceptedByPolicy);
        }
        // PBKDF2 makes `iterations` calls of the PRF for each block of its output.
        let blocks = len.div_ceil(prf.output_len()) as u64;
        if len > MAX_MAC_LEN
            && u64::from(iterations.get()).saturating_mul(blocks) > u64::from(self.max_iterations)
        {
            return Err(PKIXError::NotAcceptedByPolicy);
        }
        let salt = salt.as_bytes();
        let mut dk = KeyMaterial::<MAX_PBMAC1_KEY_LEN>::new();
        prf.pbkdf2_key_allow_weak_out(self.password.octets(), salt, iterations, len, &mut dk)?;
        mac.hmac_from(&mut dk)
    }
}

impl MACVerifierProvider for PasswordMACVerifierProvider<'_> {
    type Verifier<'p>
        = HMACVerifier<'p>
    where
        Self: 'p;

    fn verifier<'p>(
        &'p self,
        algorithm: &AlgorithmIdentifier<'_>,
        value: &'p [u8],
    ) -> Result<HMACVerifier<'p>, PKIXError> {
        let Some(AlgorithmParameters::Unknown(parameters)) = &algorithm.parameters else {
            return Err(PKIXError::AlgorithmMismatch);
        };
        let hmac = if algorithm.algorithm == ID_PASSWORD_BASED_MAC {
            self.password_based_mac(parameters)?
        } else if algorithm.algorithm == ID_PBMAC1 {
            self.pbmac1(parameters)?
        } else {
            return Err(PKIXError::AlgorithmMismatch);
        };
        Ok(HMACVerifier { hmac, value })
    }
}

/// The verifier a [`PasswordMACVerifierProvider`] hands out.
pub struct HMACVerifier<'v> {
    hmac: AnyHMAC,
    value: &'v [u8],
}

impl ContentVerifier for HMACVerifier<'_> {
    fn do_update(&mut self, data: &[u8]) {
        self.hmac.do_update(data);
    }

    /// # Errors
    /// [`PKIXError::MAC`] with
    /// [`MACError::VerificationFailed`](bouncycastle_core::errors::MACError::VerificationFailed)
    /// if `value` is not the MAC, at its whole length.
    fn do_verify_final(mut self) -> Result<(), PKIXError> {
        let mut mac = Secret::<[u8; MAX_MAC_LEN]>::new();
        let len = self.hmac.finish_out(&mut mac);
        let value = self.value;
        if value.len() == len && ct_eq_bytes(mac.get(..len).unwrap_or_default(), value) {
            Ok(())
        } else {
            Err(PKIXError::MAC(bouncycastle_core::errors::MACError::VerificationFailed))
        }
    }
}

/// A MAC calculator for one authenticated-data message (RFC 5652 Section 9): a
/// [`MACCalculator`] that holds the message-authentication key it generated, and reports it
/// before it authenticates, since the recipients' wrapped keys are written first.
pub trait OutputMACCalculator<'s>: MACCalculator<'s> {
    /// The message-authentication key, for a
    /// [`KeyWrapper`](crate::operator::KeyWrapper) to encrypt for each recipient. A
    /// builder adds no recipient of one that is empty or all zero.
    fn key(&self) -> &[u8];

    /// The hash the content is digested with when the message has authenticated
    /// attributes (RFC 5652 Section 9.2), its `digestAlgorithm`. A builder refuses SHA-1
    /// and a SHAKE here, and HMAC with SHA-1 as the calculator's algorithm.
    fn digest_algorithm(&self) -> OID<'static>;
}

/// The MAC algorithms a recipient of an authenticated-data accepts: given the identifier a
/// message names and the message-authentication key recovered for it, the verifier, or a
/// refusal.
pub trait InputMACVerifierProvider {
    /// The verifier handed out, which keeps no reference to the key.
    type Verifier: InputMACVerifier;

    /// A verifier for `algorithm` under `key`.
    ///
    /// # Errors
    /// [`PKIXError::AlgorithmMismatch`] if `algorithm` is not one this provider serves or
    /// its parameters are not the algorithm's, [`PKIXError::NotAcceptedByPolicy`] if it
    /// refuses the key's length, and [`PKIXError::MAC`] if `key` is not a key of it.
    fn get(
        &self,
        algorithm: &AlgorithmIdentifier<'_>,
        key: &[u8],
    ) -> Result<Self::Verifier, PKIXError>;

    /// Whether authenticated attributes read in an encoding that is not DER, whose MAC is
    /// over their DER encoding and does not verify over that, are then checked over the
    /// encoding as it was read. `false` unless the provider says otherwise:
    /// [`AcceptAsRead`](crate::operator::AcceptAsRead) is the one that does.
    fn accepts_authenticated_as_read(&self) -> bool {
        false
    }

    /// Whether SHA-1 is taken as the content digest of a message with authenticated
    /// attributes under `mac_algorithm`. `false` unless the provider says otherwise: an
    /// [`HMACInputVerifierProvider`] that
    /// [allows HMAC with SHA-1](HMACInputVerifierProvider::allow_hmac_with_sha1) does,
    /// for that MAC alone.
    fn accepts_sha1_content_digest(&self, mac_algorithm: &AlgorithmIdentifier<'_>) -> bool {
        let _ = mac_algorithm;
        false
    }
}

/// A MAC verifier for one authenticated-data message, made by an
/// [`InputMACVerifierProvider`]: the bytes that were authenticated are streamed in, and the
/// MAC the message carries is checked against them at the end.
pub trait InputMACVerifier {
    /// Takes the next bytes that were authenticated.
    fn do_update(&mut self, data: &[u8]);

    /// Checks `mac` against the MAC of what was taken, in constant time.
    ///
    /// # Errors
    /// [`PKIXError::MAC`] with
    /// [`MACError::VerificationFailed`](bouncycastle_core::errors::MACError::VerificationFailed)
    /// if `mac` is not the MAC, at its whole length.
    fn do_verify_final(self, mac: &[u8]) -> Result<(), PKIXError>;
}

/// An [`OutputMACCalculator`] for HMAC over `H` (RFC 2104) under a key drawn for the one
/// message, of [`KEY_LEN`](Self::KEY_LEN) octets: `id-hmacWithSHA224` to `id-hmacWithSHA512` (RFC
/// 4231 Section 3.1) and `id-hmacWithSHA3-512` (RFC 9688 Section 4). The content of a
/// message with authenticated attributes is digested with `H`.
///
/// ```
/// use bouncycastle_digest::sha2::SHA256;
/// use bouncycastle_pkix::operator::mac::{
///     HMACInputVerifierProvider, HMACOutputCalculator, InputMACVerifier,
///     InputMACVerifierProvider, MACCalculator, OutputMACCalculator,
/// };
/// use bouncycastle_rng::DefaultRNG;
///
/// let mut calculator = HMACOutputCalculator::<SHA256>::new(&mut DefaultRNG::default())?;
/// let algorithm = calculator.algorithm_identifier();
/// let mut verifier = HMACInputVerifierProvider::new().get(&algorithm, calculator.key())?;
/// calculator.do_update(b"to be authenticated");
/// let mut mac = [0u8; 64];
/// let len = calculator.do_final_out(&mut mac)?;
///
/// verifier.do_update(b"to be authenticated");
/// verifier.do_verify_final(&mac[..len])?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// SHA-1 is not a [`MACHash`], so there is no calculator over it:
///
/// ```compile_fail,E0277
/// use bouncycastle_digest::sha1::SHA1;
/// use bouncycastle_pkix::operator::mac::HMACOutputCalculator;
/// use bouncycastle_rng::DefaultRNG;
///
/// let calculator = HMACOutputCalculator::<SHA1>::new(&mut DefaultRNG::default());
/// ```
pub struct HMACOutputCalculator<H: MACHash> {
    key: KeyMaterial<MAX_MAC_LEN>,
    hmac: AnyHMAC,
    _hash: PhantomData<H>,
}

impl<H: MACHash> HMACOutputCalculator<H> {
    /// The length of the key: the hash's output length, which RFC 2104 Section 3 has as
    /// the least an HMAC key should be, as a whole number of 64-bit blocks, which the AES
    /// key wrap (RFC 3394) takes. That is 32 octets for SHA-224 and the output length for
    /// the others.
    pub const KEY_LEN: usize = H::OUTPUT_LEN.next_multiple_of(8);

    /// A calculator under a key of [`KEY_LEN`](Self::KEY_LEN) octets drawn from `rng`.
    ///
    /// # Errors
    /// [`PKIXError::MAC`] if `rng` fails or is instantiated at a strength below the
    /// HMAC's, or, where `bouncycastle-digest` is built with its `fips` feature, a
    /// self-test has not passed.
    pub fn new(rng: &mut dyn RNG) -> Result<Self, PKIXError> {
        let key = KeyMaterial::<MAX_MAC_LEN>::from_rng_as_type(rng, Self::KEY_LEN, KeyType::MACKey)
            .map_err(bouncycastle_core::errors::MACError::KeyMaterialError)?;
        // The key is as strong as the draw, which the strict constructor holds to the
        // HMAC's own strength.
        let hmac = H::any_hmac(HMACKey::<H>::from_key_material(&key)?);
        Ok(HMACOutputCalculator { key, hmac, _hash: PhantomData })
    }
}

impl<H: MACHash> MACCalculator<'static> for HMACOutputCalculator<H> {
    /// With NULL parameters over SHA-2 (RFC 4231 Section 3.1: "the 'parameter' component
    /// SHOULD be present but have type NULL") and with none over SHA3-512 (RFC 9688
    /// Section 4: "the parameters field MUST be absent, not NULL but absent").
    fn algorithm_identifier(&self) -> AlgorithmIdentifier<'static> {
        hmac_identifier(H::HMAC_ID)
    }

    fn max_mac_len(&self) -> usize {
        self.hmac.mac_len()
    }

    fn do_update(&mut self, data: &[u8]) {
        self.hmac.do_update(data);
    }

    fn do_final_out(self, out: &mut [u8]) -> Result<usize, PKIXError> {
        self.hmac.do_final_out(out)
    }
}

impl<H: MACHash> OutputMACCalculator<'static> for HMACOutputCalculator<H> {
    fn key(&self) -> &[u8] {
        self.key.ref_to_bytes()
    }

    fn digest_algorithm(&self) -> OID<'static> {
        H::HASH_ID
    }
}

/// The shortest message-authentication key an [`HMACInputVerifierProvider`] takes: 112
/// bits, the least security strength the library names. The key is the sender's to choose,
/// and a MAC under a key of a few octets is forged by trying each key.
pub const MIN_HMAC_KEY_LEN: usize = 14;

/// An [`InputMACVerifierProvider`] for HMAC over a [`MACHash`], the hash named by the
/// identifier with absent or NULL parameters, under a key of [`MIN_HMAC_KEY_LEN`] to
/// [`MAX_MAC_LEN`] octets. HMAC with SHA-1 is refused as an algorithm that is not served,
/// unless the provider is told to [allow it](Self::allow_hmac_with_sha1).
///
/// # Security Considerations
/// A message under HMAC with SHA-1 that has authenticated attributes has SHA-1 as its
/// content digest, and its MAC is then tied to the content only as far as SHA-1 resists
/// collisions: where another party chooses content the sender authenticates, a second
/// content with the same digest verifies under the same MAC. That is why it is allowed
/// by request and not by default.
#[derive(Clone, Copy, Debug)]
pub struct HMACInputVerifierProvider {
    /// Whether HMAC with SHA-1 is served.
    sha1: bool,
}

impl HMACInputVerifierProvider {
    /// A provider of the five HMACs over a [`MACHash`].
    pub const fn new() -> Self {
        HMACInputVerifierProvider { sha1: false }
    }

    /// Also verifies HMAC with SHA-1, and takes SHA-1 as the content digest of a message
    /// under it: for the messages of older peers, which nothing here writes. It is named
    /// as [`ID_HMAC_SHA1`], CMS's identifier for it (RFC 3370 Section 6.1:
    /// "Implementations MUST accept HMAC with SHA-1 AlgorithmIdentifiers with absent
    /// parameters" and "with NULL parameters"), or as [`ID_HMAC_WITH_SHA1`], RFC 8018's
    /// for PBKDF2, which no RFC has for CMS and some senders write there; it is read with
    /// the same two forms of parameters.
    pub const fn allow_hmac_with_sha1(mut self) -> Self {
        self.sha1 = true;
        self
    }
}

impl Default for HMACInputVerifierProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl InputMACVerifierProvider for HMACInputVerifierProvider {
    type Verifier = HMACInputVerifier;

    fn get(
        &self,
        algorithm: &AlgorithmIdentifier<'_>,
        key: &[u8],
    ) -> Result<HMACInputVerifier, PKIXError> {
        let sha1 = self.sha1 && is_hmac_sha1(algorithm);
        let hash = if sha1 { None } else { Some(NamedHash::hmac(algorithm)?) };
        if !(MIN_HMAC_KEY_LEN..=MAX_MAC_LEN).contains(&key.len()) {
            return Err(PKIXError::NotAcceptedByPolicy);
        }
        // The key is whatever the sender drew, credited what its length carries and no
        // more: one weaker than the HMAC verifies, as a key of the strength it has.
        let mut key = KeyMaterial::<MAX_MAC_LEN>::from_bytes_as_type(key, KeyType::MACKey)
            .map_err(bouncycastle_core::errors::MACError::KeyMaterialError)?;
        let hmac = match hash {
            Some(hash) => hash.hmac_from(&mut key)?,
            None => {
                let key = HMACKey::<SHA1>::from_key_material_allow_weak(&key)?;
                AnyHMAC(Inner::SHA1(hmac_hazmat::inner_state(&key), key))
            }
        };
        Ok(HMACInputVerifier { hmac })
    }

    fn accepts_sha1_content_digest(&self, mac_algorithm: &AlgorithmIdentifier<'_>) -> bool {
        self.sha1 && is_hmac_sha1(mac_algorithm)
    }
}

/// Whether `algorithm` is HMAC with SHA-1 under either of its names, with absent or NULL
/// parameters: what an authenticated-data from an older peer may name, and its content
/// digest may then be SHA-1.
pub(crate) fn is_hmac_sha1(algorithm: &AlgorithmIdentifier<'_>) -> bool {
    names_hmac_sha1(algorithm)
        && matches!(algorithm.parameters, None | Some(AlgorithmParameters::Null(_)))
}

/// Whether `algorithm` has either of HMAC with SHA-1's names, whatever its parameters.
pub(crate) fn names_hmac_sha1(algorithm: &AlgorithmIdentifier<'_>) -> bool {
    algorithm.algorithm == ID_HMAC_SHA1 || algorithm.algorithm == ID_HMAC_WITH_SHA1
}

/// The verifier an [`HMACInputVerifierProvider`] hands out.
pub struct HMACInputVerifier {
    hmac: AnyHMAC,
}

impl InputMACVerifier for HMACInputVerifier {
    fn do_update(&mut self, data: &[u8]) {
        self.hmac.do_update(data);
    }

    fn do_verify_final(self, mac: &[u8]) -> Result<(), PKIXError> {
        HMACVerifier { hmac: self.hmac, value: mac }.do_verify_final()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bouncycastle_digest::sha2::SHA256;

    /// A key derived from a password claims no strength, by either derivation.
    #[test]
    fn password_derived_keys_claim_no_strength() {
        let password = Password::from_bytes(&[0x70; 32]).unwrap();
        let iterations = NonZeroU32::new(2).unwrap();
        let mut dk = pbkdf2_key::<SHA256>(&password, &[7; 16], iterations, 32).unwrap();
        assert_eq!(dk.security_strength(), SecurityStrength::None);
        assert_eq!(dk.key_type(), KeyType::Unknown);
        // PBKDF2 under HMAC with SHA-256, 2 iterations, as OpenSSL 3.0.13 computes it.
        assert_eq!(
            dk.ref_to_bytes(),
            [
                0xCC, 0x76, 0xAA, 0xC1, 0xDC, 0x6B, 0xCD, 0x9C, 0x62, 0xB3, 0x5E, 0xB3, 0xC0, 0xC9,
                0xCA, 0x4C, 0x3A, 0x15, 0x4A, 0x09, 0xED, 0x60, 0x6A, 0x65, 0x63, 0x5E, 0x6A, 0xC5,
                0x45, 0x35, 0xD4, 0x19,
            ]
        );
        // As a MAC key it is typed one, and still claims nothing.
        hmac_from::<SHA256>(&mut dk).unwrap();
        assert_eq!(dk.key_type(), KeyType::MACKey);
        assert_eq!(dk.security_strength(), SecurityStrength::None);

        // A hash of a secret is as long as a strong key, and is not labelled one.
        let mut key = KeyMaterial::new();
        digest_key_out::<SHA256>(b"to", b"ken", &mut key).unwrap();
        assert_eq!(key.security_strength(), SecurityStrength::None);
        assert_eq!(key.key_type(), KeyType::MACKey);

        let dk = password_based_key::<SHA256>(&password, &[7; 16], 2);
        assert_eq!(dk.security_strength(), SecurityStrength::None);
        assert_eq!(dk.key_type(), KeyType::MACKey);
        // SHA-256 twice over the password and the salt.
        assert_eq!(
            dk.ref_to_bytes(),
            [
                0xF7, 0x15, 0x2F, 0x8E, 0xC4, 0x7F, 0xD5, 0xD8, 0x98, 0x5D, 0x72, 0xF8, 0x0A, 0xDC,
                0x32, 0x2D, 0xB2, 0x9C, 0x26, 0x0A, 0xC4, 0xBF, 0xFF, 0x8C, 0xE0, 0x93, 0x35, 0xF6,
                0xE0, 0xF9, 0xB2, 0x7A,
            ]
        );
    }

    /// PBMAC1's key is PBKDF2's at the hash's length: the MAC is HMAC under that key, as
    /// OpenSSL 3.0.13 computes the two.
    #[test]
    fn a_pbmac1_value_is_hmac_under_the_pbkdf2_key() {
        let password = Password::from_bytes(&[0x70; 32]).unwrap();
        let mut scratch = [0u8; 128];
        let mut calculator =
            PBMAC1Calculator::<SHA256>::new(&password, &[7; 16], MIN_ITERATIONS, &mut scratch)
                .unwrap();
        calculator.do_update(b"to be authenticated");
        let mut mac = [0u8; MAX_MAC_LEN];
        assert_eq!(calculator.do_final_out(&mut mac).unwrap(), 32);
        assert_eq!(
            mac[..32],
            [
                0x4A, 0xDE, 0x6D, 0xEA, 0xCC, 0x77, 0x25, 0x52, 0x1C, 0x03, 0x54, 0x6D, 0x22, 0xEA,
                0x20, 0x1D, 0xAA, 0x81, 0xAC, 0x0F, 0xAE, 0x64, 0xC3, 0x9E, 0x04, 0xE0, 0x7A, 0xD9,
                0x9B, 0x31, 0x31, 0x23,
            ]
        );
    }
}
