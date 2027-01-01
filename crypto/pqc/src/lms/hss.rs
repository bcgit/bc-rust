//! HSS (RFC 8554, Section 6): the public key and signature verification, Section 6.3.

#![allow(non_snake_case)]

use crate::key_id::fmt_private_key;
use crate::lms::lms::{
    LMSPublicKey, LMSVerifier, check_max_len, lms_verify, parse_signature, strTou32,
};
use crate::lms::params::{HSS_MAX_LEVELS, HSS_MAX_PK_LEN, HSS_MAX_SIG_LEN, LMSHash, LMSParameters};
use bouncycastle_core::errors::{KeyDecodingError, SignatureError};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::signature_key::{
    OneShotVerifyingKey, SignatureAlgorithm, SignatureFirstVerifyingKey,
};
use bouncycastle_core::traits::{Algorithm, AlgorithmInfo, FinishToken, SignatureFirstVerifier};
use core::fmt::{self, Debug, Display, Formatter};

/// The algorithm marker of HSS signature verification (RFC 8554, Section 6) under any parameter
/// sets of SP 800-208: the sets are the key's and the signature's, read from their typecodes.
pub struct HSS;

/// The strength is the greatest of any parameter set; a key's own is
/// [`LMSHash::security_strength`] of its hash.
impl Algorithm for HSS {
    const ALG_NAME: &'static str = "HSS";
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_256bit;
}

/// HSS has no context input.
impl SignatureAlgorithm for HSS {
    type Context<'c> = ();
}

/// An HSS public key, `u32str(L) || pub[0]` (RFC 8554, Section 6.1), of 28 + m bytes: 60 for a
/// 256-bit hash and 52 for a 192-bit one. An LMS key used on its own is the HSS key with L of
/// 1. It verifies and does nothing else; the library has no HSS private key.
///
/// `Debug` and `Display` show L, the two parameter sets of the top tree and an identifier that
/// is an XOR fold to 20 bytes of its root.
#[derive(Clone, PartialEq, Eq)]
pub struct HSSPublicKey {
    L: u32,
    lms: LMSPublicKey,
}

impl HSSPublicKey {
    /// The key from its encoding.
    ///
    /// # Errors
    /// [`KeyDecodingError`] if L is not between 1 and [`HSS_MAX_LEVELS`], or the rest is not
    /// an LMS public key, as [`LMSPublicKey::from_bytes`] has it.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, KeyDecodingError> {
        let L = strTou32(bytes, 0).ok_or(KeyDecodingError("HSS public key: shorter than L"))?;
        // RFC 8554, Section 6: "The number of levels is denoted as L and is between one and
        // eight, inclusive."
        if !(1..=HSS_MAX_LEVELS).contains(&L) {
            return Err(KeyDecodingError("HSS public key: L is not between 1 and 8"));
        }
        Ok(Self { L, lms: LMSPublicKey::from_bytes(&bytes[4..])? })
    }

    /// Writes the key's encoding to the front of `out`, which is zeroized first, and returns
    /// its length, [`encoded_len`](Self::encoded_len).
    pub fn encode_out(&self, out: &mut [u8; HSS_MAX_PK_LEN]) -> usize {
        out.fill(0);
        let (L, lms) = out.split_at_mut(4);
        L.copy_from_slice(&self.L.to_be_bytes());
        self.lms.encode_into(lms);
        self.encoded_len()
    }

    /// The length of the key's encoding, 28 + m bytes.
    pub fn encoded_len(&self) -> usize {
        4 + self.lms.encoded_len()
    }

    /// L, the number of levels of trees: 1 to 8.
    pub fn levels(&self) -> u32 {
        self.L
    }

    /// pub\[0\], the public key of the tree at level 0.
    pub fn lms_public_key(&self) -> &LMSPublicKey {
        &self.lms
    }

    /// The hash function of every tree of the instance and of their LM-OTS keys.
    pub fn hash(&self) -> LMSHash {
        self.lms.hash()
    }
}

impl Debug for HSSPublicKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let (lms, lmots) = (self.lms.lms_parameters().name(), self.lms.lmots_parameters().name());
        fmt_private_key(
            f,
            format_args!("HSSPublicKey<L={}, {lms}, {lmots}>", self.L),
            self.lms.T1(),
        )
    }
}

/// The same as `Debug`.
impl Display for HSSPublicKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        Debug::fmt(self, f)
    }
}

/// The next signed public key of an HSS signature (RFC 8554, Section 6.2): `S`, what is left
/// of the signature, as siglist\[i\], publist\[i\], publist\[i\] decoded and what follows them,
/// `key` being the key siglist\[i\] is to verify under and `hash` the hash function of the tree
/// at level 0.
///
/// This is the "LMS signature parsing routine that takes as input a string consisting of an LMS
/// signature with an arbitrary string appended to it" of Section 6.3. The signature's length is
/// that of `key`'s parameter sets, which Algorithm 6a requires its typecodes to name, and the
/// public key's that of its own LMS typecode.
#[allow(clippy::type_complexity)]
fn split_signed_public_key<'s>(
    key: &LMSPublicKey,
    hash: LMSHash,
    S: &'s [u8],
) -> Result<(&'s [u8], &'s [u8], LMSPublicKey, &'s [u8]), SignatureError> {
    const TOO_SHORT: SignatureError = SignatureError::LengthError("HSS signature: too short");
    let (sig, S) = S.split_at_checked(key.sig_len()).ok_or(TOO_SHORT)?;
    let pubtype = strTou32(S, 0).ok_or(TOO_SHORT)?;
    let lms = LMSParameters::from_typecode(pubtype).ok_or(SignatureError::DecodingError(
        "HSS signature: a public key is not of an LMS parameter set of SP 800-208",
    ))?;
    let (pub_bytes, S) = S.split_at_checked(lms.pk_len()).ok_or(TOO_SHORT)?;
    let pub_key = LMSPublicKey::from_bytes(pub_bytes)?;
    // SP 800-208, Section 4: "If the HSS instance has more than one level, then the hash
    // function used for the tree at level 0 shall be used for every LMS tree at every other
    // level."
    if pub_key.hash() != hash {
        return Err(SignatureError::DecodingError(
            "HSS signature: a tree's hash function is not that of the tree at level 0",
        ));
    }
    Ok((sig, pub_bytes, pub_key, S))
}

/// RFC 8554, Section 6.3, up to its last line: `S` is parsed and each signed public key in it is
/// verified, and the result is the last of them and siglist\[Nspk\], the message's signature
/// under it.
///
/// Not inlined, so that its frame and those of the verifications under it are released before
/// the message's own is begun.
///
/// # Errors
/// [`SignatureError::LengthError`] if `S` ends before its last part does or goes on after it;
/// [`SignatureError::DecodingError`] if Nspk + 1 is not L, a typecode in it is not the one the
/// key above it gives, a public key in it is not one or is of another hash function, or a q
/// is not a leaf of its tree; [`SignatureError::SignatureVerificationFailed`] if a signed
/// public key does not verify.
#[inline(never)]
pub(in crate::lms) fn hss_signed_keys<'s>(
    pub_: &HSSPublicKey,
    S: &'s [u8],
) -> Result<(LMSPublicKey, &'s [u8]), SignatureError> {
    // Nspk = strTou32(first four bytes of S)
    let Nspk =
        strTou32(S, 0).ok_or(SignatureError::LengthError("HSS signature: shorter than Nspk"))?;
    // "if Nspk+1 is not equal to the number of levels L in pub: return INVALID". L is at
    // least 1.
    if Nspk != pub_.L - 1 {
        return Err(SignatureError::DecodingError(
            "HSS signature: Nspk + 1 is not L of the public key",
        ));
    }
    let hash = pub_.hash();
    let siglist = &S[4..];

    // The whole of S is parsed before anything in it is verified, as Section 6.3 has it, so
    // that what is not an HSS signature under this key is refused for that, and without a
    // hash computed.
    let mut key = pub_.lms.clone();
    let mut rest = siglist;
    for _ in 0..Nspk {
        let (sig, _, pub_key, after) = split_signed_public_key(&key, hash, rest)?;
        parse_signature(&key, sig)?;
        (key, rest) = (pub_key, after);
    }
    parse_signature(&key, rest)?;

    // key = pub
    let mut key = pub_.lms.clone();
    let mut rest = siglist;
    // for (i = 0; i < Nspk; i = i + 1)
    for _ in 0..Nspk {
        // sig = siglist[i], msg = publist[i]
        let (sig, msg, pub_key, after) = split_signed_public_key(&key, hash, rest)?;
        // if (lms_verify(msg, key, sig) != VALID): return INVALID
        lms_verify(&key, msg, sig)?;
        // key = msg
        (key, rest) = (pub_key, after);
    }
    // return lms_verify(message, key, siglist[Nspk]), which is the caller's
    Ok((key, rest))
}

/// RFC 8554, Section 6.3. `HSS_MAX_SIG_LEN` is the length of the longest signature of any
/// parameter sets at eight levels.
impl OneShotVerifyingKey<HSS, HSS_MAX_SIG_LEN> for HSSPublicKey {
    /// # Errors
    /// [`SignatureError::SignatureVerificationFailed`] if the signature, or a signed public
    /// key in it, does not verify; [`SignatureError::LengthError`] if `sig` ends before its
    /// last part does or goes on after it; [`SignatureError::DecodingError`] if its Nspk + 1
    /// is not the key's L, a typecode in it is not the one the key above it gives, a public key
    /// in it is not one or is of another hash function than the tree at level 0, or a q is
    /// not a leaf of its tree.
    fn verify(&self, msg: &[u8], _ctx: (), sig: &[u8]) -> Result<(), SignatureError> {
        #[cfg(feature = "fips")]
        crate::lms::self_test::require_passed()?;
        check_max_len(sig, HSS_MAX_SIG_LEN)?;
        let (key, sig) = hss_signed_keys(self, sig)?;
        lms_verify(&key, msg, sig)
    }
}

/// RFC 8554, Section 6.3, with the message taken in pieces. The signed public keys of the
/// signature are verified where the verifier is made, and the message's own signature by the
/// worker's final.
impl SignatureFirstVerifyingKey<HSS, HSS_MAX_SIG_LEN> for HSSPublicKey {
    type SignatureFirstVerifier<'k> = HSSVerifier<'k>;

    /// # Errors
    /// As [`verify`](OneShotVerifyingKey::verify);
    /// [`SignatureError::SignatureVerificationFailed`] here is a signed public key's.
    fn create_verifier_for<'k>(
        &'k self,
        sig: &'k [u8],
        _ctx: (),
    ) -> Result<HSSVerifier<'k>, SignatureError> {
        #[cfg(feature = "fips")]
        crate::lms::self_test::require_passed()?;
        check_max_len(sig, HSS_MAX_SIG_LEN)?;
        let (key, sig) = hss_signed_keys(self, sig)?;
        LMSVerifier::begin(&key, sig).map(HSSVerifier)
    }
}

/// A verification of one HSS signature in progress: the worker of [`HSSPublicKey`]'s
/// [`SignatureFirstVerifyingKey`] role. It borrows the signature.
///
/// A worker is not `Clone`:
///
/// ```compile_fail,E0599
/// fn copy(verifier: bouncycastle_pqc::lms::HSSVerifier<'_>) {
///     let _ = verifier.clone();
/// }
/// ```
pub struct HSSVerifier<'k>(LMSVerifier<'k>);

/// The name is [`HSS`]'s and the strength that of the key's hash.
impl AlgorithmInfo for HSSVerifier<'_> {
    fn alg_name(&self) -> &'static str {
        HSS::ALG_NAME
    }

    fn max_security_strength(&self) -> SecurityStrength {
        self.0.max_security_strength()
    }
}

impl SignatureFirstVerifier for HSSVerifier<'_> {
    fn do_update(&mut self, msg_chunk: &[u8]) {
        #[cfg(feature = "fips")]
        crate::lms::self_test::assert_operational();
        self.0.update(msg_chunk);
    }

    fn finish_signature_verify(&mut self, _token: &FinishToken) -> Result<(), SignatureError> {
        #[cfg(feature = "fips")]
        crate::lms::self_test::check_operational()?;
        self.0.finish()
    }
}
