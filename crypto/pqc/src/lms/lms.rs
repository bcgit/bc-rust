//! LMS (RFC 8554, Section 5): the public key and signature verification, Algorithms 6 and 6a.

#![allow(non_snake_case)]

use crate::key_id::fmt_private_key;
use crate::lms::hash::H;
use crate::lms::lmots::{D_MESG, lmots_candidate};
use crate::lms::params::{
    I_LEN, LMOTSParameters, LMS_MAX_PK_LEN, LMS_MAX_SIG_LEN, LMSHash, LMSParameters, MAX_N,
};
use bouncycastle_core::errors::{KeyDecodingError, SignatureError};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::signature_key::{
    OneShotVerifyingKey, SignatureAlgorithm, SignatureFirstVerifyingKey,
};
use bouncycastle_core::traits::{Algorithm, AlgorithmInfo, FinishToken, SignatureFirstVerifier};
use bouncycastle_utils::ct::ct_eq_bytes;
use core::fmt::{self, Debug, Display, Formatter};

/// D_LEAF, "when computing the hash of the leaf of an LMS tree" (RFC 8554, Section 7.1).
const D_LEAF: [u8; 2] = [0x82, 0x82];
/// D_INTR, "when computing the hash of an interior node of an LMS tree".
const D_INTR: [u8; 2] = [0x83, 0x83];

/// The algorithm marker of LMS signature verification (RFC 8554, Section 5) under any parameter
/// set of SP 800-208: the set is the key's, read from its typecodes.
pub struct LMS;

/// The strength is the greatest of any parameter set; a key's own is
/// [`LMSHash::security_strength`] of its hash.
impl Algorithm for LMS {
    const ALG_NAME: &'static str = "LMS";
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_256bit;
}

/// LMS has no context input.
impl SignatureAlgorithm for LMS {
    type Context<'c> = ();
}

/// strTou32 of the four bytes of `bytes` at `at`, or `None` where it does not hold them.
pub(in crate::lms) fn strTou32(bytes: &[u8], at: usize) -> Option<u32> {
    let word = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_be_bytes(word.try_into().ok()?))
}

/// An LMS public key, `u32str(type) || u32str(otstype) || I || T[1]` (RFC 8554, Section 5.3),
/// of 24 + m bytes: 56 for a 256-bit hash and 48 for a 192-bit one. It verifies and does
/// nothing else; the library has no LMS private key.
///
/// `Debug` and `Display` show the two parameter sets and an identifier that is an XOR fold to
/// 20 bytes of T\[1\].
#[derive(Clone)]
pub struct LMSPublicKey {
    lms: &'static LMSParameters,
    lmots: &'static LMOTSParameters,
    I: [u8; I_LEN],
    /// T\[1\], the root of the tree, in the first m bytes; the rest is zero.
    T1: [u8; MAX_N],
}

impl LMSPublicKey {
    /// The key from its encoding (RFC 8554, Algorithm 6, steps 1 and 2).
    ///
    /// # Errors
    /// [`KeyDecodingError`] if either typecode is not a parameter set of SP 800-208, Section
    /// 4, if the two sets do not use the same hash function, which that section requires, or
    /// if `bytes` is not 24 + m bytes long.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, KeyDecodingError> {
        // Steps 1, 2a and 2b: pubtype and ots_typecode, where the key is at least eight bytes.
        let (Some(pubtype), Some(ots_typecode)) = (strTou32(bytes, 0), strTou32(bytes, 4)) else {
            return Err(KeyDecodingError("LMS public key: shorter than its typecodes"));
        };
        // Step 2c: m according to pubtype.
        let lms = LMSParameters::from_typecode(pubtype)
            .ok_or(KeyDecodingError("LMS public key: not an LMS parameter set of SP 800-208"))?;
        let lmots = LMOTSParameters::from_typecode(ots_typecode)
            .ok_or(KeyDecodingError("LMS public key: not an LM-OTS parameter set of SP 800-208"))?;
        // SP 800-208, Section 4: "the hash function used for the LMS system shall be the same
        // as the hash function used in the LM-OTS keys".
        if lms.hash() != lmots.hash() {
            return Err(KeyDecodingError("LMS public key: LMS and LM-OTS hash functions differ"));
        }
        // Step 2d.
        if bytes.len() != lms.pk_len() {
            return Err(KeyDecodingError("LMS public key: wrong length"));
        }
        // Steps 2e and 2f.
        let (I_bytes, T1_bytes) = bytes[8..].split_at(I_LEN);
        let mut I = [0u8; I_LEN];
        I.copy_from_slice(I_bytes);
        let mut T1 = [0u8; MAX_N];
        T1[..lms.m()].copy_from_slice(T1_bytes);
        Ok(Self { lms, lmots, I, T1 })
    }

    /// Writes the key's encoding to the front of `out`, which is zeroized first, and returns
    /// its length, [`encoded_len`](Self::encoded_len).
    pub fn encode_out(&self, out: &mut [u8; LMS_MAX_PK_LEN]) -> usize {
        out.fill(0);
        self.encode_into(out);
        self.encoded_len()
    }

    /// The key's encoding into the front of `out`, which is [`LMS_MAX_PK_LEN`] bytes.
    pub(in crate::lms) fn encode_into(&self, out: &mut [u8]) {
        out[..4].copy_from_slice(&self.lms.typecode().to_be_bytes());
        out[4..8].copy_from_slice(&self.lmots.typecode().to_be_bytes());
        out[8..8 + I_LEN].copy_from_slice(&self.I);
        out[8 + I_LEN..self.encoded_len()].copy_from_slice(self.T1());
    }

    /// T\[1\], the root of the tree: m bytes.
    pub(in crate::lms) fn T1(&self) -> &[u8] {
        &self.T1[..self.lms.m()]
    }

    /// The length of the key's encoding, 24 + m bytes.
    pub fn encoded_len(&self) -> usize {
        self.lms.pk_len()
    }

    /// The LMS parameter set of the key.
    pub fn lms_parameters(&self) -> &'static LMSParameters {
        self.lms
    }

    /// The LM-OTS parameter set of the key.
    pub fn lmots_parameters(&self) -> &'static LMOTSParameters {
        self.lmots
    }

    /// The hash function of the key's tree and of its LM-OTS keys.
    pub fn hash(&self) -> LMSHash {
        self.lms.hash()
    }

    /// The length of a signature under this key: 12 + n * (p + 1) + m * h bytes (RFC 8554,
    /// Algorithm 6a, step 2i).
    pub fn sig_len(&self) -> usize {
        8 + self.lmots.sig_len() + self.lms.m() * self.lms.h()
    }
}

impl PartialEq for LMSPublicKey {
    fn eq(&self, other: &Self) -> bool {
        // `&`, not `&&`: every field is compared whatever the first finds.
        (self.lms == other.lms)
            & (self.lmots == other.lmots)
            & ct_eq_bytes(&self.I, &other.I)
            & ct_eq_bytes(&self.T1, &other.T1)
    }
}
impl Eq for LMSPublicKey {}

impl Debug for LMSPublicKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let (lms, lmots) = (self.lms.name(), self.lmots.name());
        fmt_private_key(f, format_args!("LMSPublicKey<{lms}, {lmots}>"), self.T1())
    }
}

/// The same as `Debug`.
impl Display for LMSPublicKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        Debug::fmt(self, f)
    }
}

/// RFC 8554, Algorithm 6a, steps 1 and 2, with Algorithm 4b's steps 1 and 2 for the LM-OTS
/// signature inside: `signature`, which is to be the whole of an LMS signature under `key`,
/// as (q, C, y, path).
///
/// The lengths are those of the key's parameter sets, which the signature's typecodes must
/// name (steps 2c and 2g), so each part is n, n * p and m * h bytes.
pub(in crate::lms) fn parse_signature<'s>(
    key: &LMSPublicKey,
    signature: &'s [u8],
) -> Result<(u32, &'s [u8], &'s [u8], &'s [u8]), SignatureError> {
    const TOO_SHORT: SignatureError = SignatureError::LengthError("LMS signature: too short");
    let (lms, lmots) = (key.lms, key.lmots);
    let n = lmots.n();
    // Steps 1, 2a and 2b: q and otssigtype, where the signature is at least eight bytes.
    let q = strTou32(signature, 0).ok_or(TOO_SHORT)?;
    let otssigtype = strTou32(signature, 4).ok_or(TOO_SHORT)?;
    // Step 2c, which is also Algorithm 4b's step 2b.
    if otssigtype != lmots.typecode() {
        return Err(SignatureError::DecodingError(
            "LMS signature: not the LM-OTS parameter set of the public key",
        ));
    }
    // Steps 2d to 2f: the LM-OTS signature is bytes 4 through 7 + n * (p + 1), and sigtype
    // the four after it.
    let sigtype_at = 4 + lmots.sig_len();
    let sigtype = strTou32(signature, sigtype_at).ok_or(TOO_SHORT)?;
    // Step 2g.
    if sigtype != lms.typecode() {
        return Err(SignatureError::DecodingError(
            "LMS signature: not the LMS parameter set of the public key",
        ));
    }
    // Step 2i: "If q >= 2^h or the signature is not exactly 12 + n * (p + 1) + m * h bytes
    // long, return INVALID."
    if signature.len() != key.sig_len() {
        return Err(SignatureError::LengthError(
            "LMS signature: not the length its parameter sets give",
        ));
    }
    if q >= 1 << lms.h() {
        return Err(SignatureError::DecodingError("LMS signature: q is not a leaf of the tree"));
    }
    // Algorithm 4b, steps 2d and 2e, and Algorithm 6a, step 2j.
    let (lmots_signature, path) = signature[4..].split_at(lmots.sig_len());
    let (C, y) = lmots_signature[4..].split_at(n);
    Ok((q, C, y, &path[4..]))
}

/// A verification of one LMS signature in progress: the worker of [`LMSPublicKey`]'s
/// [`SignatureFirstVerifyingKey`] role. It borrows the signature.
///
/// A worker is not `Clone`:
///
/// ```compile_fail,E0599
/// fn copy(verifier: bouncycastle_pqc::lms::LMSVerifier<'_>) {
///     let _ = verifier.clone();
/// }
/// ```
pub struct LMSVerifier<'k> {
    key: LMSPublicKey,
    q: u32,
    y: &'k [u8],
    path: &'k [u8],
    /// Q of Algorithm 4b, step 3, after I || u32str(q) || u16str(D_MESG) || C and what of the
    /// message has been given.
    Q: H,
}

impl<'k> LMSVerifier<'k> {
    /// Begins the verification of `signature` under `key`: RFC 8554, Algorithm 6a, steps 1 and
    /// 2, and the start of Algorithm 4b's Q.
    ///
    /// # Errors
    /// [`SignatureError::LengthError`] if `signature` is not as long as the key's parameter
    /// sets make a signature; [`SignatureError::DecodingError`] if its typecodes are not the
    /// key's or its q is not below 2^h.
    pub(in crate::lms) fn begin(
        key: &LMSPublicKey,
        signature: &'k [u8],
    ) -> Result<Self, SignatureError> {
        let (q, C, y, path) = parse_signature(key, signature)?;
        // Q = H(I || u32str(q) || u16str(D_MESG) || C || message)
        let mut Q = H::new(key.hash());
        Q.update(&key.I);
        Q.update(&q.to_be_bytes());
        Q.update(&D_MESG);
        Q.update(C);
        Ok(Self { key: key.clone(), q, y, path, Q })
    }

    /// Absorbs the next part of the message.
    pub(in crate::lms) fn update(&mut self, message: &[u8]) {
        self.Q.update(message);
    }

    /// RFC 8554, Algorithm 6a, steps 3 to 5, and Algorithm 6, step 4: whether the signature is
    /// one of the message absorbed. The worker is finished and is not used again.
    pub(in crate::lms) fn finish(&mut self) -> Result<(), SignatureError> {
        let (lms, I) = (self.key.lms, &self.key.I);
        let (n, m, h) = (self.key.lmots.n(), lms.m(), lms.h());
        let mut Q = [0u8; MAX_N];
        self.Q.finish_into(&mut Q[..n]);
        // Step 3: Kc, by Algorithm 4b.
        let mut Kc = [0u8; MAX_N];
        lmots_candidate(self.key.lmots, I, self.q, &Q[..n], self.y, &mut Kc);

        // Step 4: the candidate LMS root value Tc.
        // node_num = 2^h + q, which is below 2^26.
        let mut node_num = (1u32 << h) + self.q;
        // tmp = H(I || u32str(node_num) || u16str(D_LEAF) || Kc)
        let mut tmp = [0u8; MAX_N];
        let mut hash = H::new(lms.hash());
        hash.update(I);
        hash.update(&node_num.to_be_bytes());
        hash.update(&D_LEAF);
        hash.update(&Kc[..n]);
        hash.finish_into(&mut tmp[..m]);
        // while (node_num > 1), with i = i + 1: the h m-byte values of path in turn, node_num
        // being below 2^(h+1) and halved for each.
        for path_i in self.path.chunks_exact(m) {
            let mut hash = H::new(lms.hash());
            hash.update(I);
            hash.update(&(node_num / 2).to_be_bytes());
            hash.update(&D_INTR);
            if node_num % 2 == 1 {
                // tmp = H(I||u32str(node_num/2)||u16str(D_INTR)||path[i]||tmp)
                hash.update(path_i);
                hash.update(&tmp[..m]);
            } else {
                // tmp = H(I||u32str(node_num/2)||u16str(D_INTR)||tmp||path[i])
                hash.update(&tmp[..m]);
                hash.update(path_i);
            }
            hash.finish_into(&mut tmp[..m]);
            node_num /= 2;
        }
        // Algorithm 6, step 4: "If Tc is equal to T[1], return VALID; otherwise, return
        // INVALID."
        if ct_eq_bytes(&tmp[..m], self.key.T1()) {
            Ok(())
        } else {
            Err(SignatureError::SignatureVerificationFailed)
        }
    }
}

/// RFC 8554, Algorithm 6: whether `signature` is an LMS signature of `message` under `key`.
///
/// Not inlined, so that the verifier is in no frame but this one, and matched where `?` would
/// move it, 528 bytes, once more.
#[inline(never)]
pub(in crate::lms) fn lms_verify(
    key: &LMSPublicKey,
    message: &[u8],
    signature: &[u8],
) -> Result<(), SignatureError> {
    match LMSVerifier::begin(key, signature) {
        Ok(mut verifier) => {
            verifier.update(message);
            verifier.finish()
        }
        Err(error) => Err(error),
    }
}

/// Where the trait gives a signature longer than `SIG_LEN` its own error.
pub(in crate::lms) fn check_max_len(sig: &[u8], max: usize) -> Result<(), SignatureError> {
    if sig.len() > max {
        return Err(SignatureError::LengthError("signature is longer than any of the algorithm"));
    }
    Ok(())
}

/// RFC 8554, Algorithm 6. `LMS_MAX_SIG_LEN` is the length of the longest signature of any
/// parameter set; a key's own is [`LMSPublicKey::sig_len`].
impl OneShotVerifyingKey<LMS, LMS_MAX_SIG_LEN> for LMSPublicKey {
    /// # Errors
    /// [`SignatureError::SignatureVerificationFailed`] if the signature does not verify;
    /// [`SignatureError::LengthError`] if `sig` is not as long as the key's parameter sets
    /// make a signature; [`SignatureError::DecodingError`] if its typecodes are not the key's
    /// or its q is not a leaf of the tree.
    fn verify(&self, msg: &[u8], _ctx: (), sig: &[u8]) -> Result<(), SignatureError> {
        #[cfg(feature = "fips")]
        crate::lms::self_test::require_passed()?;
        check_max_len(sig, LMS_MAX_SIG_LEN)?;
        lms_verify(self, msg, sig)
    }
}

/// RFC 8554, Algorithm 6, with the message taken in pieces: Q covers the signature's C before
/// it.
impl SignatureFirstVerifyingKey<LMS, LMS_MAX_SIG_LEN> for LMSPublicKey {
    type SignatureFirstVerifier<'k> = LMSVerifier<'k>;

    /// # Errors
    /// As [`verify`](OneShotVerifyingKey::verify), but for
    /// [`SignatureError::SignatureVerificationFailed`], which is the worker's final's.
    fn create_verifier_for<'k>(
        &'k self,
        sig: &'k [u8],
        _ctx: (),
    ) -> Result<LMSVerifier<'k>, SignatureError> {
        #[cfg(feature = "fips")]
        crate::lms::self_test::require_passed()?;
        check_max_len(sig, LMS_MAX_SIG_LEN)?;
        LMSVerifier::begin(self, sig)
    }
}

/// The name is [`LMS`]'s and the strength that of the key's hash.
impl AlgorithmInfo for LMSVerifier<'_> {
    fn alg_name(&self) -> &'static str {
        LMS::ALG_NAME
    }

    fn max_security_strength(&self) -> SecurityStrength {
        self.key.hash().security_strength()
    }
}

impl SignatureFirstVerifier for LMSVerifier<'_> {
    fn do_update(&mut self, msg_chunk: &[u8]) {
        #[cfg(feature = "fips")]
        crate::lms::self_test::assert_operational();
        self.update(msg_chunk);
    }

    fn finish_signature_verify(&mut self, _token: &FinishToken) -> Result<(), SignatureError> {
        #[cfg(feature = "fips")]
        crate::lms::self_test::check_operational()?;
        self.finish()
    }
}
