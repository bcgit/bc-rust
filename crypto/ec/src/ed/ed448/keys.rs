//! The Ed448 key objects, the algorithm markers, the Ed448ph views of the keys and the
//! signature roles over them.

use super::point::PublicPoint;
use super::scheme::{self, CONTEXT_MAX_LEN, ExpandedKey, PK_LEN, PREHASH_LEN, SIG_LEN, SK_LEN};
use bouncycastle_core::errors::{KeyDecodingError, KeyMaterialError, RNGError, SignatureError};
use bouncycastle_core::key_id::fmt_private_key;
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::signature_key::{
    DeterministicOneShotSigningKey, DeterministicSigningKey, OneShotVerifyingKey,
    SignatureAlgorithm, SignatureFirstVerifyingKey, VerifyingKey, sign_out_with_signer,
    verify_with_verifier,
};
use bouncycastle_core::traits::{
    Algorithm, AlgorithmOID, FinishToken, Hash, PrivateKey, PublicKey, RNG, SignatureFirstVerifier,
    SignatureSigner, SignatureVerifier,
};
use bouncycastle_digest::sha3::SHAKE256;
use bouncycastle_utils::ct::ct_eq_bytes;
use bouncycastle_utils::secret::Secret;
use bouncycastle_utils::stack_wipe::in_wiped_frame_scaled;
use core::fmt::{self, Debug, Display, Formatter};

/// String name of the Ed448 algorithm.
pub const ED448_NAME: &str = "Ed448";
/// String name of the Ed448ph algorithm.
pub const ED448PH_NAME: &str = "Ed448ph";

/// Ed448 (RFC 8032 Section 5.2), the algorithm that signs the message itself, and the
/// algorithm of [`Ed448PrivateKey`] and [`Ed448PublicKey`]. It takes the whole message at
/// once, so the keys implement only the one-shot roles: [`DeterministicOneShotSigningKey`] and
/// [`OneShotVerifyingKey`].
///
/// Unlike Ed25519, it takes a context, of at most [`CONTEXT_MAX_LEN`] octets and empty by
/// default (RFC 8032 Section 5.2: "Value of context is set by signer and verifier (maximum of
/// 255 octets; the default is empty string) and has to match octet by octet for verification
/// to be successful"): a context longer than that is a
/// [`SignatureError::LengthError`] from signing and from verification.
pub struct Ed448;

impl Algorithm for Ed448 {
    const ALG_NAME: &'static str = ED448_NAME;
    // RFC 8032 Section 8.5: "Ed448 and Ed448ph have the strength of 224". SecurityStrength
    // has no 224-bit level, so the algorithm is classed at the highest level that does not
    // exceed it, as X448 is.
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_192bit;
}

impl SignatureAlgorithm for Ed448 {
    type Context<'c> = &'c [u8];
}

/// `id-Ed448` (RFC 8410 Section 3), which identifies the public key, the private key and the
/// signature alike. [`Ed448ph`] has none: RFC 8410 Section 1 "does not provide the
/// conventions needed for the prehash versions of the signature algorithm".
impl AlgorithmOID for Ed448 {
    const OID: &'static [u32] = &[1, 3, 101, 113];
    const OID_DER: &'static [u8] = &[0x06, 0x03, 0x2B, 0x65, 0x71];
}

/// Ed448ph (RFC 8032 Section 5.2), the algorithm that signs `SHAKE256(x, 64)`, the first 64
/// octets of SHAKE256 of the message, under a context of at most [`CONTEXT_MAX_LEN`] octets
/// that is empty by default. Its keys are [`Ed448phPrivateKey`] and [`Ed448phPublicKey`], the
/// views [`Ed448PrivateKey::as_prehash`] and [`Ed448PublicKey::as_prehash`] give of an Ed448
/// key. The message can arrive in pieces, so they implement the streaming roles,
/// [`DeterministicSigningKey`] and [`VerifyingKey`], and the one-shot roles with them.
///
/// An Ed448ph signature is not an Ed448 signature of the message or of its digest, and the
/// other way round.
#[allow(non_camel_case_types)]
pub struct Ed448ph;

impl Algorithm for Ed448ph {
    const ALG_NAME: &'static str = ED448PH_NAME;
    // As [`Ed448`]: 224 bits in RFC 8032 Section 8.5, classed at 192.
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_192bit;
}

impl SignatureAlgorithm for Ed448ph {
    type Context<'c> = &'c [u8];
}

/// What the stack wipe overwrites, in 64-bit words, after the trait's `from_bytes` and `clone`
/// build a key in a frame of their own, which the move out of it would otherwise leave holding
/// a copy: 768 bytes. `dev_scripts/ecdsa_stack_harness` passes with 256 bytes wiped and fails
/// with 192 (x86-64 release builds, rustc 1.97 and 1.88).
const BY_VALUE_STACK_WORDS: usize = 96;

/// The same after [`keygen`], whose frame holds the key pair: 1536 bytes. The harness passes
/// with 640 bytes wiped and fails with 576 (x86-64, rustc 1.88, 1.100 and 1.101, the wipe's
/// margin at 0).
///
/// With the `fips` feature it is the wipe after [`keygen_out`] as well, where it covers the
/// public key computed for the pair-wise consistency test and handed back from it. The test
/// runs in a wiped frame of its own (`PCT_STACK_WORDS` in `self_test`), so one size holds for
/// both builds: with `fips` the harness passes with 832 bytes wiped and fails with 768 (640 and
/// 576 with rustc 1.100 and 1.101).
const KEYGEN_STACK_WORDS: usize = 192;

/// The least security strength of the RNG a key is generated from. FIPS 186-5 Appendix A.2.3
/// takes the private key "from an approved DRBG (as specified in SP 800-90A [16]) with a
/// security strength of requested_security_strength or more", where
/// requested_security_strength is "224 bits of security strength for Ed448". An RNG states its
/// strength as a [`SecurityStrength`], which has no 224-bit level, so the least that is 224
/// bits or more is 256. It is not the strength of the key, which is
/// [`Ed448::MAX_SECURITY_STRENGTH`].
const KEYGEN_RNG_STRENGTH: SecurityStrength = SecurityStrength::_256bit;

/// The gate of a function that makes a key, a signature or a verification: with the `fips`
/// feature, the Ed448 self-test has passed, run here if it has not run. Ed448ph's too, which
/// the same self-test covers.
///
/// # Errors
/// With the `fips` feature, `SignatureError::SelfTestNotPassed` if the gate refuses.
#[inline(always)]
fn admit() -> Result<(), SignatureError> {
    #[cfg(feature = "fips")]
    super::self_test::require_passed().map_err(SignatureError::SelfTestNotPassed)?;
    Ok(())
}

/// [`admit`] for the decoding of a private key, whose error carries a message only.
///
/// # Errors
/// With the `fips` feature, [`KeyDecodingError`] if the gate refuses.
#[inline(always)]
fn admit_decoding() -> Result<(), KeyDecodingError> {
    #[cfg(feature = "fips")]
    super::self_test::require_passed()
        .map_err(|_| KeyDecodingError(crate::service_gate::NOT_OPERATIONAL))?;
    Ok(())
}

/// Generates a key pair from `rng`, which must offer 256 bits of security strength, the least
/// level of [`SecurityStrength`] at or above the 224 bits FIPS 186-5 Appendix A.2.3 asks of the
/// DRBG: the 57 octets it draws are the private key (RFC 8032 Section 5.2.5).
///
/// [`keygen_out`] into a key you hold, moved out of this frame; a move wipes nothing (the
/// module's Security Considerations). With the `fips` feature, the public key returned is the one
/// the pair-wise consistency test checked.
///
/// # Errors
/// [`SignatureError::RNGError`] if the RNG offers less than 256 bits or fails to deliver;
/// [`SignatureError::ComputationFault`] if the computed public key fails its check, which no input
/// causes; [`SignatureError::KeyGenError`] if the octets drawn are a private key this module
/// refuses ([`Ed448PrivateKey`]), which is not known to happen. The generation is not retried.
/// With the `fips` feature, as [`keygen_out`].
pub(crate) fn keygen(
    rng: &mut dyn RNG,
) -> Result<(Ed448PublicKey, Ed448PrivateKey), SignatureError> {
    in_wiped_frame_scaled::<u64, 0, KEYGEN_STACK_WORDS, _>(|| {
        let mut sk = Ed448PrivateKey::zeroized();
        let pk = match keygen_tested(rng, &mut sk)? {
            Some(pk) => pk,
            None => sk.pub_key_ungated()?,
        };
        Ok((pk, sk))
    })
}

/// Generates a private key into `sk`, a key you hold: the RNG, which must offer 256 bits of
/// security strength as for [`keygen`], writes the 57 octets straight into the key, which is
/// expanded where it sits, so no copy of it is staged on the way. The public key is read from
/// the key afterwards with [`sk.pub_key()`](Ed448PrivateKey::pub_key), which cannot fail once
/// this has returned `Ok`. `sk` is zeroized first and left so on every error.
///
/// With the `fips` feature, nothing is drawn until the Ed448 self-test has passed, and the new
/// pair then passes the pair-wise consistency test of FIPS 140-3 IG 10.3.A Additional Comment 1,
/// a signature under the private key that verifies under the public key, before this returns.
///
/// # Errors
/// As [`keygen`], and with the `fips` feature, `SignatureError::SelfTestNotPassed` if the Ed448
/// self-test, which this runs if it has not run, has not passed, or the module is in the error
/// state; and [`SignatureError::ConsistencyCheckFailed`] if the new pair fails its pair-wise
/// consistency test, which puts the module in the error state.
pub(crate) fn keygen_out(
    rng: &mut dyn RNG,
    sk: &mut Ed448PrivateKey,
) -> Result<(), SignatureError> {
    // The public key the pair-wise consistency test checked is dropped here: its point is no
    // output of this, and is not left on the stack.
    #[cfg(feature = "fips")]
    return in_wiped_frame_scaled::<u64, 0, KEYGEN_STACK_WORDS, _>(|| {
        keygen_tested(rng, sk).map(|_| ())
    });
    #[cfg(not(feature = "fips"))]
    keygen_tested(rng, sk).map(|_| ())
}

/// [`keygen_out`], returning the public key the pair-wise consistency test checked if one ran,
/// so that [`keygen`] returns that key rather than a second decoding of it.
pub(super) fn keygen_tested(
    rng: &mut dyn RNG,
    sk: &mut Ed448PrivateKey,
) -> Result<Option<Ed448PublicKey>, SignatureError> {
    sk.clear();
    // The gate of the `fips` feature, before the strength check and the draw.
    admit()?;
    if rng.security_strength() < KEYGEN_RNG_STRENGTH {
        return Err(RNGError::SecurityStrengthInsufficientForAlgorithm.into());
    }
    if let Err(e) = crate::rng_draw::fill_bytes(rng, &mut *sk.private_key) {
        sk.clear();
        return Err(e.into());
    }
    if let Err(e) = sk.expanded.expand(&sk.private_key) {
        sk.clear();
        return Err(e);
    }
    #[cfg(feature = "fips")]
    {
        // A key just expanded has a public key.
        let pk = match sk.pub_key_ungated() {
            Ok(pk) => pk,
            Err(e) => {
                sk.clear();
                return Err(e);
            }
        };
        accept_generated(sk, &pk)?;
        Ok(Some(pk))
    }
    #[cfg(not(feature = "fips"))]
    Ok(None)
}

/// The last step of [`keygen_out`] with the `fips` feature: the pair-wise consistency test on the
/// pair it generated. Apart from it so that a test can hand it a pair that does not belong
/// together, which `keygen_out` never makes, and see `keygen_out`'s own failure path: the pair
/// refused, `sk` zeroized, and the module in the error state.
#[cfg(feature = "fips")]
pub(super) fn accept_generated(
    sk: &mut Ed448PrivateKey,
    pk: &Ed448PublicKey,
) -> Result<(), SignatureError> {
    let result = super::self_test::pairwise_consistency_test(sk, pk);
    if result.is_err() {
        sk.clear();
    }
    result
}

/// Checks that `pk` is the public key of `sk`.
///
/// # Errors
/// [`SignatureError::ConsistencyCheckFailed`] if it is not;
/// [`KeyMaterialError::ActingOnZeroizedKey`] for a private key that was never filled
/// ([`Ed448PrivateKey::zeroized`]). With the `fips` feature,
/// `SignatureError::SelfTestNotPassed` if the Ed448 self-test has not passed.
pub fn keypair_consistency_check(
    pk: &Ed448PublicKey,
    sk: &Ed448PrivateKey,
) -> Result<(), SignatureError> {
    admit()?;
    sk.check_filled()?;
    // Both sides are public keys, so the comparison need not be constant time.
    if pk.encode() == *sk.expanded.public_key() {
        Ok(())
    } else {
        Err(SignatureError::ConsistencyCheckFailed)
    }
}

/// An Ed448 private key: the 57 octets of RFC 8032 Section 5.2.5, with the secret scalar, the
/// prefix and the public key derived from them.
///
/// RFC 8032 takes any 57 octets. This module refuses those whose derived scalar is four times
/// the group order, the one scalar the derivation can give whose public key is the neutral
/// element, under which anyone can sign. Finding such octets is finding a SHAKE256 preimage,
/// and none are known.
///
/// The derivation runs once, when the key is generated or decoded, so signing does not repeat
/// it. Everything secret is wiped when the key is dropped, and `Debug` shows only the type and an
/// identifier of the public key.
///
/// It is a key of [`Ed448`], the algorithm `id-Ed448` names (RFC 8410 Section 3), and signs a
/// whole message through [`DeterministicOneShotSigningKey`]. The same octets sign with
/// [`Ed448ph`] through the view [`as_prehash`](Self::as_prehash) gives. The key itself has no
/// streaming signer:
///
/// ```compile_fail,E0599
/// use bouncycastle_core::signature_key::DeterministicSigningKey;
/// use bouncycastle_ec::ed448::Ed448PrivateKey;
///
/// fn signer(sk: &Ed448PrivateKey) {
///     let _ = sk.create_signer_deterministic(b"");
/// }
/// ```
pub struct Ed448PrivateKey {
    /// The private key as RFC 8032 has it, kept for the encoding.
    private_key: Secret<[u8; SK_LEN]>,
    /// What signing uses: RFC 8032 Section 5.2.6, step 1, done ahead, and the public key.
    expanded: ExpandedKey,
}

impl Ed448PrivateKey {
    /// The all-zero key: the key `Ed448PrivateKey::generate_out` writes into, so that the private key is drawn
    /// where it will live and never moved. It is not a generated key: until `keygen_out` fills
    /// it, it has no public key and signs nothing
    /// ([`KeyMaterialError::ActingOnZeroizedKey`]), and it is equal to no key that was
    /// generated or decoded.
    ///
    /// # 🚨 Security Considerations 🚨
    ///
    /// The encoding of this key is not refused, the encoding methods having no error to give:
    /// it is 57 zero octets, which decode as a working key anyone can compute. Do not store or
    /// send the encoding of a key whose generation failed.
    pub fn zeroized() -> Self {
        Self { private_key: Secret::new(), expanded: ExpandedKey::zeroized() }
    }

    /// Back to the all-zero key, everything secret wiped.
    fn clear(&mut self) {
        self.private_key.zeroize();
        self.expanded.clear();
    }

    /// Refuses a key that was never generated or decoded.
    fn check_filled(&self) -> Result<(), SignatureError> {
        if self.expanded.is_filled() {
            Ok(())
        } else {
            Err(KeyMaterialError::ActingOnZeroizedKey.into())
        }
    }

    /// Decodes the 57 octets of a private key into `sk`, a key you hold: they are copied
    /// straight into the key, which is expanded where it sits, so this module stages no copy
    /// on the way, where the trait's [`from_bytes`](PrivateKey::from_bytes) moves the key it
    /// returns. The SHAKE256 that expands the key is moved once on the way, and may leave
    /// part of what it absorbed behind (the module's Security Considerations).
    /// `sk` is zeroized first and left so on every error.
    ///
    /// # Errors
    /// As [`from_bytes`](PrivateKey::from_bytes).
    pub fn from_bytes_out(bytes: &[u8], sk: &mut Self) -> Result<(), KeyDecodingError> {
        sk.clear();
        // The gate of the `fips` feature, before the length check: decoding runs the hash and
        // derives the public key.
        admit_decoding()?;
        Self::fill_from_bytes(bytes, sk)
    }

    /// [`Self::from_bytes_out`] after its gate, into a key that is zeroized. The self-test of the
    /// `fips` feature decodes its key with it.
    pub(super) fn fill_from_bytes(bytes: &[u8], sk: &mut Self) -> Result<(), KeyDecodingError> {
        if bytes.len() != SK_LEN {
            return Err(KeyDecodingError("An Ed448 private key must be 57 bytes"));
        }
        sk.private_key.copy_from_slice(bytes);
        match sk.expanded.expand(&sk.private_key) {
            Ok(()) => Ok(()),
            // The key whose public key is the neutral element.
            Err(SignatureError::KeyGenError(reason)) => {
                sk.clear();
                Err(KeyDecodingError(reason))
            }
            // The fault path of key expansion; this trait's error carries no other kind.
            Err(_) => {
                sk.clear();
                Err(KeyDecodingError("Ed448: a computed point failed its check"))
            }
        }
    }

    /// The public key (RFC 8032 Section 5.2.5). It was computed when this key was made; this
    /// puts it in the form verification uses, at the cost of a square root in the field, with
    /// no scalar multiplication.
    ///
    /// # Errors
    /// [`KeyMaterialError::ActingOnZeroizedKey`] for a key that was never filled
    /// ([`zeroized`](Self::zeroized)).
    pub fn pub_key(&self) -> Result<Ed448PublicKey, SignatureError> {
        admit()?;
        self.pub_key_ungated()
    }

    /// [`pub_key`](Self::pub_key) without the gate of the `fips` feature, for key generation,
    /// which has passed it.
    pub(super) fn pub_key_ungated(&self) -> Result<Ed448PublicKey, SignatureError> {
        // `None` is the unfilled key: the stored encoding of a filled one always decodes.
        let point = self.expanded.public_point().ok_or(KeyMaterialError::ActingOnZeroizedKey)?;
        Ok(Ed448PublicKey { point })
    }

    /// Signs `msg` under `ctx` into `output`, which the caller has cleared, without the gate of the
    /// `fips` feature: for the signing roles, which have passed it, and that feature's self-test
    /// and pair-wise consistency test.
    pub(super) fn sign_ungated(
        &self,
        msg: &[u8],
        ctx: &[u8],
        output: &mut [u8; SIG_LEN],
    ) -> Result<(), SignatureError> {
        self.check_filled()?;
        // `sign` checks the length of the context.
        scheme::sign(&self.expanded, ctx, msg, output)
    }

    /// The pre-hash form of this key, an [`Ed448ph`] signing key. The view borrows the key; no
    /// key material is copied or moved.
    pub fn as_prehash(&self) -> Ed448phPrivateKey<'_> {
        Ed448phPrivateKey { sk: self }
    }
}

/// The key's type and the identifier of its public key
/// ([`bouncycastle_core::key_id::public_key_id`] of its encoding); nothing of the private key.
/// A key never filled shows `no key`. No hash is run and no gate of the `fips` feature passed,
/// so a key can be printed in every state of the FIPS 140-3 module.
impl core::fmt::Debug for Ed448PrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // The stored encoding, not `pub_key()`: no gate of the `fips` feature is in the way, so
        // the key shows its identifier in every state of the module.
        let public = self.expanded.is_filled().then(|| self.expanded.public_key());
        fmt_private_key(f, "Ed448PrivateKey", public.map(|pk| pk.as_slice()))
    }
}

/// The encoding is the 57 octets of the private key as RFC 8032 Section 5.2.5 defines it (the
/// "seed" of some other libraries), not the scalar derived from it.
impl PrivateKey<SK_LEN> for Ed448PrivateKey {
    /// The private key as a plain array, the trait's contract; prefer `encode_out` into a
    /// buffer you own, since the array is moved out unwiped.
    ///
    /// # Panics
    /// With the `fips` feature, if the FIPS 140-3 module is not operational; see
    /// [the `fips` feature](super#the-fips-feature).
    fn encode(&self) -> [u8; SK_LEN] {
        crate::service_gate::require(Ed448::ALG_NAME);
        *self.private_key
    }

    /// The private key into `out`, which is zeroized first.
    ///
    /// # Panics
    /// With the `fips` feature, if the FIPS 140-3 module is not operational; see
    /// [the `fips` feature](super#the-fips-feature).
    fn encode_out(&self, out: &mut [u8; SK_LEN]) -> usize {
        out.fill(0);
        crate::service_gate::require(Ed448::ALG_NAME);
        *out = *self.private_key;
        SK_LEN
    }

    /// Decoding derives the public key, which costs a fixed-base scalar multiplication.
    ///
    /// # Errors
    /// [`KeyDecodingError`] if `bytes` is not 57 octets; if they are a key this module refuses
    /// (see the type), which no known octets are; or if the computed public key fails its
    /// check, which no input causes.
    fn from_bytes(bytes: &[u8]) -> Result<Self, KeyDecodingError> {
        // The gate of `from_bytes_out`, above the wiped frame.
        admit_decoding()?;
        in_wiped_frame_scaled::<u64, 0, BY_VALUE_STACK_WORDS, _>(|| {
            let mut sk = Self::zeroized();
            Self::fill_from_bytes(bytes, &mut sk)?;
            Ok(sk)
        })
    }
}

/// `clone` returns the copy by value, and a move wipes nothing (the module's Security
/// Considerations); `clone_from` copies field by field into a key you hold.
impl Clone for Ed448PrivateKey {
    fn clone(&self) -> Self {
        in_wiped_frame_scaled::<u64, 0, BY_VALUE_STACK_WORDS, _>(|| {
            let mut sk = Self::zeroized();
            sk.clone_from(self);
            sk
        })
    }

    fn clone_from(&mut self, source: &Self) {
        self.private_key.copy_from_slice(&*source.private_key);
        self.expanded.copy_from(&source.expanded);
    }
}

/// Constant-time comparison of the private keys. A key that was never filled equals only
/// another such key.
impl PartialEq for Ed448PrivateKey {
    fn eq(&self, other: &Self) -> bool {
        // The public keys add the filled state to the comparison (an unfilled key and the key
        // decoded from 57 zero octets hold the same octets); they are public.
        ct_eq_bytes(&*self.private_key, &*other.private_key)
            & (self.expanded.public_key() == other.expanded.public_key())
    }
}

impl Eq for Ed448PrivateKey {}

/// An Ed448 public key, fully validated: a point of the curve in the prime-order subgroup,
/// and not the neutral element.
///
/// It is a key of [`Ed448`], and verifies over a whole message through
/// [`OneShotVerifyingKey`]; the view [`as_prehash`](Self::as_prehash) gives verifies
/// [`Ed448ph`] signatures. The key itself has no streaming verifier:
///
/// ```compile_fail,E0599
/// use bouncycastle_core::signature_key::VerifyingKey;
/// use bouncycastle_ec::ed448::Ed448PublicKey;
///
/// fn verifier(pk: &Ed448PublicKey) {
///     let _ = pk.create_verifier(b"");
/// }
/// ```
///
/// The validation is done once, by [`from_bytes`](PublicKey::from_bytes), and costs about one
/// variable-time scalar multiplication by the group order, comparable to verifying a signature;
/// verification under a key that exists does not repeat it. Keep the key object rather than
/// its encoding where one key verifies many signatures. The key of an
/// [`Ed448PrivateKey`] comes from [`Ed448PrivateKey::pub_key`] or `Ed448PrivateKey::generate` without that cost.
#[derive(Clone)]
pub struct Ed448PublicKey {
    point: PublicPoint,
}

impl Ed448PublicKey {
    /// Verifies `sig` over `msg` under `ctx` without the gate of the `fips` feature, as
    /// [`Ed448PrivateKey::sign_ungated`] signs.
    pub(super) fn verify_ungated(
        &self,
        msg: &[u8],
        ctx: &[u8],
        sig: &[u8],
    ) -> Result<(), SignatureError> {
        // The context first, so that one that is too long is that error whatever the signature.
        scheme::check_context(ctx)?;
        scheme::verify(signature_octets(sig)?, &self.point, ctx, msg)
    }

    /// The pre-hash form of this key, an [`Ed448ph`] verifying key. The view borrows the key and
    /// copies nothing.
    pub fn as_prehash(&self) -> Ed448phPublicKey<'_> {
        Ed448phPublicKey { pk: self }
    }
}

/// The encoding is the 57 octets of RFC 8032 Section 5.2.5: the y-coordinate, little-endian,
/// in the first 56, and the sign of x in the top bit of the last.
impl PublicKey<PK_LEN> for Ed448PublicKey {
    fn encode(&self) -> [u8; PK_LEN] {
        let mut out = [0u8; PK_LEN];
        self.point.encode(&mut out);
        out
    }

    fn encode_out(&self, out: &mut [u8; PK_LEN]) -> usize {
        self.point.encode(out);
        PK_LEN
    }

    /// Decodes and fully validates a public key: the octets must be the canonical encoding of
    /// a point of the curve (RFC 8032 Section 5.2.3), and the point must have the order of the
    /// base point, so a key of small order or of mixed order is refused, as is the neutral
    /// element. See the type for the cost.
    ///
    /// # Errors
    /// [`KeyDecodingError`] if `bytes` is not 57 octets or fails the validation.
    fn from_bytes(bytes: &[u8]) -> Result<Self, KeyDecodingError> {
        let bytes: &[u8; PK_LEN] = bytes
            .try_into()
            .map_err(|_| KeyDecodingError("An Ed448 public key must be 57 bytes"))?;
        let point = PublicPoint::decode_var(bytes).ok_or(KeyDecodingError(
            "Not the encoding of an Ed448 public key in the prime-order subgroup",
        ))?;
        Ok(Self { point })
    }
}

/// Two keys are equal when their encodings are; a key has one encoding.
impl PartialEq for Ed448PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.encode() == other.encode()
    }
}

impl Eq for Ed448PublicKey {}

/// The 57 octets of the encoding in hex.
impl Display for Ed448PublicKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "Ed448PublicKey {{ ")?;
        for b in &self.encode() {
            write!(f, "{b:02x}")?;
        }
        write!(f, " }}")
    }
}

/// As [`Display`].
impl Debug for Ed448PublicKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        Display::fmt(self, f)
    }
}

/*** Ed448, on the keys: the one-shot roles alone ***/

/// Ed448 signing (RFC 8032 Section 5.2.6). The message is hashed twice, the second time
/// after a value computed from the first, so it is taken whole.
///
/// The errors beyond the role's are [`KeyMaterialError::ActingOnZeroizedKey`] for a key that
/// was never filled, and [`SignatureError::ComputationFault`] if a computed point fails its check,
/// which no input causes; `output` holds zeros after any of them.
impl DeterministicOneShotSigningKey<Ed448, SIG_LEN> for Ed448PrivateKey {
    fn sign_deterministic_out(
        &self,
        msg: &[u8],
        ctx: &[u8],
        output: &mut [u8; SIG_LEN],
    ) -> Result<usize, SignatureError> {
        output.fill(0);
        admit()?;
        self.sign_ungated(msg, ctx, output)?;
        Ok(SIG_LEN)
    }
}

/// Ed448 verification (RFC 8032 Section 5.2.7), by the cofactored equation. The hash covers
/// part of the signature before the message, so the message is taken whole.
impl OneShotVerifyingKey<Ed448, SIG_LEN> for Ed448PublicKey {
    fn verify(&self, msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<(), SignatureError> {
        admit()?;
        self.verify_ungated(msg, ctx, sig)
    }
}

/// Ed448 verification with the message taken in pieces: the hash covers part of the
/// signature before the message, so the signature is given first.
impl SignatureFirstVerifyingKey<Ed448, SIG_LEN> for Ed448PublicKey {
    type SignatureFirstVerifier<'k> = Ed448Verifier<'k>;

    fn create_verifier_for<'k>(
        &'k self,
        sig: &'k [u8],
        ctx: &[u8],
    ) -> Result<Ed448Verifier<'k>, SignatureError> {
        admit()?;
        // The context first, as the one-shot has it.
        scheme::check_context(ctx)?;
        let sig = *signature_octets(sig)?;
        Ok(Ed448Verifier { pk: self, hash: scheme::verify_start(&sig, &self.point, ctx)?, sig })
    }
}

/// An Ed448 verification of one signature in progress (RFC 8032 Section 5.2.7), by the
/// cofactored equation: the worker of the key's [`SignatureFirstVerifyingKey`] role. It
/// borrows the key.
///
/// A worker is not `Clone`:
///
/// ```compile_fail,E0599
/// fn copy(verifier: bouncycastle_ec::ed448::Ed448Verifier<'_>) {
///     let _ = verifier.clone();
/// }
/// ```
pub struct Ed448Verifier<'k> {
    pk: &'k Ed448PublicKey,
    sig: [u8; SIG_LEN],
    hash: SHAKE256,
}

impl Algorithm for Ed448Verifier<'_> {
    const ALG_NAME: &'static str = Ed448::ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = Ed448::MAX_SECURITY_STRENGTH;
}

impl SignatureFirstVerifier for Ed448Verifier<'_> {
    fn do_update(&mut self, msg_chunk: &[u8]) {
        crate::service_gate::assert_operational(Ed448::ALG_NAME);
        self.hash.do_update(msg_chunk);
    }

    fn finish_signature_verify(&mut self, _token: &FinishToken) -> Result<(), SignatureError> {
        crate::service_gate::assert_operational(Ed448::ALG_NAME);
        scheme::verify_finish(&self.sig, &self.pk.point, &mut self.hash)
    }
}

fn signature_octets(sig: &[u8]) -> Result<&[u8; SIG_LEN], SignatureError> {
    sig.try_into().map_err(|_| SignatureError::LengthError("An Ed448 signature is 114 bytes"))
}

/*** Ed448ph, on the views: the streaming roles, and the one-shot roles over their workers ***/

/// A context as a worker holds it: checked against [`CONTEXT_MAX_LEN`] and copied, because the
/// worker outlives the caller's borrow of it. It is public data.
struct Context {
    octets: [u8; CONTEXT_MAX_LEN],
    len: u8,
}

impl Context {
    fn new(ctx: &[u8]) -> Result<Self, SignatureError> {
        scheme::check_context(ctx)?;
        let mut octets = [0u8; CONTEXT_MAX_LEN];
        octets[..ctx.len()].copy_from_slice(ctx);
        // The check above bounds the length by 255.
        Ok(Self { octets, len: ctx.len() as u8 })
    }

    fn as_slice(&self) -> &[u8] {
        &self.octets[..usize::from(self.len)]
    }
}

/// An Ed448ph signature in progress (RFC 8032 Section 5.2.6 with PH(x) = SHAKE256(x, 64)):
/// the message is hashed as it arrives and the digest signed at the end. Made by
/// [`DeterministicSigningKey::create_signer_deterministic`] on an [`Ed448phPrivateKey`]; it
/// borrows the [`Ed448PrivateKey`] behind the view.
pub struct Ed448phSigner<'k> {
    sk: &'k Ed448PrivateKey,
    prehash: SHAKE256,
    context: Context,
}

impl Algorithm for Ed448phSigner<'_> {
    const ALG_NAME: &'static str = Ed448ph::ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = Ed448ph::MAX_SECURITY_STRENGTH;
}

impl SignatureSigner<SIG_LEN> for Ed448phSigner<'_> {
    fn do_update(&mut self, msg_chunk: &[u8]) {
        crate::service_gate::assert_operational(Ed448ph::ALG_NAME);
        self.prehash.do_update(msg_chunk);
    }

    fn finish_signature_into(
        &mut self,
        token: &FinishToken,
        output: &mut [u8; SIG_LEN],
    ) -> Result<usize, SignatureError> {
        output.fill(0);
        crate::service_gate::assert_operational(Ed448ph::ALG_NAME);
        // PH(M); the message is public, and so is its digest. As a hash SHAKE256 gives its
        // first 64 octets, which is PH, and is finished where it sits. `sign_ph` clears
        // `output` first.
        let mut ph = [0u8; PREHASH_LEN];
        self.prehash.finish_into(token, &mut ph);
        scheme::sign_ph(&self.sk.expanded, self.context.as_slice(), &ph, output)?;
        Ok(SIG_LEN)
    }
}

/// An Ed448ph verification in progress (RFC 8032 Section 5.2.7 with PH(x) = SHAKE256(x, 64)),
/// by the cofactored equation. Made by [`VerifyingKey::create_verifier`] on an
/// [`Ed448phPublicKey`]; it borrows the [`Ed448PublicKey`] behind the view.
pub struct Ed448phVerifier<'k> {
    pk: &'k Ed448PublicKey,
    prehash: SHAKE256,
    context: Context,
}

impl Algorithm for Ed448phVerifier<'_> {
    const ALG_NAME: &'static str = Ed448ph::ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = Ed448ph::MAX_SECURITY_STRENGTH;
}

impl SignatureVerifier for Ed448phVerifier<'_> {
    fn do_update(&mut self, msg_chunk: &[u8]) {
        crate::service_gate::assert_operational(Ed448ph::ALG_NAME);
        self.prehash.do_update(msg_chunk);
    }

    fn finish_signature_verify(
        &mut self,
        token: &FinishToken,
        sig: &[u8],
    ) -> Result<(), SignatureError> {
        crate::service_gate::assert_operational(Ed448ph::ALG_NAME);
        let mut ph = [0u8; PREHASH_LEN];
        self.prehash.finish_into(token, &mut ph);
        scheme::verify_ph(signature_octets(sig)?, &self.pk.point, self.context.as_slice(), &ph)
    }
}

/// An Ed448ph signing key: the view [`Ed448PrivateKey::as_prehash`] gives of an Ed448 private key,
/// which signs with [`Ed448ph`] through [`DeterministicSigningKey`] and its one-shot role. It
/// is a reference to the key and holds no key material, so copying it copies none. A signer it
/// makes borrows the key, not the view:
///
/// ```
/// use bouncycastle_core::signature_key::DeterministicSigningKey;
/// use bouncycastle_ec::ed448::{Ed448PrivateKey, Ed448phSigner};
///
/// fn signer(sk: &Ed448PrivateKey) -> Ed448phSigner<'_> {
///     sk.as_prehash().create_signer_deterministic(b"").unwrap()
/// }
/// ```
///
/// It does not sign with [`Ed448`]:
///
/// ```compile_fail,E0277
/// use bouncycastle_core::signature_key::DeterministicOneShotSigningKey;
/// use bouncycastle_ec::ed448::{Ed448, Ed448PrivateKey};
///
/// fn sign(sk: &Ed448PrivateKey) {
///     let _ = DeterministicOneShotSigningKey::<Ed448, 114>::sign_deterministic(
///         &sk.as_prehash(),
///         b"msg",
///         None,
///     );
/// }
/// ```
#[derive(Clone, Copy)]
pub struct Ed448phPrivateKey<'k> {
    sk: &'k Ed448PrivateKey,
}

/// An Ed448ph verifying key: the view [`Ed448PublicKey::as_prehash`] gives of an Ed448 public key,
/// which verifies [`Ed448ph`] signatures through [`VerifyingKey`] and its one-shot role. It is
/// a reference to the key, and a verifier it makes borrows the key, not the view.
///
/// It does not verify [`Ed448`] signatures:
///
/// ```compile_fail,E0277
/// use bouncycastle_core::signature_key::OneShotVerifyingKey;
/// use bouncycastle_ec::ed448::{Ed448, Ed448PublicKey};
///
/// fn verify(pk: &Ed448PublicKey, sig: &[u8]) {
///     let _ = OneShotVerifyingKey::<Ed448, 114>::verify(&pk.as_prehash(), b"msg", b"", sig);
/// }
/// ```
#[derive(Clone, Copy)]
pub struct Ed448phPublicKey<'k> {
    pk: &'k Ed448PublicKey,
}

/// Ed448ph signing, the message taken as it arrives.
///
/// The errors beyond the role's are [`KeyMaterialError::ActingOnZeroizedKey`] from the
/// constructor for a key that was never filled, and [`SignatureError::ComputationFault`] from the
/// signer's final if a computed point fails its check, which no input causes.
impl<'a> DeterministicSigningKey<Ed448ph, SIG_LEN> for Ed448phPrivateKey<'a> {
    // The signer borrows the key the view refers to, for the key's lifetime and not the
    // view's, so it outlives a view that was a temporary.
    type Signer<'k>
        = Ed448phSigner<'a>
    where
        Self: 'k;

    fn create_signer_deterministic<'k>(
        &'k self,
        ctx: &[u8],
    ) -> Result<Self::Signer<'k>, SignatureError> {
        admit()?;
        self.sk.check_filled()?;
        Ok(Ed448phSigner { sk: self.sk, prehash: SHAKE256::new(), context: Context::new(ctx)? })
    }
}

impl DeterministicOneShotSigningKey<Ed448ph, SIG_LEN> for Ed448phPrivateKey<'_> {
    fn sign_deterministic_out(
        &self,
        msg: &[u8],
        ctx: &[u8],
        output: &mut [u8; SIG_LEN],
    ) -> Result<usize, SignatureError> {
        sign_out_with_signer(self.create_signer_deterministic(ctx), msg, output)
    }
}

/// Ed448ph verification, the message taken as it arrives.
impl<'a> VerifyingKey<Ed448ph, SIG_LEN> for Ed448phPublicKey<'a> {
    // As the signer: the verifier borrows the key, not the view.
    type Verifier<'k>
        = Ed448phVerifier<'a>
    where
        Self: 'k;

    fn create_verifier<'k>(&'k self, ctx: &[u8]) -> Result<Self::Verifier<'k>, SignatureError> {
        admit()?;
        Ok(Ed448phVerifier { pk: self.pk, prehash: SHAKE256::new(), context: Context::new(ctx)? })
    }
}

impl OneShotVerifyingKey<Ed448ph, SIG_LEN> for Ed448phPublicKey<'_> {
    fn verify(&self, msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<(), SignatureError> {
        verify_with_verifier(self.create_verifier(ctx)?, msg, sig)
    }
}

impl bouncycastle_core::traits::KeyPairGenerator for Ed448PrivateKey {
    type PublicKey = Ed448PublicKey;
    type Error = SignatureError;

    // The by-value form has its own frame and wipe; the provided one would leave the key's
    // copies where `generate_out` and `pub_key` put them.
    fn generate(rng: &mut dyn RNG) -> Result<(Ed448PublicKey, Self), SignatureError> {
        keygen(rng)
    }

    fn zeroized() -> Self {
        Self::zeroized()
    }

    fn generate_out(rng: &mut dyn RNG, sk: &mut Self) -> Result<(), SignatureError> {
        keygen_out(rng, sk)
    }

    fn pub_key(&self) -> Result<Ed448PublicKey, SignatureError> {
        self.pub_key()
    }
}
