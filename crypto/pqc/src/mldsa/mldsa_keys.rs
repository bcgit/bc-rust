use crate::PreferredKeyFormat;
use crate::key_id::fmt_private_key;
use crate::mldsa::aux_functions::{expandA, expandS, power_2_round_vec};
use crate::mldsa::matrix::{MatrixTrait, VectorTrait};
use crate::mldsa::mldsa::{H, MuBuilder, Rnd, draw_rnd, sign_internal, verify_internal};
use crate::mldsa::mldsa::{MLDSA_MU_LEN, MLDSA_RND_LEN, check_filled_tr};
use crate::mldsa::mldsa::{POLY_T0PACKED_LEN, POLY_T1PACKED_LEN};
use crate::mldsa::params::{MLDSA44Params, MLDSA65Params, MLDSA87Params, MLDSAParams};
use crate::mldsa::params::{PrivateKeyLen, PublicKeyLen, SignatureLen};
use crate::mldsa_common::aux_functions::{
    bit_pack_eta, bit_pack_t0, bit_unpack_eta_out, bit_unpack_t0_out, simple_bit_pack_t1,
    simple_bit_unpack_t1,
};
use bouncycastle_core::errors::{KeyDecodingError, KeyMaterialError, SignatureError};
use bouncycastle_core::hazmat::finish_token;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait};
use bouncycastle_core::traits::{Hash, PrivateKey, PublicKey, RNG, XOFOneShot, XOFSqueezer};
use bouncycastle_utils::secret::{Secret, ZeroizablePrimitive};
use core::fmt;
use core::fmt::{Debug, Display, Formatter};

// imports just for docs
#[allow(unused_imports)]
use crate::mldsa::mldsa::MLDSATrait;
#[allow(unused_imports)]
use crate::mldsa_common::polynomial::Polynomial;

/* Pub Types */

/// ML-DSA-44 Public Key
pub type MLDSA44PublicKey = MLDSAPublicKey<MLDSA44Params>;
/// ML-DSA-44 Private Key
pub type MLDSA44PrivateKey = MLDSAPrivateKey<MLDSA44Params>;
/// ML-DSA-65 Public Key
pub type MLDSA65PublicKey = MLDSAPublicKey<MLDSA65Params>;
/// ML-DSA-65 Private Key
pub type MLDSA65PrivateKey = MLDSAPrivateKey<MLDSA65Params>;
/// ML-DSA-87 Public Key
pub type MLDSA87PublicKey = MLDSAPublicKey<MLDSA87Params>;
/// ML-DSA-87 Private Key
pub type MLDSA87PrivateKey = MLDSAPrivateKey<MLDSA87Params>;

/* Pre-expanded keys for repeated operations */

/// ML-DSA-44 Public Key with a pre-expanded public matrix A for repeated verify operations.
pub type MLDSA44PublicKeyExpanded<'k> = MLDSAPublicKeyExpanded<'k, MLDSA44Params>;
/// ML-DSA-44 Private Key with a pre-expanded public matrix A for repeated sign operations.
pub type MLDSA44PrivateKeyExpanded<'k> = MLDSAPrivateKeyExpanded<'k, MLDSA44Params>;
/// ML-DSA-65 Public Key with a pre-expanded public matrix A for repeated verify operations.
pub type MLDSA65PublicKeyExpanded<'k> = MLDSAPublicKeyExpanded<'k, MLDSA65Params>;
/// ML-DSA-65 Private Key with a pre-expanded public matrix A for repeated sign operations.
pub type MLDSA65PrivateKeyExpanded<'k> = MLDSAPrivateKeyExpanded<'k, MLDSA65Params>;
/// ML-DSA-87 Public Key with a pre-expanded public matrix A for repeated verify operations.
pub type MLDSA87PublicKeyExpanded<'k> = MLDSAPublicKeyExpanded<'k, MLDSA87Params>;
/// ML-DSA-87 Private Key with a pre-expanded public matrix A for repeated sign operations.
pub type MLDSA87PrivateKeyExpanded<'k> = MLDSAPrivateKeyExpanded<'k, MLDSA87Params>;

/// An ML-DSA public key.
///
/// The parameter set fixes every length, so `P` is the only type parameter. [`PublicKey`]
/// and the role traits take the encoded lengths as const generics, and an associated const of a
/// type parameter may not be used as one, so their impls are generic over the length and bound
/// through the per-length traits (`P: PublicKeyLen<PK_LEN>`), which have one impl per parameter
/// set and so let the length be inferred from `P`.
///
/// It is a key of [`MLDSA`](crate::mldsa::MLDSA), and verifies HashML-DSA only through the view
/// [`as_prehash`](Self::as_prehash) gives; the key itself has no pre-hash method:
///
/// ```compile_fail,E0599
/// use bouncycastle_core::signature_key::PreHashVerifyingKey;
/// use bouncycastle_pqc::mldsa::MLDSA44PublicKey;
///
/// fn verify(pk: &MLDSA44PublicKey, sig: &[u8]) {
///     let _ = pk.verify_ph(&[0u8; 64], b"", sig);
/// }
/// ```
///
/// The key holds `tr`, the hash of its encoding, which a message representative is made from
/// (FIPS 204 Algorithm 8, line 6) and `Debug` shows a fold of. Decoding computes it, once, as
/// does deriving the key from a private key; key generation computes it for the pair.
pub struct MLDSAPublicKey<P: MLDSAParams> {
    rho: [u8; 32],
    t1: P::VecK,
    /// H(𝑝𝑘, 64) of this 𝜌 and 𝐭1, or all zero in the all-zero key.
    tr: [u8; 64],
}

impl<P: MLDSAParams> MLDSAPublicKey<P> {
    /// The all-zero key: the key [`MLDSATrait::keygen_out`] and
    /// [`MLDSATrait::keygen_from_seed_out`] write into. It is not a generated key, and until one
    /// of them fills it, it makes no verifier and verifies nothing
    /// ([`KeyMaterialError::ActingOnZeroizedKey`]): with 𝐭1 zero a signature can be made up by
    /// anyone. Its encoding is not refused, the encoding methods having no error to give.
    ///
    /// The test is on 𝜌, so a decoded key whose 𝜌 is all zero is refused in the same way; no
    /// generated key has one.
    pub fn zeroized() -> Self {
        Self { rho: [0u8; 32], t1: P::VecK::new(), tr: [0u8; 64] }
    }

    /// [`KeyMaterialError::ActingOnZeroizedKey`] unless the key holds a key. 𝜌 says so: it is 32
    /// bytes of SHAKE256 output in a generated key, and all zero in the state
    /// [`zeroized`](Self::zeroized) makes and the `_out` generators leave on an error.
    pub(in crate::mldsa) fn check_filled(&self) -> Result<(), SignatureError> {
        if self.rho == [0u8; 32] {
            return Err(KeyMaterialError::ActingOnZeroizedKey.into());
        }
        Ok(())
    }

    /// Back to the all-zero key.
    pub(in crate::mldsa) fn clear(&mut self) {
        self.rho = [0u8; 32];
        self.t1 = P::VecK::new();
        self.tr = [0u8; 64];
    }
}

// Written out rather than derived: `#[derive(Clone)]` would demand `P: Clone`, and `P` is a
// marker for the parameter set that is never stored, only used to name the field types.
impl<P: MLDSAParams> Clone for MLDSAPublicKey<P> {
    fn clone(&self) -> Self {
        Self { rho: self.rho, t1: self.t1, tr: self.tr }
    }
}

impl<P: MLDSAParams> MLDSAPublicKey<P> {
    /// Algorithm 22 pkEncode(𝜌, 𝐭1)
    /// Encodes a public key for ML-DSA into a byte string.
    /// Input:𝜌 ∈ 𝔹32, 𝐭1 ∈ 𝑅𝑘 with coefficients in [0, 2bitlen (𝑞−1)−𝑑 − 1].
    /// Output: Public key 𝑝𝑘 ∈ 𝔹32+32𝑘(bitlen (𝑞−1)−𝑑).
    pub(in crate::mldsa) fn pk_encode_out(&self, out: &mut [u8]) -> usize {
        debug_assert_eq!(out.len(), P::PK_LEN);
        out.fill(0);

        out[0..32].copy_from_slice(&self.rho);

        let (pk_chunks, last_chunk) = out[32..].as_chunks_mut::<POLY_T1PACKED_LEN>();

        // that should divide evenly the remainder of the array
        debug_assert_eq!(pk_chunks.len(), P::k);
        debug_assert_eq!(last_chunk.len(), 0);

        for (pk_chunk, t1_i) in pk_chunks.iter_mut().zip(self.t1.elems()) {
            pk_chunk.copy_from_slice(&simple_bit_pack_t1(t1_i));
        }

        P::PK_LEN
    }

    /// The encoding in a parameter-set-sized buffer, for the places with no const generic in
    /// scope to size an array.
    fn encode_buf(&self) -> P::PkEncoded {
        let mut out = P::PkEncoded::ZEROED;
        self.pk_encode_out(out.as_mut());
        out
    }

    /// Algorithm 23 pkDecode(𝑝𝑘)
    /// Reverses the procedure pkEncode.
    /// Input: Public key 𝑝𝑘 ∈ 𝔹32+32𝑘(bitlen (𝑞−1)−𝑑).
    /// Output: 𝜌 ∈ 𝔹32, 𝐭1 ∈ 𝑅𝑘 with coefficients in [0, 2bitlen (𝑞−1)−𝑑 − 1].
    ///
    /// With `tr` = H(𝑝𝑘, 64) taken over `pk` itself: every 10-bit value is a coefficient of
    /// 𝐭1, so `pk` is the encoding of the key it decodes to. It asks no gate: with the `fips`
    /// feature the caller has.
    pub(in crate::mldsa) fn pk_decode<const PK_LEN: usize>(pk: &[u8; PK_LEN]) -> Self
    where
        P: PublicKeyLen<PK_LEN>,
    {
        let rho = pk[0..32].try_into().unwrap();
        let mut t1 = P::VecK::new();

        let (pk_chunks, last_chunk) = pk[32..].as_chunks::<POLY_T1PACKED_LEN>();

        // that should divide evenly the remainder of the array
        debug_assert_eq!(pk_chunks.len(), P::k);
        debug_assert_eq!(last_chunk.len(), 0);

        for (t1_i, pk_chunk) in t1.elems_mut().iter_mut().zip(pk_chunks) {
            // 3: 𝐭1[𝑖] ← SimpleBitUnpack(𝑧𝑖, 2bitlen (𝑞−1)−𝑑 − 1)
            //  ▷ This is always in the correct range
            //  Therefore, we don't need to check that the coeeffs are in range
            t1_i.coeffs.copy_from_slice(&simple_bit_unpack_t1(pk_chunk).coeffs);
        }

        let mut tr = [0u8; 64];
        H::xof_out(pk, &mut tr);

        <Self as MLDSAPublicKeyInternalTrait<P>>::new(rho, t1, tr)
    }
}

/// The public key hash a public key holds, for this module's own use: a supertrait of
/// [`MLDSAPublicKeyTrait`] that cannot be named outside the crate, which seals that trait.
pub(in crate::mldsa) mod stored_tr {
    /// See the module.
    pub trait StoredTr {
        /// The public key hash `tr` the key holds, computed when the key was made; all zero in
        /// the all-zero key.
        fn tr(&self) -> &[u8; 64];
    }
}
pub(in crate::mldsa) use stored_tr::StoredTr;

/// General trait for all ML-DSA public keys types. Sealed: its implementors are this module's.
pub trait MLDSAPublicKeyTrait<P: MLDSAParams>: Sized + StoredTr {
    /// Compute the public key hash (tr) from the public key.
    ///
    /// This is exposed as a public API for a few reasons:
    /// 1. `tr` is required for some external-prehashing schemes such as the so-called "external mu" signing mode.
    /// 2. `tr` is the canonical fingerprint of an ML-DSA public key, so would be an appropriate value
    ///    to use, for example, to build a public key lookup or deny-listing table.
    ///
    /// It hashes the key's encoding at each call.
    fn compute_tr(&self) -> [u8; 64];

    /// The message representative mu = H(tr || M') of `msg` under `ctx` (FIPS 204, Algorithm 7
    /// line 6): the public half of the external-mu interface, see
    /// [`MLDSAPrivateKeyTrait::sign_mu`]. [`MuBuilder`] builds it from a streamed message.
    fn compute_mu(&self, msg: &[u8], ctx: &[u8]) -> Result<[u8; MLDSA_MU_LEN], SignatureError> {
        let mut mb = self.create_mu_builder(ctx)?;
        mb.do_update(msg);
        Ok(mb.do_final())
    }

    /// The streaming form of [`compute_mu`](Self::compute_mu): a [`MuBuilder`] bound to this
    /// key's `tr` and to `ctx`, which then takes the message in chunks. `ctx` longer than 255
    /// bytes is the error of FIPS 204 Algorithm 2, line 1.
    fn create_mu_builder(&self, ctx: &[u8]) -> Result<MuBuilder, SignatureError> {
        #[cfg(feature = "fips")]
        crate::mldsa::self_test::require_passed()?;
        MuBuilder::from_tr(self.tr(), ctx)
    }

    /// FIPS 204 Algorithm 8 with line 7 removed: verifies `sig` over an externally computed
    /// `mu`. Any ML-DSA signature verifies here with the `mu` of its message, and a signature
    /// made with [`MLDSAPrivateKeyTrait::sign_mu`] verifies with [`OneShotVerifyingKey::verify`]
    /// over the message.
    ///
    /// [`OneShotVerifyingKey::verify`]:
    ///     bouncycastle_core::signature_key::OneShotVerifyingKey::verify
    fn verify_mu<const SIG_LEN: usize>(
        &self,
        mu: &[u8; MLDSA_MU_LEN],
        sig: &[u8; SIG_LEN],
    ) -> Result<(), SignatureError>
    where
        P: SignatureLen<SIG_LEN>;
}

pub(in crate::mldsa) trait MLDSAPublicKeyInternalTrait<P: MLDSAParams> {
    /// Not exposing a constructor publicly because you should have to get an instance either by
    /// running a keygen, or by decoding an existing key. `tr` is H(𝑝𝑘, 64) of the other two.
    fn new(rho: [u8; 32], t1: P::VecK, tr: [u8; 64]) -> Self;

    /// Get a ref to t1
    fn t1(&self) -> &P::VecK;
}

impl<P: MLDSAParams> StoredTr for MLDSAPublicKey<P> {
    fn tr(&self) -> &[u8; 64] {
        &self.tr
    }
}

impl<P: MLDSAParams> MLDSAPublicKeyTrait<P> for MLDSAPublicKey<P> {
    fn compute_tr(&self) -> [u8; 64] {
        let mut tr = [0u8; 64];
        H::xof_out(self.encode_buf().as_ref(), &mut tr);

        tr
    }

    /// Refused for a key that was never filled, as its verifiers are.
    fn create_mu_builder(&self, ctx: &[u8]) -> Result<MuBuilder, SignatureError> {
        #[cfg(feature = "fips")]
        crate::mldsa::self_test::require_passed()?;
        self.check_filled()?;
        MuBuilder::from_tr(self.tr(), ctx)
    }

    fn verify_mu<const SIG_LEN: usize>(
        &self,
        mu: &[u8; MLDSA_MU_LEN],
        sig: &[u8; SIG_LEN],
    ) -> Result<(), SignatureError>
    where
        P: SignatureLen<SIG_LEN>,
    {
        #[cfg(feature = "fips")]
        crate::mldsa::self_test::require_passed()?;
        self.verify_mu_below_gate(mu, sig)
    }
}

impl<P: MLDSAParams> MLDSAPublicKey<P> {
    /// [`verify_mu`](MLDSAPublicKeyTrait::verify_mu) below its gate, which the `fips` feature's
    /// self-test and pair-wise consistency test call as well.
    #[inline(always)]
    pub(in crate::mldsa) fn verify_mu_below_gate<const SIG_LEN: usize>(
        &self,
        mu: &[u8; MLDSA_MU_LEN],
        sig: &[u8; SIG_LEN],
    ) -> Result<(), SignatureError>
    where
        P: SignatureLen<SIG_LEN>,
    {
        self.check_filled()?;
        // 𝐀̂ = ExpandA(𝜌), FIPS 204 Algorithm 32, into a local of this frame: a by-value helper
        // would leave a second copy of the matrix live for the verification (the expanded key
        // is the way to pay for it once).
        let mut A_hat = P::MatrixA::new();
        expandA::<P>(&self.rho, &mut A_hat);
        verify_internal::<P, Self, SIG_LEN>(self, &A_hat, mu, sig)
    }
}

impl<P: MLDSAParams> MLDSAPublicKeyInternalTrait<P> for MLDSAPublicKey<P> {
    fn new(rho: [u8; 32], t1: P::VecK, tr: [u8; 64]) -> Self {
        Self { rho, t1, tr }
    }

    fn t1(&self) -> &P::VecK {
        &self.t1
    }
}

impl<P: PublicKeyLen<PK_LEN>, const PK_LEN: usize> PublicKey<PK_LEN> for MLDSAPublicKey<P> {
    fn encode(&self) -> [u8; PK_LEN] {
        let mut pk = [0u8; PK_LEN];
        let bytes_written = self.encode_out(&mut pk);
        debug_assert_eq!(bytes_written, PK_LEN);

        pk
    }

    fn encode_out(&self, out: &mut [u8; PK_LEN]) -> usize {
        out.fill(0);

        self.pk_encode_out(out)
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self, KeyDecodingError> {
        if bytes.len() != PK_LEN {
            return Err(KeyDecodingError("Provided key bytes are the incorrect length"));
        }
        #[cfg(feature = "fips")]
        crate::public_key_gate::admit()
            .map_err(|_| KeyDecodingError(crate::mldsa::self_test::NOT_OPERATIONAL))?;
        let bytes_sized: &[u8; PK_LEN] = bytes[..PK_LEN].try_into().unwrap();
        Ok(Self::pk_decode(bytes_sized))
    }
}

impl<P: MLDSAParams> Eq for MLDSAPublicKey<P> {}

impl<P: MLDSAParams> PartialEq for MLDSAPublicKey<P> {
    /// Over the encoding; `tr` follows from it and is not compared.
    fn eq(&self, other: &Self) -> bool {
        let self_encoded = self.encode_buf();
        let other_encoded = other.encode_buf();
        bouncycastle_utils::ct::ct_eq_bytes(self_encoded.as_ref(), other_encoded.as_ref())
    }
}

impl<P: MLDSAParams> MLDSAPublicKey<P> {
    /// The `Debug` of a public key type named `type_name` that holds this key.
    fn fmt_debug(&self, f: &mut Formatter<'_>, type_name: &str) -> fmt::Result {
        fmt_private_key(f, format_args!("{type_name}<{}>", P::ALG_NAME), &self.tr)
    }
}

/// The key's type, its parameter set and the identifier its private key shows: a 20-byte XOR
/// fold of the `tr` the key holds, or `no key` for the all-zero key. No hash is run for it.
impl<P: MLDSAParams> Debug for MLDSAPublicKey<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.fmt_debug(f, "MLDSAPublicKey")
    }
}

/// The same as `Debug`.
impl<P: MLDSAParams> Display for MLDSAPublicKey<P> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        Debug::fmt(self, f)
    }
}

/// An ML-DSA public key with its public matrix 𝐀̂ expanded once, for repeated verifications under
/// the same key: it borrows the [`MLDSAPublicKey`] and carries the matrix beside it (see the
/// module's Memory Usage table), and implements the same verifying roles as the key it borrows.
/// The encoding is the borrowed key's, [`key()`](Self::key).
pub struct MLDSAPublicKeyExpanded<'k, P: MLDSAParams> {
    pub(in crate::mldsa) pk: &'k MLDSAPublicKey<P>,
    pub(in crate::mldsa) A_hat: P::MatrixA,
}

impl<'k, P: MLDSAParams> MLDSAPublicKeyExpanded<'k, P> {
    /// The key this expansion was made from.
    pub fn key(&self) -> &'k MLDSAPublicKey<P> {
        self.pk
    }
}

/// See the note on [`MLDSAPublicKey`]'s `Clone` for why this is not derived.
impl<P: MLDSAParams> Clone for MLDSAPublicKeyExpanded<'_, P> {
    fn clone(&self) -> Self {
        Self { pk: self.pk, A_hat: self.A_hat.clone() }
    }
}

impl<P: MLDSAParams> PartialEq for MLDSAPublicKeyExpanded<'_, P> {
    fn eq(&self, other: &Self) -> bool {
        self.pk.eq(other.pk)
    }
}

impl<P: MLDSAParams> Eq for MLDSAPublicKeyExpanded<'_, P> {}

/// The key's type and the identifier [`MLDSAPublicKey`]'s `Debug` shows.
impl<P: MLDSAParams> Debug for MLDSAPublicKeyExpanded<'_, P> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        self.pk.fmt_debug(f, "MLDSAPublicKeyExpanded")
    }
}

/// The same as `Debug`.
impl<P: MLDSAParams> Display for MLDSAPublicKeyExpanded<'_, P> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        Debug::fmt(self, f)
    }
}

impl<'k, P: MLDSAParams> From<&'k MLDSAPublicKey<P>> for MLDSAPublicKeyExpanded<'k, P> {
    /// Expands the public matrix A once, for repeated verifications under the same public key.
    // Not inlined, and neither is `verify_internal`: inlined together into one caller, this
    // function's workspace and the verification's were both kept, a matrix's worth of stack
    // more (the module's memory table).
    #[inline(never)]
    fn from(pk: &'k MLDSAPublicKey<P>) -> Self {
        #[cfg(feature = "fips")]
        crate::mldsa::self_test::assert_passed();
        Self::expand_below_gate(pk)
    }
}

impl<P: MLDSAParams> StoredTr for MLDSAPublicKeyExpanded<'_, P> {
    fn tr(&self) -> &[u8; 64] {
        self.pk.tr()
    }
}

impl<P: MLDSAParams> MLDSAPublicKeyTrait<P> for MLDSAPublicKeyExpanded<'_, P> {
    fn compute_tr(&self) -> [u8; 64] {
        self.pk.compute_tr()
    }

    /// Refused for a key that was never filled, as its verifiers are.
    fn create_mu_builder(&self, ctx: &[u8]) -> Result<MuBuilder, SignatureError> {
        self.pk.create_mu_builder(ctx)
    }

    /// Verifies with the expanded matrix the key carries.
    fn verify_mu<const SIG_LEN: usize>(
        &self,
        mu: &[u8; MLDSA_MU_LEN],
        sig: &[u8; SIG_LEN],
    ) -> Result<(), SignatureError>
    where
        P: SignatureLen<SIG_LEN>,
    {
        #[cfg(feature = "fips")]
        crate::mldsa::self_test::require_passed()?;
        self.verify_mu_below_gate(mu, sig)
    }
}

impl<'k, P: MLDSAParams> MLDSAPublicKeyExpanded<'k, P> {
    /// [`verify_mu`](MLDSAPublicKeyTrait::verify_mu) below its gate; see
    /// [`MLDSAPublicKey::verify_mu_below_gate`].
    #[inline(always)]
    pub(in crate::mldsa) fn verify_mu_below_gate<const SIG_LEN: usize>(
        &self,
        mu: &[u8; MLDSA_MU_LEN],
        sig: &[u8; SIG_LEN],
    ) -> Result<(), SignatureError>
    where
        P: SignatureLen<SIG_LEN>,
    {
        self.pk.check_filled()?;
        verify_internal::<P, MLDSAPublicKey<P>, SIG_LEN>(self.pk, &self.A_hat, mu, sig)
    }

    /// The expansion [`From`] makes, below its gate.
    #[inline(always)]
    pub(in crate::mldsa) fn expand_below_gate(pk: &'k MLDSAPublicKey<P>) -> Self {
        let mut expanded = Self { pk, A_hat: P::MatrixA::new() };
        expandA::<P>(&pk.rho, &mut expanded.A_hat);
        expanded
    }
}

/// An ML-DSA private key.
///
/// It is a key of [`MLDSA`](crate::mldsa::MLDSA), and signs HashML-DSA only through the view
/// [`as_prehash`](Self::as_prehash) gives; the key itself has no pre-hash method:
///
/// ```compile_fail,E0599
/// use bouncycastle_core::signature_key::DeterministicPreHashSigningKey;
/// use bouncycastle_pqc::mldsa::MLDSA44PrivateKey;
///
/// fn sign(sk: &MLDSA44PrivateKey) {
///     let _ = sk.sign_ph_deterministic(&[0u8; 64], b"");
/// }
/// ```
//
// Dev note: This will automatically inherit the [`Secret`] protections because [`Polynomial`] wraps the underlying data with [`Secret`].
pub struct MLDSAPrivateKey<P: MLDSAParams> {
    rho: [u8; 32],
    K: Secret<[u8; 32]>,
    tr: [u8; 64],
    // Deviation from the FIPS:
    //  s1, s2, and t0 are only ever used in their ntt form; the only time they need to be in their
    //  natural domain form is when encoding or decoding to the standardized byte representation.
    //  So we are going to hold them as s1_hat, s2_hat, and t0_hat.
    //  Note: these are not necessarily in their reduced form; so you'll need to reduce them before
    //  inv_ntt()'ing them or hashing them.
    s1_hat: Secret<P::VecL>,
    s2_hat: Secret<P::VecK>,
    t0_hat: P::VecK,
    // note: KeyMaterial is inherently Secret
    seed: Option<KeyMaterial<32>>,
    // What the key prefers while it holds a seed; see `preferred_format`.
    preferred_format: PreferredKeyFormat,
}

/// See the note on [`MLDSAPublicKey`]'s `Clone` for why this is not derived.
impl<P: MLDSAParams> Clone for MLDSAPrivateKey<P> {
    fn clone(&self) -> Self {
        Self {
            rho: self.rho,
            K: self.K.clone(),
            tr: self.tr,
            s1_hat: self.s1_hat.clone(),
            s2_hat: self.s2_hat.clone(),
            t0_hat: self.t0_hat,
            seed: self.seed.clone(),
            preferred_format: self.preferred_format,
        }
    }
}

impl<P: MLDSAParams> MLDSAPrivateKey<P> {
    /// The all-zero key: the key [`MLDSATrait::keygen_out`] and
    /// [`MLDSATrait::keygen_from_seed_out`] write into, so that the secret vectors are computed
    /// where they will live and never moved. It is not a generated key, and until one of them
    /// fills it, it makes no signer and signs nothing
    /// ([`KeyMaterialError::ActingOnZeroizedKey`]).
    ///
    /// # 🚨 Security Considerations 🚨
    ///
    /// The encoding of this key is not refused, the encoding methods having no error to give:
    /// it is the all-zero private key, which anyone can compute. Do not store or send the
    /// encoding of a key whose generation failed.
    ///
    /// The test is on `tr`, so a decoded key whose `tr` is all zero is refused in the same way;
    /// `tr` is a hash of the public key, and no generated key has one.
    pub fn zeroized() -> Self {
        Self {
            rho: [0u8; 32],
            K: Secret::new(),
            tr: [0u8; 64],
            s1_hat: Secret::new(),
            s2_hat: Secret::new(),
            t0_hat: P::VecK::new(),
            seed: None,
            preferred_format: PreferredKeyFormat::Both,
        }
    }

    /// [`KeyMaterialError::ActingOnZeroizedKey`] unless the key holds a key. `tr` says so: it is
    /// the 64-byte SHAKE256 hash of the public key, and all zero in the state
    /// [`zeroized`](Self::zeroized) makes and the `_out` generators leave on an error.
    pub(in crate::mldsa) fn check_filled(&self) -> Result<(), SignatureError> {
        check_filled_tr(&self.tr)
    }

    /// Back to the all-zero key, the secret fields wiped.
    pub(in crate::mldsa) fn clear(&mut self) {
        self.rho = [0u8; 32];
        self.K.zeroize();
        self.tr = [0u8; 64];
        self.s1_hat.zeroize();
        self.s2_hat.zeroize();
        self.t0_hat = P::VecK::new();
        self.seed = None;
        self.preferred_format = PreferredKeyFormat::Both;
    }

    /// FIPS 204 Algorithm 6 (ML-DSA.KeyGen_internal) from `seed`, which the caller has checked:
    /// every field of this key and of `pk` is computed where it lives.
    pub(in crate::mldsa) fn fill(&mut self, seed: &KeyMaterial<32>, pk: &mut MLDSAPublicKey<P>) {
        {
            // Alg 6 line 1: (rho, rho_prime, K) <- H(𝜉||IntegerToBytes(𝑘, 1)||IntegerToBytes(ℓ, 1), 128)
            //   ▷ expand seed
            let mut h = H::default();
            h.do_update(seed.ref_to_bytes());
            h.do_update(&(P::k as u8).to_le_bytes());
            h.do_update(&(P::l as u8).to_le_bytes());
            let mut h = h.finish_squeezer(&finish_token());
            // 𝜌 is what marks the public key as filled; nothing below this line can fail, and a
            // step that could would have to clear `pk` before returning.
            let bytes_written = h.do_output_out(&mut pk.rho);
            debug_assert_eq!(bytes_written, 32);
            let mut rho_prime: Secret<[u8; 64]> = Secret::new();
            let bytes_written = h.do_output_out(&mut *rho_prime);
            debug_assert_eq!(bytes_written, 64);
            let bytes_written = h.do_output_out(&mut *self.K);
            debug_assert_eq!(bytes_written, 32);

            // 4: (𝐬1, 𝐬2) ← ExpandS(𝜌′)
            expandS::<P>(&rho_prime, &mut self.s1_hat, &mut self.s2_hat);
        }
        self.s1_hat.ntt();

        {
            // 3: 𝐀_hat ← ExpandA(𝜌) ▷ 𝐀 is generated and stored in NTT representation as 𝐀
            let mut A_hat = P::MatrixA::new();
            expandA::<P>(&pk.rho, &mut A_hat);

            // 5: 𝐭 ← NTT−1(𝐀 ∘ NTT(𝐬1)) + 𝐬2
            //   ▷ compute 𝐭 = 𝐀𝐬1 + 𝐬2
            // 𝐭 is built in the key's 𝐭0, which step 6 leaves holding 𝐭0.
            A_hat.matrix_vector_ntt_out(&self.s1_hat, &mut self.t0_hat);
        }
        // Bound-keeping step before NTT⁻¹, not in FIPS 204: see [`Polynomial::reduce32`].
        self.t0_hat.reduce32();
        self.t0_hat.inv_ntt();
        self.t0_hat.add_vector_ntt(&self.s2_hat);
        self.t0_hat.conditional_add_q();

        // 6: (𝐭1, 𝐭0) ← Power2Round(𝐭)
        //   ▷ compress 𝐭
        //   ▷ PowerTwoRound is applied componentwise (see explanatory text in Section 7.4)
        // 8: 𝑝𝑘 ← pkEncode(𝜌, 𝐭1)
        power_2_round_vec(&mut self.t0_hat, &mut pk.t1);

        // 9: 𝑡𝑟 ← H(𝑝𝑘, 64)
        self.rho = pk.rho;
        pk.tr = pk.compute_tr();
        self.tr = pk.tr;

        // 10: 𝑠𝑘 ← skEncode(𝜌, 𝐾, 𝑡𝑟, 𝐬1, 𝐬2, 𝐭0)
        //   ▷ 𝐾 and 𝑡𝑟 are for use in signing
        // Deviation from the FIPS:
        //   Hold on to s1, s2, t0 in ntt form
        //   Note: the result here is not necessarily in reduced form, but since .reduce() is expensive,
        //   it is saved for the encode() operation since that is the only place where it matters
        //   to have them in normalized form.
        self.s2_hat.ntt();
        self.t0_hat.ntt();
        self.seed = Some(seed.clone());
        self.preferred_format = PreferredKeyFormat::Both;

        // 11: return (𝑝𝑘, 𝑠𝑘)
    }

    /// Algorithm 24 skEncode(𝜌, 𝐾, 𝑡𝑟, 𝐬1, 𝐬2, 𝐭0)
    /// Encodes a secret key for ML-DSA into a byte string.
    /// Input: 𝜌 ∈ 𝔹32, 𝐾 ∈ 𝔹32, 𝑡𝑟 ∈ 𝔹64 , 𝐬1 ∈ 𝑅ℓ with coefficients in [−𝜂, 𝜂], 𝐬2 ∈ 𝑅𝑘 with
    /// coefficients in [−𝜂, 𝜂], 𝐭0 ∈ 𝑅𝑘 with coefficients in [−2𝑑−1 + 1, 2𝑑−1].
    /// Output: Private key 𝑠𝑘 ∈ 𝔹32+32+64+32⋅((𝑘+ℓ)⋅bitlen (2𝜂)+𝑑𝑘).
    pub(in crate::mldsa) fn sk_encode_out(&self, out: &mut [u8]) -> usize {
        debug_assert_eq!(out.len(), P::SK_LEN);
        out.fill(0);

        // counter of progress along the output buffer
        let mut off: usize = 0;

        out[0..32].copy_from_slice(&self.rho);
        out[32..64].copy_from_slice(&*self.K);
        out[64..128].copy_from_slice(&self.tr);
        off += 128;

        let mut buf = [0u8; 32 * 4]; // largest possible buffer
        let eta_pack_len = P::POLY_ETA_PACKED_LEN;

        let sk_chunks = out[off..off + P::l * eta_pack_len].chunks_mut(eta_pack_len);
        debug_assert_eq!(sk_chunks.len(), P::l);
        for (sk_chunk, s1_hat_i) in sk_chunks.into_iter().zip(self.s1_hat.elems()) {
            // Deviation from the FIPS:
            //   We are holding these in ntt form, so need to convert back to standard form
            let mut s1_i = *s1_hat_i;
            s1_i.reduce();
            s1_i.inv_ntt();

            bit_pack_eta::<P>(&s1_i, &mut buf);
            sk_chunk.copy_from_slice(&buf[..eta_pack_len]);
        }
        off += P::l * eta_pack_len;

        let sk_chunks = out[off..off + P::k * eta_pack_len].chunks_mut(eta_pack_len);
        debug_assert_eq!(sk_chunks.len(), P::k);
        for (sk_chunk, s2_hat_i) in sk_chunks.into_iter().zip(self.s2_hat.elems()) {
            // Deviation from the FIPS:
            //   We are holding these in ntt form, so need to convert back to standard form
            let mut s2_i = *s2_hat_i;
            s2_i.reduce();
            s2_i.inv_ntt();

            bit_pack_eta::<P>(&s2_i, &mut buf);
            sk_chunk.copy_from_slice(&buf[..eta_pack_len]);
        }
        off += P::k * eta_pack_len;

        let sk_chunks = out[off..off + P::k * POLY_T0PACKED_LEN].chunks_mut(POLY_T0PACKED_LEN);
        debug_assert_eq!(sk_chunks.len(), P::k);
        for (sk_chunk, t0_hat_i) in sk_chunks.into_iter().zip(self.t0_hat.elems()) {
            // Deviation from the FIPS:
            //   We are holding these in ntt form, so need to convert back to standard form
            let mut t0_i = *t0_hat_i;
            t0_i.reduce();
            t0_i.inv_ntt();

            sk_chunk.copy_from_slice(&bit_pack_t0(&t0_i));
        }

        P::SK_LEN
    }

    /// The encoding in a parameter-set-sized `Secret` buffer; see [`MLDSAPublicKey::encode_buf`].
    fn encode_buf(&self) -> Secret<P::SkEncoded> {
        let mut out = Secret::<P::SkEncoded>::new();
        self.sk_encode_out((*out).as_mut());
        out
    }

    /// The form the key prefers to be written in, by an encoding that has the choice:
    /// [`PreferredKeyFormat::Both`] for a key that holds its seed, unless
    /// a copy made by [`with_preferred_format`](Self::with_preferred_format) says otherwise, and
    /// [`PreferredKeyFormat::ExpandedKey`] for one that does not.
    pub fn preferred_format(&self) -> PreferredKeyFormat {
        match self.seed {
            Some(_) => self.preferred_format,
            None => PreferredKeyFormat::ExpandedKey,
        }
    }

    /// A copy of the key that prefers to be written in `format`, this one left as it was. The
    /// copy differs in nothing else: not in the key, its own encoding, or what it is equal to.
    ///
    /// # Errors
    /// [`SignatureError::EncodingError`] for a form with the seed in it, of a key that holds no
    /// seed: the key cannot be written that way.
    pub fn with_preferred_format(
        &self,
        format: PreferredKeyFormat,
    ) -> Result<Self, SignatureError> {
        if self.seed.is_none() && format != PreferredKeyFormat::ExpandedKey {
            return Err(SignatureError::EncodingError("the key holds no seed"));
        }
        let mut key = self.clone();
        key.preferred_format = format;
        Ok(key)
    }

    /// Algorithm 25 skDecode(𝑠𝑘)
    /// Reverses the procedure skEncode.
    /// Input: Private key 𝑠𝑘 ∈ 𝔹32+32+64+32⋅((ℓ+𝑘)⋅bitlen (2𝜂)+𝑑𝑘).
    /// Output: 𝜌 ∈ 𝔹32, 𝐾 ∈ 𝔹32, 𝑡𝑟 ∈ 𝔹64 ,
    /// 𝐬1 ∈ 𝑅ℓ, 𝐬2 ∈ 𝑅𝑘, 𝐭0 ∈ 𝑅𝑘 with coefficients in [−2𝑑−1 + 1, 2𝑑−1].
    pub(in crate::mldsa) fn sk_decode<const SK_LEN: usize>(
        sk: &[u8; SK_LEN],
    ) -> Result<Self, KeyDecodingError>
    where
        P: PrivateKeyLen<SK_LEN>,
    {
        #[cfg(feature = "fips")]
        if crate::mldsa::self_test::require_passed().is_err() {
            return Err(KeyDecodingError(crate::mldsa::self_test::NOT_OPERATIONAL));
        }
        Self::sk_decode_below_gate(sk)
    }

    /// [`sk_decode`](Self::sk_decode) below its gate, which the `fips` feature's self-test calls
    /// as well.
    #[inline(always)]
    pub(in crate::mldsa) fn sk_decode_below_gate<const SK_LEN: usize>(
        sk: &[u8; SK_LEN],
    ) -> Result<Self, KeyDecodingError>
    where
        P: PrivateKeyLen<SK_LEN>,
    {
        // Construct the (Secret-protected) key up front and unpack each field directly into it,
        // rather than decoding into unprotected temporaries and copying them in at the end. This
        // way the secret material is written straight into its protected home; and if a range
        // check below fails, `key` is dropped and its `Secret` fields are zeroized on the way out.
        let mut key = Self {
            rho: sk[0..32].try_into().unwrap(),
            K: Secret::new(),
            tr: sk[64..128].try_into().unwrap(),
            s1_hat: Secret::new(),
            s2_hat: Secret::new(),
            t0_hat: P::VecK::new(),
            seed: None,
            preferred_format: PreferredKeyFormat::Both,
        };
        key.K.copy_from_slice(&sk[32..64]);
        let mut off = 128;
        let eta_pack_len = P::POLY_ETA_PACKED_LEN;
        let eta = P::eta as i32;

        // unpack s1 directly into key.s1_hat so that we don't make additional non-Secret copies.
        let sk_chunks = sk[off..off + (P::l * eta_pack_len)].chunks(eta_pack_len);
        debug_assert_eq!(sk_chunks.len(), P::l);
        for (s1_i, sk_chunk) in key.s1_hat.elems_mut().iter_mut().zip(sk_chunks) {
            // 3: 𝐬1[𝑖] ← BitUnpack(𝑦𝑖, 𝜂, 𝜂)
            //  ▷ this may lie outside [−𝜂, 𝜂] if input is malformed
            bit_unpack_eta_out::<P>(sk_chunk, s1_i);

            // check that the coefficients are within the expected range
            for coeff in s1_i.coeffs.iter() {
                if *coeff < -eta || *coeff > eta {
                    return Err(KeyDecodingError("Invalid or corrupted key"));
                }
            }
        }
        // Deviation from the FIPS:
        //   Convert this to ntt form as part of decode
        key.s1_hat.ntt();
        off += P::l * eta_pack_len;

        // unpack s2 directly into key.s2_hat so that we don't make additional non-Secret copies.
        let sk_chunks = sk[off..off + (P::k * eta_pack_len)].chunks(eta_pack_len);
        debug_assert_eq!(sk_chunks.len(), P::k);
        for (s2_i, sk_chunk) in key.s2_hat.elems_mut().iter_mut().zip(sk_chunks) {
            // 6: 𝐬2[𝑖] ← BitUnpack(𝑧𝑖, 𝜂, 𝜂)
            //  ▷ this may lie outside [−𝜂, 𝜂] if input is malformed
            bit_unpack_eta_out::<P>(sk_chunk, s2_i);

            // check that the coefficients are within the expected range
            for coeff in s2_i.coeffs.iter() {
                if *coeff < -eta || *coeff > eta {
                    return Err(KeyDecodingError("Invalid or corrupted key"));
                }
            }
        }
        // Deviation from the FIPS:
        // Convert this to ntt form as part of decode
        key.s2_hat.ntt();
        off += P::k * eta_pack_len;

        // unpack t0 directly into key.t0_hat
        let (sk_chunks, last_chunk) =
            sk[off..off + (P::k * POLY_T0PACKED_LEN)].as_chunks::<POLY_T0PACKED_LEN>();

        // that should divide evenly the remainder of the array
        debug_assert_eq!(sk_chunks.len(), P::k);
        debug_assert_eq!(last_chunk.len(), 0);

        for (t0_i, sk_chunk) in key.t0_hat.elems_mut().iter_mut().zip(sk_chunks) {
            bit_unpack_t0_out(sk_chunk, t0_i);
        }
        // Deviation from the FIPS:
        // Convert this to ntt form as part of decode
        key.t0_hat.ntt();

        Ok(key)
    }
}

/// The step every signing path shares: FIPS 204 Algorithm 7 over an externally computed mu with
/// the randomizer `rnd` already chosen. Module-private so that `rnd` is never a caller's choice: the
/// public methods draw it from the caller's RNG (the hedged variant of Section 3.4), and a
/// known-answer test that must reproduce a vector's `rnd` passes an RNG that returns it.
pub(in crate::mldsa) trait SignMuWithRnd<P: MLDSAParams> {
    /// `output` is zeroized first and left so on every error.
    fn sign_mu_with_rnd_out<const SIG_LEN: usize>(
        &self,
        mu: &[u8; MLDSA_MU_LEN],
        rnd: &[u8; MLDSA_RND_LEN],
        output: &mut [u8; SIG_LEN],
    ) -> Result<usize, SignatureError>
    where
        P: SignatureLen<SIG_LEN>,
    {
        output.fill(0);
        #[cfg(feature = "fips")]
        crate::mldsa::self_test::require_passed()?;
        self.sign_mu_below_gate_out(mu, rnd, output)
    }

    /// [`sign_mu_with_rnd_out`](Self::sign_mu_with_rnd_out) below its gate, which the `fips`
    /// feature's self-test and pair-wise consistency test call as well.
    fn sign_mu_below_gate_out<const SIG_LEN: usize>(
        &self,
        mu: &[u8; MLDSA_MU_LEN],
        rnd: &[u8; MLDSA_RND_LEN],
        output: &mut [u8; SIG_LEN],
    ) -> Result<usize, SignatureError>
    where
        P: SignatureLen<SIG_LEN>;
}

/// General trait for all ML-DSA private keys types.
pub trait MLDSAPrivateKeyTrait<P: MLDSAParams>: Sized + SignMuWithRnd<P> {
    /// Get a ref to the seed, if there is one stored with this private key
    fn seed(&self) -> Option<&KeyMaterial<32>>;

    /// Get a ref to the key hash `tr`.
    fn tr(&self) -> &[u8; 64];

    /// This is a partial implementation of keygen_internal(), and probably not allowed in FIPS mode.
    ///
    /// The key it returns holds the hash of its own encoding, computed here.
    fn derive_pk(&self) -> MLDSAPublicKey<P>;
    /// The message representative mu of `msg` under `ctx`, from the key's `tr`; see
    /// [`MLDSAPublicKeyTrait::compute_mu`].
    fn compute_mu(&self, msg: &[u8], ctx: &[u8]) -> Result<[u8; MLDSA_MU_LEN], SignatureError> {
        let mut mb = self.create_mu_builder(ctx)?;
        mb.do_update(msg);
        Ok(mb.do_final())
    }

    /// The streaming form of [`compute_mu`](Self::compute_mu): a [`MuBuilder`] bound to this
    /// key's `tr` and to `ctx`, which then takes the message in chunks. `ctx` longer than 255
    /// bytes is the error of FIPS 204 Algorithm 2, line 1.
    fn create_mu_builder(&self, ctx: &[u8]) -> Result<MuBuilder, SignatureError> {
        #[cfg(feature = "fips")]
        crate::mldsa::self_test::require_passed()?;
        MuBuilder::from_tr(self.tr(), ctx)
    }

    /// Signs an externally computed message representative `mu`: FIPS 204 Algorithm 7 with
    /// line 6 removed, which FIPS 204 and NIST's FAQ on it allow, the representative being one
    /// that "may optionally be computed in a different cryptographic module". This is the
    /// "external mu" interface: the application computes `mu` with
    /// [`MLDSAPublicKeyTrait::compute_mu`] or [`MuBuilder`] and sends only that to the module
    /// holding the key, which serves a message too large to move (a network HSM, a smartcard
    /// over near-field radio) or too sensitive to transmit. The signature is indistinguishable
    /// from one made over the message by [`SigningKey::create_signer`], and unlike a HashML-DSA
    /// signature it verifies with a standard ML-DSA verifier, which need not know how `mu` was
    /// made. The hedged variant: `rnd` is drawn from `rng`.
    ///
    /// # Errors
    /// [`SignatureError::RejectionLimitExceeded`] if the bounded rejection loop (FIPS 204
    /// Section 6.2) runs out, which has negligible probability, and the RNG's error if `rnd`
    /// cannot be drawn; nothing is written.
    ///
    /// [`SigningKey::create_signer`]: bouncycastle_core::signature_key::SigningKey::create_signer
    fn sign_mu<const SIG_LEN: usize>(
        &self,
        mu: &[u8; MLDSA_MU_LEN],
        rng: &mut dyn RNG,
    ) -> Result<[u8; SIG_LEN], SignatureError>
    where
        P: SignatureLen<SIG_LEN>,
    {
        let mut out = [0u8; SIG_LEN];
        self.sign_mu_out(mu, rng, &mut out)?;
        Ok(out)
    }

    /// As [`sign_mu`](Self::sign_mu), writing into `output`; returns the number of bytes written.
    /// `output` is zeroized first and left so on every error.
    fn sign_mu_out<const SIG_LEN: usize>(
        &self,
        mu: &[u8; MLDSA_MU_LEN],
        rng: &mut dyn RNG,
        output: &mut [u8; SIG_LEN],
    ) -> Result<usize, SignatureError>
    where
        P: SignatureLen<SIG_LEN>,
    {
        // Cleared before the draw, so that an RNG failure leaves no stale bytes in it.
        output.fill(0);
        let mut rnd = Rnd::new();
        draw_rnd(rng, &mut rnd)?;
        self.sign_mu_with_rnd_out(mu, &rnd, output)
    }

    /// FIPS 204 Section 3.4, the deterministic variant of [`sign_mu`](Self::sign_mu): `rnd` is
    /// 32 zero bytes, so the signature is a function of the key and `mu` alone. See the module
    /// docs on `rnd` for what that gives up.
    fn sign_mu_deterministic<const SIG_LEN: usize>(
        &self,
        mu: &[u8; MLDSA_MU_LEN],
    ) -> Result<[u8; SIG_LEN], SignatureError>
    where
        P: SignatureLen<SIG_LEN>,
    {
        let mut out = [0u8; SIG_LEN];
        self.sign_mu_deterministic_out(mu, &mut out)?;
        Ok(out)
    }

    /// As [`sign_mu_deterministic`](Self::sign_mu_deterministic), writing into `output`.
    fn sign_mu_deterministic_out<const SIG_LEN: usize>(
        &self,
        mu: &[u8; MLDSA_MU_LEN],
        output: &mut [u8; SIG_LEN],
    ) -> Result<usize, SignatureError>
    where
        P: SignatureLen<SIG_LEN>,
    {
        self.sign_mu_with_rnd_out(mu, &[0u8; MLDSA_RND_LEN], output)
    }
}

pub(in crate::mldsa) trait MLDSAPrivateKeyInternalTrait<P: MLDSAParams>:
    Sized
{
    /// Get a ref to K
    fn K(&self) -> &Secret<[u8; 32]>;
    /// Get a ref to s1
    fn s1_hat(&self) -> &P::VecL;
    /// Get a ref to s2
    fn s2_hat(&self) -> &P::VecK;
    /// Get a ref to t0
    fn t0_hat(&self) -> &P::VecK;
}

impl<P: MLDSAParams> MLDSAPrivateKeyTrait<P> for MLDSAPrivateKey<P> {
    fn seed(&self) -> Option<&KeyMaterial<32>> {
        #[cfg(feature = "fips")]
        crate::mldsa::self_test::assert_encodable();
        self.seed.as_ref()
    }

    fn tr(&self) -> &[u8; 64] {
        &self.tr
    }

    fn derive_pk(&self) -> MLDSAPublicKey<P> {
        #[cfg(feature = "fips")]
        crate::mldsa::self_test::assert_passed();
        // 5: 𝐭 ← NTT−1(𝐀 ∘ NTT(𝐬1)) + 𝐬2
        //   ▷ compute 𝐭 = 𝐀𝐬1 + 𝐬2
        let mut t = {
            // scope for A_hat
            // 3: 𝐀 ← ExpandA(𝜌)
            //   ▷ 𝐀 is generated and stored in NTT representation as 𝐀
            let mut A_hat = P::MatrixA::new();
            expandA::<P>(&self.rho, &mut A_hat);

            let mut t_ntt = A_hat.matrix_vector_ntt(&self.s1_hat);
            // Bound-keeping step before NTT⁻¹, not in FIPS 204: see [`Polynomial::reduce32`].
            t_ntt.reduce32();
            t_ntt.inv_ntt();
            t_ntt
        };

        {
            // Deviation from the FIPS:
            // Because s2 is in ntt form, it is necessary to reverse that here before adding it to t
            let mut s2: Secret<P::VecK> = self.s2_hat.clone();
            s2.reduce();
            s2.inv_ntt();

            t.add_vector_ntt(&s2);
            t.conditional_add_q();
        }
        // 6: (𝐭1, 𝐭0) ← Power2Round(𝐭)
        //   ▷ compress 𝐭
        //   ▷ PowerTwoRound is applied componentwise (see explanatory text in Section 7.4)
        let mut t1 = P::VecK::new();
        power_2_round_vec(&mut t, &mut t1);

        // 𝑡𝑟 is the hash of the key derived here, and not the one this key holds: a private key
        // decoded from its encoding took its 𝑡𝑟 from there unchecked (FIPS 204, Algorithm 25),
        // and verification is over H(𝑝𝑘, 64) (Algorithm 8, line 6).
        let mut pk =
            <MLDSAPublicKey<P> as MLDSAPublicKeyInternalTrait<P>>::new(self.rho, t1, [0u8; 64]);
        pk.tr = pk.compute_tr();
        pk
    }
}

impl<P: MLDSAParams> MLDSAPrivateKeyInternalTrait<P> for MLDSAPrivateKey<P> {
    fn K(&self) -> &Secret<[u8; 32]> {
        &self.K
    }

    fn s1_hat(&self) -> &P::VecL {
        &self.s1_hat
    }

    fn s2_hat(&self) -> &P::VecK {
        &self.s2_hat
    }

    fn t0_hat(&self) -> &P::VecK {
        &self.t0_hat
    }
}

impl<P: PrivateKeyLen<SK_LEN>, const SK_LEN: usize> PrivateKey<SK_LEN> for MLDSAPrivateKey<P> {
    fn encode(&self) -> [u8; SK_LEN] {
        #[cfg(feature = "fips")]
        crate::mldsa::self_test::assert_encodable();
        let mut out = [0u8; SK_LEN];
        let bytes_written = self.sk_encode_out(&mut out);
        debug_assert_eq!(bytes_written, SK_LEN);

        out
    }

    fn encode_out(&self, out: &mut [u8; SK_LEN]) -> usize {
        out.fill(0);
        #[cfg(feature = "fips")]
        crate::mldsa::self_test::assert_encodable();

        self.sk_encode_out(out)
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self, KeyDecodingError> {
        if bytes.len() != SK_LEN {
            return Err(KeyDecodingError("Provided key bytes are the incorrect length"));
        }
        let bytes_sized: &[u8; SK_LEN] = bytes[..SK_LEN].try_into().unwrap();

        Self::sk_decode(bytes_sized)
    }
}

impl<P: MLDSAParams> Eq for MLDSAPrivateKey<P> {}

impl<P: MLDSAParams> PartialEq for MLDSAPrivateKey<P> {
    fn eq(&self, other: &Self) -> bool {
        let self_encoded = self.encode_buf();
        let other_encoded = other.encode_buf();
        bouncycastle_utils::ct::ct_eq_bytes((*self_encoded).as_ref(), (*other_encoded).as_ref())
    }
}

/// The key's type and an identifier of its public key (a 20-byte XOR fold of `tr`), or
/// `no key` for a key never filled; nothing of the private key. For a decoded
/// key, `tr` is as its encoding gave it.
impl<P: MLDSAParams> fmt::Debug for MLDSAPrivateKey<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_private_key(f, format_args!("MLDSAPrivateKey<{}>", P::ALG_NAME), &self.tr)
    }
}

/// The same as `Debug`.
impl<P: MLDSAParams> Display for MLDSAPrivateKey<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

/// An ML-DSA private key with its public matrix 𝐀̂ expanded once, for repeated signatures under the
/// same key: it borrows the [`MLDSAPrivateKey`], so the secret exists in one place, and carries the
/// matrix beside it (see the module's Memory Usage table). It implements the same signing roles as
/// the key it borrows; the encoding is the borrowed key's, [`key()`](Self::key).
pub struct MLDSAPrivateKeyExpanded<'k, P: MLDSAParams> {
    pub(in crate::mldsa) sk: &'k MLDSAPrivateKey<P>,
    pub(in crate::mldsa) A_hat: P::MatrixA,
}

impl<'k, P: MLDSAParams> MLDSAPrivateKeyExpanded<'k, P> {
    /// The key this expansion was made from.
    pub fn key(&self) -> &'k MLDSAPrivateKey<P> {
        self.sk
    }
}

/// See the note on [`MLDSAPublicKey`]'s `Clone` for why this is not derived.
impl<P: MLDSAParams> Clone for MLDSAPrivateKeyExpanded<'_, P> {
    fn clone(&self) -> Self {
        Self { sk: self.sk, A_hat: self.A_hat.clone() }
    }
}

impl<P: MLDSAParams> PartialEq for MLDSAPrivateKeyExpanded<'_, P> {
    fn eq(&self, other: &Self) -> bool {
        self.sk.eq(other.sk)
    }
}

impl<P: MLDSAParams> Eq for MLDSAPrivateKeyExpanded<'_, P> {}

/// The key's type and an identifier of its public key (a 20-byte XOR fold of `tr`), or
/// `no key` for a key never filled; nothing of the private key. For a decoded
/// key, `tr` is as its encoding gave it.
impl<P: MLDSAParams> Debug for MLDSAPrivateKeyExpanded<'_, P> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        fmt_private_key(f, format_args!("MLDSAPrivateKeyExpanded<{}>", P::ALG_NAME), &self.sk.tr)
    }
}

/// The same as `Debug`.
impl<P: MLDSAParams> Display for MLDSAPrivateKeyExpanded<'_, P> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

impl<'k, P: MLDSAParams> From<&'k MLDSAPrivateKey<P>> for MLDSAPrivateKeyExpanded<'k, P> {
    /// Expands the public matrix A once, for repeated signatures under the same private key.
    // Not inlined, and neither is `sign_internal`; see the public key's `from`.
    #[inline(never)]
    fn from(sk: &'k MLDSAPrivateKey<P>) -> Self {
        #[cfg(feature = "fips")]
        crate::mldsa::self_test::assert_passed();
        Self::expand_below_gate(sk)
    }
}

impl<'k, P: MLDSAParams> MLDSAPrivateKeyExpanded<'k, P> {
    /// The expansion [`From`] makes, below its gate.
    #[inline(always)]
    pub(in crate::mldsa) fn expand_below_gate(sk: &'k MLDSAPrivateKey<P>) -> Self {
        let mut expanded = Self { sk, A_hat: P::MatrixA::new() };
        expandA::<P>(&sk.rho, &mut expanded.A_hat);
        expanded
    }
}

impl<P: MLDSAParams> MLDSAPrivateKeyTrait<P> for MLDSAPrivateKeyExpanded<'_, P> {
    fn seed(&self) -> Option<&KeyMaterial<32>> {
        self.sk.seed()
    }

    fn tr(&self) -> &[u8; 64] {
        self.sk.tr()
    }

    fn derive_pk(&self) -> MLDSAPublicKey<P> {
        self.sk.derive_pk()
    }
}

impl<P: MLDSAParams> SignMuWithRnd<P> for MLDSAPrivateKey<P> {
    #[inline(always)]
    fn sign_mu_below_gate_out<const SIG_LEN: usize>(
        &self,
        mu: &[u8; MLDSA_MU_LEN],
        rnd: &[u8; MLDSA_RND_LEN],
        output: &mut [u8; SIG_LEN],
    ) -> Result<usize, SignatureError>
    where
        P: SignatureLen<SIG_LEN>,
    {
        output.fill(0);
        self.check_filled()?;
        // 𝐀̂ = ExpandA(𝜌) into a local of this frame, as `verify_mu` does.
        let mut A_hat = P::MatrixA::new();
        expandA::<P>(&self.rho, &mut A_hat);
        sign_internal::<P, Self, SIG_LEN>(self, &A_hat, mu, rnd, output)
    }
}

impl<P: MLDSAParams> SignMuWithRnd<P> for MLDSAPrivateKeyExpanded<'_, P> {
    /// Signs with the expanded matrix the key carries.
    #[inline(always)]
    fn sign_mu_below_gate_out<const SIG_LEN: usize>(
        &self,
        mu: &[u8; MLDSA_MU_LEN],
        rnd: &[u8; MLDSA_RND_LEN],
        output: &mut [u8; SIG_LEN],
    ) -> Result<usize, SignatureError>
    where
        P: SignatureLen<SIG_LEN>,
    {
        output.fill(0);
        self.sk.check_filled()?;
        sign_internal::<P, MLDSAPrivateKey<P>, SIG_LEN>(self.sk, &self.A_hat, mu, rnd, output)
    }
}
