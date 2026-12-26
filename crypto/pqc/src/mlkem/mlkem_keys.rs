use crate::PreferredKeyFormat;
use crate::key_id::fmt_private_key;
use crate::mlkem::aux_functions::expandA;
use crate::mlkem::matrix::MatrixTrait;
use crate::mlkem::matrix::VectorTrait;
use crate::mlkem::mlkem::wipe::*;
use crate::mlkem::mlkem::{H, MLKEM, POLY_BYTES, q};
use crate::mlkem::params::{
    MLKEM512Params, MLKEM768Params, MLKEM1024Params, MLKEMParams, PrivateKeyLen, PublicKeyLen,
};
use crate::mlkem_common::aux_functions::{byte_decode, byte_encode, byte_encode_out};
use bouncycastle_core::errors::KeyMaterialError;
use bouncycastle_core::errors::{KEMError, KeyDecodingError};
use bouncycastle_core::hazmat::do_hazardous_operations;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::traits::{Hash, HashOneShot, PrivateKey, PublicKey};
use bouncycastle_utils::ct::ct_eq_bytes;
use bouncycastle_utils::secret::{Secret, ZeroizablePrimitive};
use bouncycastle_utils::stack_wipe::in_wiped_frame_scaled;
use core::fmt;
use core::fmt::{Debug, Display, Formatter};

// imports just for docs
#[allow(unused_imports)]
use crate::mlkem::mlkem::MLKEMTrait;
#[allow(unused_imports)]
use crate::mlkem_common::polynomial::Polynomial;

/* Pub Types */

/// ML-KEM-512 Public Key
pub type MLKEM512PublicKey = MLKEMPublicKey<MLKEM512Params>;
/// ML-KEM-512 Private Key
pub type MLKEM512PrivateKey = MLKEMPrivateKey<MLKEM512Params>;
/// ML-KEM-768 Public Key
pub type MLKEM768PublicKey = MLKEMPublicKey<MLKEM768Params>;
/// ML-KEM-768 Private Key
pub type MLKEM768PrivateKey = MLKEMPrivateKey<MLKEM768Params>;
/// ML-KEM-1024 Public Key
pub type MLKEM1024PublicKey = MLKEMPublicKey<MLKEM1024Params>;
/// ML-KEM-1024 Private Key
pub type MLKEM1024PrivateKey = MLKEMPrivateKey<MLKEM1024Params>;

/* Pre-expanded keys for repeated operations */

/// ML-KEM-512 Public Key with a pre-expanded public matrix A for repeated encaps operations.
pub type MLKEM512PublicKeyExpanded = MLKEMPublicKeyExpanded<MLKEM512Params>;
/// ML-KEM-512 Private Key with a pre-expanded public matrix A for repeated decaps operations.
pub type MLKEM512PrivateKeyExpanded = MLKEMPrivateKeyExpanded<MLKEM512Params>;
/// ML-KEM-768 Public Key with a pre-expanded public matrix A for repeated encaps operations.
pub type MLKEM768PublicKeyExpanded = MLKEMPublicKeyExpanded<MLKEM768Params>;
/// ML-KEM-768 Private Key with a pre-expanded public matrix A for repeated decaps operations.
pub type MLKEM768PrivateKeyExpanded = MLKEMPrivateKeyExpanded<MLKEM768Params>;
/// ML-KEM-1024 Public Key with a pre-expanded public matrix A for repeated encaps operations.
pub type MLKEM1024PublicKeyExpanded = MLKEMPublicKeyExpanded<MLKEM1024Params>;
/// ML-KEM-1024 Private Key with a pre-expanded public matrix A for repeated decaps operations.
pub type MLKEM1024PrivateKeyExpanded = MLKEMPrivateKeyExpanded<MLKEM1024Params>;

/// An ML-KEM public key.
///
/// The parameter set fixes every length, so `P` is the only type parameter. [`PublicKey`]
/// takes the encoded length as a const generic, and an associated const of a type parameter may
/// not be used as one, so its impl is generic over the length and bound through the per-length
/// trait (`P: PublicKeyLen<PK_LEN>`), which has one impl per parameter set and so lets the length
/// be inferred from `P`.
///
/// The key holds H(ek), the hash of its encoding, which encapsulation takes (FIPS 203 Algorithm
/// 17, line 1) and `Debug` shows a fold of. Decoding computes it, once; key generation computes
/// it for the private key, whose public key is a copy.
pub struct MLKEMPublicKey<P: MLKEMParams> {
    t_hat: P::VecK,
    rho: [u8; 32],
    /// H(ek) of this 𝐭̂ and 𝜌, or all zero in the all-zero key.
    pk_hash: [u8; 32],
}

impl<P: MLKEMParams> MLKEMPublicKey<P> {
    /// FIPS 203 Algorithm 13, lines 3-7 and the first half of line 18, into this key: 𝜌 is set
    /// and 𝐭̂ ← 𝐀̂ ∘ 𝐬̂, with 𝐀̂ = ExpandA(𝜌) expanded for the product and dropped.
    // Inlined so the 𝐀̂ matrix lives in `pke_keygen_out`'s frame: a frame of its own stacks it on
    // top of the caller's, about 2 to 5 kB more on KeyGen (measured with `#[inline(never)]`).
    #[inline(always)]
    pub(in crate::mlkem) fn keygen_A_hat_s_hat(&mut self, rho: &[u8; 32], s_hat: &P::VecK) {
        self.rho = *rho;
        // 3: for (𝑖 ← 0; 𝑖 < 𝑘; 𝑖++)
        //  ▷ generate matrix A_hat ∈ (ℤ256)^k x k
        let mut A_hat = P::MatrixA::new();
        expandA::<P>(&self.rho, &mut A_hat);

        A_hat.matrix_vector_ntt_out::<false>(s_hat, &mut self.t_hat);
    }

    /// FIPS 203 Algorithm 13, the second half of line 18: 𝐭̂ ← 𝐭̂ + 𝐞̂.
    #[inline(always)]
    pub(in crate::mlkem) fn keygen_add_e_hat(&mut self, e_hat: &P::VecK) {
        self.t_hat.add_vector_ntt(e_hat);
    }

    /// The all-zero key, which an unfilled [`MLKEMPrivateKey`] holds until key generation
    /// writes ek into it.
    // A constant, so that a private key is zeroed where it is built: a value built field by
    // field by a function is a temporary of the private key's constructor first, a vector
    // more of stack under key generation by value.
    pub(in crate::mlkem) const ZEROIZED: Self = Self {
        t_hat: <P::VecK as ZeroizablePrimitive>::ZEROED,
        rho: [0u8; 32],
        pk_hash: [0u8; 32],
    };

    /// Back to the all-zero key.
    pub(in crate::mlkem) fn clear(&mut self) {
        self.t_hat = P::VecK::new();
        self.rho = [0u8; 32];
        self.pk_hash = [0u8; 32];
    }
}

// Written out rather than derived: `#[derive(Clone)]` would demand `P: Clone`, and `P` is a
// marker for the parameter set that is never stored, only used to name the field types.
impl<P: MLKEMParams> Clone for MLKEMPublicKey<P> {
    fn clone(&self) -> Self {
        Self { t_hat: self.t_hat, rho: self.rho, pk_hash: self.pk_hash }
    }
}

/// General trait for all ML-KEM public keys types.
pub trait MLKEMPublicKeyTrait<P: MLKEMParams>: Sized {
    /// Decodes an encapsulation key, FIPS 203 Algorithm 14 (K-PKE.Encrypt) lines 2-3:
    /// 𝐭̂ ← ByteDecode12(ekPKE\[0 ∶ 384𝑘]), 𝜌 ← ekPKE\[384𝑘 ∶ 384𝑘 + 32], with the Section 7.2
    /// modulus check on 𝐭̂, and computes the H(ek) the key holds.
    /// Input: encapsulation key ek ∈ 𝔹^(384𝑘+32).
    /// Output: 𝐭̂ ∈ (ℤ𝑞^256)^𝑘, 𝜌 ∈ 𝔹^32, or an error if a coefficient is not in \[0, 𝑞 − 1].
    ///
    /// # Errors
    /// With the `fips` feature, [`KEMError::SelfTestNotPassed`] in the FIPS 140-3 error state,
    /// the hash being a service of the module.
    fn pk_decode<const PK_LEN: usize>(pk: &[u8; PK_LEN]) -> Result<Self, KEMError>
    where
        P: PublicKeyLen<PK_LEN>;
    /// H(ek), SHA3-256 of the public key's encoding (FIPS 203 Algorithm 16, step 3), computed
    /// again: the key holds it, and neither encapsulation nor `Debug` calls this. A hash
    /// service: with the `fips` feature it panics in the FIPS 140-3 error state, as SHA-3 does,
    /// where the key's `Debug` and its encoding still answer.
    fn compute_hash(&self) -> [u8; 32];
}

pub(in crate::mlkem) trait MLKEMPublicKeyInternalTrait<P: MLKEMParams>:
    MLKEMPublicKeyTrait<P>
{
    /// Runs an encapsulation to this form of the key, into buffers the caller holds, under its
    /// stack wipe.
    fn in_encaps_frame<R>(f: impl FnOnce() -> R) -> R;

    /// Runs an encapsulation by value to this form of the key under its stack wipe.
    fn in_encaps_pair_frame<R>(f: impl FnOnce() -> R) -> R;

    /// Get a ref to t_hat
    fn t_hat(&self) -> &P::VecK;

    /// Get a ref to 𝜌, the seed of 𝐀̂
    fn rho(&self) -> &[u8; 32];

    /// H(ek), as the key holds it.
    fn pk_hash(&self) -> &[u8; 32];

    /// The expanded 𝐀̂, if this key holds one; `None` and the caller expands it from 𝜌.
    fn A_hat_cached(&self) -> Option<&P::MatrixA>;
}

impl<P: MLKEMParams> MLKEMPublicKey<P> {
    /// FIPS 203 Algorithm 13 (K-PKE.KeyGen) line 19, ekPKE ← ByteEncode12(𝐭̂) ‖ 𝜌, into a slice
    /// of the encoded length. Shared by the array encoding and the private-key encoding that
    /// embeds ek, so the length is a run-time `debug_assert` here and a type elsewhere.
    pub(in crate::mlkem) fn encode_into(&self, out: &mut [u8]) {
        debug_assert_eq!(POLY_BYTES, 12 * 32);
        debug_assert_eq!(out.len(), P::PK_LEN);

        let (pk_chunks, last_chunk) = out.as_chunks_mut::<POLY_BYTES>();

        // that should divide evenly the remainder of the array, leaving space for rho at the end
        debug_assert_eq!(pk_chunks.len(), P::k);
        debug_assert_eq!(last_chunk.len(), 32);

        for (pk_chunk, t_i) in pk_chunks.iter_mut().zip(self.t_hat.elems()) {
            pk_chunk.copy_from_slice(&byte_encode::<12, POLY_BYTES>(t_i));
        }
        last_chunk.copy_from_slice(&self.rho);
    }

    /// The inverse of [`Self::encode_into`], with the Section 7.2 modulus check; see
    /// [`MLKEMPublicKeyTrait::pk_decode`]. H(ek) is taken over `pk` itself, which is the
    /// encoding of the key it decodes to once every coefficient is known to be reduced. It
    /// asks no gate: with the `fips` feature the caller has.
    pub(in crate::mlkem) fn decode_from(pk: &[u8]) -> Result<Self, KeyDecodingError> {
        if pk.len() != P::PK_LEN {
            return Err(KeyDecodingError("Provided key bytes are the incorrect length"));
        }
        let (pk_chunks, last_chunk) = pk.as_chunks::<POLY_BYTES>();

        // that should divide evenly the remainder of the array, leaving space for rho at the end
        debug_assert_eq!(pk_chunks.len(), P::k);
        debug_assert_eq!(last_chunk.len(), 32);

        let t_hat = {
            let mut t_hat = P::VecK::new();

            for (t_i, pk_chunk) in t_hat.elems_mut().iter_mut().zip(pk_chunks) {
                t_i.coeffs.copy_from_slice(&byte_decode::<12, POLY_BYTES>(pk_chunk).coeffs);

                // FIPS 203 says:
                //      "Specifically, ByteDecode12 converts each 12-bit
                //      segment of its input into an integer modulo 2^{12} = 4096 and then reduces the result
                //      modulo 𝑞. This is no longer a one-to-one operation. Indeed, some 12-bit segments could
                //      correspond to an integer greater than 𝑞 − 1 = 3328 but less than 4096."
                //  Since this concerns to the case d=12, it should be checked that all coeffs are less than q-1
                for coeff in t_i.coeffs.iter() {
                    if *coeff < 0 || *coeff >= q {
                        return Err(KeyDecodingError("Invalid or corrupted key"));
                    }
                }
            }

            t_hat
        };
        let rho = last_chunk.try_into().unwrap();

        Ok(Self { t_hat, rho, pk_hash: hash_of_encoding(pk) })
    }
}

/// H(ek) of the encoding `ek`. Never inlined: the hasher would otherwise lie in the frame of
/// its caller, and a private key's decoding does its work in that frame and below it.
#[inline(never)]
fn hash_of_encoding(ek: &[u8]) -> [u8; 32] {
    let mut pk_hash = [0u8; 32];
    let bytes_written = H::hash_out(ek, &mut pk_hash);
    debug_assert_eq!(bytes_written, 32);
    pk_hash
}

impl<P: MLKEMParams> MLKEMPublicKeyTrait<P> for MLKEMPublicKey<P> {
    fn pk_decode<const PK_LEN: usize>(pk: &[u8; PK_LEN]) -> Result<Self, KEMError>
    where
        P: PublicKeyLen<PK_LEN>,
    {
        #[cfg(feature = "fips")]
        crate::public_key_gate::admit().map_err(KEMError::SelfTestNotPassed)?;
        Ok(Self::decode_from(pk)?)
    }

    /// H(ek) over the encoding, fed to the hash a polynomial at a time so that no buffer of the
    /// encoded length is needed. Never inlined: the hasher would otherwise lie in the frame of
    /// key generation's `fill`, above everything K-PKE.KeyGen leaves.
    #[inline(never)]
    fn compute_hash(&self) -> [u8; 32] {
        let mut h = H::default();
        for t_i in self.t_hat.elems() {
            h.do_update(&byte_encode::<12, POLY_BYTES>(t_i));
        }
        h.do_update(&self.rho);
        let mut out = [0u8; 32];
        let bytes_written = h.do_final_out(&mut out);
        debug_assert_eq!(bytes_written, 32);
        out
    }
}

impl<P: MLKEMParams> MLKEMPublicKeyInternalTrait<P> for MLKEMPublicKey<P> {
    fn in_encaps_frame<R>(f: impl FnOnce() -> R) -> R {
        in_wiped_frame_scaled::<P::VecK, ENCAPS_WIPE_VECS, ENCAPS_WIPE_WORDS, R>(f)
    }

    fn in_encaps_pair_frame<R>(f: impl FnOnce() -> R) -> R {
        in_wiped_frame_scaled::<P::VecK, ENCAPS_PAIR_WIPE_VECS, ENCAPS_PAIR_WIPE_WORDS, R>(f)
    }

    fn rho(&self) -> &[u8; 32] {
        &self.rho
    }

    fn t_hat(&self) -> &P::VecK {
        &self.t_hat
    }

    fn pk_hash(&self) -> &[u8; 32] {
        &self.pk_hash
    }

    fn A_hat_cached(&self) -> Option<&P::MatrixA> {
        None
    }
}

impl<P: MLKEMParams + PublicKeyLen<PK_LEN>, const PK_LEN: usize> PublicKey<PK_LEN>
    for MLKEMPublicKey<P>
{
    /// Encodes the public key as per FIPS 203 Algorithm 13
    /// 19: ekPKE ← ByteEncode12(𝐭)‖𝜌
    fn encode(&self) -> [u8; PK_LEN] {
        let mut pk = [0u8; PK_LEN];
        self.encode_out(&mut pk);

        pk
    }
    /// Encodes the public key as per FIPS 203 Algorithm 13
    /// 19: ekPKE ← ByteEncode12(𝐭)‖𝜌
    fn encode_out(&self, out: &mut [u8; PK_LEN]) -> usize {
        out.fill(0);
        self.encode_into(out);
        PK_LEN
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self, KeyDecodingError> {
        if bytes.len() != PK_LEN {
            return Err(KeyDecodingError("Provided key bytes are the incorrect length"));
        }
        #[cfg(feature = "fips")]
        crate::public_key_gate::admit()
            .map_err(|_| KeyDecodingError(crate::mlkem::self_test::NOT_OPERATIONAL))?;
        Self::decode_from(bytes)
    }
}

impl<P: MLKEMParams> Eq for MLKEMPublicKey<P> {}

impl<P: MLKEMParams> PartialEq for MLKEMPublicKey<P> {
    /// Coefficient by coefficient over the encoding, without a buffer of the encoded length.
    /// H(ek) follows from the encoding and is not compared.
    fn eq(&self, other: &Self) -> bool {
        let mut equal = ct_eq_bytes(&self.rho, &other.rho);
        for (a, b) in self.t_hat.elems().iter().zip(other.t_hat.elems()) {
            equal &=
                ct_eq_bytes(&byte_encode::<12, POLY_BYTES>(a), &byte_encode::<12, POLY_BYTES>(b));
        }
        equal
    }
}

impl<P: MLKEMParams> MLKEMPublicKey<P> {
    /// The `Debug` of a public key type named `type_name` that holds this key.
    fn fmt_debug(&self, f: &mut Formatter<'_>, type_name: &str) -> fmt::Result {
        fmt_private_key(f, format_args!("{type_name}<{}>", P::ALG_NAME), &self.pk_hash)
    }
}

/// The key's type, its parameter set and the identifier its private key shows: a 20-byte XOR
/// fold of the H(ek) the key holds, or `no key` for the all-zero key. No hash is run for it.
impl<P: MLKEMParams> Debug for MLKEMPublicKey<P> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        self.fmt_debug(f, "MLKEMPublicKey")
    }
}

/// The same as `Debug`.
impl<P: MLKEMParams> Display for MLKEMPublicKey<P> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        Debug::fmt(self, f)
    }
}

/// A fully expanded ML-KEM public key that includes the intermediate values needed for performing multiple encaps operations
/// against the same public key, which causes the MLKEMPublicKey struct to take up more memory, but results
/// in more efficient repeated encaps() operations. It implements the same traits as
/// [`MLKEMPublicKey`], so it is used the same way.
pub struct MLKEMPublicKeyExpanded<P: MLKEMParams> {
    ek: MLKEMPublicKey<P>,
    A_hat: P::MatrixA,
}

/// See the note on [`MLKEMPublicKey`]'s `Clone` for why this is not derived.
impl<P: MLKEMParams> Clone for MLKEMPublicKeyExpanded<P> {
    fn clone(&self) -> Self {
        Self { ek: self.ek.clone(), A_hat: self.A_hat.clone() }
    }
}

impl<P: MLKEMParams> MLKEMPublicKeyInternalTrait<P> for MLKEMPublicKeyExpanded<P> {
    fn in_encaps_frame<R>(f: impl FnOnce() -> R) -> R {
        in_wiped_frame_scaled::<P::VecK, EXPANDED_ENCAPS_WIPE_VECS, EXPANDED_ENCAPS_WIPE_WORDS, R>(
            f,
        )
    }

    fn in_encaps_pair_frame<R>(f: impl FnOnce() -> R) -> R {
        in_wiped_frame_scaled::<
            P::VecK,
            EXPANDED_ENCAPS_PAIR_WIPE_VECS,
            EXPANDED_ENCAPS_PAIR_WIPE_WORDS,
            R,
        >(f)
    }

    fn rho(&self) -> &[u8; 32] {
        self.ek.rho()
    }

    fn t_hat(&self) -> &P::VecK {
        self.ek.t_hat()
    }

    fn pk_hash(&self) -> &[u8; 32] {
        self.ek.pk_hash()
    }

    fn A_hat_cached(&self) -> Option<&P::MatrixA> {
        Some(&self.A_hat)
    }
}

impl<P: MLKEMParams + PublicKeyLen<PK_LEN>, const PK_LEN: usize> PublicKey<PK_LEN>
    for MLKEMPublicKeyExpanded<P>
{
    fn encode(&self) -> [u8; PK_LEN] {
        self.ek.encode()
    }

    fn encode_out(&self, out: &mut [u8; PK_LEN]) -> usize {
        self.ek.encode_out(out)
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self, KeyDecodingError> {
        #[cfg(feature = "fips")]
        crate::mlkem::self_test::require_passed()
            .map_err(|_| KeyDecodingError(crate::mlkem::self_test::NOT_OPERATIONAL))?;
        Ok(Self::from(&MLKEMPublicKey::from_bytes(bytes)?))
    }
}

impl<P: MLKEMParams> PartialEq for MLKEMPublicKeyExpanded<P> {
    fn eq(&self, other: &Self) -> bool {
        self.ek == other.ek
    }
}

impl<P: MLKEMParams> Eq for MLKEMPublicKeyExpanded<P> {}

/// As [`MLKEMPublicKey`]'s, with the identifier of the key it was made from.
impl<P: MLKEMParams> Debug for MLKEMPublicKeyExpanded<P> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        self.ek.fmt_debug(f, "MLKEMPublicKeyExpanded")
    }
}

/// The same as `Debug`.
impl<P: MLKEMParams> Display for MLKEMPublicKeyExpanded<P> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        Debug::fmt(self, f)
    }
}

impl<P: MLKEMParams> MLKEMPublicKeyTrait<P> for MLKEMPublicKeyExpanded<P> {
    fn pk_decode<const PK_LEN: usize>(pk: &[u8; PK_LEN]) -> Result<Self, KEMError>
    where
        P: PublicKeyLen<PK_LEN>,
    {
        #[cfg(feature = "fips")]
        crate::mlkem::self_test::require_passed()?;
        Ok(Self::from(&MLKEMPublicKey::pk_decode(pk)?))
    }

    fn compute_hash(&self) -> [u8; 32] {
        self.ek.compute_hash()
    }
}

impl<P: MLKEMParams> From<&MLKEMPublicKey<P>> for MLKEMPublicKeyExpanded<P> {
    /// Expands 𝐀̂ from the key's 𝜌 and keeps it alongside a copy of the key, for repeated
    /// encapsulations against the same key.
    // Not inlined: inlined into a caller that goes on to encapsulate, this function's workspace
    // stayed in the caller's frame, up to a matrix's worth of stack (the module's memory table).
    #[inline(never)]
    fn from(ek: &MLKEMPublicKey<P>) -> Self {
        #[cfg(feature = "fips")]
        crate::mlkem::self_test::assert_passed();
        Self::expand(ek)
    }
}

impl<P: MLKEMParams> MLKEMPublicKeyExpanded<P> {
    /// A copy of `ek` with its 𝐀̂: what `from` returns, below its gate.
    #[inline(always)]
    pub(in crate::mlkem) fn expand(ek: &MLKEMPublicKey<P>) -> Self {
        // 𝐀̂ is expanded in the value returned, not in a local that is then moved into it.
        let mut expanded = Self { ek: ek.clone(), A_hat: P::MatrixA::new() };
        expandA::<P>(ek.rho(), &mut expanded.A_hat);
        expanded
    }
}

/// An ML-KEM private key.
///
/// `P` is its only type parameter, for the reason given on [`MLKEMPublicKey`].
// Dev note: This will automatically inherit the [`Secret`] protections because [`Polynomial`] wraps the underlying data with [`Secret`].
pub struct MLKEMPrivateKey<P: MLKEMParams> {
    s_hat: Secret<P::VecK>,
    // ek holds H(ek) too.
    ek: MLKEMPublicKey<P>,
    z: Secret<[u8; 32]>,
    seed_d: Option<Secret<[u8; 32]>>,
    // What the key prefers while it holds a seed; see `preferred_format`.
    preferred_format: PreferredKeyFormat,
}

impl<P: MLKEMParams> MLKEMPrivateKey<P> {
    /// The all-zero key: the key
    /// [`generate_out`](bouncycastle_core::traits::KeyPairGenerator::generate_out)
    /// and [`from_seed_out`](bouncycastle_core::traits::KeyPairFromSeed::from_seed_out)
    /// write into, so that 𝐬̂ and the seeds are written
    /// where they will live and never moved. It is not a generated key, and until one of them
    /// fills it, decapsulation with it is refused ([`KeyMaterialError::ActingOnZeroizedKey`]).
    /// The refusal is decapsulation's, not `create_decapsulator`'s.
    ///
    /// # 🚨 Security Considerations 🚨
    ///
    /// The encoding of this key is not refused, having no error to give: it is the all-zero
    /// private key, which anyone can compute. Do not store or send the key of a generation that
    /// failed. Its [`pk()`](MLKEMPrivateKeyTrait::pk) is refused: the all-zero public key it
    /// holds would hide nothing encapsulated to it.
    // The check is not in `create_decapsulator`: there it cost the one-shot decapsulation 2.1 to
    // 4.3 kB of stack (the module's memory table is measured with it where it is).
    pub fn zeroized() -> Self {
        Self {
            s_hat: Secret::new(),
            ek: MLKEMPublicKey::ZEROIZED,
            z: Secret::new(),
            seed_d: None,
            preferred_format: PreferredKeyFormat::Both,
        }
    }

    /// Whether the key holds a key. H(ek) says so: it is a SHA3-256 hash, and
    /// all zero in the state [`zeroized`](Self::zeroized) makes and the `_out` generators leave
    /// on an error.
    fn is_filled(&self) -> bool {
        self.ek.pk_hash != [0u8; 32]
    }

    /// Back to the all-zero key, the secret fields wiped.
    pub(in crate::mlkem) fn clear(&mut self) {
        self.s_hat.zeroize();
        self.ek.clear();
        self.z.zeroize();
        self.seed_d = None;
        self.preferred_format = PreferredKeyFormat::Both;
    }

    /// FIPS 203 Algorithm 16 (ML-KEM.KeyGen_internal) from `seed`, (𝑑 ‖ 𝑧), which the caller has
    /// checked: every field of this key is computed where it lives.
    pub(in crate::mlkem) fn fill(&mut self, seed: &KeyMaterial<64>) {
        // 𝑑 and 𝑧 are read where the seed holds them.
        let (d, z) = seed.ref_to_bytes().split_at(32);
        let d: &[u8; 32] = d.try_into().expect("the seed is 64 bytes");

        // 1: (ekPKE, dkPKE) ← K-PKE.KeyGen(𝑑)
        // 2: ek ← ekPKE ▷ KEM encaps key is just the PKE encryption key
        MLKEM::<P>::pke_keygen_out(d, &mut self.ek, &mut self.s_hat);

        // 3: dk ← (dkPKE‖ek‖H(ek)‖𝑧) ▷ KEM decaps key includes PKE decryption key
        self.ek.pk_hash = self.ek.compute_hash();
        self.z.copy_from_slice(z);
        self.seed_d.insert(Secret::new()).copy_from_slice(d);
        self.preferred_format = PreferredKeyFormat::Both;

        // 4: return (ek, dk) ▷ ek is the copy dk holds
    }

    /// The key pair of `seed`, which the caller has checked: what key generation by value
    /// returns from under its wipe.
    ///
    /// The private key is built in this frame and moved out of it once, and the pair is
    /// returned bare, for a caller's `Ok(..)` of the call to be written where the caller
    /// returns it. Never inlined, so that both callers have this one frame below them; the
    /// wipes do not depend on it, but inlined the depth under `CHECKED_KEYGEN` moves, up or
    /// down by compiler and parameter set, so re-measure that constant if this is edited.
    #[inline(never)]
    pub(in crate::mlkem) fn pair_from_seed(seed: &KeyMaterial<64>) -> (MLKEMPublicKey<P>, Self) {
        let mut sk = Self::zeroized();
        sk.fill(seed);
        (sk.ek_copy(), sk)
    }

    /// As [`Self::pair_from_seed`], the key having passed the pair-wise consistency test before
    /// the pair is made of it: what key generation by value returns with the `fips` feature. On
    /// a failure the key is zeroized and no pair is made.
    #[cfg(feature = "fips")]
    #[inline(never)]
    pub(in crate::mlkem) fn tested_pair_from_seed(
        seed: &KeyMaterial<64>,
    ) -> Result<(MLKEMPublicKey<P>, Self), KEMError> {
        let mut sk = Self::zeroized();
        sk.fill(seed);
        match crate::mlkem::self_test::accept_generated(&mut sk) {
            Ok(()) => Ok(sk.into_pair()),
            Err(e) => Err(e),
        }
    }

    /// The key with a copy of its public key.
    #[cfg(feature = "fips")]
    #[inline(never)]
    fn into_pair(self) -> (MLKEMPublicKey<P>, Self) {
        (self.ek_copy(), self)
    }

    /// A copy of ek. Never inlined, for [`Self::pair_from_seed`]: the copy is then written
    /// where the pair is returned, and inlined it is made in a temporary of that frame, a
    /// public key more for `KEYGEN_PAIR` to reach; re-measure it if this is edited.
    #[inline(never)]
    fn ek_copy(&self) -> MLKEMPublicKey<P> {
        self.ek.clone()
    }
}

/// See the note on [`MLKEMPublicKey`]'s `Clone` for why this is not derived.
impl<P: MLKEMParams> Clone for MLKEMPrivateKey<P> {
    fn clone(&self) -> Self {
        in_wiped_frame_scaled::<P::VecK, CLONE_WIPE_VECS, CLONE_WIPE_WORDS, _>(|| {
            self.copy_with_format(self.preferred_format)
        })
    }
}

impl<P: MLKEMParams> MLKEMPrivateKey<P> {
    /// The form the key prefers to be written in, by an encoding that has the choice:
    /// [`PreferredKeyFormat::Both`] for a key that holds its seed, unless
    /// a copy made by [`with_preferred_format`](Self::with_preferred_format) says otherwise, and
    /// [`PreferredKeyFormat::ExpandedKey`] for one that does not.
    pub fn preferred_format(&self) -> PreferredKeyFormat {
        match self.seed_d {
            Some(_) => self.preferred_format,
            None => PreferredKeyFormat::ExpandedKey,
        }
    }

    /// A copy of the key that prefers to be written in `format`, this one left as it was. The
    /// copy differs in nothing else: not in the key, its own encoding, or what it is equal to.
    ///
    /// # Errors
    /// [`KEMError::EncodingError`] for a form with the seed in it, of a key that holds no
    /// seed: the key cannot be written that way.
    pub fn with_preferred_format(&self, format: PreferredKeyFormat) -> Result<Self, KEMError> {
        if self.seed_d.is_none() && format != PreferredKeyFormat::ExpandedKey {
            return Err(KEMError::EncodingError("the key holds no seed"));
        }
        in_wiped_frame_scaled::<P::VecK, WITH_FORMAT_WIPE_VECS, WITH_FORMAT_WIPE_WORDS, _>(|| {
            Ok(self.copy_with_format(format))
        })
    }

    /// A copy of the key that prefers `format`: what `clone` and
    /// [`with_preferred_format`](Self::with_preferred_format) return from under their wipe.
    pub(in crate::mlkem) fn copy_with_format(&self, format: PreferredKeyFormat) -> Self {
        Self {
            s_hat: self.s_hat.clone(),
            ek: self.ek.clone(),
            z: self.z.clone(),
            seed_d: self.seed_d.clone(),
            preferred_format: format,
        }
    }

    /// As described on Algorithm 16 line
    ///   3: dk ← (dkPKE ‖ ek ‖ H(ek) ‖ 𝑧)
    pub(in crate::mlkem) fn sk_encode_out<const SK_LEN: usize>(
        &self,
        out: &mut [u8; SK_LEN],
    ) -> usize {
        out.fill(0);

        debug_assert_eq!(
            SK_LEN,
            /* dk_pke*/ 12*P::k*32 + /*ek*/P::PK_LEN + /*H(ek)*/32 + /*z*/32
        );

        let mut pos = 0usize;

        /* dk_pke */
        // Alg 13; line 20: dkPKE ← ByteEncode12(𝐬)
        // Encoded straight into the caller's buffer: 𝐬̂ is private-key material, and a
        // by-value encoding would pass through a stack temporary that nothing zeroizes.
        let (chunks, _) = out[..P::k * POLY_BYTES].as_chunks_mut::<POLY_BYTES>();
        for (chunk, s_i) in chunks.iter_mut().zip(self.s_hat.elems()) {
            byte_encode_out::<12, POLY_BYTES>(s_i, chunk);
        }
        pos += P::k * POLY_BYTES;

        /* ek */
        // Alg 13; line 19: ekPKE ← ByteEncode12(𝐭)‖𝜌
        self.ek.encode_into(&mut out[pos..pos + P::PK_LEN]);
        pos += P::PK_LEN;

        /* H(ek) */
        out[pos..pos + 32].copy_from_slice(&self.ek.pk_hash);
        pos += 32;

        /* z */
        out[pos..pos + 32].copy_from_slice(&*self.z);

        debug_assert_eq!(pos + 32, SK_LEN);
        SK_LEN
    }

    /// The inverse of [`Self::sk_encode_out`], with the FIPS 203 Section 7.3 decapsulation key
    /// checks 2 and 3; see [`MLKEMPrivateKeyTrait::sk_decode`].
    pub(in crate::mlkem) fn sk_decode_from(sk: &[u8]) -> Result<Self, KEMError> {
        debug_assert_eq!(
            sk.len(),
            /* dk_pke*/ 12*P::k*32 + /*ek*/P::PK_LEN + /*H(ek)*/32 + /*z*/32
        );

        let mut pos = 0usize;

        /* dk_pke */
        let mut s_hat: Secret<P::VecK> = Secret::new();
        for i in 0..P::k {
            s_hat[i] = byte_decode::<12, POLY_BYTES>(
                sk[i * POLY_BYTES..(i + 1) * POLY_BYTES].try_into().unwrap(),
            );

            // FIPS 203 says:
            //      "Specifically, ByteDecode12 converts each 12-bit
            //      segment of its input into an integer modulo 2^{12} = 4096 and then reduces the result
            //      modulo 𝑞. This is no longer a one-to-one operation. Indeed, some 12-bit segments could
            //      correspond to an integer greater than 𝑞 − 1 = 3328 but less than 4096."
            //  Since this concerns to the case d=12, it should be checked that all coeffs are less than q-1
            for coeff in s_hat[i].coeffs.iter() {
                if *coeff < 0 || *coeff >= q {
                    return Err(KEMError::DecodingError("Invalid or corrupted key"));
                }
            }
        }
        pos += P::k * POLY_BYTES;

        /* ek */
        let ek = MLKEMPublicKey::<P>::decode_from(&sk[pos..pos + P::PK_LEN])?;
        pos += P::PK_LEN;

        /* H(ek) */
        let h_pk: [u8; 32] = sk[pos..pos + 32].try_into().unwrap();
        pos += 32;

        // This satisfies the "Decapsulation input check #3) in FIPS 203 section 7.3.
        // It is done here on key load rather than as part of the decapsulation for performance
        // because if multiple decapsulations are being performed, this check needs to be done only once.
        if h_pk != ek.pk_hash {
            return Err(KEMError::ConsistencyCheckFailed(
                "Corrupted private key: computed hash of ek != h_ek stored in private key",
            ));
        }

        /* z */
        let mut z = Secret::<[u8; 32]>::new();
        z.copy_from_slice(sk[pos..pos + 32].try_into().unwrap());

        Ok(Self::new(s_hat, ek, z, None))
    }
}

/// General trait for all ML-KEM private keys types.
pub trait MLKEMPrivateKeyTrait<P: MLKEMParams>: Sized {
    /// Get a ref to the seed, if there is one stored with this private key
    fn seed(&self) -> Option<KeyMaterial<64>>;

    /// The public key, which the private key holds (FIPS 203 Algorithm 16 line 3, dk includes ek).
    ///
    /// # Errors
    /// [`KeyMaterialError::ActingOnZeroizedKey`] for a private key that was never filled
    /// ([`MLKEMPrivateKey::zeroized`], or a key generation into it that failed).
    fn pk(&self) -> Result<&MLKEMPublicKey<P>, KEMError>;
    /// Get a ref to the stored public key hash.
    fn pk_hash(&self) -> &[u8; 32];
    /// Decode the private key from its FIPS 203 encoding, with the Section 7.3 decapsulation key
    /// checks 2 (coefficient range) and 3 (H(ek) matches the stored hash).
    fn sk_decode<const SK_LEN: usize>(sk: &[u8; SK_LEN]) -> Result<Self, KEMError>
    where
        P: PrivateKeyLen<SK_LEN>;
}

pub(in crate::mlkem) trait MLKEMPrivateKeyInternalTrait<P: MLKEMParams>:
    MLKEMPrivateKeyTrait<P>
{
    /// Runs a decapsulation with this form of the key under its stack wipe.
    fn in_decaps_frame<R>(f: impl FnOnce() -> R) -> R;

    /// Not exposing a constructor publicly because you should have to get an instance either by
    /// running a keygen, or by decoding an existing key.
    fn new(
        s_hat: Secret<P::VecK>,
        ek: MLKEMPublicKey<P>,
        z: Secret<[u8; 32]>,
        seed_d: Option<Secret<[u8; 32]>>,
    ) -> Self;

    /// Get a ref to s_hat
    fn s_hat(&self) -> &P::VecK;

    /// The public key the key holds, unchecked: for the module's own paths, which have checked
    /// the key is filled or have just filled it.
    fn ek(&self) -> &MLKEMPublicKey<P>;

    fn z(&self) -> &Secret<[u8; 32]>;

    /// [`KeyMaterialError::ActingOnZeroizedKey`] unless the key has been generated or decoded;
    /// see [`MLKEMPrivateKey::zeroized`].
    fn check_filled(&self) -> Result<(), KEMError>;

    /// The expanded 𝐀̂, if this key holds one; `None` and the caller expands it from 𝜌.
    fn A_hat_cached(&self) -> Option<&P::MatrixA>;
}

impl<P: MLKEMParams> MLKEMPrivateKeyTrait<P> for MLKEMPrivateKey<P> {
    fn seed(&self) -> Option<KeyMaterial<64>> {
        #[cfg(feature = "fips")]
        crate::mlkem::self_test::assert_encodable();
        let seed_d = self.seed_d.as_ref()?;

        let mut tmp = Secret::<[u8; 64]>::new();
        tmp[..32].copy_from_slice(seed_d.as_ref());
        tmp[32..].copy_from_slice(&*self.z);

        // `from_bytes` types all-zero input as Zeroized, and `set_security_strength` refuses a
        // strength on a Zeroized key, so the type is set first, inside the hazardous block, where
        // `set_key_type` is unconditional. After that the strength call can only fail on a key
        // shorter than the strength needs, and this one is 64 bytes, so the expect never fires.
        let mut seed =
            KeyMaterial::<64>::from_bytes(&*tmp).expect("64 bytes fit a KeyMaterial<64>");
        do_hazardous_operations(&mut seed, |seed| {
            seed.set_key_type(KeyType::Seed)?;
            seed.set_security_strength(P::MAX_SECURITY_STRENGTH)
        })
        .expect("a 64-byte Seed accepts every ML-KEM security strength");

        Some(seed)
    }

    fn pk(&self) -> Result<&MLKEMPublicKey<P>, KEMError> {
        self.check_filled()?;
        Ok(&self.ek)
    }

    fn pk_hash(&self) -> &[u8; 32] {
        &self.ek.pk_hash
    }

    fn sk_decode<const SK_LEN: usize>(sk: &[u8; SK_LEN]) -> Result<Self, KEMError>
    where
        P: PrivateKeyLen<SK_LEN>,
    {
        in_wiped_frame_scaled::<P::VecK, SK_DECODE_WIPE_VECS, SK_DECODE_WIPE_WORDS, _>(|| {
            #[cfg(feature = "fips")]
            crate::mlkem::self_test::require_passed()?;
            Self::sk_decode_from(sk)
        })
    }
}

impl<P: MLKEMParams> MLKEMPrivateKey<P> {
    /// `==`, which runs it under its wipe.
    pub(in crate::mlkem) fn ct_eq(&self, other: &Self) -> bool {
        let mut equal = true;
        for (a, b) in self.s_hat.elems().iter().zip(other.s_hat.elems()) {
            // Encoded 𝐬̂ is private-key material: held in `Secret` buffers for the comparison.
            let mut a_encoded = Secret::<[u8; POLY_BYTES]>::new();
            let mut b_encoded = Secret::<[u8; POLY_BYTES]>::new();
            byte_encode_out::<12, POLY_BYTES>(a, &mut a_encoded);
            byte_encode_out::<12, POLY_BYTES>(b, &mut b_encoded);
            equal &= ct_eq_bytes(&*a_encoded, &*b_encoded);
        }
        equal &= self.ek == other.ek;
        equal &= ct_eq_bytes(&self.ek.pk_hash, &other.ek.pk_hash);
        equal &= ct_eq_bytes(&*self.z, &*other.z);
        equal
    }
}

impl<P: MLKEMParams> MLKEMPrivateKeyInternalTrait<P> for MLKEMPrivateKey<P> {
    fn in_decaps_frame<R>(f: impl FnOnce() -> R) -> R {
        in_wiped_frame_scaled::<P::VecK, DECAPS_WIPE_VECS, DECAPS_WIPE_WORDS, R>(f)
    }

    fn check_filled(&self) -> Result<(), KEMError> {
        if self.is_filled() { Ok(()) } else { Err(KeyMaterialError::ActingOnZeroizedKey.into()) }
    }

    /// Note to future maintainers: FIPS 203 section 7.3 requires that ek be hashed and compared to pk_hash.
    fn new(
        s_hat: Secret<P::VecK>,
        ek: MLKEMPublicKey<P>,
        z: Secret<[u8; 32]>,
        seed_d: Option<Secret<[u8; 32]>>,
    ) -> Self {
        Self { s_hat, ek, z, seed_d, preferred_format: PreferredKeyFormat::Both }
    }

    fn s_hat(&self) -> &P::VecK {
        &self.s_hat
    }

    fn ek(&self) -> &MLKEMPublicKey<P> {
        &self.ek
    }

    fn z(&self) -> &Secret<[u8; 32]> {
        &self.z
    }

    fn A_hat_cached(&self) -> Option<&P::MatrixA> {
        None
    }
}

impl<P: MLKEMParams + PrivateKeyLen<SK_LEN>, const SK_LEN: usize> PrivateKey<SK_LEN>
    for MLKEMPrivateKey<P>
{
    fn encode(&self) -> [u8; SK_LEN] {
        in_wiped_frame_scaled::<P::VecK, ENCODE_PAIR_WIPE_VECS, ENCODE_PAIR_WIPE_WORDS, _>(|| {
            #[cfg(feature = "fips")]
            crate::mlkem::self_test::assert_encodable();
            let mut out = [0u8; SK_LEN];
            self.sk_encode_out(&mut out);
            out
        })
    }

    fn encode_out(&self, out: &mut [u8; SK_LEN]) -> usize {
        out.fill(0);
        #[cfg(feature = "fips")]
        crate::mlkem::self_test::assert_encodable();

        self.sk_encode_out(out)
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self, KeyDecodingError> {
        if bytes.len() != SK_LEN {
            return Err(KeyDecodingError("Provided key bytes are the incorrect length"));
        }
        in_wiped_frame_scaled::<P::VecK, DECODE_WIPE_VECS, DECODE_WIPE_WORDS, _>(|| {
            #[cfg(feature = "fips")]
            crate::mlkem::self_test::require_passed()
                .map_err(|_| KeyDecodingError(crate::mlkem::self_test::NOT_OPERATIONAL))?;
            Self::sk_decode_from(bytes).map_err(decoding_error)
        })
    }
}

/// The error `from_bytes` reports for what [`MLKEMPrivateKey::sk_decode_from`] refused.
fn decoding_error(e: KEMError) -> KeyDecodingError {
    match e {
        KEMError::DecodingError(msg) | KEMError::ConsistencyCheckFailed(msg) => {
            KeyDecodingError(msg)
        }
        _ => KeyDecodingError("Invalid ML-KEM private key"),
    }
}

impl<P: MLKEMParams> Eq for MLKEMPrivateKey<P> {}

impl<P: MLKEMParams> PartialEq for MLKEMPrivateKey<P> {
    /// Field by field in constant time: 𝐬̂ coefficient by coefficient over its encoding, then ek,
    /// H(ek) and 𝑧. The seed is not compared, since a decoded key has none and the encoding does
    /// not carry it.
    fn eq(&self, other: &Self) -> bool {
        in_wiped_frame_scaled::<u64, 0, COMPARE_WIPE_WORDS, _>(|| self.ct_eq(other))
    }
}

/// The key's type and an identifier of its public key (a 20-byte XOR fold of `H(ek)`), or
/// `no key` for a key never filled; nothing of the private key.
impl<P: MLKEMParams> fmt::Debug for MLKEMPrivateKey<P> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        fmt_private_key(f, format_args!("MLKEMPrivateKey<{}>", P::ALG_NAME), &self.ek.pk_hash)
    }
}

/// The same as `Debug`.
impl<P: MLKEMParams> Display for MLKEMPrivateKey<P> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

/// A fully expanded ML-KEM private key that includes the intermediate values needed for performing
/// multiple decaps operations with the same private key, which causes the private key struct to
/// take up more memory, but results in more efficient repeated decaps() operations. It implements
/// the same traits as [`MLKEMPrivateKey`], so it is used the same way.
pub struct MLKEMPrivateKeyExpanded<P: MLKEMParams> {
    dk: MLKEMPrivateKey<P>,
    A_hat: P::MatrixA,
}

/// See the note on [`MLKEMPublicKey`]'s `Clone` for why this is not derived.
impl<P: MLKEMParams> Clone for MLKEMPrivateKeyExpanded<P> {
    fn clone(&self) -> Self {
        in_wiped_frame_scaled::<P::VecK, EXPANDED_CLONE_WIPE_VECS, EXPANDED_CLONE_WIPE_WORDS, _>(
            || Self {
                dk: self.dk.copy_with_format(self.dk.preferred_format),
                A_hat: self.A_hat.clone(),
            },
        )
    }
}

impl<P: MLKEMParams> MLKEMPrivateKeyExpanded<P> {
    /// A copy of `dk` with its 𝐀̂: what `from` and the decoding functions return from under
    /// their wipe.
    pub(in crate::mlkem) fn expand(dk: &MLKEMPrivateKey<P>) -> Self {
        // 𝐀̂ is expanded in the value returned, not in a local that is then moved into it.
        let mut expanded =
            Self { dk: dk.copy_with_format(dk.preferred_format), A_hat: P::MatrixA::new() };
        expandA::<P>(dk.ek.rho(), &mut expanded.A_hat);
        expanded
    }
}

impl<P: MLKEMParams> From<&MLKEMPrivateKey<P>> for MLKEMPrivateKeyExpanded<P> {
    /// Expands 𝐀̂ from the key's 𝜌 and keeps it alongside a copy of the key, for repeated
    /// decapsulations with the same key.
    // Not inlined; see the public key's `from`.
    #[inline(never)]
    fn from(dk: &MLKEMPrivateKey<P>) -> Self {
        in_wiped_frame_scaled::<P::VecK, EXPAND_WIPE_VECS, EXPAND_WIPE_WORDS, _>(|| {
            #[cfg(feature = "fips")]
            crate::mlkem::self_test::assert_passed();
            Self::expand(dk)
        })
    }
}

impl<P: MLKEMParams + PrivateKeyLen<SK_LEN>, const SK_LEN: usize> PrivateKey<SK_LEN>
    for MLKEMPrivateKeyExpanded<P>
{
    fn encode(&self) -> [u8; SK_LEN] {
        self.dk.encode()
    }

    fn encode_out(&self, out: &mut [u8; SK_LEN]) -> usize {
        self.dk.encode_out(out)
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self, KeyDecodingError> {
        if bytes.len() != SK_LEN {
            return Err(KeyDecodingError("Provided key bytes are the incorrect length"));
        }
        in_wiped_frame_scaled::<P::VecK, EXPANDED_DECODE_WIPE_VECS, EXPANDED_DECODE_WIPE_WORDS, _>(
            || {
                #[cfg(feature = "fips")]
                crate::mlkem::self_test::require_passed()
                    .map_err(|_| KeyDecodingError(crate::mlkem::self_test::NOT_OPERATIONAL))?;
                let dk = MLKEMPrivateKey::sk_decode_from(bytes).map_err(decoding_error)?;
                Ok(Self::expand(&dk))
            },
        )
    }
}

impl<P: MLKEMParams> PartialEq for MLKEMPrivateKeyExpanded<P> {
    fn eq(&self, other: &Self) -> bool {
        self.dk.eq(&other.dk)
    }
}

impl<P: MLKEMParams> Eq for MLKEMPrivateKeyExpanded<P> {}

/// The key's type and an identifier of its public key (a 20-byte XOR fold of `H(ek)`), or
/// `no key` for a key never filled; nothing of the private key.
impl<P: MLKEMParams> Debug for MLKEMPrivateKeyExpanded<P> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        fmt_private_key(
            f,
            format_args!("MLKEMPrivateKeyExpanded<{}>", P::ALG_NAME),
            &self.dk.ek.pk_hash,
        )
    }
}

/// The same as `Debug`.
impl<P: MLKEMParams> Display for MLKEMPrivateKeyExpanded<P> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

impl<P: MLKEMParams> MLKEMPrivateKeyTrait<P> for MLKEMPrivateKeyExpanded<P> {
    fn seed(&self) -> Option<KeyMaterial<64>> {
        self.dk.seed()
    }

    fn pk(&self) -> Result<&MLKEMPublicKey<P>, KEMError> {
        self.dk.pk()
    }

    fn pk_hash(&self) -> &[u8; 32] {
        self.dk.pk_hash()
    }

    fn sk_decode<const SK_LEN: usize>(sk: &[u8; SK_LEN]) -> Result<Self, KEMError>
    where
        P: PrivateKeyLen<SK_LEN>,
    {
        in_wiped_frame_scaled::<
            P::VecK,
            EXPANDED_SK_DECODE_WIPE_VECS,
            EXPANDED_SK_DECODE_WIPE_WORDS,
            _,
        >(|| {
            #[cfg(feature = "fips")]
            crate::mlkem::self_test::require_passed()?;
            let dk = MLKEMPrivateKey::sk_decode_from(sk)?;
            Ok(Self::expand(&dk))
        })
    }
}

impl<P: MLKEMParams> MLKEMPrivateKeyInternalTrait<P> for MLKEMPrivateKeyExpanded<P> {
    fn in_decaps_frame<R>(f: impl FnOnce() -> R) -> R {
        in_wiped_frame_scaled::<P::VecK, EXPANDED_DECAPS_WIPE_VECS, EXPANDED_DECAPS_WIPE_WORDS, R>(
            f,
        )
    }

    fn check_filled(&self) -> Result<(), KEMError> {
        self.dk.check_filled()
    }

    fn new(
        s_hat: Secret<P::VecK>,
        ek: MLKEMPublicKey<P>,
        z: Secret<[u8; 32]>,
        seed_d: Option<Secret<[u8; 32]>>,
    ) -> Self {
        Self::expand(&MLKEMPrivateKey::new(s_hat, ek, z, seed_d))
    }

    fn s_hat(&self) -> &P::VecK {
        self.dk.s_hat()
    }

    fn ek(&self) -> &MLKEMPublicKey<P> {
        self.dk.ek()
    }

    fn z(&self) -> &Secret<[u8; 32]> {
        self.dk.z()
    }

    fn A_hat_cached(&self) -> Option<&P::MatrixA> {
        Some(&self.A_hat)
    }
}
