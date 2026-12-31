//! The modulus size as a type; described on [`RSASize`].

use crate::rsa::codec::{be_bytes_from_limbs, limbs_from_be_bytes};
use crate::rsa::keygen::{
    crt_from_primes, has_small_factor, keygen_as, keygen_from_rng, private_exponent_be,
    validate_key_pair, validate_public_modulus,
};
use crate::rsa::keys::{
    RSAPrivateComponents, RSAPrivateKey, RSAPublicComponents, modulus_strength,
};
use crate::rsa::rsa_core;
use crate::rsa::rsassa::RSASignatureAlgorithm;
use crate::rsa::rsasve::{RSAKEMPrivateKey, RSAKEMPublicKey};
use bouncycastle_core::errors::{KEMError, SignatureError};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::RNG;
use bouncycastle_utils::ct::Condition;
use bouncycastle_utils::montgomery;
use bouncycastle_utils::nat;
use bouncycastle_utils::secret::{NoPadding, ZeroizablePrimitive};
use core::fmt::Debug;
use core::num::NonZeroUsize;

/// A fixed-size array a size's values are held or encoded in: `[u64; L]` limbs or `[u8; N]`
/// bytes. `ZEROED` (from [`ZeroizablePrimitive`]) stands in for `Default`, which arrays over
/// 32 elements lack.
pub trait Array<T: Copy>:
    ZeroizablePrimitive + NoPadding + AsRef<[T]> + AsMut<[T]> + PartialEq + Eq + Debug + 'static
{
    /// The number of elements.
    const LEN: usize;
}

impl<T: ZeroizablePrimitive + NoPadding + PartialEq + Eq + Debug + 'static, const N: usize> Array<T>
    for [T; N]
{
    const LEN: usize = N;
}

/// A modulus size: the marker's view of the engine at one width. Sealed, since an impl is a
/// routing table into this module's arithmetic and every length below must agree with it
/// ([`check_lengths`]).
///
/// The public-key exponentiation is not a method code outside the crate can call: a public
/// key is used through a scheme, by the roles its key types implement.
///
/// ```compile_fail,E0599
/// use bouncycastle_modexp::rsa::RSA2048;
/// use bouncycastle_modexp::rsa::RSASize;
/// let _ = RSA2048::public_exp(&[3u64; 32], 65537, &[1u64; 32]);
/// ```
///
/// Nor through a bound, which reaches the method but cannot supply its last argument:
///
/// ```compile_fail,E0277
/// use bouncycastle_modexp::rsa::RSASize;
/// fn raw<K: RSASize>(n: &K::Limbs, x: &K::Limbs) -> K::Limbs {
///     K::public_exp(n, 65537, x, Default::default())
/// }
/// ```
///
/// ```
/// use bouncycastle_modexp::rsa::RSA2048;
/// use bouncycastle_modexp::rsa::RSASize;
/// fn less<K: RSASize>(x: &K::Limbs, y: &K::Limbs) -> bool {
///     K::is_less(x, y)
/// }
/// assert!(less::<RSA2048>(&[1u64; 32], &[3u64; 32]));
/// ```
///
/// Implemented by the markers [`RSA1024`] to [`RSA8192`], it names a size's limb and byte
/// widths and routes to the width-fixed engine
/// ([`crate::rsa::modexp`], `rsa_core`, [`crate::rsa::keygen`], the codec), so that the scheme types and
/// the keys are written once over `K: RSASize`. [`RSASigningSize`] marks the sizes that sign
/// and generate keys, RSA-2048 and up; RSA-1024 and RSA-1536 implement only [`RSASize`], which
/// is what keeps them verify-only (the `rsa` module's `# Scope`). Widths reach generic code as array
/// types: `K::Modulus` is the `[u8; N]` a signature or ciphertext is, and where a `core` trait
/// needs `N` itself an impl is bound `K: RSASize<Modulus = [u8; N]>`, which the solver resolves
/// from `K`.
pub trait RSASize:
    sealed::Sealed
    + sealed::PublicKeyEngine<<Self as RSASize>::Limbs>
    + Copy
    + Clone
    + Debug
    + Default
    + PartialEq
    + Eq
    + 'static
{
    /// The size's name, `RSA-2048`.
    const NAME: &'static str;
    /// The modulus length in bits as text, for algorithm names: `2048`.
    const BITS_NAME: &'static str;
    /// `nLen`, the modulus length in bits.
    const BITS: usize;
    /// `nLen / 8`: the byte length of the modulus, of a signature, of an RSASVE ciphertext and
    /// of its shared secret.
    const K_LEN: usize;
    /// `K_LEN + 8`: the public key's encoding, `n || e`.
    const PK_LEN: usize;
    /// `5 * K_LEN / 2 + 8`: the private key's encoding, `p || q || dP || dQ || qInv || e`.
    const SK_LEN: usize;
    /// The strength SP 800-57 Part 1 Rev. 5 Table 2 gives the modulus length; `None` below
    /// 2048 bits.
    const STRENGTH: SecurityStrength;

    /// `[u64; K_LEN / 8]`, a modulus-width integer.
    type Limbs: Array<u64>;
    /// `[u64; K_LEN / 16]`, a prime-width integer.
    type HalfLimbs: Array<u64>;
    /// `[u8; K_LEN]`.
    type Modulus: Array<u8>;
    /// `[u8; K_LEN / 2]`, one CRT component's encoding.
    type HalfBytes: Array<u8>;
    /// `[u8; PK_LEN]`.
    type PublicKeyEncoded: Array<u8>;
    /// `[u8; SK_LEN]`.
    type PrivateKeyEncoded: Array<u8>;

    /// Big-endian bytes to limbs.
    fn limbs_from_be_bytes(bytes: &Self::Modulus) -> Self::Limbs;
    /// Limbs to big-endian bytes.
    fn be_bytes_from_limbs(limbs: &Self::Limbs) -> Self::Modulus;
    /// Whether `x < y`.
    fn is_less(x: &Self::Limbs, y: &Self::Limbs) -> bool;
}

/// A size this module signs, generates keys and establishes keys at: RSA-2048 and up (SP
/// 800-131A's 112-bit floor).
///
/// The private-key exponentiation is not a method code outside the crate can call, by name or
/// through a bound: a private key is used through a scheme, by the roles its key types
/// implement.
///
/// ```compile_fail,E0599
/// use bouncycastle_modexp::rsa::RSA2048;
/// use bouncycastle_modexp::rsa::RSAPrivateComponents;
/// use bouncycastle_modexp::rsa::{RSASigningSize, RSASize};
/// fn raw(sk: &RSAPrivateComponents<RSA2048>, m: &[u64; 32], out: &mut [u64; 32]) {
///     let _ = RSA2048::crt_exp(sk, m, out);
/// }
/// ```
///
/// ```
/// use bouncycastle_modexp::rsa::RSA2048;
/// use bouncycastle_modexp::rsa::RSAPrivateComponents;
/// use bouncycastle_modexp::rsa::{RSASigningSize, RSASize};
/// fn modulus(sk: &RSAPrivateComponents<RSA2048>) -> [u8; 256] {
///     RSA2048::be_bytes_from_limbs(sk.n())
/// }
/// ```
///
/// ```compile_fail,E0277
/// use bouncycastle_modexp::rsa::RSAPrivateComponents;
/// use bouncycastle_modexp::rsa::{RSASigningSize, RSASize};
/// fn raw<K: RSASigningSize>(sk: &RSAPrivateComponents<K>, m: &K::Limbs, out: &mut K::Limbs) {
///     let _ = K::crt_exp(sk, m, out, Default::default());
/// }
/// ```
///
/// ```
/// use bouncycastle_modexp::rsa::RSAPrivateComponents;
/// use bouncycastle_modexp::rsa::{RSASigningSize, RSASize};
/// fn modulus<K: RSASigningSize>(sk: &RSAPrivateComponents<K>) -> K::Modulus {
///     K::be_bytes_from_limbs(sk.n())
/// }
/// ```
pub trait RSASigningSize: RSASize + sealed::PrivateKeyEngine {
    /// The Miller-Rabin rounds run on a prime of this size: 25 at every size, the count the FIPS
    /// 140-3 Implementation Guidance (IG C.F, option 2) strongly recommends in place of FIPS 186-5
    /// Table B.1's minimum, which is 5 for a 1024-bit prime and 4 for larger ones.
    const MR_ROUNDS: NonZeroUsize;
    /// The Miller-Rabin rounds [`RSAPrivateComponents::validate`] runs on each prime of a key
    /// from elsewhere: half of `ES(nBits)`, the strength SP 800-56B Rev. 2 Appendix D Table 4
    /// estimates for the modulus length (112, 128, 152 and 200 bits at 2048, 3072, 4096 and
    /// 8192), so that a composite passes with probability at most `2^-ES(nBits)` (§6.4.1.2.1
    /// step 5).
    const VALIDATION_MR_ROUNDS: NonZeroUsize;
    /// FIPS 186-5 Appendix A.1.3 key generation from `rng`, which must offer the size's
    /// [`STRENGTH`](RSASize::STRENGTH).
    ///
    /// # Errors
    /// [`SignatureError::RNGError`] if the RNG is weaker than the size or fails to deliver;
    /// [`SignatureError::GenericError`] if no prime was found within the candidate budget, or
    /// no usable Miller-Rabin base in 128 draws. With the `fips` feature,
    /// `SignatureError::SelfTestNotPassed` if the RSA self-test, which this runs if it has not
    /// run, has not passed; and [`SignatureError::ConsistencyCheckFailed`] if the new pair fails
    /// its pair-wise consistency test, which puts the module in the error state.
    fn keygen(
        rng: &mut dyn RNG,
    ) -> Result<(RSAPublicComponents<Self>, RSAPrivateComponents<Self>), SignatureError>;

    // The private key's arithmetic: only a signing size has a private key, so only a signing
    // size routes it.
    /// Big-endian bytes to prime-width limbs.
    fn half_limbs_from_be_bytes(bytes: &Self::HalfBytes) -> Self::HalfLimbs;
    /// Prime-width limbs to big-endian bytes.
    fn half_be_bytes_from_limbs(limbs: &Self::HalfLimbs) -> Self::HalfBytes;
    /// `p * q`, exact: the modulus from its primes.
    fn modulus_from_primes(p: &Self::HalfLimbs, q: &Self::HalfLimbs) -> Self::Limbs;
    /// Whether `x < y`, at prime width.
    fn half_is_less(x: &Self::HalfLimbs, y: &Self::HalfLimbs) -> bool;
}

/// The generator behind [`RSAPrivateKey`]'s `generate_out`, on a signing size marker: FIPS 186-5
/// Appendix A.1.3 through [`RSASigningSize::keygen`], into a key of any signature scheme at the
/// size. The KEM pair is [`KEMKeyPair`]'s, a different key type.
pub(crate) trait SignatureKeyPair: RSASigningSize {
    /// Key generation into `sk`, a key you hold (made with
    /// [`RSAPrivateKey::zeroized`]), for any signature scheme at this size: the key is written
    /// where it sits from inside the frame [`RSASigningSize::keygen`] runs in, which is
    /// overwritten afterwards, so no copy of it is left on the way. The public key is read
    /// from it afterwards with [`RSAPrivateKey::pub_key`]. `sk` is zeroized first and left so on
    /// every error.
    ///
    /// # Errors
    /// As [`RSASigningSize::keygen`].
    fn generate_signature_key_out<A: RSASignatureAlgorithm<Size = Self>>(
        rng: &mut dyn RNG,
        sk: &mut RSAPrivateKey<A>,
    ) -> Result<(), SignatureError>;
}

impl<K: RSASigningSize> SignatureKeyPair for K {
    fn generate_signature_key_out<A: RSASignatureAlgorithm<Size = K>>(
        rng: &mut dyn RNG,
        sk: &mut RSAPrivateKey<A>,
    ) -> Result<(), SignatureError> {
        *sk = RSAPrivateKey::zeroized();
        let result = keygen_as::<K, _, _>(rng, |pair| {
            let (_, components) = pair?;
            sk.components_mut().fill_from(&components);
            Ok(())
        });
        if result.is_err() {
            *sk = RSAPrivateKey::zeroized();
        }
        result
    }
}

/// The generator behind [`RSAKEMPrivateKey`]'s `generate_out`, on a signing size marker: the same
/// generator as the signature pair's, into the KEM key type.
pub(crate) trait KEMKeyPair {
    /// The size's KEM public key.
    type PublicKey;
    /// The size's KEM private key.
    type PrivateKey;

    /// Key generation into `sk`, a key you hold (made with `zeroized()`), as
    /// [`SignatureKeyPair::generate_signature_key_out`] does for a signature key; the public
    /// key is read from it afterwards with its `pub_key()`.
    ///
    /// # Errors
    /// As [`RSAKEMPrivateKey::<Self>::generate`]; `sk` is left zeroized.
    fn generate_kem_key_out(rng: &mut dyn RNG, sk: &mut Self::PrivateKey) -> Result<(), KEMError>;
}

impl<K: RSASigningSize> KEMKeyPair for K {
    type PublicKey = RSAKEMPublicKey<K>;
    type PrivateKey = RSAKEMPrivateKey<K>;

    fn generate_kem_key_out(
        rng: &mut dyn RNG,
        sk: &mut RSAKEMPrivateKey<K>,
    ) -> Result<(), KEMError> {
        *sk = RSAKEMPrivateKey::zeroized();
        let result = keygen_as::<K, _, _>(rng, |pair| {
            let (_, generated) = crate::rsa::rsasve::keygen_from::<K>(pair)?;
            sk.0.fill_from(&generated.0);
            Ok(())
        });
        if result.is_err() {
            *sk = RSAKEMPrivateKey::zeroized();
        }
        result
    }
}

/// The lesser of two strengths: a scheme's strength is its modulus's or its hash's, whichever
/// is lower.
pub const fn min_strength(a: SecurityStrength, b: SecurityStrength) -> SecurityStrength {
    if (a as u8) <= (b as u8) { a } else { b }
}

/// The lengths an [`RSASize`] impl states, checked against the array types it names and each
/// other; evaluated as a `const` beside every impl.
pub const fn check_lengths<K: RSASize>() {
    assert!(K::BITS % 64 == 0, "the modulus is whole limbs");
    assert!(K::K_LEN == K::BITS / 8, "K_LEN is the modulus's byte length");
    assert!(<K::Limbs as Array<u64>>::LEN * 8 == K::K_LEN, "Limbs spans the modulus");
    assert!(
        <K::HalfLimbs as Array<u64>>::LEN * 2 == <K::Limbs as Array<u64>>::LEN,
        "HalfLimbs is half"
    );
    assert!(<K::Modulus as Array<u8>>::LEN == K::K_LEN, "Modulus is K_LEN bytes");
    assert!(<K::HalfBytes as Array<u8>>::LEN * 2 == K::K_LEN, "HalfBytes is K_LEN / 2 bytes");
    assert!(K::PK_LEN == K::K_LEN + 8, "PK_LEN is n || e");
    assert!(
        <K::PublicKeyEncoded as Array<u8>>::LEN == K::PK_LEN,
        "PublicKeyEncoded is PK_LEN bytes"
    );
    assert!(K::SK_LEN == 5 * K::K_LEN / 2 + 8, "SK_LEN is the five CRT components and e");
    assert!(
        <K::PrivateKeyEncoded as Array<u8>>::LEN == K::SK_LEN,
        "PrivateKeyEncoded is SK_LEN bytes"
    );
}

/// RSA-1024 (verification only).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RSA1024;

impl sealed::Sealed for RSA1024 {}

impl RSASize for RSA1024 {
    const NAME: &'static str = "RSA-1024";
    const BITS_NAME: &'static str = "1024";
    const BITS: usize = 1024;
    const K_LEN: usize = 128;
    const PK_LEN: usize = 136;
    const SK_LEN: usize = 328;
    const STRENGTH: SecurityStrength = modulus_strength(16);

    type Limbs = [u64; 16];
    type HalfLimbs = [u64; 8];
    type Modulus = [u8; 128];
    type HalfBytes = [u8; 64];
    type PublicKeyEncoded = [u8; 136];
    type PrivateKeyEncoded = [u8; 328];

    fn limbs_from_be_bytes(bytes: &Self::Modulus) -> Self::Limbs {
        limbs_from_be_bytes::<16, 128>(bytes)
    }

    fn be_bytes_from_limbs(limbs: &Self::Limbs) -> Self::Modulus {
        be_bytes_from_limbs::<16, 128>(limbs)
    }

    fn is_less(x: &Self::Limbs, y: &Self::Limbs) -> bool {
        nat::sub(x, y).1 == 1
    }
}

impl sealed::PublicKeyEngine<[u64; 16]> for RSA1024 {
    fn public_exp(n: &[u64; 16], e: u64, x: &[u64; 16], _: sealed::EngineToken) -> [u64; 16] {
        rsa_core::public_exp::<16, 32, 33>(n, e, x)
    }

    fn has_small_factor(n: &[u64; 16], _: sealed::EngineToken) -> bool {
        has_small_factor(n)
    }

    fn validate_public_modulus(
        n: &[u64; 16],
        rng: &mut dyn RNG,
        _: sealed::EngineToken,
    ) -> Result<(), SignatureError> {
        // A size that only verifies has no count of its own: the signing sizes'.
        validate_public_modulus::<Self, 16, 32, 33>(n, RSA2048::MR_ROUNDS, rng)
    }
}

const _: () = check_lengths::<RSA1024>();

/// RSA-1536 (verification only).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RSA1536;

impl sealed::Sealed for RSA1536 {}

impl RSASize for RSA1536 {
    const NAME: &'static str = "RSA-1536";
    const BITS_NAME: &'static str = "1536";
    const BITS: usize = 1536;
    const K_LEN: usize = 192;
    const PK_LEN: usize = 200;
    const SK_LEN: usize = 488;
    const STRENGTH: SecurityStrength = modulus_strength(24);

    type Limbs = [u64; 24];
    type HalfLimbs = [u64; 12];
    type Modulus = [u8; 192];
    type HalfBytes = [u8; 96];
    type PublicKeyEncoded = [u8; 200];
    type PrivateKeyEncoded = [u8; 488];

    fn limbs_from_be_bytes(bytes: &Self::Modulus) -> Self::Limbs {
        limbs_from_be_bytes::<24, 192>(bytes)
    }

    fn be_bytes_from_limbs(limbs: &Self::Limbs) -> Self::Modulus {
        be_bytes_from_limbs::<24, 192>(limbs)
    }

    fn is_less(x: &Self::Limbs, y: &Self::Limbs) -> bool {
        nat::sub(x, y).1 == 1
    }
}

impl sealed::PublicKeyEngine<[u64; 24]> for RSA1536 {
    fn public_exp(n: &[u64; 24], e: u64, x: &[u64; 24], _: sealed::EngineToken) -> [u64; 24] {
        rsa_core::public_exp::<24, 48, 49>(n, e, x)
    }

    fn has_small_factor(n: &[u64; 24], _: sealed::EngineToken) -> bool {
        has_small_factor(n)
    }

    fn validate_public_modulus(
        n: &[u64; 24],
        rng: &mut dyn RNG,
        _: sealed::EngineToken,
    ) -> Result<(), SignatureError> {
        // A size that only verifies has no count of its own: the signing sizes'.
        validate_public_modulus::<Self, 24, 48, 49>(n, RSA2048::MR_ROUNDS, rng)
    }
}

const _: () = check_lengths::<RSA1536>();

/// RSA-2048.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RSA2048;

impl sealed::Sealed for RSA2048 {}

impl RSASize for RSA2048 {
    const NAME: &'static str = "RSA-2048";
    const BITS_NAME: &'static str = "2048";
    const BITS: usize = 2048;
    const K_LEN: usize = 256;
    const PK_LEN: usize = 264;
    const SK_LEN: usize = 648;
    const STRENGTH: SecurityStrength = modulus_strength(32);

    type Limbs = [u64; 32];
    type HalfLimbs = [u64; 16];
    type Modulus = [u8; 256];
    type HalfBytes = [u8; 128];
    type PublicKeyEncoded = [u8; 264];
    type PrivateKeyEncoded = [u8; 648];

    fn limbs_from_be_bytes(bytes: &Self::Modulus) -> Self::Limbs {
        limbs_from_be_bytes::<32, 256>(bytes)
    }

    fn be_bytes_from_limbs(limbs: &Self::Limbs) -> Self::Modulus {
        be_bytes_from_limbs::<32, 256>(limbs)
    }

    fn is_less(x: &Self::Limbs, y: &Self::Limbs) -> bool {
        nat::sub(x, y).1 == 1
    }
}

impl sealed::PublicKeyEngine<[u64; 32]> for RSA2048 {
    fn public_exp(n: &[u64; 32], e: u64, x: &[u64; 32], _: sealed::EngineToken) -> [u64; 32] {
        rsa_core::public_exp::<32, 64, 65>(n, e, x)
    }

    fn has_small_factor(n: &[u64; 32], _: sealed::EngineToken) -> bool {
        has_small_factor(n)
    }

    fn validate_public_modulus(
        n: &[u64; 32],
        rng: &mut dyn RNG,
        _: sealed::EngineToken,
    ) -> Result<(), SignatureError> {
        validate_public_modulus::<Self, 32, 64, 65>(n, Self::MR_ROUNDS, rng)
    }
}

const _: () = check_lengths::<RSA2048>();

impl RSASigningSize for RSA2048 {
    const MR_ROUNDS: NonZeroUsize = NonZeroUsize::new(25).unwrap();
    const VALIDATION_MR_ROUNDS: NonZeroUsize = NonZeroUsize::new(56).unwrap();

    fn keygen(
        rng: &mut dyn RNG,
    ) -> Result<(RSAPublicComponents<Self>, RSAPrivateComponents<Self>), SignatureError> {
        keygen_from_rng::<Self, 16, 32, 33>(rng, Self::MR_ROUNDS, Self::STRENGTH)
    }

    fn half_limbs_from_be_bytes(bytes: &Self::HalfBytes) -> Self::HalfLimbs {
        limbs_from_be_bytes::<16, 128>(bytes)
    }

    fn half_be_bytes_from_limbs(limbs: &Self::HalfLimbs) -> Self::HalfBytes {
        be_bytes_from_limbs::<16, 128>(limbs)
    }

    fn modulus_from_primes(p: &Self::HalfLimbs, q: &Self::HalfLimbs) -> Self::Limbs {
        montgomery::widening_mul::<16, 32>(p, q)
    }

    fn half_is_less(x: &Self::HalfLimbs, y: &Self::HalfLimbs) -> bool {
        nat::sub(x, y).1 == 1
    }
}

impl sealed::PrivateKeyEngine for RSA2048 {
    #[cfg(feature = "fips")]
    fn signs_and_verifies(
        sk: &RSAPrivateComponents<Self>,
        pk: &RSAPublicComponents<Self>,
        _: sealed::EngineToken,
    ) -> bool {
        crate::rsa::self_test::signs_and_verifies::<Self, 256>(sk, pk)
    }

    fn crt_congruences(
        p: &Self::HalfLimbs,
        q: &Self::HalfLimbs,
        d_p: &Self::HalfLimbs,
        d_q: &Self::HalfLimbs,
        q_inv: &Self::HalfLimbs,
        e: u64,
        _: sealed::EngineToken,
    ) -> [Condition<u64>; 3] {
        rsa_core::crt_congruences::<16, 32>(p, q, d_p, d_q, q_inv, e)
    }

    fn validate_key_pair(
        sk: &RSAPrivateComponents<Self>,
        rng: &mut dyn RNG,
        _: sealed::EngineToken,
    ) -> Result<(), SignatureError> {
        validate_key_pair::<Self, 16, 32, 33>(sk, rng)
    }

    fn private_exponent_be(
        sk: &RSAPrivateComponents<Self>,
        out: &mut Self::Modulus,
        _: sealed::EngineToken,
    ) -> Result<(), SignatureError> {
        private_exponent_be::<Self, 16, 32, 256>(sk, out)
    }

    fn private_exponent_congruences(
        sk: &RSAPrivateComponents<Self>,
        d: &Self::Limbs,
        _: sealed::EngineToken,
    ) -> Condition<u64> {
        rsa_core::private_exponent_congruences::<16, 32>(sk.p(), sk.q(), sk.n(), sk.e(), d)
    }

    fn crt_from_primes(
        p: &Self::HalfLimbs,
        q: &Self::HalfLimbs,
        e: u64,
        d_p: &mut Self::HalfLimbs,
        d_q: &mut Self::HalfLimbs,
        q_inv: &mut Self::HalfLimbs,
        _: sealed::EngineToken,
    ) -> Result<(), SignatureError> {
        crt_from_primes::<16, 32, 33>(p, q, e, d_p, d_q, q_inv)
    }

    fn crt_exp(
        sk: &RSAPrivateComponents<Self>,
        m: &Self::Limbs,
        out: &mut Self::Limbs,
        _: sealed::EngineToken,
    ) -> Condition<u64> {
        rsa_core::crt_exp_checked::<32, 64, 65, 16, 32, 33>(
            sk.p(),
            sk.q(),
            sk.d_p(),
            sk.d_q(),
            sk.q_inv(),
            sk.n(),
            sk.e(),
            m,
            out,
        )
    }
}

/// RSA-3072.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RSA3072;

impl sealed::Sealed for RSA3072 {}

impl RSASize for RSA3072 {
    const NAME: &'static str = "RSA-3072";
    const BITS_NAME: &'static str = "3072";
    const BITS: usize = 3072;
    const K_LEN: usize = 384;
    const PK_LEN: usize = 392;
    const SK_LEN: usize = 968;
    const STRENGTH: SecurityStrength = modulus_strength(48);

    type Limbs = [u64; 48];
    type HalfLimbs = [u64; 24];
    type Modulus = [u8; 384];
    type HalfBytes = [u8; 192];
    type PublicKeyEncoded = [u8; 392];
    type PrivateKeyEncoded = [u8; 968];

    fn limbs_from_be_bytes(bytes: &Self::Modulus) -> Self::Limbs {
        limbs_from_be_bytes::<48, 384>(bytes)
    }

    fn be_bytes_from_limbs(limbs: &Self::Limbs) -> Self::Modulus {
        be_bytes_from_limbs::<48, 384>(limbs)
    }

    fn is_less(x: &Self::Limbs, y: &Self::Limbs) -> bool {
        nat::sub(x, y).1 == 1
    }
}

impl sealed::PublicKeyEngine<[u64; 48]> for RSA3072 {
    fn public_exp(n: &[u64; 48], e: u64, x: &[u64; 48], _: sealed::EngineToken) -> [u64; 48] {
        rsa_core::public_exp::<48, 96, 97>(n, e, x)
    }

    fn has_small_factor(n: &[u64; 48], _: sealed::EngineToken) -> bool {
        has_small_factor(n)
    }

    fn validate_public_modulus(
        n: &[u64; 48],
        rng: &mut dyn RNG,
        _: sealed::EngineToken,
    ) -> Result<(), SignatureError> {
        validate_public_modulus::<Self, 48, 96, 97>(n, Self::MR_ROUNDS, rng)
    }
}

const _: () = check_lengths::<RSA3072>();

impl RSASigningSize for RSA3072 {
    const MR_ROUNDS: NonZeroUsize = NonZeroUsize::new(25).unwrap();
    const VALIDATION_MR_ROUNDS: NonZeroUsize = NonZeroUsize::new(64).unwrap();

    fn keygen(
        rng: &mut dyn RNG,
    ) -> Result<(RSAPublicComponents<Self>, RSAPrivateComponents<Self>), SignatureError> {
        keygen_from_rng::<Self, 24, 48, 49>(rng, Self::MR_ROUNDS, Self::STRENGTH)
    }

    fn half_limbs_from_be_bytes(bytes: &Self::HalfBytes) -> Self::HalfLimbs {
        limbs_from_be_bytes::<24, 192>(bytes)
    }

    fn half_be_bytes_from_limbs(limbs: &Self::HalfLimbs) -> Self::HalfBytes {
        be_bytes_from_limbs::<24, 192>(limbs)
    }

    fn modulus_from_primes(p: &Self::HalfLimbs, q: &Self::HalfLimbs) -> Self::Limbs {
        montgomery::widening_mul::<24, 48>(p, q)
    }

    fn half_is_less(x: &Self::HalfLimbs, y: &Self::HalfLimbs) -> bool {
        nat::sub(x, y).1 == 1
    }
}

impl sealed::PrivateKeyEngine for RSA3072 {
    #[cfg(feature = "fips")]
    fn signs_and_verifies(
        sk: &RSAPrivateComponents<Self>,
        pk: &RSAPublicComponents<Self>,
        _: sealed::EngineToken,
    ) -> bool {
        crate::rsa::self_test::signs_and_verifies::<Self, 384>(sk, pk)
    }

    fn crt_congruences(
        p: &Self::HalfLimbs,
        q: &Self::HalfLimbs,
        d_p: &Self::HalfLimbs,
        d_q: &Self::HalfLimbs,
        q_inv: &Self::HalfLimbs,
        e: u64,
        _: sealed::EngineToken,
    ) -> [Condition<u64>; 3] {
        rsa_core::crt_congruences::<24, 48>(p, q, d_p, d_q, q_inv, e)
    }

    fn validate_key_pair(
        sk: &RSAPrivateComponents<Self>,
        rng: &mut dyn RNG,
        _: sealed::EngineToken,
    ) -> Result<(), SignatureError> {
        validate_key_pair::<Self, 24, 48, 49>(sk, rng)
    }

    fn private_exponent_be(
        sk: &RSAPrivateComponents<Self>,
        out: &mut Self::Modulus,
        _: sealed::EngineToken,
    ) -> Result<(), SignatureError> {
        private_exponent_be::<Self, 24, 48, 384>(sk, out)
    }

    fn private_exponent_congruences(
        sk: &RSAPrivateComponents<Self>,
        d: &Self::Limbs,
        _: sealed::EngineToken,
    ) -> Condition<u64> {
        rsa_core::private_exponent_congruences::<24, 48>(sk.p(), sk.q(), sk.n(), sk.e(), d)
    }

    fn crt_from_primes(
        p: &Self::HalfLimbs,
        q: &Self::HalfLimbs,
        e: u64,
        d_p: &mut Self::HalfLimbs,
        d_q: &mut Self::HalfLimbs,
        q_inv: &mut Self::HalfLimbs,
        _: sealed::EngineToken,
    ) -> Result<(), SignatureError> {
        crt_from_primes::<24, 48, 49>(p, q, e, d_p, d_q, q_inv)
    }

    fn crt_exp(
        sk: &RSAPrivateComponents<Self>,
        m: &Self::Limbs,
        out: &mut Self::Limbs,
        _: sealed::EngineToken,
    ) -> Condition<u64> {
        rsa_core::crt_exp_checked::<48, 96, 97, 24, 48, 49>(
            sk.p(),
            sk.q(),
            sk.d_p(),
            sk.d_q(),
            sk.q_inv(),
            sk.n(),
            sk.e(),
            m,
            out,
        )
    }
}

/// RSA-4096.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RSA4096;

impl sealed::Sealed for RSA4096 {}

impl RSASize for RSA4096 {
    const NAME: &'static str = "RSA-4096";
    const BITS_NAME: &'static str = "4096";
    const BITS: usize = 4096;
    const K_LEN: usize = 512;
    const PK_LEN: usize = 520;
    const SK_LEN: usize = 1288;
    const STRENGTH: SecurityStrength = modulus_strength(64);

    type Limbs = [u64; 64];
    type HalfLimbs = [u64; 32];
    type Modulus = [u8; 512];
    type HalfBytes = [u8; 256];
    type PublicKeyEncoded = [u8; 520];
    type PrivateKeyEncoded = [u8; 1288];

    fn limbs_from_be_bytes(bytes: &Self::Modulus) -> Self::Limbs {
        limbs_from_be_bytes::<64, 512>(bytes)
    }

    fn be_bytes_from_limbs(limbs: &Self::Limbs) -> Self::Modulus {
        be_bytes_from_limbs::<64, 512>(limbs)
    }

    fn is_less(x: &Self::Limbs, y: &Self::Limbs) -> bool {
        nat::sub(x, y).1 == 1
    }
}

impl sealed::PublicKeyEngine<[u64; 64]> for RSA4096 {
    fn public_exp(n: &[u64; 64], e: u64, x: &[u64; 64], _: sealed::EngineToken) -> [u64; 64] {
        rsa_core::public_exp::<64, 128, 129>(n, e, x)
    }

    fn has_small_factor(n: &[u64; 64], _: sealed::EngineToken) -> bool {
        has_small_factor(n)
    }

    fn validate_public_modulus(
        n: &[u64; 64],
        rng: &mut dyn RNG,
        _: sealed::EngineToken,
    ) -> Result<(), SignatureError> {
        validate_public_modulus::<Self, 64, 128, 129>(n, Self::MR_ROUNDS, rng)
    }
}

const _: () = check_lengths::<RSA4096>();

impl RSASigningSize for RSA4096 {
    const MR_ROUNDS: NonZeroUsize = NonZeroUsize::new(25).unwrap();
    const VALIDATION_MR_ROUNDS: NonZeroUsize = NonZeroUsize::new(76).unwrap();

    fn keygen(
        rng: &mut dyn RNG,
    ) -> Result<(RSAPublicComponents<Self>, RSAPrivateComponents<Self>), SignatureError> {
        keygen_from_rng::<Self, 32, 64, 65>(rng, Self::MR_ROUNDS, Self::STRENGTH)
    }

    fn half_limbs_from_be_bytes(bytes: &Self::HalfBytes) -> Self::HalfLimbs {
        limbs_from_be_bytes::<32, 256>(bytes)
    }

    fn half_be_bytes_from_limbs(limbs: &Self::HalfLimbs) -> Self::HalfBytes {
        be_bytes_from_limbs::<32, 256>(limbs)
    }

    fn modulus_from_primes(p: &Self::HalfLimbs, q: &Self::HalfLimbs) -> Self::Limbs {
        montgomery::widening_mul::<32, 64>(p, q)
    }

    fn half_is_less(x: &Self::HalfLimbs, y: &Self::HalfLimbs) -> bool {
        nat::sub(x, y).1 == 1
    }
}

impl sealed::PrivateKeyEngine for RSA4096 {
    #[cfg(feature = "fips")]
    fn signs_and_verifies(
        sk: &RSAPrivateComponents<Self>,
        pk: &RSAPublicComponents<Self>,
        _: sealed::EngineToken,
    ) -> bool {
        crate::rsa::self_test::signs_and_verifies::<Self, 512>(sk, pk)
    }

    fn crt_congruences(
        p: &Self::HalfLimbs,
        q: &Self::HalfLimbs,
        d_p: &Self::HalfLimbs,
        d_q: &Self::HalfLimbs,
        q_inv: &Self::HalfLimbs,
        e: u64,
        _: sealed::EngineToken,
    ) -> [Condition<u64>; 3] {
        rsa_core::crt_congruences::<32, 64>(p, q, d_p, d_q, q_inv, e)
    }

    fn validate_key_pair(
        sk: &RSAPrivateComponents<Self>,
        rng: &mut dyn RNG,
        _: sealed::EngineToken,
    ) -> Result<(), SignatureError> {
        validate_key_pair::<Self, 32, 64, 65>(sk, rng)
    }

    fn private_exponent_be(
        sk: &RSAPrivateComponents<Self>,
        out: &mut Self::Modulus,
        _: sealed::EngineToken,
    ) -> Result<(), SignatureError> {
        private_exponent_be::<Self, 32, 64, 512>(sk, out)
    }

    fn private_exponent_congruences(
        sk: &RSAPrivateComponents<Self>,
        d: &Self::Limbs,
        _: sealed::EngineToken,
    ) -> Condition<u64> {
        rsa_core::private_exponent_congruences::<32, 64>(sk.p(), sk.q(), sk.n(), sk.e(), d)
    }

    fn crt_from_primes(
        p: &Self::HalfLimbs,
        q: &Self::HalfLimbs,
        e: u64,
        d_p: &mut Self::HalfLimbs,
        d_q: &mut Self::HalfLimbs,
        q_inv: &mut Self::HalfLimbs,
        _: sealed::EngineToken,
    ) -> Result<(), SignatureError> {
        crt_from_primes::<32, 64, 65>(p, q, e, d_p, d_q, q_inv)
    }

    fn crt_exp(
        sk: &RSAPrivateComponents<Self>,
        m: &Self::Limbs,
        out: &mut Self::Limbs,
        _: sealed::EngineToken,
    ) -> Condition<u64> {
        rsa_core::crt_exp_checked::<64, 128, 129, 32, 64, 65>(
            sk.p(),
            sk.q(),
            sk.d_p(),
            sk.d_q(),
            sk.q_inv(),
            sk.n(),
            sk.e(),
            m,
            out,
        )
    }
}

/// RSA-8192.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RSA8192;

impl sealed::Sealed for RSA8192 {}

impl RSASize for RSA8192 {
    const NAME: &'static str = "RSA-8192";
    const BITS_NAME: &'static str = "8192";
    const BITS: usize = 8192;
    const K_LEN: usize = 1024;
    const PK_LEN: usize = 1032;
    const SK_LEN: usize = 2568;
    const STRENGTH: SecurityStrength = modulus_strength(128);

    type Limbs = [u64; 128];
    type HalfLimbs = [u64; 64];
    type Modulus = [u8; 1024];
    type HalfBytes = [u8; 512];
    type PublicKeyEncoded = [u8; 1032];
    type PrivateKeyEncoded = [u8; 2568];

    fn limbs_from_be_bytes(bytes: &Self::Modulus) -> Self::Limbs {
        limbs_from_be_bytes::<128, 1024>(bytes)
    }

    fn be_bytes_from_limbs(limbs: &Self::Limbs) -> Self::Modulus {
        be_bytes_from_limbs::<128, 1024>(limbs)
    }

    fn is_less(x: &Self::Limbs, y: &Self::Limbs) -> bool {
        nat::sub(x, y).1 == 1
    }
}

impl sealed::PublicKeyEngine<[u64; 128]> for RSA8192 {
    fn public_exp(n: &[u64; 128], e: u64, x: &[u64; 128], _: sealed::EngineToken) -> [u64; 128] {
        rsa_core::public_exp::<128, 256, 257>(n, e, x)
    }

    fn has_small_factor(n: &[u64; 128], _: sealed::EngineToken) -> bool {
        has_small_factor(n)
    }

    fn validate_public_modulus(
        n: &[u64; 128],
        rng: &mut dyn RNG,
        _: sealed::EngineToken,
    ) -> Result<(), SignatureError> {
        validate_public_modulus::<Self, 128, 256, 257>(n, Self::MR_ROUNDS, rng)
    }
}

const _: () = check_lengths::<RSA8192>();

impl RSASigningSize for RSA8192 {
    const MR_ROUNDS: NonZeroUsize = NonZeroUsize::new(25).unwrap();
    const VALIDATION_MR_ROUNDS: NonZeroUsize = NonZeroUsize::new(100).unwrap();

    fn keygen(
        rng: &mut dyn RNG,
    ) -> Result<(RSAPublicComponents<Self>, RSAPrivateComponents<Self>), SignatureError> {
        keygen_from_rng::<Self, 64, 128, 129>(rng, Self::MR_ROUNDS, Self::STRENGTH)
    }

    fn half_limbs_from_be_bytes(bytes: &Self::HalfBytes) -> Self::HalfLimbs {
        limbs_from_be_bytes::<64, 512>(bytes)
    }

    fn half_be_bytes_from_limbs(limbs: &Self::HalfLimbs) -> Self::HalfBytes {
        be_bytes_from_limbs::<64, 512>(limbs)
    }

    fn modulus_from_primes(p: &Self::HalfLimbs, q: &Self::HalfLimbs) -> Self::Limbs {
        montgomery::widening_mul::<64, 128>(p, q)
    }

    fn half_is_less(x: &Self::HalfLimbs, y: &Self::HalfLimbs) -> bool {
        nat::sub(x, y).1 == 1
    }
}

impl sealed::PrivateKeyEngine for RSA8192 {
    #[cfg(feature = "fips")]
    fn signs_and_verifies(
        sk: &RSAPrivateComponents<Self>,
        pk: &RSAPublicComponents<Self>,
        _: sealed::EngineToken,
    ) -> bool {
        crate::rsa::self_test::signs_and_verifies::<Self, 1024>(sk, pk)
    }

    fn crt_congruences(
        p: &Self::HalfLimbs,
        q: &Self::HalfLimbs,
        d_p: &Self::HalfLimbs,
        d_q: &Self::HalfLimbs,
        q_inv: &Self::HalfLimbs,
        e: u64,
        _: sealed::EngineToken,
    ) -> [Condition<u64>; 3] {
        rsa_core::crt_congruences::<64, 128>(p, q, d_p, d_q, q_inv, e)
    }

    fn validate_key_pair(
        sk: &RSAPrivateComponents<Self>,
        rng: &mut dyn RNG,
        _: sealed::EngineToken,
    ) -> Result<(), SignatureError> {
        validate_key_pair::<Self, 64, 128, 129>(sk, rng)
    }

    fn private_exponent_be(
        sk: &RSAPrivateComponents<Self>,
        out: &mut Self::Modulus,
        _: sealed::EngineToken,
    ) -> Result<(), SignatureError> {
        private_exponent_be::<Self, 64, 128, 1024>(sk, out)
    }

    fn private_exponent_congruences(
        sk: &RSAPrivateComponents<Self>,
        d: &Self::Limbs,
        _: sealed::EngineToken,
    ) -> Condition<u64> {
        rsa_core::private_exponent_congruences::<64, 128>(sk.p(), sk.q(), sk.n(), sk.e(), d)
    }

    fn crt_from_primes(
        p: &Self::HalfLimbs,
        q: &Self::HalfLimbs,
        e: u64,
        d_p: &mut Self::HalfLimbs,
        d_q: &mut Self::HalfLimbs,
        q_inv: &mut Self::HalfLimbs,
        _: sealed::EngineToken,
    ) -> Result<(), SignatureError> {
        crt_from_primes::<64, 128, 129>(p, q, e, d_p, d_q, q_inv)
    }

    fn crt_exp(
        sk: &RSAPrivateComponents<Self>,
        m: &Self::Limbs,
        out: &mut Self::Limbs,
        _: sealed::EngineToken,
    ) -> Condition<u64> {
        rsa_core::crt_exp_checked::<128, 256, 257, 64, 128, 129>(
            sk.p(),
            sk.q(),
            sk.d_p(),
            sk.d_q(),
            sk.q_inv(),
            sk.n(),
            sk.e(),
            m,
            out,
        )
    }
}

pub(in crate::rsa) mod sealed {
    use super::{RSASize, SignatureError};
    use crate::rsa::keys::RSAPrivateComponents;
    #[cfg(feature = "fips")]
    use crate::rsa::keys::RSAPublicComponents;
    use bouncycastle_core::traits::RNG;
    use bouncycastle_utils::ct::Condition;

    pub trait Sealed {}

    /// What every method of the two engine traits below takes, and only this crate can
    /// make. A supertrait's methods are callable through a bound on the public trait
    /// (`fn f<K: RSASize>() { K::public_exp(..) }`) whether or not the supertrait can be
    /// named, so it is this argument that keeps them to the crate.
    pub struct EngineToken(());

    impl EngineToken {
        pub(in crate::rsa) const fn new() -> Self {
            Self(())
        }
    }

    /// The public-key exponentiation at a size's width, `Limbs` being the size's
    /// `RSASize::Limbs`, and the tests of a public modulus: what the schemes and the keys are
    /// built on and no part of the public API, RSAEP and RSAVP1 being no way to encrypt or to
    /// verify. A supertrait of `RSASize`, as [`PrivateKeyEngine`] is of `RSASigningSize`, whose
    /// methods each take an [`EngineToken`].
    pub trait PublicKeyEngine<Limbs> {
        /// `x^e mod n`, the public-key operation (RSAVP1 / RSAEP's exponentiation), `x < n`,
        /// for the odd `n` of a key.
        fn public_exp(n: &Limbs, e: u64, x: &Limbs, token: EngineToken) -> Limbs;
        /// Whether a prime below `keygen::SMALL_PRIME_LIMIT` divides the modulus `n`: SP 800-89
        /// §5.3.3's test 5, which `RSAPublicComponents::new` makes of every public key.
        fn has_small_factor(n: &Limbs, token: EngineToken) -> bool;
        /// SP 800-89 §5.3.3's tests of the modulus of a public key, 5 and then 4;
        /// `RSAPublicComponents::validate` and `RSAKEMPublicKey::validate` are the ways to it.
        fn validate_public_modulus(
            n: &Limbs,
            rng: &mut dyn RNG,
            token: EngineToken,
        ) -> Result<(), SignatureError>;
    }

    /// What a signing size routes of the private key's arithmetic, and of the validation of keys,
    /// and is no part of the public API: the checked exponentiation above all, which is RSADP on
    /// any key and a way to sign nothing. A supertrait of `RSASigningSize` whose methods each take
    /// an [`EngineToken`], so that code outside the crate cannot call them.
    pub trait PrivateKeyEngine: RSASize {
        /// Whether the CRT components and `e` belong together, RFC 8017 §3.2, for odd `p` and
        /// `q`: `e * dP == 1 (mod (p - 1))`, `e * dQ == 1 (mod (q - 1))` and
        /// `q * qInv == 1 (mod p)`, in that order. Constant time in the components.
        fn crt_congruences(
            p: &Self::HalfLimbs,
            q: &Self::HalfLimbs,
            d_p: &Self::HalfLimbs,
            d_q: &Self::HalfLimbs,
            q_inv: &Self::HalfLimbs,
            e: u64,
            token: EngineToken,
        ) -> [Condition<u64>; 3];
        /// SP 800-56B Rev. 2 §6.4.1.4.3 validation of the key pair `sk` holds;
        /// [`RSAPrivateComponents::validate`] is the way to it.
        fn validate_key_pair(
            sk: &RSAPrivateComponents<Self>,
            rng: &mut dyn RNG,
            token: EngineToken,
        ) -> Result<(), SignatureError>;
        /// Whether a signature made with `sk` verifies under `pk`: the pair-wise consistency test
        /// of a generated key pair, which `self_test::pairwise_consistency_test` runs.
        #[cfg(feature = "fips")]
        fn signs_and_verifies(
            sk: &RSAPrivateComponents<Self>,
            pk: &RSAPublicComponents<Self>,
            token: EngineToken,
        ) -> bool;
        /// `d = e^-1 mod LCM(p - 1, q - 1)` of the key pair `sk` holds, big-endian into `out`;
        /// [`RSAPrivateComponents::private_exponent_be_out`] is the way to it. Not constant time
        /// in the key, as key generation is not.
        fn private_exponent_be(
            sk: &RSAPrivateComponents<Self>,
            out: &mut Self::Modulus,
            token: EngineToken,
        ) -> Result<(), SignatureError>;
        /// Whether `d` is a private exponent of the key pair `sk` holds, RFC 8017 §3.2: `0 < d <
        /// n` and `e * d == 1 (mod LCM(p - 1, q - 1))`;
        /// [`RSAPrivateComponents::check_private_exponent_be`] is the way to it. Constant time
        /// in the key and in `d`.
        fn private_exponent_congruences(
            sk: &RSAPrivateComponents<Self>,
            d: &Self::Limbs,
            token: EngineToken,
        ) -> Condition<u64>;
        /// `dP`, `dQ` and `qInv` of the key pair with the odd primes `p` and `q` and the public
        /// exponent `e`; `Err(DecodingError)` if `e` has no inverse modulo `p - 1` or `q - 1`.
        /// Not constant time in the primes, as key generation is not.
        fn crt_from_primes(
            p: &Self::HalfLimbs,
            q: &Self::HalfLimbs,
            e: u64,
            d_p: &mut Self::HalfLimbs,
            d_q: &mut Self::HalfLimbs,
            q_inv: &mut Self::HalfLimbs,
            token: EngineToken,
        ) -> Result<(), SignatureError>;
        /// `m^d mod n` by the CRT (RSASP1 / RSADP's exponentiation), `m < n`, into `out`, constant
        /// time in the key, with the result checked before it is released: TRUE if `out^e mod n` is
        /// `m` again, as it is for a sound key and a sound computation. Otherwise FALSE, with
        /// `out` zero, and the caller reports a failure.
        fn crt_exp(
            sk: &RSAPrivateComponents<Self>,
            m: &Self::Limbs,
            out: &mut Self::Limbs,
            token: EngineToken,
        ) -> Condition<u64>;
    }
}
