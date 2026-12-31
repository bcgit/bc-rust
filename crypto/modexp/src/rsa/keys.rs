//! RSA key material and the signature keys over it; the overview is on [`RSAPrivateComponents`].

use crate::rsa::keygen::SMALL_FACTOR;
use crate::rsa::rsassa::RSASignatureAlgorithm;
use crate::rsa::service_gate;
use crate::rsa::size::{RSASigningSize, RSASize};
use bouncycastle_core::errors::{KeyDecodingError, KeyMaterialError, SignatureError};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{KeyPairGenerator, PrivateKey, PublicKey, RNG};
use bouncycastle_utils::secret::{Secret, ZeroizablePrimitive};
use bouncycastle_utils::stack_wipe::{WipeStackBelowScaledOnDrop, wipe_stack_below_scaled};
use core::fmt;
use core::fmt::{Debug, Display, Formatter};
use core::marker::PhantomData;

/// RSA public key material: RFC 8017 §3.1's `(n, e)`, at the size `K`. Not a key: the keys over
/// it are [`RSAPublicKey`] and [`crate::rsa::RSAKEMPublicKey`].
///
/// # Encoding
///
/// The keys' `PublicKey::encode`/`from_bytes` use the raw layout `n || e`: `n` as `K::K_LEN`
/// big-endian bytes (RFC 8017 §4.1's I2OSP), then `e` as 8 big-endian bytes, `K::PK_LEN` in all.
/// Not an RFC 8017 or ASN.1 format -- this module has no DER encoder/decoder -- just a fixed-width
/// layout that round-trips, for `cli/src/rsa_cmd.rs` to read and write public keys as files.
/// Decoding validates `(n, e)` the same way [`Self::new`] does; the scheme is not encoded.
///
/// # Key validation
///
/// FIPS 186-5 Section 3.3: "Before accepting the verified digital signature as valid, the
/// verifier shall have ... (3) assurance of the validity of the public key", by the methods of
/// SP 800-89, whose §5.2 names three and has "the first two methods are preferred": the
/// verifier's own explicit validation, and a trusted third party's. For RSA that validation is
/// §5.3.3's five plausibility tests, and a key here stands to them so:
///
/// 1. "The length of the modulus is one of the specified values in FIPS 186-3": the size `K`,
///    which every constructor holds the modulus to exactly. RSA-1024 and RSA-1536 are legacy
///    sizes, for signatures that exist.
/// 2. "The value of the public exponent is in the valid range, as specified in FIPS 186-3":
///    **not made, by any constructor or by [`validate`](Self::validate)**. A signature public key
///    takes any odd `e` from 3 below `2^64`, to verify the signatures that exist under one; a
///    caller that wants FIPS 186-5 Section 5.4 (e)'s `2^16 < e` compares [`e`](Self::e) itself.
/// 3. "The modulus and the public exponent are odd numbers": every constructor.
/// 4. "The modulus is composite, but not a power of a prime": this takes an RNG and the time of
///    many verifications ([`validate`](Self::validate) has how many). **A public key that was received is made as a
///    [`ValidatedRSAPublicKey`](crate::rsa::ValidatedRSAPublicKey)**, so that a key that fails
///    never exists; [`new`](Self::new), [`from_be`](Self::from_be) and `PublicKey::from_bytes`
///    take no RNG and leave the test out, and no verification makes it: a key from one of those
///    has [`validate`](Self::validate) called on it before its first use, or is made into the
///    validated type, unless a third party the verifier trusts has validated it (§5.2 method
///    2).
/// 5. "The modulus has no factors smaller than 752. Testing for additional factors is allowed":
///    every constructor, against the primes below 1024, whether the numbers came from elsewhere
///    or from a private key.
///
/// §5.2 ends: "The verifier, or an agent trusted by the verifier, shall know which method(s) of
/// assurance were used". Nothing in a key of this type or in an [`RSAPublicKey`] records that it
/// was validated. The record is a type, in two layers:
///
/// * here, [`ValidatedRSAPublicKey`](crate::rsa::ValidatedRSAPublicKey) for a signature key and
///   [`ValidatedRSAKEMPublicKey`](crate::rsa::ValidatedRSAKEMPublicKey) for a key-establishment
///   one (SP 800-56B Rev. 2 §6.4.2.2, the same tests with test 2 made): each holds the plain key
///   privately, is made only by the validation, with any RNG of the size's strength, or by this
///   crate's key generation, and has the plain key's verifying or encapsulating roles;
/// * in `bouncycastle_fips::approved`, `ApprovedRSAPublicKey` and `ApprovedRSAKEMPublicKey`,
///   each over the type here and made only with an approved DRBG or by the module's approved key
///   generation. One of this crate's validated keys does not become one, since it does not show
///   which RNG validated it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RSAPublicComponents<K: RSASize> {
    n: K::Limbs,
    e: u64,
}

/// Whether the modulus's top bit is set: `n` has exactly the size's bit length, `K::BITS`.
fn has_full_bit_length<K: RSASize>(n: &K::Limbs) -> bool {
    n.as_ref()[n.as_ref().len() - 1] >> 63 == 1
}

/// What both constructors return for a modulus shorter than its size.
const MODULUS_NOT_FULL_LENGTH: SignatureError =
    SignatureError::DecodingError("RSA modulus must have its top bit set");

/// `bytes`, a big-endian unsigned integer, right-aligned into `out` with the bytes above it
/// zeroed. Leading zero bytes are accepted at any length; false, with `out` zeroed, if a byte
/// beyond `out`'s width is nonzero. For an integer that fits, the time taken depends on the two
/// lengths, not the value.
fn be_integer_into(bytes: &[u8], out: &mut [u8]) -> bool {
    out.fill(0);
    let (excess, tail) = bytes.split_at(bytes.len().saturating_sub(out.len()));
    let high = excess.iter().fold(0u8, |acc, b| acc | b);
    let start = out.len() - tail.len();
    out[start..].copy_from_slice(tail);
    if high != 0 {
        out.fill(0);
        return false;
    }
    true
}

/// A public exponent given as a big-endian integer of any length.
fn exponent_from_be(e: &[u8]) -> Result<u64, SignatureError> {
    let mut bytes = [0u8; 8];
    if !be_integer_into(e, &mut bytes) {
        return Err(SignatureError::DecodingError("RSA public exponent must be below 2^64"));
    }
    Ok(u64::from_be_bytes(bytes))
}

/// What the big-endian constructors return for an integer wider than its place in the key.
const INTEGER_TOO_LONG: SignatureError =
    SignatureError::DecodingError("an RSA key integer is longer than the key size allows");

/// A prime-width component given as a big-endian integer of any length, into `out`, staged
/// through a `Secret` that is scrubbed on the way out.
fn half_limbs_from_be<K: RSASigningSize>(
    bytes: &[u8],
    out: &mut K::HalfLimbs,
) -> Result<(), SignatureError> {
    let mut staged = Secret::<K::HalfBytes>::new();
    if !be_integer_into(bytes, staged.as_mut()) {
        return Err(INTEGER_TOO_LONG);
    }
    *out = K::half_limbs_from_be_bytes(&staged);
    Ok(())
}

/// RFC 8017 §3.1: `e` is odd and at least 3, in the public key and in the private key's copy.
fn check_public_exponent(e: u64) -> Result<(), SignatureError> {
    if e < 3 || e & 1 == 0 {
        return Err(SignatureError::DecodingError(
            "RSA public exponent must be odd and at least 3",
        ));
    }
    Ok(())
}

impl<K: RSASize> RSAPublicComponents<K> {
    /// Builds a public key from its modulus and exponent. Returns
    /// `Err(`[`SignatureError::DecodingError`]`)` if `n` is even (a product of two odd primes
    /// never is), if `n` is not exactly `K::BITS` bits long (its top bit is clear), if `e`
    /// is even or below 3 (RFC 8017 §3.1: `e` is odd and at least 3), or if a prime below 1024
    /// divides `n` (see `# Key validation`).
    ///
    /// ```
    /// use bouncycastle_core::errors::SignatureError;
    /// use bouncycastle_modexp::rsa::{RSA2048, RSAPublicComponents};
    ///
    /// // Of full length and odd, and divisible by 3.
    /// assert_eq!(
    ///     RSAPublicComponents::<RSA2048>::new(&[u64::MAX; 32], 65537),
    ///     Err(SignatureError::DecodingError("the modulus has a small factor"))
    /// );
    /// ```
    pub fn new(n: &K::Limbs, e: u64) -> Result<Self, SignatureError> {
        if n.as_ref()[0] & 1 == 0 {
            return Err(SignatureError::DecodingError("RSA modulus must be odd"));
        }
        // A size is its modulus's exact bit length. RSASSA-PSS depends on it: RFC 8017 §8.1.1
        // step 1 and §8.1.2 step 3 encode and verify at emBits = modBits - 1, which
        // `emsa_pss` takes as 8 * K_LEN - 1.
        if !has_full_bit_length::<K>(n) {
            return Err(MODULUS_NOT_FULL_LENGTH);
        }
        check_public_exponent(e)?;
        // SP 800-89 §5.3.3's test 5. Every public key of either kind is made here, a private
        // key's and a generated pair's included, so no key exists that fails it.
        if K::has_small_factor(n, crate::rsa::size::sealed::EngineToken::new()) {
            return Err(SMALL_FACTOR);
        }
        Ok(Self { n: *n, e })
    }

    /// [`Self::new`] from big-endian integers of any length, as PKCS#1, X.509 and JWK carry
    /// them: leading zero bytes are accepted and need not be present.
    ///
    /// # Errors
    /// [`SignatureError::DecodingError`] if `n` is wider than `K::K_LEN` bytes or `e` than 8,
    /// and in the cases [`Self::new`] rejects.
    pub fn from_be(n: &[u8], e: &[u8]) -> Result<Self, SignatureError> {
        let mut n_bytes = K::Modulus::ZEROED;
        if !be_integer_into(n, n_bytes.as_mut()) {
            return Err(INTEGER_TOO_LONG);
        }
        Self::new(&K::limbs_from_be_bytes(&n_bytes), exponent_from_be(e)?)
    }

    /// The tests of `# Key validation` on the modulus of a public key from elsewhere: that no
    /// prime below 1024 divides it, which the constructors test and this tests again, and that it
    /// is composite but not a power of a prime, by the enhanced Miller-Rabin test of FIPS 186-5
    /// Appendix B.3.2 with bases from `rng`, which the plain constructors do not run.
    ///
    /// It is for a key that exists: one decoded by `PublicKey::from_bytes` or handed over by
    /// another layer, once, before its first use. The constructors of a
    /// [`ValidatedRSAPublicKey`](crate::rsa::ValidatedRSAPublicKey) run it where the key is
    /// made, and keep the result in the type. A sound modulus nearly always
    /// passes in the first round, which costs one exponentiation at the modulus's full width,
    /// about 40 verifications at RSA-2048 and 90 at RSA-4096 as measured on one x86-64 desktop;
    /// a prime one takes all 25.
    ///
    /// # Errors
    /// [`SignatureError::DecodingError`], naming the test, if the key is not valid;
    /// [`SignatureError::RNGError`] if `rng` is weaker than the size's
    /// [`STRENGTH`](RSASize::STRENGTH), which is none at RSA-1024 and RSA-1536, or fails to
    /// deliver; [`SignatureError::GenericError`] if it gave no usable Miller-Rabin base in 128
    /// draws. With the `fips` feature, `SignatureError::SelfTestNotPassed` if the RSA self-test,
    /// which the first use runs, has not passed.
    ///
    /// # 🚨 Security Considerations 🚨
    ///
    /// As [`RSAKEMPublicKey::validate`](crate::rsa::RSAKEMPublicKey::validate), which runs the
    /// same tests: a prime sent as a modulus costs every round, and the tests find errors, not
    /// malice. Nor do they show that the key's owner has the private key (SP 800-89 §6).
    pub fn validate(&self, rng: &mut dyn RNG) -> Result<(), SignatureError> {
        service_gate::admit_signing()?;
        K::validate_public_modulus(&self.n, rng, crate::rsa::size::sealed::EngineToken::new())
    }

    /// The modulus `n`, as little-endian limbs.
    pub fn n(&self) -> &K::Limbs {
        &self.n
    }

    /// The public exponent `e`.
    pub fn e(&self) -> u64 {
        self.e
    }

    /// A copy of these components as the public key of `A`.
    pub fn key<A: RSASignatureAlgorithm<Size = K>>(&self) -> RSAPublicKey<A> {
        RSAPublicKey::from_components(self.clone())
    }

    /// These components as the public key of `A`.
    pub fn into_key<A: RSASignatureAlgorithm<Size = K>>(self) -> RSAPublicKey<A> {
        RSAPublicKey::from_components(self)
    }

    /// The `# Encoding` layout.
    pub(in crate::rsa) fn encode_raw(&self) -> K::PublicKeyEncoded {
        let mut out = K::PublicKeyEncoded::ZEROED;
        out.as_mut()[..K::K_LEN].copy_from_slice(K::be_bytes_from_limbs(&self.n).as_ref());
        out.as_mut()[K::K_LEN..].copy_from_slice(&self.e.to_be_bytes());
        out
    }

    /// The `# Encoding` layout decoded and validated as [`Self::new`] validates.
    pub(in crate::rsa) fn from_bytes_raw(
        bytes: &K::PublicKeyEncoded,
    ) -> Result<Self, SignatureError> {
        let bytes = bytes.as_ref();
        let mut n_bytes = K::Modulus::ZEROED;
        n_bytes.as_mut().copy_from_slice(&bytes[..K::K_LEN]);
        let n = K::limbs_from_be_bytes(&n_bytes);
        let e_bytes: [u8; 8] = bytes[K::K_LEN..].try_into().expect("PK_LEN is K_LEN + 8");
        Self::new(&n, u64::from_be_bytes(e_bytes))
    }
}

/// RSA private key material in RFC 8017 §3.2's CRT ("second representation") form: `p`, `q`,
/// `dP`, `dQ`, `qInv`, at the size `K`, each component a prime-width integer (`K::HalfLimbs`),
/// and the public exponent `e`, which every private-key operation checks its result against
/// (the `rsa` module's `# Security Considerations`).
/// Not a key: the keys over it are [`RSAPrivateKey`] and [`crate::rsa::RSAKEMPrivateKey`].
///
/// # Encoding
///
/// The keys' `PrivateKey::encode`/`from_bytes`, at a signing size, use the raw layout
/// `p || q || dP || dQ || qInv || e`: the five CRT components each `K::K_LEN / 2` big-endian
/// bytes, then `e` as 8 big-endian bytes, `K::SK_LEN = 5 * K::K_LEN / 2 + 8` in all. Not an
/// RFC 8017 or ASN.1 format -- see [`RSAPublicComponents`]'s `# Encoding` for why -- just a
/// fixed-width layout that round-trips, for `cli/src/rsa_cmd.rs` to read and write private
/// keys as files.
/// Decoding validates the components the same way [`Self::from_crt_components`] does.
///
/// RSA key material and the signature keys over it. [`RSAPublicComponents`] (RFC 8017 §3.1's
/// `(n, e)`) and [`RSAPrivateComponents`] (§3.2's "second representation", the CRT quintuple
/// `p`, `q`, `dP`, `dQ`, `qInv`, with `e`), generic over the modulus size [`RSASize`], are what a key is
/// made of and implement no role. [`RSAPublicKey<A>`] and [`RSAPrivateKey<A>`] wrap them for one
/// signature algorithm `A` ([`RSASignatureAlgorithm`]: `RSASSA_PSS<RSA2048, SHA256>` and so on),
/// so a key signs and verifies under the scheme and hash its type names, `sk.sign(..)` and
/// `pk.verify(..)`, and a PSS key cannot sign PKCS#1 v1.5: SP 800-57 Part 1 Rev. 5's one scheme
/// per key pair, in the type system, as the ECDSA keys carry their curve and hash. The
/// key-establishment keys of [`RSASVE`](crate::rsa::RSASVE) wrap the same components under the KEM roles.
///
/// Components come either from [`crate::rsa::keygen`] (FIPS 186-5 Appendix A.1.3, through
/// [`RSASigningSize::keygen`] and the keys' `generate`) or from
/// externally supplied key material (CAVP and Wycheproof vectors, a key produced by another
/// implementation) through [`RSAPrivateComponents::from_crt_components`] or the keys' own
/// `from_crt_components`. RFC 8017's first representation, the plain `(n, d)` pair, is not
/// supported: every real RSA private key ships as the CRT form because CRT-based signing (RFC
/// 8017 §5.2.1 step 2.b) is the only signing path this module implements.
///
/// The keys implement `bouncycastle_core`'s `PublicKey` / `PrivateKey`, the
/// private key only at a [`RSASigningSize`], with the byte layouts described on the components.
/// The scheme is not encoded, so a key file is decoded under the key type it is for.
#[derive(Debug, PartialEq, Eq)]
pub struct RSAPrivateComponents<K: RSASize> {
    p: Secret<K::HalfLimbs>,
    q: Secret<K::HalfLimbs>,
    d_p: Secret<K::HalfLimbs>,
    d_q: Secret<K::HalfLimbs>,
    q_inv: Secret<K::HalfLimbs>,
    /// `p * q`, kept so signing's range check and the public key need no recomputation; public.
    n: K::Limbs,
    /// The public exponent, kept so a private-key operation can check its result; public.
    e: u64,
}

/// What [`wipe_stack_below_scaled`] overwrites after a private key is constructed or decoded: this
/// many `K::Limbs` values and this many words. Measured in x86-64 release builds (rustc 1.88
/// and 1.97), decoding, the deeper of the two, uses at most 6016 bytes at RSA-2048, 9040 at
/// RSA-3072, 11832 at RSA-4096 and 24104 at RSA-8192; these cover 7232, 10688, 14144 and
/// 27968, the difference being room for a compiler that lays the frames out less tightly.
const KEY_STACK_PER_LIMB: usize = 27;
const KEY_STACK_FIXED: usize = 40;

/// The same after a private key is encoded or cloned, which use 1944, 2856, 3752 and 7336
/// bytes at those sizes; these cover 2304, 3328, 4352 and 8448.
const COPY_STACK_PER_LIMB: usize = 8;
const COPY_STACK_FIXED: usize = 32;

// Written out rather than derived, to run in a frame of its own: a copy of five secret
// components passes through return slots that no `Secret` names.
impl<K: RSASize> Clone for RSAPrivateComponents<K> {
    fn clone(&self) -> Self {
        let _wipe =
            WipeStackBelowScaledOnDrop::<K::Limbs, COPY_STACK_PER_LIMB, COPY_STACK_FIXED>::new();
        self.clone_in_own_frame()
    }
}

impl<K: RSASize> RSAPrivateComponents<K> {
    /// The copy [`Clone::clone`] makes. Never inlined, so that what it leaves lies below its
    /// caller's frame, where [`wipe_stack_below_scaled`] reaches it.
    #[inline(never)]
    fn clone_in_own_frame(&self) -> Self {
        Self {
            p: self.p.clone(),
            q: self.q.clone(),
            d_p: self.d_p.clone(),
            d_q: self.d_q.clone(),
            q_inv: self.q_inv.clone(),
            n: self.n,
            e: self.e,
        }
    }
}

// The constructors are a signing size's: RSA-1024 and RSA-1536 verify only, so no private key
// value exists at those sizes (the `rsa` module's `# Scope`).
impl<K: RSASigningSize> RSAPrivateComponents<K> {
    /// Builds a private key from its CRT components and the public exponent of its key pair,
    /// computing `n = p * q`. Returns `Err(`[`SignatureError::DecodingError`]`)` if `p` or `q`
    /// is even, `p == q`, `dP`, `dQ` or `qInv` is not below its prime, `n` is not exactly
    /// `K::BITS` bits long (its top bit is clear), `e` is even or below 3, or the components
    /// and `e` do not belong together: `dP` and `dQ` are not the inverses of `e` modulo `p - 1`
    /// and `q - 1`, or `qInv` is not the inverse of `q` modulo `p` (RFC 8017 §3.2). Primality
    /// is not checked (see the `rsa` module's `# Security Considerations`); [`Self::validate`] does.
    pub fn from_crt_components(
        p: &K::HalfLimbs,
        q: &K::HalfLimbs,
        d_p: &K::HalfLimbs,
        d_q: &K::HalfLimbs,
        q_inv: &K::HalfLimbs,
        e: u64,
    ) -> Result<Self, SignatureError> {
        Self::from_crt_components_as(p, q, d_p, d_q, q_inv, e, |components| components)
    }

    /// [`Self::from_crt_components`] with its result handed to `finish`, which makes of it what
    /// the caller returns: a key type over the components, another error. `finish` runs inside
    /// the frame that is wiped, so a caller that ends with this call stages no copy of the key
    /// in a frame of its own: the key is written once, into the `Result` that caller returns.
    /// What is done with that `Result` afterwards is not covered: taking the key out of it
    /// is a move, as the `rsa` module's Security Considerations say.
    pub(in crate::rsa) fn from_crt_components_as<T, E>(
        p: &K::HalfLimbs,
        q: &K::HalfLimbs,
        d_p: &K::HalfLimbs,
        d_q: &K::HalfLimbs,
        q_inv: &K::HalfLimbs,
        e: u64,
        finish: impl FnOnce(Result<Self, SignatureError>) -> Result<T, E>,
    ) -> Result<T, E> {
        let _wipe =
            WipeStackBelowScaledOnDrop::<K::Limbs, KEY_STACK_PER_LIMB, KEY_STACK_FIXED>::new();
        Self::from_crt_components_in_own_frame(p, q, d_p, d_q, q_inv, e, finish)
    }

    /// The work of [`Self::from_crt_components_as`]. Never inlined, so that the copies of the
    /// components it leaves lie below its caller's frame, where [`wipe_stack_below_scaled`] reaches
    /// them.
    #[inline(never)]
    fn from_crt_components_in_own_frame<T, E>(
        p: &K::HalfLimbs,
        q: &K::HalfLimbs,
        d_p: &K::HalfLimbs,
        d_q: &K::HalfLimbs,
        q_inv: &K::HalfLimbs,
        e: u64,
        finish: impl FnOnce(Result<Self, SignatureError>) -> Result<T, E>,
    ) -> Result<T, E> {
        finish(
            service_gate::admit_signature()
                .and_then(|()| Self::validated(p, q, d_p, d_q, q_inv, e)),
        )
    }

    /// Builds a private key from its primes and public exponent, deriving `dP`, `dQ` and
    /// `qInv` (RFC 8017 §3.2) and then checking the result as [`Self::from_crt_components`]
    /// does. For a key held as `(p, q, e)`, or as `(n, e, d)` once `n` has been factored.
    ///
    /// # Errors
    /// [`SignatureError::DecodingError`] if `p` or `q` is even, if `e` is even, below 3 or has
    /// no inverse modulo `p - 1` or `q - 1`, and in the cases [`Self::from_crt_components`]
    /// rejects. Primality is not checked: a composite `p` usually gives a `qInv` that check
    /// refuses, but a composite `q` is not caught here at all; [`Self::validate`] tests both.
    ///
    /// # 🚨 Security Considerations 🚨
    ///
    /// Deriving `dP` and `dQ` is not constant time in the primes, as key generation's same
    /// derivation is not: it reduces `p - 1` and `q - 1` modulo `e` with ordinary integer
    /// division, runs a single-word extended Euclid on the residue, whose iteration count depends
    /// on it, and returns early when `e` has no inverse. `qInv` is computed in constant time.
    pub fn from_primes(p: &K::HalfLimbs, q: &K::HalfLimbs, e: u64) -> Result<Self, SignatureError> {
        Self::from_primes_as(p, q, e, |components| components)
    }

    /// [`Self::from_primes`] with its result handed to `finish`, as
    /// [`Self::from_crt_components_as`] hands its own.
    pub(in crate::rsa) fn from_primes_as<T, E>(
        p: &K::HalfLimbs,
        q: &K::HalfLimbs,
        e: u64,
        finish: impl FnOnce(Result<Self, SignatureError>) -> Result<T, E>,
    ) -> Result<T, E> {
        let _wipe =
            WipeStackBelowScaledOnDrop::<K::Limbs, KEY_STACK_PER_LIMB, KEY_STACK_FIXED>::new();
        Self::from_primes_in_own_frame(p, q, e, finish)
    }

    /// The work of [`Self::from_primes_as`]. Never inlined: see
    /// [`Self::from_crt_components_in_own_frame`].
    #[inline(never)]
    fn from_primes_in_own_frame<T, E>(
        p: &K::HalfLimbs,
        q: &K::HalfLimbs,
        e: u64,
        finish: impl FnOnce(Result<Self, SignatureError>) -> Result<T, E>,
    ) -> Result<T, E> {
        finish(service_gate::admit_signature().and_then(|()| Self::from_primes_validated(p, q, e)))
    }

    /// The derivation and checks of [`Self::from_primes`], for a caller that runs under a wipe
    /// of its own.
    fn from_primes_validated(
        p: &K::HalfLimbs,
        q: &K::HalfLimbs,
        e: u64,
    ) -> Result<Self, SignatureError> {
        check_public_exponent(e)?;
        if p.as_ref()[0] & 1 == 0 {
            return Err(SignatureError::DecodingError("p must be odd"));
        }
        if q.as_ref()[0] & 1 == 0 {
            return Err(SignatureError::DecodingError("q must be odd"));
        }
        let mut d_p = Secret::<K::HalfLimbs>::new();
        let mut d_q = Secret::<K::HalfLimbs>::new();
        let mut q_inv = Secret::<K::HalfLimbs>::new();
        K::crt_from_primes(
            p,
            q,
            e,
            &mut d_p,
            &mut d_q,
            &mut q_inv,
            crate::rsa::size::sealed::EngineToken::new(),
        )?;
        Self::validated(p, q, &d_p, &d_q, &q_inv, e)
    }

    /// [`Self::from_crt_components`] from big-endian integers of any length, as PKCS#1
    /// `RSAPrivateKey` and JWK carry them: leading zero bytes are accepted and need not be
    /// present.
    ///
    /// # Errors
    /// [`SignatureError::DecodingError`] if a component is wider than `K::K_LEN / 2` bytes or
    /// `e` than 8, and in the cases [`Self::from_crt_components`] rejects.
    pub fn from_be_crt(
        p: &[u8],
        q: &[u8],
        d_p: &[u8],
        d_q: &[u8],
        q_inv: &[u8],
        e: &[u8],
    ) -> Result<Self, SignatureError> {
        Self::from_be_crt_as(p, q, d_p, d_q, q_inv, e, |components| components)
    }

    /// [`Self::from_be_crt`] with its result handed to `finish`, as
    /// [`Self::from_crt_components_as`] hands its own.
    pub(in crate::rsa) fn from_be_crt_as<T, E>(
        p: &[u8],
        q: &[u8],
        d_p: &[u8],
        d_q: &[u8],
        q_inv: &[u8],
        e: &[u8],
        finish: impl FnOnce(Result<Self, SignatureError>) -> Result<T, E>,
    ) -> Result<T, E> {
        let _wipe =
            WipeStackBelowScaledOnDrop::<K::Limbs, KEY_STACK_PER_LIMB, KEY_STACK_FIXED>::new();
        Self::from_be_crt_in_own_frame(p, q, d_p, d_q, q_inv, e, finish)
    }

    /// The work of [`Self::from_be_crt_as`]. Never inlined: see
    /// [`Self::from_crt_components_in_own_frame`].
    #[inline(never)]
    fn from_be_crt_in_own_frame<T, E>(
        p: &[u8],
        q: &[u8],
        d_p: &[u8],
        d_q: &[u8],
        q_inv: &[u8],
        e: &[u8],
        finish: impl FnOnce(Result<Self, SignatureError>) -> Result<T, E>,
    ) -> Result<T, E> {
        finish(
            service_gate::admit_signature()
                .and_then(|()| Self::from_be_crt_validated(p, q, d_p, d_q, q_inv, e)),
        )
    }

    fn from_be_crt_validated(
        p: &[u8],
        q: &[u8],
        d_p: &[u8],
        d_q: &[u8],
        q_inv: &[u8],
        e: &[u8],
    ) -> Result<Self, SignatureError> {
        let e = exponent_from_be(e)?;
        let mut components: [Secret<K::HalfLimbs>; 5] = core::array::from_fn(|_| Secret::new());
        for (bytes, component) in [p, q, d_p, d_q, q_inv].into_iter().zip(components.iter_mut()) {
            half_limbs_from_be::<K>(bytes, component)?;
        }
        let [p, q, d_p, d_q, q_inv] = &components;
        Self::validated(p, q, d_p, d_q, q_inv, e)
    }

    /// [`Self::from_primes`] from big-endian integers of any length.
    ///
    /// # Errors
    /// [`SignatureError::DecodingError`] if `p` or `q` is wider than `K::K_LEN / 2` bytes or `e`
    /// than 8, and in the cases [`Self::from_primes`] rejects.
    ///
    /// # 🚨 Security Considerations 🚨
    ///
    /// As [`Self::from_primes`].
    pub fn from_be_primes(p: &[u8], q: &[u8], e: &[u8]) -> Result<Self, SignatureError> {
        Self::from_be_primes_as(p, q, e, |components| components)
    }

    /// [`Self::from_be_primes`] with its result handed to `finish`, as
    /// [`Self::from_crt_components_as`] hands its own.
    pub(in crate::rsa) fn from_be_primes_as<T, E>(
        p: &[u8],
        q: &[u8],
        e: &[u8],
        finish: impl FnOnce(Result<Self, SignatureError>) -> Result<T, E>,
    ) -> Result<T, E> {
        let _wipe =
            WipeStackBelowScaledOnDrop::<K::Limbs, KEY_STACK_PER_LIMB, KEY_STACK_FIXED>::new();
        Self::from_be_primes_in_own_frame(p, q, e, finish)
    }

    /// The work of [`Self::from_be_primes_as`]. Never inlined: see
    /// [`Self::from_crt_components_in_own_frame`].
    #[inline(never)]
    fn from_be_primes_in_own_frame<T, E>(
        p: &[u8],
        q: &[u8],
        e: &[u8],
        finish: impl FnOnce(Result<Self, SignatureError>) -> Result<T, E>,
    ) -> Result<T, E> {
        finish(
            service_gate::admit_signature().and_then(|()| Self::from_be_primes_validated(p, q, e)),
        )
    }

    fn from_be_primes_validated(p: &[u8], q: &[u8], e: &[u8]) -> Result<Self, SignatureError> {
        let e = exponent_from_be(e)?;
        let mut p_limbs = Secret::<K::HalfLimbs>::new();
        let mut q_limbs = Secret::<K::HalfLimbs>::new();
        half_limbs_from_be::<K>(p, &mut p_limbs)?;
        half_limbs_from_be::<K>(q, &mut q_limbs)?;
        Self::from_primes_validated(&p_limbs, &q_limbs, e)
    }

    /// The checks and the key of [`Self::from_crt_components`], for a caller that runs under a
    /// wipe of its own.
    fn validated(
        p: &K::HalfLimbs,
        q: &K::HalfLimbs,
        d_p: &K::HalfLimbs,
        d_q: &K::HalfLimbs,
        q_inv: &K::HalfLimbs,
        e: u64,
    ) -> Result<Self, SignatureError> {
        check_public_exponent(e)?;
        if p.as_ref()[0] & 1 == 0 {
            return Err(SignatureError::DecodingError("p must be odd"));
        }
        if q.as_ref()[0] & 1 == 0 {
            return Err(SignatureError::DecodingError("q must be odd"));
        }
        if p == q {
            return Err(SignatureError::DecodingError("p and q must be distinct"));
        }
        if !K::half_is_less(d_p, p) {
            return Err(SignatureError::DecodingError("dP must be less than p"));
        }
        if !K::half_is_less(d_q, q) {
            return Err(SignatureError::DecodingError("dQ must be less than q"));
        }
        if !K::half_is_less(q_inv, p) {
            return Err(SignatureError::DecodingError("qInv must be less than p"));
        }

        // `p * q` is exact, never reduced, since it is the modulus itself, and must be full
        // length for the reason `RSAPublicComponents::new` gives.
        let n = K::modulus_from_primes(p, q);
        if !has_full_bit_length::<K>(&n) {
            return Err(MODULUS_NOT_FULL_LENGTH);
        }
        // RFC 8017 §3.2: the components and `e` are one key. All three verdicts are computed
        // before any is looked at.
        let [d_p_ok, d_q_ok, q_inv_ok] = K::crt_congruences(
            p,
            q,
            d_p,
            d_q,
            q_inv,
            e,
            crate::rsa::size::sealed::EngineToken::new(),
        );
        if !d_p_ok.to_bool() {
            return Err(SignatureError::DecodingError("dP is not the inverse of e modulo p - 1"));
        }
        if !d_q_ok.to_bool() {
            return Err(SignatureError::DecodingError("dQ is not the inverse of e modulo q - 1"));
        }
        if !q_inv_ok.to_bool() {
            return Err(SignatureError::DecodingError("qInv is not the inverse of q modulo p"));
        }

        let mut key = Self {
            p: Secret::new(),
            q: Secret::new(),
            d_p: Secret::new(),
            d_q: Secret::new(),
            q_inv: Secret::new(),
            n,
            e,
        };
        *key.p = *p;
        *key.q = *q;
        *key.d_p = *d_p;
        *key.d_q = *d_q;
        *key.q_inv = *q_inv;
        Ok(key)
    }
}

impl<K: RSASigningSize> RSAPrivateComponents<K> {
    /// Validates the key pair these components and their `n` and `e` make, by the criteria of SP
    /// 800-56B Rev. 2 §6.4.1.4.3 (`crt_pkv`) that the constructor did not check: that `p` and `q`
    /// are each at least `sqrt(2) * 2^(nBits/2 - 1)`, more than `2^(nBits/2 - 100)` apart and
    /// probably prime, and that the private exponent `d = e^-1 mod LCM(p - 1, q - 1)` is above
    /// `2^(nBits/2)`. Its criterion that `e` is at least 65,537 is applied with the `fips` feature
    /// alone: without it `e` is any the constructor takes. A key from this module's key generation
    /// passes; this is for a key from elsewhere.
    ///
    /// Primality is the Miller-Rabin test with bases from `rng`, at
    /// [`VALIDATION_MR_ROUNDS`](RSASigningSize::VALIDATION_MR_ROUNDS) rounds, so that a composite
    /// passes with probability at most `2^-ES(nBits)` however it was chosen. That is the work
    /// of about that many private-key operations: 56 at RSA-2048.
    ///
    /// # Errors
    /// [`SignatureError::DecodingError`], naming the criterion, if the key pair is not valid;
    /// [`SignatureError::RNGError`] if `rng` is weaker than the size's
    /// [`STRENGTH`](RSASize::STRENGTH) or fails to deliver; [`SignatureError::GenericError`] if
    /// it gave no usable Miller-Rabin base in 128 draws. With the `fips` feature,
    /// `SignatureError::SelfTestNotPassed` if the RSA self-test, which the first use runs, has
    /// not passed.
    ///
    /// # 🚨 Security Considerations 🚨
    ///
    /// Not constant time in the key, as key generation is not.
    pub fn validate(&self, rng: &mut dyn RNG) -> Result<(), SignatureError> {
        service_gate::admit_signing()?;
        if !self.is_filled() {
            return Err(KeyMaterialError::ActingOnZeroizedKey.into());
        }
        K::validate_key_pair(self, rng, crate::rsa::size::sealed::EngineToken::new())
    }

    /// The private exponent `d = e^-1 mod LCM(p - 1, q - 1)` of FIPS 186-5 Appendix A.1.1
    /// criterion 3(b), as `K::K_LEN` big-endian bytes into `out`, which is zeroized first and left
    /// so on an error. Returns `K::K_LEN`.
    ///
    /// The key is the CRT components, and nothing here signs with `d`; this is for an encoding
    /// that carries it beside them, such as RFC 8017 Appendix A.1.2's `RSAPrivateKey`. Of the
    /// private exponents that invert `e`, it is the one below the LCM, which is what FIPS 186-5
    /// key generation produces and SP 800-56B Rev. 2 validation expects.
    ///
    /// # Errors
    /// [`KeyMaterialError::ActingOnZeroizedKey`] for a key that was never filled.
    ///
    /// # 🚨 Security Considerations 🚨
    ///
    /// Not constant time in the key, as key generation is not: it divides by `GCD(p - 1, q - 1)`
    /// and reduces modulo `e` with ordinary integer arithmetic. The stack it used is wiped, but
    /// `out` holds a secret: give it a buffer that wipes itself, a
    /// [`Secret`](bouncycastle_utils::secret::Secret).
    pub fn private_exponent_be_out(&self, out: &mut K::Modulus) -> Result<usize, SignatureError> {
        out.as_mut().fill(0);
        service_gate::admit_signature()?;
        if !self.is_filled() {
            return Err(KeyMaterialError::ActingOnZeroizedKey.into());
        }
        let result =
            K::private_exponent_be(self, out, crate::rsa::size::sealed::EngineToken::new());
        if result.is_err() {
            out.as_mut().fill(0);
        }
        result.map(|()| K::K_LEN)
    }

    /// Checks that `d`, `K::K_LEN` big-endian bytes, is a private exponent of this key pair:
    /// RFC 8017 §3.2's "positive integer less than n satisfying e * d == 1 (mod \lambda(n))",
    /// `\lambda(n)` being `LCM(p - 1, q - 1)`. That is any of the `d` an encoding that carries
    /// one beside the CRT components may hold (RFC 8017 Appendix A.1.2's `RSAPrivateKey`), not
    /// only [`Self::private_exponent_be_out`]'s, the least: a key generator may have computed
    /// it modulo `(p - 1) * (q - 1)` instead.
    ///
    /// # Errors
    /// [`SignatureError::DecodingError`] if `d` is not one;
    /// [`KeyMaterialError::ActingOnZeroizedKey`] for a key that was never filled.
    ///
    /// # 🚨 Security Considerations 🚨
    ///
    /// Constant time in the key and in `d`, unlike [`Self::private_exponent_be_out`]: `d` is
    /// reduced modulo `p - 1` and `q - 1` bit-serially, as the constructor reduces to check `dP`
    /// and `dQ`, and the stack the check used is wiped.
    pub fn check_private_exponent_be(&self, d: &K::Modulus) -> Result<(), SignatureError> {
        service_gate::admit_signature()?;
        if !self.is_filled() {
            return Err(KeyMaterialError::ActingOnZeroizedKey.into());
        }
        // The constructor's wipe: the check runs the constructor's arithmetic, `reduce_wide`
        // and `mul_u64_mod` at the same widths.
        let _wipe =
            WipeStackBelowScaledOnDrop::<K::Limbs, KEY_STACK_PER_LIMB, KEY_STACK_FIXED>::new();
        if self.is_private_exponent_in_own_frame(d) {
            Ok(())
        } else {
            Err(SignatureError::DecodingError("d is not a private exponent of the key pair"))
        }
    }

    /// The verdict of [`Self::check_private_exponent_be`]. Never inlined, so that the copy of
    /// `d` and the residues it leaves lie below its caller's frame, where the wipe reaches them.
    #[inline(never)]
    fn is_private_exponent_in_own_frame(&self, d: &K::Modulus) -> bool {
        let mut limbs = Secret::<K::Limbs>::new();
        *limbs = K::limbs_from_be_bytes(d);
        K::private_exponent_congruences(self, &limbs, crate::rsa::size::sealed::EngineToken::new())
            .to_bool()
    }
}

impl<K: RSASize> RSAPrivateComponents<K> {
    /// The modulus `n = p * q`, as little-endian limbs.
    pub fn n(&self) -> &K::Limbs {
        &self.n
    }

    /// The public exponent `e` of the key pair.
    pub fn e(&self) -> u64 {
        self.e
    }

    /// A copy of these components as the private key of `A`.
    pub fn key<A: RSASignatureAlgorithm<Size = K>>(&self) -> RSAPrivateKey<A> {
        // The copy is made in the key, not handed to a constructor through this frame.
        RSAPrivateKey { components: self.clone(), _alg: PhantomData }
    }

    /// These components as the private key of `A`.
    pub fn into_key<A: RSASignatureAlgorithm<Size = K>>(self) -> RSAPrivateKey<A> {
        RSAPrivateKey::from_components(self)
    }

    /// The components a key generated with `keygen_out` starts from: all zero, which is not
    /// a key, and which [`Self::is_filled`] tells apart from one.
    pub(in crate::rsa) fn zeroized() -> Self {
        Self {
            p: Secret::new(),
            q: Secret::new(),
            d_p: Secret::new(),
            d_q: Secret::new(),
            q_inv: Secret::new(),
            n: K::Limbs::ZEROED,
            e: 0,
        }
    }

    /// Whether these are a key's components rather than [`Self::zeroized`]'s: every key has
    /// `e >= 3`, and `e` is public.
    pub(in crate::rsa) fn is_filled(&self) -> bool {
        self.e != 0
    }

    /// Copies `other` into `self` where it sits, for a generator that fills a key the caller
    /// holds rather than returning one.
    pub(in crate::rsa) fn fill_from(&mut self, other: &Self) {
        *self.p = *other.p;
        *self.q = *other.q;
        *self.d_p = *other.d_p;
        *self.d_q = *other.d_q;
        *self.q_inv = *other.q_inv;
        self.n = other.n;
        self.e = other.e;
    }

    pub(in crate::rsa) fn p(&self) -> &K::HalfLimbs {
        &self.p
    }

    pub(in crate::rsa) fn q(&self) -> &K::HalfLimbs {
        &self.q
    }

    pub(in crate::rsa) fn d_p(&self) -> &K::HalfLimbs {
        &self.d_p
    }

    pub(in crate::rsa) fn d_q(&self) -> &K::HalfLimbs {
        &self.d_q
    }

    pub(in crate::rsa) fn q_inv(&self) -> &K::HalfLimbs {
        &self.q_inv
    }

    /// The `Debug` of a private key over these components: `key_type` and an identifier of the
    /// public key, the modulus `n` as big-endian bytes folded to 20 bytes by XOR
    /// ([`bouncycastle_core::key_id::public_key_id`]), or `no key` for components never filled.
    /// Nothing of the private components.
    pub(in crate::rsa) fn fmt_private_key(
        &self,
        f: &mut Formatter<'_>,
        key_type: impl fmt::Display,
    ) -> fmt::Result {
        if !self.is_filled() {
            return bouncycastle_core::key_id::fmt_private_key(f, key_type, None);
        }
        let modulus = K::be_bytes_from_limbs(&self.n);
        bouncycastle_core::key_id::fmt_private_key(f, key_type, Some(modulus.as_ref()))
    }
}

impl<K: RSASigningSize> RSAPrivateComponents<K> {
    /// The `# Encoding` layout.
    ///
    /// # Panics
    /// With the `fips` feature, if the module-wide gate refuses.
    pub(in crate::rsa) fn encode_raw(&self) -> K::PrivateKeyEncoded {
        let _wipe =
            WipeStackBelowScaledOnDrop::<K::Limbs, COPY_STACK_PER_LIMB, COPY_STACK_FIXED>::new();
        self.encode_raw_in_own_frame()
    }

    /// The `# Encoding` layout into `out`.
    ///
    /// # Panics
    /// As [`Self::encode_raw`], with `out` zeroized.
    pub(in crate::rsa) fn encode_raw_out(&self, out: &mut K::PrivateKeyEncoded) {
        self.encode_raw_out_in_own_frame(out);
        wipe_stack_below_scaled::<K::Limbs, COPY_STACK_PER_LIMB, COPY_STACK_FIXED>();
    }

    /// The work of [`Self::encode_raw`]. Never inlined: see
    /// [`Self::from_crt_components_in_own_frame`].
    #[inline(never)]
    fn encode_raw_in_own_frame(&self) -> K::PrivateKeyEncoded {
        service_gate::require(service_gate::RSA);
        self.encoded()
    }

    /// The work of [`Self::encode_raw_out`]. Never inlined: see
    /// [`Self::from_crt_components_in_own_frame`].
    #[inline(never)]
    fn encode_raw_out_in_own_frame(&self, out: &mut K::PrivateKeyEncoded) {
        service_gate::require_or_clear(out.as_mut());
        *out = self.encoded();
    }

    /// The encoding, for a caller that runs under a wipe of its own.
    fn encoded(&self) -> K::PrivateKeyEncoded {
        let half = K::K_LEN / 2;
        let mut out = K::PrivateKeyEncoded::ZEROED;
        for (i, component) in
            [&self.p, &self.q, &self.d_p, &self.d_q, &self.q_inv].into_iter().enumerate()
        {
            out.as_mut()[i * half..(i + 1) * half]
                .copy_from_slice(K::half_be_bytes_from_limbs(component).as_ref());
        }
        out.as_mut()[5 * half..].copy_from_slice(&self.e.to_be_bytes());
        out
    }

    /// The `# Encoding` layout decoded and validated as [`Self::from_crt_components`]
    /// validates. Each component is staged in a `Secret` on the way to its limbs, scrubbed
    /// before returning; the caller's buffer is the one other copy of the encoding.
    ///
    /// The result is handed to `finish`, as [`Self::from_crt_components_as`] hands its own and
    /// for the same reason.
    pub(in crate::rsa) fn from_bytes_raw_as<T, E>(
        bytes: &K::PrivateKeyEncoded,
        finish: impl FnOnce(Result<Self, SignatureError>) -> Result<T, E>,
    ) -> Result<T, E> {
        let _wipe =
            WipeStackBelowScaledOnDrop::<K::Limbs, KEY_STACK_PER_LIMB, KEY_STACK_FIXED>::new();
        Self::from_bytes_raw_in_own_frame(bytes, finish)
    }

    /// The work of [`Self::from_bytes_raw_as`]. Never inlined: see
    /// [`Self::from_crt_components_in_own_frame`].
    #[inline(never)]
    fn from_bytes_raw_in_own_frame<T, E>(
        bytes: &K::PrivateKeyEncoded,
        finish: impl FnOnce(Result<Self, SignatureError>) -> Result<T, E>,
    ) -> Result<T, E> {
        finish(Self::decoded(bytes))
    }

    /// The decoding, for a caller that runs under a wipe of its own.
    fn decoded(bytes: &K::PrivateKeyEncoded) -> Result<Self, SignatureError> {
        let half = K::K_LEN / 2;
        let bytes = bytes.as_ref();
        let mut staged = Secret::<K::HalfBytes>::new();
        let mut components: [Secret<K::HalfLimbs>; 5] = core::array::from_fn(|_| Secret::new());
        for (i, component) in components.iter_mut().enumerate() {
            staged.as_mut().copy_from_slice(&bytes[i * half..(i + 1) * half]);
            **component = K::half_limbs_from_be_bytes(&staged);
        }
        let [p, q, d_p, d_q, q_inv] = &components;
        let e_bytes: [u8; 8] = bytes[5 * half..].try_into().expect("SK_LEN is 5 * K_LEN / 2 + 8");
        Self::validated(p, q, d_p, d_q, q_inv, u64::from_be_bytes(e_bytes))
    }
}

/// An RSA public key for the signature algorithm `A`: [`RSAPublicComponents`] under
/// [`VerifyingKey`](bouncycastle_core::signature_key::VerifyingKey) for `A`, so `pk.verify(..)`
/// is `A`'s verification. The same bytes decoded under another `A` are another key. Which of SP
/// 800-89's tests of a received key each constructor makes is in the components'
/// `# Key validation`.
pub struct RSAPublicKey<A: RSASignatureAlgorithm> {
    components: RSAPublicComponents<A::Size>,
    _alg: PhantomData<A>,
}

impl<A: RSASignatureAlgorithm> RSAPublicKey<A> {
    /// A key from its modulus and exponent, validated as [`RSAPublicComponents::new`] validates.
    ///
    /// # Errors
    /// As [`RSAPublicComponents::new`].
    pub fn new(n: &<A::Size as RSASize>::Limbs, e: u64) -> Result<Self, SignatureError> {
        Ok(Self::from_components(RSAPublicComponents::new(n, e)?))
    }

    /// As [`RSAPublicComponents::from_be`].
    ///
    /// # Errors
    /// As [`RSAPublicComponents::from_be`].
    pub fn from_be(n: &[u8], e: &[u8]) -> Result<Self, SignatureError> {
        Ok(Self::from_components(RSAPublicComponents::from_be(n, e)?))
    }

    /// The validation of a key that exists, one decoded by `PublicKey::from_bytes` or by another
    /// layer: as [`RSAPublicComponents::validate`], whose Security Considerations apply.
    ///
    /// # Errors
    /// As [`RSAPublicComponents::validate`].
    pub fn validate(&self, rng: &mut dyn RNG) -> Result<(), SignatureError> {
        self.components.validate(rng)
    }

    /// A key over components, which their constructor checked.
    pub fn from_components(components: RSAPublicComponents<A::Size>) -> Self {
        Self { components, _alg: PhantomData }
    }

    /// The components.
    pub fn components(&self) -> &RSAPublicComponents<A::Size> {
        &self.components
    }

    /// The modulus `n`, as little-endian limbs.
    pub fn n(&self) -> &<A::Size as RSASize>::Limbs {
        self.components.n()
    }

    /// The public exponent `e`.
    pub fn e(&self) -> u64 {
        self.components.e()
    }
}

// Written out rather than derived: a derive would bound `A`, which is a marker.
impl<A: RSASignatureAlgorithm> Clone for RSAPublicKey<A> {
    fn clone(&self) -> Self {
        Self { components: self.components.clone(), _alg: PhantomData }
    }
}

impl<A: RSASignatureAlgorithm> Debug for RSAPublicKey<A> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("RSAPublicKey")
            .field("algorithm", &A::ALG_NAME)
            .field("components", &self.components)
            .finish()
    }
}

impl<A: RSASignatureAlgorithm> PartialEq for RSAPublicKey<A> {
    fn eq(&self, other: &Self) -> bool {
        self.components == other.components
    }
}

impl<A: RSASignatureAlgorithm> Eq for RSAPublicKey<A> {}

impl<A, const PK_LEN: usize> PublicKey<PK_LEN> for RSAPublicKey<A>
where
    A: RSASignatureAlgorithm,
    A::Size: RSASize<PublicKeyEncoded = [u8; PK_LEN]>,
{
    fn encode(&self) -> [u8; PK_LEN] {
        self.components.encode_raw()
    }

    fn encode_out(&self, out: &mut [u8; PK_LEN]) -> usize {
        *out = self.components.encode_raw();
        PK_LEN
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self, KeyDecodingError> {
        let bytes: &[u8; PK_LEN] = bytes.try_into().map_err(|_| {
            KeyDecodingError("an RSA public key is the modulus length plus eight bytes")
        })?;
        Ok(Self::from_components(
            RSAPublicComponents::from_bytes_raw(bytes).map_err(decoding_error)?,
        ))
    }
}

/// `RSAPublicKey<RSASSA-PSS-SHA256, RSA-2048> { n: <hex>, e: <hex> }`, `n` as one big-endian hex
/// string (the limbs are stored least-significant first, so they are printed in reverse).
/// Required by `PublicKey`'s `Display` supertrait; public data only, so nothing is
/// redacted.
impl<A: RSASignatureAlgorithm> Display for RSAPublicKey<A> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "RSAPublicKey<{}, {}> {{ n: ", A::ALG_NAME, A::Size::NAME)?;
        for limb in self.components.n().as_ref().iter().rev() {
            write!(f, "{limb:016x}")?;
        }
        write!(f, ", e: {:x} }}", self.components.e())
    }
}

/// An RSA private key for the signature algorithm `A`: [`RSAPrivateComponents`] under
/// [`SigningKey`](bouncycastle_core::signature_key::SigningKey) or
/// [`DeterministicSigningKey`](bouncycastle_core::signature_key::DeterministicSigningKey) for
/// `A`, whichever `A`'s scheme is, so `sk.sign(..)` or `sk.sign_deterministic(..)` is `A`'s
/// signing and no other scheme's. Exists only at a [`RSASigningSize`].
pub struct RSAPrivateKey<A: RSASignatureAlgorithm> {
    components: RSAPrivateComponents<A::Size>,
    _alg: PhantomData<A>,
}

impl<A: RSASignatureAlgorithm> RSAPrivateKey<A>
where
    A::Size: RSASigningSize,
{
    /// A key from its CRT components and public exponent, validated as
    /// [`RSAPrivateComponents::from_crt_components`] validates.
    ///
    /// # Errors
    /// As [`RSAPrivateComponents::from_crt_components`].
    pub fn from_crt_components(
        p: &<A::Size as RSASize>::HalfLimbs,
        q: &<A::Size as RSASize>::HalfLimbs,
        d_p: &<A::Size as RSASize>::HalfLimbs,
        d_q: &<A::Size as RSASize>::HalfLimbs,
        q_inv: &<A::Size as RSASize>::HalfLimbs,
        e: u64,
    ) -> Result<Self, SignatureError> {
        RSAPrivateComponents::from_crt_components_as(p, q, d_p, d_q, q_inv, e, |components| {
            components.map(Self::from_components)
        })
    }

    /// As [`RSAPrivateComponents::from_be_crt`].
    ///
    /// # Errors
    /// As [`RSAPrivateComponents::from_be_crt`].
    pub fn from_be_crt(
        p: &[u8],
        q: &[u8],
        d_p: &[u8],
        d_q: &[u8],
        q_inv: &[u8],
        e: &[u8],
    ) -> Result<Self, SignatureError> {
        RSAPrivateComponents::from_be_crt_as(p, q, d_p, d_q, q_inv, e, |components| {
            components.map(Self::from_components)
        })
    }

    /// As [`RSAPrivateComponents::from_primes`], whose Security Considerations apply.
    ///
    /// # Errors
    /// As [`RSAPrivateComponents::from_primes`].
    pub fn from_primes(
        p: &<A::Size as RSASize>::HalfLimbs,
        q: &<A::Size as RSASize>::HalfLimbs,
        e: u64,
    ) -> Result<Self, SignatureError> {
        RSAPrivateComponents::from_primes_as(p, q, e, |components| {
            components.map(Self::from_components)
        })
    }

    /// As [`RSAPrivateComponents::from_be_primes`], whose Security Considerations apply.
    ///
    /// # Errors
    /// As [`RSAPrivateComponents::from_be_primes`].
    pub fn from_be_primes(p: &[u8], q: &[u8], e: &[u8]) -> Result<Self, SignatureError> {
        RSAPrivateComponents::from_be_primes_as(p, q, e, |components| {
            components.map(Self::from_components)
        })
    }
}

impl<A: RSASignatureAlgorithm> RSAPrivateKey<A> {
    /// The key [`generate_out`](KeyPairGenerator::generate_out)
    /// writes into: not a key until it has, so it signs nothing and has no public key
    /// ([`KeyMaterialError::ActingOnZeroizedKey`]), and it encodes as zeros.
    pub fn zeroized() -> Self {
        Self { components: RSAPrivateComponents::zeroized(), _alg: PhantomData }
    }

    /// The public key of the key pair, `(n, e)` under the same algorithm.
    ///
    /// # Errors
    /// [`KeyMaterialError::ActingOnZeroizedKey`] for a key that was never filled, and
    /// [`SignatureError::DecodingError`] for one whose modulus a prime below 1024 divides, which
    /// no public key is made of and no generated key has.
    pub fn pub_key(&self) -> Result<RSAPublicKey<A>, SignatureError> {
        if !self.components.is_filled() {
            return Err(KeyMaterialError::ActingOnZeroizedKey.into());
        }
        RSAPublicKey::new(&self.components.n, self.components.e)
    }

    /// [`KeyMaterialError::ActingOnZeroizedKey`] for a key that was never filled.
    pub(in crate::rsa) fn check_filled(&self) -> Result<(), SignatureError> {
        if self.components.is_filled() {
            Ok(())
        } else {
            Err(KeyMaterialError::ActingOnZeroizedKey.into())
        }
    }

    /// The components, to fill in place.
    pub(in crate::rsa) fn components_mut(&mut self) -> &mut RSAPrivateComponents<A::Size> {
        &mut self.components
    }

    /// A key over validated components.
    pub fn from_components(components: RSAPrivateComponents<A::Size>) -> Self {
        Self { components, _alg: PhantomData }
    }

    /// The components.
    pub fn components(&self) -> &RSAPrivateComponents<A::Size> {
        &self.components
    }

    /// The modulus `n = p * q`, as little-endian limbs.
    pub fn n(&self) -> &<A::Size as RSASize>::Limbs {
        self.components.n()
    }

    /// The public exponent `e` of the key pair.
    pub fn e(&self) -> u64 {
        self.components.e()
    }
}

impl<A: RSASignatureAlgorithm> KeyPairGenerator for RSAPrivateKey<A>
where
    A::Size: RSASigningSize,
{
    type PublicKey = RSAPublicKey<A>;
    type Error = SignatureError;

    // The by-value form finishes inside key generation's wiped frame; the provided one would
    // stage the new key in frames of its own.
    fn generate(rng: &mut dyn RNG) -> Result<(RSAPublicKey<A>, Self), SignatureError> {
        crate::rsa::keygen::keygen_as::<A::Size, _, _>(rng, |pair| {
            let (pk, sk) = pair?;
            Ok((RSAPublicKey::from_components(pk), RSAPrivateKey::from_components(sk)))
        })
    }

    fn zeroized() -> Self {
        Self::zeroized()
    }

    fn generate_out(rng: &mut dyn RNG, sk: &mut Self) -> Result<(), SignatureError> {
        <A::Size as crate::rsa::size::SignatureKeyPair>::generate_signature_key_out(rng, sk)
    }

    fn pub_key(&self) -> Result<RSAPublicKey<A>, SignatureError> {
        self.pub_key()
    }
}

impl<A: RSASignatureAlgorithm> Clone for RSAPrivateKey<A> {
    fn clone(&self) -> Self {
        Self { components: self.components.clone(), _alg: PhantomData }
    }
}

/// The key's type and the identifier of its public key; nothing of the private key.
impl<A: RSASignatureAlgorithm> Debug for RSAPrivateKey<A> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        self.components.fmt_private_key(f, format_args!("RSAPrivateKey<{}>", A::ALG_NAME))
    }
}

impl<A: RSASignatureAlgorithm> PartialEq for RSAPrivateKey<A> {
    fn eq(&self, other: &Self) -> bool {
        self.components == other.components
    }
}

impl<A: RSASignatureAlgorithm> Eq for RSAPrivateKey<A> {}

impl<A, const SK_LEN: usize> PrivateKey<SK_LEN> for RSAPrivateKey<A>
where
    A: RSASignatureAlgorithm,
    A::Size: RSASigningSize + RSASize<PrivateKeyEncoded = [u8; SK_LEN]>,
{
    fn encode(&self) -> [u8; SK_LEN] {
        self.components.encode_raw()
    }

    fn encode_out(&self, out: &mut [u8; SK_LEN]) -> usize {
        self.components.encode_raw_out(out);
        SK_LEN
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self, KeyDecodingError> {
        service_gate::admit_decoding()?;
        let bytes: &[u8; SK_LEN] = bytes.try_into().map_err(|_| {
            KeyDecodingError(
                "an RSA private key is five components of half the modulus length and eight bytes",
            )
        })?;
        RSAPrivateComponents::from_bytes_raw_as(bytes, |components| {
            components.map(Self::from_components).map_err(decoding_error)
        })
    }
}

/// The security strength SP 800-57 Part 1 Rev. 5 Table 2 assigns an RSA modulus of `limbs`
/// 64-bit limbs: 112 bits at 2048, 128 at 3072 and 4096, 192 at 7680 and above, and none below
/// 2048 (the legacy sizes this module verifies with but will not sign with).
pub const fn modulus_strength(limbs: usize) -> SecurityStrength {
    let bits = limbs * 64;
    if bits >= 7680 {
        SecurityStrength::_192bit
    } else if bits >= 3072 {
        SecurityStrength::_128bit
    } else if bits >= 2048 {
        SecurityStrength::_112bit
    } else {
        SecurityStrength::None
    }
}

/// A key layer failure as the error a key's `from_bytes` returns, keeping the message of a
/// decoding failure, which is the only kind the raw decoders produce.
pub(in crate::rsa) fn decoding_error(e: SignatureError) -> KeyDecodingError {
    match e {
        SignatureError::DecodingError(msg) => KeyDecodingError(msg),
        _ => KeyDecodingError("invalid RSA key encoding"),
    }
}

// A private-key operation checks its result (`rsa_core::crt_exp_checked`). The constructor
// above refuses a key whose `dP`, `dQ`, `qInv` or `e` is not its own, so a test of the check on
// one damaged component needs a key built past the constructor: the QUALITY_AND_STYLE.md
// exception for behaviour that cannot be reached through the public API. (A key with a
// composite prime does pass the constructor: `tests/rsa_keys_tests.rs` runs the check on one.)
#[cfg(test)]
mod tests {
    use super::*;

    impl<K: RSASigningSize> RSAPrivateComponents<K> {
        /// The components as a key, with `n = p * q` and nothing checked.
        pub(in crate::rsa) fn unvalidated(
            p: &K::HalfLimbs,
            q: &K::HalfLimbs,
            d_p: &K::HalfLimbs,
            d_q: &K::HalfLimbs,
            q_inv: &K::HalfLimbs,
            e: u64,
        ) -> Self {
            let mut key = Self {
                p: Secret::new(),
                q: Secret::new(),
                d_p: Secret::new(),
                d_q: Secret::new(),
                q_inv: Secret::new(),
                n: K::modulus_from_primes(p, q),
                e,
            };
            *key.p = *p;
            *key.q = *q;
            *key.d_p = *d_p;
            *key.d_q = *d_q;
            *key.q_inv = *q_inv;
            key
        }
    }
}
