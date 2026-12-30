//! RSASVE (SP 800-56B Rev. 2 §7.2.1): the algorithm marker, the key-establishment key types and
//! their workers. The scheme is described on [`RSASVE`], the keys' rules on [`RSAKEMPublicKey`].

use crate::rsa::keygen::{fill_bytes, keygen_as, keygen_validated_as};
use crate::rsa::keys::{RSAPrivateComponents, RSAPublicComponents, decoding_error};
use crate::rsa::service_gate;
use crate::rsa::size::{RSASigningSize, RSASize};
use bouncycastle_core::errors::{
    KEMError, KeyDecodingError, KeyMaterialError, RNGError, SignatureError,
};
use bouncycastle_core::hazmat::do_hazardous_operations;
use bouncycastle_core::kdf_params::RawSharedSecret;
use bouncycastle_core::kem_key::{DecapsulatingKey, EncapsulatingKey, KEMAlgorithm};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{
    Algorithm, KEMDecapsulator, KEMEncapsulator, PrivateKey, PublicKey, RNG,
};
use bouncycastle_utils::const_str::ConstStr;
use bouncycastle_utils::secret::{Secret, ZeroizablePrimitive};
use bouncycastle_utils::stack_wipe::wipe_stack_below_scaled;
use core::fmt;
use core::fmt::{Display, Formatter};
use core::marker::PhantomData;

/// The smallest public exponent SP 800-56B Rev. 2 §6.2.1 item 2 allows a key-establishment key.
pub const MIN_PUBLIC_EXPONENT: u64 = 65537;

/// What a public key's constructors return for a modulus that a prime below
/// [`SMALL_PRIME_LIMIT`](crate::rsa::keygen::SMALL_PRIME_LIMIT) divides.
const SMALL_FACTOR: KEMError = KEMError::DecodingError("the modulus has a small factor");

/// What both key types return for an `e` below [`MIN_PUBLIC_EXPONENT`].
const EXPONENT_TOO_SMALL: KEMError =
    KEMError::DecodingError("RSA key-establishment public exponent must be at least 65537");

/// How many draws RSASVE.GENERATE (§7.2.1.2 step 2) makes before giving up on an RNG whose
/// output never lands in `(1, n - 1)`: with the modulus's top bit set each draw succeeds with
/// probability above one half, so a genuine RNG fails this `2^-128` of the time.
pub const MAX_GENERATE_ATTEMPTS: usize = 128;

fn kem_error(e: SignatureError) -> KEMError {
    match e {
        SignatureError::DecodingError(msg) => KEMError::DecodingError(msg),
        SignatureError::RNGError(e) => KEMError::RNGError(e),
        SignatureError::GenericError(s) => KEMError::GenericError(s),
        SignatureError::ConsistencyCheckFailed => {
            KEMError::ConsistencyCheckFailed("the generated key pair failed its consistency test")
        }
        #[cfg(feature = "fips")]
        SignatureError::SelfTestNotPassed(status) => KEMError::SelfTestNotPassed(status),
        _ => KEMError::GenericError("unexpected error from the RSA key layer"),
    }
}

/// A KEM key constructor's failure as the error a key's `from_bytes` returns, keeping the
/// message of a decoding failure, which is the only kind `from_rsa_key` produces.
fn kem_decoding_error(e: KEMError) -> KeyDecodingError {
    match e {
        KEMError::DecodingError(msg) => KeyDecodingError(msg),
        _ => KeyDecodingError("invalid RSA key encoding"),
    }
}

/// Whether `1 < x < n - 1` (§7.2.1.2 step 2's range, §7.1.2.3 step 1's check).
pub(in crate::rsa) fn in_open_range<K: RSASize>(x: &K::Limbs, n: &K::Limbs) -> bool {
    // `n` is odd (every key type here checks it), so `n - 1` is `n` with its low bit cleared and
    // needs no borrow propagation.
    let mut n_minus_1 = *n;
    n_minus_1.as_mut()[0] &= !1;
    let mut one = K::Limbs::ZEROED;
    one.as_mut()[0] = 1;
    K::is_less(x, &n_minus_1) && K::is_less(&one, x)
}

/// An RSA key-establishment public key at the size `K`: [`RSAPublicComponents`] under the KEM roles
/// and the `# Key validation` checks, encoded as it is.
///
/// The roles exist at a signing size, RSA-2048 and up, as the private key's do. RSA-1024 and
/// RSA-1536 verify signatures and nothing else, so nothing encapsulates toward them:
///
/// ```compile_fail,E0277
/// use bouncycastle_core::kdf_params::RawSharedSecret;
/// use bouncycastle_core::kem_key::EncapsulatingKey;
/// use bouncycastle_modexp::rsa::RSA1024;
/// use bouncycastle_modexp::rsa::RSAKEMPublicKey;
///
/// fn encapsulates<PK: EncapsulatingKey<RawSharedSecret, N, N>, const N: usize>() {}
/// encapsulates::<RSAKEMPublicKey<RSA1024>, 128>();
/// ```
///
/// ```
/// use bouncycastle_core::kdf_params::RawSharedSecret;
/// use bouncycastle_core::kem_key::EncapsulatingKey;
/// use bouncycastle_modexp::rsa::RSA2048;
/// use bouncycastle_modexp::rsa::RSAKEMPublicKey;
///
/// fn encapsulates<PK: EncapsulatingKey<RawSharedSecret, N, N>, const N: usize>() {}
/// encapsulates::<RSAKEMPublicKey<RSA2048>, 256>();
/// ```
///
/// # Key separation
///
/// The KEM key types wrap the signature schemes' [`RSAPublicComponents`]/[`RSAPrivateComponents`] rather than
/// reusing them, so the type system keeps key-establishment and signing keys apart. There is no
/// signing-role impl for an [`RSAKEMPrivateKey`] and no decapsulating role for an
/// [`RSAPrivateComponents`]. SP 800-56B Rev. 2 §6.1 item 5 is the requirement: "One key pair shall not
/// be used for different cryptographic purposes (for example, a digital-signature key pair shall
/// not be used for key establishment or vice versa)". BC FIPS Java checks the same thing at runtime with
/// `canBeUsed(ENCRYPT_OR_DECRYPT)`. Nothing stops a caller from building both kinds of key from
/// the same CRT components, and nothing can.
///
/// # Key validation
///
/// On top of what [`RSAPublicComponents::new`]/[`RSAPrivateComponents::from_crt_components`] already check,
/// the KEM keys enforce `65,537 <= e` (§6.2.1 item 2, "65,537 ≤ e < 2^256"; the upper bound
/// holds by construction, because `e` is a `u64`), the private key on the `e` it carries.
///
/// Among the components' own checks, one matters here in particular: `n` is exactly the size's
/// `nLen` bits long, i.e. its top bit is set. §6.2.1 item 1 gives the key an `nBits`, and
/// §6.4.2.2's partial public-key validation requires "that the bit length of the modulus shall
/// be a length that is approved in this Recommendation". A 2048-bit key type holding a shorter
/// modulus would also break RSASVE.GENERATE's `nLen`, which is fixed at `K::K_LEN` bytes here.
/// And with the top bit set, each draw of step 2's rejection loop succeeds with probability
/// above one half.
///
/// With `n` and `e` odd, those are tests 1 to 3 of the five plausibility tests of SP 800-89
/// §5.3.3, which §6.4.2.2 requires. Every constructor of a public key makes test 5 as well, "The
/// modulus has no factors smaller than 752. Testing for additional factors is allowed": a modulus
/// that a prime below 1024 divides makes no key, whether it came from elsewhere or from a private
/// key. Test 4, that `n` is composite and not a power of a prime, takes an RNG and the time of a
/// private-key operation or more. **A public key that was received is made with
/// [`new_validated`](Self::new_validated) or [`from_be_validated`](Self::from_be_validated)**,
/// which run all five, so that a key that fails one never exists. [`new`](Self::new),
/// [`from_be`](Self::from_be) and `PublicKey::from_bytes` take no RNG and leave test 4 out, and
/// no encapsulation makes it: a key from one of those has [`validate`](Self::validate) called on
/// it before its first use, unless a third party the sender trusts has validated it (§6.4.2.1).
/// Nothing here amounts to full public-key validation, which §6.4.2.2 notes "is not specified in
/// this Recommendation".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RSAKEMPublicKey<K: RSASize>(pub(in crate::rsa) RSAPublicComponents<K>);

impl<K: RSASize> RSAKEMPublicKey<K> {
    /// Builds a public key from its modulus and exponent. Returns
    /// `Err(`[`KEMError::DecodingError`]`)` in the cases [`RSAPublicComponents::new`] rejects, and also
    /// if `e < 65,537` or a prime below 1024 divides `n` (see [`RSAKEMPublicKey`]'s
    /// `# Key validation`).
    ///
    /// ```
    /// use bouncycastle_core::errors::KEMError;
    /// use bouncycastle_modexp::rsa::rsa_2048::RSA2048KEMPublicKey;
    ///
    /// // Of full length and odd, and divisible by 3.
    /// assert_eq!(
    ///     RSA2048KEMPublicKey::new(&[u64::MAX; 32], 65537),
    ///     Err(KEMError::DecodingError("the modulus has a small factor"))
    /// );
    /// ```
    pub fn new(n: &K::Limbs, e: u64) -> Result<Self, KEMError> {
        Self::from_rsa_key(RSAPublicComponents::new(n, e).map_err(kem_error)?)
    }

    /// [`Self::new`] from big-endian integers of any length, as
    /// [`RSAPublicComponents::from_be`]. Returns `Err(`[`KEMError::DecodingError`]`)` in the
    /// cases that rejects, and also if `e < 65,537` or a prime below 1024 divides `n`.
    pub fn from_be(n: &[u8], e: &[u8]) -> Result<Self, KEMError> {
        Self::from_rsa_key(RSAPublicComponents::from_be(n, e).map_err(kem_error)?)
    }

    /// The one place a public key is made from numbers that came from elsewhere, a private
    /// key's among them: the exponent's bound, and SP 800-89 §5.3.3's test 5.
    pub(in crate::rsa) fn from_rsa_key(pk: RSAPublicComponents<K>) -> Result<Self, KEMError> {
        if pk.e() < MIN_PUBLIC_EXPONENT {
            return Err(EXPONENT_TOO_SMALL);
        }
        if K::has_small_factor(pk.n(), crate::rsa::size::sealed::EngineToken::new()) {
            return Err(SMALL_FACTOR);
        }
        Ok(Self(pk))
    }

    /// The modulus `n`, as little-endian limbs.
    pub fn n(&self) -> &K::Limbs {
        self.0.n()
    }

    /// The public exponent `e`.
    pub fn e(&self) -> u64 {
        self.0.e()
    }
}

impl<K: RSASigningSize> RSAKEMPublicKey<K> {
    /// [`Self::new`] for a public key from elsewhere, and then [`validate`](Self::validate) with
    /// bases from `rng`: a key that fails a test is not returned.
    ///
    /// # Errors
    /// Those of [`Self::new`], and then those of [`validate`](Self::validate), whose Security
    /// Considerations apply.
    pub fn new_validated(n: &K::Limbs, e: u64, rng: &mut dyn RNG) -> Result<Self, KEMError> {
        Self::new(n, e)?.validated(rng)
    }

    /// [`Self::from_be`] for a public key from elsewhere, and then [`validate`](Self::validate)
    /// with bases from `rng`: a key that fails a test is not returned.
    ///
    /// # Errors
    /// Those of [`Self::from_be`], and then those of [`validate`](Self::validate), whose Security
    /// Considerations apply.
    pub fn from_be_validated(n: &[u8], e: &[u8], rng: &mut dyn RNG) -> Result<Self, KEMError> {
        Self::from_be(n, e)?.validated(rng)
    }

    /// The key, if it passes [`validate`](Self::validate).
    fn validated(self, rng: &mut dyn RNG) -> Result<Self, KEMError> {
        self.validate(rng)?;
        Ok(self)
    }

    /// The partial validation of a public key from elsewhere, SP 800-56B Rev. 2 §6.4.2.2: the
    /// plausibility tests of SP 800-89 §5.3.3 on the modulus, the others being true of every key
    /// of this type. It has no prime factor below 1024 (the specification asks for 752), which
    /// the constructors test and this tests again, and it is composite but not a power of a
    /// prime, by the enhanced Miller-Rabin test of FIPS 186-5 Appendix B.3.2 with bases from
    /// `rng`, which [`Self::new`] and [`Self::from_be`] do not run.
    ///
    /// It is for a key that exists: one decoded by `PublicKey::from_bytes` or handed over by
    /// another layer, once, before its first use. [`Self::new_validated`] and
    /// [`Self::from_be_validated`] run it where the key is made. A sound modulus nearly always
    /// passes in the first round, which costs one exponentiation at the modulus's full width; a
    /// prime one takes all 25.
    ///
    /// # Errors
    /// [`KEMError::DecodingError`], naming the test, if the key is not valid;
    /// [`KEMError::RNGError`] if `rng` is weaker than the size's
    /// [`STRENGTH`](RSASize::STRENGTH) or fails to deliver; [`KEMError::GenericError`] if it gave
    /// no usable Miller-Rabin base in 128 draws. With the `fips` feature,
    /// `KEMError::SelfTestNotPassed` if the RSA self-test, which the first use runs, has not
    /// passed.
    ///
    /// # 🚨 Security Considerations 🚨
    ///
    /// Whoever sends a prime for a modulus makes this run all 25 rounds, each an exponentiation at
    /// the modulus's full width: about 25 times what a sound key costs. Measured on one x86-64
    /// desktop in an optimized build, that was a quarter of a second at RSA-2048 and 27 seconds
    /// at RSA-8192, against 13 milliseconds and one second for a sound key.
    ///
    /// The tests find errors, not malice. SP 800-89 §5.3.3: "It is possible for an adversary to
    /// maliciously construct an invalid candidate RSA public key that passes all the above
    /// specified plausibility tests." Nor do they show that the key's owner has the private key
    /// (SP 800-56B Rev. 2 §6.4.2.3).
    pub fn validate(&self, rng: &mut dyn RNG) -> Result<(), KEMError> {
        service_gate::admit_kem()?;
        K::validate_public_modulus(self.n(), rng, crate::rsa::size::sealed::EngineToken::new())
            .map_err(kem_error)
    }
}

/// `RSAKEMPublicKey<RSA-2048> { n: <hex>, e: <hex> }`, `n` as one big-endian hex string; public
/// data only.
impl<K: RSASize> Display for RSAKEMPublicKey<K> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "RSAKEMPublicKey<{}> {{ n: ", K::NAME)?;
        for limb in self.0.n().as_ref().iter().rev() {
            write!(f, "{limb:016x}")?;
        }
        write!(f, ", e: {:x} }}", self.0.e())
    }
}

/// An RSA key-establishment private key at the size `K`: [`RSAPrivateComponents`] under the KEM roles
/// and the `# Key validation` checks, encoded as it is.
#[derive(Clone, PartialEq, Eq)]
pub struct RSAKEMPrivateKey<K: RSASize>(pub(in crate::rsa) RSAPrivateComponents<K>);

/// The key's type and the identifier of its public key; nothing of the private key.
impl<K: RSASize> fmt::Debug for RSAKEMPrivateKey<K> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        self.0.fmt_private_key(f, format_args!("RSAKEMPrivateKey<{}>", K::NAME))
    }
}

impl<K: RSASigningSize> RSAKEMPrivateKey<K> {
    /// Builds a private key from its CRT components and the public exponent of its key pair.
    /// Returns `Err(`[`KEMError::DecodingError`]`)` in the cases
    /// [`RSAPrivateComponents::from_crt_components`] rejects, and also if `e < 65,537` (see the
    /// [`RSAKEMPublicKey`]'s `# Key validation`).
    pub fn from_crt_components(
        p: &K::HalfLimbs,
        q: &K::HalfLimbs,
        d_p: &K::HalfLimbs,
        d_q: &K::HalfLimbs,
        q_inv: &K::HalfLimbs,
        e: u64,
    ) -> Result<Self, KEMError> {
        RSAPrivateComponents::from_crt_components_as(p, q, d_p, d_q, q_inv, e, |components| {
            Self::from_rsa_key(components.map_err(kem_error)?)
        })
    }

    /// [`Self::from_crt_components`] from big-endian integers of any length, as
    /// [`RSAPrivateComponents::from_be_crt`]. Returns `Err(`[`KEMError::DecodingError`]`)` in
    /// the cases that rejects, and also if `e < 65,537`.
    pub fn from_be_crt(
        p: &[u8],
        q: &[u8],
        d_p: &[u8],
        d_q: &[u8],
        q_inv: &[u8],
        e: &[u8],
    ) -> Result<Self, KEMError> {
        RSAPrivateComponents::from_be_crt_as(p, q, d_p, d_q, q_inv, e, |components| {
            Self::from_rsa_key(components.map_err(kem_error)?)
        })
    }

    /// A private key from its primes and public exponent, as
    /// [`RSAPrivateComponents::from_primes`], whose Security Considerations apply. Returns
    /// `Err(`[`KEMError::DecodingError`]`)` in the cases that rejects, and also if `e < 65,537`.
    pub fn from_primes(p: &K::HalfLimbs, q: &K::HalfLimbs, e: u64) -> Result<Self, KEMError> {
        RSAPrivateComponents::from_primes_as(p, q, e, |components| {
            Self::from_rsa_key(components.map_err(kem_error)?)
        })
    }

    /// [`Self::from_primes`] from big-endian integers of any length, as
    /// [`RSAPrivateComponents::from_be_primes`], whose Security Considerations apply. Returns
    /// `Err(`[`KEMError::DecodingError`]`)` in the cases that rejects, and also if `e < 65,537`.
    pub fn from_be_primes(p: &[u8], q: &[u8], e: &[u8]) -> Result<Self, KEMError> {
        RSAPrivateComponents::from_be_primes_as(p, q, e, |components| {
            Self::from_rsa_key(components.map_err(kem_error)?)
        })
    }

    /// The key [`generate_out`](bouncycastle_core::traits::KeyPairGenerator::generate_out)
    /// writes into: not a key until it has, so it decapsulates and decrypts nothing and has no
    /// public key ([`KeyMaterialError::ActingOnZeroizedKey`]), and it encodes as zeros.
    pub fn zeroized() -> Self {
        Self(RSAPrivateComponents::zeroized())
    }

    /// The public key of the key pair.
    ///
    /// # Errors
    /// [`KeyMaterialError::ActingOnZeroizedKey`] for a key that was never filled, and
    /// [`KEMError::DecodingError`] for one whose modulus a prime below 1024 divides, which no
    /// public key is made of and no generated key has.
    pub fn pub_key(&self) -> Result<RSAKEMPublicKey<K>, KEMError> {
        self.check_filled()?;
        RSAKEMPublicKey::from_rsa_key(
            RSAPublicComponents::new(self.0.n(), self.0.e()).map_err(kem_error)?,
        )
    }

    /// [`KeyMaterialError::ActingOnZeroizedKey`] for a key that was never filled.
    pub(in crate::rsa) fn check_filled(&self) -> Result<(), KeyMaterialError> {
        if self.0.is_filled() { Ok(()) } else { Err(KeyMaterialError::ActingOnZeroizedKey) }
    }

    pub(in crate::rsa) fn from_rsa_key(sk: RSAPrivateComponents<K>) -> Result<Self, KEMError> {
        if sk.e() < MIN_PUBLIC_EXPONENT {
            return Err(EXPONENT_TOO_SMALL);
        }
        Ok(Self(sk))
    }

    /// The modulus `n = p * q`, as little-endian limbs.
    pub fn n(&self) -> &K::Limbs {
        self.0.n()
    }

    /// The public exponent `e` of the key pair.
    pub fn e(&self) -> u64 {
        self.0.e()
    }
}

impl<K: RSASigningSize> RSAKEMPrivateKey<K> {
    /// Validates the key pair as [`RSAPrivateComponents::validate`] does: SP 800-56B Rev. 2
    /// §6.4.1.4.3, for a key from elsewhere.
    ///
    /// # Errors
    /// Those of [`RSAPrivateComponents::validate`], as the [`KEMError`] of the same name.
    pub fn validate(&self, rng: &mut dyn RNG) -> Result<(), KEMError> {
        self.0.validate(rng).map_err(kem_error)
    }

    /// A new key pair, `(pk, sk)`, generated as
    /// [`generate`](bouncycastle_core::traits::KeyPairGenerator::generate) does and then
    /// validated as [`validate`](Self::validate) does, with the Miller-Rabin bases drawn from
    /// `rng` as well: the generation, pair-wise consistency test (with the `fips` feature) and
    /// validation SP 800-56B Rev. 2 §6.4.1.1 asks of the owner of a key pair before its first
    /// use in key establishment. The stack all of it used is wiped before the pair is returned.
    ///
    /// # Errors
    /// Those of `generate`, and those of [`validate`](Self::validate), which a pair this
    /// generator makes passes.
    pub fn generate_validated(rng: &mut dyn RNG) -> Result<(RSAKEMPublicKey<K>, Self), KEMError> {
        keygen_validated_as::<K, _, _>(rng, keygen_from::<K>)
    }
}

/// RSASVE (SP 800-56B Rev. 2 §7.2.1) at the modulus size `K`: the algorithm the KEM key types
/// name, `RSASVE-2048` and so on, at the size's strength. The ciphertext and the shared secret
/// are each `nLen = K::K_LEN` bytes.
///
/// It is a [`bouncycastle_core`] KEM on the key objects: the KEM-only key types [`RSAKEMPublicKey`] and
/// [`RSAKEMPrivateKey`] implement the `EncapsulatingKey` / `DecapsulatingKey` roles over `RawSharedSecret`
/// at every signing size, naming [`RSASVE<K>`](RSASVE) as the algorithm and handing out the workers
/// [`RSASVEEncapsulator`] and [`RSASVEDecapsulator`], whose `encaps_out` is RSASVE.GENERATE
/// (§7.2.1.2) and whose `decaps_out` is RSASVE.RECOVER (§7.2.1.3).
///
/// This is the scheme BC FIPS Java 2.0 exposes as `FipsRSA.KTS_SVE` (JCA name `RSA-KAS-KEM`): the
/// encapsulating party draws a random `z` with `1 < z < n - 1` and sends `C = z^e mod n`, and both
/// parties end up holding `Z = I2BS(z, nLen)`. The shared secret *is* `Z`, the raw secret value, at
/// the modulus's full byte length. It is not a derived key. SP 800-56B Rev. 2 uses RSASVE only
/// inside its KAS1/KAS2 key-agreement schemes (§8.2, §8.3), which always pass `Z` through a key-
/// derivation method (§5.5, i.e. SP 800-56C) before use. Doing that is the caller's job here,
/// as with every other KEM in this workspace. See the `rsa` module docs' `# Security Considerations`.
#[allow(non_camel_case_types)]
pub struct RSASVE<K: RSASize> {
    _size: PhantomData<K>,
}

impl<K: RSASize> RSASVE<K> {
    const NAME: ConstStr<16> = ConstStr::concat(&["RSASVE-", K::BITS_NAME]);
}

impl<K: RSASigningSize> RSASVE<K> {
    /// The same FIPS 186-5 Appendix A.1.3 generator the signature keys use, in the KEM key types.
    ///
    /// # Errors
    /// As [`RSASigningSize::keygen`], as a [`KEMError`].
    pub(in crate::rsa) fn keygen(
        rng: &mut dyn RNG,
    ) -> Result<(RSAKEMPublicKey<K>, RSAKEMPrivateKey<K>), KEMError> {
        keygen_as::<K, _, _>(rng, keygen_from::<K>)
    }
}

impl<K: RSASize> Algorithm for RSASVE<K> {
    const ALG_NAME: &'static str = Self::NAME.as_str();
    const MAX_SECURITY_STRENGTH: SecurityStrength = K::STRENGTH;
}

impl<K: RSASize> KEMAlgorithm for RSASVE<K> {}

/// The worker [`EncapsulatingKey::create_encapsulator`] hands out: the public key, borrowed.
pub struct RSASVEEncapsulator<'k, K: RSASize> {
    pub(in crate::rsa) pk: &'k RSAKEMPublicKey<K>,
}

impl<K: RSASize> Algorithm for RSASVEEncapsulator<'_, K> {
    const ALG_NAME: &'static str = RSASVE::<K>::ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = RSASVE::<K>::MAX_SECURITY_STRENGTH;
}

impl<K, const N: usize> KEMEncapsulator<N, N> for RSASVEEncapsulator<'_, K>
where
    // A signing size, as the decapsulator's is: nothing is encapsulated toward RSA-1024 or
    // RSA-1536, which verify signatures and do nothing else (the `rsa` module's `# Scope`).
    K: RSASigningSize + RSASize<Modulus = [u8; N]>,
{
    /// RSASVE.GENERATE (§7.2.1.2): `Z` from the RNG until `1 < z < n - 1` (step 2), `C = z^e mod
    /// n` (step 3) into `ct`, and `Z` into `ss` typed `SharedSecret` at the size's
    /// strength (step 4's output). Both buffers are zeroized first and left so on error.
    #[allow(non_snake_case)]
    fn encaps_out(
        &self,
        rng: &mut dyn RNG,
        ct: &mut [u8; N],
        ss: &mut KeyMaterial<N>,
    ) -> Result<usize, KEMError> {
        ct.fill(0);
        ss.zeroize();
        service_gate::check_kem()?;
        if rng.security_strength() < K::STRENGTH {
            return Err(KEMError::RNGError(RNGError::SecurityStrengthInsufficientForAlgorithm));
        }
        let mut Z = Secret::<[u8; N]>::new();
        let mut z = Secret::<K::Limbs>::new();
        let mut attempts = 0;
        loop {
            if attempts == MAX_GENERATE_ATTEMPTS {
                return Err(KEMError::GenericError(
                    "RSASVE.GENERATE: RNG output never fell within (1, n - 1)",
                ));
            }
            attempts += 1;
            fill_bytes(rng, &mut *Z)?;
            *z = K::limbs_from_be_bytes(&Z);
            if in_open_range::<K>(&z, self.pk.n()) {
                break;
            }
        }
        let c = K::public_exp(
            self.pk.n(),
            self.pk.e(),
            &z,
            crate::rsa::size::sealed::EngineToken::new(),
        );
        *ct = K::be_bytes_from_limbs(&c);
        if let Err(e) = secret_value_into::<K, N>(&Z, ss) {
            ct.fill(0);
            return Err(e);
        }
        Ok(N)
    }
}

/// `Z` into the caller's buffer, typed `SharedSecret` (keying material for a KDF, §8.2 and §8.3) at
/// the size's strength; zeroized first and left so on error.
#[allow(non_snake_case)]
fn secret_value_into<K: RSASize, const N: usize>(
    Z: &[u8; N],
    ss: &mut KeyMaterial<N>,
) -> Result<(), KEMError> {
    ss.zeroize();
    let result = do_hazardous_operations(ss, |ss| {
        ss.set_bytes_as_type(Z, KeyType::SharedSecret)?;
        ss.set_security_strength(K::STRENGTH)
    });
    if let Err(e) = result {
        ss.zeroize();
        return Err(e.into());
    }
    Ok(())
}

/// The worker [`DecapsulatingKey::create_decapsulator`] hands out: the private key, borrowed.
pub struct RSASVEDecapsulator<'k, K: RSASize> {
    pub(in crate::rsa) sk: &'k RSAKEMPrivateKey<K>,
}

impl<K: RSASize> Algorithm for RSASVEDecapsulator<'_, K> {
    const ALG_NAME: &'static str = RSASVE::<K>::ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = RSASVE::<K>::MAX_SECURITY_STRENGTH;
}

impl<K, const N: usize> KEMDecapsulator<N, N> for RSASVEDecapsulator<'_, K>
where
    K: RSASigningSize + RSASize<Modulus = [u8; N]>,
{
    /// RSASVE.RECOVER (§7.2.1.3): `C` in `(1, n - 1)` or [`KEMError::DecapsulationFailed`]
    /// (step 3.c, RSADP's range check), `z = C^d mod n` by the CRT (step 3.b) and
    /// `Z = I2BS(z, nLen)` into `ss` (step 3.d),
    /// zeroized first and left so on error. A `z` that fails the CRT result check
    /// (`z^e mod n` is not `C`) is [`KEMError::DecapsulationFailed`] too, and none of it is
    /// released.
    fn decaps_out(&self, ct: &[u8; N], ss: &mut KeyMaterial<N>) -> Result<usize, KEMError> {
        let result = self.recover_in_own_frame(ct, ss);
        // The secret value passes through return slots on its way from limbs to `ss`; the
        // whole operation's stack is overwritten, the CRT's own wipe being inside it.
        wipe_stack_below_scaled::<K::Limbs, DECAPS_STACK_PER_LIMB, DECAPS_STACK_FIXED>();
        result
    }
}

/// What [`wipe_stack_below_scaled`] overwrites after RSASVE.RECOVER: this many `K::Limbs` values and
/// this many words. Measured in x86-64 release builds (rustc 1.88 and 1.97), the operation
/// uses 9240 bytes at RSA-2048, 12248 at RSA-3072, 15960 at RSA-4096 and 31848 at RSA-8192;
/// these cover 10752, 15104, 19456 and 36864, the difference being room for a compiler that
/// lays the frames out less tightly.
const DECAPS_STACK_PER_LIMB: usize = 34;
const DECAPS_STACK_FIXED: usize = 256;

impl<K: RSASigningSize> RSASVEDecapsulator<'_, K> {
    /// The work of `decaps_out`. Never inlined, so that what it leaves lies below its caller's
    /// frame, where [`wipe_stack_below_scaled`] reaches it.
    #[allow(non_snake_case)]
    #[inline(never)]
    fn recover_in_own_frame<const N: usize>(
        &self,
        ct: &[u8; N],
        ss: &mut KeyMaterial<N>,
    ) -> Result<usize, KEMError>
    where
        K: RSASize<Modulus = [u8; N]>,
    {
        ss.zeroize();
        service_gate::check_kem()?;
        let c = K::limbs_from_be_bytes(ct);
        if !in_open_range::<K>(&c, self.sk.n()) {
            return Err(KEMError::DecapsulationFailed);
        }
        let mut z = Secret::<K::Limbs>::new();
        if !K::crt_exp(&self.sk.0, &c, &mut z, crate::rsa::size::sealed::EngineToken::new())
            .to_bool()
        {
            return Err(KEMError::DecapsulationFailed);
        }
        let mut Z = Secret::<[u8; N]>::new();
        *Z = K::be_bytes_from_limbs(&z);
        secret_value_into::<K, N>(&Z, ss)?;
        Ok(N)
    }
}

impl<K, const N: usize> EncapsulatingKey<RawSharedSecret, N, N> for RSAKEMPublicKey<K>
where
    K: RSASigningSize + RSASize<Modulus = [u8; N]>,
{
    type Algorithm = RSASVE<K>;
    type Encapsulator<'k> = RSASVEEncapsulator<'k, K>;

    /// Fails only where the `fips` feature's gate, the RSA self-test, refuses: RSASVE takes no
    /// parameters beyond the key.
    fn create_encapsulator<'k>(
        &'k self,
        _params: RawSharedSecret,
    ) -> Result<Self::Encapsulator<'k>, KEMError> {
        service_gate::admit_kem()?;
        Ok(RSASVEEncapsulator { pk: self })
    }
}

impl<K, const N: usize> DecapsulatingKey<RawSharedSecret, N, N> for RSAKEMPrivateKey<K>
where
    K: RSASigningSize + RSASize<Modulus = [u8; N]>,
{
    type Algorithm = RSASVE<K>;
    type Decapsulator<'k> = RSASVEDecapsulator<'k, K>;

    /// Fails for a key that was never filled and, first, where the `fips` feature's gate, the RSA
    /// self-test, refuses: RSASVE takes no parameters beyond the key.
    fn create_decapsulator<'k>(
        &'k self,
        _params: RawSharedSecret,
    ) -> Result<Self::Decapsulator<'k>, KEMError> {
        service_gate::admit_kem()?;
        self.check_filled()?;
        Ok(RSASVEDecapsulator { sk: self })
    }
}

impl<K: RSASigningSize> bouncycastle_core::traits::KeyPairGenerator for RSAKEMPrivateKey<K> {
    type PublicKey = RSAKEMPublicKey<K>;
    type Error = KEMError;

    // The by-value form has its own frame and wipe; the provided one would leave the key's
    // copies where `generate_out` and `pub_key` put them.
    fn generate(rng: &mut dyn RNG) -> Result<(RSAKEMPublicKey<K>, Self), KEMError> {
        RSASVE::<K>::keygen(rng)
    }

    fn zeroized() -> Self {
        Self::zeroized()
    }

    fn generate_out(rng: &mut dyn RNG, sk: &mut Self) -> Result<(), KEMError> {
        <K as crate::rsa::size::KEMKeyPair>::generate_kem_key_out(rng, sk)
    }

    fn pub_key(&self) -> Result<RSAKEMPublicKey<K>, KEMError> {
        self.pub_key()
    }
}

impl<K, const SK_LEN: usize> PrivateKey<SK_LEN> for RSAKEMPrivateKey<K>
where
    K: RSASigningSize + RSASize<PrivateKeyEncoded = [u8; SK_LEN]>,
{
    fn encode(&self) -> [u8; SK_LEN] {
        self.0.encode_raw()
    }

    fn encode_out(&self, out: &mut [u8; SK_LEN]) -> usize {
        self.0.encode_raw_out(out);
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
            Self::from_rsa_key(components.map_err(decoding_error)?).map_err(kem_decoding_error)
        })
    }
}

impl<K, const PK_LEN: usize> PublicKey<PK_LEN> for RSAKEMPublicKey<K>
where
    K: RSASize<PublicKeyEncoded = [u8; PK_LEN]>,
{
    fn encode(&self) -> [u8; PK_LEN] {
        self.0.encode_raw()
    }

    fn encode_out(&self, out: &mut [u8; PK_LEN]) -> usize {
        *out = self.0.encode_raw();
        PK_LEN
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self, KeyDecodingError> {
        let bytes: &[u8; PK_LEN] = bytes.try_into().map_err(|_| {
            KeyDecodingError("an RSA public key is the modulus length plus eight bytes")
        })?;
        Self::from_rsa_key(RSAPublicComponents::from_bytes_raw(bytes).map_err(decoding_error)?)
            .map_err(kem_decoding_error)
    }
}

/// The signature generator's pair as KEM keys.
pub(in crate::rsa) fn keygen_from<K: RSASigningSize>(
    pair: Result<(RSAPublicComponents<K>, RSAPrivateComponents<K>), SignatureError>,
) -> Result<(RSAKEMPublicKey<K>, RSAKEMPrivateKey<K>), KEMError> {
    let (pk, sk) = pair.map_err(kem_error)?;
    Ok((RSAKEMPublicKey::from_rsa_key(pk)?, RSAKEMPrivateKey::from_rsa_key(sk)?))
}
