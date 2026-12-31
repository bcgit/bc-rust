//! The public keys that passed their validation, as types: [`ValidatedRSAPublicKey`] and
//! [`ValidatedRSAKEMPublicKey`]. See [`RSAPublicComponents`](crate::rsa::RSAPublicComponents)'s
//! `# Key validation`.

use crate::rsa::keygen::{keygen_as, keygen_validated_as};
use crate::rsa::keys::{RSAPrivateKey, RSAPublicKey};
use crate::rsa::rsassa::{RSASignatureAlgorithm, RSAVerifier};
use crate::rsa::rsasve::{RSAKEMPrivateKey, RSAKEMPublicKey, keygen_from};
use crate::rsa::size::{RSASigningSize, RSASize};
use bouncycastle_core::errors::{KEMError, KeyTransportError, SignatureError};
use bouncycastle_core::kem_key::EncapsulatingKey;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait};
use bouncycastle_core::key_transport_key::KeyTransportEncryptingKey;
use bouncycastle_core::signature_key::{OneShotVerifyingKey, VerifyingKey};
use bouncycastle_core::traits::RNG;
use core::fmt;

/// An RSA signature public key that passed [`RSAPublicKey::validate`], every test of
/// `RSAPublicComponents`'s `# Key validation` but the exponent's range: the record, in a type,
/// that a received key was validated. It verifies as the key it holds does.
///
/// ```no_run
/// # // Seeding from the OS needs the `std` feature.
/// # #[cfg(feature = "std")]
/// # fn check(n: &[u8], e: &[u8], sig: &[u8]) -> Result<(), bouncycastle_core::errors::SignatureError> {
/// use bouncycastle_core::signature_key::OneShotVerifyingKey;
/// use bouncycastle_modexp::rsa::ValidatedRSAPublicKey;
/// use bouncycastle_modexp::rsa::rsa_3072::RSA3072_PSS_SHA256;
/// use bouncycastle_rng::HashDRBG_SHA512;
///
/// // Validated once, where the key is made; a key that fails is an error here.
/// let mut rng = HashDRBG_SHA512::new_from_os();
/// let pk = ValidatedRSAPublicKey::<RSA3072_PSS_SHA256>::from_be(n, e, &mut rng)?;
/// pk.verify(b"message", (), sig)?;
/// # Ok(())
/// # }
/// # fn main() {}
/// ```
///
/// There are three ways to one, each running the validation once with bases from the caller's
/// RNG, and [`generate`](Self::generate), whose modulus this crate made. A key that fails is an
/// error, and nothing else makes the type, the field being private:
///
/// ```compile_fail,E0423
/// use bouncycastle_modexp::rsa::rsa_2048::RSA2048_PSS_SHA256;
/// use bouncycastle_modexp::rsa::{RSAPublicKey, ValidatedRSAPublicKey};
///
/// fn unvalidated(pk: RSAPublicKey<RSA2048_PSS_SHA256>) {
///     let _ = ValidatedRSAPublicKey(pk);
/// }
/// ```
/// ```compile_fail,E0277
/// use bouncycastle_modexp::rsa::rsa_2048::RSA2048_PSS_SHA256;
/// use bouncycastle_modexp::rsa::{RSAPublicKey, ValidatedRSAPublicKey};
///
/// fn unvalidated(pk: RSAPublicKey<RSA2048_PSS_SHA256>) {
///     let _: ValidatedRSAPublicKey<RSA2048_PSS_SHA256> = pk.into();
/// }
/// ```
///
/// # 🚨 Security Considerations 🚨
///
/// Those of [`RSAPublicKey::validate`]. The type says that the tests passed with some RNG of the
/// size's strength, not which: `bouncycastle_fips::approved` has its own type for a key
/// validated with an approved DRBG.
pub struct ValidatedRSAPublicKey<A: RSASignatureAlgorithm>(RSAPublicKey<A>);

impl<A: RSASignatureAlgorithm> ValidatedRSAPublicKey<A> {
    /// A key from elsewhere from its modulus and exponent: [`RSAPublicKey::new`], and then
    /// [`RSAPublicKey::validate`] with bases from `rng`.
    ///
    /// # Errors
    /// Those of [`RSAPublicKey::new`], ahead of any look at `rng`, and then those of
    /// [`RSAPublicKey::validate`].
    pub fn new(
        n: &<A::Size as RSASize>::Limbs,
        e: u64,
        rng: &mut dyn RNG,
    ) -> Result<Self, SignatureError> {
        Self::from_public_key(RSAPublicKey::new(n, e)?, rng)
    }

    /// As [`Self::new`], from big-endian integers of any length: [`RSAPublicKey::from_be`], and
    /// then the validation.
    ///
    /// # Errors
    /// Those of [`RSAPublicKey::from_be`], and then those of [`RSAPublicKey::validate`].
    pub fn from_be(n: &[u8], e: &[u8], rng: &mut dyn RNG) -> Result<Self, SignatureError> {
        Self::from_public_key(RSAPublicKey::from_be(n, e)?, rng)
    }

    /// A key that exists, one that `PublicKey::from_bytes` or another layer decoded, if it
    /// passes [`RSAPublicKey::validate`] with bases from `rng`.
    ///
    /// # Errors
    /// Those of [`RSAPublicKey::validate`].
    pub fn from_public_key(pk: RSAPublicKey<A>, rng: &mut dyn RNG) -> Result<Self, SignatureError> {
        pk.validate(rng)?;
        Ok(Self(pk))
    }

    /// The key itself, to encode, compare or read.
    pub fn as_public_key(&self) -> &RSAPublicKey<A> {
        &self.0
    }
}

impl<A: RSASignatureAlgorithm> ValidatedRSAPublicKey<A>
where
    A::Size: RSASigningSize,
{
    /// A new key pair, `(pk, sk)`, as `KeyPairGenerator::generate` on the private key makes it,
    /// with the public key of this type. None of the validation's tests of the modulus is run
    /// on it but the constructor's of small factors: the assurance is the first method of
    /// SP 800-89 Section 5.1, "Intended owner generation. The intended owner generates the key
    /// pair", by FIPS 186-5 Appendix A.1.3.
    ///
    /// # Errors
    /// Those of that `generate`.
    pub fn generate(rng: &mut dyn RNG) -> Result<(Self, RSAPrivateKey<A>), SignatureError> {
        Self::generate_as(rng, |pk, sk| (pk, sk))
    }

    /// The pair of [`generate`](Self::generate) handed to `finish`, whose result is returned:
    /// for a caller that wraps or boxes the pair. `finish` runs inside key generation's wiped
    /// frame, where taking the pair out of `generate`'s `Result` to rebuild it would leave the
    /// private key in the caller's.
    ///
    /// The wipe is of key generation's own depth and no more, and `finish`'s locals are in the
    /// frame it is measured from: a `finish` that does more than wrap or box the pair, with
    /// large locals of its own or calls of any depth, leaves the private key on the stack,
    /// key generation's copies of it included.
    ///
    /// # Errors
    /// Those of [`generate`](Self::generate), without `finish` being called.
    pub fn generate_as<T>(
        rng: &mut dyn RNG,
        finish: impl FnOnce(Self, RSAPrivateKey<A>) -> T,
    ) -> Result<T, SignatureError> {
        keygen_as::<A::Size, _, _>(rng, |pair| {
            let (pk, sk) = pair?;
            Ok(finish(Self(RSAPublicKey::from_components(pk)), RSAPrivateKey::from_components(sk)))
        })
    }
}

// Written out rather than derived, here and below: a derive would bound the marker.
impl<A: RSASignatureAlgorithm> Clone for ValidatedRSAPublicKey<A> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<A: RSASignatureAlgorithm> fmt::Debug for ValidatedRSAPublicKey<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ValidatedRSAPublicKey").field(&self.0).finish()
    }
}

impl<A: RSASignatureAlgorithm> PartialEq for ValidatedRSAPublicKey<A> {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl<A: RSASignatureAlgorithm> Eq for ValidatedRSAPublicKey<A> {}

impl<A, const K_LEN: usize> OneShotVerifyingKey<A, K_LEN> for ValidatedRSAPublicKey<A>
where
    A: RSASignatureAlgorithm,
    A::Size: RSASize<Modulus = [u8; K_LEN]>,
{
    fn verify(&self, msg: &[u8], ctx: (), sig: &[u8]) -> Result<(), SignatureError> {
        OneShotVerifyingKey::<A, K_LEN>::verify(&self.0, msg, ctx, sig)
    }
}

impl<A, const K_LEN: usize> VerifyingKey<A, K_LEN> for ValidatedRSAPublicKey<A>
where
    A: RSASignatureAlgorithm,
    A::Size: RSASize<Modulus = [u8; K_LEN]>,
{
    type Verifier<'k>
        = RSAVerifier<'k, A>
    where
        Self: 'k;

    fn create_verifier<'k>(&'k self, ctx: ()) -> Result<Self::Verifier<'k>, SignatureError> {
        VerifyingKey::<A, K_LEN>::create_verifier(&self.0, ctx)
    }
}

/// An RSA key-establishment public key that passed [`RSAKEMPublicKey::validate`], the partial
/// validation of SP 800-56B Rev. 2 §6.4.2.2: the record, in a type, that a received key was
/// validated. It encapsulates and transports as the key it holds does, under every parameter
/// type that key takes.
///
/// There are three ways to one, each running the validation once with bases from the caller's
/// RNG, and [`RSAKEMPrivateKey::generate_validated`], whose pair this crate made and validated.
/// A key that fails is an error, and nothing else makes the type, the field being private:
///
/// ```compile_fail,E0423
/// use bouncycastle_modexp::rsa::ValidatedRSAKEMPublicKey;
/// use bouncycastle_modexp::rsa::rsa_2048::RSA2048KEMPublicKey;
///
/// fn unvalidated(pk: RSA2048KEMPublicKey) {
///     let _ = ValidatedRSAKEMPublicKey(pk);
/// }
/// ```
/// ```compile_fail,E0277
/// use bouncycastle_modexp::rsa::rsa_2048::RSA2048KEMPublicKey;
/// use bouncycastle_modexp::rsa::{RSA2048, ValidatedRSAKEMPublicKey};
///
/// fn unvalidated(pk: RSA2048KEMPublicKey) {
///     let _: ValidatedRSAKEMPublicKey<RSA2048> = pk.into();
/// }
/// ```
///
/// # 🚨 Security Considerations 🚨
///
/// Those of [`RSAKEMPublicKey::validate`]. The type says that the tests passed with some RNG of
/// the size's strength, not which: `bouncycastle_fips::approved` has its own type for a key
/// validated with an approved DRBG.
pub struct ValidatedRSAKEMPublicKey<K: RSASigningSize>(RSAKEMPublicKey<K>);

impl<K: RSASigningSize> ValidatedRSAKEMPublicKey<K> {
    /// A key from elsewhere from its modulus and exponent: [`RSAKEMPublicKey::new`], and then
    /// [`RSAKEMPublicKey::validate`] with bases from `rng`.
    ///
    /// # Errors
    /// Those of [`RSAKEMPublicKey::new`], ahead of any look at `rng`, and then those of
    /// [`RSAKEMPublicKey::validate`].
    pub fn new(n: &K::Limbs, e: u64, rng: &mut dyn RNG) -> Result<Self, KEMError> {
        Self::from_public_key(RSAKEMPublicKey::new(n, e)?, rng)
    }

    /// As [`Self::new`], from big-endian integers of any length: [`RSAKEMPublicKey::from_be`],
    /// and then the validation.
    ///
    /// # Errors
    /// Those of [`RSAKEMPublicKey::from_be`], and then those of [`RSAKEMPublicKey::validate`].
    pub fn from_be(n: &[u8], e: &[u8], rng: &mut dyn RNG) -> Result<Self, KEMError> {
        Self::from_public_key(RSAKEMPublicKey::from_be(n, e)?, rng)
    }

    /// A key that exists, one that `PublicKey::from_bytes` or another layer decoded, if it
    /// passes [`RSAKEMPublicKey::validate`] with bases from `rng`.
    ///
    /// # Errors
    /// Those of [`RSAKEMPublicKey::validate`].
    pub fn from_public_key(pk: RSAKEMPublicKey<K>, rng: &mut dyn RNG) -> Result<Self, KEMError> {
        pk.validate(rng)?;
        Ok(Self(pk))
    }

    /// The key itself, to encode, compare or read.
    pub fn as_public_key(&self) -> &RSAKEMPublicKey<K> {
        &self.0
    }
}

impl<K: RSASigningSize> RSAKEMPrivateKey<K> {
    /// A new key pair, `(pk, sk)`, generated as
    /// [`generate`](bouncycastle_core::traits::KeyPairGenerator::generate) does and then
    /// validated as [`validate`](Self::validate) does, with the Miller-Rabin bases drawn from
    /// `rng` as well: the generation, pair-wise consistency test (with the `fips` feature) and
    /// validation SP 800-56B Rev. 2 §6.4.1.1 asks of the owner of a key pair before its first
    /// use in key establishment. The public key is of the validated type, the pair's validation
    /// having made every test of a public key's. The stack all of it used is wiped before the
    /// pair is returned.
    ///
    /// # Errors
    /// Those of `generate`, and those of [`validate`](Self::validate), which a pair this
    /// generator makes passes.
    pub fn generate_validated(
        rng: &mut dyn RNG,
    ) -> Result<(ValidatedRSAKEMPublicKey<K>, Self), KEMError> {
        Self::generate_validated_as(rng, |pk, sk| (pk, sk))
    }

    /// The pair of [`generate_validated`](Self::generate_validated) handed to `finish`, whose
    /// result is returned: for a caller that wraps or boxes the pair. `finish` runs inside key
    /// generation's wiped frame, where taking the pair out of `generate_validated`'s `Result`
    /// to rebuild it would leave the private key in the caller's.
    ///
    /// What `finish` may do is as limited as
    /// [`ValidatedRSAPublicKey::generate_as`]'s.
    ///
    /// # Errors
    /// Those of [`generate_validated`](Self::generate_validated), without `finish` being
    /// called.
    pub fn generate_validated_as<T>(
        rng: &mut dyn RNG,
        finish: impl FnOnce(ValidatedRSAKEMPublicKey<K>, Self) -> T,
    ) -> Result<T, KEMError> {
        keygen_validated_as::<K, _, _>(rng, |pair| {
            let (pk, sk) = keygen_from::<K>(pair)?;
            Ok(finish(ValidatedRSAKEMPublicKey(pk), sk))
        })
    }
}

impl<K: RSASigningSize> Clone for ValidatedRSAKEMPublicKey<K> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<K: RSASigningSize> fmt::Debug for ValidatedRSAKEMPublicKey<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ValidatedRSAKEMPublicKey").field(&self.0).finish()
    }
}

impl<K: RSASigningSize> PartialEq for ValidatedRSAKEMPublicKey<K> {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl<K: RSASigningSize> Eq for ValidatedRSAKEMPublicKey<K> {}

/// Every encapsulation of the key it holds: RSASVE raw and through HKDF, and RSAES-OAEP.
impl<K, P, const CT_LEN: usize, const SS_LEN: usize> EncapsulatingKey<P, CT_LEN, SS_LEN>
    for ValidatedRSAKEMPublicKey<K>
where
    K: RSASigningSize,
    RSAKEMPublicKey<K>: EncapsulatingKey<P, CT_LEN, SS_LEN>,
{
    type Algorithm = <RSAKEMPublicKey<K> as EncapsulatingKey<P, CT_LEN, SS_LEN>>::Algorithm;
    type Encapsulator<'k>
        = <RSAKEMPublicKey<K> as EncapsulatingKey<P, CT_LEN, SS_LEN>>::Encapsulator<'k>
    where
        Self: 'k;

    fn create_encapsulator<'k>(&'k self, params: P) -> Result<Self::Encapsulator<'k>, KEMError> {
        self.0.create_encapsulator(params)
    }

    fn encaps_out(
        &self,
        rng: &mut dyn RNG,
        params: P,
        ct: &mut [u8; CT_LEN],
        ss: &mut KeyMaterial<SS_LEN>,
    ) -> Result<usize, KEMError> {
        self.0.encaps_out(rng, params, ct, ss)
    }

    fn encaps(
        &self,
        rng: &mut dyn RNG,
        params: P,
    ) -> Result<([u8; CT_LEN], KeyMaterial<SS_LEN>), KEMError> {
        self.0.encaps(rng, params)
    }
}

/// The transport of a key under RSAES-OAEP, as the key it holds does it.
impl<K, P, const CT_LEN: usize> KeyTransportEncryptingKey<P, CT_LEN> for ValidatedRSAKEMPublicKey<K>
where
    K: RSASigningSize,
    RSAKEMPublicKey<K>: KeyTransportEncryptingKey<P, CT_LEN>,
{
    type Algorithm = <RSAKEMPublicKey<K> as KeyTransportEncryptingKey<P, CT_LEN>>::Algorithm;

    fn max_key_len(&self, params: P) -> usize {
        self.0.max_key_len(params)
    }

    fn transport_out(
        &self,
        rng: &mut dyn RNG,
        params: P,
        key: &dyn KeyMaterialTrait,
        ct: &mut [u8; CT_LEN],
    ) -> Result<usize, KeyTransportError> {
        self.0.transport_out(rng, params, key, ct)
    }

    fn transport(
        &self,
        rng: &mut dyn RNG,
        params: P,
        key: &dyn KeyMaterialTrait,
    ) -> Result<[u8; CT_LEN], KeyTransportError> {
        self.0.transport(rng, params, key)
    }
}
