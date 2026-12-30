//! The Composite ML-DSA key types; the docs are on [`CompositeMLDSAPrivateKey`].

use crate::key_id::fmt_private_key;
use crate::mldsa_composite::engine::{MLDSAComponent, TradComponent};
use crate::mldsa_composite::{CompositeMLDSA, CompositePrivateKeyLen, CompositePublicKeyLen};
use crate::service_gate;
use bouncycastle_core::errors::{KeyDecodingError, SignatureError};
use bouncycastle_core::key_material::{KeyMaterial256, KeyMaterialTrait, KeyType};
use bouncycastle_core::traits::{KeyPairGenerator, PrivateKey, PublicKey, RNG};
use bouncycastle_pqc::mldsa::MLDSA_SEED_LEN;
use core::fmt;

/// What the decoding of a key refuses with where the FIPS 140-3 module does: a
/// [`KeyDecodingError`] carries a message only.
const NOT_OPERATIONAL: &str = "Composite ML-DSA cannot be used: the FIPS 140-3 module is in the \
     error state or its pre-operational self-tests have not passed";

/// What decoding a private key reports when the module's gate admitted it, the ML-DSA key was not
/// expanded and the seed is not at fault.
const NOT_EXPANDED: &str = "the ML-DSA key was not expanded from its seed: ML-DSA's FIPS \
     140-3 self-test has not passed, or the module is not operational";

/// A failure to expand the ML-DSA seed as a decoding error: the seed's fault where the error
/// says so, and otherwise the module's. A refusal by ML-DSA's own FIPS 140-3 gate is the one such
/// case, `SelfTestNotPassed`. It is not named here: `bouncycastle-core` has the variant with its own
/// `fips` feature, which another crate can turn on without this one's.
fn seed_error(error: SignatureError) -> KeyDecodingError {
    match error {
        SignatureError::KeyMaterialError(_)
        | SignatureError::KeyGenError(_)
        | SignatureError::LengthError(_)
        | SignatureError::DecodingError(_)
        | SignatureError::GenericError(_) => {
            KeyDecodingError("the ML-DSA seed is not a usable seed")
        }
        _ => KeyDecodingError(NOT_EXPANDED),
    }
}

/// A Composite ML-DSA public key of the algorithm `A`: the ML-DSA public key and the traditional
/// one, used together and only together (RFC 10073 Section 5.3: "Component keys of a composite
/// MUST NOT be used in any other type of key or as a standalone key").
///
/// Its encoding, as a [`PublicKey`] of `A::PK_LEN` bytes, is the ML-DSA public key (FIPS 204's
/// encoding) and then the traditional one in its own crate's encoding: `n || e` for RSA, the
/// uncompressed point for ECDSA, RFC 8032's encoding for Ed25519 and Ed448. Where the
/// traditional component is RSA that is not RFC 10073 Section 4.1's serialization, which carries
/// the RSA key as an `RSAPublicKey`; `bouncycastle-pkix` writes and reads the RFC's, and the
/// key's `SubjectPublicKeyInfo` (feature `mldsa_composite`).
pub struct CompositeMLDSAPublicKey<A: CompositeMLDSA> {
    pub(in crate::mldsa_composite) mldsa: <A::MLDSA as MLDSAComponent>::PublicKey,
    pub(in crate::mldsa_composite) trad: <A::Traditional as TradComponent>::PublicKey,
}

impl<A: CompositeMLDSA> CompositeMLDSAPublicKey<A> {
    /// The encoding into `out`, which is `A::PK_LEN` bytes.
    fn write_encoding(&self, out: &mut [u8]) {
        if let Some((mldsa, trad)) = out.split_at_mut_checked(A::MLDSA_PK_LEN) {
            <A::MLDSA as MLDSAComponent>::encode_public_key(&self.mldsa, mldsa);
            <A::Traditional as TradComponent>::encode_public_key(&self.trad, trad);
        }
    }
}

impl<A, const PK_LEN: usize> PublicKey<PK_LEN> for CompositeMLDSAPublicKey<A>
where
    A: CompositePublicKeyLen<PK_LEN>,
{
    fn encode(&self) -> [u8; PK_LEN] {
        let mut out = [0u8; PK_LEN];
        self.encode_out(&mut out);
        out
    }

    fn encode_out(&self, out: &mut [u8; PK_LEN]) -> usize {
        const { assert!(PK_LEN == A::PK_LEN) };
        out.fill(0);
        self.write_encoding(out);
        PK_LEN
    }

    /// The key `bytes` encodes, `A::MLDSA_PK_LEN` bytes of ML-DSA key and the traditional key
    /// after them, each decoded and validated as its algorithm decodes it. An ECDSA point must be
    /// uncompressed, as RFC 10073 Section 4 requires, so that a key has one encoding. Decoding
    /// hashes the ML-DSA key, so with the `fips` feature it passes the module-wide gate.
    fn from_bytes(bytes: &[u8]) -> Result<Self, KeyDecodingError> {
        const { assert!(PK_LEN == A::PK_LEN) };
        service_gate::admit_decoding(NOT_OPERATIONAL)?;
        if bytes.len() != PK_LEN {
            return Err(KeyDecodingError("not the length of the algorithm's composite public key"));
        }
        let (mldsa, trad) = bytes.split_at(A::MLDSA_PK_LEN);
        Ok(Self {
            mldsa: <A::MLDSA as MLDSAComponent>::decode_public_key(mldsa)?,
            trad: <A::Traditional as TradComponent>::decode_public_key(trad)?,
        })
    }
}

impl<A: CompositeMLDSA> Clone for CompositeMLDSAPublicKey<A> {
    fn clone(&self) -> Self {
        Self { mldsa: self.mldsa.clone(), trad: self.trad.clone() }
    }
}

impl<A: CompositeMLDSA> PartialEq for CompositeMLDSAPublicKey<A> {
    fn eq(&self, other: &Self) -> bool {
        self.mldsa == other.mldsa && self.trad == other.trad
    }
}

impl<A: CompositeMLDSA> Eq for CompositeMLDSAPublicKey<A> {}

impl<A: CompositeMLDSA> fmt::Debug for CompositeMLDSAPublicKey<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "CompositeMLDSAPublicKey<{}> {{ mldsa: {:?}, trad: {:?} }}",
            A::ALG_NAME,
            self.mldsa,
            self.trad
        )
    }
}

impl<A: CompositeMLDSA> fmt::Display for CompositeMLDSAPublicKey<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

/// A Composite ML-DSA private key of the algorithm `A` (RFC 10073): an ML-DSA private key and
/// a traditional one, which sign together, each over the message representative of Section
/// 3.2, into one signature that verifies only if both components do.
///
/// A key pair comes from [`generate`](KeyPairGenerator::generate) (Section 3.1, which generates
/// both component keys afresh) or from an encoding, [`from_bytes`](PrivateKey::from_bytes): its
/// `A::SK_LEN` bytes are the 32-byte ML-DSA seed, from which the key is expanded (FIPS 204
/// Algorithm 6) when it is decoded, and then the traditional private key in its own crate's
/// encoding: `p || q || dP || dQ || qInv || e` for RSA, the scalar for ECDSA, RFC 8032's
/// encoding for Ed25519 and Ed448. Where the traditional component is RSA or ECDSA that is not
/// RFC 10073 Section 4.2's serialization, which carries the key as an `RSAPrivateKey` or an
/// `ECPrivateKey`; `bouncycastle-pkix` writes and reads the RFC's, and the key's
/// `PrivateKeyInfo` (feature `mldsa_composite`).
///
/// The key holds the expanded ML-DSA key beside its seed, as Section 3.1.1 allows, so that
/// signing does not expand it again. A key that was never filled encodes as zeros, which no key
/// decodes from: an all-zero seed is refused.
///
/// `Debug` shows the type, the algorithm and the XOR of the identifiers the two component
/// private keys show: ML-DSA's, folded from its public-key hash `tr`, and the traditional key's,
/// folded from its public key (for RSA the modulus). It passes no gate of the `fips` feature.
pub struct CompositeMLDSAPrivateKey<A: CompositeMLDSA> {
    pub(in crate::mldsa_composite) mldsa: <A::MLDSA as MLDSAComponent>::PrivateKey,
    pub(in crate::mldsa_composite) trad: <A::Traditional as TradComponent>::PrivateKey,
}

impl<A: CompositeMLDSA> CompositeMLDSAPrivateKey<A> {
    /// A key that holds nothing, to be filled by [`KeyPairGenerator::generate_out`] or
    /// [`from_bytes_out`](Self::from_bytes_out). It signs nothing and has no public key
    /// ([`KeyMaterialError::ActingOnZeroizedKey`](bouncycastle_core::errors::KeyMaterialError::ActingOnZeroizedKey)).
    pub fn zeroized() -> Self {
        Self {
            mldsa: <A::MLDSA as MLDSAComponent>::zeroized(),
            trad: <A::Traditional as TradComponent>::zeroized(),
        }
    }

    /// The key's public key: both components'.
    ///
    /// # Errors
    /// [`KeyMaterialError::ActingOnZeroizedKey`](bouncycastle_core::errors::KeyMaterialError::ActingOnZeroizedKey)
    /// for a key that was never filled. With the `fips` feature, ahead of it,
    /// `SignatureError::SelfTestNotPassed` if the FIPS 140-3 module refuses.
    pub fn pub_key(&self) -> Result<CompositeMLDSAPublicKey<A>, SignatureError> {
        service_gate::admit_signature()?;
        Ok(CompositeMLDSAPublicKey {
            mldsa: <A::MLDSA as MLDSAComponent>::pub_key(&self.mldsa)?,
            trad: <A::Traditional as TradComponent>::pub_key(&self.trad)?,
        })
    }

    /// Both components back to keys that hold nothing; what they held is wiped as it is dropped.
    fn clear(&mut self) {
        self.mldsa = <A::MLDSA as MLDSAComponent>::zeroized();
        self.trad = <A::Traditional as TradComponent>::zeroized();
    }

    /// [`from_bytes`](PrivateKey::from_bytes) into a key the caller holds, so that the expanded
    /// ML-DSA key is computed where it will live. `sk` is cleared first and left so on an error.
    ///
    /// # Errors
    /// [`KeyDecodingError`] if `bytes` is not `A::SK_LEN` bytes, if the seed is all zero, or if
    /// the traditional key does not decode; and, with the `fips` feature, if the FIPS 140-3
    /// module refuses, which the message says.
    pub fn from_bytes_out(bytes: &[u8], sk: &mut Self) -> Result<(), KeyDecodingError> {
        sk.clear();
        let result = Self::decode_into(bytes, sk);
        if result.is_err() {
            sk.clear();
        }
        result
    }

    fn decode_into(bytes: &[u8], sk: &mut Self) -> Result<(), KeyDecodingError> {
        service_gate::admit_decoding(NOT_OPERATIONAL)?;
        if bytes.len() != A::SK_LEN {
            return Err(KeyDecodingError(
                "not the length of the algorithm's composite private key",
            ));
        }
        let (seed, trad) = bytes.split_at(MLDSA_SEED_LEN);
        // "The private key MUST be the 32-byte seed value (ξ) specified in Section 5.1 of
        // [FIPS.204]" (RFC 10073 Section 4); Section 3.2 step 3 expands it with
        // ML-DSA.KeyGen_internal, as `from_seed_out` does.
        let seed = KeyMaterial256::from_bytes_as_type(seed, KeyType::Seed)
            .map_err(|_| KeyDecodingError("the ML-DSA seed is not a usable seed"))?;
        <A::MLDSA as MLDSAComponent>::from_seed_out(&seed, &mut sk.mldsa).map_err(seed_error)?;
        <A::Traditional as TradComponent>::decode_private_key_out(trad, &mut sk.trad)
    }

    /// The encoding into `out`, which is `A::SK_LEN` bytes, and left as it was, zero, for a key
    /// that was never filled.
    fn write_encoding(&self, out: &mut [u8]) {
        // The components are filled and cleared together, so the seed says whether the key is.
        let Some(seed) = <A::MLDSA as MLDSAComponent>::seed(&self.mldsa) else {
            return;
        };
        if let Some((mldsa, trad)) = out.split_at_mut_checked(MLDSA_SEED_LEN) {
            mldsa.copy_from_slice(seed.ref_to_bytes());
            <A::Traditional as TradComponent>::encode_private_key(&self.trad, trad);
        }
    }
}

impl<A, const SK_LEN: usize> PrivateKey<SK_LEN> for CompositeMLDSAPrivateKey<A>
where
    A: CompositePrivateKeyLen<SK_LEN>,
{
    /// # Panics
    /// With the `fips` feature, if the FIPS 140-3 module refuses.
    fn encode(&self) -> [u8; SK_LEN] {
        let mut out = [0u8; SK_LEN];
        self.encode_out(&mut out);
        out
    }

    /// # Panics
    /// With the `fips` feature, if the FIPS 140-3 module refuses; `out` is then all zero.
    fn encode_out(&self, out: &mut [u8; SK_LEN]) -> usize {
        const { assert!(SK_LEN == A::SK_LEN) };
        service_gate::require_or_clear(A::ALG_NAME, out);
        out.fill(0);
        self.write_encoding(out);
        SK_LEN
    }

    /// The key `bytes` encodes: the ML-DSA key expanded from the seed and the traditional key
    /// decoded and validated as its algorithm decodes it.
    fn from_bytes(bytes: &[u8]) -> Result<Self, KeyDecodingError> {
        const { assert!(SK_LEN == A::SK_LEN) };
        let mut sk = Self::zeroized();
        Self::from_bytes_out(bytes, &mut sk)?;
        Ok(sk)
    }
}

impl<A: CompositeMLDSA> KeyPairGenerator for CompositeMLDSAPrivateKey<A> {
    type PublicKey = CompositeMLDSAPublicKey<A>;
    type Error = SignatureError;

    fn zeroized() -> Self {
        Self::zeroized()
    }

    /// RFC 10073 Section 3.1: "mldsaSeed = Random(32); (mldsaPK, mldsaSK) =
    /// ML-DSA.KeyGen_internal(mldsaSeed); (tradPK, tradSK) = Trad.KeyGen()", both components
    /// generated afresh, from `rng`, which must meet both algorithms' strength.
    fn generate_out(rng: &mut dyn RNG, sk: &mut Self) -> Result<(), SignatureError> {
        sk.clear();
        let result = service_gate::admit_signature()
            .and_then(|()| <A::MLDSA as MLDSAComponent>::generate_out(rng, &mut sk.mldsa))
            .and_then(|()| <A::Traditional as TradComponent>::generate_out(rng, &mut sk.trad));
        // Step 2: "if NOT (mldsaPK, mldsaSK) or NOT (tradPK, tradSK): output "Key generation
        // error"", which leaves no half-made key behind.
        if result.is_err() {
            sk.clear();
        }
        result
    }

    fn pub_key(&self) -> Result<CompositeMLDSAPublicKey<A>, SignatureError> {
        self.pub_key()
    }
}

impl<A: CompositeMLDSA> Clone for CompositeMLDSAPrivateKey<A> {
    fn clone(&self) -> Self {
        Self { mldsa: self.mldsa.clone(), trad: self.trad.clone() }
    }
}

/// Both components compared, the second whatever the first gave.
impl<A: CompositeMLDSA> PartialEq for CompositeMLDSAPrivateKey<A> {
    fn eq(&self, other: &Self) -> bool {
        (self.mldsa == other.mldsa) & (self.trad == other.trad)
    }
}

impl<A: CompositeMLDSA> Eq for CompositeMLDSAPrivateKey<A> {}

/// The key's type and algorithm, as its `Debug` shows them.
struct DebugName<A>(core::marker::PhantomData<A>);

impl<A: CompositeMLDSA> fmt::Display for DebugName<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CompositeMLDSAPrivateKey<{}>", A::ALG_NAME)
    }
}

impl<A: CompositeMLDSA> fmt::Debug for CompositeMLDSAPrivateKey<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let key_type = DebugName::<A>(core::marker::PhantomData);
        fmt_private_key(f, key_type, &self.mldsa, &self.trad)
    }
}
