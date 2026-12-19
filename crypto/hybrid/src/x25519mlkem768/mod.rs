//! X25519MLKEM768, the hybrid key exchange of TLS 1.3 that combines ML-KEM-768 (FIPS 203)
//! with X25519 (RFC 7748), as a KEM (RFC 10024 Section 4).
//!
//! The three values RFC 10024 defines are the three values of a KEM:
//!
//! | | this module | RFC 10024 | octets |
//! |---|---|---|---|
//! | public key | [`X25519MLKEM768PublicKey`] | the client share: "the concatenation of the client's ML-KEM-768 encapsulation key and the client's X25519 ephemeral share" | 1184 + 32 |
//! | ciphertext | `[u8; CT_LEN]` | the server share: "the concatenation of an ML-KEM ciphertext returned from encapsulation to the client's encapsulation key and the server's ephemeral X25519 share" | 1088 + 32 |
//! | shared secret | `KeyMaterial<SS_LEN>` | "the concatenation of the ML-KEM shared secret and the X25519 shared secret" | 32 + 32 |
//!
//! The client generates a key pair and sends the public key; the server encapsulates to it
//! and sends the ciphertext; the client decapsulates. The parameter of both roles is
//! [`RawSharedSecret`]: what comes back is input to the TLS key schedule's HKDF and not a
//! key, since half of it is an X25519 output.
//!
//! # Usage Examples
//!
//! ```
//! use bouncycastle_core::kdf_params::RawSharedSecret;
//! use bouncycastle_core::kem_key::{DecapsulatingKey, EncapsulatingKey};
//! use bouncycastle_core::traits::{KeyPairGenerator, PublicKey};
//! use bouncycastle_hybrid::x25519mlkem768::{
//!     X25519MLKEM768PrivateKey, X25519MLKEM768PublicKey,
//! };
//! use bouncycastle_rng::DefaultRNG;
//!
//! let mut rng = DefaultRNG::default();
//! // The client: a key pair, and the key share it sends.
//! let (pk, sk) = X25519MLKEM768PrivateKey::generate(&mut rng).unwrap();
//! let client_share = pk.encode();
//!
//! // The server: the client's share checked as it is read, its own share and the secret.
//! let peer = X25519MLKEM768PublicKey::from_bytes(&client_share).unwrap();
//! let (server_share, server_secret) = peer.encaps(&mut rng, RawSharedSecret).unwrap();
//!
//! // The client: the same secret from the server's share.
//! let client_secret = sk.decaps(&server_share, RawSharedSecret).unwrap();
//! assert_eq!(client_secret, server_secret);
//! ```
//!
//! # Memory Usage
//!
//! The keys hold an ML-KEM-768 key and an X25519 key each, and an operation is the two
//! algorithms' own, one after the other: see [`bouncycastle_pqc::mlkem`]'s table. Nothing
//! is allocated.
//!
//! # 🚨 Security Considerations 🚨
//!
//! - The secret stands while either of its two halves' algorithms does, which is the point
//!   of the hybrid. The strength claimed for it, and typed on it, is 128 bits, X25519's:
//!   what holds whichever of the two that is.
//! - Key generation and encapsulation refuse an RNG below [`RNG_STRENGTH`], 192 bits,
//!   which is ML-KEM-768's requirement and more than the strength the secret claims.
//! - A key pair is for one exchange. Nothing here stops a second use, and the X25519 half
//!   gives no protection to a key that is reused against a peer who chooses its shares.
//! - The checks RFC 10024 requires are made here: "the server MUST perform the
//!   encapsulation key check described in Section 7.2 of \[NIST-FIPS-203\] on the client's
//!   encapsulation key", when the public key is read, and "the all-zero shared secret
//!   check for X25519", on both sides. A ciphertext of the wrong length is not a
//!   `[u8; CT_LEN]`. A TLS stack answers each of these with `illegal_parameter`.
//! - What is wiped: [`generate`](KeyPairGenerator::generate), the by-value `encaps` and
//!   `decaps` and a private key's `clone` overwrite the stack this module's own frames
//!   used once they return, and ML-KEM does the same below its entry points; the `_out`
//!   forms, [`generate_out`](KeyPairGenerator::generate_out) among them, stage nothing
//!   here and rely on the two algorithms. Where a caller keeps a returned key is the
//!   caller's. X25519's scalar multiplication leaves part of its field inversion on the
//!   stack (see [`bouncycastle_ec::x25519`]'s Security Considerations), which this module
//!   does not wipe. The sizes are measured for release builds on x86-64 and arm64 Linux
//!   and checked by `dev_scripts/check_mlkem_stack.sh`.
//! - A damaged ML-KEM half of a ciphertext is not reported: ML-KEM rejects implicitly, and
//!   the two sides are left with different secrets.

use core::fmt::{self, Debug, Display, Formatter};

use bouncycastle_core::agreement_key::AgreementKey;
use bouncycastle_core::errors::{KEMError, KeyAgreementError, KeyDecodingError};
use bouncycastle_core::hazmat::do_hazardous_operations;
use bouncycastle_core::kdf_params::RawSharedSecret;
use bouncycastle_core::kem_key::{DecapsulatingKey, EncapsulatingKey, KEMAlgorithm};
use bouncycastle_core::key_id::fmt_private_key;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{
    Algorithm, KEMDecapsulator, KEMEncapsulator, KeyPairGenerator, PublicKey, RNG,
};
use bouncycastle_ec::x25519::{self, X25519PrivateKey, X25519PublicKey};
use bouncycastle_pqc::mlkem::{
    MLKEM_SS_LEN, MLKEM768, MLKEM768_CT_LEN, MLKEM768_PK_LEN, MLKEM768PrivateKey,
    MLKEM768PublicKey, MLKEMPrivateKeyTrait, MLKEMPublicKeyTrait,
};
use bouncycastle_utils::secret::Secret;
use bouncycastle_utils::stack_wipe::in_wiped_frame;

/// The length of a public key, the client's key share: an ML-KEM-768 encapsulation key and
/// an X25519 public key.
pub const PK_LEN: usize = MLKEM768_PK_LEN + x25519::PK_LEN;
/// The length of a ciphertext, the server's key share: an ML-KEM-768 ciphertext and an
/// X25519 public key.
pub const CT_LEN: usize = MLKEM768_CT_LEN + x25519::PK_LEN;
/// The length of the shared secret: ML-KEM's and X25519's.
pub const SS_LEN: usize = MLKEM_SS_LEN + x25519::SS_LEN;

const _: () = assert!(PK_LEN == 1216 && CT_LEN == 1120 && SS_LEN == 64);

/// The strength an RNG must have to generate a key pair or to encapsulate: ML-KEM-768's,
/// which is above the 128 bits claimed for the secret.
pub const RNG_STRENGTH: SecurityStrength = MLKEM768::MAX_SECURITY_STRENGTH;

const _: () = assert!(
    RNG_STRENGTH as u8 >= <x25519::X25519 as Algorithm>::MAX_SECURITY_STRENGTH as u8
        && RNG_STRENGTH as u8 >= X25519MLKEM768::MAX_SECURITY_STRENGTH as u8
);

/// The X25519MLKEM768 algorithm, the TLS named group 4588 (0x11EC).
#[allow(non_camel_case_types)]
pub struct X25519MLKEM768;

impl Algorithm for X25519MLKEM768 {
    const ALG_NAME: &'static str = "X25519MLKEM768";
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_128bit;
}

impl KEMAlgorithm for X25519MLKEM768 {}

/// An X25519MLKEM768 public key: what a client sends as its key share.
#[derive(Clone, PartialEq, Eq)]
pub struct X25519MLKEM768PublicKey {
    mlkem: MLKEM768PublicKey,
    x25519: X25519PublicKey,
}

impl PublicKey<PK_LEN> for X25519MLKEM768PublicKey {
    fn encode(&self) -> [u8; PK_LEN] {
        let mut out = [0u8; PK_LEN];
        self.encode_out(&mut out);
        out
    }

    /// The ML-KEM-768 encapsulation key, then the X25519 public key.
    fn encode_out(&self, out: &mut [u8; PK_LEN]) -> usize {
        let (mlkem, x25519) = out.split_at_mut(MLKEM768_PK_LEN);
        if let (Ok(mlkem), Ok(x25519)) = (mlkem.try_into(), x25519.try_into()) {
            PublicKey::<MLKEM768_PK_LEN>::encode_out(&self.mlkem, mlkem);
            self.x25519.encode_out(x25519);
        }
        PK_LEN
    }

    /// Reads a key share, with ML-KEM's encapsulation key check (FIPS 203 Section 7.2): a
    /// share of another length, or whose ML-KEM half is not a canonical encoding, is
    /// refused.
    fn from_bytes(bytes: &[u8]) -> Result<Self, KeyDecodingError> {
        let (mlkem, x25519) = bytes
            .split_at_checked(MLKEM768_PK_LEN)
            .ok_or(KeyDecodingError("an X25519MLKEM768 public key is 1216 octets"))?;
        Ok(X25519MLKEM768PublicKey {
            mlkem: PublicKey::<MLKEM768_PK_LEN>::from_bytes(mlkem)?,
            x25519: X25519PublicKey::from_bytes(x25519)?,
        })
    }
}

impl Debug for X25519MLKEM768PublicKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        Display::fmt(self, f)
    }
}

impl Display for X25519MLKEM768PublicKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "X25519MLKEM768PublicKey {{ mlkem_pub_key_hash: {:x?}, x25519: {} }}",
            self.mlkem.compute_hash(),
            self.x25519
        )
    }
}

/// An X25519MLKEM768 private key: an ML-KEM-768 decapsulation key and an X25519 private
/// key, for one exchange. It has no encoding.
#[derive(PartialEq, Eq)]
pub struct X25519MLKEM768PrivateKey {
    mlkem: MLKEM768PrivateKey,
    x25519: X25519PrivateKey,
}

/// What the stack wipe overwrites after a key pair is generated by value, in 64-bit words: 8,256
/// bytes, for this module's own frames, ML-KEM and X25519 wiping below their own entry points. Both
/// private keys lie there at most 6,512 bytes below where the wipe starts on x86-64 and 6,576 on
/// arm64 (Linux; rustc 1.88.0, 1.100.0 and 1.97 nightly, and 1.88.0 and 1.100.1;
/// `dev_scripts/check_mlkem_stack.sh measure`).
const GENERATE_PAIR_WIPE_WORDS: usize = 1032;
/// The same for a copy of a private key: 4,224 bytes, over both keys at most 3,306 and 3,362 bytes
/// below.
const CLONE_WIPE_WORDS: usize = 528;
/// The same for an encapsulation by value: 3,136 bytes, over the shared secret and both its halves
/// at most 2,480 and 1,408 bytes below.
const ENCAPS_PAIR_WIPE_WORDS: usize = 392;
/// The same for a decapsulation by value: 256 bytes, over a depth of 144 and 192 bytes.
const DECAPS_PAIR_WIPE_WORDS: usize = 32;

impl Clone for X25519MLKEM768PrivateKey {
    fn clone(&self) -> Self {
        in_wiped_frame::<CLONE_WIPE_WORDS, _>(|| X25519MLKEM768PrivateKey {
            mlkem: self.mlkem.clone(),
            x25519: self.x25519.clone(),
        })
    }
}

/// The type and an identifier of the public key, and nothing of the private key.
impl Debug for X25519MLKEM768PrivateKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let mut public = [0u8; 32 + x25519::PK_LEN];
        let filled = match (self.mlkem.pk(), self.x25519.pub_key()) {
            (Ok(_), Ok(x25519)) => {
                let (hash, point) = public.split_at_mut(32);
                hash.copy_from_slice(self.mlkem.pk_hash());
                point.copy_from_slice(x25519.as_ref());
                true
            }
            _ => false,
        };
        fmt_private_key(f, "X25519MLKEM768PrivateKey", filled.then_some(&public[..]))
    }
}

/// An agreement's failure as a KEM's: the RNG's and the key material's as themselves, and
/// anything else as `otherwise`.
fn kem_error(error: KeyAgreementError, otherwise: KEMError) -> KEMError {
    match error {
        KeyAgreementError::RNGError(e) => KEMError::RNGError(e),
        KeyAgreementError::KeyMaterialError(e) => KEMError::KeyMaterialError(e),
        _ => otherwise,
    }
}

const X25519_KEYGEN_FAILED: KEMError = KEMError::KeyGenError("X25519 key generation failed");

impl KeyPairGenerator for X25519MLKEM768PrivateKey {
    type PublicKey = X25519MLKEM768PublicKey;
    type Error = KEMError;

    fn zeroized() -> Self {
        X25519MLKEM768PrivateKey {
            mlkem: MLKEM768PrivateKey::zeroized(),
            x25519: X25519PrivateKey::zeroized(),
        }
    }

    /// The ML-KEM-768 key pair, then the X25519 key pair, from `rng`; `sk` is left zeroized
    /// on an error.
    fn generate_out(rng: &mut dyn RNG, sk: &mut Self) -> Result<(), KEMError> {
        let generated = MLKEM768PrivateKey::generate_out(rng, &mut sk.mlkem).and_then(|()| {
            X25519PrivateKey::generate_out(rng, &mut sk.x25519)
                .map_err(|e| kem_error(e, X25519_KEYGEN_FAILED))
        });
        if generated.is_err() {
            *sk = Self::zeroized();
        }
        generated
    }

    fn generate(rng: &mut dyn RNG) -> Result<(X25519MLKEM768PublicKey, Self), KEMError> {
        in_wiped_frame::<GENERATE_PAIR_WIPE_WORDS, _>(|| {
            let mut sk = Self::zeroized();
            Self::generate_out(rng, &mut sk)?;
            let pk = sk.pub_key()?;
            Ok((pk, sk))
        })
    }

    fn pub_key(&self) -> Result<X25519MLKEM768PublicKey, KEMError> {
        Ok(X25519MLKEM768PublicKey {
            mlkem: self.mlkem.pk()?.clone(),
            x25519: self.x25519.pub_key().map_err(|e| kem_error(e, X25519_KEYGEN_FAILED))?,
        })
    }
}

/// `ss` as the ML-KEM secret then the X25519 secret (RFC 10024 Section 4.3), typed a shared secret
/// at the algorithm's strength.
fn concatenate(
    mlkem: &KeyMaterial<MLKEM_SS_LEN>,
    x25519: &KeyMaterial<{ x25519::SS_LEN }>,
    ss: &mut KeyMaterial<SS_LEN>,
) -> Result<(), KEMError> {
    let mut both = Secret::<[u8; SS_LEN]>::new();
    let (first, second) = both.split_at_mut(MLKEM_SS_LEN);
    let (Some(m), Some(x)) =
        (mlkem.ref_to_bytes().get(..MLKEM_SS_LEN), x25519.ref_to_bytes().get(..x25519::SS_LEN))
    else {
        return Err(KEMError::GenericError("a component secret of the wrong length"));
    };
    first.copy_from_slice(m);
    second.copy_from_slice(x);
    ss.set_bytes_as_type(&*both, KeyType::SharedSecret)?;
    do_hazardous_operations(ss, |ss| {
        ss.set_security_strength(X25519MLKEM768::MAX_SECURITY_STRENGTH)
    })?;
    Ok(())
}

/// The encapsulator an [`X25519MLKEM768PublicKey`] hands out: the server's side.
pub struct X25519MLKEM768Encapsulator<'k> {
    pk: &'k X25519MLKEM768PublicKey,
}

impl Algorithm for X25519MLKEM768Encapsulator<'_> {
    const ALG_NAME: &'static str = X25519MLKEM768::ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = X25519MLKEM768::MAX_SECURITY_STRENGTH;
}

impl X25519MLKEM768Encapsulator<'_> {
    fn encaps_into(
        &self,
        rng: &mut dyn RNG,
        ct: &mut [u8; CT_LEN],
        ss: &mut KeyMaterial<SS_LEN>,
    ) -> Result<(), KEMError> {
        let (ct_mlkem, ct_x25519) = ct.split_at_mut(MLKEM768_CT_LEN);
        let (Ok(ct_mlkem), Ok(ct_x25519)) = (
            <&mut [u8; MLKEM768_CT_LEN]>::try_from(ct_mlkem),
            <&mut [u8; x25519::PK_LEN]>::try_from(ct_x25519),
        ) else {
            return Err(KEMError::GenericError("a ciphertext of the wrong length"));
        };
        let mut ss_mlkem = KeyMaterial::<MLKEM_SS_LEN>::new();
        self.pk.mlkem.encaps_out(rng, (), ct_mlkem, &mut ss_mlkem)?;

        // The server's ephemeral X25519 key, whose public key is its share.
        let mut ephemeral = X25519PrivateKey::zeroized();
        X25519PrivateKey::generate_out(rng, &mut ephemeral)
            .map_err(|e| kem_error(e, X25519_KEYGEN_FAILED))?;
        let share = ephemeral.pub_key().map_err(|e| kem_error(e, X25519_KEYGEN_FAILED))?;
        // An all-zero X25519 output is refused by the agreement.
        let mut ss_x25519 = KeyMaterial::<{ x25519::SS_LEN }>::new();
        ephemeral.agree_out(&self.pk.x25519, RawSharedSecret, &mut ss_x25519).map_err(|e| {
            kem_error(e, KEMError::InvalidPublicKey("the X25519 share gives no shared secret"))
        })?;
        share.encode_out(ct_x25519);
        concatenate(&ss_mlkem, &ss_x25519, ss)
    }
}

impl KEMEncapsulator<CT_LEN, SS_LEN> for X25519MLKEM768Encapsulator<'_> {
    /// The ML-KEM encapsulation's randomness is drawn first, then the X25519 key's. `ct`
    /// and `ss` are zeroized first and left so on an error.
    fn encaps_out(
        &self,
        rng: &mut dyn RNG,
        ct: &mut [u8; CT_LEN],
        ss: &mut KeyMaterial<SS_LEN>,
    ) -> Result<usize, KEMError> {
        ct.fill(0);
        ss.zeroize();
        if let Err(e) = self.encaps_into(rng, ct, ss) {
            ct.fill(0);
            ss.zeroize();
            return Err(e);
        }
        Ok(CT_LEN)
    }

    fn encaps(&self, rng: &mut dyn RNG) -> Result<([u8; CT_LEN], KeyMaterial<SS_LEN>), KEMError> {
        in_wiped_frame::<ENCAPS_PAIR_WIPE_WORDS, _>(|| {
            let mut ct = [0u8; CT_LEN];
            let mut ss = KeyMaterial::new();
            self.encaps_out(rng, &mut ct, &mut ss)?;
            Ok((ct, ss))
        })
    }
}

impl EncapsulatingKey<RawSharedSecret, CT_LEN, SS_LEN> for X25519MLKEM768PublicKey {
    type Algorithm = X25519MLKEM768;
    type Encapsulator<'k> = X25519MLKEM768Encapsulator<'k>;

    fn create_encapsulator<'k>(
        &'k self,
        _params: RawSharedSecret,
    ) -> Result<Self::Encapsulator<'k>, KEMError> {
        Ok(X25519MLKEM768Encapsulator { pk: self })
    }
}

/// The decapsulator an [`X25519MLKEM768PrivateKey`] hands out: the client's side.
pub struct X25519MLKEM768Decapsulator<'k> {
    sk: &'k X25519MLKEM768PrivateKey,
}

impl Algorithm for X25519MLKEM768Decapsulator<'_> {
    const ALG_NAME: &'static str = X25519MLKEM768::ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = X25519MLKEM768::MAX_SECURITY_STRENGTH;
}

impl X25519MLKEM768Decapsulator<'_> {
    fn decaps_into(&self, ct: &[u8; CT_LEN], ss: &mut KeyMaterial<SS_LEN>) -> Result<(), KEMError> {
        let (ct_mlkem, ct_x25519) = ct.split_at(MLKEM768_CT_LEN);
        let Ok(ct_mlkem) = <&[u8; MLKEM768_CT_LEN]>::try_from(ct_mlkem) else {
            return Err(KEMError::DecapsulationFailed);
        };
        let mut ss_mlkem = KeyMaterial::<MLKEM_SS_LEN>::new();
        self.sk.mlkem.decaps_out(ct_mlkem, (), &mut ss_mlkem)?;
        let share = X25519PublicKey::from_bytes(ct_x25519)?;
        // An all-zero X25519 output is refused by the agreement.
        let mut ss_x25519 = KeyMaterial::<{ x25519::SS_LEN }>::new();
        self.sk
            .x25519
            .agree_out(&share, RawSharedSecret, &mut ss_x25519)
            .map_err(|e| kem_error(e, KEMError::DecapsulationFailed))?;
        concatenate(&ss_mlkem, &ss_x25519, ss)
    }
}

impl KEMDecapsulator<CT_LEN, SS_LEN> for X25519MLKEM768Decapsulator<'_> {
    /// `ss` is zeroized first and left so on an error: a key that is not filled, or an
    /// X25519 share that gives no shared secret, which is
    /// [`KEMError::DecapsulationFailed`].
    fn decaps_out(
        &self,
        ct: &[u8; CT_LEN],
        ss: &mut KeyMaterial<SS_LEN>,
    ) -> Result<usize, KEMError> {
        ss.zeroize();
        if let Err(e) = self.decaps_into(ct, ss) {
            ss.zeroize();
            return Err(e);
        }
        Ok(SS_LEN)
    }

    fn decaps(&self, ct: &[u8; CT_LEN]) -> Result<KeyMaterial<SS_LEN>, KEMError> {
        in_wiped_frame::<DECAPS_PAIR_WIPE_WORDS, _>(|| {
            let mut ss = KeyMaterial::new();
            self.decaps_out(ct, &mut ss)?;
            Ok(ss)
        })
    }
}

impl DecapsulatingKey<RawSharedSecret, CT_LEN, SS_LEN> for X25519MLKEM768PrivateKey {
    type Algorithm = X25519MLKEM768;
    type Decapsulator<'k> = X25519MLKEM768Decapsulator<'k>;

    fn create_decapsulator<'k>(
        &'k self,
        _params: RawSharedSecret,
    ) -> Result<Self::Decapsulator<'k>, KEMError> {
        Ok(X25519MLKEM768Decapsulator { sk: self })
    }
}
