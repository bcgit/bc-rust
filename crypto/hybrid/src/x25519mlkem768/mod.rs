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
//! # In the FIPS 140-3 module
//!
//! X25519MLKEM768 is allowed, and not an approved algorithm: it rests on ML-KEM, which is approved
//! (FIPS 140-3 IG D.S, Scenario 2, quoted in the `bouncycastle-fips` crate docs). X25519 is allowed
//! inside it only, with no security claimed. With the crate's `fips` feature:
//!
//! - Key generation, a private key's `pub_key`, the making of an encapsulator or a decapsulator and
//!   the one-shots wait for the self-test of [`bouncycastle_pqc::mlkem`], which the first of them
//!   runs, before anything is drawn from the RNG and whichever half would come first. A failure is
//!   `KEMError::SelfTestNotPassed`. A public key's decoding passes the module-wide gate.
//! - ML-KEM's key generation runs its pair-wise consistency test on the ML-KEM half.
//! - **The X25519 half has no self-test and no pair-wise consistency test**, and neither has the
//!   combination: none is required.
//! - The secret is input to an approved key combiner of the module, HKDF, or in TLS 1.3 that
//!   protocol's key schedule over it, and is used for nothing else.
//!
//! `bouncycastle_fips::approved` names it with the RNG restricted to an approved DRBG. See
//! [the crate docs](crate#features) for the gates.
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
//!   what holds whichever of the two that is. FIPS 140-3 IG D.S takes the strength claimed for
//!   the hybrid from ML-KEM, 192 bits for ML-KEM-768: the type claims less than that.
//! - Key generation and encapsulation refuse an RNG below [`RNG_STRENGTH`], 192 bits,
//!   which is ML-KEM-768's requirement and more than the strength the secret claims.
//! - A key pair is for one exchange. Nothing here stops a second use, and the X25519 half
//!   gives no protection to a key that is reused against a peer who chooses its shares.
//! - The checks RFC 10024 requires are made here: "the server MUST perform the
//!   encapsulation key check described in Section 7.2 of \[NIST-FIPS-203\] on the client's
//!   encapsulation key", when the public key is read, and "the all-zero shared secret
//!   check for X25519", on both sides. A ciphertext of the wrong length is not a
//!   `[u8; CT_LEN]`. A TLS stack answers each of these with `illegal_parameter`.
//! - What is wiped: key generation, encapsulation and decapsulation, by value and into the
//!   caller's buffers, and a private key's `clone` overwrite the stack this module's own
//!   frames used once they return, and ML-KEM and X25519 do the same below their entry
//!   points. The frames here keep their secrets (both halves of the shared secret, their
//!   concatenation and encapsulation's ephemeral X25519 key) in values that are zeroized
//!   when dropped, and the wipe is for what a compiler spills into a frame that calls the
//!   two algorithms. Where a caller keeps a returned key is the caller's. The sizes are
//!   set over the frames of release builds on x86-64 and arm64 Linux, and
//!   `dev_scripts/check_mlkem_stack.sh` checks them.
//! - A damaged ML-KEM half of a ciphertext is not reported: ML-KEM rejects implicitly, and
//!   the two sides are left with different secrets.

use core::fmt::{self, Debug, Display, Formatter};

use crate::key_id::fmt_private_key;
use crate::service_gate;
use bouncycastle_core::agreement_key::AgreementKey;
use bouncycastle_core::errors::{KEMError, KeyAgreementError, KeyDecodingError};
use bouncycastle_core::hazmat::do_hazardous_operations;
use bouncycastle_core::kdf_params::RawSharedSecret;
use bouncycastle_core::kem_key::{DecapsulatingKey, EncapsulatingKey, KEMAlgorithm};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{
    Algorithm, KEMDecapsulator, KEMEncapsulator, KeyPairGenerator, PublicKey, RNG,
};
use bouncycastle_ec::x25519::{self, X25519PrivateKey, X25519PublicKey};
use bouncycastle_pqc::mlkem::{
    MLKEM_SS_LEN, MLKEM768, MLKEM768_CT_LEN, MLKEM768_PK_LEN, MLKEM768PrivateKey,
    MLKEM768PublicKey, MLKEMPrivateKeyTrait,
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

/// What the decoding of a public key refuses with where the FIPS 140-3 module does.
const NOT_OPERATIONAL: &str = "X25519MLKEM768 cannot be used: the FIPS 140-3 module is in the \
     error state or its pre-operational self-tests have not passed";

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
    /// refused. The check hashes the key, so with the `fips` feature it passes the module-wide
    /// gate.
    fn from_bytes(bytes: &[u8]) -> Result<Self, KeyDecodingError> {
        service_gate::admit_decoding(NOT_OPERATIONAL)?;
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
        write!(f, "X25519MLKEM768PublicKey {{ mlkem: {}, x25519: {} }}", self.mlkem, self.x25519)
    }
}

/// An X25519MLKEM768 private key: an ML-KEM-768 decapsulation key and an X25519 private
/// key, for one exchange. It has no encoding.
#[derive(PartialEq, Eq)]
pub struct X25519MLKEM768PrivateKey {
    mlkem: MLKEM768PrivateKey,
    x25519: X25519PrivateKey,
}

/// What the stack wipe overwrites after a key pair is generated by value, in 64-bit words: 12,320
/// bytes.
///
/// The sizes for generation, encapsulation and decapsulation are each a quarter over the frames
/// under the wipe that are not ML-KEM's or X25519's, which wipe below their own entry points: the
/// closure's and those of `generate_cleared`, `encaps_cleared`, `decaps_cleared` and
/// `concatenate`, read from a release build of `dev_scripts/mlkem_stack_harness`, the greatest of
/// x86-64 and arm64 Linux under rustc 1.88.0, 1.100.0 and 1.97 nightly (arm64 from a cross
/// build, whose frames a native one's do not exceed). The quarter also stands for the frames
/// under them that nothing wipes: that of X25519's `agree_out`, whose wipe starts below it (80
/// bytes on x86-64, 96 on arm64), and under rustc 1.88.0 that of
/// `KeyMaterial::set_bytes_as_type`, called out of line with the shared secret (64).
///
/// `dev_scripts/check_mlkem_stack.sh` fails when a frame of `generate_cleared`, or of
/// `encaps_cleared` or `decaps_cleared` with `concatenate`'s, outgrows its `_out` size less the
/// quarter: its `measure` finds nothing left under those three wipes on x86-64, a least of 0,
/// which sizes nothing. It reads those frames alone: a closure's frame that grows, or a leaf's,
/// fails nothing until something is left under its wipe.
///
/// Here the frames are 9,856 bytes on arm64 and 9,792 on x86-64, and both private keys lie at
/// most 6,560 and 6,544 bytes below where the wipe starts (`dev_scripts/check_mlkem_stack.sh
/// measure`).
const GENERATE_PAIR_WIPE_WORDS: usize = 1540;
/// The same for a key pair generated into the caller's key: 4,544 bytes, over frames of 3,392
/// bytes on x86-64 and 3,408 on arm64. The arm64 frames were read before this crate had a `fips`
/// feature, so the size leaves 227 bytes more than the quarter for the module-wide gate there.
const GENERATE_WIPE_WORDS: usize = 568;
/// The same for an encapsulation into the caller's buffers: 832 bytes, over frames of 528 bytes on
/// arm64 and 560 on x86-64 (rustc 1.88.0, with the crates' `fips` features), which hold both
/// halves of the shared secret, their concatenation and the ephemeral X25519 key, each zeroized
/// when it is dropped. A byte of the X25519 share, which is public, lies at most 520 bytes below
/// on x86-64 and on arm64, under rustc 1.88.0: 650 with a quarter.
const ENCAPS_WIPE_WORDS: usize = 104;
/// The same for a decapsulation into the caller's buffer: 768 bytes, over frames of 432 bytes on
/// x86-64 (rustc 1.88.0, with this crate's `fips` feature; 288 without it) and 448 on arm64. The
/// arm64 frames were read before this crate had that feature, so the size leaves 166 bytes more
/// than the quarter for the module-wide gate there.
const DECAPS_WIPE_WORDS: usize = 96;
/// The same for a copy of a private key: 4,288 bytes, over both keys at most 3,306 bytes below on
/// x86-64 and 3,362 on arm64.
const CLONE_WIPE_WORDS: usize = 536;
/// The same for an encapsulation by value: 3,776 bytes, over frames of 2,976 bytes on arm64 and
/// 2,944 on x86-64. That is more than a quarter over what the check finds there: the shared
/// secret and both its halves lie at most 2,493 bytes below on x86-64 and 1,437 on arm64, and a
/// byte of the X25519 share, which the check cannot tell from a secret, 2,952 on x86-64 and,
/// under rustc 1.88.0, 2,968 on arm64.
const ENCAPS_PAIR_WIPE_WORDS: usize = 472;
/// The same for a decapsulation by value: 760 bytes, over frames of 608 bytes on arm64 and 528 on
/// x86-64. The shared secret lies at most 205 bytes below on arm64 and 157 on x86-64.
const DECAPS_PAIR_WIPE_WORDS: usize = 95;

impl Clone for X25519MLKEM768PrivateKey {
    fn clone(&self) -> Self {
        in_wiped_frame::<CLONE_WIPE_WORDS, _>(|| X25519MLKEM768PrivateKey {
            mlkem: self.mlkem.clone(),
            x25519: self.x25519.clone(),
        })
    }
}

/// The type and an identifier of the public key, and nothing of the private key: the XOR of the
/// identifiers the ML-KEM-768 and X25519 private keys show. It passes no gate of the `fips`
/// feature.
impl Debug for X25519MLKEM768PrivateKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        fmt_private_key(f, "X25519MLKEM768PrivateKey", &self.mlkem, &self.x25519)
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

impl X25519MLKEM768PrivateKey {
    /// [`KeyPairGenerator::generate_out`] without its wipe, for a caller that wipes.
    #[inline(never)]
    fn generate_cleared(rng: &mut dyn RNG, sk: &mut Self) -> Result<(), KEMError> {
        let generated = service_gate::admit_x25519mlkem768()
            .and_then(|()| MLKEM768PrivateKey::generate_out(rng, &mut sk.mlkem))
            .and_then(|()| {
                X25519PrivateKey::generate_out(rng, &mut sk.x25519)
                    .map_err(|e| kem_error(e, X25519_KEYGEN_FAILED))
            });
        if generated.is_err() {
            *sk = Self::zeroized();
        }
        generated
    }

    /// [`KeyPairGenerator::pub_key`] without this crate's gate, for a caller that has asked it.
    /// Inlined, so that it adds no frame below key generation's own: the wipe there is sized over
    /// that one.
    #[inline(always)]
    fn public_half(&self) -> Result<X25519MLKEM768PublicKey, KEMError> {
        Ok(X25519MLKEM768PublicKey {
            mlkem: self.mlkem.pk()?.clone(),
            x25519: self.x25519.pub_key().map_err(|e| kem_error(e, X25519_KEYGEN_FAILED))?,
        })
    }
}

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
        in_wiped_frame::<GENERATE_WIPE_WORDS, _>(|| Self::generate_cleared(rng, sk))
    }

    fn generate(rng: &mut dyn RNG) -> Result<(X25519MLKEM768PublicKey, Self), KEMError> {
        in_wiped_frame::<GENERATE_PAIR_WIPE_WORDS, _>(|| {
            let mut sk = Self::zeroized();
            Self::generate_cleared(rng, &mut sk)?;
            // Not `pub_key`, whose gate has just been asked, and whose frame would lie under this one.
            let pk = sk.public_half()?;
            Ok((pk, sk))
        })
    }

    fn pub_key(&self) -> Result<X25519MLKEM768PublicKey, KEMError> {
        service_gate::admit_x25519mlkem768()?;
        self.public_half()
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

    /// [`KEMEncapsulator::encaps_out`] without its wipe, for a caller that wipes, and that asks
    /// the FIPS 140-3 gate below the wipe: `admitted` is its answer, which is returned once the
    /// outputs are zeroized. One instance of this function is what
    /// `dev_scripts/check_mlkem_stack.sh` reads the frame of.
    #[inline(never)]
    fn encaps_cleared(
        &self,
        admitted: Result<(), KEMError>,
        rng: &mut dyn RNG,
        ct: &mut [u8; CT_LEN],
        ss: &mut KeyMaterial<SS_LEN>,
    ) -> Result<usize, KEMError> {
        ct.fill(0);
        ss.zeroize();
        if let Err(e) = admitted.and_then(|()| self.encaps_into(rng, ct, ss)) {
            ct.fill(0);
            ss.zeroize();
            return Err(e);
        }
        Ok(CT_LEN)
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
        in_wiped_frame::<ENCAPS_WIPE_WORDS, _>(|| {
            self.encaps_cleared(service_gate::check_kem(), rng, ct, ss)
        })
    }

    fn encaps(&self, rng: &mut dyn RNG) -> Result<([u8; CT_LEN], KeyMaterial<SS_LEN>), KEMError> {
        in_wiped_frame::<ENCAPS_PAIR_WIPE_WORDS, _>(|| {
            let mut ct = [0u8; CT_LEN];
            let mut ss = KeyMaterial::new();
            self.encaps_cleared(service_gate::check_kem(), rng, &mut ct, &mut ss)?;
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
        service_gate::admit_x25519mlkem768()?;
        Ok(X25519MLKEM768Encapsulator { pk: self })
    }

    // The provided one-shots would ask the gate of `create_encapsulator` in a frame above the
    // wipe, so both ask it here, below.
    fn encaps_out(
        &self,
        rng: &mut dyn RNG,
        _params: RawSharedSecret,
        ct: &mut [u8; CT_LEN],
        ss: &mut KeyMaterial<SS_LEN>,
    ) -> Result<usize, KEMError> {
        in_wiped_frame::<ENCAPS_WIPE_WORDS, _>(|| {
            X25519MLKEM768Encapsulator { pk: self }.encaps_cleared(
                service_gate::admit_x25519mlkem768(),
                rng,
                ct,
                ss,
            )
        })
    }

    fn encaps(
        &self,
        rng: &mut dyn RNG,
        _params: RawSharedSecret,
    ) -> Result<([u8; CT_LEN], KeyMaterial<SS_LEN>), KEMError> {
        in_wiped_frame::<ENCAPS_PAIR_WIPE_WORDS, _>(|| {
            let mut ct = [0u8; CT_LEN];
            let mut ss = KeyMaterial::new();
            X25519MLKEM768Encapsulator { pk: self }.encaps_cleared(
                service_gate::admit_x25519mlkem768(),
                rng,
                &mut ct,
                &mut ss,
            )?;
            Ok((ct, ss))
        })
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

    /// [`KEMDecapsulator::decaps_out`] without its wipe, for a caller that wipes; `admitted` is
    /// as [`X25519MLKEM768Encapsulator::encaps_cleared`]'s.
    #[inline(never)]
    fn decaps_cleared(
        &self,
        admitted: Result<(), KEMError>,
        ct: &[u8; CT_LEN],
        ss: &mut KeyMaterial<SS_LEN>,
    ) -> Result<usize, KEMError> {
        ss.zeroize();
        if let Err(e) = admitted.and_then(|()| self.decaps_into(ct, ss)) {
            ss.zeroize();
            return Err(e);
        }
        Ok(SS_LEN)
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
        in_wiped_frame::<DECAPS_WIPE_WORDS, _>(|| {
            self.decaps_cleared(service_gate::check_kem(), ct, ss)
        })
    }

    fn decaps(&self, ct: &[u8; CT_LEN]) -> Result<KeyMaterial<SS_LEN>, KEMError> {
        in_wiped_frame::<DECAPS_PAIR_WIPE_WORDS, _>(|| {
            let mut ss = KeyMaterial::new();
            self.decaps_cleared(service_gate::check_kem(), ct, &mut ss)?;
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
        service_gate::admit_x25519mlkem768()?;
        Ok(X25519MLKEM768Decapsulator { sk: self })
    }

    // As the public key's one-shots.
    fn decaps_out(
        &self,
        ct: &[u8; CT_LEN],
        _params: RawSharedSecret,
        ss: &mut KeyMaterial<SS_LEN>,
    ) -> Result<usize, KEMError> {
        in_wiped_frame::<DECAPS_WIPE_WORDS, _>(|| {
            X25519MLKEM768Decapsulator { sk: self }.decaps_cleared(
                service_gate::admit_x25519mlkem768(),
                ct,
                ss,
            )
        })
    }

    fn decaps(
        &self,
        ct: &[u8; CT_LEN],
        _params: RawSharedSecret,
    ) -> Result<KeyMaterial<SS_LEN>, KEMError> {
        in_wiped_frame::<DECAPS_PAIR_WIPE_WORDS, _>(|| {
            let mut ss = KeyMaterial::new();
            X25519MLKEM768Decapsulator { sk: self }.decaps_cleared(
                service_gate::admit_x25519mlkem768(),
                ct,
                &mut ss,
            )?;
            Ok(ss)
        })
    }
}
