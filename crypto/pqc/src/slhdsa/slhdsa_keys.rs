//! SLH-DSA public and private keys (FIPS 205, Figures 15 and 16), and their encodings.

#![allow(non_snake_case)]

use crate::key_id::fmt_private_key;
use crate::slhdsa::params::{PrivateKeyLen, PublicKeyLen, SLHDSAParams};
use crate::slhdsa::params::{
    SLHDSA_SHA2_128fParams, SLHDSA_SHA2_128sParams, SLHDSA_SHA2_192fParams, SLHDSA_SHA2_192sParams,
    SLHDSA_SHA2_256fParams, SLHDSA_SHA2_256sParams,
};
use crate::slhdsa::params::{
    SLHDSA_SHAKE_128fParams, SLHDSA_SHAKE_128sParams, SLHDSA_SHAKE_192fParams,
    SLHDSA_SHAKE_192sParams, SLHDSA_SHAKE_256fParams, SLHDSA_SHAKE_256sParams,
};
use bouncycastle_core::errors::{KeyDecodingError, KeyMaterialError, SignatureError};
use bouncycastle_core::traits::{PrivateKey, PublicKey};
use bouncycastle_utils::ct::ct_eq_bytes;
use bouncycastle_utils::secret::{Secret, ZeroizablePrimitive, zeroize_in_place};
use core::fmt::{self, Debug, Display, Formatter};

/// An SLH-DSA public key: PK.seed ∥ PK.root (FIPS 205, Figure 16), each 𝑛 bytes.
///
/// Decoding checks only the length, which is the public-key validation Section 3.1 requires.
/// `Debug` and `Display` show the parameter set and the identifier the private key shows, the
/// fold of PK.root.
pub struct SLHDSAPublicKey<P: SLHDSAParams> {
    /// PK.seed, the public seed.
    pub(in crate::slhdsa) PK_seed: P::Seed,
    /// PK.root, the root of the top XMSS tree.
    pub(in crate::slhdsa) PK_root: P::Seed,
}

/// An SLH-DSA private key: SK.seed ∥ SK.prf ∥ PK.seed ∥ PK.root (FIPS 205, Figure 15), each 𝑛
/// bytes. SK.seed and SK.prf are held in `Secret`s and wiped on drop. `Debug` and `Display` show
/// the parameter set and an identifier of the public key: an XOR fold to 20 bytes of
/// PK.root, or `no key` for a key whose PK.root is all zero.
///
/// Decoding checks only the length;
/// [`SLHDSATrait::keypair_consistency_check`](crate::slhdsa::SLHDSATrait::keypair_consistency_check)
/// checks that PK.root belongs to SK.seed and PK.seed.
pub struct SLHDSAPrivateKey<P: SLHDSAParams> {
    /// SK.seed, from which every WOTS+ and FORS secret value is derived.
    pub(in crate::slhdsa) SK_seed: Secret<P::Seed>,
    /// SK.prf, the key of PRF_msg.
    pub(in crate::slhdsa) SK_prf: Secret<P::Seed>,
    /// PK.seed and PK.root.
    pub(in crate::slhdsa) pk: SLHDSAPublicKey<P>,
}

impl<P: SLHDSAParams> SLHDSAPublicKey<P> {
    /// The all-zero key, for [`SLHDSATrait::keygen_out`](crate::slhdsa::SLHDSATrait::keygen_out)
    /// to write into. It is not a generated key, and until `keygen_out` fills it, it verifies
    /// nothing ([`KeyMaterialError::ActingOnZeroizedKey`]). Its encoding is not refused, the
    /// encoding methods having no error to give.
    ///
    /// The test is on PK.root, so a decoded key whose PK.root is all zero is refused in the same
    /// way; PK.root is a hash output, and no generated key has one.
    pub fn zeroized() -> Self {
        Self { PK_seed: P::Seed::ZEROED, PK_root: P::Seed::ZEROED }
    }

    /// [`KeyMaterialError::ActingOnZeroizedKey`] unless the key holds a key. PK.root says so: it
    /// is 𝑛 bytes of hash output in a generated key, and all zero in the state
    /// [`zeroized`](Self::zeroized) makes and `keygen_out` leaves on an error. PK.root is public,
    /// so the test need not be constant-time.
    pub(in crate::slhdsa) fn check_filled(&self) -> Result<(), SignatureError> {
        if self.PK_root.as_ref() == P::Seed::ZEROED.as_ref() {
            return Err(KeyMaterialError::ActingOnZeroizedKey.into());
        }
        Ok(())
    }

    /// Zeroes both fields.
    pub(in crate::slhdsa) fn clear(&mut self) {
        zeroize_in_place(&mut self.PK_seed);
        zeroize_in_place(&mut self.PK_root);
    }

    /// PK.seed ∥ PK.root into `out`, which is 2𝑛 bytes.
    fn encode_into(&self, out: &mut [u8]) {
        let (PK_seed, PK_root) = out.split_at_mut(P::n);
        PK_seed.copy_from_slice(self.PK_seed.as_ref());
        PK_root.copy_from_slice(self.PK_root.as_ref());
    }

    /// The key from the 2𝑛-byte `bytes`.
    fn decode(bytes: &[u8]) -> Self {
        let mut pk = Self::zeroized();
        pk.PK_seed.as_mut().copy_from_slice(&bytes[..P::n]);
        pk.PK_root.as_mut().copy_from_slice(&bytes[P::n..2 * P::n]);
        pk
    }
}

impl<P: SLHDSAParams> SLHDSAPrivateKey<P> {
    /// The all-zero key, for [`SLHDSATrait::keygen_out`](crate::slhdsa::SLHDSATrait::keygen_out)
    /// to write into, so that SK.seed and SK.prf are drawn where they will stay. It is not a
    /// generated key, and until `keygen_out` fills it, it makes no signer and signs nothing
    /// ([`KeyMaterialError::ActingOnZeroizedKey`]).
    ///
    /// # 🚨 Security Considerations 🚨
    ///
    /// The encoding of this key is not refused, the encoding methods having no error to give: it
    /// is the all-zero private key, which anyone can compute, and `keygen_out` also leaves it on
    /// an error. Do not store or send the encoding of a key whose generation failed.
    ///
    /// The test is on the PK.root the key carries, as for [`SLHDSAPublicKey::zeroized`].
    pub fn zeroized() -> Self {
        Self { SK_seed: Secret::new(), SK_prf: Secret::new(), pk: SLHDSAPublicKey::zeroized() }
    }

    /// [`KeyMaterialError::ActingOnZeroizedKey`] unless the key holds a key, by the PK.root it
    /// carries; see [`SLHDSAPublicKey::check_filled`].
    pub(in crate::slhdsa) fn check_filled(&self) -> Result<(), SignatureError> {
        self.pk.check_filled()
    }

    /// Zeroes all four fields.
    pub(in crate::slhdsa) fn clear(&mut self) {
        self.SK_seed.zeroize();
        self.SK_prf.zeroize();
        self.pk.clear();
    }
}

impl<P: SLHDSAParams> Clone for SLHDSAPublicKey<P> {
    fn clone(&self) -> Self {
        Self { PK_seed: self.PK_seed, PK_root: self.PK_root }
    }
}

impl<P: SLHDSAParams> Clone for SLHDSAPrivateKey<P> {
    fn clone(&self) -> Self {
        Self { SK_seed: self.SK_seed.clone(), SK_prf: self.SK_prf.clone(), pk: self.pk.clone() }
    }
}

impl<P: SLHDSAParams> PartialEq for SLHDSAPublicKey<P> {
    fn eq(&self, other: &Self) -> bool {
        // `&`, not `&&`, so that the time does not depend on which field differs.
        ct_eq_bytes(self.PK_seed.as_ref(), other.PK_seed.as_ref())
            & ct_eq_bytes(self.PK_root.as_ref(), other.PK_root.as_ref())
    }
}
impl<P: SLHDSAParams> Eq for SLHDSAPublicKey<P> {}

impl<P: SLHDSAParams> PartialEq for SLHDSAPrivateKey<P> {
    fn eq(&self, other: &Self) -> bool {
        // Constant-time over all four fields: `Secret`'s comparison is, and `&` does not
        // short-circuit.
        (self.SK_seed == other.SK_seed) & (self.SK_prf == other.SK_prf) & (self.pk == other.pk)
    }
}
impl<P: SLHDSAParams> Eq for SLHDSAPrivateKey<P> {}

/// The key's type, its parameter set and the identifier its private key shows: an XOR fold to 20
/// bytes of PK.root, or `no key` for a key whose PK.root is all zero.
impl<P: SLHDSAParams> Debug for SLHDSAPublicKey<P> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        fmt_private_key(f, format_args!("SLHDSAPublicKey<{}>", P::ALG_NAME), self.PK_root.as_ref())
    }
}

/// The same as `Debug`.
impl<P: SLHDSAParams> Display for SLHDSAPublicKey<P> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        Debug::fmt(self, f)
    }
}

impl<P: SLHDSAParams> Debug for SLHDSAPrivateKey<P> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        fmt_private_key(
            f,
            format_args!("SLHDSAPrivateKey<{}>", P::ALG_NAME),
            self.pk.PK_root.as_ref(),
        )
    }
}

/// The same as `Debug`.
impl<P: SLHDSAParams> Display for SLHDSAPrivateKey<P> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        Debug::fmt(self, f)
    }
}

impl<P: PublicKeyLen<PK_LEN>, const PK_LEN: usize> PublicKey<PK_LEN> for SLHDSAPublicKey<P> {
    fn encode(&self) -> [u8; PK_LEN] {
        let mut out = [0u8; PK_LEN];
        self.encode_into(&mut out);
        out
    }

    fn encode_out(&self, out: &mut [u8; PK_LEN]) -> usize {
        out.fill(0);
        self.encode_into(out);
        PK_LEN
    }

    /// The key from its 2𝑛-byte encoding.
    ///
    /// # Errors
    /// [`KeyDecodingError`] if `bytes` is not 2𝑛 bytes long, the length check FIPS 205,
    /// Section 3.1 requires for public-key validation.
    fn from_bytes(bytes: &[u8]) -> Result<Self, KeyDecodingError> {
        if bytes.len() != PK_LEN {
            return Err(KeyDecodingError("SLH-DSA public key: wrong length"));
        }
        Ok(Self::decode(bytes))
    }
}

impl<P: PrivateKeyLen<SK_LEN>, const SK_LEN: usize> PrivateKey<SK_LEN> for SLHDSAPrivateKey<P> {
    fn encode(&self) -> [u8; SK_LEN] {
        let mut out = [0u8; SK_LEN];
        self.encode_out(&mut out);
        out
    }

    fn encode_out(&self, out: &mut [u8; SK_LEN]) -> usize {
        out.fill(0);
        #[cfg(feature = "fips")]
        crate::slhdsa::self_test::assert_encodable();
        let n = P::n;
        out[..n].copy_from_slice(self.SK_seed.as_ref());
        out[n..2 * n].copy_from_slice(self.SK_prf.as_ref());
        self.pk.encode_into(&mut out[2 * n..]);
        SK_LEN
    }

    /// The key from its 4𝑛-byte encoding.
    ///
    /// # Errors
    /// [`KeyDecodingError`] if `bytes` is not 4𝑛 bytes long.
    fn from_bytes(bytes: &[u8]) -> Result<Self, KeyDecodingError> {
        if bytes.len() != SK_LEN {
            return Err(KeyDecodingError("SLH-DSA private key: wrong length"));
        }
        let n = P::n;
        let mut sk = Self::zeroized();
        sk.SK_seed.as_mut().copy_from_slice(&bytes[..n]);
        sk.SK_prf.as_mut().copy_from_slice(&bytes[n..2 * n]);
        sk.pk = SLHDSAPublicKey::decode(&bytes[2 * n..]);
        Ok(sk)
    }
}

/// An SLH-DSA-SHA2-128s public key.
#[allow(non_camel_case_types)]
pub type SLHDSA_SHA2_128sPublicKey = SLHDSAPublicKey<SLHDSA_SHA2_128sParams>;
/// An SLH-DSA-SHA2-128f public key.
#[allow(non_camel_case_types)]
pub type SLHDSA_SHA2_128fPublicKey = SLHDSAPublicKey<SLHDSA_SHA2_128fParams>;
/// An SLH-DSA-SHA2-192s public key.
#[allow(non_camel_case_types)]
pub type SLHDSA_SHA2_192sPublicKey = SLHDSAPublicKey<SLHDSA_SHA2_192sParams>;
/// An SLH-DSA-SHA2-192f public key.
#[allow(non_camel_case_types)]
pub type SLHDSA_SHA2_192fPublicKey = SLHDSAPublicKey<SLHDSA_SHA2_192fParams>;
/// An SLH-DSA-SHA2-256s public key.
#[allow(non_camel_case_types)]
pub type SLHDSA_SHA2_256sPublicKey = SLHDSAPublicKey<SLHDSA_SHA2_256sParams>;
/// An SLH-DSA-SHA2-256f public key.
#[allow(non_camel_case_types)]
pub type SLHDSA_SHA2_256fPublicKey = SLHDSAPublicKey<SLHDSA_SHA2_256fParams>;
/// An SLH-DSA-SHAKE-128s public key.
#[allow(non_camel_case_types)]
pub type SLHDSA_SHAKE_128sPublicKey = SLHDSAPublicKey<SLHDSA_SHAKE_128sParams>;
/// An SLH-DSA-SHAKE-128f public key.
#[allow(non_camel_case_types)]
pub type SLHDSA_SHAKE_128fPublicKey = SLHDSAPublicKey<SLHDSA_SHAKE_128fParams>;
/// An SLH-DSA-SHAKE-192s public key.
#[allow(non_camel_case_types)]
pub type SLHDSA_SHAKE_192sPublicKey = SLHDSAPublicKey<SLHDSA_SHAKE_192sParams>;
/// An SLH-DSA-SHAKE-192f public key.
#[allow(non_camel_case_types)]
pub type SLHDSA_SHAKE_192fPublicKey = SLHDSAPublicKey<SLHDSA_SHAKE_192fParams>;
/// An SLH-DSA-SHAKE-256s public key.
#[allow(non_camel_case_types)]
pub type SLHDSA_SHAKE_256sPublicKey = SLHDSAPublicKey<SLHDSA_SHAKE_256sParams>;
/// An SLH-DSA-SHAKE-256f public key.
#[allow(non_camel_case_types)]
pub type SLHDSA_SHAKE_256fPublicKey = SLHDSAPublicKey<SLHDSA_SHAKE_256fParams>;

/// An SLH-DSA-SHA2-128s private key.
#[allow(non_camel_case_types)]
pub type SLHDSA_SHA2_128sPrivateKey = SLHDSAPrivateKey<SLHDSA_SHA2_128sParams>;
/// An SLH-DSA-SHA2-128f private key.
#[allow(non_camel_case_types)]
pub type SLHDSA_SHA2_128fPrivateKey = SLHDSAPrivateKey<SLHDSA_SHA2_128fParams>;
/// An SLH-DSA-SHA2-192s private key.
#[allow(non_camel_case_types)]
pub type SLHDSA_SHA2_192sPrivateKey = SLHDSAPrivateKey<SLHDSA_SHA2_192sParams>;
/// An SLH-DSA-SHA2-192f private key.
#[allow(non_camel_case_types)]
pub type SLHDSA_SHA2_192fPrivateKey = SLHDSAPrivateKey<SLHDSA_SHA2_192fParams>;
/// An SLH-DSA-SHA2-256s private key.
#[allow(non_camel_case_types)]
pub type SLHDSA_SHA2_256sPrivateKey = SLHDSAPrivateKey<SLHDSA_SHA2_256sParams>;
/// An SLH-DSA-SHA2-256f private key.
#[allow(non_camel_case_types)]
pub type SLHDSA_SHA2_256fPrivateKey = SLHDSAPrivateKey<SLHDSA_SHA2_256fParams>;
/// An SLH-DSA-SHAKE-128s private key.
#[allow(non_camel_case_types)]
pub type SLHDSA_SHAKE_128sPrivateKey = SLHDSAPrivateKey<SLHDSA_SHAKE_128sParams>;
/// An SLH-DSA-SHAKE-128f private key.
#[allow(non_camel_case_types)]
pub type SLHDSA_SHAKE_128fPrivateKey = SLHDSAPrivateKey<SLHDSA_SHAKE_128fParams>;
/// An SLH-DSA-SHAKE-192s private key.
#[allow(non_camel_case_types)]
pub type SLHDSA_SHAKE_192sPrivateKey = SLHDSAPrivateKey<SLHDSA_SHAKE_192sParams>;
/// An SLH-DSA-SHAKE-192f private key.
#[allow(non_camel_case_types)]
pub type SLHDSA_SHAKE_192fPrivateKey = SLHDSAPrivateKey<SLHDSA_SHAKE_192fParams>;
/// An SLH-DSA-SHAKE-256s private key.
#[allow(non_camel_case_types)]
pub type SLHDSA_SHAKE_256sPrivateKey = SLHDSAPrivateKey<SLHDSA_SHAKE_256sParams>;
/// An SLH-DSA-SHAKE-256f private key.
#[allow(non_camel_case_types)]
pub type SLHDSA_SHAKE_256fPrivateKey = SLHDSAPrivateKey<SLHDSA_SHAKE_256fParams>;
