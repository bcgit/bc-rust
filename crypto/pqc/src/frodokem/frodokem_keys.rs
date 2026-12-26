//! FrodoKEM public and private keys, in the encodings of Section 8.1, step 10.

use crate::frodokem::frodokem::{
    CLONE_WIPE_ROWS, CLONE_WIPE_WORDS, COMPARE_WIPE_WORDS, DECODE_PAIR_WIPE_ROWS,
    DECODE_PAIR_WIPE_WORDS, DECODE_WIPE_WORDS, ENCODE_PAIR_WIPE_ROWS, ENCODE_PAIR_WIPE_WORDS,
    ENCODE_WIPE_WORDS,
};
use crate::frodokem::params::{
    FrodoKEM976AESParams, FrodoKEM976SHAKEParams, FrodoKEM1344AESParams, FrodoKEM1344SHAKEParams,
    FrodoKEMParams, PrivateKeyLen, PublicKeyLen, eFrodoKEM976AESParams, eFrodoKEM976SHAKEParams,
    eFrodoKEM1344AESParams, eFrodoKEM1344SHAKEParams,
};
use crate::frodokem_common::keys::PublicKeyInner;
use crate::frodokem_common::{NBAR, WipeGuard, service_gate};
use crate::key_id::fmt_private_key;
use bouncycastle_core::errors::{KEMError, KeyDecodingError, KeyMaterialError};
use bouncycastle_core::traits::{PrivateKey, PublicKey};
use bouncycastle_utils::ct::{Condition, ct_eq_bytes, value_barrier};
use bouncycastle_utils::secret::Secret;
use core::fmt;
use core::fmt::{Debug, Display, Formatter};

/// FrodoKEM-976-SHAKE public key.
pub type FrodoKEM976SHAKEPublicKey = FrodoKEMPublicKey<FrodoKEM976SHAKEParams>;
/// FrodoKEM-976-SHAKE private key.
pub type FrodoKEM976SHAKEPrivateKey = FrodoKEMPrivateKey<FrodoKEM976SHAKEParams>;
/// FrodoKEM-1344-SHAKE public key.
pub type FrodoKEM1344SHAKEPublicKey = FrodoKEMPublicKey<FrodoKEM1344SHAKEParams>;
/// FrodoKEM-1344-SHAKE private key.
pub type FrodoKEM1344SHAKEPrivateKey = FrodoKEMPrivateKey<FrodoKEM1344SHAKEParams>;
/// eFrodoKEM-976-SHAKE public key.
#[allow(non_camel_case_types)]
pub type eFrodoKEM976SHAKEPublicKey = FrodoKEMPublicKey<eFrodoKEM976SHAKEParams>;
/// eFrodoKEM-976-SHAKE private key.
#[allow(non_camel_case_types)]
pub type eFrodoKEM976SHAKEPrivateKey = FrodoKEMPrivateKey<eFrodoKEM976SHAKEParams>;
/// eFrodoKEM-1344-SHAKE public key.
#[allow(non_camel_case_types)]
pub type eFrodoKEM1344SHAKEPublicKey = FrodoKEMPublicKey<eFrodoKEM1344SHAKEParams>;
/// eFrodoKEM-1344-SHAKE private key.
#[allow(non_camel_case_types)]
pub type eFrodoKEM1344SHAKEPrivateKey = FrodoKEMPrivateKey<eFrodoKEM1344SHAKEParams>;

/// FrodoKEM-976-AES public key.
pub type FrodoKEM976AESPublicKey = FrodoKEMPublicKey<FrodoKEM976AESParams>;
/// FrodoKEM-976-AES private key.
pub type FrodoKEM976AESPrivateKey = FrodoKEMPrivateKey<FrodoKEM976AESParams>;
/// FrodoKEM-1344-AES public key.
pub type FrodoKEM1344AESPublicKey = FrodoKEMPublicKey<FrodoKEM1344AESParams>;
/// FrodoKEM-1344-AES private key.
pub type FrodoKEM1344AESPrivateKey = FrodoKEMPrivateKey<FrodoKEM1344AESParams>;
/// eFrodoKEM-976-AES public key.
#[allow(non_camel_case_types)]
pub type eFrodoKEM976AESPublicKey = FrodoKEMPublicKey<eFrodoKEM976AESParams>;
/// eFrodoKEM-976-AES private key.
#[allow(non_camel_case_types)]
pub type eFrodoKEM976AESPrivateKey = FrodoKEMPrivateKey<eFrodoKEM976AESParams>;
/// eFrodoKEM-1344-AES public key.
#[allow(non_camel_case_types)]
pub type eFrodoKEM1344AESPublicKey = FrodoKEMPublicKey<eFrodoKEM1344AESParams>;
/// eFrodoKEM-1344-AES private key.
#[allow(non_camel_case_types)]
pub type eFrodoKEM1344AESPrivateKey = FrodoKEMPrivateKey<eFrodoKEM1344AESParams>;

/// A FrodoKEM public key, 𝑝𝑘 = 𝑠𝑒𝑒𝑑A ‖ 𝑏, with its hash 𝑝𝑘ℎ, which is computed once, where the
/// key is decoded or generated, and is no part of the encoding.
///
/// The parameter set fixes every length, so `P` is the only type parameter; the [`PublicKey`]
/// impl is generic over the encoded length and bound through [`PublicKeyLen`], which lets the
/// length be inferred from `P`.
pub struct FrodoKEMPublicKey<P: FrodoKEMParams> {
    /// 𝑠𝑒𝑒𝑑A ‖ 𝑏, with the encoding, hash and `Debug` the low-memory module's public key shares.
    pub(in crate::frodokem) inner: PublicKeyInner<P>,
}

impl<P: FrodoKEMParams> FrodoKEMPublicKey<P> {
    /// The all-zero key: a destination for [`Self::from_bytes_out`], and what key generation
    /// fills. Not a key until it has been filled.
    pub fn zeroized() -> Self {
        Self { inner: PublicKeyInner::zeroized() }
    }

    /// Decodes `bytes`, 𝑠𝑒𝑒𝑑A ‖ 𝑏, into `pk`, which the caller holds, so that the key (`P::PK_LEN`
    /// bytes, 15 632 or 21 520) is written where it lies rather than returned by value as
    /// [`PublicKey::from_bytes`] returns it. Every byte string of `P::PK_LEN` bytes is a public
    /// key, so only the length is refused; `pk` is then left all zero.
    pub fn from_bytes_out(bytes: &[u8], pk: &mut Self) -> Result<(), KeyDecodingError> {
        if let Err(refused) = service_gate::admit_public_key_decoding() {
            pk.clear();
            return Err(refused);
        }
        if bytes.len() != P::PK_LEN {
            pk.clear();
            return Err(KeyDecodingError("Provided key bytes are the incorrect length"));
        }
        pk.decode_into(bytes);
        Ok(())
    }

    /// Back to the all-zero key.
    fn clear(&mut self) {
        self.inner.clear();
    }

    /// 𝑠𝑒𝑒𝑑A ‖ 𝑏 into `out`, which is `P::PK_LEN` long.
    fn encode_into(&self, out: &mut [u8]) {
        self.inner.encode_into(out);
    }

    /// The inverse of [`Self::encode_into`].
    fn decode_into(&mut self, bytes: &[u8]) {
        self.inner.decode_into(bytes);
    }
}

impl<P: FrodoKEMParams> Clone for FrodoKEMPublicKey<P> {
    fn clone(&self) -> Self {
        Self { inner: self.inner.clone() }
    }
}

impl<P: FrodoKEMParams + PublicKeyLen<PK_LEN>, const PK_LEN: usize> PublicKey<PK_LEN>
    for FrodoKEMPublicKey<P>
{
    fn encode(&self) -> [u8; PK_LEN] {
        let mut out = [0u8; PK_LEN];
        self.encode_into(&mut out);
        out
    }

    fn encode_out(&self, out: &mut [u8; PK_LEN]) -> usize {
        self.encode_into(out);
        PK_LEN
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self, KeyDecodingError> {
        service_gate::admit_public_key_decoding()?;
        if bytes.len() != PK_LEN {
            return Err(KeyDecodingError("Provided key bytes are the incorrect length"));
        }
        let mut pk = Self::zeroized();
        pk.decode_into(bytes);
        Ok(pk)
    }
}

impl<P: FrodoKEMParams> PartialEq for FrodoKEMPublicKey<P> {
    fn eq(&self, other: &Self) -> bool {
        self.inner == other.inner
    }
}

impl<P: FrodoKEMParams> Eq for FrodoKEMPublicKey<P> {}

/// The key's type, its parameter set and the identifier its private key shows: a 20-byte XOR
/// fold of the 𝑝𝑘ℎ the key holds, or `no key` for the all-zero key. No hash is run for it.
impl<P: FrodoKEMParams> Debug for FrodoKEMPublicKey<P> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        self.inner.fmt_debug(f, "FrodoKEMPublicKey")
    }
}

impl<P: FrodoKEMParams> Display for FrodoKEMPublicKey<P> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        Debug::fmt(self, f)
    }
}

/// A FrodoKEM private key, 𝑠𝑘 = 𝑠 ‖ 𝑠𝑒𝑒𝑑A ‖ 𝑏 ‖ S^T ‖ 𝑝𝑘ℎ: the public key, the matrix S as its
/// transpose with signed 16-bit coefficients, the hash of the public key, which the public key
/// holds, and 𝑠, the value the shared secret is derived from when a ciphertext is rejected.
pub struct FrodoKEMPrivateKey<P: FrodoKEMParams> {
    /// 𝑠, returned through the shared secret derivation in place of 𝑘′ on rejection.
    pub(in crate::frodokem) s: Secret<P::Sec>,
    /// 𝑠𝑒𝑒𝑑A ‖ 𝑏, and 𝑝𝑘ℎ = SHAKE(𝑠𝑒𝑒𝑑A ‖ 𝑏, 𝑙𝑒𝑛𝑠𝑒𝑐).
    pub(in crate::frodokem) pk: FrodoKEMPublicKey<P>,
    /// S^T, 𝑛̅ rows of 𝑛.
    pub(in crate::frodokem) S_T: Secret<P::SmallMatrix>,
}

impl<P: FrodoKEMParams> FrodoKEMPrivateKey<P> {
    /// The all-zero key: the key
    /// [`KeyPairGenerator::generate_out`](bouncycastle_core::traits::KeyPairGenerator::generate_out),
    /// [`KeyPairFromSeed::from_seed_out`](bouncycastle_core::traits::KeyPairFromSeed::from_seed_out)
    /// and [`Self::from_bytes_out`] write into, so that 𝑠 and S^T are written where they will live
    /// and never moved. Until one of them fills it, [`pk`](Self::pk) and decapsulation are refused
    /// ([`KeyMaterialError::ActingOnZeroizedKey`]).
    ///
    /// # 🚨 Security Considerations 🚨
    ///
    /// The encoding of this key is not refused, having no error to give: it is the all-zero
    /// private key, which anyone can compute. Do not store or send the key of a generation or a
    /// decoding that failed.
    pub fn zeroized() -> Self {
        Self { s: Secret::new(), pk: FrodoKEMPublicKey::zeroized(), S_T: Secret::new() }
    }

    /// The public key this private key holds; refused with
    /// [`KeyMaterialError::ActingOnZeroizedKey`] for a key never filled, whose all-zero public
    /// key would hide nothing encapsulated to it.
    pub fn pk(&self) -> Result<&FrodoKEMPublicKey<P>, KEMError> {
        self.check_filled()?;
        Ok(&self.pk)
    }

    /// Whether the key holds a key. 𝑝𝑘ℎ says so: it is a SHAKE256 output, all zero only in the
    /// state [`zeroized`](Self::zeroized) makes and the `_out` constructors leave on an error.
    /// Key generation writes 𝑝𝑘ℎ last; decoding and copying write it with the public key, and
    /// nothing they do after that can fail, so a key partly written is never taken as filled.
    fn is_filled(&self) -> bool {
        self.pk.inner.pkh.as_ref().iter().any(|&b| b != 0)
    }

    /// [`KeyMaterialError::ActingOnZeroizedKey`] unless the key has been generated or decoded.
    pub(in crate::frodokem) fn check_filled(&self) -> Result<(), KEMError> {
        if self.is_filled() { Ok(()) } else { Err(KeyMaterialError::ActingOnZeroizedKey.into()) }
    }

    /// Back to the all-zero key, the secret fields wiped.
    pub(in crate::frodokem) fn clear(&mut self) {
        self.s.zeroize();
        self.pk.clear();
        self.S_T.zeroize();
    }

    /// Decodes `bytes`, the encoding of Section 8.1 step 10, into `sk`, which the caller holds,
    /// so that no copy of 𝑠 and S^T is left behind by a move; [`PrivateKey::from_bytes`]
    /// returns the key by value, and so may. `sk` is cleared first and left so on an error.
    ///
    /// Refuses `bytes` of the wrong length, and a key whose stored 𝑝𝑘ℎ is not the hash of the
    /// public key it holds (compared in constant time). The coefficients of S^T are taken as they
    /// are: any 16-bit value is accepted.
    pub fn from_bytes_out(bytes: &[u8], sk: &mut Self) -> Result<(), KeyDecodingError> {
        let _wipe = WipeGuard::<P::Row, 0, DECODE_WIPE_WORDS>::new();
        Self::from_bytes_out_body(bytes, sk)
    }

    /// [`Self::from_bytes_out`]'s body. Never inlined, so that what it leaves lies below the
    /// entry point's frame, which wipes it.
    #[inline(never)]
    pub(in crate::frodokem) fn from_bytes_out_body(
        bytes: &[u8],
        sk: &mut Self,
    ) -> Result<(), KeyDecodingError> {
        sk.clear();
        service_gate::admit_decoding()?;
        if bytes.len() != P::SK_LEN {
            return Err(KeyDecodingError("Provided key bytes are the incorrect length"));
        }
        let (s, rest) = bytes.split_at(P::SEC_LEN);
        let (pk, rest) = rest.split_at(P::PK_LEN);
        let (S_T, pkh) = rest.split_at(const { 2 * P::n * NBAR });

        sk.pk.decode_into(pk);
        if !ct_eq_bytes(pkh, sk.pk.inner.pkh.as_ref()) {
            sk.clear();
            return Err(KeyDecodingError(
                "Corrupted private key: the stored public key hash is not the hash of the public key",
            ));
        }
        sk.s.as_mut().copy_from_slice(s);
        for (coeff, bytes) in sk.S_T.as_mut().iter_mut().zip(S_T.as_chunks::<2>().0) {
            *coeff = i16::from_le_bytes(*bytes);
        }
        Ok(())
    }

    /// 𝑠 ‖ 𝑠𝑒𝑒𝑑A ‖ 𝑏 ‖ S^T ‖ 𝑝𝑘ℎ into `out`, which is `P::SK_LEN` long. Each coefficient of S^T
    /// is a signed 16-bit integer in the little-endian byte order (Section 8.1, step 10).
    fn encode_into(&self, out: &mut [u8]) {
        debug_assert_eq!(out.len(), P::SK_LEN);
        let (s, rest) = out.split_at_mut(P::SEC_LEN);
        let (pk, rest) = rest.split_at_mut(P::PK_LEN);
        let (S_T, pkh) = rest.split_at_mut(const { 2 * P::n * NBAR });
        s.copy_from_slice(self.s.as_ref());
        self.pk.encode_into(pk);
        for (bytes, &coeff) in S_T.chunks_exact_mut(2).zip(self.S_T.as_ref()) {
            bytes.copy_from_slice(&coeff.to_le_bytes());
        }
        pkh.copy_from_slice(self.pk.inner.pkh.as_ref());
    }
}

impl<P: FrodoKEMParams> FrodoKEMPrivateKey<P> {
    /// [`Clone::clone`]'s body. Never inlined, so that what it leaves lies below the entry
    /// point's frame, which wipes it.
    #[inline(never)]
    fn clone_body(&self) -> Self {
        Self { s: self.s.clone(), pk: self.pk.clone(), S_T: self.S_T.clone() }
    }

    /// [`PrivateKey::encode_out`]'s body, never inlined for the same reason.
    #[inline(never)]
    fn encode_out_body(&self, out: &mut [u8]) {
        service_gate::require_or_clear(out);
        self.encode_into(out);
    }

    /// [`PrivateKey::encode`]'s body: the encoding it returns, which its entry point returns in
    /// turn. Never inlined for the same reason: its frame, and any copy of the encoding made in
    /// it, lies below the entry point's frame, where the wipe covers it.
    #[inline(never)]
    fn encode_body<const SK_LEN: usize>(&self) -> [u8; SK_LEN] {
        service_gate::require();
        let mut out = [0u8; SK_LEN];
        self.encode_into(&mut out);
        out
    }

    /// [`PrivateKey::from_bytes`]'s body: the key it returns, as [`Self::encode_body`] returns its
    /// encoding.
    #[inline(never)]
    fn from_bytes_body(bytes: &[u8]) -> Result<Self, KeyDecodingError> {
        let mut sk = Self::zeroized();
        Self::from_bytes_out_body(bytes, &mut sk)?;
        Ok(sk)
    }

    /// [`PartialEq::eq`]'s body: field by field in constant time, never inlined for the same
    /// reason.
    #[inline(never)]
    pub(in crate::frodokem) fn eq_body(&self, other: &Self) -> bool {
        let mut diff = 0u32;
        for (&a, &b) in self.S_T.as_ref().iter().zip(other.S_T.as_ref()) {
            diff = value_barrier(diff | (a ^ b) as u16 as u32);
        }
        let mut equal = Condition::<u32>::is_zero(diff).to_bool();
        equal &= ct_eq_bytes(self.s.as_ref(), other.s.as_ref());
        equal &= self.pk == other.pk;
        equal &= ct_eq_bytes(self.pk.inner.pkh.as_ref(), other.pk.inner.pkh.as_ref());
        equal
    }
}

/// A copy, made under a wipe of the stack the copying used; the copy returned is the caller's.
impl<P: FrodoKEMParams> Clone for FrodoKEMPrivateKey<P> {
    fn clone(&self) -> Self {
        let _wipe = WipeGuard::<P::Row, CLONE_WIPE_ROWS, CLONE_WIPE_WORDS>::new();
        self.clone_body()
    }
}

impl<P: FrodoKEMParams + PrivateKeyLen<SK_LEN>, const SK_LEN: usize> PrivateKey<SK_LEN>
    for FrodoKEMPrivateKey<P>
{
    /// Returns the encoding by value, made under a wipe of the stack the encoding used; what the
    /// caller does with it after is the caller's.
    /// [`encode_out`](PrivateKey::encode_out) writes into a buffer the caller holds.
    ///
    /// # Panics
    /// With the `fips` feature, if the FIPS 140-3 module is not operational:
    /// `bouncycastle-fips`'s `power_on_self_tests()`, called first, reports that as an `Err`.
    fn encode(&self) -> [u8; SK_LEN] {
        let _wipe = WipeGuard::<P::Row, ENCODE_PAIR_WIPE_ROWS, ENCODE_PAIR_WIPE_WORDS>::new();
        self.encode_body()
    }

    /// Writes the encoding under a wipe of the stack the encoding used.
    ///
    /// # Panics
    /// With the `fips` feature, if the FIPS 140-3 module is not operational:
    /// `bouncycastle-fips`'s `power_on_self_tests()`, called first, reports that as an `Err`.
    fn encode_out(&self, out: &mut [u8; SK_LEN]) -> usize {
        let _wipe = WipeGuard::<P::Row, 0, ENCODE_WIPE_WORDS>::new();
        self.encode_out_body(out);
        SK_LEN
    }

    /// Returns the key by value, decoded under a wipe of the stack the decoding used; what the
    /// caller does with it after is the caller's.
    /// [`FrodoKEMPrivateKey::from_bytes_out`] decodes into a key the caller holds.
    fn from_bytes(bytes: &[u8]) -> Result<Self, KeyDecodingError> {
        let _wipe = WipeGuard::<P::Row, DECODE_PAIR_WIPE_ROWS, DECODE_PAIR_WIPE_WORDS>::new();
        Self::from_bytes_body(bytes)
    }
}

impl<P: FrodoKEMParams> PartialEq for FrodoKEMPrivateKey<P> {
    /// Field by field in constant time, under a wipe of the stack the comparison used.
    fn eq(&self, other: &Self) -> bool {
        let _wipe = WipeGuard::<P::Row, 0, COMPARE_WIPE_WORDS>::new();
        self.eq_body(other)
    }
}

impl<P: FrodoKEMParams> Eq for FrodoKEMPrivateKey<P> {}

/// The key's type and an identifier of its public key (a 20-byte XOR fold of 𝑝𝑘ℎ), or
/// `no key` for a key never filled; nothing of the private key.
impl<P: FrodoKEMParams> Debug for FrodoKEMPrivateKey<P> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        fmt_private_key(
            f,
            format_args!("FrodoKEMPrivateKey<{}>", P::ALG_NAME),
            self.pk.inner.pkh.as_ref(),
        )
    }
}

/// The same as `Debug`.
impl<P: FrodoKEMParams> Display for FrodoKEMPrivateKey<P> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        Debug::fmt(self, f)
    }
}

#[cfg(test)]
// Test code: a panic is how a test reports failure, and its indices, casts and arithmetic are on
// fixed values.
#[allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable
)]
mod tests {
    use crate::frodokem::frodokem::{FrodoKEM, Generate};
    use crate::frodokem::frodokem_keys::FrodoKEMPrivateKey;
    use crate::frodokem::params::{FrodoKEM976SHAKEParams, FrodoKEMParams};

    type P = FrodoKEM976SHAKEParams;

    fn key() -> FrodoKEMPrivateKey<P> {
        let randomness: [u8; <P as FrodoKEMParams>::KEYGEN_RND_LEN] =
            core::array::from_fn(|i| i as u8);
        let mut sk = FrodoKEMPrivateKey::<P>::zeroized();
        FrodoKEM::<P>::keygen_internal_out(&randomness, &mut sk, Generate);
        sk
    }

    /// A private key that differs only in its public key, or only in 𝑝𝑘ℎ, is a different key.
    /// Neither can be loaded through the public API, which checks 𝑝𝑘ℎ against the public key,
    /// so the fields are set here.
    #[test]
    fn eq_compares_the_public_key_and_pkh() {
        let sk = key();
        let mut other_pk = sk.clone();
        other_pk.pk.inner.b.as_mut()[0] ^= 1;
        assert!(other_pk != sk);
        let mut other_seed_a = sk.clone();
        other_seed_a.pk.inner.seed_A[0] ^= 1;
        assert!(other_seed_a != sk);
        let mut other_pkh = sk.clone();
        other_pkh.pk.inner.pkh.as_mut()[0] ^= 1;
        assert!(other_pkh != sk);
        assert!(sk.clone() == sk);
    }
}
