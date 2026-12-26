//! This module's FrodoKEM keys: the public key, in the specification's encoding and the same bytes
//! as `pqc::frodokem`'s, and the private key held, and encoded, as its seed.

use crate::frodokem_common::keys::PublicKeyInner;
use crate::frodokem_common::{SEED_A_LEN, WipeGuard, service_gate};
use crate::frodokem_lowmemory::frodokem::{
    CLONE_WIPE_WORDS, COMPARE_WIPE_WORDS, DECODE_PAIR_WIPE_ROWS, DECODE_PAIR_WIPE_WORDS,
    DECODE_WIPE_ROWS, DECODE_WIPE_WORDS, ENCODE_PAIR_WIPE_WORDS, ENCODE_WIPE_WORDS,
    FULL_ENCODE_PAIR_WIPE_ROWS, FULL_ENCODE_PAIR_WIPE_WORDS, FULL_ENCODE_WIPE_ROWS,
    FULL_ENCODE_WIPE_WORDS, FrodoKEM, PK_WIPE_ROWS, PK_WIPE_WORDS, SEED_WIPE_WORDS,
};
use crate::frodokem_lowmemory::params::{
    FrodoKEM976AESParams, FrodoKEM976SHAKEParams, FrodoKEM1344AESParams, FrodoKEM1344SHAKEParams,
    FrodoKEMParams, KeyGenRandomnessLen, PrivateKeyLen, PublicKeyLen, eFrodoKEM976AESParams,
    eFrodoKEM976SHAKEParams, eFrodoKEM1344AESParams, eFrodoKEM1344SHAKEParams,
};
use crate::key_id::fmt_private_key;
use bouncycastle_core::errors::{KEMError, KeyDecodingError, KeyMaterialError};
use bouncycastle_core::hazmat::do_hazardous_operations;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::traits::{PrivateKey, PublicKey};
use bouncycastle_utils::ct::ct_eq_bytes;
use bouncycastle_utils::secret::{Secret, ZeroizablePrimitive};
use core::fmt;
use core::fmt::{Debug, Display, Formatter};

/// FrodoKEM-976-SHAKE public key.
pub type FrodoKEM976SHAKEPublicKey = FrodoKEMPublicKey<FrodoKEM976SHAKEParams>;
/// FrodoKEM-976-SHAKE private key, held as its seed.
pub type FrodoKEM976SHAKESeedPrivateKey = FrodoKEMSeedPrivateKey<FrodoKEM976SHAKEParams>;
/// FrodoKEM-1344-SHAKE public key.
pub type FrodoKEM1344SHAKEPublicKey = FrodoKEMPublicKey<FrodoKEM1344SHAKEParams>;
/// FrodoKEM-1344-SHAKE private key, held as its seed.
pub type FrodoKEM1344SHAKESeedPrivateKey = FrodoKEMSeedPrivateKey<FrodoKEM1344SHAKEParams>;
/// eFrodoKEM-976-SHAKE public key.
#[allow(non_camel_case_types)]
pub type eFrodoKEM976SHAKEPublicKey = FrodoKEMPublicKey<eFrodoKEM976SHAKEParams>;
/// eFrodoKEM-976-SHAKE private key, held as its seed.
#[allow(non_camel_case_types)]
pub type eFrodoKEM976SHAKESeedPrivateKey = FrodoKEMSeedPrivateKey<eFrodoKEM976SHAKEParams>;
/// eFrodoKEM-1344-SHAKE public key.
#[allow(non_camel_case_types)]
pub type eFrodoKEM1344SHAKEPublicKey = FrodoKEMPublicKey<eFrodoKEM1344SHAKEParams>;
/// eFrodoKEM-1344-SHAKE private key, held as its seed.
#[allow(non_camel_case_types)]
pub type eFrodoKEM1344SHAKESeedPrivateKey = FrodoKEMSeedPrivateKey<eFrodoKEM1344SHAKEParams>;
/// FrodoKEM-976-AES public key.
pub type FrodoKEM976AESPublicKey = FrodoKEMPublicKey<FrodoKEM976AESParams>;
/// FrodoKEM-976-AES private key, held as its seed.
pub type FrodoKEM976AESSeedPrivateKey = FrodoKEMSeedPrivateKey<FrodoKEM976AESParams>;
/// FrodoKEM-1344-AES public key.
pub type FrodoKEM1344AESPublicKey = FrodoKEMPublicKey<FrodoKEM1344AESParams>;
/// FrodoKEM-1344-AES private key, held as its seed.
pub type FrodoKEM1344AESSeedPrivateKey = FrodoKEMSeedPrivateKey<FrodoKEM1344AESParams>;
/// eFrodoKEM-976-AES public key.
#[allow(non_camel_case_types)]
pub type eFrodoKEM976AESPublicKey = FrodoKEMPublicKey<eFrodoKEM976AESParams>;
/// eFrodoKEM-976-AES private key, held as its seed.
#[allow(non_camel_case_types)]
pub type eFrodoKEM976AESSeedPrivateKey = FrodoKEMSeedPrivateKey<eFrodoKEM976AESParams>;
/// eFrodoKEM-1344-AES public key.
#[allow(non_camel_case_types)]
pub type eFrodoKEM1344AESPublicKey = FrodoKEMPublicKey<eFrodoKEM1344AESParams>;
/// eFrodoKEM-1344-AES private key, held as its seed.
#[allow(non_camel_case_types)]
pub type eFrodoKEM1344AESSeedPrivateKey = FrodoKEMSeedPrivateKey<eFrodoKEM1344AESParams>;

/// A FrodoKEM public key, 𝑝𝑘 = 𝑠𝑒𝑒𝑑A ‖ 𝑏: the same encoding, and the same bytes for the same
/// key pair, as `pqc::frodokem`'s public key, of which it is this module's form. It holds its
/// hash 𝑝𝑘ℎ, which is computed once, where the key is decoded, or taken from the key
/// generation pass that made it, and is no part of the encoding.
pub struct FrodoKEMPublicKey<P: FrodoKEMParams> {
    /// 𝑠𝑒𝑒𝑑A ‖ 𝑏, with the encoding, hash and `Debug` the standard module's public key shares.
    pub(in crate::frodokem_lowmemory) inner: PublicKeyInner<P>,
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
            pk.inner.clear();
            return Err(refused);
        }
        if bytes.len() != P::PK_LEN {
            pk.inner.clear();
            return Err(KeyDecodingError("Provided key bytes are the incorrect length"));
        }
        pk.inner.decode_into(bytes);
        Ok(())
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
        self.inner.encode_into(&mut out);
        out
    }

    fn encode_out(&self, out: &mut [u8; PK_LEN]) -> usize {
        self.inner.encode_into(out);
        PK_LEN
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self, KeyDecodingError> {
        service_gate::admit_public_key_decoding()?;
        if bytes.len() != PK_LEN {
            return Err(KeyDecodingError("Provided key bytes are the incorrect length"));
        }
        let mut pk = Self::zeroized();
        pk.inner.decode_into(bytes);
        Ok(pk)
    }
}

impl<P: FrodoKEMParams> PartialEq for FrodoKEMPublicKey<P> {
    fn eq(&self, other: &Self) -> bool {
        self.inner == other.inner
    }
}

impl<P: FrodoKEMParams> Eq for FrodoKEMPublicKey<P> {}

/// The key's type, its parameter set and the identifier its private key shows, as
/// `pqc::frodokem`'s public key does: a 20-byte XOR fold of the 𝑝𝑘ℎ the key holds, or `no key`
/// for the all-zero key. No hash is run for it.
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

/// A FrodoKEM private key held as its seed, 𝑠 ‖ 𝑠𝑒𝑒𝑑𝑆𝐸 ‖ 𝑧 (Section 8.1, step 1), with the
/// 𝑠𝑒𝑒𝑑A and 𝑝𝑘ℎ derived from it; everything else is regenerated when it is used.
///
/// Its encoding ([`PrivateKey`]) is the seed: this library's own, not the specification's
/// private-key encoding, which [`encode_full_sk`](Self::encode_full_sk) gives. A seed key makes
/// the standard key of the same pair (`pqc::frodokem`'s `from_seed` with [`seed`](Self::seed)),
/// but a standard key cannot be made into a seed key: its encoding does not hold the seed.
///
/// The seed is key generation's randomness (ISO/IEC 18033-2:2006/Amd 2:2026, 14.6, step 1), which
/// no standard names as a private-key format. In a PKCS #8 `OneAsymmetricKey` under the ISO
/// identifiers the private key is the full encoding, 31 296 or 43 088 octets
/// (draft-ietf-lamps-frodokem-certificates-00, a draft: Section 6 and Appendix A), so a binding
/// carries [`encode_full_sk`](Self::encode_full_sk) and never the seed.
///
/// # 🚨 Security Considerations 🚨
///
/// Every byte string of the seed's length loads as a valid key, so a stored seed that has been
/// corrupted loads, silently, as a different key pair. Where the public key is stored as well,
/// check the pair after loading with `FrodoKEMTrait::keypair_consistency_check`.
pub struct FrodoKEMSeedPrivateKey<P: FrodoKEMParams> {
    /// 𝑠 ‖ 𝑠𝑒𝑒𝑑𝑆𝐸 ‖ 𝑧.
    pub(in crate::frodokem_lowmemory) seed: Secret<P::KeyGenRandomness>,
    /// 𝑠𝑒𝑒𝑑A = SHAKE(𝑧, 𝑙𝑒𝑛A).
    pub(in crate::frodokem_lowmemory) seed_A: [u8; SEED_A_LEN],
    /// 𝑝𝑘ℎ, the hash of the public key.
    pub(in crate::frodokem_lowmemory) pkh: P::Sec,
}

impl<P: FrodoKEMParams> FrodoKEMSeedPrivateKey<P> {
    /// The all-zero key, which the `_out` constructors write into. Until one of them fills it,
    /// [`pk`](Self::pk) and decapsulation are refused ([`KeyMaterialError::ActingOnZeroizedKey`]).
    ///
    /// # 🚨 Security Considerations 🚨
    ///
    /// The encoding of this key is not refused, having no error to give: it is the all-zero seed,
    /// which anyone can compute. Do not store or send the key of a generation or a decoding that
    /// failed.
    pub fn zeroized() -> Self {
        Self { seed: Secret::new(), seed_A: [0u8; SEED_A_LEN], pkh: P::Sec::ZEROED }
    }

    /// Whether the key holds a key. 𝑝𝑘ℎ says so: it is a SHAKE256 output, all zero only in the
    /// state [`zeroized`](Self::zeroized) makes and the `_out` constructors leave on an error.
    /// Every constructor writes 𝑝𝑘ℎ last, so a key partly written is never taken as filled.
    fn is_filled(&self) -> bool {
        self.pkh.as_ref().iter().any(|&b| b != 0)
    }

    /// [`KeyMaterialError::ActingOnZeroizedKey`] unless the key has been generated or decoded.
    pub(in crate::frodokem_lowmemory) fn check_filled(&self) -> Result<(), KEMError> {
        if self.is_filled() { Ok(()) } else { Err(KeyMaterialError::ActingOnZeroizedKey.into()) }
    }

    /// Back to the all-zero key, the seed wiped.
    pub(in crate::frodokem_lowmemory) fn clear(&mut self) {
        self.seed.zeroize();
        self.seed_A = [0u8; SEED_A_LEN];
        self.pkh = P::Sec::ZEROED;
    }

    /// The seed, 𝑠 ‖ 𝑠𝑒𝑒𝑑𝑆𝐸 ‖ 𝑧, typed [`KeyType::Seed`] at the parameter set's strength: what
    /// `from_seed`, of this module or of `pqc::frodokem`, takes to make this key pair. All zero
    /// for a key never filled.
    ///
    /// Returns the seed by value, made under a wipe of the stack the copying used; what the
    /// caller does with it after is the caller's.
    ///
    /// # Panics
    /// With the `fips` feature, if the FIPS 140-3 module is not operational:
    /// `bouncycastle-fips`'s `power_on_self_tests()`, called first, reports that as an `Err`.
    pub fn seed<const SEED_LEN: usize>(&self) -> KeyMaterial<SEED_LEN>
    where
        P: KeyGenRandomnessLen<SEED_LEN>,
    {
        let _wipe = WipeGuard::<P::Row, 0, SEED_WIPE_WORDS>::new();
        self.seed_body()
    }

    /// [`Self::seed`]'s body: the seed it returns, which its entry point returns in turn. Never
    /// inlined, so that its frame, and any copy of the seed made in it, lies below the entry
    /// point's frame, where the wipe covers it.
    // The `expect` below cannot fire. `set_bytes_as_type` fails only on a source longer than the
    // key material: both are `SEED_LEN` bytes, the length `KeyGenRandomnessLen` fixes for the
    // parameter set. `KeyType::Seed` is a fixed type it accepts. `set_security_strength` fails
    // only above the strength the bytes carry: a full seed of 64 bytes or more carries every
    // FrodoKEM strength, and `MAX_SECURITY_STRENGTH` is the parameter set's. `KeyMaterial` has no
    // infallible typed constructor to use instead.
    #[allow(clippy::expect_used)]
    #[inline(never)]
    fn seed_body<const SEED_LEN: usize>(&self) -> KeyMaterial<SEED_LEN>
    where
        P: KeyGenRandomnessLen<SEED_LEN>,
    {
        service_gate::require();
        let mut seed = KeyMaterial::<SEED_LEN>::new();
        // Inside the hazardous window the bytes are typed `Seed` even when all zero, and a full
        // seed of 64 bytes or more carries every FrodoKEM strength, so neither call can fail.
        do_hazardous_operations(&mut seed, |seed| {
            seed.set_bytes_as_type(self.seed.as_ref(), KeyType::Seed)?;
            seed.set_security_strength(P::MAX_SECURITY_STRENGTH)
        })
        .expect("a full FrodoKEM seed is typed Seed at the parameter set's strength");
        seed
    }

    /// The public key, regenerated from the seed through one key generation pass, a whole one per
    /// call, so a caller that needs it more than once keeps it; refused with
    /// [`KeyMaterialError::ActingOnZeroizedKey`] for a key never filled. The pass reads S^T, so
    /// it runs under a wipe of the stack it used; the public key returned is the caller's.
    pub fn pk(&self) -> Result<FrodoKEMPublicKey<P>, KEMError> {
        let _wipe = WipeGuard::<P::Row, PK_WIPE_ROWS, PK_WIPE_WORDS>::new();
        self.pk_body()
    }

    /// [`Self::pk`]'s body, as [`Self::seed_body`] is.
    #[inline(never)]
    fn pk_body(&self) -> Result<FrodoKEMPublicKey<P>, KEMError> {
        service_gate::admit()?;
        self.check_filled()?;
        Ok(FrodoKEM::<P>::derive_pk(self.seed.as_ref()))
    }

    /// The specification's encoding of this key pair's private key (Section 8.1, step 10), as
    /// `pqc::frodokem`'s private key encodes it, regenerated through one key generation pass.
    /// All zero for a key never filled.
    ///
    /// Returns the encoding by value, made under a wipe of the stack the encoding used; what the
    /// caller does with it after is the caller's.
    ///
    /// # Panics
    /// With the `fips` feature, if the FIPS 140-3 module is not operational:
    /// `bouncycastle-fips`'s `power_on_self_tests()`, called first, reports that as an `Err`.
    pub fn encode_full_sk<const FULL_SK_LEN: usize>(&self) -> [u8; FULL_SK_LEN]
    where
        P: PrivateKeyLen<FULL_SK_LEN>,
    {
        let _wipe =
            WipeGuard::<P::Row, FULL_ENCODE_PAIR_WIPE_ROWS, FULL_ENCODE_PAIR_WIPE_WORDS>::new();
        self.encode_full_sk_body()
    }

    /// [`Self::encode_full_sk`]'s body, as [`Self::seed_body`] is.
    #[inline(never)]
    fn encode_full_sk_body<const FULL_SK_LEN: usize>(&self) -> [u8; FULL_SK_LEN]
    where
        P: PrivateKeyLen<FULL_SK_LEN>,
    {
        let mut out = [0u8; FULL_SK_LEN];
        self.encode_full_sk_out_body(&mut out);
        out
    }

    /// [`encode_full_sk`](Self::encode_full_sk) into `out`, under a wipe of the stack the
    /// encoding used. Returns its length.
    ///
    /// # Panics
    /// With the `fips` feature, if the FIPS 140-3 module is not operational:
    /// `bouncycastle-fips`'s `power_on_self_tests()`, called first, reports that as an `Err`.
    pub fn encode_full_sk_out<const FULL_SK_LEN: usize>(&self, out: &mut [u8; FULL_SK_LEN]) -> usize
    where
        P: PrivateKeyLen<FULL_SK_LEN>,
    {
        let _wipe = WipeGuard::<P::Row, FULL_ENCODE_WIPE_ROWS, FULL_ENCODE_WIPE_WORDS>::new();
        self.encode_full_sk_out_body(out);
        FULL_SK_LEN
    }

    /// [`Self::encode_full_sk_out`]'s body. Never inlined, so that what it leaves lies below the
    /// entry point's frame, which wipes it.
    #[inline(never)]
    pub(in crate::frodokem_lowmemory) fn encode_full_sk_out_body(&self, out: &mut [u8]) {
        out.fill(0);
        service_gate::require();
        if self.is_filled() {
            FrodoKEM::<P>::encode_full_sk_into(self.seed.as_ref(), out);
        }
    }

    /// Decodes `bytes`, the seed, into `sk`, which the caller holds, so that no copy of it is
    /// left behind by a move; [`PrivateKey::from_bytes`] returns the key by value, and so may.
    /// Every seed of the right length is a key; 𝑠𝑒𝑒𝑑A and 𝑝𝑘ℎ are rebuilt through one key
    /// generation pass. `sk` is cleared first and left so on an error.
    pub fn from_bytes_out(bytes: &[u8], sk: &mut Self) -> Result<(), KeyDecodingError> {
        let _wipe = WipeGuard::<P::Row, DECODE_WIPE_ROWS, DECODE_WIPE_WORDS>::new();
        Self::from_bytes_out_body(bytes, sk)
    }

    /// [`Self::from_bytes_out`]'s body. Never inlined, so that what it leaves lies below the
    /// entry point's frame, which wipes it.
    #[inline(never)]
    fn from_bytes_out_body(bytes: &[u8], sk: &mut Self) -> Result<(), KeyDecodingError> {
        sk.clear();
        service_gate::admit_decoding()?;
        if bytes.len() != P::KEYGEN_RND_LEN {
            return Err(KeyDecodingError("Provided key bytes are the incorrect length"));
        }
        let pkh = FrodoKEM::<P>::keygen_pass(bytes, &mut sk.seed_A, None, None);
        sk.seed.as_mut().copy_from_slice(bytes);
        sk.pkh = pkh;
        Ok(())
    }
}

impl<P: FrodoKEMParams> FrodoKEMSeedPrivateKey<P> {
    /// [`Clone::clone`]'s body. Never inlined, so that what it leaves lies below the entry
    /// point's frame, which wipes it.
    #[inline(never)]
    fn clone_body(&self) -> Self {
        Self { seed: self.seed.clone(), seed_A: self.seed_A, pkh: self.pkh }
    }

    /// [`PrivateKey::encode_out`]'s body, never inlined for the same reason.
    #[inline(never)]
    fn encode_out_body(&self, out: &mut [u8]) {
        service_gate::require_or_clear(out);
        out.copy_from_slice(self.seed.as_ref());
    }

    /// [`PrivateKey::encode`]'s body: the encoding it returns, which its entry point returns in
    /// turn. Never inlined for the same reason: its frame, and any copy of the encoding made in
    /// it, lies below the entry point's frame, where the wipe covers it.
    #[inline(never)]
    fn encode_body<const SEED_LEN: usize>(&self) -> [u8; SEED_LEN] {
        service_gate::require();
        let mut out = [0u8; SEED_LEN];
        out.copy_from_slice(self.seed.as_ref());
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

    /// [`PartialEq::eq`]'s body, never inlined for the same reason as [`Self::clone_body`].
    #[inline(never)]
    fn eq_body(&self, other: &Self) -> bool {
        ct_eq_bytes(self.seed.as_ref(), other.seed.as_ref())
            & ct_eq_bytes(self.pkh.as_ref(), other.pkh.as_ref())
    }
}

/// A copy, made under a wipe of the stack the copying used; the copy returned is the caller's.
impl<P: FrodoKEMParams> Clone for FrodoKEMSeedPrivateKey<P> {
    fn clone(&self) -> Self {
        let _wipe = WipeGuard::<P::Row, 0, CLONE_WIPE_WORDS>::new();
        self.clone_body()
    }
}

/// The encoding is the seed, `P::KEYGEN_RND_LEN` bytes: this library's own.
impl<P: KeyGenRandomnessLen<SEED_LEN>, const SEED_LEN: usize> PrivateKey<SEED_LEN>
    for FrodoKEMSeedPrivateKey<P>
{
    /// The seed, 𝑠 ‖ 𝑠𝑒𝑒𝑑𝑆𝐸 ‖ 𝑧: not the standard's private-key encoding, which
    /// [`encode_full_sk`](FrodoKEMSeedPrivateKey::encode_full_sk) gives.
    ///
    /// Returns the encoding by value, made under a wipe of the stack the encoding used; what the
    /// caller does with it after is the caller's.
    /// [`encode_out`](PrivateKey::encode_out) writes into a buffer the caller holds.
    ///
    /// # Panics
    /// With the `fips` feature, if the FIPS 140-3 module is not operational:
    /// `bouncycastle-fips`'s `power_on_self_tests()`, called first, reports that as an `Err`.
    fn encode(&self) -> [u8; SEED_LEN] {
        let _wipe = WipeGuard::<P::Row, 0, ENCODE_PAIR_WIPE_WORDS>::new();
        self.encode_body()
    }

    /// Writes the encoding under a wipe of the stack the encoding used.
    ///
    /// # Panics
    /// With the `fips` feature, if the FIPS 140-3 module is not operational:
    /// `bouncycastle-fips`'s `power_on_self_tests()`, called first, reports that as an `Err`.
    fn encode_out(&self, out: &mut [u8; SEED_LEN]) -> usize {
        let _wipe = WipeGuard::<P::Row, 0, ENCODE_WIPE_WORDS>::new();
        self.encode_out_body(out);
        SEED_LEN
    }

    /// Returns the key by value, decoded under a wipe of the stack the decoding used; what the
    /// caller does with it after is the caller's.
    /// [`FrodoKEMSeedPrivateKey::from_bytes_out`] decodes into a key the caller holds.
    fn from_bytes(bytes: &[u8]) -> Result<Self, KeyDecodingError> {
        let _wipe = WipeGuard::<P::Row, DECODE_PAIR_WIPE_ROWS, DECODE_PAIR_WIPE_WORDS>::new();
        Self::from_bytes_body(bytes)
    }
}

impl<P: FrodoKEMParams> PartialEq for FrodoKEMSeedPrivateKey<P> {
    /// The seeds and 𝑝𝑘ℎ, in constant time, under a wipe of the stack the comparison used.
    fn eq(&self, other: &Self) -> bool {
        let _wipe = WipeGuard::<P::Row, 0, COMPARE_WIPE_WORDS>::new();
        self.eq_body(other)
    }
}

impl<P: FrodoKEMParams> Eq for FrodoKEMSeedPrivateKey<P> {}

/// The key's type and an identifier of its public key (a 20-byte XOR fold of 𝑝𝑘ℎ, as the
/// standard key of the same pair shows), or `no key` for a key never filled; nothing of the seed.
impl<P: FrodoKEMParams> Debug for FrodoKEMSeedPrivateKey<P> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        fmt_private_key(
            f,
            format_args!("FrodoKEMSeedPrivateKey<{}>", P::ALG_NAME),
            self.pkh.as_ref(),
        )
    }
}

/// The same as `Debug`.
impl<P: FrodoKEMParams> Display for FrodoKEMSeedPrivateKey<P> {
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
    use crate::frodokem_lowmemory::frodokem_keys::FrodoKEMSeedPrivateKey;
    use crate::frodokem_lowmemory::params::{FrodoKEM976SHAKEParams, FrodoKEMParams};

    type P = FrodoKEM976SHAKEParams;

    /// A seed key that differs only in its seed, with the same 𝑝𝑘ℎ, or only in 𝑝𝑘ℎ, is a different
    /// key. Neither can be loaded through the public API, which derives 𝑝𝑘ℎ from the seed, so the
    /// fields are set here.
    #[test]
    fn eq_compares_the_seed_and_pkh_each() {
        let seed: [u8; <P as FrodoKEMParams>::KEYGEN_RND_LEN] = core::array::from_fn(|i| i as u8);
        let mut sk = FrodoKEMSeedPrivateKey::<P>::zeroized();
        FrodoKEMSeedPrivateKey::from_bytes_out(&seed, &mut sk).unwrap();
        let mut other_seed = sk.clone();
        other_seed.seed.as_mut()[0] ^= 1;
        assert!(other_seed != sk);
        let mut other_pkh = sk.clone();
        other_pkh.pkh.as_mut()[0] ^= 1;
        assert!(other_pkh != sk);
        assert!(sk.clone() == sk);
    }
}
