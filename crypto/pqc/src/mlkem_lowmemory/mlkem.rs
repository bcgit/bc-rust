//! The ML-KEM algorithm over the seed-held private key.
//!
//! Beyond the core KEM traits this module adds `decaps_from_seed`, the `hazmat` module, and
//! [`MLKEMSeedPrivateKeyExpanded`]: a seed key derives 𝐭̂ inside every decapsulation (a key
//! generation's worth of work), the expanded key holds it, at 384𝑘 more bytes in memory and the
//! same 64-byte encoding on disk, and implements the same [`DecapsulatingKey`] role. The
//! pre-expanded 𝐀̂ of the [`pqc::mlkem`](crate::mlkem) module has no counterpart here: holding 𝐀̂ is what
//! this module exists to avoid.
//!
//! ```rust
//! use bouncycastle_pqc::mlkem_lowmemory::MLKEM768SeedPrivateKey;
//! use bouncycastle_core::traits::KeyPairGenerator;
//! use bouncycastle_rng::HashDRBG_SHA512;
//! use bouncycastle_core::kem_key::{DecapsulatingKey, EncapsulatingKey};
//! use bouncycastle_pqc::mlkem_lowmemory::{MLKEM768, MLKEM768SeedPrivateKeyExpanded, MLKEMTrait};
//!
//! let mut rng = HashDRBG_SHA512::new_from_os();
//! let (pk, sk) = MLKEM768SeedPrivateKey::generate(&mut rng).unwrap();
//! let sk_expanded = MLKEM768SeedPrivateKeyExpanded::from(&sk);
//!
//! let (ct, ss) = pk.encaps(&mut rng, ()).unwrap();
//! let ss1 = sk_expanded.decaps(&ct, ()).unwrap();
//! assert_eq!(ss, ss1);
//! ```

use crate::mlkem_common::aux_functions::sample_poly_CBD_out;
use crate::mlkem_common::polynomial::Polynomial;
use crate::mlkem_lowmemory::low_memory_helpers::{
    compress_u_row, compute_A_hat_dot_y_hat_out, compute_t_hat_dot_y_hat_row_out,
    unpack_ciphertext_u_row, unpack_ciphertext_v, unpack_t_hat_row,
};
use crate::mlkem_lowmemory::mlkem_keys::{
    MLKEMPrivateKeyInternalTrait, MLKEMPrivateKeyTrait, MLKEMPublicKey, MLKEMPublicKeyTrait,
    MLKEMSeedPrivateKey, MLKEMSeedPrivateKeyExpanded,
};
use crate::mlkem_lowmemory::params::{
    CiphertextLen, MLKEM512Params, MLKEM768Params, MLKEM1024Params, MLKEMParams, MLKEMParamsBase,
    PrivateKeyLen,
};
use bouncycastle_core::errors::{KEMError, RNGError};
use bouncycastle_core::hazmat::{do_hazardous_operations, finish_token};
use bouncycastle_core::kem_key::{DecapsulatingKey, EncapsulatingKey, KEMAlgorithm};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{
    Algorithm, AlgorithmOID, Hash, KEMDecapsulator, KEMEncapsulator, RNG, RNGExt, XOFSqueezer,
};
use bouncycastle_utils::ct::{conditional_copy_bytes, ct_eq_bytes, ct_eq_bytes_condition};
use bouncycastle_utils::secret::Secret;
use core::marker::PhantomData;
/*** Constants ***/

// The constants, names and hash aliases FIPS 203 fixes for every parameter set are shared with
// the other ML-KEM module and live in `pqc::mlkem_common`.
pub(in crate::mlkem_lowmemory) use crate::mlkem_common::{G, H, J, N, POLY_BYTES, q};
#[doc(inline)]
pub use crate::mlkem_common::{ML_KEM_512_NAME, ML_KEM_768_NAME, ML_KEM_1024_NAME};
#[doc(inline)]
pub use crate::mlkem_common::{MLKEM_RND_LEN, MLKEM_SEED_LEN, MLKEM_SS_LEN};

/* ML-KEM-512 params */

/// Length of the \[u8] holding an ML-KEM-512 public key.
pub const MLKEM512_PK_LEN: usize = MLKEM512Params::PK_LEN;
/// Length of the \[u8] holding an ML-KEM-512 seed-based private key.
pub const MLKEM512_SK_LEN: usize = MLKEM_SEED_LEN;
/// Length of the \[u8] holding a full ML-KEM-512 private key in the NIST encoding.
pub const MLKEM512_FULL_SK_LEN: usize = MLKEM512Params::FULL_SK_LEN;
/// Length of the \[u8] holding an ML-KEM-512 ciphertext.
pub const MLKEM512_CT_LEN: usize = MLKEM512Params::CT_LEN;

/*** internal derived values ***/

/* ML-KEM-768 params */

/// Length of the \[u8] holding an ML-KEM-768 public key.
pub const MLKEM768_PK_LEN: usize = MLKEM768Params::PK_LEN;
/// Length of the \[u8] holding an ML-KEM-768 seed-based private key.
pub const MLKEM768_SK_LEN: usize = MLKEM_SEED_LEN;
/// Length of the \[u8] holding a full ML-KEM-768 private key in the NIST encoding.
pub const MLKEM768_FULL_SK_LEN: usize = MLKEM768Params::FULL_SK_LEN;
/// Length of the \[u8] holding an ML-KEM-768 ciphertext.
pub const MLKEM768_CT_LEN: usize = MLKEM768Params::CT_LEN;

/* ML-KEM-1024 params */

/// Length of the \[u8] holding an ML-KEM-1024 public key.
pub const MLKEM1024_PK_LEN: usize = MLKEM1024Params::PK_LEN;
/// Length of the \[u8] holding an ML-KEM-1024 seed-based private key.
pub const MLKEM1024_SK_LEN: usize = MLKEM_SEED_LEN;
/// Length of the \[u8] holding a full ML-KEM-1024 private key in the NIST encoding.
pub const MLKEM1024_FULL_SK_LEN: usize = MLKEM1024Params::FULL_SK_LEN;
/// Length of the \[u8] holding an ML-KEM-1024 ciphertext.
pub const MLKEM1024_CT_LEN: usize = MLKEM1024Params::CT_LEN;

/*** Pub Types ***/

/// The ML-KEM-512 algorithm.
pub type MLKEM512 = MLKEM<MLKEM512Params>;

/// The ML-KEM-768 algorithm.
pub type MLKEM768 = MLKEM<MLKEM768Params>;

/// The ML-KEM-1024 algorithm.
pub type MLKEM1024 = MLKEM<MLKEM1024Params>;

impl<P: MLKEMParams> Algorithm for MLKEM<P> {
    const ALG_NAME: &'static str = P::ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = P::MAX_SECURITY_STRENGTH;
}

/// The OIDs NIST assigned in the Computer Security Objects Register: id-alg-ml-kem-512
/// { kems 1 }, id-alg-ml-kem-768 { kems 2 } and id-alg-ml-kem-1024 { kems 3 }. As with
/// [`Algorithm`], the values belong to the parameter set, so one impl covers all three.
impl<P: MLKEMParams> AlgorithmOID for MLKEM<P> {
    const OID: &'static [u32] = P::OID;
    const OID_DER: &'static [u8] = P::OID_DER;
}

impl<P: MLKEMParams> KEMAlgorithm for MLKEM<P> {}

/// The ML-KEM algorithm marker for one parameter set: [`MLKEM512`], [`MLKEM768`], [`MLKEM1024`].
/// It carries the metadata ([`Algorithm`], [`AlgorithmOID`]) and, through [`MLKEMTrait`], key
/// generation; encapsulation and decapsulation are methods of the keys ([`EncapsulatingKey`],
/// [`DecapsulatingKey`]), with the marker as the algorithm they name.
pub struct MLKEM<P: MLKEMParams> {
    _phantom: PhantomData<P>,
}

impl<P: MLKEMParams> MLKEM<P> {
    /// Performs the first step of key generation to transform the single provided seed into a set of internal intermediate seeds.
    ///
    /// Unlike other interfaces across the library that take an &impl KeyMaterial, this one
    /// specifically takes a 64-byte [`KeyMaterial512`] and checks that it has [`KeyType::Seed`] and
    /// the appropriate [`SecurityStrength`] for the requested ML-KEM parameter set.
    ///
    /// If you happen to have your seed in a larger KeyMaterial, you'll have to copy it into a
    /// correctly-sized [`KeyMaterial512`] using [`KeyMaterialTrait::truncate`].
    pub(in crate::mlkem_lowmemory) fn keygen_internal(
        seed: &KeyMaterial<64>,
    ) -> Result<(MLKEMPublicKey<P>, MLKEMSeedPrivateKey<P>), KEMError> {
        // The key derives the public key once, for its stored H(ek); this takes it rather than
        // deriving it again.
        MLKEMSeedPrivateKey::from_keymaterial_with_pk(seed).map(|(sk, pk)| (pk, sk))
    }

    /// Algorithm 14 K-PKE.Encrypt(ekPKE, 𝑚, 𝑟)
    /// Uses the encryption key to encrypt a plaintext message using the randomness 𝑟.
    /// Input: encryption key ekPKE ∈ 𝔹384𝑘+32 .
    /// Input: message 𝑚 ∈ 𝔹32 .
    /// Input: randomness 𝑟 ∈ 𝔹32 .
    /// Output: ciphertext 𝑐 ∈ 𝔹32(𝑑𝑢𝑘+𝑑𝑣).
    ///
    /// Into `ct`, which the caller holds. Everything derived from 𝑟 and 𝑚 on the way is held in
    /// a `Secret` of this frame, and so is wiped when it returns.
    fn pke_encrypt_out<const CT_LEN: usize>(
        t_hat_packed: &P::TPacked,
        rho: &[u8; 32],
        m: &[u8; 32],
        r: &[u8; 32],
        ct: &mut [u8; CT_LEN],
    ) {
        // 1: 𝑁 ← 0
        //  since the number of loops here is static; the N values can be hard-coded rather than using a counter

        // 2: 𝐭 ← ByteDecode12(ekPKE[0 ∶ 384𝑘])
        // 3: 𝜌 ← ekPKE[384𝑘 ∶ 384𝑘 + 32]
        // not necessary here because ek is already decoded

        // 19: 𝐮 ← NTT−1(𝐀_hat^⊺ ∘ 𝐲_hat) + 𝐞1
        // 22: 𝑐1 ← ByteEncode_𝑑𝑢(Compress_𝑑𝑢(𝐮))

        // 𝐲̂ is used at line 19 (every row of 𝐮 needs all 𝑘 coordinates) and at line 21 (one
        // coordinate per row of 𝐭̂). Holding it would cost 512𝑘 bytes (1 to 2 KB), so each
        // coordinate is sampled and transformed again where it is needed: 𝑘(𝑘 + 1) CBD samplings
        // and NTTs instead of 𝑘, which is 12 instead of 3 for ML-KEM-768. That is the trade this
        // module makes, memory over time.
        let mut u_i = Secret::<Polynomial>::new();
        for i in 0..P::k {
            compute_A_hat_dot_y_hat_out::<P>(rho, r, i, &mut u_i);

            let mut e1_i = Secret::<Polynomial>::new();
            sample_poly_CBD_out(r, (P::k + i) as u8, P::eta2, &mut e1_i);
            u_i.add(&e1_i);
            u_i.poly_reduce();

            compress_u_row::<P, CT_LEN>(&u_i, i, ct);
        }

        // 17: 𝑒2 ← SamplePolyCBD_𝜂2(PRF𝜂2 (𝑟, 𝑁))
        // 20: 𝜇 ← Decompress1(ByteDecode1(𝑚))
        // 21: 𝑣 ← NTT−1(𝐭_hat_T ∘ 𝐲_hat) + 𝑒2 + 𝜇
        // 23: 𝑐2 ← ByteEncode_𝑑𝑣(Compress_𝑑𝑣(𝑣))
        {
            // compute v, which is a single polynomial, but requires iterating over the vectors t_hat and y_hat
            let mut v = Secret::<Polynomial>::new();
            compute_t_hat_dot_y_hat_row_out::<P>(
                r,
                &unpack_t_hat_row(t_hat_packed.as_ref(), 0),
                /*row*/ 0,
                &mut v,
            );

            // `u_i` is spent: it holds each term 𝐭̂[𝑖] ∘ 𝐲̂[𝑖] in turn.
            for i in 1..P::k {
                compute_t_hat_dot_y_hat_row_out::<P>(
                    r,
                    &unpack_t_hat_row(t_hat_packed.as_ref(), i),
                    /*row*/ i,
                    &mut u_i,
                );
                v.add(&u_i);
            }

            // perform polynomial addition
            let mut e2 = Secret::<Polynomial>::new();
            sample_poly_CBD_out(r, 2 * P::k as u8, P::eta2, &mut e2);
            v.add(&e2);

            // 𝜇 is added as it is decoded, and not held.
            v.add_msg(m);

            v.poly_reduce();

            v.compress_poly::<P>(&mut ct[CT_LEN - (N * (P::dv as usize) / 8)..]);
        }
    }

    /// Algorithm 17 ML-KEM.Encaps_internal(ek, 𝑚)
    /// Uses the encapsulation key and randomness to generate a key and an associated ciphertext.
    /// Input: encapsulation key ek ∈ 𝔹384𝑘+32 .
    /// Input: randomness 𝑚 ∈ 𝔹32 .
    /// Output: shared secret key 𝐾 ∈ 𝔹32 .
    /// Output: ciphertext 𝑐 ∈ 𝔹32(𝑑𝑢𝑘+𝑑𝑣).
    ///
    /// Reachable from outside the module only through
    /// [`EncapsWithRandomness`](crate::mlkem_lowmemory::hazmat::EncapsWithRandomness), which carries the security
    /// notes on supplying `m`.
    ///
    /// Into `ct` and `K`, which the caller holds, so that no copy of 𝐾 is returned by value.
    pub(in crate::mlkem_lowmemory) fn encaps_internal_out<const CT_LEN: usize>(
        ek: &MLKEMPublicKey<P>,
        m: &[u8; 32],
        ct: &mut [u8; CT_LEN],
        K: &mut [u8; MLKEM_SS_LEN],
    ) {
        // 1: (𝐾, 𝑟) ← G(𝑚‖H(ek))
        //  ▷ derive shared secret key 𝐾 and randomness 𝑟. Both are secret: 𝑟 is read where the G
        //  output holds it, in a `Secret` of this frame.
        let mut g_out = Secret::<[u8; 64]>::new();
        {
            let mut g = G::new();
            g.do_update(m);
            g.do_update(&ek.compute_hash());
            // In place, not by the consuming final: a move would leave the secret input unwiped.
            let bytes_written = g.finish_into(&finish_token(), &mut *g_out);
            debug_assert_eq!(bytes_written, 64);
        }
        K.copy_from_slice(&g_out[..32]);
        // The range is 32 bytes, so the conversion cannot fail.
        let r: &[u8; 32] = g_out[32..64].try_into().unwrap();

        // 2: 𝑐 ← K-PKE.Encrypt(ek, 𝑚, 𝑟)
        //  ▷ encrypt 𝑚 using K-PKE with randomness 𝑟
        Self::pke_encrypt_out(ek.t_hat_packed(), ek.rho(), m, r, ct);
    }

    /// Algorithm 15 K-PKE.Decrypt(dkPKE, 𝑐)
    /// Uses the decryption key to decrypt a ciphertext
    /// Input: decryption key dkPKE ∈ 𝔹384𝑘.
    /// Input: ciphertext 𝑐 ∈ 𝔹32(𝑑𝑢𝑘+𝑑𝑣).
    /// Output: message 𝑚 ∈ 𝔹32 .
    ///
    /// Into `m`, which the caller holds: 𝑚 is an internal value (FIPS 203 Sec 3.3) that must not
    /// outlive the decapsulation, and the rows of 𝐬̂ and 𝑤 are held in `Secret`s of this frame.
    fn pke_decrypt_out<DK: MLKEMPrivateKeyInternalTrait<P>, const CT_LEN: usize>(
        dk: &DK,
        ct: &[u8; CT_LEN],
        m: &mut [u8; 32],
    ) {
        // 1: 𝑐1 ← 𝑐[0 ∶ 32𝑑𝑢𝑘]
        // 3: 𝐮′ ← Decompress_𝑑𝑢(ByteDecode_𝑑𝑢(𝑐1))

        // 5: 𝐬_hat ← ByteDecode12(dkPKE)
        //   Unnecessary here because they are re-computed row-by-row

        // first half of
        // 6: 𝑤 ← 𝑣′ − NTT−1(𝐬_hat^T ∘ NTT(𝐮′))
        let mut v1 = Secret::<Polynomial>::new();
        let mut s_hat_i = Secret::<Polynomial>::new();
        for i in 0..P::k {
            dk.compute_s_hat_row_out(i, &mut s_hat_i);
            {
                // 𝐮′ is the ciphertext's, so public.
                let mut u_prime_i = unpack_ciphertext_u_row::<P, CT_LEN>(i, ct);
                u_prime_i.ntt();
                s_hat_i.base_mult_montgomery(&u_prime_i);
            }
            s_hat_i.inv_ntt();
            if i == 0 {
                *v1 = *s_hat_i;
            } else {
                v1.add(&s_hat_i);
            }
        }

        // 2: 𝑐2 ← 𝑐[32𝑑𝑢𝑘 ∶ 32(𝑑𝑢𝑘 + 𝑑𝑣)]
        // 4: 𝑣′ ← Decompress_𝑑𝑣(ByteDecode_𝑑𝑣(𝑐2))
        // second half of
        // 6: 𝑤 ← 𝑣′ − NTT−1(𝐬_hat^T ∘ NTT(𝐮′))
        let mut w = Secret::<Polynomial>::new();
        *w = unpack_ciphertext_v::<P, CT_LEN>(ct);
        w.sub(&v1);
        w.poly_reduce();

        // 7: 𝑚 ← ByteEncode1(Compress1(𝑤))
        //   ▷ decode plaintext 𝑚 from polynomial 𝑤
        w.to_msg_out(m);
    }

    /// Algorithm 18 ML-KEM.Decaps_internal(dk, 𝑐)
    /// Uses the decapsulation key to produce a shared secret key from a ciphertext.
    /// Input: decapsulation key dk ∈ 𝔹768𝑘+96 .
    /// Input: ciphertext 𝑐 ∈ 𝔹32(𝑑𝑢𝑘+𝑑𝑣).
    /// Output: shared secret key 𝐾 ∈ 𝔹32 .
    ///
    /// Into `K`, which the caller holds; the intermediates are held in `Secret`s of this frame.
    fn decaps_internal_out<DK: MLKEMPrivateKeyInternalTrait<P>, const CT_LEN: usize>(
        dk: &DK,
        c: &[u8; CT_LEN],
        K: &mut [u8; MLKEM_SS_LEN],
    ) {
        // I have tried to keep this as clean as possible for correspondence with the FIPS,
        // but I have moved things around so that I can use unnamed scopes to limit how many
        // stack variables are alive at the same time.

        // 1: dkPKE ← dk[0 ∶ 384𝑘] ▷ extract (from KEM decaps key) the PKE decryption key
        // 2: ekPKE ← dk[384𝑘 ∶ 768𝑘 + 32] ▷ extract PKE encryption key
        // 3: ℎ ← dk[768𝑘 + 32 ∶ 768𝑘 + 64] ▷ extract hash of PKE encryption key
        // 4: 𝑧 ← dk[768𝑘 + 64 ∶ 768𝑘 + 96] ▷ extract implicit rejection value
        // Nothing to do since dk is already decoded.

        // 5: 𝑚′ ← K-PKE.Decrypt(dkPKE, 𝑐)
        let mut m_prime = Secret::<[u8; 32]>::new();
        Self::pke_decrypt_out(dk, c, &mut m_prime);

        // Compute the trial shared secret key
        // 6: (𝐾′, 𝑟′) ← G(𝑚′‖ℎ)̄
        // K' and r' are read where the G output holds them, in a `Secret`.
        let mut g_out: Secret<[u8; 64]> = Secret::new();
        {
            let mut g = G::new();
            g.do_update(&*m_prime);
            g.do_update(dk.pk_hash());
            // In place, not by the consuming final: a move would leave the secret input unwiped.
            let bytes_written = g.finish_into(&finish_token(), &mut *g_out);
            debug_assert_eq!(bytes_written, 64);
        }
        // The ranges are 32 bytes, so the conversions cannot fail.
        let K_prime: &[u8; MLKEM_SS_LEN] = g_out[..32].try_into().unwrap();
        let r_prime: &[u8; 32] = g_out[32..64].try_into().unwrap();

        // 7: 𝐾_bar ← J(𝑧‖𝑐)
        //   Compute the rejection sampling key.
        //   Note to future optimizers: this needs to be computed outside of the if at line 9 below
        //   because if its computation is conditional on the Fujisaki-Okamoto check failing, then
        //   there will be a timing difference between success and failure.
        let mut K_bar: Secret<[u8; MLKEM_SS_LEN]> = Secret::new();
        {
            let mut j = J::new();
            j.do_update(dk.z());
            j.do_update(c);
            let mut j = j.finish_squeezer(&finish_token());
            let bytes_written = j.do_output_out(&mut *K_bar);
            debug_assert_eq!(bytes_written, MLKEM_SS_LEN);
        }

        // 8: 𝑐′ ← K-PKE.Encrypt(ekPKE, 𝑚′, 𝑟′)
        //   ▷ re-encrypt using the derived randomness 𝑟′
        // A seed key holds no 𝐭̂, so it derives one here (Algorithm 13 again, most of what makes
        // this module's decapsulation slower than its encapsulation); an expanded key hands over
        // the copy it holds.
        // 𝑐′ differs from 𝑐 when the ciphertext was not one made to this key, and then it is
        // derived from 𝑚′, so it is held in a `Secret`.
        let mut c_prime = Secret::<[u8; CT_LEN]>::new();
        Self::pke_encrypt_out::<CT_LEN>(
            &dk.t_hat_packed(),
            dk.rho(),
            &m_prime,
            r_prime,
            &mut c_prime,
        );

        // 9: if 𝑐 ≠ 𝑐′ then
        // 10: 𝐾′ ← 𝐾_bar
        //  ▷ if ciphertexts do not match, “implicitly reject"
        conditional_copy_bytes(K_prime, &K_bar, K, ct_eq_bytes_condition(c, &*c_prime));
    }

    /// Decapsulation from the seed form of the private key: builds the key with
    /// `MLKEMPrivateKeyTrait::from_keymaterial` and decapsulates with it. Costs a key generation
    /// on top of the decapsulation.
    pub fn decaps_from_seed<const CT_LEN: usize>(
        seed: &KeyMaterial<64>,
        ct: &[u8; CT_LEN],
    ) -> Result<KeyMaterial<MLKEM_SS_LEN>, KEMError>
    where
        P: CiphertextLen<CT_LEN>,
    {
        let sk = MLKEMSeedPrivateKey::<P>::from_keymaterial(seed)?;

        sk.decaps(ct, ())
    }

    /// Algorithm 20 ML-KEM.Encaps(ek), lines 1-5, into `ct` and `ss`, both cleared first and
    /// left so on an error.
    pub(in crate::mlkem_lowmemory) fn encaps_with_rng<const CT_LEN: usize>(
        ek: &MLKEMPublicKey<P>,
        rng: &mut dyn RNG,
        ct: &mut [u8; CT_LEN],
        ss: &mut KeyMaterial<MLKEM_SS_LEN>,
    ) -> Result<usize, KEMError> {
        ct.fill(0);
        ss.zeroize();

        // 1: 𝑚 ← 𝔹32, from the caller's RNG, which must be at least as strong as the parameter set
        if rng.security_strength() < P::MAX_SECURITY_STRENGTH {
            Err(RNGError::SecurityStrengthInsufficientForAlgorithm)?;
        }
        let mut m = Secret::<[u8; 32]>::new();
        rng.next_bytes_exact_out(&mut *m)?;

        // 5: (𝐾, 𝑐) ← ML-KEM.Encaps_internal(ek, 𝑚)
        let mut K = Secret::<[u8; MLKEM_SS_LEN]>::new();
        Self::encaps_internal_out::<CT_LEN>(ek, &m, ct, &mut K);

        if let Err(e) = Self::shared_secret_key_out(&K, ss) {
            ct.fill(0);
            return Err(e);
        }
        Ok(CT_LEN)
    }

    /// Algorithm 21 ML-KEM.Decaps(dk, 𝑐) over either form of this module's private key, into
    /// `ss`, cleared first and left so on an error.
    ///
    /// Of the Section 7.3 decapsulation input checks, 1 (the ciphertext length) is the type of
    /// `ct`; 2 and 3 concern the FIPS 203 encoding of dk, which this module's keys never hold: a
    /// key is derived from its seed, so it is consistent by construction.
    pub(in crate::mlkem_lowmemory) fn decaps_checked<
        DK: MLKEMPrivateKeyInternalTrait<P>,
        const CT_LEN: usize,
    >(
        dk: &DK,
        ct: &[u8; CT_LEN],
        ss: &mut KeyMaterial<MLKEM_SS_LEN>,
    ) -> Result<usize, KEMError> {
        ss.zeroize();
        dk.check_filled()?;
        // 1: 𝐾′ ← ML-KEM.Decaps_internal(dk, 𝑐)
        let mut K = Secret::<[u8; MLKEM_SS_LEN]>::new();
        Self::decaps_internal_out(dk, ct, &mut K);

        Self::shared_secret_key_out(&K, ss)?;
        Ok(MLKEM_SS_LEN)
    }

    /// The shared secret into `key`: full-entropy bytes at the parameter set's strength.
    /// Typed inside the hazardous window, where an all-zero value is not re-typed `Zeroized`:
    /// 𝐾 is uniform, so all zeros (probability 2^-256) is a valid secret, not an error. `key`
    /// is left zeroized on an error.
    fn shared_secret_key_out(
        K: &[u8; MLKEM_SS_LEN],
        key: &mut KeyMaterial<MLKEM_SS_LEN>,
    ) -> Result<(), KEMError> {
        let typed = do_hazardous_operations(key, |key| {
            key.set_bytes_as_type(K, KeyType::CryptographicRandom)?;
            key.set_security_strength(P::MAX_SECURITY_STRENGTH)
        });
        if typed.is_err() {
            key.zeroize();
        }
        Ok(typed?)
    }
}

impl<P: MLKEMParams> MLKEMTrait<P> for MLKEM<P> {
    /// Imports a secret key from a seed.
    fn keygen_from_seed(
        seed: &KeyMaterial<64>,
    ) -> Result<(MLKEMPublicKey<P>, MLKEMSeedPrivateKey<P>), KEMError> {
        Self::keygen_internal(seed)
    }
    fn keygen_from_seed_out(
        seed: &KeyMaterial<64>,
        sk: &mut MLKEMSeedPrivateKey<P>,
    ) -> Result<(), KEMError> {
        sk.fill_out(seed)
    }
    /// Imports a secret key from both a seed and an encoded_sk.
    ///
    /// This is a convenience function to expand the key from seed and compare it against
    /// the provided `encoded_sk` using a constant-time equality check.
    /// If everything checks out, the secret key is returned fully populated with pk and seed.
    /// If the provided key and derived key don't match, an error is returned.
    fn keygen_from_seed_and_encoded<const FULL_SK_LEN: usize>(
        seed: &KeyMaterial<64>,
        encoded_sk: &[u8; FULL_SK_LEN],
    ) -> Result<(MLKEMPublicKey<P>, MLKEMSeedPrivateKey<P>), KEMError>
    where
        P: PrivateKeyLen<FULL_SK_LEN>,
    {
        let (pk, sk) = Self::keygen_internal(seed)?;

        // The full encoding is private-key material: made in a `Secret` buffer for the comparison.
        let mut full = Secret::<[u8; FULL_SK_LEN]>::new();
        sk.encode_full_sk_out(&mut full);
        if !ct_eq_bytes(&*full, encoded_sk) {
            return Err(KEMError::KeyGenError("Encoded key does not match generated key"));
        }

        Ok((pk, sk))
    }
    fn keypair_consistency_check(
        pk: &MLKEMPublicKey<P>,
        sk: &MLKEMSeedPrivateKey<P>,
    ) -> Result<(), KEMError> {
        // A private key that was never filled is refused, not compared.
        sk.check_filled()?;
        if *sk.pk_hash() == pk.compute_hash() {
            Ok(())
        } else {
            Err(KEMError::ConsistencyCheckFailed("Public key does not match the private key"))
        }
    }
}

/// Trait for all three of the ML-KEM parameter sets.
pub trait MLKEMTrait<P: MLKEMParams>: Sized {
    /// Key generation from the caller's RNG, which must offer at least the parameter set's
    /// security strength.
    // Should still be ok in FIPS mode, provided that you're using the FIPS-approved RNG.
    fn keygen(rng: &mut dyn RNG) -> Result<(MLKEMPublicKey<P>, MLKEMSeedPrivateKey<P>), KEMError> {
        // Source the seed from the provided RNG
        if rng.security_strength() < P::MAX_SECURITY_STRENGTH {
            Err(RNGError::SecurityStrengthInsufficientForAlgorithm)?;
        }
        let mut seed = KeyMaterial::<64>::new();
        rng.fill_keymaterial_out(&mut seed)?;
        Self::keygen_from_seed(&seed)
    }
    /// [`keygen`](Self::keygen) into a private key the caller holds: each field is computed in
    /// `sk` itself, so no copy of it is staged on the way and none is left behind by a move,
    /// which wipes nothing. Start from [`MLKEMSeedPrivateKey::zeroized`]; the public key is
    /// [`sk.pk()`](MLKEMPrivateKeyTrait::pk), derived again from the seed. `sk` is cleared first
    /// and left so on every error.
    fn keygen_out(rng: &mut dyn RNG, sk: &mut MLKEMSeedPrivateKey<P>) -> Result<(), KEMError> {
        sk.clear();
        if rng.security_strength() < P::MAX_SECURITY_STRENGTH {
            Err(RNGError::SecurityStrengthInsufficientForAlgorithm)?;
        }
        let mut seed = KeyMaterial::<64>::new();
        rng.fill_keymaterial_out(&mut seed)?;
        Self::keygen_from_seed_out(&seed, sk)
    }
    /// Imports a secret key from a seed.
    fn keygen_from_seed(
        seed: &KeyMaterial<64>,
    ) -> Result<(MLKEMPublicKey<P>, MLKEMSeedPrivateKey<P>), KEMError>;
    /// [`keygen_from_seed`](Self::keygen_from_seed) into a private key the caller holds; see
    /// [`keygen_out`](Self::keygen_out).
    fn keygen_from_seed_out(
        seed: &KeyMaterial<64>,
        sk: &mut MLKEMSeedPrivateKey<P>,
    ) -> Result<(), KEMError>;
    /// Imports a secret key from both a seed and its FIPS 203 encoding.
    ///
    /// Expands the key from the seed and compares its Algorithm 16 encoding
    /// (what [`MLKEMPrivateKeyTrait::encode_full_sk`] produces) against `encoded_sk` in constant
    /// time. If they match, the key is returned; if not, [`KEMError::KeyGenError`].
    fn keygen_from_seed_and_encoded<const FULL_SK_LEN: usize>(
        seed: &KeyMaterial<64>,
        encoded_sk: &[u8; FULL_SK_LEN],
    ) -> Result<(MLKEMPublicKey<P>, MLKEMSeedPrivateKey<P>), KEMError>
    where
        P: PrivateKeyLen<FULL_SK_LEN>;
    /// Given a public key and a secret key, check that the public key matches the secret key:
    /// H(ek) stored in the private key against the hash of `pk`.
    ///
    /// Returns either `()` or [`KEMError::ConsistencyCheckFailed`].
    fn keypair_consistency_check(
        pk: &MLKEMPublicKey<P>,
        sk: &MLKEMSeedPrivateKey<P>,
    ) -> Result<(), KEMError>;
}

/*** The workers and the key roles ***/

/// The encapsulator an ML-KEM public key hands out through [`EncapsulatingKey`]: it borrows the
/// key and draws the encapsulation randomness from the RNG of each call.
pub struct MLKEMEncapsulator<'k, P: MLKEMParams> {
    ek: &'k MLKEMPublicKey<P>,
}

impl<P: MLKEMParams> Algorithm for MLKEMEncapsulator<'_, P> {
    const ALG_NAME: &'static str = P::ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = P::MAX_SECURITY_STRENGTH;
}

impl<P: MLKEMParams + CiphertextLen<CT_LEN>, const CT_LEN: usize>
    KEMEncapsulator<CT_LEN, MLKEM_SS_LEN> for MLKEMEncapsulator<'_, P>
{
    /// Algorithm 20 ML-KEM.Encaps(ek). The shared secret comes back as a [`KeyMaterial`] of type
    /// [`KeyType::CryptographicRandom`] at the parameter set's security strength.
    fn encaps_out(
        &self,
        rng: &mut dyn RNG,
        ct: &mut [u8; CT_LEN],
        ss: &mut KeyMaterial<MLKEM_SS_LEN>,
    ) -> Result<usize, KEMError> {
        MLKEM::<P>::encaps_with_rng(self.ek, rng, ct, ss)
    }
}

/// The decapsulator an ML-KEM private key hands out through [`DecapsulatingKey`]: it borrows the
/// key, seed or expanded.
pub struct MLKEMDecapsulator<'k, P: MLKEMParams, DK: MLKEMPrivateKeyInternalTrait<P>> {
    dk: &'k DK,
    _phantom: PhantomData<P>,
}

impl<P: MLKEMParams, DK: MLKEMPrivateKeyInternalTrait<P>> Algorithm
    for MLKEMDecapsulator<'_, P, DK>
{
    const ALG_NAME: &'static str = P::ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = P::MAX_SECURITY_STRENGTH;
}

impl<
    P: MLKEMParams + CiphertextLen<CT_LEN>,
    DK: MLKEMPrivateKeyInternalTrait<P>,
    const CT_LEN: usize,
> KEMDecapsulator<CT_LEN, MLKEM_SS_LEN> for MLKEMDecapsulator<'_, P, DK>
{
    /// Algorithm 21 ML-KEM.Decaps(dk, 𝑐). The shared secret comes back as a [`KeyMaterial`] of
    /// type [`KeyType::CryptographicRandom`] at the parameter set's security strength. ML-KEM
    /// rejects implicitly, so a damaged ciphertext yields a different secret, not an error.
    fn decaps_out(
        &self,
        ct: &[u8; CT_LEN],
        ss: &mut KeyMaterial<MLKEM_SS_LEN>,
    ) -> Result<usize, KEMError> {
        MLKEM::<P>::decaps_checked(self.dk, ct, ss)
    }
}

impl<P: MLKEMParams + CiphertextLen<CT_LEN>, const CT_LEN: usize>
    EncapsulatingKey<(), CT_LEN, MLKEM_SS_LEN> for MLKEMPublicKey<P>
{
    type Algorithm = MLKEM<P>;
    type Encapsulator<'k>
        = MLKEMEncapsulator<'k, P>
    where
        P: 'k;

    /// ML-KEM's shared secret is the primitive's own 𝐾 (FIPS 203, Algorithm 17), so a worker
    /// takes nothing beyond its key.
    fn create_encapsulator<'k>(&'k self, _params: ()) -> Result<Self::Encapsulator<'k>, KEMError> {
        Ok(MLKEMEncapsulator { ek: self })
    }
}

impl<P: MLKEMParams + CiphertextLen<CT_LEN>, const CT_LEN: usize>
    DecapsulatingKey<(), CT_LEN, MLKEM_SS_LEN> for MLKEMSeedPrivateKey<P>
{
    type Algorithm = MLKEM<P>;
    type Decapsulator<'k>
        = MLKEMDecapsulator<'k, P, Self>
    where
        P: 'k;

    fn create_decapsulator<'k>(&'k self, _params: ()) -> Result<Self::Decapsulator<'k>, KEMError> {
        Ok(MLKEMDecapsulator { dk: self, _phantom: PhantomData })
    }
}

impl<P: MLKEMParams + CiphertextLen<CT_LEN>, const CT_LEN: usize>
    DecapsulatingKey<(), CT_LEN, MLKEM_SS_LEN> for MLKEMSeedPrivateKeyExpanded<P>
{
    type Algorithm = MLKEM<P>;
    type Decapsulator<'k>
        = MLKEMDecapsulator<'k, P, Self>
    where
        P: 'k;

    fn create_decapsulator<'k>(&'k self, _params: ()) -> Result<Self::Decapsulator<'k>, KEMError> {
        Ok(MLKEMDecapsulator { dk: self, _phantom: PhantomData })
    }
}

/// Generation is [`MLKEMTrait::keygen_out`]; the public key is derived again from the seed.
impl<P: MLKEMParams> bouncycastle_core::traits::KeyPairFromSeed<64> for MLKEMSeedPrivateKey<P> {
    /// FIPS 203 ML-KEM.KeyGen_internal from the 64-byte seed `d || z`.
    fn from_seed_out(seed: &KeyMaterial<64>, sk: &mut Self) -> Result<(), KEMError> {
        MLKEM::<P>::keygen_from_seed_out(seed, sk)
    }

    fn from_seed(seed: &KeyMaterial<64>) -> Result<(MLKEMPublicKey<P>, Self), KEMError> {
        MLKEM::<P>::keygen_from_seed(seed)
    }
}

impl<P: MLKEMParams> bouncycastle_core::traits::KeyPairGenerator for MLKEMSeedPrivateKey<P> {
    type PublicKey = MLKEMPublicKey<P>;
    type Error = KEMError;

    fn zeroized() -> Self {
        Self::zeroized()
    }

    fn generate_out(rng: &mut dyn RNG, sk: &mut Self) -> Result<(), KEMError> {
        MLKEM::<P>::keygen_out(rng, sk)
    }

    fn pub_key(&self) -> Result<MLKEMPublicKey<P>, KEMError> {
        crate::mlkem_lowmemory::MLKEMPrivateKeyTrait::pk(self)
    }

    // One key generation: the provided form would derive the public key in a second.
    fn generate(rng: &mut dyn RNG) -> Result<(MLKEMPublicKey<P>, Self), KEMError> {
        MLKEM::<P>::keygen(rng)
    }
}
