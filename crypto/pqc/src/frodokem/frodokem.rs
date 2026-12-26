//! FrodoKEM's key generation, encapsulation and decapsulation (Section 8), with the public matrix
//! A generated one row at a time, or read from an expanded key that holds it, and the pseudorandom
//! bit strings 𝑟 squeezed as they are sampled.
//!
//! Step numbers are those of the specification named in the module docs. Where bc-java's
//! `FrodoKEMEngine` does a step differently in form (holding A, 𝑟, S or B′ whole, unpacking 𝑏 or
//! 𝑐1 into a matrix) the result is the same; the comments say where the form differs.

use crate::frodokem::frodokem_keys::{FrodoKEMPrivateKey, FrodoKEMPublicKey};
use crate::frodokem::params::{
    CiphertextLen, FrodoKEMParams, KeyGenRandomnessLen, PrivateKeyLen, SharedSecretLen,
};
use crate::frodokem_common::aux_functions::{
    NoiseSampler, decode_out, dot, encode_add, generator, packed_coeff, set_packed_coeff,
};
use crate::frodokem_common::matrix_gen::MatrixGenerator;
use crate::frodokem_common::roles::{
    check_encaps_randomness, check_rng, check_seed, shared_secret_key_out,
};
use crate::frodokem_common::{NBAR, SEED_A_LEN, SHAKE, WipeGuard, service_gate};
use bouncycastle_core::errors::KEMError;
use bouncycastle_core::hazmat::finish_token;
use bouncycastle_core::kem_key::{DecapsulatingKey, EncapsulatingKey, KEMAlgorithm};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait};
// Imports needed for docs
#[allow(unused_imports)]
use bouncycastle_core::key_material::KeyType;
// end of imports needed for docs
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{
    Algorithm, AlgorithmOID, Hash, KEMDecapsulator, KEMEncapsulator, KeyPairFromSeed,
    KeyPairGenerator, RNG, RNGExt, XOFSqueezer,
};
use bouncycastle_utils::ct::{Condition, value_barrier};
use bouncycastle_utils::secret::{Secret, ZeroizablePrimitive};
use core::marker::PhantomData;

/// The FrodoKEM algorithm marker for one parameter set, such as
/// [`FrodoKEM976SHAKE`](crate::frodokem::FrodoKEM976SHAKE). It carries the metadata ([`Algorithm`],
/// [`AlgorithmOID`]) and, through [`FrodoKEMTrait`], key generation; encapsulation and
/// decapsulation are methods of the keys ([`EncapsulatingKey`], [`DecapsulatingKey`]), with the
/// marker as the algorithm they name.
pub struct FrodoKEM<P: FrodoKEMParams> {
    _params: PhantomData<P>,
}

impl<P: FrodoKEMParams> Algorithm for FrodoKEM<P> {
    const ALG_NAME: &'static str = P::ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = P::MAX_SECURITY_STRENGTH;
}

/// The arcs of ISO/IEC 18033-2's id-kem-frodokem, as bc-java's `ISOIECObjectIdentifiers` has
/// them: { 1 0 18033 2 2 7 k }, 𝑘 = 1 to 8 for FrodoKEM-976-SHAKE, FrodoKEM-1344-SHAKE,
/// eFrodoKEM-976-SHAKE, eFrodoKEM-1344-SHAKE and the same four with AES.
impl<P: FrodoKEMParams> AlgorithmOID for FrodoKEM<P> {
    const OID: &'static [u32] = P::OID;
    const OID_DER: &'static [u8] = P::OID_DER;
}

impl<P: FrodoKEMParams> KEMAlgorithm for FrodoKEM<P> {}

/// Where an operation reads the rows of A from, made into its [`RowsOfA`] once 𝑠𝑒𝑒𝑑A is known:
/// [`Generate`] for the keys that hold 𝑠𝑒𝑒𝑑A alone, [`Cached`] and [`ExpandInto`] for the expanded
/// keys, which hold A whole.
pub(in crate::frodokem) trait SourceOfA<P: FrodoKEMParams> {
    /// The rows the operation reads.
    type Rows: RowsOfA;
    /// The rows of the A that `seed_A` determines.
    #[allow(non_snake_case)]
    fn rows(self, seed_A: &[u8; SEED_A_LEN]) -> Self::Rows;
}

/// The rows of A, read in turn by an operation's loop over them.
pub(in crate::frodokem) trait RowsOfA {
    /// Row `k` of A, for `k` < 𝑛.
    fn row(&mut self, k: usize) -> &[u16];
}

/// A ← 𝐺𝑒𝑛(𝑠𝑒𝑒𝑑A), generated a row at a time into a buffer of one row.
pub(in crate::frodokem) struct Generate;

/// The generator of [`Generate`] and the row it last wrote.
pub(in crate::frodokem) struct GeneratedRows<P: FrodoKEMParams> {
    generator: P::Gen,
    row: P::Row,
}

impl<P: FrodoKEMParams> SourceOfA<P> for Generate {
    type Rows = GeneratedRows<P>;

    #[inline(always)]
    fn rows(self, seed_A: &[u8; SEED_A_LEN]) -> GeneratedRows<P> {
        GeneratedRows { generator: generator::<P>(seed_A), row: P::Row::ZEROED }
    }
}

impl<P: FrodoKEMParams> RowsOfA for GeneratedRows<P> {
    #[inline(always)]
    fn row(&mut self, k: usize) -> &[u16] {
        self.generator.row_out(k, self.row.as_mut());
        self.row.as_ref()
    }
}

/// A as an expanded key holds it: 𝑛 × 𝑛 coefficients, row-major, generated from the key's
/// 𝑠𝑒𝑒𝑑A when the key was made.
#[cfg(feature = "alloc")]
pub(in crate::frodokem) struct Cached<'a>(pub(in crate::frodokem) &'a [u16]);

/// A, generated from 𝑠𝑒𝑒𝑑A into the slice and then read from it: key generation into an
/// expanded key, which learns 𝑠𝑒𝑒𝑑A only at step 2.
#[cfg(feature = "alloc")]
pub(in crate::frodokem) struct ExpandInto<'a>(pub(in crate::frodokem) &'a mut [u16]);

/// The rows of [`Cached`] and [`ExpandInto`].
#[cfg(feature = "alloc")]
pub(in crate::frodokem) struct CachedRows<'a, P: FrodoKEMParams> {
    a: &'a [u16],
    _params: PhantomData<P>,
}

#[cfg(feature = "alloc")]
impl<'a, P: FrodoKEMParams> SourceOfA<P> for Cached<'a> {
    type Rows = CachedRows<'a, P>;

    #[inline(always)]
    fn rows(self, _seed_A: &[u8; SEED_A_LEN]) -> CachedRows<'a, P> {
        debug_assert_eq!(self.0.len(), const { P::n * P::n });
        CachedRows { a: self.0, _params: PhantomData }
    }
}

#[cfg(feature = "alloc")]
impl<'a, P: FrodoKEMParams> SourceOfA<P> for ExpandInto<'a> {
    type Rows = CachedRows<'a, P>;

    #[inline(always)]
    fn rows(self, seed_A: &[u8; SEED_A_LEN]) -> CachedRows<'a, P> {
        expand_a::<P>(seed_A, self.0);
        CachedRows { a: self.0, _params: PhantomData }
    }
}

#[cfg(feature = "alloc")]
impl<P: FrodoKEMParams> RowsOfA for CachedRows<'_, P> {
    #[inline(always)]
    fn row(&mut self, k: usize) -> &[u16] {
        debug_assert!(k < P::n);
        // 𝑘 < 𝑛 ≤ 1344 (the operations' loops over the rows of A, `0..n`), and `a` is 𝑛² long
        // (`expand_a`'s callers allocate it so), so (𝑘 + 1)𝑛 ≤ 𝑛² ≤ 1,806,336.
        #[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
        let row = &self.a[k * P::n..(k + 1) * P::n];
        row
    }
}

/// A ← 𝐺𝑒𝑛(𝑠𝑒𝑒𝑑A) (Section 7.7) whole, into `a`, 𝑛² coefficients row-major.
#[cfg(feature = "alloc")]
#[allow(non_snake_case)]
pub(in crate::frodokem) fn expand_a<P: FrodoKEMParams>(seed_A: &[u8; SEED_A_LEN], a: &mut [u16]) {
    debug_assert_eq!(a.len(), const { P::n * P::n });
    let generator = generator::<P>(seed_A);
    for (k, row) in a.chunks_exact_mut(P::n).enumerate() {
        generator.row_out(k, row);
    }
}

impl<P: FrodoKEMParams> FrodoKEM<P> {
    /// Key generation (Section 8.1) from `randomness` = 𝑠 ‖ 𝑠𝑒𝑒𝑑𝑆𝐸 ‖ 𝑧, `P::KEYGEN_RND_LEN`
    /// bytes, into `sk`, which holds the public key, with the rows of A from `src`.
    ///
    /// Every field of `sk` is overwritten. A is read a row at a time, and 𝐸 sampled a row at a
    /// time in step with it.
    pub(in crate::frodokem) fn keygen_internal_out<S: SourceOfA<P>>(
        randomness: &[u8],
        sk: &mut FrodoKEMPrivateKey<P>,
        src: S,
    ) {
        debug_assert_eq!(randomness.len(), P::KEYGEN_RND_LEN);
        let n = P::n;
        // 1. Choose uniformly random seeds 𝑠, 𝑠𝑒𝑒𝑑𝑆𝐸 and 𝑧: the caller's, drawn in one piece.
        let (s, rest) = randomness.split_at(P::SEC_LEN);
        let (seed_SE, z) = rest.split_at(P::SEED_SE_LEN);
        debug_assert_eq!(z.len(), SEED_A_LEN);

        // 2. 𝑠𝑒𝑒𝑑A ← SHAKE(𝑧, 𝑙𝑒𝑛A). 𝑧 is secret, so the sponge is squeezed where it sits.
        {
            let mut shake = SHAKE::new();
            shake.do_update(z);
            shake.finish_squeezer(&finish_token()).do_output_out(&mut sk.pk.inner.seed_A);
        }

        // 3. A ← 𝐺𝑒𝑛(𝑠𝑒𝑒𝑑A), a row at a time below.
        let mut rows = src.rows(&sk.pk.inner.seed_A);

        // 4. (𝑟(0), …, 𝑟(2𝑛𝑛̅−1)) ← SHAKE(0x5F‖𝑠𝑒𝑒𝑑𝑆𝐸, 32𝑛𝑛̅), read as it is sampled.
        let mut shake = SHAKE::new();
        shake.do_update(&[0x5F]);
        shake.do_update(seed_SE);
        let mut noise = NoiseSampler::<P, _>::new(shake.finish_squeezer(&finish_token()));

        // 5. S^T ← 𝑆𝑎𝑚𝑝𝑙𝑒𝑀𝑎𝑡𝑟𝑖𝑥((𝑟(0), …, 𝑟(𝑛𝑛̅−1)), 𝑛̅, 𝑛), straight into the key, which keeps
        //    S as S^T: row 𝑐 of S^T is column 𝑐 of S.
        noise.sample_out(sk.S_T.as_mut());

        // 6. E ← 𝑆𝑎𝑚𝑝𝑙𝑒𝑀𝑎𝑡𝑟𝑖𝑥((𝑟(𝑛𝑛̅), …, 𝑟(2𝑛𝑛̅−1)), 𝑛, 𝑛̅)
        // 7. B ← AS + E
        // 8. 𝑏 ← 𝑃𝑎𝑐𝑘(B)
        // Row 𝑘 of E is the next 𝑛̅ samples, row 𝑘 of B is row 𝑘 of A against S, so the three are
        // done a row at a time and B is packed into the key as it is formed.
        let mut e_row = Secret::<[i16; NBAR]>::new();
        for k in 0..n {
            noise.sample_out(&mut *e_row);
            let row = rows.row(k);
            for (c, (s_col, &e)) in sk.S_T.as_ref().chunks_exact(n).zip(e_row.iter()).enumerate() {
                let b = (e as u16).wrapping_add(dot(row, s_col));
                // 𝑘 < 𝑛 ≤ 1344 (`for k in 0..n`) and 𝑐 < 𝑛̅ = 8 (S^T's rows), so 𝑘𝑛̅ + 𝑐 < 𝑛𝑛̅ ≤ 10752.
                #[allow(clippy::arithmetic_side_effects)]
                let idx = k * NBAR + c;
                set_packed_coeff(sk.pk.inner.b.as_mut(), idx, b);
            }
        }

        // 10. 𝑠𝑘 ← 𝑠‖𝑠𝑒𝑒𝑑A‖𝑏‖S^T‖𝑝𝑘ℎ: 𝑠 now, so that 𝑝𝑘ℎ, which marks the key filled, is
        //     the last field written.
        sk.s.as_mut().copy_from_slice(s);

        // 9. 𝑝𝑘ℎ ← SHAKE(𝑠𝑒𝑒𝑑A‖𝑏, 𝑙𝑒𝑛𝑠𝑒𝑐)
        sk.pk.inner.pkh = sk.pk.inner.compute_hash();
    }

    /// Steps 4 to 13 of encapsulation (Section 8.2), which decapsulation repeats as its steps 6 to
    /// 14: from 𝑠𝑒𝑒𝑑𝑆𝐸 and 𝑢, B′ = S′A + E′ into `B_prime` and C = S′B + E′′ + 𝐸𝑛𝑐𝑜𝑑𝑒(𝑢) into `C`.
    ///
    /// S′ is held in a `Secret` of this frame; A is read a row at a time from `src`, and B′
    /// accumulated over the rows, starting from E′.
    fn encrypt_out<S: SourceOfA<P>>(
        pk: &FrodoKEMPublicKey<P>,
        src: S,
        seed_SE: &[u8],
        u: &[u8],
        B_prime: &mut P::WideMatrix,
        C: &mut [u16; NBAR * NBAR],
    ) {
        let n = P::n;
        // 4. (𝑟(0), …, 𝑟(2𝑛̅𝑛+𝑛̅²−1)) ← SHAKE(0x96‖𝑠𝑒𝑒𝑑𝑆𝐸, 16(2𝑛̅𝑛 + 𝑛̅²)), read as it is sampled.
        let mut shake = SHAKE::new();
        shake.do_update(&[0x96]);
        shake.do_update(seed_SE);
        let mut noise = NoiseSampler::<P, _>::new(shake.finish_squeezer(&finish_token()));

        // 5. S′ ← 𝑆𝑎𝑚𝑝𝑙𝑒𝑀𝑎𝑡𝑟𝑖𝑥((𝑟(0), …, 𝑟(𝑛𝑛̅−1)), 𝑛̅, 𝑛)
        let mut S_prime = Secret::<P::SampledMatrix>::new();
        noise.sample_i8_out(S_prime.as_mut());
        let S_prime = S_prime.as_ref();

        // 6. E′ ← 𝑆𝑎𝑚𝑝𝑙𝑒𝑀𝑎𝑡𝑟𝑖𝑥((𝑟(𝑛𝑛̅), …, 𝑟(2𝑛𝑛̅−1)), 𝑛̅, 𝑛), as the starting value of B′.
        noise.sample_mod_q_out(B_prime.as_mut());

        // 7. A ← 𝐺𝑒𝑛(𝑠𝑒𝑒𝑑A)
        // 8. B′ ← S′A + E′
        // Row 𝑘 of A meets column 𝑘 of S′ only, so each row adds S′𝑖,𝑘 ∙ A𝑘 into row 𝑖 of B′ and is
        // then done with.
        let mut rows = src.rows(&pk.inner.seed_A);
        for k in 0..n {
            let row = rows.row(k);
            for (s_row, acc) in S_prime.chunks_exact(n).zip(B_prime.as_mut().chunks_exact_mut(n)) {
                // 𝑘 < 𝑛 (the loop over the rows of A, `for k in 0..n`), the length of a row of S′.
                #[allow(clippy::indexing_slicing)]
                let s = s_row[k] as i16 as u16;
                for (b, &a) in acc.iter_mut().zip(row) {
                    *b = b.wrapping_add(s.wrapping_mul(a));
                }
            }
        }
        // 9. (𝑐1 ← 𝑃𝑎𝑐𝑘(B′) is the caller's.)

        // 10. E′′ ← 𝑆𝑎𝑚𝑝𝑙𝑒𝑀𝑎𝑡𝑟𝑖𝑥((𝑟(2𝑛̅𝑛), …, 𝑟(2𝑛̅𝑛+𝑛̅²−1)), 𝑛̅, 𝑛̅), as the starting value of V.
        noise.sample_mod_q_out(C);

        // 11. B ← 𝑈𝑛𝑝𝑎𝑐𝑘(𝑏, 𝑛, 𝑛̅): each coefficient is read where 𝑏 holds it.
        // 12. V ← S′B + E′′
        let b = pk.inner.b.as_ref();
        for k in 0..n {
            for c in 0..NBAR {
                // 𝑘 < 𝑛 ≤ 1344 (`for k in 0..n`) and 𝑐 < 𝑛̅ = 8 (`for c in 0..NBAR`), so 𝑘𝑛̅ + 𝑐 < 𝑛𝑛̅ ≤ 10752.
                #[allow(clippy::arithmetic_side_effects)]
                let b_kc = packed_coeff(b, k * NBAR + c);
                for i in 0..NBAR {
                    // 𝑖, 𝑐 < 𝑛̅ = 8 (`0..NBAR`) and 𝑘 < 𝑛 ≤ 1344 (`0..n`), so 𝑖𝑛̅ + 𝑐 < 64 and 𝑖𝑛 + 𝑘 < 𝑛̅𝑛 ≤ 10752:
                    // in bounds for V (𝑛̅ × 𝑛̅) and S′ (𝑛̅ × 𝑛).
                    #[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
                    let (v, s) = (&mut C[i * NBAR + c], S_prime[i * n + k] as i16 as u16);
                    *v = v.wrapping_add(s.wrapping_mul(b_kc));
                }
            }
        }

        // 13. C ← V + 𝐸𝑛𝑐𝑜𝑑𝑒(𝑢)
        encode_add::<P>(u, C);
    }

    /// Encapsulation (Section 8.2) with `randomness` = 𝑢 ‖ 𝑠𝑎𝑙𝑡 supplied, `P::ENCAPS_RND_LEN`
    /// bytes, into `ct` and `ss`, with the rows of A from `src`.
    pub(in crate::frodokem) fn encaps_internal_out<
        S: SourceOfA<P>,
        const CT_LEN: usize,
        const SS_LEN: usize,
    >(
        pk: &FrodoKEMPublicKey<P>,
        src: S,
        randomness: &[u8],
        ct: &mut [u8; CT_LEN],
        ss: &mut [u8; SS_LEN],
    ) where
        P: CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN>,
    {
        debug_assert_eq!(randomness.len(), P::ENCAPS_RND_LEN);
        // 1. Choose uniformly random 𝑢 and 𝑠𝑎𝑙𝑡: the caller's, drawn in one piece. eFrodoKEM has
        //    no salt, and every use of it below is then of the empty string.
        let (u, salt) = randomness.split_at(P::SEC_LEN);
        debug_assert_eq!(salt.len(), P::SALT_LEN);

        // 2. 𝑝𝑘ℎ ← SHAKE(𝑝𝑘, 𝑙𝑒𝑛𝑠𝑒𝑐): the one the key holds, taken when it was made.
        let pkh = pk.inner.hash_for_encaps();

        // 3. 𝑠𝑒𝑒𝑑𝑆𝐸‖𝑘 ← SHAKE(𝑝𝑘ℎ‖𝑢‖𝑠𝑎𝑙𝑡, 𝑙𝑒𝑛𝑆𝐸 + 𝑙𝑒𝑛𝑠𝑒𝑐)
        let mut seed_SE = Secret::<P::SeedSE>::new();
        let mut k = Secret::<P::Sec>::new();
        {
            let mut shake = SHAKE::new();
            shake.do_update(pkh.as_ref());
            shake.do_update(u);
            shake.do_update(salt);
            let mut squeezer = shake.finish_squeezer(&finish_token());
            squeezer.do_output_out(seed_SE.as_mut());
            squeezer.do_output_out(k.as_mut());
        }

        // 4.-13.
        let mut B_prime = Secret::<P::WideMatrix>::new();
        let mut C = Secret::<[u16; NBAR * NBAR]>::new();
        Self::encrypt_out(pk, src, seed_SE.as_ref(), u, &mut B_prime, &mut C);

        // 9. 𝑐1 ← 𝑃𝑎𝑐𝑘(B′)
        // 14. 𝑐2 ← 𝑃𝑎𝑐𝑘(C)
        // 16. 𝑐 ← 𝑐1‖𝑐2‖𝑠𝑎𝑙𝑡
        let (c1, rest) = ct.split_at_mut(P::PACKED_LEN);
        let (c2, ct_salt) = rest.split_at_mut(P::C2_LEN);
        for (idx, &b) in B_prime.as_ref().iter().enumerate() {
            set_packed_coeff(c1, idx, b);
        }
        for (idx, &c) in C.iter().enumerate() {
            set_packed_coeff(c2, idx, c);
        }
        ct_salt.copy_from_slice(salt);

        // 15. 𝑠𝑠 ← SHAKE(𝑐1‖𝑐2‖𝑠𝑎𝑙𝑡‖𝑘, 𝑙𝑒𝑛𝑠𝑒𝑐)
        let mut shake = SHAKE::new();
        shake.do_update(&ct[..]);
        shake.do_update(k.as_ref());
        shake.finish_squeezer(&finish_token()).do_output_out(ss);
    }

    /// Decapsulation (Section 8.3), into `ss`, with the rows of A for the re-encryption from `src`.
    pub(in crate::frodokem) fn decaps_internal_out<
        S: SourceOfA<P>,
        const CT_LEN: usize,
        const SS_LEN: usize,
    >(
        sk: &FrodoKEMPrivateKey<P>,
        src: S,
        ct: &[u8; CT_LEN],
        ss: &mut [u8; SS_LEN],
    ) where
        P: CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN>,
    {
        let n = P::n;
        let (c1, rest) = ct.split_at(P::PACKED_LEN);
        let (c2, salt) = rest.split_at(P::C2_LEN);

        // 1. B′ ← 𝑈𝑛𝑝𝑎𝑐𝑘(𝑐1, 𝑛̅, 𝑛) and 2. C ← 𝑈𝑛𝑝𝑎𝑐𝑘(𝑐2, 𝑛̅, 𝑛̅): each coefficient is read where
        //    the ciphertext holds it.
        // 3. M ← C − B′S, where column 𝑐 of S is row 𝑐 of the S^T the key holds.
        let mut M = Secret::<[u16; NBAR * NBAR]>::new();
        let S_T = sk.S_T.as_ref();
        for (i, m_row) in M.chunks_exact_mut(NBAR).enumerate() {
            for ((c, s_col), m) in S_T.chunks_exact(n).enumerate().zip(m_row) {
                let mut sum = 0u16;
                for (k, &s) in s_col.iter().enumerate() {
                    // 𝑖 < 𝑛̅ = 8 (M's rows) and 𝑘 < 𝑛 ≤ 1344 (a column of S), so 𝑖𝑛 + 𝑘 < 𝑛̅𝑛 ≤ 10752.
                    #[allow(clippy::arithmetic_side_effects)]
                    let c1_ik = packed_coeff(c1, i * n + k);
                    sum = sum.wrapping_add(c1_ik.wrapping_mul(s as u16));
                }
                // 𝑖, 𝑐 < 𝑛̅ = 8 (M's rows and S's columns), so 𝑖𝑛̅ + 𝑐 < 64.
                #[allow(clippy::arithmetic_side_effects)]
                let c2_ic = packed_coeff(c2, i * NBAR + c);
                *m = c2_ic.wrapping_sub(sum);
            }
        }

        // 4. 𝑢′ ← 𝐷𝑒𝑐𝑜𝑑𝑒(M)
        let mut u_prime = Secret::<P::Sec>::new();
        decode_out::<P>(&M, u_prime.as_mut());

        // 5. 𝑠𝑒𝑒𝑑𝑆𝐸′‖𝑘′ ← SHAKE(𝑝𝑘ℎ‖𝑢′‖𝑠𝑎𝑙𝑡, 𝑙𝑒𝑛𝑆𝐸 + 𝑙𝑒𝑛𝑠𝑒𝑐), with the 𝑝𝑘ℎ the key holds.
        let mut seed_SE_prime = Secret::<P::SeedSE>::new();
        let mut k_prime = Secret::<P::Sec>::new();
        {
            let mut shake = SHAKE::new();
            shake.do_update(sk.pk.inner.pkh.as_ref());
            shake.do_update(u_prime.as_ref());
            shake.do_update(salt);
            let mut squeezer = shake.finish_squeezer(&finish_token());
            squeezer.do_output_out(seed_SE_prime.as_mut());
            squeezer.do_output_out(k_prime.as_mut());
        }

        // 6.-14.: B′′ and C′, re-encrypting 𝑢′ under 𝑠𝑒𝑒𝑑𝑆𝐸′.
        let mut B_prime_prime = Secret::<P::WideMatrix>::new();
        let mut C_prime = Secret::<[u16; NBAR * NBAR]>::new();
        Self::encrypt_out(
            &sk.pk,
            src,
            seed_SE_prime.as_ref(),
            u_prime.as_ref(),
            &mut B_prime_prime,
            &mut C_prime,
        );

        // 15. (In constant time) 𝑘̅ ← 𝑘′ if B′‖C = B′′‖C′ else 𝑘̅ ← 𝑠.
        //     Every coefficient is compared, with no early exit, and both 𝑘′ and 𝑠 are read.
        let mut diff = 0u32;
        for (idx, &b) in B_prime_prime.as_ref().iter().enumerate() {
            diff = value_barrier(diff | (b ^ packed_coeff(c1, idx)) as u32);
        }
        for (idx, &c) in C_prime.iter().enumerate() {
            diff = value_barrier(diff | (c ^ packed_coeff(c2, idx)) as u32);
        }
        let take_k_prime = Condition::<u32>::is_zero(diff);
        let mut k_bar = Secret::<P::Sec>::new();
        for ((kb, &kp), &s) in k_bar.as_mut().iter_mut().zip(k_prime.as_ref()).zip(sk.s.as_ref()) {
            // Both operands are bytes, so the selected value is one.
            #[allow(clippy::cast_possible_truncation)]
            let byte = take_k_prime.select(kp as u32, s as u32) as u8;
            *kb = byte;
        }

        // 16. 𝑠𝑠 ← SHAKE(𝑐1‖𝑐2‖𝑠𝑎𝑙𝑡‖𝑘̅, 𝑙𝑒𝑛𝑠𝑒𝑐)
        let mut shake = SHAKE::new();
        shake.do_update(ct);
        shake.do_update(k_bar.as_ref());
        shake.finish_squeezer(&finish_token()).do_output_out(ss);
    }
}

// The wipe sizes, each in rows of the parameter set (2𝑛 bytes, 1,952 for FrodoKEM-976 and 2,688
// for FrodoKEM-1344) and 64-bit words. Each was sized as the least that
// `dev_scripts/check_frodokem_stack.sh` passes in release builds on the targets CI runs it on:
// with every key set, the wipe must reach below the call the depth of the deepest byte the
// operation leaves other than zero without its wipe, and 25% of that depth again, rounded up. A
// size in words alone is instead the least that leaves 64 bytes over that requirement; the check
// prints that slack and does not enforce it. The figure beside each is the depth its wipe
// reaches, for 976 and 1344; the check prints each operation's residue and requirement.

/// Key generation into a key the caller holds (`generate_out`, `from_seed_out`): 8,000 bytes (976)
/// and 9,472 (1344).
pub(in crate::frodokem) const KEYGEN_WIPE_ROWS: usize = 2;
pub(in crate::frodokem) const KEYGEN_WIPE_WORDS: usize = 512;
/// Encapsulation through the key role and the worker: 39,328 and 51,840 bytes.
pub(in crate::frodokem) const ENCAPS_WIPE_ROWS: usize = 17;
pub(in crate::frodokem) const ENCAPS_WIPE_WORDS: usize = 768;
/// Decapsulation through the key role and the worker: 39,328 and 51,840 bytes.
pub(in crate::frodokem) const DECAPS_WIPE_ROWS: usize = 17;
pub(in crate::frodokem) const DECAPS_WIPE_WORDS: usize = 768;
/// Decoding a private key into one the caller holds: 2,992 bytes. It carries at least 8 words (64
/// bytes) over the least that passes, so that a one-word frame shift does not fail the check: a
/// robustness floor, not part of what the wipe must clear; the check prints the slack and does not
/// enforce it.
pub(in crate::frodokem) const DECODE_WIPE_WORDS: usize = 374;
/// The comparison of two private keys (`==`): none beyond what every guard clears, the 128 bytes
/// under its entry point, which hold all the comparison writes. Without a size it leaves nothing
/// below the check's top slice on any target, so the check holds it by its comparison of key sets,
/// not by depth.
pub(in crate::frodokem) const COMPARE_WIPE_WORDS: usize = 0;
/// The private key's encoding into a buffer (`encode_out`): none, as [`COMPARE_WIPE_WORDS`].
pub(in crate::frodokem) const ENCODE_WIPE_WORDS: usize = 0;
/// Encapsulation with supplied randomness, by value: 58,848 and 78,720 bytes.
pub(in crate::frodokem) const HAZMAT_ENCAPS_WIPE_ROWS: usize = 27;
pub(in crate::frodokem) const HAZMAT_ENCAPS_WIPE_WORDS: usize = 768;
/// Encapsulation by value, through the key role and the worker: 80,320 and 108,288 bytes.
pub(in crate::frodokem) const ENCAPS_PAIR_WIPE_ROWS: usize = 38;
pub(in crate::frodokem) const ENCAPS_PAIR_WIPE_WORDS: usize = 768;
/// Decapsulation by value, through the key role and the worker: 39,328 and 51,840 bytes.
pub(in crate::frodokem) const DECAPS_PAIR_WIPE_ROWS: usize = 17;
pub(in crate::frodokem) const DECAPS_PAIR_WIPE_WORDS: usize = 768;
/// The private key's encoding by value: 41,184 and 55,168 bytes.
pub(in crate::frodokem) const ENCODE_PAIR_WIPE_ROWS: usize = 19;
pub(in crate::frodokem) const ENCODE_PAIR_WIPE_WORDS: usize = 512;
/// A copy of a private key (`clone`): 21,664 and 28,288 bytes.
pub(in crate::frodokem) const CLONE_WIPE_ROWS: usize = 9;
pub(in crate::frodokem) const CLONE_WIPE_WORDS: usize = 512;
/// Decoding a private key by value: 43,136 and 57,856 bytes.
pub(in crate::frodokem) const DECODE_PAIR_WIPE_ROWS: usize = 20;
pub(in crate::frodokem) const DECODE_PAIR_WIPE_WORDS: usize = 512;
/// Key generation by value, from an RNG or a seed and through the key pair traits: 126,336 and
/// 170,496 bytes, the words sized to leave 1,024 bytes over the requirement.
pub(in crate::frodokem) const KEYGEN_PAIR_WIPE_ROWS: usize = 60;
pub(in crate::frodokem) const KEYGEN_PAIR_WIPE_WORDS: usize = 1152;
/// Key generation checked against an encoding: 125,312 and 169,472 bytes. Its least size is key
/// generation by value's ([`KEYGEN_PAIR_WIPE_ROWS`]): the key is generated straight into the pair
/// returned (`pair_in_place`), so it adds nothing to the frames below, and the key decoded from the
/// encoding and the comparison, which run after the generation, lie no deeper than the generation's
/// own working stack.
pub(in crate::frodokem) const CHECKED_KEYGEN_WIPE_ROWS: usize = 60;
pub(in crate::frodokem) const CHECKED_KEYGEN_WIPE_WORDS: usize = 1024;

// The expanded keys' operations read A from the key instead of generating its rows, and run the
// row-wise operations' bodies; each wipe is its twin's size above. In release, the least slack
// over the requirement on the expanded lines is 3,066 bytes on aarch64 macOS and 3,444 on arm64
// Linux with rustc 1.100.1, 3,081 and 3,504 with 1.88, and 3,410 on x86-64 Linux with each.

/// Key generation into an expanded key (`generate_out`, `from_seed_out`), the twin of
/// [`KEYGEN_WIPE_ROWS`].
#[cfg(feature = "alloc")]
pub(in crate::frodokem) const EXPANDED_KEYGEN_WIPE_ROWS: usize = 2;
#[cfg(feature = "alloc")]
pub(in crate::frodokem) const EXPANDED_KEYGEN_WIPE_WORDS: usize = 512;
/// Encapsulation to an expanded key through the key role and the worker, the twin of
/// [`ENCAPS_WIPE_ROWS`].
#[cfg(feature = "alloc")]
pub(in crate::frodokem) const EXPANDED_ENCAPS_WIPE_ROWS: usize = 17;
#[cfg(feature = "alloc")]
pub(in crate::frodokem) const EXPANDED_ENCAPS_WIPE_WORDS: usize = 768;
/// Decapsulation with an expanded key through the key role and the worker, the twin of
/// [`DECAPS_WIPE_ROWS`].
#[cfg(feature = "alloc")]
pub(in crate::frodokem) const EXPANDED_DECAPS_WIPE_ROWS: usize = 17;
#[cfg(feature = "alloc")]
pub(in crate::frodokem) const EXPANDED_DECAPS_WIPE_WORDS: usize = 768;
/// Encapsulation to an expanded key with supplied randomness, the twin of
/// [`HAZMAT_ENCAPS_WIPE_ROWS`].
#[cfg(feature = "alloc")]
pub(in crate::frodokem) const EXPANDED_HAZMAT_ENCAPS_WIPE_ROWS: usize = 27;
#[cfg(feature = "alloc")]
pub(in crate::frodokem) const EXPANDED_HAZMAT_ENCAPS_WIPE_WORDS: usize = 768;
/// Encapsulation to an expanded key by value, the twin of [`ENCAPS_PAIR_WIPE_ROWS`].
#[cfg(feature = "alloc")]
pub(in crate::frodokem) const EXPANDED_ENCAPS_PAIR_WIPE_ROWS: usize = 38;
#[cfg(feature = "alloc")]
pub(in crate::frodokem) const EXPANDED_ENCAPS_PAIR_WIPE_WORDS: usize = 768;
/// Decapsulation with an expanded key by value, the twin of [`DECAPS_PAIR_WIPE_ROWS`].
#[cfg(feature = "alloc")]
pub(in crate::frodokem) const EXPANDED_DECAPS_PAIR_WIPE_ROWS: usize = 17;
#[cfg(feature = "alloc")]
pub(in crate::frodokem) const EXPANDED_DECAPS_PAIR_WIPE_WORDS: usize = 768;
/// The copy of a private key into an expanded key's (`clone`, `from`): the key is built on the
/// heap from an all-zero one that the compiler stages on the stack, which is what the depth is.
/// 43,304 and 58,024 bytes, over 31,568 and 43,967 (aarch64 macOS, rustc 1.100.1); 19 rows also
/// pass there, and the 20th is margin for other builds.
#[cfg(feature = "alloc")]
pub(in crate::frodokem) const EXPANDED_COPY_WIPE_ROWS: usize = 20;
#[cfg(feature = "alloc")]
pub(in crate::frodokem) const EXPANDED_COPY_WIPE_WORDS: usize = 512;

/// The wiped entry points of the expanded keys, each its row-wise twin's body with the rows of A
/// read from the key's `a`.
#[cfg(feature = "alloc")]
impl<P: FrodoKEMParams> FrodoKEM<P> {
    /// Key generation from `rng` into `sk` and `a`, the twin of [`KeyPairGenerator::generate_out`].
    pub(in crate::frodokem) fn keygen_out_expanded(
        rng: &mut dyn RNG,
        sk: &mut FrodoKEMPrivateKey<P>,
        a: &mut [u16],
    ) -> Result<(), KEMError> {
        let _wipe =
            WipeGuard::<P::Row, EXPANDED_KEYGEN_WIPE_ROWS, EXPANDED_KEYGEN_WIPE_WORDS>::new();
        Self::keygen_out_body(rng, sk, ExpandInto(a))
    }

    /// Key generation from `seed` into `sk` and `a`, the twin of
    /// [`KeyPairFromSeed::from_seed_out`].
    pub(in crate::frodokem) fn keygen_from_seed_out_expanded<const SEED_LEN: usize>(
        seed: &KeyMaterial<SEED_LEN>,
        sk: &mut FrodoKEMPrivateKey<P>,
        a: &mut [u16],
    ) -> Result<(), KEMError>
    where
        P: KeyGenRandomnessLen<SEED_LEN>,
    {
        let _wipe =
            WipeGuard::<P::Row, EXPANDED_KEYGEN_WIPE_ROWS, EXPANDED_KEYGEN_WIPE_WORDS>::new();
        Self::keygen_from_seed_out_body(seed, sk, ExpandInto(a))
    }

    /// The twin of [`Self::encaps_with_rng`].
    pub(in crate::frodokem) fn encaps_with_rng_cached<const CT_LEN: usize, const SS_LEN: usize>(
        pk: &FrodoKEMPublicKey<P>,
        a: &[u16],
        rng: &mut dyn RNG,
        ct: &mut [u8; CT_LEN],
        ss: &mut KeyMaterial<SS_LEN>,
    ) -> Result<usize, KEMError>
    where
        P: CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN>,
    {
        let _wipe =
            WipeGuard::<P::Row, EXPANDED_ENCAPS_WIPE_ROWS, EXPANDED_ENCAPS_WIPE_WORDS>::new();
        Self::encaps_with_rng_body(pk, Cached(a), rng, ct, ss)
    }

    /// The twin of [`Self::encaps_pair`].
    pub(in crate::frodokem) fn encaps_pair_cached<const CT_LEN: usize, const SS_LEN: usize>(
        pk: &FrodoKEMPublicKey<P>,
        a: &[u16],
        rng: &mut dyn RNG,
    ) -> Result<([u8; CT_LEN], KeyMaterial<SS_LEN>), KEMError>
    where
        P: CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN>,
    {
        let _wipe = WipeGuard::<
            P::Row,
            EXPANDED_ENCAPS_PAIR_WIPE_ROWS,
            EXPANDED_ENCAPS_PAIR_WIPE_WORDS,
        >::new();
        Self::encaps_pair_body(pk, Cached(a), rng)
    }

    /// The twin of the hazmat `encaps_with_randomness`.
    pub(in crate::frodokem) fn encaps_with_randomness_cached<
        const RND_LEN: usize,
        const CT_LEN: usize,
        const SS_LEN: usize,
    >(
        pk: &FrodoKEMPublicKey<P>,
        a: &[u16],
        randomness: &KeyMaterial<RND_LEN>,
    ) -> Result<([u8; CT_LEN], KeyMaterial<SS_LEN>), KEMError>
    where
        P: CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN>,
    {
        let _wipe = WipeGuard::<
            P::Row,
            EXPANDED_HAZMAT_ENCAPS_WIPE_ROWS,
            EXPANDED_HAZMAT_ENCAPS_WIPE_WORDS,
        >::new();
        Self::encaps_with_randomness_body(pk, Cached(a), randomness)
    }

    /// The twin of [`Self::decaps_checked`].
    pub(in crate::frodokem) fn decaps_checked_cached<const CT_LEN: usize, const SS_LEN: usize>(
        sk: &FrodoKEMPrivateKey<P>,
        a: &[u16],
        ct: &[u8; CT_LEN],
        ss: &mut KeyMaterial<SS_LEN>,
    ) -> Result<usize, KEMError>
    where
        P: CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN>,
    {
        let _wipe =
            WipeGuard::<P::Row, EXPANDED_DECAPS_WIPE_ROWS, EXPANDED_DECAPS_WIPE_WORDS>::new();
        Self::decaps_checked_body(sk, Cached(a), ct, ss)
    }

    /// The twin of [`Self::decaps_pair`].
    pub(in crate::frodokem) fn decaps_pair_cached<const CT_LEN: usize, const SS_LEN: usize>(
        sk: &FrodoKEMPrivateKey<P>,
        a: &[u16],
        ct: &[u8; CT_LEN],
    ) -> Result<KeyMaterial<SS_LEN>, KEMError>
    where
        P: CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN>,
    {
        let _wipe = WipeGuard::<
            P::Row,
            EXPANDED_DECAPS_PAIR_WIPE_ROWS,
            EXPANDED_DECAPS_PAIR_WIPE_WORDS,
        >::new();
        Self::decaps_pair_body(sk, Cached(a), ct)
    }
}

impl<P: FrodoKEMParams> FrodoKEM<P> {
    /// Encapsulation with 𝑢 ‖ 𝑠𝑎𝑙𝑡 drawn from `rng`: the wiped entry point of
    /// [`Self::encaps_with_rng_body`], which every encapsulation through the key roles runs.
    fn encaps_with_rng<const CT_LEN: usize, const SS_LEN: usize>(
        pk: &FrodoKEMPublicKey<P>,
        rng: &mut dyn RNG,
        ct: &mut [u8; CT_LEN],
        ss: &mut KeyMaterial<SS_LEN>,
    ) -> Result<usize, KEMError>
    where
        P: CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN>,
    {
        let _wipe = WipeGuard::<P::Row, ENCAPS_WIPE_ROWS, ENCAPS_WIPE_WORDS>::new();
        Self::encaps_with_rng_body(pk, Generate, rng, ct, ss)
    }

    /// Encapsulation with 𝑢 ‖ 𝑠𝑎𝑙𝑡 drawn from `rng` in one request (Section 8.2, step 1), held in
    /// a `Secret` of this frame, into `ct` and `ss`, both cleared first and left so on an error.
    /// Never inlined: its frame and its callees' lie below the entry point's, which wipes them.
    #[inline(never)]
    fn encaps_with_rng_body<S: SourceOfA<P>, const CT_LEN: usize, const SS_LEN: usize>(
        pk: &FrodoKEMPublicKey<P>,
        src: S,
        rng: &mut dyn RNG,
        ct: &mut [u8; CT_LEN],
        ss: &mut KeyMaterial<SS_LEN>,
    ) -> Result<usize, KEMError>
    where
        P: CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN>,
    {
        ct.fill(0);
        ss.zeroize();
        service_gate::admit()?;
        check_rng::<P>(rng)?;
        const { assert!(size_of::<P::EncapsRandomness>() == P::ENCAPS_RND_LEN) };
        let mut randomness = Secret::<P::EncapsRandomness>::new();
        rng.next_bytes_exact_out(randomness.as_mut())?;

        let mut k = Secret::<[u8; SS_LEN]>::new();
        Self::encaps_internal_out(pk, src, randomness.as_ref(), ct, &mut k);
        if let Err(e) = shared_secret_key_out::<P, SS_LEN>(&k, ss) {
            ct.fill(0);
            return Err(e);
        }
        Ok(CT_LEN)
    }

    /// [`EncapsWithRandomness::encaps_with_randomness`](crate::frodokem::hazmat::EncapsWithRandomness)'s
    /// body, whose result is the whole value its wiped entry point returns: `randomness` is
    /// checked as a key-generation seed is, and nothing is computed from one that is refused.
    /// Never inlined, as [`Self::encaps_with_rng_body`] is.
    #[inline(never)]
    pub(in crate::frodokem) fn encaps_with_randomness_body<
        S: SourceOfA<P>,
        const RND_LEN: usize,
        const CT_LEN: usize,
        const SS_LEN: usize,
    >(
        pk: &FrodoKEMPublicKey<P>,
        src: S,
        randomness: &KeyMaterial<RND_LEN>,
    ) -> Result<([u8; CT_LEN], KeyMaterial<SS_LEN>), KEMError>
    where
        P: CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN>,
    {
        service_gate::admit()?;
        check_encaps_randomness::<P>(randomness)?;
        // One result, filled in place and returned: a ciphertext built beside it, or a second
        // result assigned over it for an error, is another ciphertext in this frame, under
        // which everything this calls then runs deeper than the entry point's wipe is sized
        // for. An error is returned as itself, the result being dropped.
        let mut out = Ok(([0u8; CT_LEN], KeyMaterial::<SS_LEN>::new()));
        let Ok((ct, ss)) = &mut out else { return out };
        let mut k = Secret::<[u8; SS_LEN]>::new();
        Self::encaps_internal_out(pk, src, randomness.ref_to_bytes(), ct, &mut k);
        if let Err(e) = shared_secret_key_out::<P, SS_LEN>(&k, ss) {
            ct.fill(0);
            return Err(e);
        }
        out
    }

    /// Encapsulation by value, with 𝑢 ‖ 𝑠𝑎𝑙𝑡 drawn from `rng`: the wiped entry point of
    /// [`Self::encaps_pair_body`], which the by-value forms of the key role and of the worker run.
    fn encaps_pair<const CT_LEN: usize, const SS_LEN: usize>(
        pk: &FrodoKEMPublicKey<P>,
        rng: &mut dyn RNG,
    ) -> Result<([u8; CT_LEN], KeyMaterial<SS_LEN>), KEMError>
    where
        P: CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN>,
    {
        let _wipe = WipeGuard::<P::Row, ENCAPS_PAIR_WIPE_ROWS, ENCAPS_PAIR_WIPE_WORDS>::new();
        Self::encaps_pair_body(pk, Generate, rng)
    }

    /// The ciphertext and shared secret [`Self::encaps_pair`] returns, which it returns in turn.
    /// Never inlined, as [`Self::encaps_with_rng_body`] is: its frame, and any copy of them made
    /// in it, lies below the entry point's frame, where the wipe covers it.
    #[inline(never)]
    fn encaps_pair_body<S: SourceOfA<P>, const CT_LEN: usize, const SS_LEN: usize>(
        pk: &FrodoKEMPublicKey<P>,
        src: S,
        rng: &mut dyn RNG,
    ) -> Result<([u8; CT_LEN], KeyMaterial<SS_LEN>), KEMError>
    where
        P: CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN>,
    {
        let mut ct = [0u8; CT_LEN];
        let mut ss = KeyMaterial::<SS_LEN>::new();
        Self::encaps_with_rng_body(pk, src, rng, &mut ct, &mut ss)?;
        Ok((ct, ss))
    }

    /// Decapsulation by value: the wiped entry point of [`Self::decaps_pair_body`], which the
    /// by-value forms of the key role and of the worker run.
    fn decaps_pair<const CT_LEN: usize, const SS_LEN: usize>(
        sk: &FrodoKEMPrivateKey<P>,
        ct: &[u8; CT_LEN],
    ) -> Result<KeyMaterial<SS_LEN>, KEMError>
    where
        P: CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN>,
    {
        let _wipe = WipeGuard::<P::Row, DECAPS_PAIR_WIPE_ROWS, DECAPS_PAIR_WIPE_WORDS>::new();
        Self::decaps_pair_body(sk, Generate, ct)
    }

    /// The shared secret [`Self::decaps_pair`] returns, as [`Self::encaps_pair_body`] returns its
    /// pair.
    #[inline(never)]
    fn decaps_pair_body<S: SourceOfA<P>, const CT_LEN: usize, const SS_LEN: usize>(
        sk: &FrodoKEMPrivateKey<P>,
        src: S,
        ct: &[u8; CT_LEN],
    ) -> Result<KeyMaterial<SS_LEN>, KEMError>
    where
        P: CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN>,
    {
        let mut ss = KeyMaterial::<SS_LEN>::new();
        Self::decaps_checked_body(sk, src, ct, &mut ss)?;
        Ok(ss)
    }

    /// Decapsulation: the wiped entry point of [`Self::decaps_checked_body`].
    fn decaps_checked<const CT_LEN: usize, const SS_LEN: usize>(
        sk: &FrodoKEMPrivateKey<P>,
        ct: &[u8; CT_LEN],
        ss: &mut KeyMaterial<SS_LEN>,
    ) -> Result<usize, KEMError>
    where
        P: CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN>,
    {
        let _wipe = WipeGuard::<P::Row, DECAPS_WIPE_ROWS, DECAPS_WIPE_WORDS>::new();
        Self::decaps_checked_body(sk, Generate, ct, ss)
    }

    /// Decapsulation into `ss`, cleared first and left so on an error. A key never filled is
    /// refused; a ciphertext not made to the key is rejected implicitly, not with an error.
    /// Never inlined, as [`Self::encaps_with_rng_body`] is.
    #[inline(never)]
    fn decaps_checked_body<S: SourceOfA<P>, const CT_LEN: usize, const SS_LEN: usize>(
        sk: &FrodoKEMPrivateKey<P>,
        src: S,
        ct: &[u8; CT_LEN],
        ss: &mut KeyMaterial<SS_LEN>,
    ) -> Result<usize, KEMError>
    where
        P: CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN>,
    {
        ss.zeroize();
        service_gate::admit()?;
        sk.check_filled()?;
        let mut k = Secret::<[u8; SS_LEN]>::new();
        Self::decaps_internal_out(sk, src, ct, &mut k);
        shared_secret_key_out::<P, SS_LEN>(&k, ss)?;
        Ok(SS_LEN)
    }
}

/// What a FrodoKEM algorithm marker offers beyond the key traits, for one parameter set. Key
/// generation is the private key's: [`KeyPairGenerator`] and [`KeyPairFromSeed`].
pub trait FrodoKEMTrait<P: FrodoKEMParams>: Sized {
    /// Key generation from `seed`, compared in constant time with `encoded_sk`: the key pair is
    /// returned only if the two are the same key. The generated and the decoded key, the
    /// comparison and, on a match, the pair returned are all made under one wipe of the stack
    /// they used; on a mismatch nothing is returned and nothing of either key is left.
    fn keygen_from_seed_and_encoded<const SEED_LEN: usize, const SK_LEN: usize>(
        seed: &KeyMaterial<SEED_LEN>,
        encoded_sk: &[u8; SK_LEN],
    ) -> Result<(FrodoKEMPublicKey<P>, FrodoKEMPrivateKey<P>), KEMError>
    where
        P: KeyGenRandomnessLen<SEED_LEN> + PrivateKeyLen<SK_LEN>;

    /// Checks that `pk` is the public key `sk` holds, by comparing their hashes. A private key
    /// that was never filled is refused; otherwise a mismatch is
    /// [`KEMError::ConsistencyCheckFailed`].
    fn keypair_consistency_check(
        pk: &FrodoKEMPublicKey<P>,
        sk: &FrodoKEMPrivateKey<P>,
    ) -> Result<(), KEMError>;
}

impl<P: FrodoKEMParams> FrodoKEM<P> {
    /// [`KeyPairGenerator::generate_out`]'s body. Never inlined, as [`Self::encaps_with_rng_body`] is.
    #[inline(never)]
    fn keygen_out_body<S: SourceOfA<P>>(
        rng: &mut dyn RNG,
        sk: &mut FrodoKEMPrivateKey<P>,
        src: S,
    ) -> Result<(), KEMError> {
        sk.clear();
        service_gate::admit()?;
        check_rng::<P>(rng)?;
        // 1. Choose uniformly random seeds 𝑠, 𝑠𝑒𝑒𝑑𝑆𝐸 and 𝑧, in one request.
        const { assert!(size_of::<P::KeyGenRandomness>() == P::KEYGEN_RND_LEN) };
        let mut randomness = Secret::<P::KeyGenRandomness>::new();
        rng.next_bytes_exact_out(randomness.as_mut())?;
        Self::keygen_internal_out(randomness.as_ref(), sk, src);
        Ok(())
    }

    /// The key pair a by-value generation returns: one pair, whose private key `fill`
    /// generates into and whose public key is then copied from it field by field. Where the
    /// pair is built and whether it is copied on the way out is the compiler's to choose; what
    /// the source guarantees is that the key's fields clear when dropped and that the entry
    /// point's wipe covers the body's frame, in which this is inlined.
    #[inline(always)]
    fn pair_in_place(
        fill: impl FnOnce(&mut FrodoKEMPrivateKey<P>) -> Result<(), KEMError>,
    ) -> Result<(FrodoKEMPublicKey<P>, FrodoKEMPrivateKey<P>), KEMError> {
        let mut pair = (FrodoKEMPublicKey::<P>::zeroized(), FrodoKEMPrivateKey::<P>::zeroized());
        fill(&mut pair.1)?;
        pair.0.inner.copy_from(&pair.1.pk.inner);
        Ok(pair)
    }

    /// [`KeyPairGenerator::generate`]'s body: the pair it returns, which its entry point returns in
    /// turn. Never inlined, as [`Self::encaps_with_rng_body`] is: its frame, and any copy of the
    /// pair made in it, lies below the entry point's frame, where the wipe covers it. Where the
    /// pair lies before it is returned is the compiler's to choose.
    #[inline(never)]
    fn keygen_body(
        rng: &mut dyn RNG,
    ) -> Result<(FrodoKEMPublicKey<P>, FrodoKEMPrivateKey<P>), KEMError> {
        Self::pair_in_place(|sk| Self::keygen_out_body(rng, sk, Generate))
    }

    /// [`KeyPairFromSeed::from_seed`]'s body, as [`Self::keygen_body`] is.
    #[inline(never)]
    fn keygen_from_seed_body<const SEED_LEN: usize>(
        seed: &KeyMaterial<SEED_LEN>,
    ) -> Result<(FrodoKEMPublicKey<P>, FrodoKEMPrivateKey<P>), KEMError>
    where
        P: KeyGenRandomnessLen<SEED_LEN>,
    {
        Self::pair_in_place(|sk| Self::keygen_from_seed_out_body(seed, sk, Generate))
    }

    /// [`FrodoKEMTrait::keygen_from_seed_and_encoded`]'s body, as [`Self::keygen_body`] is: the
    /// generated key, the key decoded from `encoded_sk` and their comparison, in constant time,
    /// all lie in its frame, below the entry point's, whatever the outcome; on any refusal
    /// nothing is returned.
    #[inline(never)]
    fn keygen_from_seed_and_encoded_body<const SEED_LEN: usize, const SK_LEN: usize>(
        seed: &KeyMaterial<SEED_LEN>,
        encoded_sk: &[u8; SK_LEN],
    ) -> Result<(FrodoKEMPublicKey<P>, FrodoKEMPrivateKey<P>), KEMError>
    where
        P: KeyGenRandomnessLen<SEED_LEN> + PrivateKeyLen<SK_LEN>,
    {
        Self::pair_in_place(|sk| {
            Self::keygen_from_seed_out_body(seed, sk, Generate)?;
            let mut decoded = FrodoKEMPrivateKey::<P>::zeroized();
            FrodoKEMPrivateKey::from_bytes_out_body(encoded_sk, &mut decoded)
                .map_err(|e| KEMError::DecodingError(e.0))?;
            // FrodoKEMPrivateKey's equality is constant-time.
            if !sk.eq_body(&decoded) {
                return Err(KEMError::KeyGenError("Encoded key does not match generated key"));
            }
            Ok(())
        })
    }

    /// [`KeyPairFromSeed::from_seed_out`]'s body. Never inlined, as
    /// [`Self::encaps_with_rng_body`] is.
    #[inline(never)]
    fn keygen_from_seed_out_body<S: SourceOfA<P>, const SEED_LEN: usize>(
        seed: &KeyMaterial<SEED_LEN>,
        sk: &mut FrodoKEMPrivateKey<P>,
        src: S,
    ) -> Result<(), KEMError>
    where
        P: KeyGenRandomnessLen<SEED_LEN>,
    {
        sk.clear();
        service_gate::admit()?;
        check_seed::<P>(seed)?;
        Self::keygen_internal_out(seed.ref_to_bytes(), sk, src);
        Ok(())
    }
}

impl<P: FrodoKEMParams> FrodoKEMTrait<P> for FrodoKEM<P> {
    fn keygen_from_seed_and_encoded<const SEED_LEN: usize, const SK_LEN: usize>(
        seed: &KeyMaterial<SEED_LEN>,
        encoded_sk: &[u8; SK_LEN],
    ) -> Result<(FrodoKEMPublicKey<P>, FrodoKEMPrivateKey<P>), KEMError>
    where
        P: KeyGenRandomnessLen<SEED_LEN> + PrivateKeyLen<SK_LEN>,
    {
        let _wipe = WipeGuard::<P::Row, CHECKED_KEYGEN_WIPE_ROWS, CHECKED_KEYGEN_WIPE_WORDS>::new();
        Self::keygen_from_seed_and_encoded_body(seed, encoded_sk)
    }

    fn keypair_consistency_check(
        pk: &FrodoKEMPublicKey<P>,
        sk: &FrodoKEMPrivateKey<P>,
    ) -> Result<(), KEMError> {
        service_gate::admit()?;
        // A private key that was never filled is refused, not compared. Each key holds the hash
        // of its public key, so nothing is hashed. The empty message is `pqc::mlkem`'s in the
        // same place.
        sk.check_filled()?;
        if pk.inner.pkh.as_ref() == sk.pk.inner.pkh.as_ref() {
            Ok(())
        } else {
            Err(KEMError::ConsistencyCheckFailed(""))
        }
    }
}

/*** The workers and the key roles ***/

/// The wiped encapsulation a worker runs for its key: the row-wise form's for
/// [`FrodoKEMPublicKey`], the cached form's for an expanded key.
pub(in crate::frodokem) trait EncapsulatorKey<P: FrodoKEMParams> {
    /// Encapsulation into `ct` and `ss`, with 𝑢 ‖ 𝑠𝑎𝑙𝑡 drawn from `rng`.
    fn encaps_out_wiped<const CT_LEN: usize, const SS_LEN: usize>(
        &self,
        rng: &mut dyn RNG,
        ct: &mut [u8; CT_LEN],
        ss: &mut KeyMaterial<SS_LEN>,
    ) -> Result<usize, KEMError>
    where
        P: CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN>;

    /// Encapsulation by value.
    fn encaps_wiped<const CT_LEN: usize, const SS_LEN: usize>(
        &self,
        rng: &mut dyn RNG,
    ) -> Result<([u8; CT_LEN], KeyMaterial<SS_LEN>), KEMError>
    where
        P: CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN>;
}

/// The wiped decapsulation a worker runs for its key, as [`EncapsulatorKey`].
pub(in crate::frodokem) trait DecapsulatorKey<P: FrodoKEMParams> {
    /// Decapsulation into `ss`.
    fn decaps_out_wiped<const CT_LEN: usize, const SS_LEN: usize>(
        &self,
        ct: &[u8; CT_LEN],
        ss: &mut KeyMaterial<SS_LEN>,
    ) -> Result<usize, KEMError>
    where
        P: CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN>;

    /// Decapsulation by value.
    fn decaps_wiped<const CT_LEN: usize, const SS_LEN: usize>(
        &self,
        ct: &[u8; CT_LEN],
    ) -> Result<KeyMaterial<SS_LEN>, KEMError>
    where
        P: CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN>;
}

impl<P: FrodoKEMParams> EncapsulatorKey<P> for FrodoKEMPublicKey<P> {
    fn encaps_out_wiped<const CT_LEN: usize, const SS_LEN: usize>(
        &self,
        rng: &mut dyn RNG,
        ct: &mut [u8; CT_LEN],
        ss: &mut KeyMaterial<SS_LEN>,
    ) -> Result<usize, KEMError>
    where
        P: CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN>,
    {
        FrodoKEM::<P>::encaps_with_rng(self, rng, ct, ss)
    }

    fn encaps_wiped<const CT_LEN: usize, const SS_LEN: usize>(
        &self,
        rng: &mut dyn RNG,
    ) -> Result<([u8; CT_LEN], KeyMaterial<SS_LEN>), KEMError>
    where
        P: CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN>,
    {
        FrodoKEM::<P>::encaps_pair(self, rng)
    }
}

impl<P: FrodoKEMParams> DecapsulatorKey<P> for FrodoKEMPrivateKey<P> {
    fn decaps_out_wiped<const CT_LEN: usize, const SS_LEN: usize>(
        &self,
        ct: &[u8; CT_LEN],
        ss: &mut KeyMaterial<SS_LEN>,
    ) -> Result<usize, KEMError>
    where
        P: CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN>,
    {
        FrodoKEM::<P>::decaps_checked(self, ct, ss)
    }

    fn decaps_wiped<const CT_LEN: usize, const SS_LEN: usize>(
        &self,
        ct: &[u8; CT_LEN],
    ) -> Result<KeyMaterial<SS_LEN>, KEMError>
    where
        P: CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN>,
    {
        FrodoKEM::<P>::decaps_pair(self, ct)
    }
}

/// The encapsulator a FrodoKEM public key hands out through [`EncapsulatingKey`]: it borrows the
/// key, a [`FrodoKEMPublicKey`] or a
/// [`FrodoKEMPublicKeyExpanded`](crate::frodokem::FrodoKEMPublicKeyExpanded), and draws
/// 𝑢 ‖ 𝑠𝑎𝑙𝑡 from the RNG of each call.
pub struct FrodoKEMEncapsulator<'k, P: FrodoKEMParams, K = FrodoKEMPublicKey<P>> {
    pub(in crate::frodokem) pk: &'k K,
    pub(in crate::frodokem) _params: PhantomData<P>,
}

impl<P: FrodoKEMParams, K> Algorithm for FrodoKEMEncapsulator<'_, P, K> {
    const ALG_NAME: &'static str = P::ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = P::MAX_SECURITY_STRENGTH;
}

impl<
    P: CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN>,
    K: EncapsulatorKey<P>,
    const CT_LEN: usize,
    const SS_LEN: usize,
> KEMEncapsulator<CT_LEN, SS_LEN> for FrodoKEMEncapsulator<'_, P, K>
{
    /// Encapsulation (Section 8.2). The shared secret comes back as a [`KeyMaterial`] of type
    /// [`KeyType::CryptographicRandom`] at the parameter set's security strength.
    fn encaps_out(
        &self,
        rng: &mut dyn RNG,
        ct: &mut [u8; CT_LEN],
        ss: &mut KeyMaterial<SS_LEN>,
    ) -> Result<usize, KEMError> {
        self.pk.encaps_out_wiped(rng, ct, ss)
    }

    /// As [`encaps_out`](Self::encaps_out), the pair built under the wipe and returned, rather
    /// than through the provided form, which would build it in this frame, outside the wipe.
    fn encaps(&self, rng: &mut dyn RNG) -> Result<([u8; CT_LEN], KeyMaterial<SS_LEN>), KEMError> {
        self.pk.encaps_wiped(rng)
    }
}

/// The decapsulator a FrodoKEM private key hands out through [`DecapsulatingKey`]: it borrows the
/// key, a [`FrodoKEMPrivateKey`] or a
/// [`FrodoKEMPrivateKeyExpanded`](crate::frodokem::FrodoKEMPrivateKeyExpanded).
pub struct FrodoKEMDecapsulator<'k, P: FrodoKEMParams, K = FrodoKEMPrivateKey<P>> {
    pub(in crate::frodokem) sk: &'k K,
    pub(in crate::frodokem) _params: PhantomData<P>,
}

impl<P: FrodoKEMParams, K> Algorithm for FrodoKEMDecapsulator<'_, P, K> {
    const ALG_NAME: &'static str = P::ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = P::MAX_SECURITY_STRENGTH;
}

impl<
    P: CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN>,
    K: DecapsulatorKey<P>,
    const CT_LEN: usize,
    const SS_LEN: usize,
> KEMDecapsulator<CT_LEN, SS_LEN> for FrodoKEMDecapsulator<'_, P, K>
{
    /// Decapsulation (Section 8.3). The shared secret comes back as a [`KeyMaterial`] of type
    /// [`KeyType::CryptographicRandom`] at the parameter set's security strength. FrodoKEM
    /// rejects implicitly, so a damaged ciphertext yields a different secret, not an error; a
    /// private key never filled is refused with
    /// [`ActingOnZeroizedKey`](bouncycastle_core::errors::KeyMaterialError::ActingOnZeroizedKey).
    fn decaps_out(
        &self,
        ct: &[u8; CT_LEN],
        ss: &mut KeyMaterial<SS_LEN>,
    ) -> Result<usize, KEMError> {
        self.sk.decaps_out_wiped(ct, ss)
    }

    /// As [`decaps_out`](Self::decaps_out), the shared secret built under the wipe and returned.
    fn decaps(&self, ct: &[u8; CT_LEN]) -> Result<KeyMaterial<SS_LEN>, KEMError> {
        self.sk.decaps_wiped(ct)
    }
}

impl<P: CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN>, const CT_LEN: usize, const SS_LEN: usize>
    EncapsulatingKey<(), CT_LEN, SS_LEN> for FrodoKEMPublicKey<P>
{
    type Algorithm = FrodoKEM<P>;
    type Encapsulator<'k>
        = FrodoKEMEncapsulator<'k, P>
    where
        P: 'k;

    /// FrodoKEM's shared secret is the primitive's own 𝑠𝑠, so a worker takes nothing beyond its
    /// key.
    fn create_encapsulator<'k>(&'k self, _params: ()) -> Result<Self::Encapsulator<'k>, KEMError> {
        service_gate::admit()?;
        Ok(FrodoKEMEncapsulator { pk: self, _params: PhantomData })
    }

    // The one-shots go to the wiped entry points, whose bodies ask the gate under the wipe, and
    // not through `create_encapsulator`, which asks it in a frame of its own, above the wipe.
    fn encaps_out(
        &self,
        rng: &mut dyn RNG,
        _params: (),
        ct: &mut [u8; CT_LEN],
        ss: &mut KeyMaterial<SS_LEN>,
    ) -> Result<usize, KEMError> {
        FrodoKEM::<P>::encaps_with_rng(self, rng, ct, ss)
    }

    /// The pair built under the wipe and returned to the caller's slot.
    fn encaps(
        &self,
        rng: &mut dyn RNG,
        _params: (),
    ) -> Result<([u8; CT_LEN], KeyMaterial<SS_LEN>), KEMError> {
        FrodoKEM::<P>::encaps_pair(self, rng)
    }
}

impl<P: CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN>, const CT_LEN: usize, const SS_LEN: usize>
    DecapsulatingKey<(), CT_LEN, SS_LEN> for FrodoKEMPrivateKey<P>
{
    type Algorithm = FrodoKEM<P>;
    type Decapsulator<'k>
        = FrodoKEMDecapsulator<'k, P>
    where
        P: 'k;

    /// A key never filled is refused when it decapsulates, in `decaps_out`, not here, as
    /// `pqc::mlkem` does.
    fn create_decapsulator<'k>(&'k self, _params: ()) -> Result<Self::Decapsulator<'k>, KEMError> {
        service_gate::admit()?;
        Ok(FrodoKEMDecapsulator { sk: self, _params: PhantomData })
    }

    // To the wiped entry point and not through `create_decapsulator`, as the public key's
    // `encaps_out`.
    fn decaps_out(
        &self,
        ct: &[u8; CT_LEN],
        _params: (),
        ss: &mut KeyMaterial<SS_LEN>,
    ) -> Result<usize, KEMError> {
        FrodoKEM::<P>::decaps_checked(self, ct, ss)
    }

    /// The shared secret built under the wipe and returned to the caller's slot.
    fn decaps(&self, ct: &[u8; CT_LEN], _params: ()) -> Result<KeyMaterial<SS_LEN>, KEMError> {
        FrodoKEM::<P>::decaps_pair(self, ct)
    }
}

/// Generation is [`KeyPairGenerator::generate_out`]; the public key is a copy of the one the key holds.
impl<P: FrodoKEMParams> KeyPairGenerator for FrodoKEMPrivateKey<P> {
    type PublicKey = FrodoKEMPublicKey<P>;
    type Error = KEMError;

    fn zeroized() -> Self {
        Self::zeroized()
    }

    fn generate_out(rng: &mut dyn RNG, sk: &mut Self) -> Result<(), KEMError> {
        let _wipe = WipeGuard::<P::Row, KEYGEN_WIPE_ROWS, KEYGEN_WIPE_WORDS>::new();
        FrodoKEM::<P>::keygen_out_body(rng, sk, Generate)
    }

    /// [`KeyPairGenerator::generate`], whose pair is made under a wipe, rather than the provided
    /// `generate_out` then `pub_key`, which would build the key in this frame.
    fn generate(rng: &mut dyn RNG) -> Result<(FrodoKEMPublicKey<P>, Self), KEMError> {
        let _wipe = WipeGuard::<P::Row, KEYGEN_PAIR_WIPE_ROWS, KEYGEN_PAIR_WIPE_WORDS>::new();
        FrodoKEM::<P>::keygen_body(rng)
    }

    fn pub_key(&self) -> Result<FrodoKEMPublicKey<P>, KEMError> {
        self.pk().cloned()
    }
}

/// The seed is 𝑠 ‖ 𝑠𝑒𝑒𝑑𝑆𝐸 ‖ 𝑧, the randomness key generation draws (Section 8.1, step 1).
impl<P: KeyGenRandomnessLen<SEED_LEN>, const SEED_LEN: usize> KeyPairFromSeed<SEED_LEN>
    for FrodoKEMPrivateKey<P>
{
    fn from_seed_out(seed: &KeyMaterial<SEED_LEN>, sk: &mut Self) -> Result<(), KEMError> {
        let _wipe = WipeGuard::<P::Row, KEYGEN_WIPE_ROWS, KEYGEN_WIPE_WORDS>::new();
        FrodoKEM::<P>::keygen_from_seed_out_body(seed, sk, Generate)
    }

    fn from_seed(seed: &KeyMaterial<SEED_LEN>) -> Result<(FrodoKEMPublicKey<P>, Self), KEMError> {
        let _wipe = WipeGuard::<P::Row, KEYGEN_PAIR_WIPE_ROWS, KEYGEN_PAIR_WIPE_WORDS>::new();
        FrodoKEM::<P>::keygen_from_seed_body(seed)
    }
}
