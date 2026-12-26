//! FrodoKEM's key generation, encapsulation and decapsulation (Section 8) for a private key held
//! as its seed, in less stack than `pqc::frodokem`.
//!
//! Step numbers are those of the specification named in the module docs. The results are those
//! of `pqc::frodokem` and of bc-java's `FrodoKEMEngine`; where the order of the work differs, the
//! comments say why it gives the same values.

use crate::frodokem_common::aux_functions::{
    NoiseSampler, decode_out, dot_i8, encode_add, generator, packed_coeff, set_packed_coeff,
};
use crate::frodokem_common::matrix_gen::MatrixGenerator;
use crate::frodokem_common::roles::{
    check_encaps_randomness, check_rng, check_seed, shared_secret_key_out,
};
use crate::frodokem_common::{NBAR, SEED_A_LEN, SHAKE, WipeGuard, service_gate};
use crate::frodokem_lowmemory::frodokem_keys::{FrodoKEMPublicKey, FrodoKEMSeedPrivateKey};
use crate::frodokem_lowmemory::params::{
    CiphertextLen, FrodoKEMParams, KeyGenRandomnessLen, PrivateKeyLen, SharedSecretLen,
};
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
    KeyPairGenerator, RNG, RNGExt, XOF, XOFSqueezer,
};
use bouncycastle_utils::ct::{Condition, ct_eq_bytes, value_barrier};
use bouncycastle_utils::secret::{Secret, ZeroizablePrimitive};
use core::marker::PhantomData;

/// The FrodoKEM algorithm marker for one parameter set, such as
/// [`FrodoKEM976SHAKE`](crate::frodokem_lowmemory::FrodoKEM976SHAKE), in this module: the
/// algorithm `pqc::frodokem`'s marker names, with keys that hold the private key as its seed.
/// Encapsulation and decapsulation are methods of the keys ([`EncapsulatingKey`],
/// [`DecapsulatingKey`]).
pub struct FrodoKEM<P: FrodoKEMParams> {
    _params: PhantomData<P>,
}

impl<P: FrodoKEMParams> Algorithm for FrodoKEM<P> {
    const ALG_NAME: &'static str = P::ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = P::MAX_SECURITY_STRENGTH;
}

/// The arcs `pqc::frodokem` reports: { 1 0 18033 2 2 7 k }.
impl<P: FrodoKEMParams> AlgorithmOID for FrodoKEM<P> {
    const OID: &'static [u32] = P::OID;
    const OID_DER: &'static [u8] = P::OID_DER;
}

impl<P: FrodoKEMParams> KEMAlgorithm for FrodoKEM<P> {}

// The wipe sizes, each in rows of the parameter set (2𝑛 bytes, 1,952 for FrodoKEM-976 and 2,688
// for FrodoKEM-1344) and 64-bit words. Each row count was sized as the least that
// `dev_scripts/check_frodokem_stack.sh` passes in release builds on the targets CI runs it on:
// with every key set, the wipe must reach below the call the depth of the deepest byte the
// operation leaves other than zero without its wipe, and 25% of that depth again, rounded up. The
// words are 512 (4 KiB), or 528 where 512 left under 64 bytes over the requirement: a floor,
// which the check prints as slack and does not hold. The figure beside each is the depth its
// wipe reaches, for 976 and 1344; the check prints each operation's residue and requirement.

/// Key generation into a key the caller holds (`generate_out`, `from_seed_out`): 17,888 bytes (976)
/// and 23,040 (1344).
pub(in crate::frodokem_lowmemory) const KEYGEN_WIPE_ROWS: usize = 7;
pub(in crate::frodokem_lowmemory) const KEYGEN_WIPE_WORDS: usize = 528;
/// Key generation by value, from an RNG or a seed and through the key pair traits: 39,232 and
/// 52,480 bytes.
pub(in crate::frodokem_lowmemory) const KEYGEN_PAIR_WIPE_ROWS: usize = 18;
pub(in crate::frodokem_lowmemory) const KEYGEN_PAIR_WIPE_WORDS: usize = 512;
/// Key generation checked against an encoding, which holds the generated key's full encoding beside
/// the pair: 78,272 and 106,240 bytes.
pub(in crate::frodokem_lowmemory) const CHECKED_KEYGEN_WIPE_ROWS: usize = 38;
pub(in crate::frodokem_lowmemory) const CHECKED_KEYGEN_WIPE_WORDS: usize = 512;
/// Encapsulation through the key role and the worker: 19,712 and 25,600 bytes.
pub(in crate::frodokem_lowmemory) const ENCAPS_WIPE_ROWS: usize = 8;
pub(in crate::frodokem_lowmemory) const ENCAPS_WIPE_WORDS: usize = 512;
/// Encapsulation by value, through the key role and the worker: 60,704 and 82,048 bytes.
pub(in crate::frodokem_lowmemory) const ENCAPS_PAIR_WIPE_ROWS: usize = 29;
pub(in crate::frodokem_lowmemory) const ENCAPS_PAIR_WIPE_WORDS: usize = 512;
/// Encapsulation with supplied randomness, by value: 39,232 and 52,480 bytes.
pub(in crate::frodokem_lowmemory) const HAZMAT_ENCAPS_WIPE_ROWS: usize = 18;
pub(in crate::frodokem_lowmemory) const HAZMAT_ENCAPS_WIPE_WORDS: usize = 512;
/// Decapsulation through the key role and the worker: 37,280 and 49,792 bytes.
pub(in crate::frodokem_lowmemory) const DECAPS_WIPE_ROWS: usize = 17;
pub(in crate::frodokem_lowmemory) const DECAPS_WIPE_WORDS: usize = 512;
/// Decapsulation by value, through the key role and the worker: 37,280 and 49,792 bytes.
pub(in crate::frodokem_lowmemory) const DECAPS_PAIR_WIPE_ROWS: usize = 17;
pub(in crate::frodokem_lowmemory) const DECAPS_PAIR_WIPE_WORDS: usize = 512;
/// Decoding a private key into one the caller holds, which runs a key generation pass: 17,760 and
/// 22,912 bytes.
pub(in crate::frodokem_lowmemory) const DECODE_WIPE_ROWS: usize = 7;
pub(in crate::frodokem_lowmemory) const DECODE_WIPE_WORDS: usize = 512;
/// Decoding a private key by value: 19,712 and 25,600 bytes.
pub(in crate::frodokem_lowmemory) const DECODE_PAIR_WIPE_ROWS: usize = 8;
pub(in crate::frodokem_lowmemory) const DECODE_PAIR_WIPE_WORDS: usize = 512;
/// The public key, by value, through a key generation pass that reads S^T (`pk`, `pub_key`): 38,560
/// and 51,072 bytes, the words sized to leave 1,024 bytes over the requirement.
pub(in crate::frodokem_lowmemory) const PK_WIPE_ROWS: usize = 17;
pub(in crate::frodokem_lowmemory) const PK_WIPE_WORDS: usize = 672;
/// The full private-key encoding into a buffer (`encode_full_sk_out`): 17,760 and 22,912 bytes.
pub(in crate::frodokem_lowmemory) const FULL_ENCODE_WIPE_ROWS: usize = 7;
pub(in crate::frodokem_lowmemory) const FULL_ENCODE_WIPE_WORDS: usize = 512;
/// The full private-key encoding by value: 56,928 and 76,800 bytes.
pub(in crate::frodokem_lowmemory) const FULL_ENCODE_PAIR_WIPE_ROWS: usize = 27;
pub(in crate::frodokem_lowmemory) const FULL_ENCODE_PAIR_WIPE_WORDS: usize = 528;
/// The seed by value (`seed`): 88 words. The seed is the whole private key in this form, and this
/// and the two below copy it through a never-inlined body that returns it by value, where the
/// compiler, not the source, decides where the copy lies. The size is the rule above applied to the
/// deepest copy seen, at `opt-level = "s"` (deeper than release), less the 34 bytes a words-only
/// wipe reaches past its size, with 8 words (64 bytes) over that against a one-word frame shift.
/// `dev_scripts/check_frodokem_stack.sh --profile s` reports that copy's depth; the `s` figures are
/// measured, not checked.
pub(in crate::frodokem_lowmemory) const SEED_WIPE_WORDS: usize = 88;
/// The seed's encoding by value (`encode`): 47 words, defensively. With
/// its wipe sizes zero it leaves nothing below the call on the builds checked, so the check
/// holds this and [`CLONE_WIPE_WORDS`] only to a wipe having run, not to a size.
pub(in crate::frodokem_lowmemory) const ENCODE_PAIR_WIPE_WORDS: usize = 47;
/// A copy of a private key (`clone`): 47 words, as [`ENCODE_PAIR_WIPE_WORDS`].
pub(in crate::frodokem_lowmemory) const CLONE_WIPE_WORDS: usize = 47;
/// The seed's encoding into a buffer (`encode_out`): none beyond the 128 bytes every guard clears,
/// which hold what it leaves: it copies into the caller's buffer and builds no copy in a frame of
/// its own; nor does the comparison below.
pub(in crate::frodokem_lowmemory) const ENCODE_WIPE_WORDS: usize = 0;
/// The comparison of two private keys (`==`): none, as [`ENCODE_WIPE_WORDS`].
pub(in crate::frodokem_lowmemory) const COMPARE_WIPE_WORDS: usize = 0;

impl<P: FrodoKEMParams> FrodoKEM<P> {
    /// Key generation (Section 8.1) from `seed` = 𝑠 ‖ 𝑠𝑒𝑒𝑑𝑆𝐸 ‖ 𝑧: writes 𝑠𝑒𝑒𝑑A into `seed_A`,
    /// 𝑏 into `b` if given, S^T in its encoding (signed 16-bit, little-endian) into `S_T` if
    /// given, and returns 𝑝𝑘ℎ.
    ///
    /// S^T is held as `i8` samples in a `Secret` of this frame (row 𝑘 of B needs all of it), A one
    /// row at a time, and 𝐸 a row at a time in step with A. 𝑏 is hashed into 𝑝𝑘ℎ a row at a time,
    /// so it is never held unless the caller asks for it.
    pub(in crate::frodokem_lowmemory) fn keygen_pass(
        seed: &[u8],
        seed_A: &mut [u8; SEED_A_LEN],
        mut b: Option<&mut [u8]>,
        S_T_out: Option<&mut [u8]>,
    ) -> P::Sec {
        debug_assert_eq!(seed.len(), P::KEYGEN_RND_LEN);
        // A short `b` would leave rows of 𝑏 unwritten below (the row copy skips a row it cannot
        // reach); every caller passes a packed matrix of PACKED_LEN bytes.
        debug_assert!(b.as_deref().is_none_or(|b| b.len() == P::PACKED_LEN));
        let n = P::n;
        // 1. 𝑠, 𝑠𝑒𝑒𝑑𝑆𝐸 and 𝑧, as the seed holds them.
        let (_s, rest) = seed.split_at(P::SEC_LEN);
        let (seed_SE, z) = rest.split_at(P::SEED_SE_LEN);

        // 2. 𝑠𝑒𝑒𝑑A ← SHAKE(𝑧, 𝑙𝑒𝑛A). 𝑧 is secret, so the sponge is squeezed where it sits.
        {
            let mut shake = SHAKE::new();
            shake.do_update(z);
            shake.finish_squeezer(&finish_token()).do_output_out(seed_A);
        }

        // 3. A ← 𝐺𝑒𝑛(𝑠𝑒𝑒𝑑A), a row at a time below.
        let generator = generator::<P>(seed_A);

        // 4. (𝑟(0), …) ← SHAKE(0x5F‖𝑠𝑒𝑒𝑑𝑆𝐸, 32𝑛𝑛̅), read as it is sampled.
        let mut shake = SHAKE::new();
        shake.do_update(&[0x5F]);
        shake.do_update(seed_SE);
        let mut noise = NoiseSampler::<P, _>::new(shake.finish_squeezer(&finish_token()));

        // 5. S^T ← 𝑆𝑎𝑚𝑝𝑙𝑒𝑀𝑎𝑡𝑟𝑖𝑥(…, 𝑛̅, 𝑛), as `i8` samples.
        let mut S_T = Secret::<P::SampledMatrix>::new();
        noise.sample_i8_out(S_T.as_mut());
        if let Some(out) = S_T_out {
            for (bytes, &s) in out.chunks_exact_mut(2).zip(S_T.as_ref()) {
                bytes.copy_from_slice(&(s as i16).to_le_bytes());
            }
        }

        // 6.-9. E, B ← AS + E and 𝑏 ← 𝑃𝑎𝑐𝑘(B) a row at a time, each packed row hashed into 𝑝𝑘ℎ
        //       ← SHAKE(𝑠𝑒𝑒𝑑A‖𝑏, 𝑙𝑒𝑛𝑠𝑒𝑐) as it is formed: 𝑏 is row-major, so the rows in order
        //       are 𝑏.
        let mut pkh_shake = SHAKE::new();
        pkh_shake.do_update(seed_A);
        let mut row = P::Row::ZEROED;
        let mut e_row = Secret::<[i16; NBAR]>::new();
        let mut b_row = [0u8; 2 * NBAR];
        for k in 0..n {
            noise.sample_out(&mut *e_row);
            generator.row_out(k, row.as_mut());
            for (c, (s_col, &e)) in S_T.as_ref().chunks_exact(n).zip(e_row.iter()).enumerate() {
                let v = (e as u16).wrapping_add(dot_i8(row.as_ref(), s_col));
                set_packed_coeff(&mut b_row, c, v);
            }
            // Row 𝑘 of 𝑏: `b` is PACKED_LEN = 2𝑛𝑛̅ bytes (asserted above), so it has 𝑛 rows of 2𝑛̅
            // and `nth(k)` is never `None` for 𝑘 < 𝑛.
            if let Some(b_k) = b.as_deref_mut().and_then(|b| b.chunks_exact_mut(2 * NBAR).nth(k)) {
                b_k.copy_from_slice(&b_row);
            }
            pkh_shake.do_update(&b_row);
        }
        let mut pkh = P::Sec::ZEROED;
        pkh_shake.into_squeezer().do_output_out(pkh.as_mut());
        pkh
    }

    /// Encapsulation (Section 8.2) with `randomness` = 𝑢 ‖ 𝑠𝑎𝑙𝑡 supplied, into `ct` and `ss`.
    ///
    /// B′ = S′A + E′ is accumulated in 𝑐1 itself, a coefficient at a time in its packed
    /// (big-endian) form, so no 𝑛̅ × 𝑛 accumulator is held: 𝑐1 starts as 𝑃𝑎𝑐𝑘(E′) and each row of
    /// A adds S′𝑖,𝑘 ∙ A𝑘 into row 𝑖. S′ is held as `i8` samples in a `Secret` of this frame.
    pub(in crate::frodokem_lowmemory) fn encaps_internal_out<
        const CT_LEN: usize,
        const SS_LEN: usize,
    >(
        pk: &FrodoKEMPublicKey<P>,
        randomness: &[u8],
        ct: &mut [u8; CT_LEN],
        ss: &mut [u8; SS_LEN],
    ) where
        P: CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN>,
    {
        debug_assert_eq!(randomness.len(), P::ENCAPS_RND_LEN);
        let n = P::n;
        // 1. 𝑢 and 𝑠𝑎𝑙𝑡, as supplied.
        let (u, salt) = randomness.split_at(P::SEC_LEN);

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

        let (c1, rest) = ct.split_at_mut(P::PACKED_LEN);
        let (c2, ct_salt) = rest.split_at_mut(P::C2_LEN);
        {
            // 4. (𝑟(0), …) ← SHAKE(0x96‖𝑠𝑒𝑒𝑑𝑆𝐸, 16(2𝑛̅𝑛 + 𝑛̅²)), read as it is sampled.
            let mut shake = SHAKE::new();
            shake.do_update(&[0x96]);
            shake.do_update(seed_SE.as_ref());
            let mut noise = NoiseSampler::<P, _>::new(shake.finish_squeezer(&finish_token()));

            // 5. S′ ← 𝑆𝑎𝑚𝑝𝑙𝑒𝑀𝑎𝑡𝑟𝑖𝑥(…, 𝑛̅, 𝑛)
            let mut S_prime = Secret::<P::SampledMatrix>::new();
            noise.sample_i8_out(S_prime.as_mut());
            let S_prime = S_prime.as_ref();

            // 6. E′ ← 𝑆𝑎𝑚𝑝𝑙𝑒𝑀𝑎𝑡𝑟𝑖𝑥(…, 𝑛̅, 𝑛), packed into 𝑐1 as the starting value of B′.
            for idx in 0..const { NBAR * P::n } {
                set_packed_coeff(c1, idx, noise.next() as u16);
            }

            // 7. A ← 𝐺𝑒𝑛(𝑠𝑒𝑒𝑑A)
            // 8. B′ ← S′A + E′, and 9. 𝑐1 ← 𝑃𝑎𝑐𝑘(B′): row 𝑘 of A meets column 𝑘 of S′ only.
            let generator = generator::<P>(&pk.inner.seed_A);
            let mut row = P::Row::ZEROED;
            for k in 0..n {
                generator.row_out(k, row.as_mut());
                for (s_row, c1_row) in
                    S_prime.chunks_exact(n).zip(c1.chunks_exact_mut(const { 2 * P::n }))
                {
                    // 𝑘 < 𝑛 (the loop over the rows of A, `for k in 0..n`), the length of a row of S′.
                    #[allow(clippy::indexing_slicing)]
                    let s = s_row[k] as i16 as u16;
                    for (bytes, &a) in c1_row.as_chunks_mut::<2>().0.iter_mut().zip(row.as_ref()) {
                        let v = u16::from_be_bytes(*bytes);
                        *bytes = v.wrapping_add(s.wrapping_mul(a)).to_be_bytes();
                    }
                }
            }

            // 10. E′′ ← 𝑆𝑎𝑚𝑝𝑙𝑒𝑀𝑎𝑡𝑟𝑖𝑥(…, 𝑛̅, 𝑛̅), as the starting value of V.
            let mut C = Secret::<[u16; NBAR * NBAR]>::new();
            noise.sample_mod_q_out(&mut *C);

            // 11. B ← 𝑈𝑛𝑝𝑎𝑐𝑘(𝑏, 𝑛, 𝑛̅), read where 𝑏 holds it; 12. V ← S′B + E′′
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

            // 13. C ← V + 𝐸𝑛𝑐𝑜𝑑𝑒(𝑢); 14. 𝑐2 ← 𝑃𝑎𝑐𝑘(C)
            encode_add::<P>(u, &mut C);
            for (idx, &c) in C.iter().enumerate() {
                set_packed_coeff(c2, idx, c);
            }
        }
        // 16. 𝑐 ← 𝑐1‖𝑐2‖𝑠𝑎𝑙𝑡
        ct_salt.copy_from_slice(salt);

        // 15. 𝑠𝑠 ← SHAKE(𝑐1‖𝑐2‖𝑠𝑎𝑙𝑡‖𝑘, 𝑙𝑒𝑛𝑠𝑒𝑐)
        let mut shake = SHAKE::new();
        shake.do_update(&ct[..]);
        shake.do_update(k.as_ref());
        shake.finish_squeezer(&finish_token()).do_output_out(ss);
    }

    /// Decapsulation (Section 8.3) with a key held as its seed, into `ss`, in one pass over A
    /// and without holding S^T or 𝑏.
    ///
    /// Step 13's V = S′B + E′′ needs B = AS + E, and rebuilding a row of B needs all of S^T. Over
    /// Z𝑞 the products associate, S′B = S′(AS + E) = (S′A)S + S′E, and S′A = B′′ − E′, which step
    /// 10 computes anyway. So after B′′ is compared with B′ it is reduced to S′A, multiplied by S
    /// as S^T is streamed from the key generation SHAKE a second time, and S′E is added as E
    /// follows S^T in that stream: the same V, in the same arithmetic modulo 𝑞.
    pub(in crate::frodokem_lowmemory) fn decaps_internal_out<
        const CT_LEN: usize,
        const SS_LEN: usize,
    >(
        sk: &FrodoKEMSeedPrivateKey<P>,
        ct: &[u8; CT_LEN],
        ss: &mut [u8; SS_LEN],
    ) where
        P: CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN>,
    {
        let n = P::n;
        let (c1, rest) = ct.split_at(P::PACKED_LEN);
        let (c2, salt) = rest.split_at(P::C2_LEN);
        let seed = sk.seed.as_ref();
        let (s, rest) = seed.split_at(P::SEC_LEN);
        let (seed_SE, _) = rest.split_at(P::SEED_SE_LEN);

        // The key generation stream, SHAKE(0x5F‖𝑠𝑒𝑒𝑑𝑆𝐸): S^T, then E (Section 8.1, steps 4-6).
        // It absorbs into a sponge the caller holds: a sponge that has absorbed 𝑠𝑒𝑒𝑑𝑆𝐸 holds it
        // unpermuted in its queue, and returning it would move it, which wipes nothing.
        let keygen_stream = |shake: &mut SHAKE| {
            shake.do_update(&[0x5F]);
            shake.do_update(seed_SE);
        };

        // 1.-3. M ← C − B′S, with B′ and C read where the ciphertext holds them and S^T streamed:
        //       sample (𝑐, 𝑘) of S^T is S𝑘,𝑐, and meets column 𝑘 of B′.
        let mut M = Secret::<[u16; NBAR * NBAR]>::new();
        {
            for (idx, m) in M.iter_mut().enumerate() {
                *m = packed_coeff(c2, idx);
            }
            let mut shake = SHAKE::new();
            keygen_stream(&mut shake);
            let mut noise = NoiseSampler::<P, _>::new(shake.finish_squeezer(&finish_token()));
            for c in 0..NBAR {
                for k in 0..n {
                    let s = noise.next() as u16;
                    for (i, m_row) in M.chunks_exact_mut(NBAR).enumerate() {
                        // 𝑐 < 𝑛̅ (the loop over the columns of S, `for c in 0..NBAR`), the length of a row of M;
                        // 𝑖 < 𝑛̅ = 8 (M's rows) and 𝑘 < 𝑛 ≤ 1344, so 𝑖𝑛 + 𝑘 < 𝑛̅𝑛 ≤ 10752.
                        #[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
                        let (m, c1_ik) = (&mut m_row[c], packed_coeff(c1, i * n + k));
                        *m = m.wrapping_sub(c1_ik.wrapping_mul(s));
                    }
                }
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
            shake.do_update(sk.pkh.as_ref());
            shake.do_update(u_prime.as_ref());
            shake.do_update(salt);
            let mut squeezer = shake.finish_squeezer(&finish_token());
            squeezer.do_output_out(seed_SE_prime.as_mut());
            squeezer.do_output_out(k_prime.as_mut());
        }
        // The encapsulation stream, SHAKE(0x96‖𝑠𝑒𝑒𝑑𝑆𝐸′): S′, E′, E′′ (Section 8.3, steps 6-11),
        // absorbed into a sponge the caller holds, for the reason given for `keygen_stream`.
        let encaps_stream = |shake: &mut SHAKE| {
            shake.do_update(&[0x96]);
            shake.do_update(seed_SE_prime.as_ref());
        };

        let mut diff = 0u32;
        let mut C_prime = Secret::<[u16; NBAR * NBAR]>::new();
        {
            // 6.-8. S′ held as `i8` samples, and E′ as the starting value of B′′.
            let mut acc = Secret::<P::WideMatrix>::new();
            let mut S_prime = Secret::<P::SampledMatrix>::new();
            {
                let mut shake = SHAKE::new();
                encaps_stream(&mut shake);
                let mut noise = NoiseSampler::<P, _>::new(shake.finish_squeezer(&finish_token()));
                noise.sample_i8_out(S_prime.as_mut());
                noise.sample_mod_q_out(acc.as_mut());
            }
            let S_prime = S_prime.as_ref();

            // 9. A ← 𝐺𝑒𝑛(𝑠𝑒𝑒𝑑A); 10. B′′ ← S′A + E′, the one pass over A.
            {
                let generator = generator::<P>(&sk.seed_A);
                let mut row = P::Row::ZEROED;
                for k in 0..n {
                    generator.row_out(k, row.as_mut());
                    for (s_row, acc_row) in
                        S_prime.chunks_exact(n).zip(acc.as_mut().chunks_exact_mut(n))
                    {
                        // 𝑘 < 𝑛 (the loop over the rows of A, `for k in 0..n`), the length of a row of S′.
                        #[allow(clippy::indexing_slicing)]
                        let s = s_row[k] as i16 as u16;
                        for (b, &a) in acc_row.iter_mut().zip(row.as_ref()) {
                            *b = b.wrapping_add(s.wrapping_mul(a));
                        }
                    }
                }
            }

            // 15, first half: B′ against B′′, every coefficient, no early exit.
            for (idx, &b) in acc.as_ref().iter().enumerate() {
                diff = value_barrier(diff | (b ^ packed_coeff(c1, idx)) as u32);
            }

            // B′′ − E′ = S′A: E′ re-derived from the encapsulation stream, which S′ precedes, and
            // E′′, which follows it, read as the starting value of V (step 11).
            {
                let mut shake = SHAKE::new();
                encaps_stream(&mut shake);
                let mut noise = NoiseSampler::<P, _>::new(shake.finish_squeezer(&finish_token()));
                noise.skip(const { NBAR * P::n });
                for b in acc.as_mut().iter_mut() {
                    *b = b.wrapping_sub(noise.next() as u16);
                }
                noise.sample_mod_q_out(&mut *C_prime);
            }

            // 12.-13. V ← S′B + E′′ = (S′A)S + S′E + E′′: S^T and then E streamed from the key
            //         generation SHAKE.
            let mut shake = SHAKE::new();
            keygen_stream(&mut shake);
            let mut noise = NoiseSampler::<P, _>::new(shake.finish_squeezer(&finish_token()));
            let acc = acc.as_ref();
            for c in 0..NBAR {
                for k in 0..n {
                    let s = noise.next() as u16;
                    for (v_row, acc_row) in C_prime.chunks_exact_mut(NBAR).zip(acc.chunks_exact(n))
                    {
                        // 𝑐 < 𝑛̅ (`for c in 0..NBAR`) and 𝑘 < 𝑛 (`for k in 0..n`), the lengths of a row of V and of S′A.
                        #[allow(clippy::indexing_slicing)]
                        let (v, a) = (&mut v_row[c], acc_row[k]);
                        *v = v.wrapping_add(a.wrapping_mul(s));
                    }
                }
            }
            let mut e_row = Secret::<[i16; NBAR]>::new();
            for k in 0..n {
                noise.sample_out(&mut *e_row);
                for (s_row, v_row) in S_prime.chunks_exact(n).zip(C_prime.chunks_exact_mut(NBAR)) {
                    // 𝑘 < 𝑛 (the loop over the rows of A, `for k in 0..n`), the length of a row of S′.
                    #[allow(clippy::indexing_slicing)]
                    let s = s_row[k] as i16 as u16;
                    for (v, &e) in v_row.iter_mut().zip(e_row.iter()) {
                        *v = v.wrapping_add(s.wrapping_mul(e as u16));
                    }
                }
            }
        }

        // 14. C′ ← V + 𝐸𝑛𝑐𝑜𝑑𝑒(𝑢′)
        encode_add::<P>(u_prime.as_ref(), &mut C_prime);

        // 15, second half: C against C′; then (in constant time) 𝑘̅ ← 𝑘′ if B′‖C = B′′‖C′ else
        //     𝑘̅ ← 𝑠, with both read.
        for (idx, &c) in C_prime.iter().enumerate() {
            diff = value_barrier(diff | (c ^ packed_coeff(c2, idx)) as u32);
        }
        let take_k_prime = Condition::<u32>::is_zero(diff);
        let mut k_bar = Secret::<P::Sec>::new();
        for ((kb, &kp), &s) in k_bar.as_mut().iter_mut().zip(k_prime.as_ref()).zip(s) {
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
        Self::encaps_with_rng_body(pk, rng, ct, ss)
    }

    /// Encapsulation with 𝑢 ‖ 𝑠𝑎𝑙𝑡 drawn from `rng` in one request (Section 8.2, step 1), held in
    /// a `Secret` of this frame, into `ct` and `ss`, both cleared first and left so on an error.
    /// Never inlined: its frame and its callees' lie below the entry point's, which wipes them.
    #[inline(never)]
    fn encaps_with_rng_body<const CT_LEN: usize, const SS_LEN: usize>(
        pk: &FrodoKEMPublicKey<P>,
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
        Self::encaps_internal_out(pk, randomness.as_ref(), ct, &mut k);
        if let Err(e) = shared_secret_key_out::<P, SS_LEN>(&k, ss) {
            ct.fill(0);
            return Err(e);
        }
        Ok(CT_LEN)
    }

    /// [`EncapsWithRandomness::encaps_with_randomness`](crate::frodokem_lowmemory::hazmat::EncapsWithRandomness)'s
    /// body, whose result is the whole value its wiped entry point returns: `randomness` is
    /// checked as a key-generation seed is, and nothing is computed from one that is refused.
    /// Never inlined, as [`Self::encaps_with_rng_body`] is.
    #[inline(never)]
    pub(in crate::frodokem_lowmemory) fn encaps_with_randomness_body<
        const RND_LEN: usize,
        const CT_LEN: usize,
        const SS_LEN: usize,
    >(
        pk: &FrodoKEMPublicKey<P>,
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
        Self::encaps_internal_out(pk, randomness.ref_to_bytes(), ct, &mut k);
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
        Self::encaps_pair_body(pk, rng)
    }

    /// The ciphertext and shared secret [`Self::encaps_pair`] returns, which it returns in turn.
    /// Never inlined, as [`Self::encaps_with_rng_body`] is: its frame, and any copy of them made
    /// in it, lies below the entry point's frame, where the wipe covers it.
    #[inline(never)]
    fn encaps_pair_body<const CT_LEN: usize, const SS_LEN: usize>(
        pk: &FrodoKEMPublicKey<P>,
        rng: &mut dyn RNG,
    ) -> Result<([u8; CT_LEN], KeyMaterial<SS_LEN>), KEMError>
    where
        P: CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN>,
    {
        let mut ct = [0u8; CT_LEN];
        let mut ss = KeyMaterial::<SS_LEN>::new();
        Self::encaps_with_rng_body(pk, rng, &mut ct, &mut ss)?;
        Ok((ct, ss))
    }

    /// Decapsulation: the wiped entry point of [`Self::decaps_checked_body`].
    fn decaps_checked<const CT_LEN: usize, const SS_LEN: usize>(
        sk: &FrodoKEMSeedPrivateKey<P>,
        ct: &[u8; CT_LEN],
        ss: &mut KeyMaterial<SS_LEN>,
    ) -> Result<usize, KEMError>
    where
        P: CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN>,
    {
        let _wipe = WipeGuard::<P::Row, DECAPS_WIPE_ROWS, DECAPS_WIPE_WORDS>::new();
        Self::decaps_checked_body(sk, ct, ss)
    }

    /// Decapsulation into `ss`, cleared first and left so on an error. A key never filled is
    /// refused; a ciphertext not made to the key is rejected implicitly, not with an error.
    /// Never inlined, as [`Self::encaps_with_rng_body`] is.
    #[inline(never)]
    fn decaps_checked_body<const CT_LEN: usize, const SS_LEN: usize>(
        sk: &FrodoKEMSeedPrivateKey<P>,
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
        Self::decaps_internal_out(sk, ct, &mut k);
        shared_secret_key_out::<P, SS_LEN>(&k, ss)?;
        Ok(SS_LEN)
    }

    /// Decapsulation by value: the wiped entry point of [`Self::decaps_pair_body`], which the
    /// by-value forms of the key role and of the worker run.
    fn decaps_pair<const CT_LEN: usize, const SS_LEN: usize>(
        sk: &FrodoKEMSeedPrivateKey<P>,
        ct: &[u8; CT_LEN],
    ) -> Result<KeyMaterial<SS_LEN>, KEMError>
    where
        P: CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN>,
    {
        let _wipe = WipeGuard::<P::Row, DECAPS_PAIR_WIPE_ROWS, DECAPS_PAIR_WIPE_WORDS>::new();
        Self::decaps_pair_body(sk, ct)
    }

    /// The shared secret [`Self::decaps_pair`] returns, as [`Self::encaps_pair_body`] returns its
    /// pair.
    #[inline(never)]
    fn decaps_pair_body<const CT_LEN: usize, const SS_LEN: usize>(
        sk: &FrodoKEMSeedPrivateKey<P>,
        ct: &[u8; CT_LEN],
    ) -> Result<KeyMaterial<SS_LEN>, KEMError>
    where
        P: CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN>,
    {
        let mut ss = KeyMaterial::<SS_LEN>::new();
        Self::decaps_checked_body(sk, ct, &mut ss)?;
        Ok(ss)
    }

    /// Generation into `sk`, and into `pk` if given, from seed bytes the caller has checked: one
    /// key generation pass. `sk` is cleared first by the caller.
    fn fill(
        seed: &[u8],
        sk: &mut FrodoKEMSeedPrivateKey<P>,
        pk: Option<&mut FrodoKEMPublicKey<P>>,
    ) {
        let pkh = match pk {
            Some(pk) => {
                let pkh =
                    Self::keygen_pass(seed, &mut pk.inner.seed_A, Some(pk.inner.b.as_mut()), None);
                sk.seed_A = pk.inner.seed_A;
                pk.inner.pkh = pkh;
                pkh
            }
            None => Self::keygen_pass(seed, &mut sk.seed_A, None, None),
        };
        sk.seed.as_mut().copy_from_slice(seed);
        // 𝑝𝑘ℎ last, so that a key partly written is never taken as filled.
        sk.pkh = pkh;
    }
}

/// What a FrodoKEM algorithm marker offers beyond the key traits, for one parameter set. Key
/// generation is the private key's: [`KeyPairGenerator`] and [`KeyPairFromSeed`].
pub trait FrodoKEMTrait<P: FrodoKEMParams>: Sized {
    /// Key generation from `seed`, compared in constant time with `encoded_sk`, the
    /// specification's encoding of the standard private key (`pqc::frodokem`'s): the key is
    /// returned only if the two are the same key. Where `pqc::frodokem` decodes `encoded_sk` and
    /// compares keys, this module compares encodings: it has no decoder for the full encoding, so
    /// it encodes the generated key and compares the two byte strings. The generation, the
    /// encoding and the comparison run under one wipe of the stack they used; on a mismatch
    /// nothing is returned.
    ///
    /// It holds a full private-key encoding to compare against, 31,296 or 43,088 bytes, beside
    /// the key pair: 94,328 or 128,216 bytes of stack in all with its wipe, the most of anything
    /// in this module.
    fn keygen_from_seed_and_encoded<const SEED_LEN: usize, const FULL_SK_LEN: usize>(
        seed: &KeyMaterial<SEED_LEN>,
        encoded_sk: &[u8; FULL_SK_LEN],
    ) -> Result<(FrodoKEMPublicKey<P>, FrodoKEMSeedPrivateKey<P>), KEMError>
    where
        P: KeyGenRandomnessLen<SEED_LEN> + PrivateKeyLen<FULL_SK_LEN>;

    /// Checks that `pk` is the public key of `sk`, by comparing its hash with the 𝑝𝑘ℎ `sk`
    /// holds. A private key that was never filled is refused; otherwise a mismatch is
    /// [`KEMError::ConsistencyCheckFailed`].
    fn keypair_consistency_check(
        pk: &FrodoKEMPublicKey<P>,
        sk: &FrodoKEMSeedPrivateKey<P>,
    ) -> Result<(), KEMError>;
}

impl<P: FrodoKEMParams> FrodoKEM<P> {
    /// [`KeyPairGenerator::generate`]'s body: the pair it returns, which its entry point returns in
    /// turn, from one key generation pass. Never inlined, as [`Self::encaps_with_rng_body`] is:
    /// its frame, and any copy of the pair made in it, lies below the entry point's frame, where
    /// the wipe covers it. Where the pair lies before it is returned is the compiler's to choose.
    #[inline(never)]
    fn keygen_body(
        rng: &mut dyn RNG,
    ) -> Result<(FrodoKEMPublicKey<P>, FrodoKEMSeedPrivateKey<P>), KEMError> {
        service_gate::admit()?;
        check_rng::<P>(rng)?;
        const { assert!(size_of::<P::KeyGenRandomness>() == P::KEYGEN_RND_LEN) };
        let mut randomness = Secret::<P::KeyGenRandomness>::new();
        rng.next_bytes_exact_out(randomness.as_mut())?;
        let mut pair =
            (FrodoKEMPublicKey::<P>::zeroized(), FrodoKEMSeedPrivateKey::<P>::zeroized());
        Self::fill(randomness.as_ref(), &mut pair.1, Some(&mut pair.0));
        Ok(pair)
    }

    /// [`KeyPairGenerator::generate_out`]'s body. Never inlined, as [`Self::encaps_with_rng_body`] is.
    #[inline(never)]
    fn keygen_out_body(
        rng: &mut dyn RNG,
        sk: &mut FrodoKEMSeedPrivateKey<P>,
    ) -> Result<(), KEMError> {
        sk.clear();
        service_gate::admit()?;
        check_rng::<P>(rng)?;
        const { assert!(size_of::<P::KeyGenRandomness>() == P::KEYGEN_RND_LEN) };
        let mut randomness = Secret::<P::KeyGenRandomness>::new();
        rng.next_bytes_exact_out(randomness.as_mut())?;
        Self::fill(randomness.as_ref(), sk, None);
        Ok(())
    }

    /// [`KeyPairFromSeed::from_seed`]'s body, as [`Self::keygen_body`] is.
    #[inline(never)]
    fn keygen_from_seed_body<const SEED_LEN: usize>(
        seed: &KeyMaterial<SEED_LEN>,
    ) -> Result<(FrodoKEMPublicKey<P>, FrodoKEMSeedPrivateKey<P>), KEMError>
    where
        P: KeyGenRandomnessLen<SEED_LEN>,
    {
        service_gate::admit()?;
        check_seed::<P>(seed)?;
        let mut pair =
            (FrodoKEMPublicKey::<P>::zeroized(), FrodoKEMSeedPrivateKey::<P>::zeroized());
        Self::fill(seed.ref_to_bytes(), &mut pair.1, Some(&mut pair.0));
        Ok(pair)
    }

    /// [`KeyPairFromSeed::from_seed_out`]'s body. Never inlined, as
    /// [`Self::encaps_with_rng_body`] is.
    #[inline(never)]
    fn keygen_from_seed_out_body<const SEED_LEN: usize>(
        seed: &KeyMaterial<SEED_LEN>,
        sk: &mut FrodoKEMSeedPrivateKey<P>,
    ) -> Result<(), KEMError>
    where
        P: KeyGenRandomnessLen<SEED_LEN>,
    {
        sk.clear();
        service_gate::admit()?;
        check_seed::<P>(seed)?;
        Self::fill(seed.ref_to_bytes(), sk, None);
        Ok(())
    }

    /// [`FrodoKEMTrait::keygen_from_seed_and_encoded`]'s body, as [`Self::keygen_body`] is: the
    /// generated pair, the generated key's full encoding and its comparison with `encoded_sk`, in
    /// constant time, all lie in its frame, below the entry point's, whatever the outcome; on a
    /// mismatch nothing is returned.
    #[inline(never)]
    fn keygen_from_seed_and_encoded_body<const SEED_LEN: usize, const FULL_SK_LEN: usize>(
        seed: &KeyMaterial<SEED_LEN>,
        encoded_sk: &[u8; FULL_SK_LEN],
    ) -> Result<(FrodoKEMPublicKey<P>, FrodoKEMSeedPrivateKey<P>), KEMError>
    where
        P: KeyGenRandomnessLen<SEED_LEN> + PrivateKeyLen<FULL_SK_LEN>,
    {
        // The pair is built here, not by `keygen_from_seed_body`, whose by-value return would
        // be a second pair in this frame.
        service_gate::admit()?;
        check_seed::<P>(seed)?;
        let mut pair =
            (FrodoKEMPublicKey::<P>::zeroized(), FrodoKEMSeedPrivateKey::<P>::zeroized());
        Self::fill(seed.ref_to_bytes(), &mut pair.1, Some(&mut pair.0));
        // The generated key's full encoding is private-key material: held in a `Secret`.
        let mut full = Secret::<[u8; FULL_SK_LEN]>::new();
        pair.1.encode_full_sk_out_body(&mut full[..]);
        if !ct_eq_bytes(&*full, encoded_sk) {
            return Err(KEMError::KeyGenError("Encoded key does not match generated key"));
        }
        Ok(pair)
    }
}

impl<P: FrodoKEMParams> FrodoKEMTrait<P> for FrodoKEM<P> {
    fn keygen_from_seed_and_encoded<const SEED_LEN: usize, const FULL_SK_LEN: usize>(
        seed: &KeyMaterial<SEED_LEN>,
        encoded_sk: &[u8; FULL_SK_LEN],
    ) -> Result<(FrodoKEMPublicKey<P>, FrodoKEMSeedPrivateKey<P>), KEMError>
    where
        P: KeyGenRandomnessLen<SEED_LEN> + PrivateKeyLen<FULL_SK_LEN>,
    {
        let _wipe = WipeGuard::<P::Row, CHECKED_KEYGEN_WIPE_ROWS, CHECKED_KEYGEN_WIPE_WORDS>::new();
        Self::keygen_from_seed_and_encoded_body(seed, encoded_sk)
    }

    fn keypair_consistency_check(
        pk: &FrodoKEMPublicKey<P>,
        sk: &FrodoKEMSeedPrivateKey<P>,
    ) -> Result<(), KEMError> {
        service_gate::admit()?;
        // A private key that was never filled is refused, not compared. The empty message is
        // `pqc::frodokem`'s and `pqc::mlkem`'s in the same place.
        sk.check_filled()?;
        if pk.inner.pkh.as_ref() == sk.pkh.as_ref() {
            Ok(())
        } else {
            Err(KEMError::ConsistencyCheckFailed(""))
        }
    }
}

/*** The workers and the key roles ***/

/// The encapsulator a FrodoKEM public key hands out through [`EncapsulatingKey`]: it borrows the
/// key and draws 𝑢 ‖ 𝑠𝑎𝑙𝑡 from the RNG of each call.
pub struct FrodoKEMEncapsulator<'k, P: FrodoKEMParams> {
    pk: &'k FrodoKEMPublicKey<P>,
}

impl<P: FrodoKEMParams> Algorithm for FrodoKEMEncapsulator<'_, P> {
    const ALG_NAME: &'static str = P::ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = P::MAX_SECURITY_STRENGTH;
}

impl<P: CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN>, const CT_LEN: usize, const SS_LEN: usize>
    KEMEncapsulator<CT_LEN, SS_LEN> for FrodoKEMEncapsulator<'_, P>
{
    /// Encapsulation (Section 8.2). The shared secret comes back as a [`KeyMaterial`] of type
    /// [`KeyType::CryptographicRandom`] at the parameter set's security strength.
    fn encaps_out(
        &self,
        rng: &mut dyn RNG,
        ct: &mut [u8; CT_LEN],
        ss: &mut KeyMaterial<SS_LEN>,
    ) -> Result<usize, KEMError> {
        FrodoKEM::<P>::encaps_with_rng(self.pk, rng, ct, ss)
    }

    /// As [`encaps_out`](Self::encaps_out), the pair built under a wipe of its own; the provided
    /// form would build it after `encaps_out` has returned, when that wipe is over.
    fn encaps(&self, rng: &mut dyn RNG) -> Result<([u8; CT_LEN], KeyMaterial<SS_LEN>), KEMError> {
        FrodoKEM::<P>::encaps_pair(self.pk, rng)
    }
}

/// The decapsulator a FrodoKEM seed private key hands out through [`DecapsulatingKey`]: it
/// borrows the key.
pub struct FrodoKEMDecapsulator<'k, P: FrodoKEMParams> {
    sk: &'k FrodoKEMSeedPrivateKey<P>,
}

impl<P: FrodoKEMParams> Algorithm for FrodoKEMDecapsulator<'_, P> {
    const ALG_NAME: &'static str = P::ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = P::MAX_SECURITY_STRENGTH;
}

impl<P: CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN>, const CT_LEN: usize, const SS_LEN: usize>
    KEMDecapsulator<CT_LEN, SS_LEN> for FrodoKEMDecapsulator<'_, P>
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
        FrodoKEM::<P>::decaps_checked(self.sk, ct, ss)
    }

    /// As [`decaps_out`](Self::decaps_out), the shared secret built under a wipe of its own, as
    /// [`encaps`](KEMEncapsulator::encaps) builds its pair.
    fn decaps(&self, ct: &[u8; CT_LEN]) -> Result<KeyMaterial<SS_LEN>, KEMError> {
        FrodoKEM::<P>::decaps_pair(self.sk, ct)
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
        Ok(FrodoKEMEncapsulator { pk: self })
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

    /// The worker's wiped by-value form, run without making the worker.
    fn encaps(
        &self,
        rng: &mut dyn RNG,
        _params: (),
    ) -> Result<([u8; CT_LEN], KeyMaterial<SS_LEN>), KEMError> {
        FrodoKEM::<P>::encaps_pair(self, rng)
    }
}

impl<P: CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN>, const CT_LEN: usize, const SS_LEN: usize>
    DecapsulatingKey<(), CT_LEN, SS_LEN> for FrodoKEMSeedPrivateKey<P>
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
        Ok(FrodoKEMDecapsulator { sk: self })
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

    /// The worker's wiped by-value form, run without making the worker.
    fn decaps(&self, ct: &[u8; CT_LEN], _params: ()) -> Result<KeyMaterial<SS_LEN>, KEMError> {
        FrodoKEM::<P>::decaps_pair(self, ct)
    }
}

/// Generation is [`KeyPairGenerator::generate_out`]; the public key is regenerated from the seed.
impl<P: FrodoKEMParams> KeyPairGenerator for FrodoKEMSeedPrivateKey<P> {
    type PublicKey = FrodoKEMPublicKey<P>;
    type Error = KEMError;

    fn zeroized() -> Self {
        Self::zeroized()
    }

    fn generate_out(rng: &mut dyn RNG, sk: &mut Self) -> Result<(), KEMError> {
        let _wipe = WipeGuard::<P::Row, KEYGEN_WIPE_ROWS, KEYGEN_WIPE_WORDS>::new();
        FrodoKEM::<P>::keygen_out_body(rng, sk)
    }

    fn pub_key(&self) -> Result<FrodoKEMPublicKey<P>, KEMError> {
        self.pk()
    }

    /// One key generation pass gives both keys, where the provided form would run a second to
    /// regenerate the public key.
    fn generate(rng: &mut dyn RNG) -> Result<(FrodoKEMPublicKey<P>, Self), KEMError> {
        let _wipe = WipeGuard::<P::Row, KEYGEN_PAIR_WIPE_ROWS, KEYGEN_PAIR_WIPE_WORDS>::new();
        FrodoKEM::<P>::keygen_body(rng)
    }
}

/// The seed is 𝑠 ‖ 𝑠𝑒𝑒𝑑𝑆𝐸 ‖ 𝑧, the randomness key generation draws (Section 8.1, step 1), which
/// is what this key holds.
impl<P: KeyGenRandomnessLen<SEED_LEN>, const SEED_LEN: usize> KeyPairFromSeed<SEED_LEN>
    for FrodoKEMSeedPrivateKey<P>
{
    fn from_seed_out(seed: &KeyMaterial<SEED_LEN>, sk: &mut Self) -> Result<(), KEMError> {
        let _wipe = WipeGuard::<P::Row, KEYGEN_WIPE_ROWS, KEYGEN_WIPE_WORDS>::new();
        FrodoKEM::<P>::keygen_from_seed_out_body(seed, sk)
    }

    fn from_seed(seed: &KeyMaterial<SEED_LEN>) -> Result<(FrodoKEMPublicKey<P>, Self), KEMError> {
        let _wipe = WipeGuard::<P::Row, KEYGEN_PAIR_WIPE_ROWS, KEYGEN_PAIR_WIPE_WORDS>::new();
        FrodoKEM::<P>::keygen_from_seed_body(seed)
    }
}

// Re-derivation of the private key's other forms, used by the key file.
impl<P: FrodoKEMParams> FrodoKEM<P> {
    /// The public key of `seed`, through one key generation pass.
    pub(in crate::frodokem_lowmemory) fn derive_pk(seed: &[u8]) -> FrodoKEMPublicKey<P> {
        let mut pk = FrodoKEMPublicKey::<P>::zeroized();
        pk.inner.pkh =
            Self::keygen_pass(seed, &mut pk.inner.seed_A, Some(pk.inner.b.as_mut()), None);
        pk
    }

    /// The specification's encoding of the standard private key, 𝑠 ‖ 𝑠𝑒𝑒𝑑A ‖ 𝑏 ‖ S^T ‖ 𝑝𝑘ℎ
    /// (Section 8.1, step 10), written into `out` through one key generation pass.
    pub(in crate::frodokem_lowmemory) fn encode_full_sk_into(seed: &[u8], out: &mut [u8]) {
        debug_assert_eq!(out.len(), P::SK_LEN);
        let (s, rest) = out.split_at_mut(P::SEC_LEN);
        let (seed_A, rest) = rest.split_at_mut(SEED_A_LEN);
        let (b, rest) = rest.split_at_mut(P::PACKED_LEN);
        let (S_T, pkh) = rest.split_at_mut(const { 2 * P::n * NBAR });
        s.copy_from_slice(seed.split_at(P::SEC_LEN).0);
        let mut seed_A_out = [0u8; SEED_A_LEN];
        let hash = Self::keygen_pass(seed, &mut seed_A_out, Some(b), Some(S_T));
        seed_A.copy_from_slice(&seed_A_out);
        pkh.copy_from_slice(hash.as_ref());
    }
}
