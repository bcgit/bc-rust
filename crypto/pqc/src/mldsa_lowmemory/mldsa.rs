//! The ML-DSA algorithm markers, key generation and the signing and verifying workers.

use crate::mldsa_common::aux_functions::{bitpack_gamma1_out, sample_in_ball};
use crate::mldsa_common::polynomial::Polynomial;
#[cfg(all(test, feature = "fips"))]
use crate::mldsa_common::rejection_counts::{Round, count, z_check_is_off};
use crate::mldsa_lowmemory::aux_functions::{
    ZEROED_HINT_ROW, hint_get, make_hint_row, unpack_c_tilde, unpack_h_row, use_hint_row,
};
use crate::mldsa_lowmemory::low_memory_helpers::{
    compute_ct0_component, compute_w_row_out, compute_w0cs2_component, compute_wp_approx_row,
    compute_z_component, s_unpack_out,
};
use crate::mldsa_lowmemory::mldsa_keys::{MLDSAPrivateKeyInternalTrait, MLDSAPrivateKeyTrait};
use crate::mldsa_lowmemory::mldsa_keys::{
    MLDSAPublicKeyInternalTrait, MLDSAPublicKeyTrait, StoredTr,
};
use crate::mldsa_lowmemory::params::{
    FullPrivateKeyLen, MLDSA44Params, MLDSA65Params, MLDSA87Params, MLDSAParams, MLDSAParamsBase,
    SignatureLen,
};
use crate::mldsa_lowmemory::{MLDSAPublicKey, MLDSASeedPrivateKey};
use bouncycastle_core::errors::{KeyMaterialError, RNGError, SignatureError};
use bouncycastle_core::hazmat::finish_token;
use bouncycastle_core::key_material::KeyMaterial;
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::signature_key::{
    DeterministicOneShotSigningKey, DeterministicSigningKey, OneShotSigningKey,
    OneShotVerifyingKey, SignatureAlgorithm, SigningKey, VerifyingKey, verify_with_verifier,
};
use bouncycastle_core::traits::{
    Algorithm, AlgorithmOID, FinishToken, Hash, RNG, RNGExt, SignatureSigner, SignatureVerifier,
    XOFSqueezer,
};
use core::marker::PhantomData;

// imports needed just for docs
#[allow(unused_imports)]
use crate::mldsa_lowmemory::hash_mldsa;
#[allow(unused_imports)]
use bouncycastle_core::key_material::{KeyMaterial256, KeyMaterialTrait};
use bouncycastle_utils::secret::{Secret, ZeroizablePrimitive};

/*** Constants ***/

// The constants, names and XOF aliases FIPS 204 fixes for every parameter set are shared with
// `pqc::mldsa` and live in `pqc::mldsa_common`.
pub(in crate::mldsa_lowmemory) use crate::mldsa_common::{
    H, N, POLY_T0PACKED_LEN, POLY_T1PACKED_LEN,
};
#[doc(inline)]
pub use crate::mldsa_common::{ML_DSA_44_NAME, ML_DSA_65_NAME, ML_DSA_87_NAME};
#[doc(inline)]
pub use crate::mldsa_common::{MLDSA_MU_LEN, MLDSA_RND_LEN, MLDSA_SEED_LEN, MLDSA_TR_LEN};

/*** Re-exporting length constants that a caller will need instead of the entire Params objects which contains a bunch of internal algorithm detail ***/

/// Length of the \[u8] holding an ML-DSA-44 public key.
pub const MLDSA44_PK_LEN: usize = MLDSA44Params::PK_LEN;
/// Length of the \[u8] holding an ML-DSA-44 private key, which in this implementation is just a 32-byte seed.
pub const MLDSA44_SK_LEN: usize = MLDSA44Params::SK_LEN;
/// The length of the FIPS representation of the private key, which can be produced by [`MLDSAPrivateKeyTrait::encode_full_sk`]
pub const MLDSA44_FULL_SK_LEN: usize = MLDSA44Params::FULL_SK_LEN;
/// Length of the \[u8] holding an ML-DSA-44 signature value.
pub const MLDSA44_SIG_LEN: usize = MLDSA44Params::SIG_LEN;

/// Length of the \[u8] holding an ML-DSA-65 public key.
pub const MLDSA65_PK_LEN: usize = MLDSA65Params::PK_LEN;
/// Length of the \[u8] holding an ML-DSA-65 private key, which in this implementation is just a 32-byte seed.
pub const MLDSA65_SK_LEN: usize = MLDSA65Params::SK_LEN;
/// The length of the FIPS representation of the private key, which can be produced by [`MLDSAPrivateKeyTrait::encode_full_sk`]
pub const MLDSA65_FULL_SK_LEN: usize = MLDSA65Params::FULL_SK_LEN;
/// Length of the \[u8] holding an ML-DSA-65 signature value.
pub const MLDSA65_SIG_LEN: usize = MLDSA65Params::SIG_LEN;

/// Length of the \[u8] holding an ML-DSA-87 public key.
pub const MLDSA87_PK_LEN: usize = MLDSA87Params::PK_LEN;
/// Length of the \[u8] holding an ML-DSA-87 private key, which in this implementation is just a 32-byte seed.
pub const MLDSA87_SK_LEN: usize = MLDSA87Params::SK_LEN;
/// The length of the FIPS representation of the private key, which can be produced by [`MLDSAPrivateKeyTrait::encode_full_sk`]
pub const MLDSA87_FULL_SK_LEN: usize = MLDSA87Params::FULL_SK_LEN;
/// Length of the \[u8] holding an ML-DSA-87 signature value.
pub const MLDSA87_SIG_LEN: usize = MLDSA87Params::SIG_LEN;

/*** Pub Types ***/

/// The ML-DSA-44 algorithm.
pub type MLDSA44 = MLDSA<MLDSA44Params>;

/// The ML-DSA-65 algorithm.
pub type MLDSA65 = MLDSA<MLDSA65Params>;

/// The ML-DSA-87 algorithm.
pub type MLDSA87 = MLDSA<MLDSA87Params>;

impl<P: MLDSAParams> Algorithm for MLDSA<P> {
    const ALG_NAME: &'static str = P::ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = P::MAX_SECURITY_STRENGTH;
}

/// The OIDs NIST assigned in the Computer Security Objects Register: id-ml-dsa-44 { sigAlgs 17 },
/// id-ml-dsa-65 { sigAlgs 18 } and id-ml-dsa-87 { sigAlgs 19 }. As with [`Algorithm`], the values
/// belong to the parameter set, so one impl covers all three.
impl<P: MLDSAParams> AlgorithmOID for MLDSA<P> {
    const OID: &'static [u32] = P::OID;
    const OID_DER: &'static [u8] = P::OID_DER;
}

/// The ML-DSA algorithm marker for one parameter set: [`MLDSA44`], [`MLDSA65`], [`MLDSA87`].
/// It carries the metadata ([`Algorithm`], [`AlgorithmOID`]) and, through [`MLDSATrait`], key
/// generation; signing and verifying, over the message or over an external mu, are methods of
/// the keys ([`SigningKey`], [`VerifyingKey`], [`MLDSAPrivateKeyTrait`], [`MLDSAPublicKeyTrait`]),
/// with the marker as the algorithm they name.
pub struct MLDSA<P: MLDSAParams> {
    _phantom: PhantomData<P>,
}

impl<P: MLDSAParams> MLDSA<P> {
    /// Performs the first step of key generation to transform the single provided seed into a set of internal intermediate seeds.
    ///
    /// Unlike other interfaces across the library that take an &impl KeyMaterial, this one
    /// specifically takes a 32-byte [`KeyMaterial256`] and checks that it has [`KeyType::Seed`] and
    /// the appropriate [`SecurityStrength`] for the requested ML-DSA parameter set.
    ///
    /// If you happen to have your seed in a larger KeyMaterial, you'll have to copy it into a
    /// correctly-sized [`KeyMaterial256`] using [`KeyMaterialTrait::truncate`].
    pub(in crate::mldsa_lowmemory) fn keygen_internal(
        seed: &KeyMaterial256,
    ) -> Result<(MLDSAPublicKey<P>, MLDSASeedPrivateKey<P>), SignatureError> {
        let (sk, pk) = MLDSASeedPrivateKey::<P>::from_keymaterial_with_pk(seed)?;
        Ok((pk, sk))
    }
}

impl<P: MLDSAParams> MLDSATrait<P> for MLDSA<P> {
    /*** Key Generation and PK / SK consistency checks ***/

    /// Imports a secret key from a seed.
    fn keygen_from_seed(
        seed: &KeyMaterial<32>,
    ) -> Result<(MLDSAPublicKey<P>, MLDSASeedPrivateKey<P>), SignatureError> {
        Self::keygen_internal(seed)
    }
    fn keygen_from_seed_out(
        seed: &KeyMaterial<32>,
        pk: &mut MLDSAPublicKey<P>,
        sk: &mut MLDSASeedPrivateKey<P>,
    ) -> Result<(), SignatureError> {
        sk.fill_out(seed, pk)
    }
    /// Imports a secret key from both a seed and an encoded_sk.
    ///
    /// This is a convenience function to expand the key from seed and compare it against
    /// the provided `encoded_sk` using a constant-time equality check.
    /// If everything checks out, the secret key is returned fully populated with pk and seed.
    /// If the provided key and derived key don't match, an error is returned.
    fn keygen_from_seed_and_encoded<const FULL_SK_LEN: usize>(
        seed: &KeyMaterial<32>,
        encoded_sk: &[u8; FULL_SK_LEN],
    ) -> Result<(MLDSAPublicKey<P>, MLDSASeedPrivateKey<P>), SignatureError>
    where
        P: FullPrivateKeyLen<FULL_SK_LEN>,
    {
        #[cfg(feature = "fips")]
        crate::mldsa_lowmemory::self_test::require_passed()?;
        // An import, checked against the encoding it came with: no pair-wise consistency test.
        let (sk, pk) = MLDSASeedPrivateKey::<P>::new_with_pk(seed)?;

        // The stored form of a key here is the seed itself, so the only encoding worth checking
        // against is the FIPS 204 Algorithm 24 one a conventionally exported key arrives in.
        let mut encoded = Secret::<[u8; FULL_SK_LEN]>::new();
        sk.encode_full_sk_below_gate_out(&mut encoded);
        if !bouncycastle_utils::ct::ct_eq_bytes(&encoded[..], encoded_sk) {
            return Err(SignatureError::KeyGenError("Encoded key does not match generated key"));
        }

        Ok((pk, sk))
    }
    /// Given a public key and a secret key, check that the public key matches the secret key.
    /// This is a sanity check that the public key was generated correctly from the secret key.
    ///
    /// At the current time, this is only possible if `sk` either contains a public key (in which case
    /// the two pk's are encoded and compared for byte equality), or if `sk` contains a seed
    /// (in which case a keygen_from_seed is run and then the pk's compared).
    ///
    /// Returns either `()` or [`SignatureError::ConsistencyCheckFailed`].
    fn keypair_consistency_check(
        pk: &MLDSAPublicKey<P>,
        sk: &MLDSASeedPrivateKey<P>,
    ) -> Result<(), SignatureError> {
        #[cfg(feature = "fips")]
        crate::mldsa_lowmemory::self_test::require_passed()?;
        // Two keys that were never filled agree with each other, and are not a key pair.
        pk.check_filled()?;
        sk.check_filled()?;
        // tr = H(pk) was computed when the key was built, so no derivation is needed here.
        if bouncycastle_utils::ct::ct_eq_bytes(sk.tr(), pk.tr()) {
            Ok(())
        } else {
            Err(SignatureError::ConsistencyCheckFailed)
        }
    }
}

/// Algorithm 7 ML-DSA.Sign_internal(𝑠𝑘, 𝑀′, 𝑟𝑛𝑑), taking an externally computed mu in place of
/// M'. The key traits' `sign_mu_*` methods call it.
///
/// This function is a mash-up of keyGen (Algorithm 6) and sign (Algorithm 7),
/// with a special emphasis on deriving values only as they are needed, which in particular
/// means that matrices and vectors are processed row or component-wise.
pub(in crate::mldsa_lowmemory) fn sign_internal<
    P: SignatureLen<SIG_LEN>,
    SK: MLDSAPrivateKeyInternalTrait<P>,
    const SIG_LEN: usize,
>(
    sk: &SK,
    mu: &[u8; 64],
    rnd: &[u8; MLDSA_RND_LEN],
    output: &mut [u8; SIG_LEN],
) -> Result<usize, SignatureError> {
    output.fill(0);

    // This function is a mash-up of keyGen (Algorithm 6) and sign (Algorithm 7),
    // with a special emphasis on deriving values only as they are needed, which in particular
    // means that matrices and vectors are processed row or component-wise.

    // This has been kept as clean as possible for correspondence with the FIPS,
    // but things have been moved around so that unnamed scopes can be used to limit how many
    // stack variables are alive at the same time.

    // 1: (𝜌, 𝐾, 𝑡𝑟, 𝐬1, 𝐬2, 𝐭0) ← skDecode(𝑠𝑘)
    // to avoid having all of it in memory at the same time,
    // components are derived as they are needed.

    // s1 and s2 are computed once here and kept in the compressed encoding specified in FIPS 204
    // Alg 17, one polynomial unpacked at a time where it is used.
    let mut s1_packed = Secret::<P::S1Packed>::new();
    sk.compute_s1_packed_out(&mut s1_packed);
    let mut s2_packed = Secret::<P::S2Packed>::new();
    sk.compute_s2_packed_out(&mut s2_packed);
    // A row of 𝐬1, 𝐬2 or 𝐭0, unpacked or derived where it is used.
    let mut key_row = Secret::<Polynomial>::new();

    // 6: 𝜇 ← H(BytesToBits(𝑡𝑟)||𝑀 ′, 64)
    // skip: mu has already been provided

    // Alg 7; 7: 𝜌″ ← H(𝐾||𝑟𝑛𝑑||𝜇, 64)
    let rho_p_p: Secret<[u8; 64]> = {
        let mut h = H::new();
        h.do_update(sk.K());
        h.do_update(rnd);
        h.do_update(mu);
        let mut rho_p_p: Secret<[u8; 64]> = Secret::new();
        let mut h = h.finish_squeezer(&finish_token());
        h.do_output_out(&mut *rho_p_p);

        rho_p_p
    };

    // 8: 𝜅 ← 0
    //  ▷ initialize counter 𝜅
    let mut kappa: u16 = 0;

    let z_offset = P::C_TILDE_LEN;
    let hint_offset = P::C_TILDE_LEN + P::l * P::POLY_Z_PACKED_LEN;

    loop {
        // FIPS 204 s. 6.2 allows:
        //   "Implementations may limit the number of iterations in this loop to not exceed a finite maximum value."
        // mutants note: there is no test for this because we don't have access to a KAT that will exceed this limit.
        if kappa > 1000 * P::k as u16 {
            // "the signing algorithm shall return a constant that represents an error and no
            // other output, destroying the results of the unsuccessful signing attempts"
            // (FIPS 204 s. 6.2): the rejected candidate's c~ and z are in `output`.
            output.fill(0);
            return Err(SignatureError::RejectionLimitExceeded);
        }
        #[cfg(all(test, feature = "fips"))]
        count(Round::Began);

        // 11-15: derive c_tilde without materializing y_hat or w as full vectors.
        let sig_val_c_tilde = {
            // scope for hash
            let mut hash = H::new();
            hash.do_update(mu);
            for row in 0..P::k {
                // 𝐰 is secret until it is cut down to 𝐰1 in place.
                let mut w = Secret::<Polynomial>::new();
                compute_w_row_out::<P>(sk.rho(), &rho_p_p, kappa, row, &mut w);
                w.high_bits_inplace::<P>();
                hash.do_update(w.w1_encode::<P>().as_ref());
            }
            let mut sig_val_c_tilde = <P::SigCTilde as ZeroizablePrimitive>::ZEROED;
            let mut hash = hash.finish_squeezer(&finish_token());
            hash.do_output_out(sig_val_c_tilde.as_mut());
            sig_val_c_tilde
        };
        // 16: 𝑐 ∈ 𝑅𝑞 ← SampleInBall(c_tilde)
        // 17: 𝑐_hat ← NTT(𝑐)
        // optimization note: c_hat is used basically until the end, it can't really be scoped
        let mut c_hat = sample_in_ball::<P>(&sig_val_c_tilde);
        c_hat.ntt();

        output.fill(0);
        output[..P::C_TILDE_LEN].copy_from_slice(sig_val_c_tilde.as_ref());

        // The 𝐳 coordinates occupy `P::l` consecutive `P::POLY_Z_PACKED_LEN`-byte windows
        // starting at `z_offset`.
        debug_assert!(z_offset + P::l * P::POLY_Z_PACKED_LEN <= SIG_LEN);

        // 18-23 (z path): compute and encode each z polynomial directly into the caller buffer.
        let mut rejected = false;
        for col in 0..P::l {
            // 𝐳 = 𝐲 + 𝑐𝐬1, secret until a round is accepted, and in a rejected one for good.
            let mut z = Secret::<Polynomial>::new();
            s_unpack_out::<P, _>(&s1_packed, col, &mut key_row);
            let z_rejected =
                !compute_z_component::<P>(&key_row, &rho_p_p, &c_hat, kappa, col, &mut z);
            #[cfg(all(test, feature = "fips"))]
            let z_rejected = z_rejected && !z_check_is_off();
            if z_rejected {
                #[cfg(all(test, feature = "fips"))]
                count(Round::Z);
                rejected = true;
                break;
            }

            let start = z_offset + col * P::POLY_Z_PACKED_LEN;
            bitpack_gamma1_out::<P>(&z, &mut output[start..start + P::POLY_Z_PACKED_LEN]);
        }

        if rejected {
            // mutants note: the `fips` self-test's vector takes this branch, and no other test
            // does
            kappa += P::l as u16;
            continue;
        }

        // 19-28 (hint path): recompute rows as needed and write the packed hint directly.
        let mut hint_count = 0usize;
        for row in 0..P::k {
            let mut w = Secret::<Polynomial>::new();
            compute_w_row_out::<P>(sk.rho(), &rho_p_p, kappa, row, &mut w);
            // 𝐰0 − 𝑐𝐬2 + 𝑐𝐭0 and 𝑐𝐭0, derived from the key.
            let mut w0_cs2_ct0 = Secret::<Polynomial>::new();
            let mut ct0 = Secret::<Polynomial>::new();
            s_unpack_out::<P, _>(&s2_packed, row, &mut key_row);
            if !compute_w0cs2_component::<P>(&key_row, &w, &c_hat, &mut w0_cs2_ct0) {
                #[cfg(all(test, feature = "fips"))]
                count(Round::R0);
                rejected = true;
                break;
            }

            // t0 is not kept in any form: `compute_t0_row_out` re-derives this row from the
            // packed s1 and s2 each time.
            sk.compute_t0_row_out(row, &s1_packed, &s2_packed, &mut key_row);
            if !compute_ct0_component::<P>(&key_row, &c_hat, &mut ct0) {
                #[cfg(all(test, feature = "fips"))]
                count(Round::Ct0);
                rejected = true;
                break;
            }

            w0_cs2_ct0.add_ntt(&ct0);
            w0_cs2_ct0.conditional_add_q();

            w.high_bits_inplace::<P>();
            let mut hint_row = ZEROED_HINT_ROW;
            let weight = make_hint_row::<P>(&w0_cs2_ct0, &w, &mut hint_row);
            let next_hint_count = hint_count + weight as usize;

            // mutants note: the `fips` self-test's vector takes this branch, and no other test
            // does
            if next_hint_count > P::omega as usize {
                #[cfg(all(test, feature = "fips"))]
                count(Round::Hint);
                rejected = true;
                break;
            }

            for idx in 0..N {
                if hint_get(&hint_row, idx) != 0 {
                    output[hint_offset + hint_count] = idx as u8;
                    hint_count += 1;
                }
            }
            debug_assert_eq!(hint_count, next_hint_count);
            output[hint_offset + P::omega as usize + row] = hint_count as u8;
        }

        if rejected {
            kappa += P::l as u16;
            continue;
        }

        break;
    }

    Ok(SIG_LEN)
}

/// Algorithm 8 ML-DSA.Verify_internal(𝑝𝑘, 𝑀′, 𝜎), taking an externally computed mu in place of
/// M'. The key traits' `verify_mu` calls it.
/// Input: Public key 𝑝𝑘 ∈ 𝔹32+32𝑘(bitlen (𝑞−1)−𝑑) and message 𝑀′ ∈ {0, 1}∗ .
/// Input: Signature 𝜎 ∈ 𝔹𝜆/4+ℓ⋅32⋅(1+bitlen (𝛾1−1))+𝜔+𝑘.
pub(in crate::mldsa_lowmemory) fn verify_internal<
    P: SignatureLen<SIG_LEN>,
    PK: MLDSAPublicKeyInternalTrait<P>,
    const SIG_LEN: usize,
>(
    pk: &PK,
    mu: &[u8; 64],
    sig: &[u8; SIG_LEN],
) -> Result<(), SignatureError> {
    // 1: (𝜌, 𝐭1) ← pkDecode(𝑝𝑘)
    // Already done -- the pk struct is already decoded

    // 5: 𝐀 ← ExpandA(𝜌)
    //   ▷ 𝐀 is generated and stored in NTT representation as 𝐀
    // This is  done one row / polynomial at a time to reduce peak memory usage so that
    // the entirety of A_hat is never in memory at the same time.

    // 6: 𝑡𝑟 ← H(𝑝𝑘, 64)
    // 7: 𝜇 ← (H(BytesToBits(𝑡𝑟)||𝑀 ′, 64))
    //   ▷ message representative that may optionally be
    //     computed in a different cryptographic module
    // skip because this function is being handed mu

    // 8: 𝑐 ∈ 𝑅𝑞 ← SampleInBall(c_tilde)
    // NTT(𝑐) from line 9 is taken once here rather than once per row below.
    let mut c_hat = sample_in_ball::<P>(&unpack_c_tilde::<P>(sig));
    c_hat.ntt();

    // 12: 𝑐_tilde_p ← H(𝜇||w1Encode(𝐰1'), 𝜆/4)
    // ▷ hash it; this should match 𝑐_tilde
    let mut hash = H::new();
    hash.do_update(mu);

    for row in 0..P::k {
        // 9: 𝐰′_approx ← NTT−1(𝐀_hat ∘ NTT(𝐳) − NTT(𝑐) ∘ NTT(𝐭1 ⋅ 2^𝑑))
        let mut wp_approx = match compute_wp_approx_row::<P, SIG_LEN>(
            pk.rho(),
            sig,
            pk.unpack_t1_row(row),
            &c_hat,
            row,
        ) {
            Some(wp_approx) => wp_approx,
            // means the norm check on z failed
            None => return Err(SignatureError::SignatureVerificationFailed),
        };

        // `None` means the encoded hint is malformed: out-of-order indices, more than OMEGA
        // bits set, or nonzero padding
        let Some(h_i) = unpack_h_row::<P, SIG_LEN>(row, sig) else {
            return Err(SignatureError::SignatureVerificationFailed);
        };

        // 10: 𝐰1′ ← UseHint(𝐡, 𝐰'_approx)
        // ▷ reconstruction of signer’s commitment
        use_hint_row::<P>(&mut wp_approx, &h_i);
        hash.do_update(wp_approx.w1_encode::<P>().as_ref());
    }

    let mut c_tilde_p = <P::SigCTilde as ZeroizablePrimitive>::ZEROED;
    let mut hash = hash.finish_squeezer(&finish_token());
    hash.do_output_out(c_tilde_p.as_mut());

    // Verification is also done in constant time
    // 13 (second half): return [[ ||𝐳||∞ < 𝛾1 − 𝛽]] and [[𝑐 ̃ = 𝑐′ ]]
    //   note: the first half of this check (the norm check) is buried in unpack_z_row(),
    //         which is called from compute_wp_approx_row()
    if bouncycastle_utils::ct::ct_eq_bytes(unpack_c_tilde::<P>(sig).as_ref(), c_tilde_p.as_ref()) {
        Ok(())
    } else {
        Err(SignatureError::SignatureVerificationFailed)
    }
}

/// Trait for all three of the ML-DSA algorithm variants.
pub trait MLDSATrait<P: MLDSAParams>: Sized {
    /// Key generation from the caller's RNG, which must offer at least the parameter set's
    /// security strength.
    // Should still be ok in FIPS mode, provided that you're using the FIPS-approved RNG.
    fn keygen(
        rng: &mut dyn RNG,
    ) -> Result<(MLDSAPublicKey<P>, MLDSASeedPrivateKey<P>), SignatureError> {
        #[cfg(feature = "fips")]
        crate::mldsa_lowmemory::self_test::require_passed()?;
        // Source the seed from the provided RNG
        if rng.security_strength() < P::MAX_SECURITY_STRENGTH {
            return Err(RNGError::SecurityStrengthInsufficientForAlgorithm.into());
        }
        let mut seed = KeyMaterial::<32>::new();
        rng.fill_keymaterial_out(&mut seed)?;
        Self::keygen_from_seed(&seed)
    }
    /// [`keygen`](Self::keygen) into keys the caller holds: each field of the private key is
    /// computed in `sk` itself, so no copy of it is staged on the way and none is left behind by
    /// a move, which wipes nothing. Start from [`MLDSASeedPrivateKey::zeroized`] and
    /// [`MLDSAPublicKey::zeroized`]. Both keys are cleared first and left so on every error.
    fn keygen_out(
        rng: &mut dyn RNG,
        pk: &mut MLDSAPublicKey<P>,
        sk: &mut MLDSASeedPrivateKey<P>,
    ) -> Result<(), SignatureError> {
        pk.clear();
        sk.clear();
        #[cfg(feature = "fips")]
        crate::mldsa_lowmemory::self_test::require_passed()?;
        if rng.security_strength() < P::MAX_SECURITY_STRENGTH {
            return Err(RNGError::SecurityStrengthInsufficientForAlgorithm.into());
        }
        let mut seed = KeyMaterial::<32>::new();
        rng.fill_keymaterial_out(&mut seed)?;
        Self::keygen_from_seed_out(&seed, pk, sk)
    }
    /// Imports a secret key from a seed.
    fn keygen_from_seed(
        seed: &KeyMaterial<32>,
    ) -> Result<(MLDSAPublicKey<P>, MLDSASeedPrivateKey<P>), SignatureError>;
    /// [`keygen_from_seed`](Self::keygen_from_seed) into keys the caller holds; see
    /// [`keygen_out`](Self::keygen_out).
    fn keygen_from_seed_out(
        seed: &KeyMaterial<32>,
        pk: &mut MLDSAPublicKey<P>,
        sk: &mut MLDSASeedPrivateKey<P>,
    ) -> Result<(), SignatureError>;
    /// Imports a secret key from a seed and checks it against the same key in the FIPS 204
    /// Algorithm 24 skEncode() form, `FULL_SK_LEN` bytes, with a constant-time comparison.
    ///
    /// A key here is stored as its seed, so this is the check for a caller who holds both the
    /// seed and a conventionally exported private key and wants to know they agree. On a
    /// mismatch [`SignatureError::KeyGenError`] is returned.
    fn keygen_from_seed_and_encoded<const FULL_SK_LEN: usize>(
        seed: &KeyMaterial<32>,
        encoded_sk: &[u8; FULL_SK_LEN],
    ) -> Result<(MLDSAPublicKey<P>, MLDSASeedPrivateKey<P>), SignatureError>
    where
        P: FullPrivateKeyLen<FULL_SK_LEN>;
    /// Given a public key and a secret key, check that the public key matches the secret key.
    /// This is a sanity check that the public key was generated correctly from the secret key.
    ///
    /// At the current time, this is only possible if `sk` either contains a public key (in which case
    /// the two pk's are encoded and compared for byte equality), or if `sk` contains a seed
    /// (in which case a keygen_from_seed is run and then the pk's compared).
    ///
    /// Returns either `()` or [`SignatureError::ConsistencyCheckFailed`].
    fn keypair_consistency_check(
        pk: &MLDSAPublicKey<P>,
        sk: &MLDSASeedPrivateKey<P>,
    ) -> Result<(), SignatureError>;
}

impl<P: MLDSAParams> SignatureAlgorithm for MLDSA<P> {
    type Context<'c> = &'c [u8];
}

/// Draws `rnd` (FIPS 204 Section 5.4: "the 32-byte random value 𝑟𝑛𝑑 shall be generated by the
/// cryptographic module that generates the signature (i.e., that runs ML-DSA.Sign_internal)").
/// Into `rnd`, so that the bytes go from the RNG to a wiped slot and not through a return value.
pub(in crate::mldsa_lowmemory) fn draw_rnd(
    rng: &mut dyn RNG,
    rnd: &mut Rnd,
) -> Result<(), SignatureError> {
    #[cfg(feature = "fips")]
    crate::mldsa_lowmemory::self_test::require_passed()?;
    rng.next_bytes_exact_out(&mut rnd[..])?;
    Ok(())
}

/// Refuses a private key that was never filled, by its `tr`; see
/// [`MLDSASeedPrivateKey::zeroized`].
pub(in crate::mldsa_lowmemory) fn check_filled_tr(
    tr: &[u8; MLDSA_TR_LEN],
) -> Result<(), SignatureError> {
    if *tr == [0u8; MLDSA_TR_LEN] {
        return Err(KeyMaterialError::ActingOnZeroizedKey.into());
    }
    Ok(())
}

/// The signing randomizer `rnd`, wiped when dropped.
pub(in crate::mldsa_lowmemory) type Rnd = Secret<[u8; MLDSA_RND_LEN]>;

/// An ML-DSA signature in progress: FIPS 204 Algorithm 7, with the message representative
/// (line 6) built as the message streams in. Made by [`SigningKey::create_signer`] on an ML-DSA
/// private key, which it borrows; the signing randomizer is fixed when the signer is made, and
/// the key is expanded from its seed only when the signature is finished.
pub struct MLDSASigner<'k, P: MLDSAParams, SK: MLDSAPrivateKeyTrait<P>> {
    _phantom: PhantomData<P>,
    sk: &'k SK,
    mu_builder: MuBuilder,
    rnd: Rnd,
}

fn new_signer<'k, P: MLDSAParams, SK: MLDSAPrivateKeyTrait<P>>(
    sk: &'k SK,
    rnd: &[u8; MLDSA_RND_LEN],
    ctx: &[u8],
) -> Result<MLDSASigner<'k, P, SK>, SignatureError> {
    // With `fips`, `create_mu_builder` asks the self-test gate, before anything else is done.
    let mut signer = MLDSASigner {
        _phantom: PhantomData,
        sk,
        mu_builder: sk.create_mu_builder(ctx)?,
        rnd: Rnd::new(),
    };
    *signer.rnd = *rnd;
    Ok(signer)
}

impl<P: MLDSAParams, SK: MLDSAPrivateKeyTrait<P>> Algorithm for MLDSASigner<'_, P, SK> {
    const ALG_NAME: &'static str = P::ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = P::MAX_SECURITY_STRENGTH;
}

impl<P: SignatureLen<SIG_LEN>, SK: MLDSAPrivateKeyTrait<P>, const SIG_LEN: usize>
    SignatureSigner<SIG_LEN> for MLDSASigner<'_, P, SK>
{
    fn do_update(&mut self, msg_chunk: &[u8]) {
        #[cfg(feature = "fips")]
        crate::mldsa_lowmemory::self_test::assert_operational();
        self.mu_builder.do_update(msg_chunk);
    }

    fn finish_signature_into(
        &mut self,
        token: &FinishToken,
        output: &mut [u8; SIG_LEN],
    ) -> Result<usize, SignatureError> {
        output.fill(0);
        #[cfg(feature = "fips")]
        crate::mldsa_lowmemory::self_test::require_passed()?;
        let mu = self.mu_builder.finish(token);
        self.sk.sign_mu_with_rnd_out(&mu, &self.rnd, output)
    }
}

/// An ML-DSA verification in progress: FIPS 204 Algorithm 8, with the message representative
/// (line 7) built as the message streams in. Made by [`VerifyingKey::create_verifier`] on an
/// ML-DSA public key, which it borrows.
pub struct MLDSAVerifier<'k, P: MLDSAParams, PK: MLDSAPublicKeyTrait<P>, const SIG_LEN: usize> {
    _phantom: PhantomData<P>,
    pk: &'k PK,
    mu_builder: MuBuilder,
}

fn new_verifier<'k, P: MLDSAParams, PK: MLDSAPublicKeyTrait<P>, const SIG_LEN: usize>(
    pk: &'k PK,
    ctx: &[u8],
) -> Result<MLDSAVerifier<'k, P, PK, SIG_LEN>, SignatureError> {
    // With `fips`, `create_mu_builder` asks the self-test gate, before anything else is done.
    Ok(MLDSAVerifier { _phantom: PhantomData, pk, mu_builder: pk.create_mu_builder(ctx)? })
}

impl<P: SignatureLen<SIG_LEN>, PK: MLDSAPublicKeyTrait<P>, const SIG_LEN: usize> Algorithm
    for MLDSAVerifier<'_, P, PK, SIG_LEN>
{
    const ALG_NAME: &'static str = P::ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = P::MAX_SECURITY_STRENGTH;
}

impl<P: SignatureLen<SIG_LEN>, PK: MLDSAPublicKeyTrait<P>, const SIG_LEN: usize> SignatureVerifier
    for MLDSAVerifier<'_, P, PK, SIG_LEN>
{
    fn do_update(&mut self, msg_chunk: &[u8]) {
        #[cfg(feature = "fips")]
        crate::mldsa_lowmemory::self_test::assert_operational();
        self.mu_builder.do_update(msg_chunk);
    }

    fn finish_signature_verify(
        &mut self,
        token: &FinishToken,
        sig: &[u8],
    ) -> Result<(), SignatureError> {
        #[cfg(feature = "fips")]
        crate::mldsa_lowmemory::self_test::require_passed()?;
        let mu = self.mu_builder.finish(token);
        let sig: &[u8; SIG_LEN] = sig.try_into().map_err(|_| {
            SignatureError::LengthError("Signature value is not the correct length.")
        })?;
        self.pk.verify_mu(&mu, sig)
    }
}

/// The body of the one-shots over a message: mu built over `msg` in this frame, then Algorithm
/// 7 with `rnd`, which the caller holds. No signer is built, so `rnd` is not moved with one and
/// left behind.
fn sign_msg_with_rnd<
    P: SignatureLen<SIG_LEN>,
    SK: MLDSAPrivateKeyTrait<P>,
    const SIG_LEN: usize,
>(
    sk: &SK,
    msg: &[u8],
    ctx: &[u8],
    rnd: &[u8; MLDSA_RND_LEN],
    output: &mut [u8; SIG_LEN],
) -> Result<usize, SignatureError> {
    output.fill(0);
    // With `fips`, `create_mu_builder` asks the self-test gate first.
    let mut mu_builder = sk.create_mu_builder(ctx)?;
    mu_builder.do_update(msg);
    let mu = mu_builder.do_final();
    sk.sign_mu_with_rnd_out(&mu, rnd, output)
}

/*** The role impls, for the parameter set the key belongs to ***/

impl<P: SignatureLen<SIG_LEN>, const SIG_LEN: usize> SigningKey<MLDSA<P>, SIG_LEN>
    for MLDSASeedPrivateKey<P>
{
    type Signer<'k>
        = MLDSASigner<'k, P, Self>
    where
        Self: 'k;

    fn create_signer<'k>(
        &'k self,
        ctx: &[u8],
        rng: &mut dyn RNG,
    ) -> Result<Self::Signer<'k>, SignatureError> {
        let mut rnd = Rnd::new();
        draw_rnd(rng, &mut rnd)?;
        new_signer(self, &rnd, ctx)
    }
}

impl<P: SignatureLen<SIG_LEN>, const SIG_LEN: usize> OneShotSigningKey<MLDSA<P>, SIG_LEN>
    for MLDSASeedPrivateKey<P>
{
    fn sign_out(
        &self,
        msg: &[u8],
        ctx: &[u8],
        rng: &mut dyn RNG,
        output: &mut [u8; SIG_LEN],
    ) -> Result<usize, SignatureError> {
        output.fill(0);
        let mut rnd = Rnd::new();
        draw_rnd(rng, &mut rnd)?;
        sign_msg_with_rnd::<P, Self, SIG_LEN>(self, msg, ctx, &rnd, output)
    }
}

/// FIPS 204 Section 3.4, the deterministic variant: `rnd` is 32 zero bytes, so the signature is a
/// function of the key and the message alone. See the module docs on `rnd` for what that gives up.
impl<P: SignatureLen<SIG_LEN>, const SIG_LEN: usize> DeterministicSigningKey<MLDSA<P>, SIG_LEN>
    for MLDSASeedPrivateKey<P>
{
    type Signer<'k>
        = MLDSASigner<'k, P, Self>
    where
        Self: 'k;

    fn create_signer_deterministic<'k>(
        &'k self,
        ctx: &[u8],
    ) -> Result<Self::Signer<'k>, SignatureError> {
        new_signer(self, &[0u8; MLDSA_RND_LEN], ctx)
    }
}

impl<P: SignatureLen<SIG_LEN>, const SIG_LEN: usize>
    DeterministicOneShotSigningKey<MLDSA<P>, SIG_LEN> for MLDSASeedPrivateKey<P>
{
    fn sign_deterministic_out(
        &self,
        msg: &[u8],
        ctx: &[u8],
        output: &mut [u8; SIG_LEN],
    ) -> Result<usize, SignatureError> {
        sign_msg_with_rnd::<P, Self, SIG_LEN>(self, msg, ctx, &[0u8; MLDSA_RND_LEN], output)
    }
}

impl<P: SignatureLen<SIG_LEN>, const SIG_LEN: usize> VerifyingKey<MLDSA<P>, SIG_LEN>
    for MLDSAPublicKey<P>
{
    type Verifier<'k>
        = MLDSAVerifier<'k, P, Self, SIG_LEN>
    where
        Self: 'k;

    fn create_verifier<'k>(&'k self, ctx: &[u8]) -> Result<Self::Verifier<'k>, SignatureError> {
        new_verifier(self, ctx)
    }
}

impl<P: SignatureLen<SIG_LEN>, const SIG_LEN: usize> OneShotVerifyingKey<MLDSA<P>, SIG_LEN>
    for MLDSAPublicKey<P>
{
    fn verify(&self, msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<(), SignatureError> {
        let verifier = VerifyingKey::<MLDSA<P>, SIG_LEN>::create_verifier(self, ctx)?;
        verify_with_verifier(verifier, msg, sig)
    }
}

// The message representative builder is shared with the other ML-DSA module and lives in
// `pqc::mldsa_common`.
#[doc(inline)]
pub use crate::mldsa_common::mu_builder::{MuBuilder, SUSPENDED_MU_BUILDER_STATE_LEN};

/// Generation is [`MLDSATrait::keygen_out`], which gives the public key as well, so
/// [`generate`](bouncycastle_core::traits::KeyPairGenerator::generate) keeps it rather than
/// deriving it again; [`pub_key`](bouncycastle_core::traits::KeyPairGenerator::pub_key) is
/// [`derive_pk`](crate::mldsa_lowmemory::MLDSAPrivateKeyTrait::derive_pk), a key generation's worth of work.
impl<P: MLDSAParams> bouncycastle_core::traits::KeyPairFromSeed<32> for MLDSASeedPrivateKey<P> {
    /// FIPS 204 ML-DSA.KeyGen_internal from the 32-byte seed `xi`.
    fn from_seed_out(seed: &KeyMaterial<32>, sk: &mut Self) -> Result<(), SignatureError> {
        MLDSA::<P>::keygen_from_seed_out(seed, &mut MLDSAPublicKey::zeroized(), sk)
    }

    fn from_seed(seed: &KeyMaterial<32>) -> Result<(MLDSAPublicKey<P>, Self), SignatureError> {
        MLDSA::<P>::keygen_from_seed(seed)
    }
}

impl<P: MLDSAParams> bouncycastle_core::traits::KeyPairGenerator for MLDSASeedPrivateKey<P> {
    type PublicKey = MLDSAPublicKey<P>;
    type Error = SignatureError;

    fn zeroized() -> Self {
        Self::zeroized()
    }

    fn generate_out(rng: &mut dyn RNG, sk: &mut Self) -> Result<(), SignatureError> {
        MLDSA::<P>::keygen_out(rng, &mut MLDSAPublicKey::zeroized(), sk)
    }

    fn pub_key(&self) -> Result<MLDSAPublicKey<P>, SignatureError> {
        #[cfg(feature = "fips")]
        crate::mldsa_lowmemory::self_test::require_passed()?;
        self.check_filled()?;
        Ok(crate::mldsa_lowmemory::MLDSAPrivateKeyTrait::derive_pk(self))
    }

    fn generate(rng: &mut dyn RNG) -> Result<(MLDSAPublicKey<P>, Self), SignatureError> {
        let mut pk = MLDSAPublicKey::zeroized();
        let mut sk = Self::zeroized();
        MLDSA::<P>::keygen_out(rng, &mut pk, &mut sk)?;
        Ok((pk, sk))
    }
}
