//! RFC 10073 Appendix D's message representative examples, for id-MLDSA65-ECDSA-P256-SHA512
//! over `M = 00 01 .. 09` with and without a context string. M' is not returned by the API, so
//! it is checked where it is used: a composite signature of `M` splits into an ML-DSA-65
//! signature (FIPS 204, under the label as its context) and an ECDSA-P256-SHA256 one, and each
//! verifies over the appendix's M' with the component algorithm alone, and not over `M`. That
//! last is the stripping RFC 10073 Section 9 argues against: neither half is a signature of the
//! message on its own.

use bouncycastle_core::hex;
use bouncycastle_core::signature_key::{OneShotVerifyingKey, VariableLengthOneShotSigningKey};
use bouncycastle_core::traits::{KeyPairGenerator, PublicKey};
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::{ECDSAPublicKey, der};
use bouncycastle_hybrid::mldsa_composite::{
    CompositeMLDSA, CompositeMLDSAPreHasher, CompositeMLDSAPrivateKey, MLDSA65_ECDSA_P256_SHA512,
};
use bouncycastle_pqc::mldsa::{MLDSA65_PK_LEN, MLDSA65_SIG_LEN, MLDSA65PublicKey};
use bouncycastle_rng::HashDRBG_SHA512;

type A = MLDSA65_ECDSA_P256_SHA512;

/// "The input message for this example is the hex string "00 01 02 03 04 05 06 07 08 09"."
const M: [u8; 10] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9];

/// The second example's context, "an 8-byte context string".
const CTX: &str = "0813061205162623";

/// Both examples' PH(M), SHA-512 of `M`.
const PH_M: &str = "0f89ee1fcb7b0a4f7809d1267a029719004c5a5e5ec323a7c3523a20974f9a3f202f56fadba4cd9e8d654ab9f2e96dc5c795ea176fa20ede8d854c342f903533";

/// The first example's M', without a context.
const M_PRIME: &str = "436f6d706f73697465416c676f726974686d5369676e61747572657332303235434f4d505349472d4d4c44534136352d45434453412d503235362d534841353132000f89ee1fcb7b0a4f7809d1267a029719004c5a5e5ec323a7c3523a20974f9a3f202f56fadba4cd9e8d654ab9f2e96dc5c795ea176fa20ede8d854c342f903533";

/// The second example's M', with [`CTX`].
const M_PRIME_WITH_CTX: &str = "436f6d706f73697465416c676f726974686d5369676e61747572657332303235434f4d505349472d4d4c44534136352d45434453412d503235362d5348413531320808130612051626230f89ee1fcb7b0a4f7809d1267a029719004c5a5e5ec323a7c3523a20974f9a3f202f56fadba4cd9e8d654ab9f2e96dc5c795ea176fa20ede8d854c342f903533";

#[test]
fn ph_of_m_is_appendix_d() {
    let mut ph = [0u8; A::PH_LEN];
    CompositeMLDSAPreHasher::<A>::hash_out(&M, &mut ph).unwrap();
    assert_eq!(ph.as_slice(), hex::decode(PH_M).unwrap());
}

#[test]
fn the_components_sign_appendix_d_m_prime() {
    let mut rng = HashDRBG_SHA512::new_from_os();
    let (pk, sk) = CompositeMLDSAPrivateKey::<A>::generate(&mut rng).unwrap();
    let pk_bytes = pk.encode();
    let mldsa_pk = MLDSA65PublicKey::from_bytes(&pk_bytes[..MLDSA65_PK_LEN]).unwrap();
    let ecdsa_pk = ECDSAPublicKey::<P256, SHA256>::from_bytes(&pk_bytes[MLDSA65_PK_LEN..]).unwrap();

    for (ctx, m_prime) in [(Vec::new(), M_PRIME), (hex::decode(CTX).unwrap(), M_PRIME_WITH_CTX)] {
        let m_prime = hex::decode(m_prime).unwrap();
        let mut sig = [0u8; A::SIG_MAX_LEN];
        let len = sk.sign_variable_length_out(&M, &ctx, &mut rng, &mut sig).unwrap();
        let (mldsa_sig, ecdsa_sig) = sig[..len].split_at(MLDSA65_SIG_LEN);

        // "mldsaSig = ML-DSA.Sign( mldsaSK, M', mldsa_ctx=Label )"
        mldsa_pk.verify(&m_prime, A::LABEL, mldsa_sig).unwrap();
        assert!(mldsa_pk.verify(&M, A::LABEL, mldsa_sig).is_err());
        assert!(mldsa_pk.verify(&M, &ctx, mldsa_sig).is_err());

        // "tradSig = Trad.Sign( tradSK, M' )", the DER Ecdsa-Sig-Value of Section 4.
        let mut raw = [0u8; 64];
        der::decode(ecdsa_sig, &mut raw).unwrap();
        ecdsa_pk.verify(&m_prime, (), &raw).unwrap();
        assert!(ecdsa_pk.verify(&M, (), &raw).is_err());
    }
}
