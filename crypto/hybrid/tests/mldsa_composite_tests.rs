//! Composite ML-DSA (RFC 10073) through the key types of `bouncycastle_hybrid::mldsa_composite`,
//! on keys generated here: every algorithm whose key generation is quick in a debug build, the
//! ten with an elliptic-curve component and the two with RSA-2048, is held to the behaviour of
//! `mldsa_composite_common`. The RSA-3072 and RSA-4096 composites are held to it on RFC 10073's
//! own keys, in `mldsa_composite_bc-test-data.rs`. The algorithms' identifiers, labels and
//! signature sizes are checked here against RFC 10073 Section 6 and Appendix A and RFC 10082
//! Table 1 for all 18, and their key sizes against their components'.

mod mldsa_composite_common;

use bouncycastle_core::errors::{RNGError, SignatureError};
use bouncycastle_core::hex;
use bouncycastle_core::key_material::{KeyMaterial0, KeyMaterial512, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::signature_key::{
    OneShotSigningKey, OneShotVerifyingKey, VariableLengthOneShotSigningKey,
    VariableLengthSigningKey,
};
use bouncycastle_core::traits::{HashOneShot, KeyPairGenerator, PrivateKey, PublicKey, RNG};
use bouncycastle_digest::sha2::{SHA256, SHA512};
use bouncycastle_digest::sha3::SHAKE256;
use bouncycastle_ec::curve::Curve;
use bouncycastle_ec::{Bp256r1, Bp384r1, P256, P384, P521, ed448, ed25519};
use bouncycastle_hybrid::mldsa_composite::*;
use bouncycastle_modexp::rsa::{RSA2048, RSA3072, RSA4096, RSASize};
use bouncycastle_pqc::mldsa::{
    MLDSA44_PK_LEN, MLDSA44_SIG_LEN, MLDSA65_PK_LEN, MLDSA65_SIG_LEN, MLDSA87_PK_LEN,
    MLDSA87_SIG_LEN,
};
use bouncycastle_rng::hazmat::NewUninitialized;
use bouncycastle_rng::{HashDRBG_SHA512, SP800_90A_DRBG};
use mldsa_composite_common::{MSG, ZEROIZED, exercise, generation, other_keys, rng, zeroized};

fn generated<A, const PK_LEN: usize, const SK_LEN: usize, const SIG_LEN: usize>()
where
    A: CompositePublicKeyLen<PK_LEN>
        + CompositePrivateKeyLen<SK_LEN>
        + CompositeMaxSignatureLen<SIG_LEN>,
{
    let (pk, sk) = generation::<A>();
    exercise::<A, PK_LEN, SK_LEN, SIG_LEN>(&pk, &sk);
    let (other, _) = CompositeMLDSAPrivateKey::<A>::generate(&mut rng()).unwrap();
    other_keys::<A, PK_LEN, SIG_LEN>(&pk, &sk, &other);
    zeroized::<A, SK_LEN, SIG_LEN>();
}

#[test]
fn mldsa44_rsa2048_pss_sha256() {
    generated::<
        MLDSA44_RSA2048_PSS_SHA256,
        { MLDSA44_RSA2048_PSS_SHA256::PK_LEN },
        { MLDSA44_RSA2048_PSS_SHA256::SK_LEN },
        { MLDSA44_RSA2048_PSS_SHA256::SIG_MAX_LEN },
    >();
}

#[test]
fn mldsa44_rsa2048_pkcs15_sha256() {
    generated::<
        MLDSA44_RSA2048_PKCS15_SHA256,
        { MLDSA44_RSA2048_PKCS15_SHA256::PK_LEN },
        { MLDSA44_RSA2048_PKCS15_SHA256::SK_LEN },
        { MLDSA44_RSA2048_PKCS15_SHA256::SIG_MAX_LEN },
    >();
}

#[test]
fn mldsa44_ed25519_sha512() {
    generated::<
        MLDSA44_Ed25519_SHA512,
        { MLDSA44_Ed25519_SHA512::PK_LEN },
        { MLDSA44_Ed25519_SHA512::SK_LEN },
        { MLDSA44_Ed25519_SHA512::SIG_MAX_LEN },
    >();
}

#[test]
fn mldsa44_ecdsa_p256_sha256() {
    generated::<
        MLDSA44_ECDSA_P256_SHA256,
        { MLDSA44_ECDSA_P256_SHA256::PK_LEN },
        { MLDSA44_ECDSA_P256_SHA256::SK_LEN },
        { MLDSA44_ECDSA_P256_SHA256::SIG_MAX_LEN },
    >();
}

#[test]
fn mldsa65_ecdsa_p256_sha512() {
    generated::<
        MLDSA65_ECDSA_P256_SHA512,
        { MLDSA65_ECDSA_P256_SHA512::PK_LEN },
        { MLDSA65_ECDSA_P256_SHA512::SK_LEN },
        { MLDSA65_ECDSA_P256_SHA512::SIG_MAX_LEN },
    >();
}

#[test]
fn mldsa65_ecdsa_p384_sha512() {
    generated::<
        MLDSA65_ECDSA_P384_SHA512,
        { MLDSA65_ECDSA_P384_SHA512::PK_LEN },
        { MLDSA65_ECDSA_P384_SHA512::SK_LEN },
        { MLDSA65_ECDSA_P384_SHA512::SIG_MAX_LEN },
    >();
}

#[test]
fn mldsa65_ecdsa_brainpoolp256r1_sha512() {
    generated::<
        MLDSA65_ECDSA_brainpoolP256r1_SHA512,
        { MLDSA65_ECDSA_brainpoolP256r1_SHA512::PK_LEN },
        { MLDSA65_ECDSA_brainpoolP256r1_SHA512::SK_LEN },
        { MLDSA65_ECDSA_brainpoolP256r1_SHA512::SIG_MAX_LEN },
    >();
}

#[test]
fn mldsa65_ed25519_sha512() {
    generated::<
        MLDSA65_Ed25519_SHA512,
        { MLDSA65_Ed25519_SHA512::PK_LEN },
        { MLDSA65_Ed25519_SHA512::SK_LEN },
        { MLDSA65_Ed25519_SHA512::SIG_MAX_LEN },
    >();
}

#[test]
fn mldsa87_ecdsa_p384_sha512() {
    generated::<
        MLDSA87_ECDSA_P384_SHA512,
        { MLDSA87_ECDSA_P384_SHA512::PK_LEN },
        { MLDSA87_ECDSA_P384_SHA512::SK_LEN },
        { MLDSA87_ECDSA_P384_SHA512::SIG_MAX_LEN },
    >();
}

#[test]
fn mldsa87_ecdsa_brainpoolp384r1_sha512() {
    generated::<
        MLDSA87_ECDSA_brainpoolP384r1_SHA512,
        { MLDSA87_ECDSA_brainpoolP384r1_SHA512::PK_LEN },
        { MLDSA87_ECDSA_brainpoolP384r1_SHA512::SK_LEN },
        { MLDSA87_ECDSA_brainpoolP384r1_SHA512::SIG_MAX_LEN },
    >();
}

#[test]
fn mldsa87_ed448_shake256() {
    generated::<
        MLDSA87_Ed448_SHAKE256,
        { MLDSA87_Ed448_SHAKE256::PK_LEN },
        { MLDSA87_Ed448_SHAKE256::SK_LEN },
        { MLDSA87_Ed448_SHAKE256::SIG_MAX_LEN },
    >();
}

#[test]
fn mldsa87_ecdsa_p521_sha512() {
    generated::<
        MLDSA87_ECDSA_P521_SHA512,
        { MLDSA87_ECDSA_P521_SHA512::PK_LEN },
        { MLDSA87_ECDSA_P521_SHA512::SK_LEN },
        { MLDSA87_ECDSA_P521_SHA512::SIG_MAX_LEN },
    >();
}

/// The RSA-3072 and RSA-4096 composites' keys that were never filled; their filled keys are
/// RFC 10073's, in the vector suite.
#[test]
fn rsa3072_and_rsa4096_zeroized_keys() {
    zeroized::<
        MLDSA65_RSA3072_PSS_SHA512,
        { MLDSA65_RSA3072_PSS_SHA512::SK_LEN },
        { MLDSA65_RSA3072_PSS_SHA512::SIG_MAX_LEN },
    >();
    zeroized::<
        MLDSA65_RSA3072_PKCS15_SHA512,
        { MLDSA65_RSA3072_PKCS15_SHA512::SK_LEN },
        { MLDSA65_RSA3072_PKCS15_SHA512::SIG_MAX_LEN },
    >();
    zeroized::<
        MLDSA65_RSA4096_PSS_SHA512,
        { MLDSA65_RSA4096_PSS_SHA512::SK_LEN },
        { MLDSA65_RSA4096_PSS_SHA512::SIG_MAX_LEN },
    >();
    zeroized::<
        MLDSA65_RSA4096_PKCS15_SHA512,
        { MLDSA65_RSA4096_PKCS15_SHA512::SK_LEN },
        { MLDSA65_RSA4096_PKCS15_SHA512::SIG_MAX_LEN },
    >();
    zeroized::<
        MLDSA87_RSA3072_PSS_SHA512,
        { MLDSA87_RSA3072_PSS_SHA512::SK_LEN },
        { MLDSA87_RSA3072_PSS_SHA512::SIG_MAX_LEN },
    >();
    zeroized::<
        MLDSA87_RSA4096_PSS_SHA512,
        { MLDSA87_RSA4096_PSS_SHA512::SK_LEN },
        { MLDSA87_RSA4096_PSS_SHA512::SIG_MAX_LEN },
    >();
}

/// An RSA key's raw lengths in `bouncycastle_modexp`, its public key's and its private key's.
fn rsa<K: RSASize>() -> (usize, usize) {
    (K::PK_LEN, K::SK_LEN)
}

/// An ECDSA key's raw lengths in `bouncycastle_ec`: the uncompressed point and the scalar.
fn ec<C: Curve>() -> (usize, usize) {
    (C::PK_UNCOMPRESSED_LEN, C::SCALAR_LEN)
}

/// One algorithm's identifiers, label and sizes against the RFCs': `id` and the OID's last arc,
/// the label (RFC 10073 Section 6), the ML-DSA parameter set, PH's length and digest arc (RFC
/// 10082 Table 1, `2.16.840.1.101.3.4.2.<arc>`), and Appendix A's longest signature. The keys'
/// encodings are their components' raw encodings one after the other, the ML-DSA private key
/// as its 32-byte seed, `trad` being the traditional component's two lengths.
#[allow(clippy::too_many_arguments)]
fn row<A: CompositeMLDSA>(
    id: &str,
    arc: u8,
    label: &[u8],
    mldsa: u32,
    ph_len: usize,
    digest_arc: u8,
    trad: (usize, usize),
    sig_max: usize,
) {
    assert_eq!(format!("id-{}", A::ALG_NAME), id);
    // RFC 10073 Section 2 / RFC 10082 Section 2: `1.3.6.1.5.5.7.6.<arc>`.
    assert_eq!(A::OID, &[1, 3, 6, 1, 5, 5, 7, 6, u32::from(arc)], "{id}");
    let oid_der = [0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, arc];
    assert_eq!(A::OID_DER, oid_der, "{id}");
    assert_eq!(A::LABEL, label, "{id}");
    assert_eq!(A::PH_LEN, ph_len, "{id}");
    // PH is the hash whose arc that is: SHA-256, SHA-512, or SHAKE256 at 64 octets.
    let mut ph = [0u8; 64];
    let ph_out = CompositeMLDSAPreHasher::<A>::hash_out(b"a message", &mut ph).unwrap();
    let expected = match digest_arc {
        1 => SHA256::hash(b"a message").to_vec(),
        3 => SHA512::hash(b"a message").to_vec(),
        12 => SHAKE256::hash(b"a message").to_vec(),
        _ => unreachable!(),
    };
    assert_eq!(ph[..ph_out], expected, "{id}");
    let (mldsa_pk, mldsa_sig) = match mldsa {
        44 => (MLDSA44_PK_LEN, MLDSA44_SIG_LEN),
        65 => (MLDSA65_PK_LEN, MLDSA65_SIG_LEN),
        87 => (MLDSA87_PK_LEN, MLDSA87_SIG_LEN),
        _ => unreachable!(),
    };
    assert_eq!((A::MLDSA_PK_LEN, A::MLDSA_SIG_LEN), (mldsa_pk, mldsa_sig), "{id}");
    assert_eq!(A::PK_LEN, mldsa_pk + trad.0, "{id}");
    assert_eq!(A::SK_LEN, 32 + trad.1, "{id}");
    assert_eq!(A::SIG_MAX_LEN, sig_max, "{id}");
    // The composite is as strong as its ML-DSA component, which none of the pairings' PH or
    // traditional component falls below.
    let strength = match mldsa {
        44 => SecurityStrength::_128bit,
        65 => SecurityStrength::_192bit,
        87 => SecurityStrength::_256bit,
        _ => unreachable!(),
    };
    assert_eq!(A::MAX_SECURITY_STRENGTH, strength, "{id}");
    assert!(A::ALG_NAME.starts_with(&format!("MLDSA{mldsa}-")), "{id}");
}

/// The identifiers, labels, digest arcs and signature lengths come from the RFC text itself (RFC
/// 10073 Section 6 and Table 6, RFC 10082 Table 1), extracted by a script rather than typed; the
/// traditional components' raw lengths are their crates'.
#[rustfmt::skip]
#[test]
fn identifiers_labels_and_sizes_are_the_rfcs() {
    row::<MLDSA44_RSA2048_PSS_SHA256>("id-MLDSA44-RSA2048-PSS-SHA256", 37, b"COMPSIG-MLDSA44-RSA2048-PSS-SHA256", 44, 32, 1, rsa::<RSA2048>(), 2676);
    row::<MLDSA44_RSA2048_PKCS15_SHA256>("id-MLDSA44-RSA2048-PKCS15-SHA256", 38, b"COMPSIG-MLDSA44-RSA2048-PKCS15-SHA256", 44, 32, 1, rsa::<RSA2048>(), 2676);
    row::<MLDSA44_Ed25519_SHA512>("id-MLDSA44-Ed25519-SHA512", 39, b"COMPSIG-MLDSA44-Ed25519-SHA512", 44, 64, 3, (ed25519::PK_LEN, ed25519::SK_LEN), 2484);
    row::<MLDSA44_ECDSA_P256_SHA256>("id-MLDSA44-ECDSA-P256-SHA256", 40, b"COMPSIG-MLDSA44-ECDSA-P256-SHA256", 44, 32, 1, ec::<P256>(), 2492);
    row::<MLDSA65_RSA3072_PSS_SHA512>("id-MLDSA65-RSA3072-PSS-SHA512", 41, b"COMPSIG-MLDSA65-RSA3072-PSS-SHA512", 65, 64, 3, rsa::<RSA3072>(), 3693);
    row::<MLDSA65_RSA3072_PKCS15_SHA512>("id-MLDSA65-RSA3072-PKCS15-SHA512", 42, b"COMPSIG-MLDSA65-RSA3072-PKCS15-SHA512", 65, 64, 3, rsa::<RSA3072>(), 3693);
    row::<MLDSA65_RSA4096_PSS_SHA512>("id-MLDSA65-RSA4096-PSS-SHA512", 43, b"COMPSIG-MLDSA65-RSA4096-PSS-SHA512", 65, 64, 3, rsa::<RSA4096>(), 3821);
    row::<MLDSA65_RSA4096_PKCS15_SHA512>("id-MLDSA65-RSA4096-PKCS15-SHA512", 44, b"COMPSIG-MLDSA65-RSA4096-PKCS15-SHA512", 65, 64, 3, rsa::<RSA4096>(), 3821);
    row::<MLDSA65_ECDSA_P256_SHA512>("id-MLDSA65-ECDSA-P256-SHA512", 45, b"COMPSIG-MLDSA65-ECDSA-P256-SHA512", 65, 64, 3, ec::<P256>(), 3381);
    row::<MLDSA65_ECDSA_P384_SHA512>("id-MLDSA65-ECDSA-P384-SHA512", 46, b"COMPSIG-MLDSA65-ECDSA-P384-SHA512", 65, 64, 3, ec::<P384>(), 3413);
    row::<MLDSA65_ECDSA_brainpoolP256r1_SHA512>("id-MLDSA65-ECDSA-brainpoolP256r1-SHA512", 47, b"COMPSIG-MLDSA65-ECDSA-BP256-SHA512", 65, 64, 3, ec::<Bp256r1>(), 3381);
    row::<MLDSA65_Ed25519_SHA512>("id-MLDSA65-Ed25519-SHA512", 48, b"COMPSIG-MLDSA65-Ed25519-SHA512", 65, 64, 3, (ed25519::PK_LEN, ed25519::SK_LEN), 3373);
    row::<MLDSA87_ECDSA_P384_SHA512>("id-MLDSA87-ECDSA-P384-SHA512", 49, b"COMPSIG-MLDSA87-ECDSA-P384-SHA512", 87, 64, 3, ec::<P384>(), 4731);
    row::<MLDSA87_ECDSA_brainpoolP384r1_SHA512>("id-MLDSA87-ECDSA-brainpoolP384r1-SHA512", 50, b"COMPSIG-MLDSA87-ECDSA-BP384-SHA512", 87, 64, 3, ec::<Bp384r1>(), 4731);
    row::<MLDSA87_Ed448_SHAKE256>("id-MLDSA87-Ed448-SHAKE256", 51, b"COMPSIG-MLDSA87-Ed448-SHAKE256", 87, 64, 12, (ed448::PK_LEN, ed448::SK_LEN), 4741);
    row::<MLDSA87_RSA3072_PSS_SHA512>("id-MLDSA87-RSA3072-PSS-SHA512", 52, b"COMPSIG-MLDSA87-RSA3072-PSS-SHA512", 87, 64, 3, rsa::<RSA3072>(), 5011);
    row::<MLDSA87_RSA4096_PSS_SHA512>("id-MLDSA87-RSA4096-PSS-SHA512", 53, b"COMPSIG-MLDSA87-RSA4096-PSS-SHA512", 87, 64, 3, rsa::<RSA4096>(), 5139);
    row::<MLDSA87_ECDSA_P521_SHA512>("id-MLDSA87-ECDSA-P521-SHA512", 54, b"COMPSIG-MLDSA87-ECDSA-P521-SHA512", 87, 64, 3, ec::<P521>(), 4766);
}

/// RFC 10073 Section 2.2: "the byte encoding of the ASCII string
/// "CompositeAlgorithmSignatures2025", which in hex is" the value below.
#[test]
fn prefix_is_the_rfcs() {
    assert_eq!(
        PREFIX.as_slice(),
        hex::decode("436F6D706F73697465416C676F726974686D5369676E61747572657332303235").unwrap()
    );
    assert_eq!(MAX_CTX_LEN, 255);
}

/// An RNG that delivers what `inner` does for its first `calls` draws and fails every one after.
struct FailAfter {
    inner: HashDRBG_SHA512,
    calls: usize,
}

impl FailAfter {
    fn new(calls: usize) -> Self {
        Self { inner: rng(), calls }
    }

    fn take(&mut self) -> Result<(), RNGError> {
        if self.calls == 0 {
            return Err(RNGError::GenericError("this test RNG has stopped"));
        }
        self.calls -= 1;
        Ok(())
    }
}

impl RNG for FailAfter {
    fn next_int(&mut self) -> Result<u32, RNGError> {
        self.take()?;
        self.inner.next_int()
    }

    fn next_bytes_out(&mut self, out: &mut [u8]) -> Result<usize, RNGError> {
        self.take()?;
        self.inner.next_bytes_out(out)
    }

    fn fill_keymaterial_out(&mut self, out: &mut dyn KeyMaterialTrait) -> Result<usize, RNGError> {
        self.take()?;
        self.inner.fill_keymaterial_out(out)
    }

    fn security_strength(&self) -> SecurityStrength {
        self.inner.security_strength()
    }
}

/// RFC 10073 Section 3.1 step 2: a traditional key generation that fails after the ML-DSA key
/// was made fails the composite, and the key the caller holds is left holding neither.
#[test]
fn a_failed_traditional_key_generation_leaves_no_half_made_key() {
    let (_, mut sk) =
        CompositeMLDSAPrivateKey::<MLDSA65_ECDSA_P256_SHA512>::generate(&mut rng()).unwrap();
    // The ML-DSA seed is the first draw.
    let result = CompositeMLDSAPrivateKey::generate_out(&mut FailAfter::new(1), &mut sk);
    assert!(matches!(result, Err(SignatureError::RNGError(_))), "{result:?}");
    assert_eq!(sk.encode(), [0u8; MLDSA65_ECDSA_P256_SHA512::SK_LEN]);
    assert_eq!(sk.pub_key().map(|_| ()), Err(ZEROIZED));
}

/// Section 3.2 step 5: a traditional signature that fails after the ML-DSA one could be made
/// fails the composite, and nothing of a signature is written.
#[test]
fn a_failed_traditional_draw_writes_no_signature() {
    let (_, sk) =
        CompositeMLDSAPrivateKey::<MLDSA65_ECDSA_P256_SHA512>::generate(&mut rng()).unwrap();
    let mut out = [0xAAu8; MLDSA65_ECDSA_P256_SHA512::SIG_MAX_LEN];
    // ML-DSA's `rnd` is the first draw, ECDSA's `k` the second.
    let result = sk.sign_variable_length_out(MSG, b"", &mut FailAfter::new(1), &mut out);
    assert!(matches!(result, Err(SignatureError::RNGError(_))), "{result:?}");
    assert!(out.iter().all(|&b| b == 0));
    out.fill(0xAA);
    let result = sk.sign_ph_out(&[0u8; 64], b"", &mut FailAfter::new(1), &mut out);
    assert!(matches!(result, Err(SignatureError::RNGError(_))), "{result:?}");
    assert!(out.iter().all(|&b| b == 0));
    // An algorithm whose traditional component draws nothing needs the one draw only.
    let (pk, sk) =
        CompositeMLDSAPrivateKey::<MLDSA44_Ed25519_SHA512>::generate(&mut rng()).unwrap();
    let sig = sk.sign(MSG, b"", &mut FailAfter::new(1)).unwrap();
    pk.verify(MSG, b"", &sig).unwrap();
    assert!(sk.sign(MSG, b"", &mut FailAfter::new(0)).is_err());
}

/// A Hash_DRBG over SHA-512 instantiated at `strength`.
fn rng_of(strength: SecurityStrength) -> HashDRBG_SHA512 {
    let seed = KeyMaterial512::from_bytes_as_type(&[0x5a; 64], KeyType::Seed).unwrap();
    let mut rng = HashDRBG_SHA512::new_uninitialized();
    rng.instantiate(false, seed, &KeyMaterial0::new(), b"mldsa_composite_tests", strength).unwrap();
    assert_eq!(rng.security_strength(), strength);
    rng
}

/// The ECDSA component draws `k` as ECDSA does (FIPS 186-5 Appendix A.3.1 step 3), so a
/// composite over P-384 refuses an RNG of less than 192 bits, by each way of signing, with no
/// signature written, and signs under one of 192 bits or of 256.
#[test]
fn an_ecdsa_p384_composite_refuses_an_rng_weaker_than_the_curve() {
    type A = MLDSA65_ECDSA_P384_SHA512;
    let refused = |r: Result<(), SignatureError>| {
        r == Err(SignatureError::RNGError(RNGError::SecurityStrengthInsufficientForAlgorithm))
    };
    let (pk, sk) = CompositeMLDSAPrivateKey::<A>::generate(&mut rng()).unwrap();

    let mut weak = rng_of(SecurityStrength::_128bit);
    let mut out = [0xAAu8; A::SIG_MAX_LEN];
    assert!(refused(sk.sign_variable_length_out(MSG, b"", &mut weak, &mut out).map(|_| ())));
    assert!(out.iter().all(|&b| b == 0));
    out.fill(0xAA);
    assert!(refused(sk.sign_ph_out(&[0u8; 64], b"", &mut weak, &mut out).map(|_| ())));
    assert!(out.iter().all(|&b| b == 0));
    assert!(refused(sk.create_variable_length_signer(b"", &mut weak).map(|_| ())));

    for strength in [SecurityStrength::_192bit, SecurityStrength::_256bit] {
        let mut rng = rng_of(strength);
        let len = sk.sign_variable_length_out(MSG, b"", &mut rng, &mut out).unwrap();
        pk.verify(MSG, b"", &out[..len]).unwrap();
    }
}

/// The keys of one algorithm are not keys of another: an encoding read under the wrong
/// algorithm is refused where its parts cannot be the other's, and where they can (one
/// traditional key under two composites), the label keeps the signatures apart (Section 2.2).
#[test]
fn the_algorithm_is_bound_into_the_signature() {
    // MLDSA44-Ed25519-SHA512 and MLDSA65-Ed25519-SHA512 differ in their ML-DSA lengths.
    let (pk44, sk44) =
        CompositeMLDSAPrivateKey::<MLDSA44_Ed25519_SHA512>::generate(&mut rng()).unwrap();
    assert!(CompositeMLDSAPublicKey::<MLDSA65_Ed25519_SHA512>::from_bytes(&pk44.encode()).is_err());
    // MLDSA65-ECDSA-P256-SHA512 and MLDSA65-ECDSA-brainpoolP256r1-SHA512 have the same lengths
    // and other curves: the P-256 point is not on brainpoolP256r1.
    let (pk, _) =
        CompositeMLDSAPrivateKey::<MLDSA65_ECDSA_P256_SHA512>::generate(&mut rng()).unwrap();
    assert!(
        CompositeMLDSAPublicKey::<MLDSA65_ECDSA_brainpoolP256r1_SHA512>::from_bytes(&pk.encode())
            .is_err()
    );
    // The same Ed25519 key in an ML-DSA-65 composite: its Ed25519 signatures there are over
    // another label, so that composite's signature does not verify with the ML-DSA-44 one's
    // Ed25519 component, nor the other way round.
    let sk44_bytes = sk44.encode();
    let (_, sk65) =
        CompositeMLDSAPrivateKey::<MLDSA65_Ed25519_SHA512>::generate(&mut rng()).unwrap();
    let mut mixed = sk65.encode();
    mixed[32..].copy_from_slice(&sk44_bytes[32..]);
    let sk65 = CompositeMLDSAPrivateKey::<MLDSA65_Ed25519_SHA512>::from_bytes(&mixed).unwrap();
    let pk65 = sk65.pub_key().unwrap();
    let sig44 = sk44.sign(MSG, b"", &mut rng()).unwrap();
    let sig65 = sk65.sign(MSG, b"", &mut rng()).unwrap();
    pk65.verify(MSG, b"", &sig65).unwrap();
    // The ML-DSA-65 signature with the ML-DSA-44 composite's Ed25519 signature in its place.
    let mut spliced = sig65[..MLDSA65_Ed25519_SHA512::MLDSA_SIG_LEN].to_vec();
    spliced.extend_from_slice(&sig44[MLDSA44_Ed25519_SHA512::MLDSA_SIG_LEN..]);
    assert_eq!(pk65.verify(MSG, b"", &spliced), mldsa_composite_common::INVALID);
}
