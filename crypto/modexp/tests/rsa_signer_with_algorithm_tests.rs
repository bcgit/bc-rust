//! `RSAPrivateKey::create_signer_with_algorithm` and
//! `create_signer_deterministic_with_algorithm`: the signer a key hands out under another
//! algorithm of its size is the one the key of that algorithm hands out.

use bouncycastle_core::errors::{KeyMaterialError, RNGError, SignatureError};
use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::signature_key::{
    DeterministicSigningKey, OneShotVerifyingKey, SigningKey, VerifyingKey,
};
use bouncycastle_core::traits::{AlgorithmInfo, HashAlgParams, HashOneShot, RNG, SignatureSigner};
use bouncycastle_digest::sha2::{SHA224, SHA256, SHA384, SHA512};
use bouncycastle_modexp::rsa::{
    Conventional, RSA2048, RSADeterministicSignatureAlgorithm, RSAPrivateComponents, RSAPrivateKey,
    RSAPublicKey, RSARandomizedSignatureAlgorithm, RSASSA_PKCS1_v1_5, RSASSA_PSS,
    RSASignatureAlgorithm, sign_from_hash_deterministic, sign_from_hash_with_salt,
};

type Pkcs1<H> = RSASSA_PKCS1_v1_5<RSA2048, H>;
type Pss<H> = RSASSA_PSS<RSA2048, H, Conventional>;

const MSG: &[u8] = b"signed under an algorithm the key's type does not name";

/// A seed that counts and is longer than any draw here: `FixedSeedRNG` hands its bytes out in
/// order, so what it gives next says how many have been drawn.
fn seed() -> [u8; 251] {
    core::array::from_fn(|i| i as u8)
}

/// `rng`, made over [`seed`], has handed out `drawn` bytes and no more or fewer.
fn has_drawn(rng: &mut FixedSeedRNG<[u8; 251]>, drawn: usize) {
    let mut next = [0u8; 8];
    rng.next_bytes_out(&mut next).unwrap();
    assert_eq!(next, core::array::from_fn(|i| (drawn + i) as u8), "bytes drawn");
}

// The `rsa` module docs' example key (Wycheproof's rsa_pkcs1_2048_sig_gen_test.json first SHA-256 group).
const P: [u64; 16] = [
    0x0ea36cfb3a5b18f1, 0x48a6e65332119129, 0x110ad9e7b48a1c93, 0x569156b90113e2e9,
    0xe79813a575cfad9c, 0x69d659d143ec6f17, 0xe81e6bab5ddaa783, 0xbff1c5b80a69f788,
    0x978f6c35814f50ee, 0xe6a289ad4cfbf78f, 0x34d5681e5809d415, 0xbb028bda42eeb5d2,
    0x41c56e4de086b0d5, 0x58b8d1e24f3b55d0, 0xfb5248247d98cb7d, 0xdc431050f782e894,
];
const Q: [u64; 16] = [
    0x669f140cfbc20f25, 0xb97bb03677207d95, 0xfd4e06f3ed7299d4, 0x160f90536abc9492,
    0xf5b131f39098f7bc, 0xae8d72c57088d7ab, 0x89b94fbde542aba9, 0x3d3f9880ec47d5e0,
    0x1378a6868af3b7a0, 0x5544070beb057c94, 0x16611debc472fac4, 0xe500ffb79f5b8868,
    0x308a5e32196603b2, 0xea5fb19eb4eabc38, 0x122273ae3222b598, 0xbd1a81e7977f9898,
];
const D_P: [u64; 16] = [
    0x209f33f09515d7c1, 0xb4a9b37656917205, 0x276933bb07e4efb9, 0x8c14019808e00414,
    0x289f96da220711e5, 0xfbbd2923d31532fe, 0xc06b414e61c0e1e7, 0x4c23c4588488961d,
    0x4dc48ae34514759c, 0x9c786961ae3e2c35, 0x497e8d9c650688e0, 0x18bf08472612dbe5,
    0x8885fb161870ee12, 0xf21d7c1479d99d47, 0x9121d91952ffd1c7, 0xa94b528b28f29159,
];
const D_Q: [u64; 16] = [
    0xf7597ffb68011d8d, 0x7b3cc538c4bab8c9, 0xa8fa480a81a925af, 0x6d6ede7251a383bf,
    0x8a63f788ce3a0f85, 0x0b920502eb478bc9, 0x7e37e755edfe70d9, 0x9cf9948422a16555,
    0x0d6d9ea1f2ef71fd, 0xf7efa32ea0cb6e00, 0x0629b114ca7f780f, 0xcf51176359654348,
    0x540cdcbd4ad35435, 0x31c02ff1a2bc437c, 0xff2503df78bafed5, 0x3af0e72a933aef09,
];
const Q_INV: [u64; 16] = [
    0x552fe4bfce945f7b, 0x67e50c999c67247b, 0xfb54ef17be3b2853, 0x241f5921b5ad3983,
    0x02de5eccd143cf31, 0x74e45f6fcc60f216, 0xafa5428a74f12708, 0x88d42294b6a2759b,
    0xe923e1097c0c562f, 0xc968b48a91c38b5b, 0x933e85179c0320b0, 0x7993d0445f758d51,
    0x9bfc042ee0924b1b, 0x41f956d90fa8a793, 0xee7a87b6483a66ee, 0x2640fbfbcfefb163,
];

fn components() -> RSAPrivateComponents<RSA2048> {
    RSAPrivateComponents::<RSA2048>::from_crt_components(&P, &Q, &D_P, &D_Q, &Q_INV, 0x10001)
        .unwrap()
}

fn finish(mut signer: impl SignatureSigner<256>) -> [u8; 256] {
    signer.do_update(&MSG[..9]);
    signer.do_update(&MSG[9..]);
    signer.do_final().unwrap()
}

/// A key of `A` signs under the randomized `A2` what the key of `A2` signs, given the same
/// randomness, and the signature verifies under `A2`. Making the signer draws the salt, the
/// first `SALT_LEN` bytes the RNG gives, and nothing else: the signature is the one over the
/// message's hash with that salt.
fn randomized_as_the_copy_does<A, A2>()
where
    A: RSASignatureAlgorithm<Size = RSA2048>,
    A2: RSARandomizedSignatureAlgorithm<Size = RSA2048>,
    RSAPrivateKey<A2>: SigningKey<A2, 256>,
    RSAPublicKey<A2>: VerifyingKey<A2, 256>,
{
    let sk: RSAPrivateKey<A> = components().key();
    let copy: RSAPrivateKey<A2> = components().key();

    let (mut rng, mut copy_rng) = (FixedSeedRNG::new(seed()), FixedSeedRNG::new(seed()));
    let signer = sk.create_signer_with_algorithm::<A2>(&mut rng).unwrap();
    let expected = copy.create_signer((), &mut copy_rng).unwrap();
    has_drawn(&mut rng, A2::SALT_LEN);
    has_drawn(&mut copy_rng, A2::SALT_LEN);
    assert_eq!(signer.alg_name(), expected.alg_name());
    let sig = finish(signer);
    assert_eq!(sig, finish(expected));

    let mut m_hash = [0u8; 64];
    let h_len = A2::Hash::hash_out(MSG, &mut m_hash[..A2::Hash::OUTPUT_LEN]);
    let salted =
        sign_from_hash_with_salt::<A2, 256>(&copy, &m_hash[..h_len], &seed()[..A2::SALT_LEN]);
    assert_eq!(sig, salted.unwrap());

    let pk = copy.pub_key().unwrap();
    pk.verify(MSG, (), &sig).unwrap();
    assert!(pk.verify(&MSG[1..], (), &sig).is_err());
}

/// The same of a deterministic `A2`, whose signer is made without an RNG: the signature is the
/// one over the message's hash.
fn deterministic_as_the_copy_does<A, A2>()
where
    A: RSASignatureAlgorithm<Size = RSA2048>,
    A2: RSADeterministicSignatureAlgorithm<Size = RSA2048>,
    RSAPrivateKey<A2>: DeterministicSigningKey<A2, 256>,
    RSAPublicKey<A2>: VerifyingKey<A2, 256>,
{
    let sk: RSAPrivateKey<A> = components().key();
    let copy: RSAPrivateKey<A2> = components().key();

    let signer = sk.create_signer_deterministic_with_algorithm::<A2>().unwrap();
    let expected = copy.create_signer_deterministic(()).unwrap();
    assert_eq!(signer.alg_name(), expected.alg_name());
    let sig = finish(signer);
    assert_eq!(sig, finish(expected));

    let mut m_hash = [0u8; 64];
    let h_len = A2::Hash::hash_out(MSG, &mut m_hash[..A2::Hash::OUTPUT_LEN]);
    let from_hash = sign_from_hash_deterministic::<A2, 256>(&copy, &m_hash[..h_len]);
    assert_eq!(sig, from_hash.unwrap());

    let pk = copy.pub_key().unwrap();
    pk.verify(MSG, (), &sig).unwrap();
    assert!(pk.verify(&MSG[1..], (), &sig).is_err());
}

#[test]
fn the_signer_under_another_algorithm_is_the_copys() {
    randomized_as_the_copy_does::<Pkcs1<SHA256>, Pss<SHA224>>();
    randomized_as_the_copy_does::<Pkcs1<SHA256>, Pss<SHA256>>();
    randomized_as_the_copy_does::<Pkcs1<SHA256>, Pss<SHA384>>();
    randomized_as_the_copy_does::<Pkcs1<SHA256>, Pss<SHA512>>();
    randomized_as_the_copy_does::<Pss<SHA256>, Pss<SHA512>>();
    deterministic_as_the_copy_does::<Pkcs1<SHA256>, Pkcs1<SHA224>>();
    deterministic_as_the_copy_does::<Pkcs1<SHA256>, Pkcs1<SHA384>>();
    deterministic_as_the_copy_does::<Pkcs1<SHA256>, Pkcs1<SHA512>>();
    deterministic_as_the_copy_does::<Pss<SHA256>, Pkcs1<SHA256>>();
    // Under the key's own algorithm it is the role's signer.
    randomized_as_the_copy_does::<Pss<SHA256>, Pss<SHA256>>();
    deterministic_as_the_copy_does::<Pkcs1<SHA256>, Pkcs1<SHA256>>();
}

#[test]
fn a_signature_under_another_algorithm_does_not_verify_under_the_keys_own() {
    let sk: RSAPrivateKey<Pkcs1<SHA256>> = components().key();
    let pk = sk.pub_key().unwrap();
    let sig = finish(sk.create_signer_deterministic_with_algorithm::<Pkcs1<SHA384>>().unwrap());
    assert!(pk.verify(MSG, (), &sig).is_err());
    let sig = finish(
        sk.create_signer_with_algorithm::<Pss<SHA256>>(&mut FixedSeedRNG::new(seed())).unwrap(),
    );
    assert!(pk.verify(MSG, (), &sig).is_err());
}

#[test]
fn a_key_that_was_never_filled_is_refused_before_anything_is_drawn() {
    let refused = |r: Result<(), SignatureError>| {
        matches!(r, Err(SignatureError::KeyMaterialError(KeyMaterialError::ActingOnZeroizedKey)))
    };
    let zero = RSAPrivateKey::<Pkcs1<SHA256>>::zeroized();
    let mut rng = FixedSeedRNG::new(seed());
    assert!(refused(zero.create_signer_with_algorithm::<Pss<SHA256>>(&mut rng).map(|_| ())));
    let mut next = [0u8; 2];
    rng.next_bytes_out(&mut next).unwrap();
    assert_eq!(next, [0, 1]);
    assert!(refused(
        zero.create_signer_deterministic_with_algorithm::<Pkcs1<SHA384>>().map(|_| ())
    ));
}

/// An RNG that delivers nothing.
struct Failing;

impl RNG for Failing {
    fn next_int(&mut self) -> Result<u32, RNGError> {
        Err(RNGError::Uninitialized)
    }
    fn next_bytes_out(&mut self, _: &mut [u8]) -> Result<usize, RNGError> {
        Err(RNGError::Uninitialized)
    }
    fn fill_keymaterial_out(
        &mut self,
        _: &mut dyn bouncycastle_core::key_material::KeyMaterialTrait,
    ) -> Result<usize, RNGError> {
        Err(RNGError::Uninitialized)
    }
    fn security_strength(&self) -> bouncycastle_core::security_strength::SecurityStrength {
        bouncycastle_core::security_strength::SecurityStrength::None
    }
}

#[test]
fn the_salt_is_drawn_when_the_signer_is_made() {
    let sk: RSAPrivateKey<Pkcs1<SHA256>> = components().key();
    assert!(matches!(
        sk.create_signer_with_algorithm::<Pss<SHA256>>(&mut Failing).map(|_| ()),
        Err(SignatureError::RNGError(_))
    ));
}
