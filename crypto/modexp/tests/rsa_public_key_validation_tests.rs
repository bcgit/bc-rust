//! The partial validation of a received RSA public key, by the plausibility tests of SP 800-89
//! §5.3.3: of a key-establishment key (SP 800-56B Rev. 2 §6.4.2.2), `RSAKEMPublicKey::validate`
//! and the type whose constructors run it, `ValidatedRSAKEMPublicKey`, and then of a signature
//! key (FIPS 186-5 Section 3.3, SP 800-89 §5.2), `validate` on `RSAPublicComponents` and
//! `RSAPublicKey` and `ValidatedRSAPublicKey`, with the test of small factors that every plain
//! constructor makes. The key-establishment tests are at RSA-2048, the other sizes being in
//! `rsa_rsasve_tests` with OpenSSL's keys; the signature keys' are at every size.

use bouncycastle_core::errors::{KEMError, KeyDecodingError, RNGError, SignatureError};
use bouncycastle_core::key_material::KeyMaterialTrait;
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{KeyPairGenerator, PublicKey, RNG};
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_modexp::rsa::rsa_2048::{
    RSA2048_PKCS1_v1_5_SHA256, RSA2048_PSS_SHA256, RSA2048KEMPrivateKey, RSA2048KEMPublicKey,
};
use bouncycastle_modexp::rsa::{
    RSA2048, RSAPrivateKey, RSAPublicComponents, RSAPublicKey, RSASSA_PKCS1_v1_5, RSASigningSize,
    RSASize, ValidatedRSAKEMPublicKey, ValidatedRSAPublicKey,
};

type ValidatedKEM = ValidatedRSAKEMPublicKey<RSA2048>;
use bouncycastle_rng::DefaultRNG;

// Wycheproof's rsa_pkcs1_2048_sig_gen_test.json key, as in the `rsa` module docs' example.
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

/// The 2048-bit MODP prime of RFC 3526 Section 3.
const PRIME: [u64; 32] = [
    0xffffffffffffffff, 0x15728e5a8aacaa68, 0x15d2261898fa0510, 0x3995497cea956ae5,
    0xde2bcbf695581718, 0xb5c55df06f4c52c9, 0x9b2783a2ec07a28f, 0xe39e772c180e8603,
    0x32905e462e36ce3b, 0xf1746c08ca18217c, 0x670c354e4abc9804, 0x9ed529077096966d,
    0x1c62f356208552bb, 0x83655d23dca3ad96, 0x69163fa8fd24cf5f, 0x98da48361c55d39a,
    0xc2007cb8a163bf05, 0x49286651ece45b3d, 0xae9f24117c4b1fe6, 0xee386bfb5a899fa5,
    0x0bff5cb6f406b7ed, 0xf44c42e9a637ed6b, 0xe485b576625e7ec6, 0x4fe1356d6d51c245,
    0x302b0a6df25f1437, 0xef9519b3cd3a431b, 0x514a08798e3404dd, 0x020bbea63b139b22,
    0x29024e088a67cc74, 0xc4c6628b80dc1cd1, 0xc90fdaa22168c234, 0xffffffffffffffff,
];

const SMALL_FACTOR: KEMError = KEMError::DecodingError("the modulus has a small factor");
const IS_PRIME: KEMError = KEMError::DecodingError("the modulus is a prime");
const HAS_FACTOR: KEMError =
    KEMError::DecodingError("the modulus is a power of a prime or is easily factored");

fn key(n: &[u64; 32]) -> RSA2048KEMPublicKey {
    RSA2048KEMPublicKey::new(n, 65_537).unwrap()
}

fn modulus() -> [u64; 32] {
    RSA2048::modulus_from_primes(&P, &Q)
}

fn remainder(n: &[u64; 32], d: u64) -> u64 {
    n.iter().rev().fold(0u128, |r, &limb| ((r << 64) | u128::from(limb)) % u128::from(d)) as u64
}

/// The first odd multiple of `factor` above the sound modulus that no smaller odd number divides
/// but 1, so that `factor`, a prime, is its least prime factor and a test of the smaller primes
/// alone passes it.
fn multiple_of(factor: u64) -> [u64; 32] {
    let mut n = modulus();
    while remainder(&n, factor) != 0 {
        n[0] = n[0].checked_add(2).expect("no carry this close to the modulus");
    }
    while (3..factor).step_by(2).any(|d| remainder(&n, d) == 0) {
        n[0] = n[0].checked_add(2 * factor).expect("no carry this close to the modulus");
    }
    n
}

/// The least odd number above 1 that divides `n`, of those below 2048.
fn least_factor(n: &[u64; 32]) -> Option<u64> {
    (3..2048).step_by(2).find(|&d| remainder(n, d) == 0)
}

/// An RNG that gives out `limbs` over and over, eight bytes a draw, and counts the draws: the
/// first limb drawn is a base's least significant.
struct Bases<'a> {
    limbs: &'a [u64],
    draws: usize,
}

impl RNG for Bases<'_> {
    fn next_int(&mut self) -> Result<u32, RNGError> {
        Err(RNGError::GenericError("not used"))
    }
    fn next_bytes_out(&mut self, out: &mut [u8]) -> Result<usize, RNGError> {
        out.copy_from_slice(&self.limbs[self.draws % self.limbs.len()].to_be_bytes());
        self.draws += 1;
        Ok(out.len())
    }
    fn fill_keymaterial_out(&mut self, _: &mut dyn KeyMaterialTrait) -> Result<usize, RNGError> {
        Err(RNGError::GenericError("not used"))
    }
    fn security_strength(&self) -> SecurityStrength {
        SecurityStrength::_112bit
    }
}

/// A sound modulus passes, and in one round: one base of 32 limbs is drawn.
#[test]
fn a_sound_modulus_passes_in_one_round() {
    let pk = key(&modulus());
    assert_eq!(pk.validate(&mut DefaultRNG::default()), Ok(()));
    let mut rng = Bases { limbs: &[0x5A5A_5A5A_5A5A_5A5A], draws: 0 };
    assert_eq!(pk.validate(&mut rng), Ok(()));
    assert_eq!(rng.draws, 32);
}

/// SP 800-89 §5.3.3 test 4, "The modulus is composite": a prime is refused, after all 25 rounds.
#[test]
fn a_prime_modulus_is_refused() {
    let mut rng = Bases { limbs: &[0x5A5A_5A5A_5A5A_5A5A], draws: 0 };
    assert_eq!(key(&PRIME).validate(&mut rng), Err(IS_PRIME));
    assert_eq!(rng.draws, 25 * 32);
}

/// Test 4, "but not a power of a prime".
#[test]
fn the_square_of_a_prime_is_refused() {
    for prime in [&P, &Q] {
        let square = key(&RSA2048::modulus_from_primes(prime, prime));
        assert_eq!(square.validate(&mut DefaultRNG::default()), Err(HAS_FACTOR));
    }
}

/// Test 5, "no factors smaller than 752", which are the primes to 751, and "Testing for additional
/// factors is allowed": to 1021, the last prime below 1024. It is every constructor's, with no
/// RNG: no key is made, and the validating ones draw nothing. Each modulus has the one prime for
/// its least factor, so that a test that stopped short of it would pass the modulus on. 1031 is
/// the next prime, and is not looked for.
#[test]
fn a_modulus_with_a_small_factor_makes_no_key() {
    for factor in [3, 5, 743, 751, 757, 1019, 1021] {
        let n = multiple_of(factor);
        assert_eq!(least_factor(&n), Some(factor));
        assert_eq!(RSA2048KEMPublicKey::new(&n, 65_537), Err(SMALL_FACTOR), "{factor}");
        assert_eq!(RSA2048KEMPublicKey::from_be(&be(&n), &[1, 0, 1]), Err(SMALL_FACTOR));
        let mut encoded = be(&n);
        encoded.extend_from_slice(&65_537u64.to_be_bytes());
        assert_eq!(
            RSA2048KEMPublicKey::from_bytes(&encoded),
            Err(KeyDecodingError("the modulus has a small factor"))
        );
        let mut rng = Bases { limbs: &[0x5A5A_5A5A_5A5A_5A5A], draws: 0 };
        assert_eq!(ValidatedKEM::new(&n, 65_537, &mut rng), Err(SMALL_FACTOR));
        let made = ValidatedKEM::from_be(&be(&n), &[1, 0, 1], &mut rng);
        assert_eq!(made, Err(SMALL_FACTOR));
        assert_eq!(rng.draws, 0);
    }
    let n = multiple_of(1031);
    assert_eq!(least_factor(&n), Some(1031));
    // A fixed base: about one in five hundred gives a factor this small away (step 4.12).
    let mut rng = Bases { limbs: &[0x5A5A_5A5A_5A5A_5A5A], draws: 0 };
    assert_eq!(key(&n).validate(&mut rng), Ok(()));
}

// A key pair over a composite: `P3` is the first odd multiple of 3 above `P` that has the inverses
// a key needs, and `D_P3`, `D_Q` and `Q_INV3` are `65537^-1 mod (P3 - 1)`, `65537^-1 mod (Q - 1)`
// and `Q^-1 mod P3`, by Python's `pow(x, -1, m)`.
#[rustfmt::skip]
const P3: [u64; 16] = [
    0x0ea36cfb3a5b18f5, 0x48a6e65332119129, 0x110ad9e7b48a1c93, 0x569156b90113e2e9,
    0xe79813a575cfad9c, 0x69d659d143ec6f17, 0xe81e6bab5ddaa783, 0xbff1c5b80a69f788,
    0x978f6c35814f50ee, 0xe6a289ad4cfbf78f, 0x34d5681e5809d415, 0xbb028bda42eeb5d2,
    0x41c56e4de086b0d5, 0x58b8d1e24f3b55d0, 0xfb5248247d98cb7d, 0xdc431050f782e894,
];
#[rustfmt::skip]
const D_P3: [u64; 16] = [
    0x30c29f06a21fce29, 0x53fcb9d0bf2abd99, 0x8d2b3723fb4d96d0, 0x946e6c84ff909288,
    0xa812f5ae0384b9ec, 0x924871248be43ae5, 0xb8e0eb4cc572b2d7, 0x6eab282714c562b0,
    0x9740c388dc9b48c3, 0x767cdafbed77a4c7, 0x375e18b47c6b3d1b, 0x2ffca9e73d40f66a,
    0x37b901f7f2e117a7, 0x841b67c9175db757, 0x0882771494c4a1f8, 0xa8e93d0ffa5f87a1,
];
#[rustfmt::skip]
const D_Q: [u64; 16] = [
    0xf7597ffb68011d8d, 0x7b3cc538c4bab8c9, 0xa8fa480a81a925af, 0x6d6ede7251a383bf,
    0x8a63f788ce3a0f85, 0x0b920502eb478bc9, 0x7e37e755edfe70d9, 0x9cf9948422a16555,
    0x0d6d9ea1f2ef71fd, 0xf7efa32ea0cb6e00, 0x0629b114ca7f780f, 0xcf51176359654348,
    0x540cdcbd4ad35435, 0x31c02ff1a2bc437c, 0xff2503df78bafed5, 0x3af0e72a933aef09,
];
#[rustfmt::skip]
const Q_INV3: [u64; 16] = [
    0xf9785420bf21f549, 0xa519cd60953f5234, 0x0e93ff35fd91b77b, 0xf7dc0ba13b2dd6b9,
    0x936ae7d8d84be575, 0xd2e82f8356b9e5d4, 0x2db4e0759f9aab32, 0xdf1b284e945f8e86,
    0xaac879462e1d23e4, 0x3a8b2494065fcfc6, 0x0a6d2ea442fd1b3e, 0xdef0ab15c9381306,
    0xdf482ba1b9be4beb, 0xc61f1e2284225f5c, 0x246deeee67a28389, 0x57657b0cf93e0f76,
];

/// Nor is a public key made of a private key whose modulus has one. The private key's constructor
/// tests no primality, and takes the components.
#[test]
fn a_private_key_with_a_small_factor_has_no_public_key() {
    let sk = RSA2048KEMPrivateKey::from_crt_components(&P3, &Q, &D_P3, &D_Q, &Q_INV3, 65_537)
        .expect("the components are congruent");
    assert_eq!(least_factor(sk.n()), Some(3));
    assert_eq!(sk.pub_key(), Err(SMALL_FACTOR));
}

/// FIPS 186-5 Appendix B.3.2 step 4.4 at full width: a base that shares a factor with the modulus.
#[test]
fn a_base_that_gives_a_factor_away_refuses_the_modulus() {
    let mut base = [0u64; 32];
    base[..16].copy_from_slice(&P);
    let mut rng = Bases { limbs: &base, draws: 0 };
    assert_eq!(key(&modulus()).validate(&mut rng), Err(HAS_FACTOR));
}

/// No base in `[2, n - 2]` is an error of the RNG, not a verdict on the key.
#[test]
fn an_rng_without_a_usable_base_is_an_error() {
    let mut rng = Bases { limbs: &[0], draws: 0 };
    assert_eq!(
        key(&modulus()).validate(&mut rng),
        Err(KEMError::GenericError("RNG produced no usable Miller-Rabin base in 128 draws"))
    );
    assert_eq!(rng.draws, 128 * 32);
}

fn be(n: &[u64; 32]) -> Vec<u8> {
    n.iter().rev().flat_map(|limb| limb.to_be_bytes()).collect()
}

/// The validating constructors make the key the plain ones make, of a sound modulus, in the one
/// round `validate` takes.
#[test]
fn the_validating_constructors_make_a_sound_key() {
    let n = modulus();
    let mut rng = Bases { limbs: &[0x5A5A_5A5A_5A5A_5A5A], draws: 0 };
    let made = ValidatedKEM::new(&n, 65_537, &mut rng).unwrap();
    assert_eq!(made.as_public_key(), &key(&n));
    assert_eq!(rng.draws, 32);
    let mut rng = Bases { limbs: &[0x5A5A_5A5A_5A5A_5A5A], draws: 0 };
    let made = ValidatedKEM::from_be(&be(&n), &[1, 0, 1], &mut rng).unwrap();
    assert_eq!(made.as_public_key(), &key(&n));
    assert_eq!(rng.draws, 32);
}

/// Two validated keys are equal as the keys they hold are.
#[test]
fn validated_keys_over_different_keys_differ() {
    let mut rng = Bases { limbs: &[0x5A5A_5A5A_5A5A_5A5A], draws: 0 };
    let a = ValidatedKEM::new(&modulus(), 65_537, &mut rng).unwrap();
    let b = ValidatedKEM::new(&largest_modulus::<RSA2048, 32>(), 65_537, &mut rng).unwrap();
    let c = ValidatedKEM::new(&modulus(), 65_539, &mut rng).unwrap();
    assert_eq!(a, a.clone());
    assert_ne!(a, b);
    assert_ne!(a, c);
}

/// They make no key of a modulus that fails a test, with the error `validate` gives, nor with an
/// RNG below the size's strength.
#[test]
fn the_validating_constructors_refuse_what_validate_refuses() {
    let square = RSA2048::modulus_from_primes(&P, &P);
    for (n, refusal) in [(PRIME, IS_PRIME), (square, HAS_FACTOR)] {
        let mut rng = DefaultRNG::default();
        assert_eq!(key(&n).validate(&mut rng).err().as_ref(), Some(&refusal));
        let made = ValidatedKEM::new(&n, 65_537, &mut rng);
        assert_eq!(made.err().as_ref(), Some(&refusal));
        let made = ValidatedKEM::from_be(&be(&n), &[1, 0, 1], &mut rng);
        assert_eq!(made.err().as_ref(), Some(&refusal));
    }

    struct Weak;
    impl RNG for Weak {
        fn next_int(&mut self) -> Result<u32, RNGError> {
            Err(RNGError::GenericError("not used"))
        }
        fn next_bytes_out(&mut self, _: &mut [u8]) -> Result<usize, RNGError> {
            Err(RNGError::GenericError("not used"))
        }
        fn fill_keymaterial_out(
            &mut self,
            _: &mut dyn KeyMaterialTrait,
        ) -> Result<usize, RNGError> {
            Err(RNGError::GenericError("not used"))
        }
        fn security_strength(&self) -> SecurityStrength {
            SecurityStrength::None
        }
    }
    const WEAK: KEMError = KEMError::RNGError(RNGError::SecurityStrengthInsufficientForAlgorithm);
    let n = modulus();
    assert_eq!(ValidatedKEM::new(&n, 65_537, &mut Weak), Err(WEAK));
    assert_eq!(ValidatedKEM::from_be(&be(&n), &[1, 0, 1], &mut Weak), Err(WEAK));
}

/// What the plain constructors refuse is refused first, with their error and nothing drawn.
#[test]
fn the_validating_constructors_refuse_what_the_plain_ones_refuse() {
    let n = modulus();
    let mut even = n;
    even[0] &= !1;
    let mut rng = Bases { limbs: &[0x5A5A_5A5A_5A5A_5A5A], draws: 0 };
    for (n, e) in [(n, 3u64), (n, 65_536), (even, 65_537)] {
        let plain = RSA2048KEMPublicKey::new(&n, e).err();
        assert!(matches!(plain, Some(KEMError::DecodingError(_))));
        assert_eq!(ValidatedKEM::new(&n, e, &mut rng).err(), plain);
        let e = e.to_be_bytes();
        assert_eq!(RSA2048KEMPublicKey::from_be(&be(&n), &e).err(), plain);
        assert_eq!(ValidatedKEM::from_be(&be(&n), &e, &mut rng).err(), plain);
    }
    assert_eq!(rng.draws, 0);
}

/// A validated key encapsulates and transports as the key it holds: RSASVE raw and through
/// HKDF, RSAES-OAEP and its key transport, each recovered by the private key, with its type
/// naming the key's algorithm.
#[test]
fn a_validated_key_encapsulates_as_its_key_does() {
    use bouncycastle_core::kdf_params::{KDFParams, KeyLen, RawSharedSecret};
    use bouncycastle_core::kem_key::{DecapsulatingKey, EncapsulatingKey};
    use bouncycastle_core::key_material::KeyMaterial;
    use bouncycastle_core::key_transport_key::{
        KeyTransportDecryptingKey, KeyTransportEncryptingKey,
    };
    use bouncycastle_core::traits::{Algorithm, KEMEncapsulator};
    use bouncycastle_digest::hkdf::HKDFDescription;
    use bouncycastle_modexp::rsa::OAEPParams;

    let mut rng = DefaultRNG::default();
    let sk = RSA2048KEMPrivateKey::from_primes(&P, &Q, 65_537).unwrap();
    let pk = ValidatedKEM::from_public_key(sk.pub_key().unwrap(), &mut rng).unwrap();
    assert_eq!(pk.clone(), pk);
    assert_eq!(format!("{pk:?}"), format!("ValidatedRSAKEMPublicKey({:?})", pk.as_public_key()));

    let (ct, ss) = pk.encaps(&mut rng, RawSharedSecret).unwrap();
    assert!(sk.decaps(&ct, RawSharedSecret).unwrap() == ss);
    let (mut ct, mut ss) = ([0u8; 256], KeyMaterial::<256>::new());
    assert_eq!(pk.encaps_out(&mut rng, RawSharedSecret, &mut ct, &mut ss), Ok(256));
    assert!(sk.decaps(&ct, RawSharedSecret).unwrap() == ss);
    let (ct, ss) = pk.create_encapsulator(RawSharedSecret).unwrap().encaps(&mut rng).unwrap();
    assert!(sk.decaps(&ct, RawSharedSecret).unwrap() == ss);

    let hkdf = HKDFDescription::<SHA256>::new();
    let params = KDFParams::new(&hkdf, b"info", KeyLen::<32>);
    let (ct, ss) = pk.encaps(&mut rng, params).unwrap();
    assert!(sk.decaps(&ct, params).unwrap() == ss);

    let oaep = OAEPParams::<SHA256>::new(b"label");
    let (ct, ss): ([u8; 256], KeyMaterial<32>) = pk.encaps(&mut rng, oaep).unwrap();
    assert!(sk.decaps(&ct, oaep).unwrap() == ss);

    let key = KeyMaterial::<32>::from_bytes(&[0xA5; 32]).unwrap();
    assert_eq!(pk.max_key_len(oaep), pk.as_public_key().max_key_len(oaep));
    let ct = pk.transport(&mut rng, oaep, &key).unwrap();
    assert_eq!(*sk.recover::<32>(&ct, oaep).unwrap(), [0xA5; 32]);
    let mut ct = [0u8; 256];
    assert_eq!(pk.transport_out(&mut rng, oaep, &key, &mut ct), Ok(256));
    assert_eq!(*sk.recover::<32>(&ct, oaep).unwrap(), [0xA5; 32]);

    fn name<K: EncapsulatingKey<RawSharedSecret, 256, 256>>(_: &K) -> &'static str {
        K::Algorithm::ALG_NAME
    }
    assert_eq!(name(&pk), name(pk.as_public_key()));
}

// ---- signature public keys --------------------------------------------------------------------

/// The 1024-bit prime of RFC 2409 Section 6.2, the Second Oakley Group.
const PRIME_1024: [u64; 16] = [
    0xffffffffffffffff, 0x49286651ece65381, 0xae9f24117c4b1fe6, 0xee386bfb5a899fa5,
    0x0bff5cb6f406b7ed, 0xf44c42e9a637ed6b, 0xe485b576625e7ec6, 0x4fe1356d6d51c245,
    0x302b0a6df25f1437, 0xef9519b3cd3a431b, 0x514a08798e3404dd, 0x020bbea63b139b22,
    0x29024e088a67cc74, 0xc4c6628b80dc1cd1, 0xc90fdaa22168c234, 0xffffffffffffffff,
];

/// The 1536-bit MODP prime of RFC 3526 Section 2.
const PRIME_1536: [u64; 24] = [
    0xffffffffffffffff, 0xf1746c08ca237327, 0x670c354e4abc9804, 0x9ed529077096966d,
    0x1c62f356208552bb, 0x83655d23dca3ad96, 0x69163fa8fd24cf5f, 0x98da48361c55d39a,
    0xc2007cb8a163bf05, 0x49286651ece45b3d, 0xae9f24117c4b1fe6, 0xee386bfb5a899fa5,
    0x0bff5cb6f406b7ed, 0xf44c42e9a637ed6b, 0xe485b576625e7ec6, 0x4fe1356d6d51c245,
    0x302b0a6df25f1437, 0xef9519b3cd3a431b, 0x514a08798e3404dd, 0x020bbea63b139b22,
    0x29024e088a67cc74, 0xc4c6628b80dc1cd1, 0xc90fdaa22168c234, 0xffffffffffffffff,
];

/// The 3072-bit MODP prime of RFC 3526 Section 4.
const PRIME_3072: [u64; 48] = [
    0xffffffffffffffff, 0x4b82d120a93ad2ca, 0x43db5bfce0fd108e, 0x08e24fa074e5ab31,
    0x770988c0bad946e2, 0xbbe117577a615d6c, 0x521f2b18177b200c, 0xd87602733ec86a64,
    0xf12ffa06d98a0864, 0xcee3d2261ad2ee6b, 0x1e8c94e04a25619d, 0xabf5ae8cdb0933d7,
    0xb3970f85a6e1e4c7, 0x8aea71575d060c7d, 0xecfb850458dbef0a, 0xa85521abdf1cba64,
    0xad33170d04507a33, 0x15728e5a8aaac42d, 0x15d2261898fa0510, 0x3995497cea956ae5,
    0xde2bcbf695581718, 0xb5c55df06f4c52c9, 0x9b2783a2ec07a28f, 0xe39e772c180e8603,
    0x32905e462e36ce3b, 0xf1746c08ca18217c, 0x670c354e4abc9804, 0x9ed529077096966d,
    0x1c62f356208552bb, 0x83655d23dca3ad96, 0x69163fa8fd24cf5f, 0x98da48361c55d39a,
    0xc2007cb8a163bf05, 0x49286651ece45b3d, 0xae9f24117c4b1fe6, 0xee386bfb5a899fa5,
    0x0bff5cb6f406b7ed, 0xf44c42e9a637ed6b, 0xe485b576625e7ec6, 0x4fe1356d6d51c245,
    0x302b0a6df25f1437, 0xef9519b3cd3a431b, 0x514a08798e3404dd, 0x020bbea63b139b22,
    0x29024e088a67cc74, 0xc4c6628b80dc1cd1, 0xc90fdaa22168c234, 0xffffffffffffffff,
];

/// The 4096-bit MODP prime of RFC 3526 Section 5.
const PRIME_4096: [u64; 64] = [
    0xffffffffffffffff, 0x4df435c934063199, 0x86ffb7dc90a6c08f, 0x93b4ea988d8fddc1,
    0xd0069127d5b05aa9, 0xb81bdd762170481c, 0x1f612970cee2d7af, 0x233ba186515be7ed,
    0x99b2964fa090c3a2, 0x287c59474e6bc05d, 0x2e8efc141fbecaa6, 0xdbbbc2db04de8ef9,
    0x2583e9ca2ad44ce8, 0x1a946834b6150bda, 0x99c327186af4e23c, 0x88719a10bdba5b26,
    0x1a723c12a787e6d7, 0x4b82d120a9210801, 0x43db5bfce0fd108e, 0x08e24fa074e5ab31,
    0x770988c0bad946e2, 0xbbe117577a615d6c, 0x521f2b18177b200c, 0xd87602733ec86a64,
    0xf12ffa06d98a0864, 0xcee3d2261ad2ee6b, 0x1e8c94e04a25619d, 0xabf5ae8cdb0933d7,
    0xb3970f85a6e1e4c7, 0x8aea71575d060c7d, 0xecfb850458dbef0a, 0xa85521abdf1cba64,
    0xad33170d04507a33, 0x15728e5a8aaac42d, 0x15d2261898fa0510, 0x3995497cea956ae5,
    0xde2bcbf695581718, 0xb5c55df06f4c52c9, 0x9b2783a2ec07a28f, 0xe39e772c180e8603,
    0x32905e462e36ce3b, 0xf1746c08ca18217c, 0x670c354e4abc9804, 0x9ed529077096966d,
    0x1c62f356208552bb, 0x83655d23dca3ad96, 0x69163fa8fd24cf5f, 0x98da48361c55d39a,
    0xc2007cb8a163bf05, 0x49286651ece45b3d, 0xae9f24117c4b1fe6, 0xee386bfb5a899fa5,
    0x0bff5cb6f406b7ed, 0xf44c42e9a637ed6b, 0xe485b576625e7ec6, 0x4fe1356d6d51c245,
    0x302b0a6df25f1437, 0xef9519b3cd3a431b, 0x514a08798e3404dd, 0x020bbea63b139b22,
    0x29024e088a67cc74, 0xc4c6628b80dc1cd1, 0xc90fdaa22168c234, 0xffffffffffffffff,
];

type Components = RSAPublicComponents<RSA2048>;
type Pkcs1 = RSA2048_PKCS1_v1_5_SHA256;
type Pss = RSA2048_PSS_SHA256;
type ValidatedSig = ValidatedRSAPublicKey<Pss>;

/// The 8192-bit MODP prime of RFC 3526 Section 7.
const PRIME_8192: [u64; 128] = [
    0xffffffffffffffff, 0x60c980dd98edd3df, 0xc81f56e880b96e71, 0x9e3050e2765694df,
    0x9558e4475677e9aa, 0xc9190da6fc026e47, 0x889a002ed5ee382b, 0x4009438b481c6cd7,
    0x359046f4eb879f92, 0xfaf36bc31ecfa268, 0xb1d510bd7ee74d73, 0xf9ab48195ded7ea1,
    0x64f31cc50846851d, 0x4597e899a0255dc1, 0xdf310ee074ab6a36, 0x6d2a13f83f44f82d,
    0x062b3cf5b3a278a6, 0x79683303ed5bdd3a, 0xfa9d4b7fa2c087e8, 0x4bcbc8862f8385dd,
    0x3473fc646cea306b, 0x13eb57a81a23f0c7, 0x22222e04a4037c07, 0xe3fdb8befc848ad9,
    0x238f16cbe39d652d, 0x3423b4742bf1c978, 0x3aab639c5ae4f568, 0x2576f6936ba42466,
    0x741fa7bf8afc47ed, 0x3bc832b68d9dd300, 0xd8bec4d073b931ba, 0x38777cb6a932df8c,
    0x74a3926f12fee5e4, 0xe694f91e6dbe1159, 0x12bf2d5b0b7474d6, 0x043e8f663f4860ee,
    0x387fe8d76e3c0468, 0xda56c9ec2ef29632, 0xeb19ccb1a313d55c, 0xf550aa3d8a1fbff0,
    0x06a1d58bb7c5da76, 0xa79715eef29be328, 0x14cc5ed20f8037e0, 0xcc8f6d7ebf48e1d8,
    0x4bd407b22b4154aa, 0x0f1d45b7ff585ac5, 0x23a97a7e36cc88be, 0x59e7c97fbec7e8f3,
    0xb5a84031900b1c9e, 0xd55e702f46980c82, 0xf482d7ce6e74fef6, 0xf032ea15d1721d03,
    0x5983ca01c64b92ec, 0x6fb8f401378cd2bf, 0x332051512bd7af42, 0xdb7f1447e6cc254b,
    0x44ce6cbaced4bb1b, 0xda3edbebcf9b14ed, 0x179727b0865a8918, 0xb06a53ed9027d831,
    0xe5db382f413001ae, 0xf8ff9406ad9e530e, 0xc9751e763dba37bd, 0xc1d4dcb2602646de,
    0x36c3fab4d27c7026, 0x4df435c934028492, 0x86ffb7dc90a6c08f, 0x93b4ea988d8fddc1,
    0xd0069127d5b05aa9, 0xb81bdd762170481c, 0x1f612970cee2d7af, 0x233ba186515be7ed,
    0x99b2964fa090c3a2, 0x287c59474e6bc05d, 0x2e8efc141fbecaa6, 0xdbbbc2db04de8ef9,
    0x2583e9ca2ad44ce8, 0x1a946834b6150bda, 0x99c327186af4e23c, 0x88719a10bdba5b26,
    0x1a723c12a787e6d7, 0x4b82d120a9210801, 0x43db5bfce0fd108e, 0x08e24fa074e5ab31,
    0x770988c0bad946e2, 0xbbe117577a615d6c, 0x521f2b18177b200c, 0xd87602733ec86a64,
    0xf12ffa06d98a0864, 0xcee3d2261ad2ee6b, 0x1e8c94e04a25619d, 0xabf5ae8cdb0933d7,
    0xb3970f85a6e1e4c7, 0x8aea71575d060c7d, 0xecfb850458dbef0a, 0xa85521abdf1cba64,
    0xad33170d04507a33, 0x15728e5a8aaac42d, 0x15d2261898fa0510, 0x3995497cea956ae5,
    0xde2bcbf695581718, 0xb5c55df06f4c52c9, 0x9b2783a2ec07a28f, 0xe39e772c180e8603,
    0x32905e462e36ce3b, 0xf1746c08ca18217c, 0x670c354e4abc9804, 0x9ed529077096966d,
    0x1c62f356208552bb, 0x83655d23dca3ad96, 0x69163fa8fd24cf5f, 0x98da48361c55d39a,
    0xc2007cb8a163bf05, 0x49286651ece45b3d, 0xae9f24117c4b1fe6, 0xee386bfb5a899fa5,
    0x0bff5cb6f406b7ed, 0xf44c42e9a637ed6b, 0xe485b576625e7ec6, 0x4fe1356d6d51c245,
    0x302b0a6df25f1437, 0xef9519b3cd3a431b, 0x514a08798e3404dd, 0x020bbea63b139b22,
    0x29024e088a67cc74, 0xc4c6628b80dc1cd1, 0xc90fdaa22168c234, 0xffffffffffffffff,
];

const SIG_SMALL_FACTOR: SignatureError =
    SignatureError::DecodingError("the modulus has a small factor");
const SIG_IS_PRIME: SignatureError = SignatureError::DecodingError("the modulus is a prime");
const SIG_HAS_FACTOR: SignatureError =
    SignatureError::DecodingError("the modulus is a power of a prime or is easily factored");
const SIG_WEAK_RNG: SignatureError =
    SignatureError::RNGError(RNGError::SecurityStrengthInsufficientForAlgorithm);

/// An RNG at `strength` that gives out one limb over and over, eight bytes a draw, and counts
/// the draws.
struct Counted {
    strength: SecurityStrength,
    draws: usize,
}

impl Counted {
    fn at(strength: SecurityStrength) -> Self {
        Self { strength, draws: 0 }
    }
}

impl RNG for Counted {
    fn next_int(&mut self) -> Result<u32, RNGError> {
        Err(RNGError::GenericError("not used"))
    }
    fn next_bytes_out(&mut self, out: &mut [u8]) -> Result<usize, RNGError> {
        out.copy_from_slice(&0x5A5A_5A5A_5A5A_5A5Au64.to_be_bytes());
        self.draws += 1;
        Ok(out.len())
    }
    fn fill_keymaterial_out(&mut self, _: &mut dyn KeyMaterialTrait) -> Result<usize, RNGError> {
        Err(RNGError::GenericError("not used"))
    }
    fn security_strength(&self) -> SecurityStrength {
        self.strength
    }
}

/// The largest modulus of `N` limbs that the constructor takes, which is the largest that no
/// prime below 1024 divides: of nobody's making, and neither a prime nor a power of one.
fn largest_modulus<K: RSASize<Limbs = [u64; N]>, const N: usize>() -> [u64; N] {
    let mut n = [u64::MAX; N];
    while RSAPublicComponents::<K>::new(&n, 65_537).is_err() {
        n[0] -= 2;
    }
    n
}

/// At each size, what the size routes: the test of small factors in every constructor, the
/// plain ones and, with nothing drawn, the validating ones, and the validation itself, which
/// takes a modulus without one in the one round, of one base of the size's limbs, and refuses an
/// RNG below the size's strength, where the size has one.
macro_rules! signature_key_at {
    ($module:ident, $marker:ident, $limbs:literal, $strength:expr $(, $ignore:meta)?) => {
        mod $module {
            use super::*;
            use bouncycastle_modexp::rsa::$marker;
            use bouncycastle_modexp::rsa::$module::*;

            type Components = RSAPublicComponents<$marker>;
            type PK = RSAPublicKey<RSASSA_PKCS1_v1_5<$marker, SHA256>>;
            type Validated = ValidatedRSAPublicKey<RSASSA_PKCS1_v1_5<$marker, SHA256>>;

            /// `2^nlen - 1` is of full length, odd and divisible by 3.
            #[test]
            fn a_modulus_with_a_small_factor_makes_no_key() {
                let (n, n_be, e_be) = ([u64::MAX; $limbs], [0xFFu8; $limbs * 8], [1u8, 0, 1]);
                assert_eq!(Components::new(&n, 65_537), Err(SIG_SMALL_FACTOR));
                assert_eq!(Components::from_be(&n_be, &e_be), Err(SIG_SMALL_FACTOR));
                assert_eq!(PK::new(&n, 65_537), Err(SIG_SMALL_FACTOR));
                assert_eq!(PK::from_be(&n_be, &e_be), Err(SIG_SMALL_FACTOR));
                let mut encoded = [0xFFu8; PK_LEN];
                encoded[SIG_LEN..].copy_from_slice(&65_537u64.to_be_bytes());
                assert_eq!(
                    PK::from_bytes(&encoded),
                    Err(KeyDecodingError("the modulus has a small factor"))
                );
                let mut rng = Counted::at(SecurityStrength::_256bit);
                assert_eq!(Validated::new(&n, 65_537, &mut rng), Err(SIG_SMALL_FACTOR));
                assert_eq!(Validated::from_be(&n_be, &e_be, &mut rng), Err(SIG_SMALL_FACTOR));
                assert_eq!(rng.draws, 0);
            }

            #[test]
            $(#[$ignore])?
            fn a_modulus_without_one_validates_in_one_round() {
                let n = largest_modulus::<$marker, $limbs>();
                let pk = PK::new(&n, 65_537).unwrap();
                let mut rng = Counted::at($strength);
                assert_eq!(pk.validate(&mut rng), Ok(()));
                assert_eq!(rng.draws, $limbs);
                let validated = Validated::from_public_key(pk.clone(), &mut rng).unwrap();
                assert_eq!((validated.as_public_key(), rng.draws), (&pk, 2 * $limbs));

                // The size's strength is asked of the RNG, ahead of any draw: none below 2048
                // bits, where every RNG serves.
                let strength = <$marker as RSASize>::STRENGTH;
                assert_eq!(strength, $strength);
                if strength > SecurityStrength::None {
                    let mut weak = Counted::at(SecurityStrength::None);
                    assert_eq!(pk.validate(&mut weak), Err(SIG_WEAK_RNG));
                    assert_eq!(Validated::from_public_key(pk, &mut weak), Err(SIG_WEAK_RNG));
                    assert_eq!(weak.draws, 0);
                }
            }
        }
    };
}

signature_key_at!(rsa_1024, RSA1024, 16, SecurityStrength::None);
signature_key_at!(rsa_1536, RSA1536, 24, SecurityStrength::None);
signature_key_at!(rsa_2048, RSA2048, 32, SecurityStrength::_112bit);
signature_key_at!(rsa_3072, RSA3072, 48, SecurityStrength::_128bit);
signature_key_at!(rsa_4096, RSA4096, 64, SecurityStrength::_128bit);
signature_key_at!(
    rsa_8192,
    RSA8192,
    128,
    SecurityStrength::_192bit,
    ignore = "half a minute in a debug build: run with --profile mutants and --ignored"
);

/// SP 800-89 §5.3.3 test 4, "The modulus is composite": a prime is refused after all 25 rounds,
/// at the two sizes that only verify as at the sizes that sign.
macro_rules! a_prime_is_refused {
    ($name:ident, $marker:ident, $prime:expr, $limbs:literal $(, $ignore:meta)?) => {
        #[test]
        $(#[$ignore])?
        fn $name() {
            use bouncycastle_modexp::rsa::$marker;
            let pk = RSAPublicComponents::<$marker>::new(&$prime, 65_537).unwrap();
            let mut rng = Counted::at(SecurityStrength::_256bit);
            assert_eq!(pk.validate(&mut rng), Err(SIG_IS_PRIME));
            assert_eq!(rng.draws, 25 * $limbs);
        }
    };
}

a_prime_is_refused!(a_1024_bit_prime_is_refused, RSA1024, PRIME_1024, 16);
a_prime_is_refused!(a_1536_bit_prime_is_refused, RSA1536, PRIME_1536, 24);
a_prime_is_refused!(a_2048_bit_prime_is_refused, RSA2048, PRIME, 32);
a_prime_is_refused!(a_3072_bit_prime_is_refused, RSA3072, PRIME_3072, 48);
a_prime_is_refused!(a_4096_bit_prime_is_refused, RSA4096, PRIME_4096, 64);
a_prime_is_refused!(
    an_8192_bit_prime_is_refused,
    RSA8192,
    PRIME_8192,
    128,
    ignore = "25 rounds at 8192 bits, minutes in a debug build: run with --profile mutants and --ignored"
);

/// Test 4, "but not a power of a prime", from the components and from the key over them.
#[test]
fn a_signature_key_over_the_square_of_a_prime_is_refused() {
    for prime in [&P, &Q] {
        let square = RSA2048::modulus_from_primes(prime, prime);
        let pk = Components::new(&square, 65_537).unwrap();
        assert_eq!(pk.validate(&mut DefaultRNG::default()), Err(SIG_HAS_FACTOR));
        assert_eq!(pk.key::<Pss>().validate(&mut DefaultRNG::default()), Err(SIG_HAS_FACTOR));
    }
}

/// Test 5 to the last prime below 1024, in every plain constructor of a signature key, each
/// modulus having the one prime for its least factor; 1031 is not looked for.
#[test]
fn a_signature_key_is_tested_for_every_prime_below_1024() {
    for factor in [3, 5, 743, 751, 757, 1019, 1021] {
        let n = multiple_of(factor);
        assert_eq!(least_factor(&n), Some(factor));
        assert_eq!(Components::new(&n, 65_537), Err(SIG_SMALL_FACTOR), "{factor}");
        assert_eq!(Components::from_be(&be(&n), &[1, 0, 1]), Err(SIG_SMALL_FACTOR));
        assert_eq!(RSAPublicKey::<Pss>::new(&n, 65_537), Err(SIG_SMALL_FACTOR));
        assert_eq!(RSAPublicKey::<Pss>::from_be(&be(&n), &[1, 0, 1]), Err(SIG_SMALL_FACTOR));
        let mut encoded = be(&n);
        encoded.extend_from_slice(&65_537u64.to_be_bytes());
        assert_eq!(
            RSAPublicKey::<Pss>::from_bytes(&encoded),
            Err(KeyDecodingError("the modulus has a small factor"))
        );
    }
    let n = multiple_of(1031);
    assert_eq!(least_factor(&n), Some(1031));
    let pk = RSAPublicKey::<Pss>::new(&n, 65_537).unwrap();
    assert_eq!(pk.validate(&mut Counted::at(SecurityStrength::_112bit)), Ok(()));
}

/// Nor is a signature public key made of a private key whose modulus has one, by either way to
/// it. The private key's constructor tests no primality, and takes the components.
#[test]
fn a_signature_private_key_with_a_small_factor_has_no_public_key() {
    let sk = RSAPrivateKey::<Pkcs1>::from_crt_components(&P3, &Q, &D_P3, &D_Q, &Q_INV3, 65_537)
        .expect("the components are congruent");
    assert_eq!(least_factor(sk.n()), Some(3));
    assert_eq!(sk.pub_key(), Err(SIG_SMALL_FACTOR));
    assert_eq!(KeyPairGenerator::pub_key(&sk), Err(SIG_SMALL_FACTOR));
}

/// A sound key pair's public key is the one its numbers make, and it validates.
#[test]
fn a_sound_signature_private_key_has_its_public_key() {
    let sk = RSAPrivateKey::<Pkcs1>::from_primes(&P, &Q, 65_537).unwrap();
    let pk = sk.pub_key().unwrap();
    assert_eq!(pk, RSAPublicKey::<Pkcs1>::new(&modulus(), 65_537).unwrap());
    assert_eq!(pk.validate(&mut DefaultRNG::default()), Ok(()));
}

/// The validating constructors make the key the plain ones make, of a sound modulus, in the one
/// round `validate` takes.
#[test]
fn the_validating_constructors_make_a_sound_signature_key() {
    let n = modulus();
    let plain = RSAPublicKey::<Pss>::new(&n, 65_537).unwrap();
    let rng = || Counted::at(SecurityStrength::_112bit);
    let (mut a, mut b, mut c) = (rng(), rng(), rng());
    let made = [
        ValidatedSig::new(&n, 65_537, &mut a).unwrap(),
        ValidatedSig::from_be(&be(&n), &[1, 0, 1], &mut b).unwrap(),
        ValidatedSig::from_public_key(plain.clone(), &mut c).unwrap(),
    ];
    assert!(made.iter().all(|key| key.as_public_key() == &plain));
    assert_eq!([a.draws, b.draws, c.draws], [32; 3]);
    assert_eq!(made[0], made[1].clone());
    assert_eq!(format!("{:?}", made[0]), format!("ValidatedRSAPublicKey({plain:?})"));
}

/// Two validated signature keys are equal as the keys they hold are.
#[test]
fn validated_signature_keys_over_different_keys_differ() {
    let mut rng = Counted::at(SecurityStrength::_112bit);
    let a = ValidatedSig::new(&modulus(), 65_537, &mut rng).unwrap();
    let b = ValidatedSig::new(&largest_modulus::<RSA2048, 32>(), 65_537, &mut rng).unwrap();
    let c = ValidatedSig::new(&modulus(), 3, &mut rng).unwrap();
    assert_eq!(a, a.clone());
    assert_ne!(a, b);
    assert_ne!(a, c);
}

/// They make no key of a modulus that fails a test, with the error `validate` gives, nor with an
/// RNG below the size's strength; the plain ones make a key of each.
#[test]
fn the_validating_constructors_refuse_what_signature_validation_refuses() {
    let square = RSA2048::modulus_from_primes(&P, &P);
    for (n, refusal, rng) in [
        (PRIME, SIG_IS_PRIME, SecurityStrength::_112bit),
        (square, SIG_HAS_FACTOR, SecurityStrength::_112bit),
        (modulus(), SIG_WEAK_RNG, SecurityStrength::None),
    ] {
        let rng = || Counted::at(rng);
        let n_be = be(&n);
        assert!(Components::new(&n, 65_537).is_ok());
        assert!(Components::from_be(&n_be, &[1, 0, 1]).is_ok());
        let plain = RSAPublicKey::<Pss>::new(&n, 65_537).unwrap();
        assert_eq!(RSAPublicKey::<Pss>::from_be(&n_be, &[1, 0, 1]), Ok(plain.clone()));
        let refusal = Some(refusal);
        assert_eq!(plain.validate(&mut rng()).err(), refusal);
        assert_eq!(ValidatedSig::new(&n, 65_537, &mut rng()).err(), refusal);
        assert_eq!(ValidatedSig::from_be(&n_be, &[1, 0, 1], &mut rng()).err(), refusal);
        assert_eq!(ValidatedSig::from_public_key(plain, &mut rng()).err(), refusal);
    }
}

/// What the plain constructors refuse is refused first, with their error and nothing drawn.
#[test]
fn the_validating_constructors_refuse_what_the_plain_signature_ones_refuse() {
    let n = modulus();
    let mut even = n;
    even[0] &= !1;
    let mut short = n;
    short[31] &= !(1 << 63);
    let mut rng = Counted::at(SecurityStrength::_256bit);
    for (n, e) in [(n, 1u64), (n, 65_536), (even, 65_537), (short, 65_537)] {
        let plain = RSAPublicKey::<Pss>::new(&n, e).err();
        assert!(matches!(plain, Some(SignatureError::DecodingError(_))));
        assert_eq!(ValidatedSig::new(&n, e, &mut rng).err(), plain);
        let e = e.to_be_bytes();
        assert_eq!(RSAPublicKey::<Pss>::from_be(&be(&n), &e).err(), plain);
        assert_eq!(ValidatedSig::from_be(&be(&n), &e, &mut rng).err(), plain);
    }
    assert_eq!(rng.draws, 0);
}

/// A validated key verifies as the key it holds, one-shot and streaming.
#[test]
fn a_validated_signature_key_verifies_as_its_key_does() {
    use bouncycastle_core::signature_key::{
        DeterministicOneShotSigningKey, OneShotVerifyingKey, VerifyingKey,
    };
    use bouncycastle_core::traits::SignatureVerifier;
    let sk = RSAPrivateKey::<Pkcs1>::from_primes(&P, &Q, 65_537).unwrap();
    let pk =
        ValidatedRSAPublicKey::from_public_key(sk.pub_key().unwrap(), &mut DefaultRNG::default())
            .unwrap();
    let sig: [u8; 256] = sk.sign_deterministic(b"message", ()).unwrap();
    assert_eq!(pk.verify(b"message", (), &sig), Ok(()));
    let refusal = pk.as_public_key().verify(b"massage", (), &sig);
    assert!(refusal.is_err());
    assert_eq!(pk.verify(b"massage", (), &sig), refusal);
    let mut verifier = pk.create_verifier(()).unwrap();
    verifier.do_update(b"mess");
    verifier.do_update(b"age");
    assert_eq!(verifier.do_verify_final(&sig), Ok(()));
}

/// SP 800-89 §5.3.3's test 2, the exponent's range, is not made of a signature key: one under
/// `e = 3` is a key, validates, and verifies what was signed under it. With the `fips` feature
/// nothing signs under such an exponent, and the key is still made and validated.
#[test]
fn a_signature_key_under_a_small_exponent_validates_and_verifies() {
    // 3 and 5 divide `Q - 1`; 7 and 17 have their inverses modulo both primes less one.
    for e in [7u64, 17] {
        let sk = RSAPrivateKey::<Pkcs1>::from_primes(&P, &Q, e).unwrap();
        let pk =
            ValidatedRSAPublicKey::<Pkcs1>::new(&modulus(), e, &mut DefaultRNG::default()).unwrap();
        assert_eq!(&sk.pub_key().unwrap(), pk.as_public_key());
        #[cfg(not(feature = "fips"))]
        {
            use bouncycastle_core::signature_key::{
                DeterministicOneShotSigningKey, OneShotVerifyingKey,
            };
            let msg = b"signed under a small exponent";
            let sig: [u8; 256] = sk.sign_deterministic(msg, ()).unwrap();
            assert_eq!(pk.verify(msg, (), &sig), Ok(()));
        }
    }
    let pk = ValidatedSig::new(&modulus(), 3, &mut DefaultRNG::default()).unwrap();
    assert_eq!(pk.as_public_key().e(), 3);
}

/// FIPS 186-5 Appendix B.3.2 step 4.4 at full width, and an RNG with no base in `[2, n - 2]`,
/// which is an error of the RNG and no verdict on the key.
#[test]
fn signature_validation_reports_a_factor_and_an_unusable_rng() {
    let pk = Components::new(&modulus(), 65_537).unwrap();
    let mut base = [0u64; 32];
    base[..16].copy_from_slice(&P);
    assert_eq!(pk.validate(&mut Bases { limbs: &base, draws: 0 }), Err(SIG_HAS_FACTOR));
    let mut rng = Bases { limbs: &[0], draws: 0 };
    assert_eq!(
        pk.validate(&mut rng),
        Err(SignatureError::GenericError("RNG produced no usable Miller-Rabin base in 128 draws"))
    );
    assert_eq!(rng.draws, 128 * 32);
}
