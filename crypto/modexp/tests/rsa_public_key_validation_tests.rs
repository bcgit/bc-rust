//! The partial validation of a received RSA key-establishment public key,
//! `RSAKEMPublicKey::validate` and the constructors that run it, `new_validated` and
//! `from_be_validated`: SP 800-56B Rev. 2 §6.4.2.2 by the plausibility tests of SP 800-89
//! §5.3.3. The tests are at RSA-2048; the other sizes are in `rsa_rsasve_tests`, with
//! OpenSSL's keys.

use bouncycastle_core::errors::{KEMError, KeyDecodingError, RNGError};
use bouncycastle_core::key_material::KeyMaterialTrait;
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{PublicKey, RNG};
use bouncycastle_modexp::rsa::rsa_2048::{RSA2048KEMPrivateKey, RSA2048KEMPublicKey};
use bouncycastle_modexp::rsa::{RSA2048, RSASigningSize};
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
        assert_eq!(RSA2048KEMPublicKey::new_validated(&n, 65_537, &mut rng), Err(SMALL_FACTOR));
        let made = RSA2048KEMPublicKey::from_be_validated(&be(&n), &[1, 0, 1], &mut rng);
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
    assert_eq!(RSA2048KEMPublicKey::new_validated(&n, 65_537, &mut rng), Ok(key(&n)));
    assert_eq!(rng.draws, 32);
    let mut rng = Bases { limbs: &[0x5A5A_5A5A_5A5A_5A5A], draws: 0 };
    assert_eq!(RSA2048KEMPublicKey::from_be_validated(&be(&n), &[1, 0, 1], &mut rng), Ok(key(&n)));
    assert_eq!(rng.draws, 32);
}

/// They make no key of a modulus that fails a test, with the error `validate` gives, nor with an
/// RNG below the size's strength.
#[test]
fn the_validating_constructors_refuse_what_validate_refuses() {
    let square = RSA2048::modulus_from_primes(&P, &P);
    for (n, refusal) in [(PRIME, IS_PRIME), (square, HAS_FACTOR)] {
        let mut rng = DefaultRNG::default();
        assert_eq!(key(&n).validate(&mut rng).err().as_ref(), Some(&refusal));
        let made = RSA2048KEMPublicKey::new_validated(&n, 65_537, &mut rng);
        assert_eq!(made.err().as_ref(), Some(&refusal));
        let made = RSA2048KEMPublicKey::from_be_validated(&be(&n), &[1, 0, 1], &mut rng);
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
    assert_eq!(RSA2048KEMPublicKey::new_validated(&n, 65_537, &mut Weak), Err(WEAK));
    assert_eq!(RSA2048KEMPublicKey::from_be_validated(&be(&n), &[1, 0, 1], &mut Weak), Err(WEAK));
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
        assert_eq!(RSA2048KEMPublicKey::new_validated(&n, e, &mut rng).err(), plain);
        let e = e.to_be_bytes();
        assert_eq!(RSA2048KEMPublicKey::from_be(&be(&n), &e).err(), plain);
        assert_eq!(RSA2048KEMPublicKey::from_be_validated(&be(&n), &e, &mut rng).err(), plain);
    }
    assert_eq!(rng.draws, 0);
}
