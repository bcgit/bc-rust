//! Tests for [`bouncycastle_modexp::rsa::keygen`] and the per-size `keygen` functions:
//! known-answer checks of the Miller-Rabin test, and FIPS 186-5 Appendix A.1.1's criteria checked
//! on generated RSA-2048 (and, more slowly, RSA-3072) key pairs, plus the failure modes a broken
//! RNG produces.
//!
//! Key generation is randomized, so there is no fixed expected key; the generated pair is checked
//! against the criteria the generator claims to meet -- the candidates' top bits and parity (A.1.3
//! steps 4.2.1/4.3), `e` coprime to `p - 1` and `q - 1` (A.1.1 2(a)), `|p - q| > 2^(nlen/2 - 100)`
//! (2(d)), `n = p * q`, and the primality of `p` and `q` under this module's own Miller-Rabin,
//! whose known-answer tests are in this file too -- and by signing and verifying with it under
//! both schemes, which exercises every CRT component. The primality facts asserted below (the
//! documented Wycheproof `p`/`q` are prime, `p + 2` has the factor 173, `p + 6` is composite with
//! no factor below 2000, `2^521 - 1` and `2^607 - 1` are prime, `2^521 + 1` is divisible by 3) were
//! confirmed offline in Python before being pinned here; nothing here depends on a bignum crate.
//!
//! The RSA-4096 and RSA-8192 generators are exercised only under `--ignored`: an RSA-8192
//! candidate's Miller-Rabin round is a 4096-bit modular exponentiation and a key needs hundreds of
//! candidates, which is tens of minutes in a debug build (the two together take about half a
//! minute in release). Run them with
//! `cargo test -p bouncycastle-modexp --release --test rsa_keygen_tests -- --ignored`, as CI's test
//! job does under the `mutants` profile.

use bouncycastle_core::errors::{KEMError, RNGError, SignatureError};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::signature_key::{
    DeterministicOneShotSigningKey, OneShotSigningKey, OneShotVerifyingKey,
};
use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_core::traits::PrivateKey;
use bouncycastle_core::traits::RNG;
use bouncycastle_core_test_framework::signature::TestFrameworkSignature;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_modexp::rsa::RSA2048;
use bouncycastle_modexp::rsa::RSA3072;
use bouncycastle_modexp::rsa::RSA4096;
use bouncycastle_modexp::rsa::RSA8192;
use bouncycastle_modexp::rsa::RSASSA_PKCS1_v1_5;
use bouncycastle_modexp::rsa::keygen::{PUBLIC_EXPONENT, is_probable_prime};
use bouncycastle_modexp::rsa::rsa_2048::{
    RSA2048_PKCS1_v1_5_SHA256, RSA2048_PSS_SHA256, RSA2048KEMPrivateKey, SIG_LEN,
};
use bouncycastle_modexp::rsa::{RSAPrivateKey, RSAPublicKey};
use bouncycastle_modexp::rsa::{RSASigningSize, RSASize};
use bouncycastle_modexp::rsa::{rsa_3072, rsa_4096, rsa_8192};
use bouncycastle_rng::DefaultRNG;
use bouncycastle_utils::montgomery::widening_mul;
use core::num::NonZeroUsize;

/// The documented Wycheproof RSA-2048 key's `p` and `q` (see `rsa_rsa_2048_pkcs1_v1_5_tests.rs` for
/// their provenance): two genuine 1024-bit primes.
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

fn small<const N: usize>(v: u64) -> [u64; N] {
    let mut out = [0u64; N];
    out[0] = v;
    out
}

/// `P + k` for a small `k` (no carry out of the low limb for the values used here).
fn p_plus(k: u64) -> [u64; 16] {
    let mut out = P;
    out[0] = out[0].checked_add(k).unwrap();
    out
}

/// `2^bits - 1` as 16 limbs.
fn mersenne(bits: u32) -> [u64; 16] {
    let mut out = [0u64; 16];
    for (i, limb) in out.iter_mut().enumerate() {
        let lo = 64 * i as u32;
        *limb = if bits >= lo + 64 {
            u64::MAX
        } else if bits > lo {
            (1u64 << (bits - lo)) - 1
        } else {
            0
        };
    }
    out
}

fn rounds(n: usize) -> NonZeroUsize {
    NonZeroUsize::new(n).unwrap()
}

fn mr16(w: &[u64; 16], n: usize) -> bool {
    is_probable_prime::<16, 32, 33>(w, rounds(n), &mut DefaultRNG::default()).unwrap()
}

#[test]
fn miller_rabin_accepts_known_primes() {
    assert!(mr16(&P, 5));
    assert!(mr16(&Q, 5));
    assert!(mr16(&mersenne(521), 5), "2^521 - 1 (M521) is prime");
    assert!(mr16(&mersenne(607), 5), "2^607 - 1 (M607) is prime");
}

/// Twenty rounds here: a composite passes one random round with probability at most 1/4, so a
/// false "prime" is a `2^-40` event rather than the `2^-10` five rounds would leave.
#[test]
fn miller_rabin_rejects_known_composites() {
    assert!(!mr16(&p_plus(2), 20), "p + 2 has the factor 173 (trial division)");
    assert!(!mr16(&p_plus(4), 20), "p + 4 is divisible by 3");
    assert!(!mr16(&p_plus(6), 20), "p + 6 is composite with no factor below 2000 (Miller-Rabin)");
    let mut m521_plus_2 = mersenne(521);
    m521_plus_2[0] = m521_plus_2[0].wrapping_add(2); // 2^521 + 1, divisible by 3
    assert!(!mr16(&m521_plus_2, 20));
    let mut even = P;
    even[0] &= !1;
    assert!(!mr16(&even, 20), "even");
    assert!(!mr16(&small(0), 20));
    assert!(!mr16(&small(1), 20));
}

/// Below `2^20` the trial division against the primes below `2^10` is conclusive on its own
/// (Appendix B.7), so these do not touch the RNG-driven Miller-Rabin rounds at all.
#[test]
fn miller_rabin_decides_small_values_by_trial_division() {
    for prime in [2u64, 3, 5, 7, 1021, 65537, 1_048_573] {
        assert!(mr16(&small(prime), 1), "{prime} is prime");
    }
    for composite in [4u64, 9, 15, 561, 1023, 65535, 1_048_575] {
        assert!(!mr16(&small(composite), 1), "{composite} is composite");
    }
}

/// The same values with an RNG that yields no usable base (every draw is zero): below `2^20`
/// the verdict is trial division's, so it comes back with no base drawn at all.
#[test]
fn miller_rabin_decides_small_values_without_the_rng() {
    let mut zeros = ConstantRng { fill: 0, strength: SecurityStrength::_256bit };
    for prime in [2u64, 3, 5, 7, 1021, 65537, 1_048_573] {
        let verdict = is_probable_prime::<16, 32, 33>(&small(prime), rounds(1), &mut zeros);
        assert_eq!(verdict, Ok(true), "{prime} is prime");
    }
    for composite in [4u64, 9, 15, 561, 1023, 65535, 1_048_575] {
        let verdict = is_probable_prime::<16, 32, 33>(&small(composite), rounds(1), &mut zeros);
        assert_eq!(verdict, Ok(false), "{composite} is composite");
    }
}

/// A Carmichael number with no factor below `2^10`: `(6k + 1)(12k + 1)(18k + 1)` for
/// `k = 2^62 * 14819`, the three factors prime (Chernick's form; Python 3.12 and sympy), 238
/// bits. Every base coprime to it passes a Fermat test, `b^(w - 1) = 1`, so only the
/// Miller-Rabin part of Appendix B.3.1 -- writing `w - 1 = 2^a * m` with `m` odd (steps 1-2)
/// and squaring up from `b^m` -- refuses it; here `a = 64`, with the low limb of `w - 1` zero.
#[test]
fn miller_rabin_rejects_a_carmichael_number() {
    let carmichael: [u64; 4] =
        [0x0000000000000001, 0xc0000000000208fb, 0xc000000143f6164e, 0x00003bef68b0b64a];
    let verdict = is_probable_prime::<4, 8, 9>(&carmichael, rounds(20), &mut DefaultRNG::default());
    assert_eq!(verdict, Ok(false));
}

/// `2^64 * (2^100 + 77) + 1`, a 165-bit prime (Python 3.12 and sympy) whose `w - 1 = 2^a * m`
/// has `a = 64` exactly: its low limb is 1, `w - 1` has a zero low limb, and `m` is `w - 1`
/// shifted by a whole limb.
#[test]
fn miller_rabin_accepts_a_prime_one_more_than_a_multiple_of_2_to_the_64() {
    let prime: [u64; 4] = [0x0000000000000001, 0x000000000000004d, 0x0000001000000000, 0];
    let verdict = is_probable_prime::<4, 8, 9>(&prime, rounds(20), &mut DefaultRNG::default());
    assert_eq!(verdict, Ok(true));
}

/// Appendix B.3.1 steps 3 and 4.1: a base is a string of `wlen` bits, `wlen` the length of `w`
/// and not the width it is held in. With every bit drawn set, that base is `2^wlen - 1`,
/// above `w - 1` for any `w` of `wlen` bits, so the test runs out of draws; a base cut to fewer
/// bits would be below it and accepted. With `0x55` bytes the base is below `w - 1` and the
/// test runs. `2^150 - 3` and `2^128 - 159` are the largest primes below `2^150` and `2^128`
/// (Python 3.12 and sympy): one ends inside a limb, the other on a limb boundary.
#[test]
fn miller_rabin_draws_bases_of_exactly_the_length_of_w() {
    let no_base =
        Err(SignatureError::GenericError("RNG produced no usable Miller-Rabin base in 128 draws"));
    let below_2_150: [u64; 3] = [0xfffffffffffffffd, 0xffffffffffffffff, 0x00000000003fffff];
    let below_2_128: [u64; 2] = [0xffffffffffffff61, 0xffffffffffffffff];

    let mut ones = ConstantRng { fill: 0xff, strength: SecurityStrength::_256bit };
    assert_eq!(is_probable_prime::<3, 6, 7>(&below_2_150, rounds(5), &mut ones), no_base);
    assert_eq!(is_probable_prime::<2, 4, 5>(&below_2_128, rounds(5), &mut ones), no_base);

    let mut fives = ConstantRng { fill: 0x55, strength: SecurityStrength::_256bit };
    assert_eq!(is_probable_prime::<3, 6, 7>(&below_2_150, rounds(5), &mut fives), Ok(true));
    assert_eq!(is_probable_prime::<2, 4, 5>(&below_2_128, rounds(5), &mut fives), Ok(true));
}

/// The CRT components of an encoded private key (`p || q || dP || dQ || qInv`, each `8 * HALF`
/// big-endian bytes, ahead of `e`) as little-endian limbs.
fn crt_components<const HALF: usize>(sk_bytes: &[u8]) -> [[u64; HALF]; 5] {
    let field_len = 8 * HALF;
    let mut out = [[0u64; HALF]; 5];
    for (f, field) in out.iter_mut().enumerate() {
        let bytes = &sk_bytes[f * field_len..(f + 1) * field_len];
        for i in 0..HALF {
            let start = field_len - 8 * (i + 1);
            field[i] = u64::from_be_bytes(bytes[start..start + 8].try_into().unwrap());
        }
    }
    out
}

fn mod_small<const N: usize>(a: &[u64; N], m: u64) -> u64 {
    let mut rem: u128 = 0;
    for limb in a.iter().rev() {
        rem = ((rem << 64) | u128::from(*limb)) % u128::from(m);
    }
    rem as u64
}

/// FIPS 186-5 Appendix A.1.1's criteria, checked on the CRT components of a generated key.
fn assert_fips_186_5_criteria<const HALF: usize, const HALF2: usize, const HALF21: usize>(
    sk_bytes: &[u8],
    n: &[u64; HALF2],
    mr_rounds: usize,
) {
    let [p, q, d_p, d_q, q_inv] = crt_components::<HALF>(sk_bytes);
    let e = PUBLIC_EXPONENT;
    let mut rng = DefaultRNG::default();
    for (name, prime) in [("p", &p), ("q", &q)] {
        // A.1.3 step 4.2.1 (two most significant bits set) and 4.3 (odd).
        assert_eq!(prime[HALF - 1] >> 62, 0b11, "{name}: top two bits set");
        assert_eq!(prime[0] & 1, 1, "{name}: odd");
        // A.1.1 2(a): GCD(p - 1, e) = 1, i.e. p mod e != 1 for prime e.
        assert_ne!(mod_small(prime, e), 1, "{name} - 1 must be coprime to e");
        // 2(b)/(c): probably prime.
        assert!(
            is_probable_prime::<HALF, HALF2, HALF21>(prime, rounds(mr_rounds), &mut rng).unwrap(),
            "{name} must be prime"
        );
    }
    assert_ne!(p, q);
    // 2(d): |p - q| > 2^(nlen/2 - 100). nlen/2 - 100 = 64 * (HALF - 2) + 28, so the bits at and
    // above that position are limb HALF - 1 and the top 36 bits of limb HALF - 2; some must be set
    // (the "exactly 2^(nlen/2 - 100)" edge is a 2^-924 event, not worth a test branch).
    let (diff, borrow) = bouncycastle_utils::nat::sub(&p, &q);
    let diff = if borrow == 1 { bouncycastle_utils::nat::sub(&q, &p).0 } else { diff };
    assert!(
        diff[HALF - 1] != 0 || diff[HALF - 2] >> 28 != 0,
        "|p - q| must exceed 2^(nlen/2 - 100)"
    );
    // n = p * q.
    assert_eq!(widening_mul::<HALF, HALF2>(&p, &q), *n);
    // The CRT exponents are reduced (RFC 8017 §3.2) and nonzero.
    assert!(bouncycastle_utils::nat::sub(&d_p, &p).1 == 1 && d_p != [0u64; HALF]);
    assert!(bouncycastle_utils::nat::sub(&d_q, &q).1 == 1 && d_q != [0u64; HALF]);
    assert!(bouncycastle_utils::nat::sub(&q_inv, &p).1 == 1 && q_inv != [0u64; HALF]);
}

#[test]
fn keygen_2048_meets_fips_186_5_criteria_and_signs() {
    let (pk, sk) = RSA2048::keygen(&mut DefaultRNG::default()).unwrap();
    assert_eq!(pk.e(), PUBLIC_EXPONENT);
    assert_eq!(pk.n(), sk.n());
    assert_fips_186_5_criteria::<16, 32, 33>(
        &sk.key::<RSASSA_PKCS1_v1_5<RSA2048, SHA256>>().encode(),
        pk.n(),
        5,
    );

    // Every CRT component takes part in signing, so a round trip under both schemes is a
    // functional check of dP, dQ and qInv against n.
    let msg = b"signed with a freshly generated RSA-2048 key";
    let sig = sk.key::<RSA2048_PKCS1_v1_5_SHA256>().sign_deterministic(msg, ()).unwrap();
    pk.key::<RSA2048_PKCS1_v1_5_SHA256>().verify(msg, (), &sig).unwrap();
    assert!(pk.key::<RSA2048_PKCS1_v1_5_SHA256>().verify(b"other", (), &sig).is_err());
    let sig = sk.key::<RSA2048_PSS_SHA256>().sign(msg, (), &mut DefaultRNG::default()).unwrap();
    pk.key::<RSA2048_PSS_SHA256>().verify(msg, (), &sig).unwrap();

    // Two generations give two keys.
    let (pk2, _) = RSA2048::keygen(&mut DefaultRNG::default()).unwrap();
    assert_ne!(pk2.n(), pk.n());
}

/// The shared conformance suite with the real generator in the `keygen` slot, as the ECDSA tests
/// pass theirs (the fixed-key runs elsewhere in this crate exist because keygen used not to).
#[test]
fn conformance_suite_with_generated_keys() {
    TestFrameworkSignature::new().test_deterministic_signature::<RSA2048_PKCS1_v1_5_SHA256, RSAPublicKey<RSA2048_PKCS1_v1_5_SHA256>, RSAPrivateKey<RSA2048_PKCS1_v1_5_SHA256>, SIG_LEN>(
            || RSA2048::keygen(&mut DefaultRNG::default()).map(|(pk, sk)| (pk.into_key::<RSA2048_PKCS1_v1_5_SHA256>(), sk.into_key::<RSA2048_PKCS1_v1_5_SHA256>())), false);
}

#[test]
fn keygen_3072_meets_fips_186_5_criteria_and_signs() {
    let (pk, sk) = RSA3072::keygen(&mut DefaultRNG::default()).unwrap();
    assert_fips_186_5_criteria::<24, 48, 49>(
        &sk.key::<RSASSA_PKCS1_v1_5<RSA3072, SHA256>>().encode(),
        pk.n(),
        4,
    );
    let msg = b"signed with a freshly generated RSA-3072 key";
    let sig = sk.key::<rsa_3072::RSA3072_PKCS1_v1_5_SHA384>().sign_deterministic(msg, ()).unwrap();
    pk.key::<rsa_3072::RSA3072_PKCS1_v1_5_SHA384>().verify(msg, (), &sig).unwrap();
}

#[test]
#[ignore = "tens of minutes in a debug build: run with --release --ignored"]
fn keygen_4096_meets_fips_186_5_criteria_and_signs() {
    let (pk, sk) = RSA4096::keygen(&mut DefaultRNG::default()).unwrap();
    assert_fips_186_5_criteria::<32, 64, 65>(
        &sk.key::<RSASSA_PKCS1_v1_5<RSA4096, SHA256>>().encode(),
        pk.n(),
        4,
    );
    let msg = b"signed with a freshly generated RSA-4096 key";
    let sig =
        sk.key::<rsa_4096::RSA4096_PSS_SHA512>().sign(msg, (), &mut DefaultRNG::default()).unwrap();
    pk.key::<rsa_4096::RSA4096_PSS_SHA512>().verify(msg, (), &sig).unwrap();
}

#[test]
#[ignore = "tens of minutes in a debug build: run with --release --ignored"]
fn keygen_8192_meets_fips_186_5_criteria_and_signs() {
    let (pk, sk) = RSA8192::keygen(&mut DefaultRNG::default()).unwrap();
    assert_fips_186_5_criteria::<64, 128, 129>(
        &sk.key::<RSASSA_PKCS1_v1_5<RSA8192, SHA256>>().encode(),
        pk.n(),
        4,
    );
    let msg = b"signed with a freshly generated RSA-8192 key";
    let sig = sk.key::<rsa_8192::RSA8192_PKCS1_v1_5_SHA256>().sign_deterministic(msg, ()).unwrap();
    pk.key::<rsa_8192::RSA8192_PKCS1_v1_5_SHA256>().verify(msg, (), &sig).unwrap();
}

/// An RNG whose every output is the byte `fill`, reporting `strength`.
struct ConstantRng {
    fill: u8,
    strength: SecurityStrength,
}
impl RNG for ConstantRng {
    fn next_int(&mut self) -> Result<u32, RNGError> {
        Ok(u32::from_ne_bytes([self.fill; 4]))
    }
    fn next_bytes_out(&mut self, out: &mut [u8]) -> Result<usize, RNGError> {
        out.fill(self.fill);
        Ok(out.len())
    }
    fn fill_keymaterial_out(
        &mut self,
        _out: &mut dyn bouncycastle_core::key_material::KeyMaterialTrait,
    ) -> Result<usize, RNGError> {
        unimplemented!()
    }
    fn security_strength(&self) -> SecurityStrength {
        self.strength
    }
}

/// A.1.3's preamble: the DRBG must offer the modulus's security strength (SP 800-57 Part 1:
/// 112 bits for RSA-2048).
#[test]
fn keygen_rejects_an_rng_below_the_required_strength() {
    let mut weak = ConstantRng { fill: 0x42, strength: SecurityStrength::None };
    assert!(matches!(
        RSA2048::keygen(&mut weak),
        Err(SignatureError::RNGError(RNGError::SecurityStrengthInsufficientForAlgorithm))
    ));
}

/// A generated key pair is a valid one (SP 800-56B Rev. 2 Section 6.4.1.4.3), and validation
/// holds its RNG to what key generation does: the size's strength, and an error where no
/// Miller-Rabin base can be drawn.
#[test]
fn a_generated_key_validates_and_validation_checks_its_rng() {
    let (_, sk) = RSA2048::keygen(&mut DefaultRNG::default()).unwrap();
    assert_eq!(sk.validate(&mut DefaultRNG::default()), Ok(()));

    let mut weak = ConstantRng { fill: 0x42, strength: SecurityStrength::None };
    assert_eq!(
        sk.validate(&mut weak),
        Err(SignatureError::RNGError(RNGError::SecurityStrengthInsufficientForAlgorithm))
    );
    // Every base drawn is zero, which is outside [2, w - 2].
    let mut zeros = ConstantRng { fill: 0, strength: SecurityStrength::_256bit };
    assert_eq!(
        sk.validate(&mut zeros),
        Err(SignatureError::GenericError("RNG produced no usable Miller-Rabin base in 128 draws"))
    );
}

/// An RNG that hands out `prefix` and then `repeat` over and over, a limb (eight bytes,
/// big-endian, the order in which `keygen` reads a candidate's limbs, least significant first)
/// per draw, and counts the draws.
struct LimbStreamRng {
    prefix: Vec<u64>,
    repeat: Vec<u64>,
    strength: SecurityStrength,
    draws: usize,
}
impl RNG for LimbStreamRng {
    fn next_int(&mut self) -> Result<u32, RNGError> {
        unimplemented!()
    }
    fn next_bytes_out(&mut self, out: &mut [u8]) -> Result<usize, RNGError> {
        assert_eq!(out.len(), 8, "keygen draws a limb at a time");
        let limb = match self.prefix.get(self.draws) {
            Some(&limb) => limb,
            None => self.repeat[(self.draws - self.prefix.len()) % self.repeat.len()],
        };
        self.draws += 1;
        out.copy_from_slice(&limb.to_be_bytes());
        Ok(8)
    }
    fn fill_keymaterial_out(
        &mut self,
        _out: &mut dyn bouncycastle_core::key_material::KeyMaterialTrait,
    ) -> Result<usize, RNGError> {
        unimplemented!()
    }
    fn security_strength(&self) -> SecurityStrength {
        self.strength
    }
}

/// Step 4.7: an RNG that keeps producing the same candidate cannot make progress, and the
/// candidate limit turns that into an error instead of a hang, after exactly `5 * nlen`
/// candidates for `p`. Every candidate from a stream of `0x42` bytes (top two bits and low bit
/// forced) is the same multiple of 3, refused before any Miller-Rabin base is drawn, so each
/// costs 16 draws and nothing else.
#[test]
fn keygen_gives_up_on_p_after_5_nlen_candidates() {
    let mut stuck = LimbStreamRng {
        prefix: vec![],
        repeat: vec![0x4242424242424242],
        strength: SecurityStrength::_256bit,
        draws: 0,
    };
    assert!(matches!(RSA2048::keygen(&mut stuck), Err(SignatureError::GenericError(_))));
    assert_eq!(stuck.draws, 16 * 5 * 2048);
}

/// Steps 5.5 and 5.8: `q` is given up on after exactly `10 * nlen` candidates. The stream is
/// the prime `P` as the first candidate, which is taken as `p` unchanged (its top two bits and
/// low bit are already set), then a base of 3 for each of its Miller-Rabin rounds, then `P`
/// again for ever: every candidate for `q` equals `p` and is refused as too close, with no draw
/// beyond its own 16. The RNG's strength is exactly the size's, which A.1.3's preamble accepts.
#[test]
fn keygen_gives_up_on_q_after_10_nlen_candidates() {
    let mr_rounds = RSA2048::MR_ROUNDS.get();
    let mut base_3 = [0u64; 16];
    base_3[0] = 3;
    let mut prefix = P.to_vec();
    for _ in 0..mr_rounds {
        prefix.extend_from_slice(&base_3);
    }
    let mut rng =
        LimbStreamRng { prefix, repeat: P.to_vec(), strength: RSA2048::STRENGTH, draws: 0 };
    assert!(matches!(RSA2048::keygen(&mut rng), Err(SignatureError::GenericError(_))));
    assert_eq!(rng.draws, 16 * (1 + mr_rounds + 10 * 2048));
}

/// A reproducible stream (xorshift64) at 256 bits of claimed strength, which turns to zeros
/// after `zeros_after` calls, and counts its calls.
struct XorShiftRng {
    state: u64,
    calls: usize,
    zeros_after: usize,
}
impl XorShiftRng {
    fn new() -> Self {
        Self { state: 0x9E37_79B9_7F4A_7C15, calls: 0, zeros_after: usize::MAX }
    }
}
impl RNG for XorShiftRng {
    fn next_int(&mut self) -> Result<u32, RNGError> {
        unimplemented!()
    }
    fn next_bytes_out(&mut self, out: &mut [u8]) -> Result<usize, RNGError> {
        self.calls += 1;
        for byte in out.iter_mut() {
            self.state ^= self.state << 13;
            self.state ^= self.state >> 7;
            self.state ^= self.state << 17;
            *byte = if self.calls > self.zeros_after { 0 } else { (self.state >> 32) as u8 };
        }
        Ok(out.len())
    }
    fn fill_keymaterial_out(
        &mut self,
        _out: &mut dyn bouncycastle_core::key_material::KeyMaterialTrait,
    ) -> Result<usize, RNGError> {
        unimplemented!()
    }
    fn security_strength(&self) -> SecurityStrength {
        SecurityStrength::_256bit
    }
}

/// `ValidatedRSAPublicKey::generate` is the private key's `generate`, with nothing more drawn:
/// the same pair, the public key in the validated type.
#[test]
fn a_validated_signature_public_key_is_generated_as_generate_does() {
    use bouncycastle_modexp::rsa::rsa_2048::RSA2048_PSS_SHA256;
    use bouncycastle_modexp::rsa::{RSAPrivateKey, ValidatedRSAPublicKey};
    let (mut one, mut other) = (XorShiftRng::new(), XorShiftRng::new());
    let (pk, sk) = ValidatedRSAPublicKey::<RSA2048_PSS_SHA256>::generate(&mut one).unwrap();
    let (expected_pk, expected_sk) =
        RSAPrivateKey::<RSA2048_PSS_SHA256>::generate(&mut other).unwrap();
    assert!(pk.as_public_key() == &expected_pk && sk == expected_sk);
    assert_eq!((one.calls, one.state), (other.calls, other.state));
    pk.as_public_key().validate(&mut one).unwrap();
}

/// `generate_validated` is `generate` and then `validate` over the same RNG: the same pair, the
/// RNG moved on by what a validation draws, and a validation that fails is the call's error.
#[test]
fn generate_validated_generates_and_then_validates() {
    let (mut one_call, mut two_calls) = (XorShiftRng::new(), XorShiftRng::new());
    let (pk, sk) = RSA2048KEMPrivateKey::generate_validated(&mut one_call).unwrap();
    let (expected_pk, expected_sk) = RSA2048KEMPrivateKey::generate(&mut two_calls).unwrap();
    assert!(pk.as_public_key() == &expected_pk && sk == expected_sk);
    let generation_calls = two_calls.calls;
    expected_sk.validate(&mut two_calls).unwrap();
    assert!(two_calls.calls > generation_calls);
    assert_eq!((one_call.calls, one_call.state), (two_calls.calls, two_calls.state));

    // The same generation, and then no Miller-Rabin base for the validation.
    let mut no_bases = XorShiftRng { zeros_after: generation_calls, ..XorShiftRng::new() };
    assert_eq!(
        RSA2048KEMPrivateKey::generate_validated(&mut no_bases).err(),
        Some(KEMError::GenericError("RNG produced no usable Miller-Rabin base in 128 draws"))
    );

    let mut weak = ConstantRng { fill: 0x42, strength: SecurityStrength::None };
    assert_eq!(
        RSA2048KEMPrivateKey::generate_validated(&mut weak).err(),
        Some(KEMError::RNGError(RNGError::SecurityStrengthInsufficientForAlgorithm))
    );
}
