//! `HMACKey`: the key object holding RFC 2104 Section 4's two pad states, and the workers it hands
//! out producing exactly what RFC 2104's formula gives from the same material.

use bouncycastle_core::errors::{HashError, KeyMaterialError, MACError, RNGError};
use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterial256, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::symmetric_key::{FromAnyKeyMaterial, MACGenerationKey, MACVerificationKey};
use bouncycastle_core::traits::{
    Algorithm, FinishToken, Hash, HashAlgParams, HashOneShot, MACGenerator, MACVerifier, RNG,
};
use bouncycastle_digest::hmac::hazmat::{finish_out, inner_state};
use bouncycastle_digest::hmac::{HMACKey, HMACParams};
use bouncycastle_digest::sha2::{SHA224, SHA256, SHA512};
use bouncycastle_digest::sha3::SHA3_256;
use bouncycastle_rng::{HashDRBG_SHA256, HashDRBG_SHA512};

fn mac_key<const N: usize>(fill: u8) -> KeyMaterial<N> {
    KeyMaterial::<N>::from_bytes_as_type(&[fill; N], KeyType::MACKey).expect("a MAC key")
}

const MSG: &[u8] = b"The quick brown fox jumps over the lazy dog";

#[test]
fn the_key_follows_rfc_2104_for_every_key_shape() {
    // Shorter than the block, exactly the block, and longer than the block (pre-hashed, RFC 2104
    // Section 3), for a 64-byte-block hash and a 136-byte-block one, against RFC 2104 Section 2
    // written out over the bare hash.
    fn reference<H: HMACParams>(key_bytes: &[u8], msg: &[u8]) -> Vec<u8> {
        let block_len = H::default().block_bitlen() / 8;
        let mut k = vec![0u8; block_len];
        if key_bytes.len() > block_len {
            let hashed = H::hash(key_bytes);
            k[..hashed.len()].copy_from_slice(&hashed);
        } else {
            k[..key_bytes.len()].copy_from_slice(key_bytes);
        }
        let mut inner = H::default();
        inner.do_update(&k.iter().map(|b| b ^ 0x36).collect::<Vec<u8>>());
        inner.do_update(msg);
        let mut outer = H::default();
        outer.do_update(&k.iter().map(|b| b ^ 0x5c).collect::<Vec<u8>>());
        outer.do_update(&inner.do_final());
        outer.do_final()
    }
    fn check<const N: usize, H: HMACParams<MACKey = KeyMaterial<N>>>(key_bytes: &[u8]) {
        let km = KeyMaterial::<200>::from_bytes_as_type(key_bytes, KeyType::MACKey).unwrap();
        let expected = reference::<H>(key_bytes, MSG);
        let key = HMACKey::<H>::from_key_material_allow_weak(&km).unwrap();
        assert_eq!(key.mac(MSG)[..], expected[..]);
        let mut generator = key.create_generator();
        generator.do_update(&MSG[..10]);
        generator.do_update(&MSG[10..]);
        assert_eq!(generator.do_final()[..], expected[..]);
    }
    for len in [1usize, 20, 64, 65, 136, 137, 200] {
        let bytes: Vec<u8> = (0..len).map(|i| i as u8).collect();
        check::<32, SHA256>(&bytes);
        check::<64, SHA512>(&bytes);
        check::<32, SHA3_256>(&bytes);
    }
}

#[test]
fn several_workers_from_one_key_are_independent_and_the_key_is_unchanged() {
    let key = HMACKey::<SHA256>::from_key_material(&mac_key::<32>(0x0b)).unwrap();
    let before = key.mac(MSG);

    let mut a = key.create_generator();
    let mut b = key.create_generator();
    a.do_update(b"message one");
    b.do_update(b"message two");
    let mut tag_b = [0u8; 32];
    let nb = b.do_final_out(&mut tag_b); // finished in the other order
    let mut tag_a = [0u8; 32];
    let na = a.do_final_out(&mut tag_a);
    assert_eq!((na, nb), (32, 32));
    assert_ne!(tag_a, tag_b);
    assert_eq!(tag_a, key.mac(b"message one"));

    let mut v = key.create_verifier();
    v.do_update(b"message one");
    assert_eq!(v.do_verify_final(&tag_a), Ok(()));
    assert_eq!(key.verify(b"message two", &tag_b), Ok(()));
    assert_eq!(key.verify(b"message two", &tag_a), Err(MACError::VerificationFailed));
    assert_eq!(key.mac(MSG), before);
}

#[test]
fn one_shots_match_the_streaming_path() {
    let key = HMACKey::<SHA512>::from_key_material(&mac_key::<64>(0x42)).unwrap();
    let full = key.mac(MSG);

    let mut out = [0xEEu8; 64];
    let n = key.mac_out(MSG, &mut out);
    assert_eq!(n, 64);
    assert_eq!(out, full);

    let mut generator = key.create_generator();
    generator.do_update(MSG);
    assert_eq!(generator.do_final(), full);
}

#[test]
fn construction_applies_the_key_type_and_strength_policy() {
    // Wrong key type.
    let seed = KeyMaterial256::from_bytes_as_type(&[7; 32], KeyType::Seed).unwrap();
    assert!(matches!(
        HMACKey::<SHA256>::from_key_material(&seed),
        Err(MACError::KeyMaterialError(KeyMaterialError::InvalidKeyType(_)))
    ));
    assert!(matches!(
        HMACKey::<SHA256>::from_key_material_allow_weak(&seed),
        Err(MACError::KeyMaterialError(KeyMaterialError::InvalidKeyType(_)))
    ));

    // Too weak for the construction: refused by the checked form, admitted by the weak form.
    let mut weak = mac_key::<32>(0x0b);
    weak.set_security_strength(SecurityStrength::_112bit).unwrap();
    assert!(matches!(
        HMACKey::<SHA256>::from_key_material(&weak),
        Err(MACError::KeyMaterialError(KeyMaterialError::SecurityStrength(_)))
    ));
    assert!(HMACKey::<SHA256>::from_key_material_allow_weak(&weak).is_ok());

    // An empty (zeroized) key, HKDF's absent salt, is admitted by the weak form and is the
    // all-zero key of RFC 2104 step (1): the zero-length-key vector from `hmac_hmac_tests.rs`.
    let no_salt = KeyMaterial256::new();
    let salt_key = HMACKey::<SHA256>::from_key_material_allow_weak(&no_salt).unwrap();
    assert_eq!(
        &salt_key.mac(b"Hi There"),
        b"\xe4\x84\x11\x26\x27\x15\xc8\x37\x0c\xd5\xe7\xbf\x8e\x82\xbe\xf5\x3b\xd5\x37\x12\xd0\x07\xf3\x42\x93\x51\x84\x3b\x77\xc7\xbb\x9b"
    );
}

#[test]
fn generate_draws_a_key_of_the_hash_output_length_at_the_rng_strength() {
    let mut rng = FixedSeedRNG::new([0x5Au8; 32]);
    let key =
        HMACKey::<SHA256>::generate(&mut rng).expect("a 256-bit RNG suffices for HMAC-SHA256");
    let tag = key.mac(MSG);
    assert_eq!(key.verify(MSG, &tag), Ok(()));
    // A draw from another RNG stream is a different key.
    let other = HMACKey::<SHA256>::generate(&mut FixedSeedRNG::new([0xA5u8; 32])).unwrap();
    assert_eq!(other.verify(MSG, &tag), Err(MACError::VerificationFailed));

    // The drawn material is the hash's output length, tagged MACKey: the same bytes through
    // `from_key_material` give the same key.
    let mut rng2 = FixedSeedRNG::new([0x5Au8; 32]);
    let mut km = KeyMaterial::<32>::from_rng(&mut rng2).unwrap();
    km.set_key_type(KeyType::MACKey).unwrap();
    assert_eq!(HMACKey::<SHA256>::from_key_material(&km).unwrap().mac(MSG), tag);

    // The drawn material's strength is the RNG's, capped at what the hash's output length can
    // carry, by the rule `KeyMaterial::from_rng` applies: a key object has no strength accessor,
    // so the rule is pinned on the material. 32 bytes from a 256-bit RNG keep 256 bits; 28
    // bytes, HMAC-SHA224's draw, carry 224 bits, which the strength scale rounds down to 192.
    let mut rng3 = FixedSeedRNG::new([0x5Au8; 32]);
    assert_eq!(rng3.security_strength(), SecurityStrength::_256bit);
    assert_eq!(
        KeyMaterial::<32>::from_rng(&mut rng3).unwrap().security_strength(),
        SecurityStrength::_256bit
    );
    let mut rng4 = FixedSeedRNG::new([0x5Au8; 28]);
    assert_eq!(
        KeyMaterial::<28>::from_rng(&mut rng4).unwrap().security_strength(),
        SecurityStrength::_192bit
    );

    // An RNG below the HMAC's strength is refused, through the material's strength tag.
    let mut weak_rng = FixedSeedRNG::new([0x5Au8; 32]);
    weak_rng.set_security_strength(SecurityStrength::_128bit);
    assert!(HMACKey::<SHA256>::generate(&mut weak_rng).is_ok());
    assert!(matches!(
        HMACKey::<SHA512>::generate(&mut weak_rng),
        Err(MACError::KeyMaterialError(KeyMaterialError::SecurityStrength(_)))
    ));

    // A hash output shorter than the RNG's strength: the 28-byte SHA-224 key is tagged at what
    // 28 bytes carry rather than refused for claiming the RNG's 256 bits.
    let key = HMACKey::<SHA224>::generate(&mut FixedSeedRNG::new([0x5Au8; 32]))
        .expect("a 256-bit RNG suffices for HMAC-SHA224");
    let tag: [u8; 28] = key.mac(MSG);
    assert_eq!(key.verify(MSG, &tag), Ok(()));
}

#[test]
fn a_cloned_key_is_the_same_key() {
    let key = HMACKey::<SHA3_256>::from_key_material(&mac_key::<32>(0x33)).unwrap();
    assert_eq!(key.clone().mac(MSG), key.mac(MSG));
}

/// The hazmat halves compose to the worker's tag: `inner_state` fed the message and finished
/// through `finish_out` is the key's one-shot, written in full with the count returned and the
/// rest of the buffer zeroized, and a short buffer takes the prefix as `Hash::do_final_out` does.
#[test]
fn the_hazmat_halves_compose_to_the_tag() {
    let key = HMACKey::<SHA256>::from_key_material(&mac_key::<32>(0x0b)).unwrap();
    let mut inner = inner_state(&key);
    inner.do_update(MSG);
    let mut out = [0xEEu8; 40];
    assert_eq!(finish_out(&key, &mut inner, &mut out), 32);
    assert_eq!(out[..32], key.mac(MSG));
    assert_eq!(out[32..], [0u8; 8]);

    // A fresh inner state is the key's, not a default hash: finished at once it is the empty
    // message's tag.
    assert_eq!(finish_out(&key, &mut inner_state(&key), &mut out), 32);
    assert_eq!(out[..32], key.mac(b""));

    let mut short = [0xEEu8; 16];
    assert_eq!(finish_out(&key, &mut inner_state(&key), &mut short), 16);
    assert_eq!(short, key.mac(b"")[..16]);
}

/// SHA-256 under other claims: `HASH` is the strength the hash reports and `HMAC` the strength
/// its HMAC does, each as [`SecurityStrength`]'s discriminant. No hash in the library states two
/// different strengths, so the constant a check reads shows only on a hash like this one.
#[derive(Clone, Default)]
struct Claims<const HASH: u8, const HMAC: u8>(SHA256);

const fn strength(discriminant: u8) -> SecurityStrength {
    match discriminant {
        2 => SecurityStrength::_128bit,
        4 => SecurityStrength::_256bit,
        _ => panic!("the tests claim 128 or 256 bits"),
    }
}

impl<const HASH: u8, const HMAC: u8> Algorithm for Claims<HASH, HMAC> {
    const ALG_NAME: &'static str = "Claims";
    const MAX_SECURITY_STRENGTH: SecurityStrength = strength(HASH);
}

impl<const HASH: u8, const HMAC: u8> HashAlgParams for Claims<HASH, HMAC> {
    const OUTPUT_LEN: usize = SHA256::OUTPUT_LEN;
    const BLOCK_LEN: usize = SHA256::BLOCK_LEN;
}

impl<const HASH: u8, const HMAC: u8> Hash for Claims<HASH, HMAC> {
    fn block_bitlen(&self) -> usize {
        self.0.block_bitlen()
    }

    fn output_len(&self) -> usize {
        self.0.output_len()
    }

    fn do_update(&mut self, data: &[u8]) {
        self.0.do_update(data)
    }

    fn finish_into(&mut self, token: &FinishToken, output: &mut [u8]) -> usize {
        self.0.finish_into(token, output)
    }

    fn finish_partial_bits_into(
        &mut self,
        token: &FinishToken,
        partial_byte: u8,
        num_bits: usize,
        output: &mut [u8],
    ) -> Result<usize, HashError> {
        self.0.finish_partial_bits_into(token, partial_byte, num_bits, output)
    }
}

impl<const HASH: u8, const HMAC: u8> HashOneShot for Claims<HASH, HMAC> {}

impl<const HASH: u8, const HMAC: u8> HMACParams for Claims<HASH, HMAC> {
    type MACKey = KeyMaterial<32>;
    const HMAC_ALG_NAME: &'static str = "HMAC-Claims";
    const HMAC_MAX_SECURITY_STRENGTH: SecurityStrength = strength(HMAC);
    const HMAC_OID: &'static [u32] = &[];
    const HMAC_OID_DER: &'static [u8] = &[];
}

/// The strength a key and an RNG are held to is `HMACParams::HMAC_MAX_SECURITY_STRENGTH`, at
/// the boundary on both sides, whatever strength the hash reports for itself.
#[test]
fn the_key_and_the_rng_are_held_to_the_hmac_strength() {
    fn key_at(strength: SecurityStrength) -> KeyMaterial<32> {
        let mut key = mac_key::<32>(0x0b);
        key.set_security_strength(strength).unwrap();
        key
    }
    // A DRBG at the strength asked for: the refusal reads only the strength the RNG reports.
    fn refuses_rng<H: HMACParams>(strength: SecurityStrength) -> bool {
        let drawn = match strength {
            SecurityStrength::_128bit => {
                let mut rng = HashDRBG_SHA256::new_from_os();
                assert_eq!(rng.security_strength(), strength);
                HMACKey::<H>::keygen_from_rng(&mut rng)
            }
            SecurityStrength::_256bit => {
                let mut rng = HashDRBG_SHA512::new_from_os();
                assert_eq!(rng.security_strength(), strength);
                HMACKey::<H>::keygen_from_rng(&mut rng)
            }
            _ => panic!("the tests draw at 128 or 256 bits"),
        };
        match drawn {
            Ok(_) => false,
            Err(RNGError::SecurityStrengthInsufficientForAlgorithm) => true,
            Err(e) => panic!("unexpected error {e:?}"),
        }
    }
    fn refuses_key<H: HMACParams>(strength: SecurityStrength) -> bool {
        match HMACKey::<H>::from_key_material(&key_at(strength)) {
            Ok(_) => false,
            Err(MACError::KeyMaterialError(KeyMaterialError::SecurityStrength(_))) => true,
            Err(e) => panic!("unexpected error {e:?}"),
        }
    }

    // An HMAC claiming more than its hash: 192 bits is above the hash's 128 and below the
    // HMAC's 256.
    type HmacAbove = Claims<2, 4>;
    assert!(refuses_key::<HmacAbove>(SecurityStrength::_128bit));
    assert!(refuses_key::<HmacAbove>(SecurityStrength::_192bit));
    assert!(!refuses_key::<HmacAbove>(SecurityStrength::_256bit));
    assert!(refuses_rng::<HmacAbove>(SecurityStrength::_128bit));
    assert!(!refuses_rng::<HmacAbove>(SecurityStrength::_256bit));

    // An HMAC claiming less than its hash: 128 bits meets the HMAC's claim, 112 does not.
    type HmacBelow = Claims<4, 2>;
    assert!(refuses_key::<HmacBelow>(SecurityStrength::_112bit));
    assert!(!refuses_key::<HmacBelow>(SecurityStrength::_128bit));
    assert!(!refuses_key::<HmacBelow>(SecurityStrength::_192bit));
    assert!(!refuses_rng::<HmacBelow>(SecurityStrength::_128bit));
    assert!(!refuses_rng::<HmacBelow>(SecurityStrength::_256bit));

    // The weak form skips the check under either claim, and the key is SHA-256's.
    let weak = key_at(SecurityStrength::_112bit);
    let key = HMACKey::<HmacAbove>::from_key_material_allow_weak(&weak).unwrap();
    assert_eq!(
        key.mac(MSG),
        HMACKey::<SHA256>::from_key_material_allow_weak(&weak).unwrap().mac(MSG)
    );
}

/// Every hash the library keys an HMAC with states one strength for the hash and for its HMAC,
/// so the choice of constant accepts and refuses the same keys for all of them.
#[test]
fn the_library_hashes_claim_one_strength() {
    use bouncycastle_digest::ripemd::RIPEMD160;
    use bouncycastle_digest::sha2::{SHA384, SHA512_224, SHA512_256};
    use bouncycastle_digest::sha3::{SHA3_224, SHA3_384, SHA3_512};
    use bouncycastle_digest::sm3::SM3;
    fn check<H: HMACParams>() {
        assert_eq!(H::MAX_SECURITY_STRENGTH, H::HMAC_MAX_SECURITY_STRENGTH, "{}", H::HMAC_ALG_NAME);
    }
    check::<SHA224>();
    check::<SHA256>();
    check::<SHA384>();
    check::<SHA512>();
    check::<SHA512_224>();
    check::<SHA512_256>();
    check::<SHA3_224>();
    check::<SHA3_256>();
    check::<SHA3_384>();
    check::<SHA3_512>();
    check::<SM3>();
    check::<RIPEMD160>();
}

/// `keygen_from_rng` takes whatever key type the RNG gives its draw (`FixedSeedRNG` labels it
/// `Seed`) and returns a `MACKey` of the hash's output length: the RNG's bytes, keying HMAC as
/// `generate` does from the same stream. The seed is longer than one draw, so two draws differ.
#[test]
fn keygen_from_rng_types_any_rng_output_as_a_mac_key() {
    let seed: [u8; 64] = core::array::from_fn(|i| i as u8);
    let mut rng = FixedSeedRNG::new(seed);
    let first = HMACKey::<SHA256>::keygen_from_rng(&mut rng).expect("a 256-bit RNG suffices");
    assert_eq!(first.key_type(), KeyType::MACKey);
    assert_eq!(first.ref_to_bytes(), &seed[..32]);
    let second = HMACKey::<SHA256>::keygen_from_rng(&mut rng).unwrap();
    assert_eq!(second.ref_to_bytes(), &seed[32..]);

    let generated = HMACKey::<SHA256>::generate(&mut FixedSeedRNG::new(seed)).unwrap();
    let from_drawn = HMACKey::<SHA256>::from_key_material(&first).unwrap();
    assert_eq!(from_drawn.mac(MSG), generated.mac(MSG));
}

/// HMAC takes a hash's output length from `HashAlgParams::OUTPUT_LEN`, not from an instance (so
/// that hashing a long key and `generate` reach HMAC's own gate before they make a hash), so the
/// two must agree for every hash that can be an HMAC hash. The shared hash suite asserts it for
/// each named hash; this holds the whole list in one place, with the `hazmat` wrapper, which runs
/// no hash suite, and the two-step relation HMAC relies on: a long key hashes to `OUTPUT_LEN`
/// bytes.
#[test]
fn every_hmac_hash_reports_its_output_len_constant() {
    use bouncycastle_core::hazmat::WithoutCollisionResistance;
    use bouncycastle_digest::ripemd::RIPEMD160;
    use bouncycastle_digest::sha1::SHA1;
    use bouncycastle_digest::sha2::{SHA384, SHA512_224, SHA512_256};
    use bouncycastle_digest::sha3::{SHA3_224, SHA3_384, SHA3_512};
    use bouncycastle_digest::sm3::SM3;

    fn check<H: HMACParams>() {
        assert_eq!(H::default().output_len(), H::OUTPUT_LEN, "{}", H::HMAC_ALG_NAME);
        assert_eq!(H::default().do_final().len(), H::OUTPUT_LEN, "{}", H::HMAC_ALG_NAME);
    }
    check::<SHA1>();
    check::<SHA224>();
    check::<SHA256>();
    check::<SHA384>();
    check::<SHA512>();
    check::<SHA512_224>();
    check::<SHA512_256>();
    check::<SHA3_224>();
    check::<SHA3_256>();
    check::<SHA3_384>();
    check::<SHA3_512>();
    check::<SM3>();
    check::<RIPEMD160>();
    check::<WithoutCollisionResistance<RIPEMD160>>();
    check::<WithoutCollisionResistance<SHA256>>();
}
