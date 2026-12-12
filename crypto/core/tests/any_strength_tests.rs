//! `hazmat::AnyStrength<H>`: `H` in everything it computes and reports, with the pre-hash strength
//! rule waived, and a `CollisionResistantHash` only where `H` is. It is run over the library's
//! hashes in `bouncycastle-digest`'s `any_strength_tests.rs`.

use bouncycastle_core::errors::HashError;
use bouncycastle_core::hazmat::{AnyStrength, WithoutCollisionResistance};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{
    Algorithm, AlgorithmInfo, AlgorithmOID, CollisionResistantHash, FinishToken, Hash,
    HashAlgParams, HashOneShot,
};

/// A stand-in for a hash, with every reported value distinct so that a swapped delegation shows:
/// the digest is the XOR of the input bytes, then their count, and a partial byte's bits are
/// folded into the first.
#[derive(Clone, Default)]
struct Toy {
    xor: u8,
    count: u8,
}

impl Algorithm for Toy {
    const ALG_NAME: &'static str = "Toy";
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_112bit;
}

impl HashAlgParams for Toy {
    const OUTPUT_LEN: usize = 2;
    const BLOCK_LEN: usize = 7;
}

impl AlgorithmOID for Toy {
    const OID: &'static [u32] = &[1, 2, 3];
    const OID_DER: &'static [u8] = &[0x06, 0x02, 0x2a, 0x03];
}

impl Hash for Toy {
    fn block_bitlen(&self) -> usize {
        56
    }

    fn output_len(&self) -> usize {
        2
    }

    fn do_update(&mut self, data: &[u8]) {
        for b in data {
            self.xor ^= b;
            self.count = self.count.wrapping_add(1);
        }
    }

    fn finish_into(&mut self, _token: &FinishToken, output: &mut [u8]) -> usize {
        output.fill(0);
        output[..2].copy_from_slice(&[self.xor, self.count]);
        2
    }

    fn finish_partial_bits_into(
        &mut self,
        token: &FinishToken,
        partial_byte: u8,
        num_bits: usize,
        output: &mut [u8],
    ) -> Result<usize, HashError> {
        if num_bits > 7 {
            return Err(HashError::InvalidLength("num_bits must be in 0..=7"));
        }
        self.xor ^= partial_byte >> (8 - num_bits as u32).min(7);
        Ok(self.finish_into(token, output))
    }
}

impl HashOneShot for Toy {}

type Wrapped = AnyStrength<Toy>;

fn is_collision_resistant<H: CollisionResistantHash>() {}

#[test]
fn the_wrapper_waives_the_strength_rule_and_reports_the_hash_it_wraps() {
    assert!(!Toy::PRE_HASH_STRENGTH_RULE.is_waived());
    assert!(Wrapped::PRE_HASH_STRENGTH_RULE.is_waived());

    assert_eq!(Wrapped::ALG_NAME, "Toy");
    assert_eq!(Wrapped::MAX_SECURITY_STRENGTH, SecurityStrength::_112bit);
    assert_eq!(Wrapped::OUTPUT_LEN, 2);
    assert_eq!(Wrapped::BLOCK_LEN, 7);
    assert_eq!(Wrapped::OID, &[1, 2, 3]);
    assert_eq!(Wrapped::OID_DER, &[0x06, 0x02, 0x2a, 0x03]);

    let h = Wrapped::default();
    assert_eq!(h.alg_name(), "Toy");
    assert_eq!(h.max_security_strength(), SecurityStrength::_112bit);
    assert_eq!(h.block_bitlen(), 56);
    assert_eq!(h.output_len(), 2);
}

/// `Toy` has no marker, so `AnyStrength<Toy>` has none (the digest crate's test asserts that it
/// does not compile as one); it carries the marker of what it wraps.
#[test]
fn the_wrapper_passes_collision_resistance_through() {
    is_collision_resistant::<AnyStrength<WithoutCollisionResistance<Toy>>>();
    assert!(AnyStrength::<WithoutCollisionResistance<Toy>>::PRE_HASH_STRENGTH_RULE.is_waived());
}

#[test]
fn the_wrapper_computes_what_the_hash_does() {
    let msg = b"\x01\x02\x04\x10 and the rest";
    let mut expected = [0u8; 2];
    assert_eq!(Toy::hash_out(msg, &mut expected), 2);
    assert_ne!(expected, [0, 0]);
    let mut out = [0u8; 2];
    assert_eq!(Wrapped::hash_out(msg, &mut out), 2);
    assert_eq!(out, expected);

    // streamed, into a buffer
    let mut h = Wrapped::default();
    h.do_update(&msg[..3]);
    h.do_update(&msg[3..]);
    let mut out = [0xffu8; 4];
    assert_eq!(h.do_final_out(&mut out), 2);
    assert_eq!(out, [expected[0], expected[1], 0, 0]);

    // a partial byte, and its refusal of more than seven bits
    let mut bare = Toy::default();
    bare.do_update(b"abc");
    let mut expected = [0u8; 2];
    assert_eq!(bare.do_final_partial_bits_out(0b1010_0000, 3, &mut expected).unwrap(), 2);
    let mut whole_bytes = [0u8; 2];
    assert_eq!(Toy::hash_out(b"abc", &mut whole_bytes), 2);
    assert_ne!(expected, whole_bytes);
    let mut h = Wrapped::default();
    h.do_update(b"abc");
    let mut out = [0u8; 2];
    assert_eq!(h.do_final_partial_bits_out(0b1010_0000, 3, &mut out).unwrap(), 2);
    assert_eq!(out, expected);
    let mut out = [0u8; 2];
    assert!(matches!(
        Wrapped::default().do_final_partial_bits_out(0, 8, &mut out),
        Err(HashError::InvalidLength(_))
    ));
}
