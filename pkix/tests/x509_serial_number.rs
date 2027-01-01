//! A random certificate serial number (RFC 5280 Section 4.1.2.2), and a number as an INTEGER.

use bouncycastle_core::errors::RNGError;
use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::key_material::KeyMaterialTrait;
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::RNG;
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::Int;
use bouncycastle_pkix::x509::SerialNumber;

struct Failing;

impl RNG for Failing {
    fn next_int(&mut self) -> Result<u32, RNGError> {
        Err(RNGError::Uninitialized)
    }
    fn next_bytes_out(&mut self, _: &mut [u8]) -> Result<usize, RNGError> {
        Err(RNGError::Uninitialized)
    }
    fn fill_keymaterial_out(&mut self, _: &mut dyn KeyMaterialTrait) -> Result<usize, RNGError> {
        Err(RNGError::Uninitialized)
    }
    fn security_strength(&self) -> SecurityStrength {
        SecurityStrength::_256bit
    }
}

/// Whatever the RNG gives, the number is positive, of 20 octets and in the fewest there can be,
/// and every bit but the first two is the RNG's.
#[test]
fn a_random_number_is_positive_and_of_20_octets() {
    for first in 0..=255u8 {
        let mut drawn = [0u8; 20];
        drawn[0] = first;
        for (i, octet) in drawn.iter_mut().enumerate().skip(1) {
            *octet = first.wrapping_mul(7).wrapping_add(i as u8);
        }
        let number = SerialNumber::from_rng(&mut FixedSeedRNG::new(drawn)).unwrap();
        let number = number.as_int().unwrap();
        assert_eq!(number.as_bytes()[0], 0x40 | (first & 0x3F));
        assert_eq!(number.as_bytes()[1..], drawn[1..]);
        assert!(!number.is_negative());
    }
    assert_eq!(
        SerialNumber::from_rng(&mut Failing).unwrap_err(),
        PKIXError::RNG(RNGError::Uninitialized)
    );
}

#[test]
fn a_number_is_an_integer_in_the_fewest_octets() {
    for (number, octets) in [
        (0, &[0][..]),
        (0x7F, &[0x7F]),
        (0x80, &[0, 0x80]),
        (0x0100, &[1, 0]),
        (u64::MAX, &[0, 255, 255, 255, 255, 255, 255, 255, 255]),
    ] {
        assert_eq!(SerialNumber::from(number).as_int().unwrap().as_bytes(), octets);
    }
    let given = Int::new(&[0xFF]).unwrap();
    assert_eq!(SerialNumber::from(&given).as_int(), Ok(given));
}
