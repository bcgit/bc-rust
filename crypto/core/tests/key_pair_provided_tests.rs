//! The provided `KeyPairGenerator::generate` and `KeyPairFromSeed::from_seed`, over a mock:
//! every key type in the library overrides one or both.

use bouncycastle_core::errors::KeyMaterialError;
use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::traits::{KeyPairFromSeed, KeyPairGenerator, RNG};

/// A private key of four bytes whose public key is their sum; one that starts with zero cannot
/// be made, and all ones is what a refused seed would leave if `from_seed_out` were not asked.
#[derive(Debug, PartialEq)]
struct MockKey(Option<[u8; 4]>);

impl KeyPairGenerator for MockKey {
    type PublicKey = u32;
    type Error = KeyMaterialError;

    fn zeroized() -> Self {
        MockKey(None)
    }

    fn generate_out(rng: &mut dyn RNG, sk: &mut Self) -> Result<(), KeyMaterialError> {
        sk.0 = None;
        let mut bytes = [0u8; 4];
        rng.next_bytes_out(&mut bytes).map_err(|_| KeyMaterialError::GenericError("rng"))?;
        if bytes[0] == 0 {
            return Err(KeyMaterialError::GenericError("refused"));
        }
        sk.0 = Some(bytes);
        Ok(())
    }

    fn pub_key(&self) -> Result<u32, KeyMaterialError> {
        let bytes = self.0.ok_or(KeyMaterialError::ActingOnZeroizedKey)?;
        Ok(bytes.iter().map(|b| u32::from(*b)).sum())
    }
}

impl KeyPairFromSeed<4> for MockKey {
    fn from_seed_out(seed: &KeyMaterial<4>, sk: &mut Self) -> Result<(), KeyMaterialError> {
        sk.0 = None;
        let bytes: [u8; 4] =
            seed.ref_to_bytes().try_into().map_err(|_| KeyMaterialError::InvalidLength)?;
        if bytes[0] == 0 {
            return Err(KeyMaterialError::GenericError("refused"));
        }
        sk.0 = Some(bytes);
        Ok(())
    }
}

#[test]
fn generate_is_generate_out_then_pub_key() {
    let (pk, sk) = MockKey::generate(&mut FixedSeedRNG::new([1, 2, 3, 4])).unwrap();
    assert_eq!(sk, MockKey(Some([1, 2, 3, 4])));
    assert_eq!(pk, 10);
    assert_eq!(
        MockKey::generate(&mut FixedSeedRNG::new([0, 2, 3, 4])),
        Err(KeyMaterialError::GenericError("refused"))
    );
}

#[test]
fn from_seed_is_from_seed_out_then_pub_key() {
    let seed = |bytes: &[u8]| KeyMaterial::<4>::from_bytes_as_type(bytes, KeyType::Seed).unwrap();
    let (pk, sk) = MockKey::from_seed(&seed(&[5, 6, 7, 8])).unwrap();
    assert_eq!(sk, MockKey(Some([5, 6, 7, 8])));
    assert_eq!(pk, 26);
    assert_eq!(
        MockKey::from_seed(&seed(&[0, 6, 7, 8])),
        Err(KeyMaterialError::GenericError("refused"))
    );
    // A short seed is `from_seed_out`'s to refuse.
    assert_eq!(MockKey::from_seed(&seed(&[5, 6])), Err(KeyMaterialError::InvalidLength));
}
