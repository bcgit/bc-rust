//! `ECDSAPrivateKey::create_signer_with_hash`: the signer a key hands out under another hash
//! is the one its `with_hash` copy hands out.

use bouncycastle_core::errors::{KeyMaterialError, SignatureError};
use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::signature_key::{OneShotVerifyingKey, SigningKey};
use bouncycastle_core::traits::{AlgorithmInfo, PrivateKey, RNG, SignatureSigner};
use bouncycastle_digest::sha2::{SHA224, SHA256, SHA384, SHA512};
use bouncycastle_ec::curve::Curve;
use bouncycastle_ec::ecdsa::{ECDSACurve, ECDSAHash, ECDSAPrivateKey};
use bouncycastle_ec::{P256, P521};

const MSG: &[u8] = b"signed under a hash the key's type does not name";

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

/// A `C` key typed under `H` signs under `H2` as its `with_hash::<H2>()` copy does, given the
/// same randomness, and the signature verifies under `H2` alone. Each draws `k_draw` bytes when
/// its signer is made and none after: the curve's draw for `k` (FIPS 186-5 Appendix A.3.1's
/// extra-bits draw, its `ExtraBitsDraw`), written out by the caller.
fn signs_as_the_copy_does<C, H, H2, const SK_LEN: usize, const SIG_LEN: usize>(k_draw: usize)
where
    C: ECDSACurve + Curve<ScalarBytes = [u8; SK_LEN], Signature = [u8; SIG_LEN]>,
    H: ECDSAHash + bouncycastle_core::traits::CollisionResistantHash,
    H2: ECDSAHash + bouncycastle_core::traits::CollisionResistantHash,
{
    let mut d = [0u8; SK_LEN];
    d[SK_LEN - 1] = 7;
    let sk = ECDSAPrivateKey::<C, H>::from_bytes(&d).unwrap();
    let copy = sk.with_hash::<H2>();

    let (mut rng, mut copy_rng) = (FixedSeedRNG::new(seed()), FixedSeedRNG::new(seed()));
    let mut signer = sk.create_signer_with_hash::<H2>(&mut rng).unwrap();
    let mut expected = copy.create_signer((), &mut copy_rng).unwrap();
    has_drawn(&mut rng, k_draw);
    has_drawn(&mut copy_rng, k_draw);
    assert_eq!(signer.alg_name(), expected.alg_name());
    signer.do_update(&MSG[..5]);
    signer.do_update(&MSG[5..]);
    expected.do_update(MSG);
    let sig: [u8; SIG_LEN] = signer.do_final().unwrap();
    assert_eq!(sig, expected.do_final().unwrap());

    copy.pub_key().unwrap().verify(MSG, (), &sig).unwrap();
    assert!(copy.pub_key().unwrap().verify(&MSG[1..], (), &sig).is_err());
}

#[test]
fn the_signer_under_another_hash_is_the_copys() {
    signs_as_the_copy_does::<P256, SHA256, SHA224, 32, 64>(44);
    signs_as_the_copy_does::<P256, SHA256, SHA384, 32, 64>(44);
    signs_as_the_copy_does::<P256, SHA256, SHA512, 32, 64>(44);
    signs_as_the_copy_does::<P521, SHA256, SHA512, 66, 132>(74);
    // Under the key's own hash it is `create_signer`'s.
    signs_as_the_copy_does::<P256, SHA256, SHA256, 32, 64>(44);
}

#[test]
fn a_signature_under_another_hash_does_not_verify_under_the_keys_own() {
    let sk = ECDSAPrivateKey::<P256, SHA256>::from_bytes(&[9u8; 32]).unwrap();
    let mut signer = sk.create_signer_with_hash::<SHA384>(&mut FixedSeedRNG::new(seed())).unwrap();
    signer.do_update(MSG);
    let sig: [u8; 64] = signer.do_final().unwrap();
    assert!(sk.pub_key().unwrap().verify(MSG, (), &sig).is_err());
    sk.pub_key().unwrap().with_hash::<SHA384>().verify(MSG, (), &sig).unwrap();
}

#[test]
fn a_key_that_was_never_filled_is_refused_before_anything_is_drawn() {
    let zero = ECDSAPrivateKey::<P256, SHA256>::zeroized();
    let mut rng = FixedSeedRNG::new([1u8, 2, 3, 4]);
    assert!(matches!(
        zero.create_signer_with_hash::<SHA384>(&mut rng).map(|_| ()),
        Err(SignatureError::KeyMaterialError(KeyMaterialError::ActingOnZeroizedKey))
    ));
    let mut next = [0u8; 2];
    rng.next_bytes_out(&mut next).unwrap();
    assert_eq!(next, [1, 2]);
}
