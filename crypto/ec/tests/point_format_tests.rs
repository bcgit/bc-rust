//! The form an EC public key prefers its point to be written in.

use bouncycastle_core::traits::{KeyPairGenerator, PublicKey};
use bouncycastle_digest::sha2::{SHA256, SHA384};
use bouncycastle_ec::curve::Curve;
use bouncycastle_ec::eccdh::{ECCDHPrivateKey, ECCDHPublicKey};
use bouncycastle_ec::ecdsa::{ECDSAPrivateKey, ECDSAPublicKey};
use bouncycastle_ec::{
    Bp256r1, Bp384r1, Bp512r1, CurveSM2, P256, P384, P521, PointFormat, Secp256K1,
};
use bouncycastle_rng::DefaultRNG;

#[test]
fn the_default_is_uncompressed() {
    assert_eq!(PointFormat::default(), PointFormat::Uncompressed);
}

/// A generated ECDSA key on `C` and what its preference does and does not change.
fn an_ecdsa_key<C, const PK_LEN: usize>()
where
    C: bouncycastle_ec::ecdsa::ECDSACurve + Curve<PkUncompressed = [u8; PK_LEN]>,
{
    let mut rng = DefaultRNG::default();
    let (pk, _) = ECDSAPrivateKey::<C, SHA256>::generate(&mut rng).unwrap();
    assert_eq!(pk.point_format(), PointFormat::Uncompressed);

    let compressed = pk.with_point_format(PointFormat::Compressed);
    assert_eq!(compressed.point_format(), PointFormat::Compressed);
    // The key it was made from is as it was.
    assert_eq!(pk.point_format(), PointFormat::Uncompressed);
    // No part of the key or of its own encoding, and kept by a copy and under another hash.
    assert_eq!(compressed, pk);
    assert_eq!(compressed.encode(), pk.encode());
    assert_eq!(compressed.with_hash::<SHA384>().point_format(), PointFormat::Compressed);
    let back = compressed.with_point_format(PointFormat::Uncompressed);
    assert_eq!(back.point_format(), PointFormat::Uncompressed);

    // The compressed point: the parity of Y, then X, and the same key when read.
    let full = pk.encode();
    let short = pk.encode_compressed();
    let short = short.as_ref();
    assert_eq!(short.len(), C::PK_COMPRESSED_LEN);
    assert_eq!(short[0], 0x02 | (full[PK_LEN - 1] & 1));
    assert_eq!(&short[1..], &full[1..C::PK_COMPRESSED_LEN]);
    let read = ECDSAPublicKey::<C, SHA256>::from_bytes(short).unwrap();
    assert_eq!(read, pk);
    // Read from either form, a key prefers the uncompressed one.
    assert_eq!(read.point_format(), PointFormat::Uncompressed);
}

/// As [`an_ecdsa_key`], for ECC CDH.
fn an_eccdh_key<C, const PK_LEN: usize>()
where
    C: Curve<PkUncompressed = [u8; PK_LEN]>,
{
    let mut rng = DefaultRNG::default();
    let (pk, _) = ECCDHPrivateKey::<C>::generate(&mut rng).unwrap();
    assert_eq!(pk.point_format(), PointFormat::Uncompressed);

    let compressed = pk.with_point_format(PointFormat::Compressed);
    assert_eq!(compressed.point_format(), PointFormat::Compressed);
    // The key it was made from is as it was.
    assert_eq!(pk.point_format(), PointFormat::Uncompressed);
    assert_eq!(compressed, pk);
    assert_eq!(compressed.encode(), pk.encode());
    let back = compressed.with_point_format(PointFormat::Uncompressed);
    assert_eq!(back.point_format(), PointFormat::Uncompressed);

    let full = pk.encode();
    let short = pk.encode_compressed();
    let short = short.as_ref();
    assert_eq!(short.len(), C::PK_COMPRESSED_LEN);
    assert_eq!(short[0], 0x02 | (full[PK_LEN - 1] & 1));
    assert_eq!(&short[1..], &full[1..C::PK_COMPRESSED_LEN]);
    let read = ECCDHPublicKey::<C>::from_bytes(short).unwrap();
    assert_eq!(read, pk);
    assert_eq!(read.point_format(), PointFormat::Uncompressed);

    // The point with the other Y is another key: the same X is not enough.
    let mut negated = [0u8; 133];
    let negated = &mut negated[..short.len()];
    negated.copy_from_slice(short);
    negated[0] ^= 1;
    let negated = ECCDHPublicKey::<C>::from_bytes(negated).unwrap();
    assert_ne!(negated, pk);
    assert_eq!(negated.encode()[1..C::PK_COMPRESSED_LEN], full[1..C::PK_COMPRESSED_LEN]);

    // Two keys are different whatever they prefer.
    let (other, _) = ECCDHPrivateKey::<C>::generate(&mut rng).unwrap();
    assert_ne!(other, pk);
}

#[test]
fn ecdsa_keys_carry_a_preference_that_is_no_part_of_them() {
    an_ecdsa_key::<P256, 65>();
    an_ecdsa_key::<P384, 97>();
    an_ecdsa_key::<P521, 133>();
    an_ecdsa_key::<Secp256K1, 65>();
    an_ecdsa_key::<Bp256r1, 65>();
    an_ecdsa_key::<Bp384r1, 97>();
    an_ecdsa_key::<Bp512r1, 129>();
}

#[test]
fn eccdh_keys_carry_a_preference_that_is_no_part_of_them() {
    an_eccdh_key::<P256, 65>();
    an_eccdh_key::<P384, 97>();
    an_eccdh_key::<P521, 133>();
    an_eccdh_key::<Secp256K1, 65>();
    an_eccdh_key::<Bp256r1, 65>();
    an_eccdh_key::<Bp384r1, 97>();
    an_eccdh_key::<Bp512r1, 129>();
    an_eccdh_key::<CurveSM2, 65>();
}
