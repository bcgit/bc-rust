//! X25519MLKEM768 (RFC 10024 Section 4): the KEM suite, the layout of the
//! three values against the two algorithms used on their own, and what is refused.

use bouncycastle_core::agreement_key::AgreementKey;
use bouncycastle_core::errors::{KEMError, KeyDecodingError, KeyMaterialError, RNGError};
use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::kdf_params::RawSharedSecret;
use bouncycastle_core::kem_key::{DecapsulatingKey, EncapsulatingKey};
use bouncycastle_core::key_id::public_key_id;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{Algorithm, Hash, KeyPairGenerator, PublicKey, RNG};
use bouncycastle_core_test_framework::kem::TestFrameworkKEM;
use bouncycastle_digest::sha3::SHA3_256;
use bouncycastle_ec::x25519::{X25519PrivateKey, X25519PublicKey};
use bouncycastle_hybrid::x25519mlkem768::{
    CT_LEN, PK_LEN, RNG_STRENGTH, SS_LEN, X25519MLKEM768, X25519MLKEM768PrivateKey,
    X25519MLKEM768PublicKey,
};
use bouncycastle_pqc::mlkem::{MLKEM768_CT_LEN, MLKEM768_PK_LEN, MLKEM768PublicKey};
use bouncycastle_rng::DefaultRNG;

fn keygen() -> Result<(X25519MLKEM768PublicKey, X25519MLKEM768PrivateKey), KEMError> {
    X25519MLKEM768PrivateKey::generate(&mut DefaultRNG::default())
}

/// A seed whose consecutive draws differ, as long as the two algorithms draw.
fn rng(tweak: u8) -> FixedSeedRNG<[u8; 512]> {
    FixedSeedRNG::new(core::array::from_fn(|i| {
        (((i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 56) as u8) ^ tweak
    }))
}

/// "The size of the client share is 1216 bytes", "The size of the server share is 1120
/// bytes", "The shared secret is 64 bytes" (RFC 10024 Sections 4.1 to 4.3).
#[test]
fn the_sizes_are_the_rfcs() {
    assert_eq!((PK_LEN, CT_LEN, SS_LEN), (1216, 1120, 64));
    assert_eq!(X25519MLKEM768::ALG_NAME, "X25519MLKEM768");
    assert_eq!(X25519MLKEM768::MAX_SECURITY_STRENGTH, SecurityStrength::_128bit);
}

#[test]
fn the_kem_suite() {
    // Explicit about a bad X25519 share, implicit about a damaged ML-KEM ciphertext, which
    // is where the suite damages it. Not every bit of the X25519 share matters (RFC 7748
    // masks the top one), so the suite's flip of each bit is not run.
    TestFrameworkKEM::new(false, true)
        .test_kem::<RawSharedSecret, _, _, CT_LEN, SS_LEN>(keygen, RawSharedSecret, false);
}

/// The client's key against a server made from the two algorithms themselves: ML-KEM's
/// part first in the client share, in the server share and in the secret.
#[test]
fn the_values_are_the_two_algorithms_concatenated() {
    let (pk, sk) = X25519MLKEM768PrivateKey::generate(&mut rng(0)).unwrap();
    let client_share = pk.encode();
    let (ek, client_x25519) = client_share.split_at(MLKEM768_PK_LEN);

    let mut server_rng = rng(0x5C);
    let ek = MLKEM768PublicKey::from_bytes(ek).unwrap();
    let (ct, ss_mlkem) =
        EncapsulatingKey::<(), MLKEM768_CT_LEN, 32>::encaps(&ek, &mut server_rng, ()).unwrap();
    let (server_x25519, ephemeral) = X25519PrivateKey::generate(&mut server_rng).unwrap();
    let ss_x25519: KeyMaterial<32> = ephemeral
        .agree(&X25519PublicKey::from_bytes(client_x25519).unwrap(), RawSharedSecret)
        .unwrap();

    let mut server_share = [0u8; CT_LEN];
    server_share[..MLKEM768_CT_LEN].copy_from_slice(&ct);
    server_share[MLKEM768_CT_LEN..].copy_from_slice(&server_x25519.encode());
    let mut expected = [0u8; SS_LEN];
    expected[..32].copy_from_slice(ss_mlkem.ref_to_bytes());
    expected[32..].copy_from_slice(ss_x25519.ref_to_bytes());

    let ss = sk.decaps(&server_share, RawSharedSecret).unwrap();
    assert_eq!(ss.ref_to_bytes(), expected);
    assert_eq!(ss.key_type(), KeyType::SharedSecret);
    assert_eq!(ss.security_strength(), SecurityStrength::_128bit);

    // And the encapsulator is that server: the same draws give the same share and secret.
    let (share, secret) = pk.encaps(&mut rng(0x5C), RawSharedSecret).unwrap();
    assert_eq!(share, server_share);
    assert_eq!(secret.ref_to_bytes(), expected);
}

/// The RNG is held to ML-KEM-768's strength, not to the 128 bits the secret claims.
#[test]
fn an_rng_below_rng_strength_is_refused() {
    assert_eq!(RNG_STRENGTH, SecurityStrength::_192bit);
    let (pk, _) = keygen().unwrap();
    for (strength, accepted) in [
        (SecurityStrength::_128bit, false),
        (RNG_STRENGTH, true),
        (SecurityStrength::_256bit, true),
    ] {
        let mut rng = rng(0);
        rng.set_security_strength(strength);
        assert_eq!(X25519MLKEM768PrivateKey::generate(&mut rng).is_ok(), accepted, "{strength:?}");
        assert_eq!(pk.encaps(&mut rng, RawSharedSecret).is_ok(), accepted, "{strength:?}");
    }
}

#[test]
fn a_public_key_is_read_with_its_checks() {
    let (pk, _) = keygen().unwrap();
    let encoded = pk.encode();
    let mut out = [0xA5u8; PK_LEN];
    assert_eq!(pk.encode_out(&mut out), PK_LEN);
    assert_eq!(out, encoded);
    assert_eq!(X25519MLKEM768PublicKey::from_bytes(&encoded).unwrap(), pk);
    assert_eq!(format!("{pk}"), format!("{pk:?}"));
    assert!(format!("{pk}").starts_with("X25519MLKEM768PublicKey"));

    for len in [0, 31, MLKEM768_PK_LEN - 1, MLKEM768_PK_LEN, PK_LEN - 1] {
        assert!(
            matches!(
                X25519MLKEM768PublicKey::from_bytes(&encoded[..len]),
                Err(KeyDecodingError(_))
            ),
            "{len}"
        );
    }
    let mut long = encoded.to_vec();
    long.push(0);
    assert!(X25519MLKEM768PublicKey::from_bytes(&long).is_err());

    // FIPS 203 Section 7.2's modulus check: a first coefficient of 0xFFF is not below q.
    let mut not_reduced = encoded;
    not_reduced[0] = 0xFF;
    not_reduced[1] |= 0x0F;
    assert!(X25519MLKEM768PublicKey::from_bytes(&not_reduced).is_err());

    // Another X25519 share, or another ML-KEM key, is another key.
    let mut other = encoded;
    other[PK_LEN - 2] ^= 1;
    assert_ne!(X25519MLKEM768PublicKey::from_bytes(&other).unwrap(), pk);
    let (second, _) = keygen().unwrap();
    assert_ne!(second, pk);
}

/// "the all-zero shared secret check for X25519" (RFC 10024 Section 4.3), on both sides.
#[test]
fn an_x25519_share_that_gives_no_secret_is_refused() {
    let (pk, sk) = keygen().unwrap();
    let (ct, _) = pk.encaps(&mut DefaultRNG::default(), RawSharedSecret).unwrap();

    // The point of order one, and the all-zero point.
    for small in [[0u8; 32], core::array::from_fn(|i| u8::from(i == 0))] {
        let mut bad = ct;
        bad[MLKEM768_CT_LEN..].copy_from_slice(&small);
        assert_eq!(sk.decaps(&bad, RawSharedSecret), Err(KEMError::DecapsulationFailed));
        let mut ss =
            KeyMaterial::<SS_LEN>::from_bytes_as_type(&[0xFF; SS_LEN], KeyType::Seed).unwrap();
        assert_eq!(
            sk.decaps_out(&bad, RawSharedSecret, &mut ss),
            Err(KEMError::DecapsulationFailed)
        );
        assert_eq!(ss.key_type(), KeyType::Zeroized);

        let mut client_share = pk.encode();
        client_share[MLKEM768_PK_LEN..].copy_from_slice(&small);
        let peer = X25519MLKEM768PublicKey::from_bytes(&client_share).unwrap();
        let mut share = [0xFFu8; CT_LEN];
        assert!(matches!(
            peer.encaps_out(&mut DefaultRNG::default(), RawSharedSecret, &mut share, &mut ss),
            Err(KEMError::InvalidPublicKey(_))
        ));
        assert_eq!(share, [0u8; CT_LEN]);
        assert_eq!(ss.key_type(), KeyType::Zeroized);
    }

    // A damaged ML-KEM ciphertext is not reported: the secrets differ, in ML-KEM's half.
    let mut damaged = ct;
    damaged[17] ^= 1;
    let good = sk.decaps(&ct, RawSharedSecret).unwrap();
    let other = sk.decaps(&damaged, RawSharedSecret).unwrap();
    assert_ne!(good.ref_to_bytes()[..32], other.ref_to_bytes()[..32]);
    assert_eq!(good.ref_to_bytes()[32..], other.ref_to_bytes()[32..]);
}

#[test]
fn a_private_key_that_was_never_filled_does_nothing() {
    let empty = X25519MLKEM768PrivateKey::zeroized();
    assert!(empty.pub_key().is_err());
    let (pk, sk) = keygen().unwrap();
    let (ct, _) = pk.encaps(&mut DefaultRNG::default(), RawSharedSecret).unwrap();
    assert_eq!(
        empty.decaps(&ct, RawSharedSecret),
        Err(KEMError::KeyMaterialError(KeyMaterialError::ActingOnZeroizedKey))
    );
    assert_eq!(sk.pub_key().unwrap(), pk);
    assert_eq!(sk.clone(), sk);
    assert_ne!(sk, empty);
}

/// An RNG that serves its first `left` draws from a DRBG and fails every draw after them.
struct FailsAfter {
    drbg: DefaultRNG,
    left: usize,
}

const DRAW_FAILED: RNGError = RNGError::GenericError("FailsAfter: no draws left");

impl FailsAfter {
    fn new(left: usize) -> Self {
        FailsAfter { drbg: DefaultRNG::default(), left }
    }

    fn take(&mut self) -> Result<(), RNGError> {
        self.left = self.left.checked_sub(1).ok_or(DRAW_FAILED)?;
        Ok(())
    }
}

impl RNG for FailsAfter {
    fn next_int(&mut self) -> Result<u32, RNGError> {
        self.take()?;
        self.drbg.next_int()
    }
    fn next_bytes_out(&mut self, out: &mut [u8]) -> Result<usize, RNGError> {
        out.fill(0);
        self.take()?;
        self.drbg.next_bytes_out(out)
    }
    fn fill_keymaterial_out(&mut self, out: &mut dyn KeyMaterialTrait) -> Result<usize, RNGError> {
        self.take()?;
        self.drbg.fill_keymaterial_out(out)
    }
    fn security_strength(&self) -> SecurityStrength {
        self.drbg.security_strength()
    }
}

/// Each operation draws once for ML-KEM and then once for X25519. An RNG that fails the
/// second draw is reported as the RNG's failure, not as a key or a share that is wrong,
/// and nothing is left in the outputs.
#[test]
fn an_rng_failure_in_the_x25519_half_is_the_rngs() {
    let mut sk = keygen().unwrap().1;
    assert_eq!(
        X25519MLKEM768PrivateKey::generate_out(&mut FailsAfter::new(1), &mut sk),
        Err(KEMError::RNGError(DRAW_FAILED))
    );
    assert_eq!(sk, X25519MLKEM768PrivateKey::zeroized());
    assert!(matches!(
        X25519MLKEM768PrivateKey::generate(&mut FailsAfter::new(1)),
        Err(KEMError::RNGError(DRAW_FAILED))
    ));
    assert!(X25519MLKEM768PrivateKey::generate(&mut FailsAfter::new(2)).is_ok());

    let (pk, _) = keygen().unwrap();
    let mut ct = [0xFFu8; CT_LEN];
    let mut ss = KeyMaterial::<SS_LEN>::from_bytes_as_type(&[0xFF; SS_LEN], KeyType::Seed).unwrap();
    assert_eq!(
        pk.encaps_out(&mut FailsAfter::new(1), RawSharedSecret, &mut ct, &mut ss),
        Err(KEMError::RNGError(DRAW_FAILED))
    );
    assert_eq!(ct, [0u8; CT_LEN]);
    assert_eq!(ss.key_type(), KeyType::Zeroized);
    assert!(matches!(
        pk.encaps(&mut FailsAfter::new(1), RawSharedSecret),
        Err(KEMError::RNGError(DRAW_FAILED))
    ));
    assert_eq!(
        pk.encaps_out(&mut FailsAfter::new(2), RawSharedSecret, &mut ct, &mut ss),
        Ok(CT_LEN)
    );
}

/// The type and 40 hexadecimal characters that identify the public key, and nothing else.
#[test]
fn a_private_key_shows_its_type_and_an_identifier() {
    let (pk, sk) = keygen().unwrap();
    let (_, other) = keygen().unwrap();
    let shown = format!("{sk:?}");
    let id = shown.strip_prefix("X25519MLKEM768PrivateKey(").and_then(|s| s.strip_suffix(')'));
    let id = id.unwrap_or_else(|| panic!("{shown}"));
    assert_eq!(id.len(), 40);
    assert!(id.bytes().all(|c| c.is_ascii_hexdigit()));
    // The XOR of the two component keys' identifiers: ML-KEM's, the running XOR of H(ek) (FIPS
    // 203 Algorithm 16) folded to 20 bytes, and X25519's, the fold of its public key.
    let encoding = pk.encode();
    let (ek, x25519) = encoding.split_at(MLKEM768_PK_LEN);
    let mut expected = public_key_id(x25519);
    let mut h = SHA3_256::new();
    h.do_update(ek);
    let mut ek_hash = [0u8; 32];
    h.do_final_out(&mut ek_hash);
    let mut running = 0u8;
    for (i, byte) in ek_hash.iter().enumerate() {
        running ^= byte;
        expected[i % 20] ^= running;
    }
    assert_eq!(id, expected.iter().map(|b| format!("{b:02x}")).collect::<String>());
    assert_eq!(format!("{:?}", sk.clone()), shown);
    assert_ne!(format!("{other:?}"), shown);
    assert!(
        format!("{:?}", X25519MLKEM768PrivateKey::zeroized())
            .starts_with("X25519MLKEM768PrivateKey")
    );
}
