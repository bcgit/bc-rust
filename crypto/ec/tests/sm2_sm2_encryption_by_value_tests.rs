//! SM2 encryption's allocating forms, `encrypt` / `decrypt` and their `C1 || C2 || C3` twins:
//! each is its `_out` form into a buffer of the length that form needs, the decrypted message in
//! a `SecretVec`. The scheme's own tests,
//! and the sources of the Annex C values, are in `sm2_sm2_encryption_tests.rs`.

use bouncycastle_core::errors::{KeyMaterialError, PublicKeyEncryptionError};
use bouncycastle_core::traits::{KeyPairGenerator, PrivateKey};
use bouncycastle_ec::sm2::encryption::{C1_LEN, OVERHEAD_LEN, SM2EncryptionPrivateKey};
use bouncycastle_rng::DefaultRNG;

// GM/T 0003.5-2012 Annex C.2.
const ANNEX_C_DB: &str = "3945208f7b2144b13f36e38ac6d39f95889393692860b51a42fb81ef4df7c5b8";
const ANNEX_C_M: &[u8] = b"encryption standard";
const ANNEX_C_C1: &str = "0404ebfc718e8d1798620432268e77feb6415e2ede0e073c0f4f640ecd2e149a73\
                          e858f9d81e5430a57b36daab8f950a3c64e6ee6a63094d99283aff767e124df0";
const ANNEX_C_C2: &str = "21886ca989ca9c7d58087307ca93092d651efa";
const ANNEX_C_C3: &str = "59983c18f809e262923c53aec295d30383b54e39d609d160afcb1908d0bd8766";

fn hex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

#[test]
fn the_annex_c_ciphertext_decrypts_in_both_orders() {
    let sk = SM2EncryptionPrivateKey::from_bytes(&hex(ANNEX_C_DB)).unwrap();
    let c1c3c2 = [hex(ANNEX_C_C1), hex(ANNEX_C_C3), hex(ANNEX_C_C2)].concat();
    let c1c2c3 = [hex(ANNEX_C_C1), hex(ANNEX_C_C2), hex(ANNEX_C_C3)].concat();

    assert_eq!(sk.decrypt(&c1c3c2).unwrap()[..], *ANNEX_C_M);
    assert_eq!(sk.decrypt_c1c2c3(&c1c2c3).unwrap()[..], *ANNEX_C_M);
    // Each form reads its own order only.
    assert_eq!(sk.decrypt(&c1c2c3), Err(PublicKeyEncryptionError::DecryptionFailed));
    assert_eq!(sk.decrypt_c1c2c3(&c1c3c2), Err(PublicKeyEncryptionError::DecryptionFailed));
}

#[test]
fn each_form_round_trips_with_its_out_form() {
    let mut rng = DefaultRNG::default();
    let (pk, sk) = SM2EncryptionPrivateKey::generate(&mut rng).unwrap();
    for len in [1, 31, 32, 33, 200] {
        let msg: Vec<u8> = (0..len).map(|i| (i * 31 + len) as u8).collect();

        // C1 || C3 || C2: the ciphertext is exactly the length the `_out` form reports.
        let ciphertext = pk.encrypt(&mut rng, &msg).unwrap();
        assert_eq!(ciphertext.len(), pk.encrypt_out_len(len));
        assert_eq!(ciphertext[0], 0x04);
        assert_eq!(sk.decrypt(&ciphertext).unwrap()[..], msg[..]);
        let mut out = vec![0xaa; len];
        assert_eq!(sk.decrypt_out(&ciphertext, &mut out), Ok(len));
        assert_eq!(out, msg);
        let mut ciphertext = vec![0u8; len + OVERHEAD_LEN];
        pk.encrypt_out(&mut rng, &msg, &mut ciphertext).unwrap();
        assert_eq!(sk.decrypt(&ciphertext).unwrap()[..], msg[..]);

        // C1 || C2 || C3, which is that order: C3 is the last 32 bytes.
        let ciphertext = pk.encrypt_c1c2c3(&mut rng, &msg).unwrap();
        assert_eq!(ciphertext.len(), len + OVERHEAD_LEN);
        assert_eq!(sk.decrypt_c1c2c3(&ciphertext).unwrap()[..], msg[..]);
        let mut out = vec![0xaa; len];
        assert_eq!(sk.decrypt_c1c2c3_out(&ciphertext, &mut out), Ok(len));
        assert_eq!(out, msg);
        let mut moved = ciphertext[..C1_LEN].to_vec();
        moved.extend_from_slice(&ciphertext[C1_LEN + len..]);
        moved.extend_from_slice(&ciphertext[C1_LEN..C1_LEN + len]);
        assert_eq!(sk.decrypt(&moved).unwrap()[..], msg[..]);
    }
}

#[test]
fn what_the_out_forms_refuse_is_refused() {
    let mut rng = DefaultRNG::default();
    let (pk, sk) = SM2EncryptionPrivateKey::generate(&mut rng).unwrap();
    fn invalid_length<T>(r: Result<T, PublicKeyEncryptionError>) -> bool {
        matches!(r, Err(PublicKeyEncryptionError::InvalidInputLength(_)))
    }

    // An empty message, and a ciphertext with no C2 or shorter.
    assert!(invalid_length(pk.encrypt(&mut rng, &[])));
    assert!(invalid_length(pk.encrypt_c1c2c3(&mut rng, &[])));
    let ciphertext = pk.encrypt(&mut rng, b"m").unwrap();
    for len in [0, 1, 65, 96, 97] {
        assert!(invalid_length(sk.decrypt(&ciphertext[..len])), "length {len}");
        assert!(invalid_length(sk.decrypt_c1c2c3(&ciphertext[..len])), "length {len}");
    }

    // A modified ciphertext, another key, and a key never filled.
    let mut bad = ciphertext.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert_eq!(sk.decrypt(&bad), Err(PublicKeyEncryptionError::DecryptionFailed));
    let (_, other) = SM2EncryptionPrivateKey::generate(&mut rng).unwrap();
    assert_eq!(other.decrypt(&ciphertext), Err(PublicKeyEncryptionError::DecryptionFailed));
    assert_eq!(
        SM2EncryptionPrivateKey::zeroized().decrypt(&ciphertext),
        Err(PublicKeyEncryptionError::KeyMaterialError(KeyMaterialError::ActingOnZeroizedKey))
    );
}
