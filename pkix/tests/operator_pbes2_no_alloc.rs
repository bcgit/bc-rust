//! scrypt under PBES2 where nothing is allocated: an encryptor's working memory is its
//! caller's, and a decryptor's is what it was lent.
#![cfg(feature = "pbe")]

use bouncycastle_digest::scrypt::ScryptParams;
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::operator::Password;
use bouncycastle_pkix::operator::pbe::{PBES2Decryptor, PBES2ScryptEncryptor};
use bouncycastle_pkix::pkcs::{EncryptedPrivateKeyInfo, PrivateKeyInfo};
use bouncycastle_rng::DefaultRNG;

/// `PrivateKeyInfo` of version 0 with an OCTET STRING of one octet under the algorithm
/// 1.2.3, with no parameters.
const PLAIN: [u8; 14] = [0x30, 12, 2, 1, 0, 0x30, 4, 6, 2, 0x2A, 3, 4, 1, 0x5A];

/// `N = 128`, `r = 4`, `p = 3`: 128 * 4 * (128 + 3 + 1) octets of working memory.
const WORK_LEN: usize = 67_584;

#[test]
fn scrypt_runs_in_memory_that_is_lent() {
    let pw = Password::new("correct horse battery staple").unwrap();
    let mut rng = DefaultRNG::default();
    let params = ScryptParams::new(7, 4, 3).unwrap();
    assert_eq!(params.work_len(), WORK_LEN);
    let (mut work, mut scratch) = ([0u8; WORK_LEN], [0u8; 160]);
    let encryptor =
        PBES2ScryptEncryptor::<32>::new(&pw, &[7; 16], params, &mut work, &mut rng, &mut scratch)
            .unwrap();
    let mut written = [0u8; 256];
    let key = PrivateKeyInfo::from_der(&PLAIN).unwrap();
    let len = key.encrypt_out(encryptor, &mut written).unwrap();
    let encrypted = EncryptedPrivateKeyInfo::from_der(&written[..len]).unwrap();

    let mut out = [0xAAu8; 64];
    let decryptor = PBES2Decryptor::new(&pw).with_scrypt_memory(&mut work);
    let len = encrypted.decrypt_out(&decryptor, &mut out).unwrap();
    assert_eq!(out[..len], PLAIN);

    // With none lent, the memory is allocated, or scrypt is refused where it cannot be.
    let result = encrypted.decrypt_out(&PBES2Decryptor::new(&pw), &mut out);
    if cfg!(feature = "alloc") {
        assert_eq!(result, Ok(PLAIN.len()));
    } else {
        assert_eq!(result, Err(PKIXError::NotAcceptedByPolicy));
        assert_eq!(out, [0u8; 64]);
    }
}
