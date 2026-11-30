//! Type aliases for Camellia (RFC 3713) in CTR mode (NIST SP 800-38A Sec 6.5). The docs are on
//! [`Camellia_CTR_128`], which the module root re-exports.

use crate::camellia::BLOCK_LEN;
use crate::camellia::hazmat::{Camellia128Internal, Camellia192Internal, Camellia256Internal};
use crate::modes::CTRWorker;

// Imports needed for docs
#[allow(unused_imports)]
use bouncycastle_core::symmetric_key::{SymmetricDecryptionKey, SymmetricEncryptionKey};
// end of imports needed for docs

/// The nonce length these aliases use, leaving a 4-byte counter.
pub const CTR_NONCE_LEN: usize = 12;

/// Camellia-128 in CTR mode with a 12-byte nonce. `Dir` is [`crate::Encrypting`] or
/// [`crate::Decrypting`]; the wrong direction is a compile error, not a runtime
/// check.
///
/// See `bouncycastle_symmetric::modes::ctr` for the construction. The aliases are stream ciphers:
/// the data is a `&mut [u8]` of any length, encrypted or decrypted in place. They come from a key,
/// [`Camellia128Key<CTR>`](crate::camellia::Camellia128Key) and friends, through the
/// [`SymmetricEncryptionKey`] / [`SymmetricDecryptionKey`] pair; the nonce is drawn from the
/// caller's RNG by encryption and returned, or supplied to the key's `_nonce` forms
/// by a caller who then must never repeat it under the key (SP 800-38A Appendix B).
///
/// # The nonce length is 12, so the counter is 4
///
/// `CTRWorker` splits the counter block into a nonce and a counter by the length of its init data, and
/// these aliases, like `CTR`'s defaults, choose a **12-byte nonce**, leaving the 4-byte counter
/// that is the mode's maximum. That allows 2^32 blocks -- 64 GiB -- in one message, and past it
/// the mode errors rather than repeating keystream. A shorter message limit in exchange for more
/// nonce bits is available by naming `CTR<13>`, `CTR<14>` or `CTR<15>` as the key's mode.
///
/// RFC 5528, "Camellia Counter Mode and Camellia Counter with CBC-MAC Mode Algorithms", divides the
/// same 16-byte counter block differently -- a 4-octet nonce, an 8-octet IV and a 4-octet block
/// counter that starts at **one** rather than zero, which is the IPsec convention rather than a
/// property of Camellia. Its nine test vectors therefore begin one block into the keystream these
/// keys generate, so `tests/camellia_stream_mode_tests.rs` uses them to pin a reference CTR built
/// from the SP 800-38A Sec 6.5 equations over the permutation, and holds the keys to that reference
/// on the counter blocks they do produce.
///
/// ```
/// use bouncycastle_symmetric::camellia::Camellia128Key;
/// use bouncycastle_symmetric::modes::CTR;
/// use bouncycastle_core::key_material::{KeyMaterial, KeyType};
/// use bouncycastle_core::symmetric_key::{FromKeyMaterial, SymmetricDecryptionKey};
/// use bouncycastle_core::symmetric_key::SymmetricEncryptionKey;
/// use bouncycastle_core::traits::{StreamCipherDecryptor, StreamCipherEncryptor};
/// use bouncycastle_rng::HashDRBG_SHA512;
///
/// let mut rng = HashDRBG_SHA512::new_from_os();
/// let material = KeyMaterial::<16>::from_bytes_as_type(&[0x42; 16], KeyType::SymmetricCipherKey)
///     .expect("a 16-byte symmetric cipher key");
/// let key = Camellia128Key::<CTR>::from_key_material(&material)
///     .expect("a valid Camellia-128 key");
///
/// // 47 bytes: a stream cipher does not need a whole number of blocks.
/// let message = [0u8; 47];
/// let mut data = message;
/// let (nonce, _) = key.encrypt_inplace(&mut rng, &mut data).unwrap();
/// assert_eq!(nonce.len(), 12);
/// assert_ne!(data, message);
/// key.decrypt_inplace(&nonce, &mut data).unwrap();
/// assert_eq!(data, message);
///
/// // Streaming, at any byte boundary:
/// let (nonce, mut enc) = key.create_encryptor(&mut rng).unwrap();
/// let mut first = [0u8; 5];
/// let mut rest = [1u8; 30];
/// enc.do_encrypt_inplace(&mut first).unwrap();
/// enc.do_encrypt_inplace(&mut rest).unwrap();
/// let mut dec = key.create_decryptor(&nonce);
/// dec.do_decrypt_inplace(&mut first).unwrap();
/// dec.do_decrypt_inplace(&mut rest).unwrap();
/// assert_eq!(first, [0u8; 5]);
/// assert_eq!(rest, [1u8; 30]);
/// ```
#[allow(non_camel_case_types)]
pub type Camellia_CTR_128<'k, Dir> =
    CTRWorker<'k, Camellia128Internal, Dir, BLOCK_LEN, CTR_NONCE_LEN>;

/// Camellia-192 in CTR mode with a 12-byte nonce. See [`Camellia_CTR_128`].
#[allow(non_camel_case_types)]
pub type Camellia_CTR_192<'k, Dir> =
    CTRWorker<'k, Camellia192Internal, Dir, BLOCK_LEN, CTR_NONCE_LEN>;

/// Camellia-256 in CTR mode with a 12-byte nonce. See [`Camellia_CTR_128`].
#[allow(non_camel_case_types)]
pub type Camellia_CTR_256<'k, Dir> =
    CTRWorker<'k, Camellia256Internal, Dir, BLOCK_LEN, CTR_NONCE_LEN>;
