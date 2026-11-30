//! Type aliases for AES in CFB mode (NIST SP 800-38A Sec 6.3). The docs are on [`AES_CFB_128`],
//! which the module root re-exports.

use crate::aes::AES_BLOCK_LEN;
use crate::aes::hazmat::{AES128Internal, AES192Internal, AES256Internal};
use crate::modes::CFBWorker;

// Imports needed for docs
#[allow(unused_imports)]
use crate::{Decrypting, Encrypting};
#[allow(unused_imports)]
use bouncycastle_core::symmetric_key::{SymmetricDecryptionKey, SymmetricEncryptionKey};
// end of imports needed for docs

/// AES-128 in CFB128 mode.
///
/// See [`crate::modes::cfb`] for details on the CipherFeedback construction.
///
/// The aliases here are stream ciphers: the data is a `&mut [u8]` of any length, encrypted or
/// decrypted in place, and the ciphertext is exactly as long as the plaintext. They come from a
/// key, [`AES128Key<CFB>`](crate::aes::AES128Key) and friends, through the
/// [`SymmetricEncryptionKey`] / [`SymmetricDecryptionKey`] pair. The IV is drawn from the caller's
/// RNG by encryption and returned, or supplied to the key's `hazmat` `_iv` forms by a caller who then
/// must make it unpredictable (SP 800-38A Appendix C). `Dir` is [`Encrypting`] or [`Decrypting`];
/// the wrong direction is a compile error, not a runtime check.
///
/// The segment size is the full block, so the constructions used here are equivalent to **CFB128**.
/// SP 800-38A's `s = 8` variant is a different, non-interoperable mode with its own aliases,
/// [`AES_CFB8_128`](crate::aes::AES_CFB8_128) and friends, and `s = 1` is not implemented.
///
/// # Usage Examples
///
/// ## One-shot API
///
/// ```
/// use bouncycastle_symmetric::aes::AES256Key;
/// use bouncycastle_symmetric::modes::CFB;
/// use bouncycastle_core::key_material::{KeyMaterial256, KeyType};
/// use bouncycastle_core::symmetric_key::{FromKeyMaterial, SymmetricDecryptionKey, SymmetricEncryptionKey};
/// use bouncycastle_rng::HashDRBG_SHA512;
///
/// let mut rng = HashDRBG_SHA512::new_from_os();   // one RNG, held across messages
/// let material = KeyMaterial256::from_bytes_as_type(&[0x42; 32], KeyType::SymmetricCipherKey)
///     .expect("a 32-byte symmetric cipher key");
/// let key = AES256Key::<CFB>::from_key_material(&material).expect("a valid AES-256 key");
///
/// // Any length: a stream cipher does not need a whole number of blocks.
/// let plaintext = [0x5Au8; 47];
///
/// // Encryption works in place. The IV is drawn from `rng` and returned.
/// let mut data = plaintext;
/// let (iv, _) = key.encrypt_inplace(&mut rng, &mut data).expect("encryption");
///
/// key.decrypt_inplace(&iv, &mut data).expect("decryption");
/// assert_eq!(data, plaintext);
/// ```
///
/// ## Streaming API
///
/// For data that arrives in pieces, the workers' streaming methods can be used. A stream cipher
/// processes every byte it is given, so nothing is held back between calls and the pieces can be
/// of any length:
///
/// ```
/// use bouncycastle_symmetric::aes::AES128Key;
/// use bouncycastle_symmetric::modes::CFB;
/// use bouncycastle_core::key_material::{KeyMaterial128, KeyType};
/// use bouncycastle_core::symmetric_key::{FromKeyMaterial, SymmetricDecryptionKey, SymmetricEncryptionKey};
/// use bouncycastle_core::traits::{StreamCipherDecryptor, StreamCipherEncryptor};
/// use bouncycastle_rng::HashDRBG_SHA512;
///
/// let mut rng = HashDRBG_SHA512::new_from_os();
/// let material = KeyMaterial128::from_bytes_as_type(&[0x42; 16], KeyType::SymmetricCipherKey)
///     .expect("a 16-byte symmetric cipher key");
/// let key = AES128Key::<CFB>::from_key_material(&material).expect("a valid AES-128 key");
///
/// let plaintext = [0x5Au8; 50];
///
/// // Encrypt in 7-byte pieces, each in place.
/// let (iv, mut encryptor) = key.create_encryptor(&mut rng).expect("IV draw");
/// let mut ciphertext = plaintext;
/// for piece in ciphertext.chunks_mut(7) {
///     encryptor.do_encrypt_inplace(piece).expect("encryption");
/// }
///
/// // Decrypt in 19-byte pieces: the boundaries need not match the encryptor's.
/// let mut decryptor = key.create_decryptor(&iv);
/// let mut recovered = ciphertext;
/// for piece in recovered.chunks_mut(19) {
///     decryptor.do_decrypt_inplace(piece).expect("decryption");
/// }
/// assert_eq!(recovered, plaintext);
/// ```
///
/// # 🚨 Security Considerations 🚨
///
/// All security considerations from [`crate::modes::cfb`] apply.
#[allow(non_camel_case_types)]
pub type AES_CFB_128<'k, Dir> = CFBWorker<'k, AES128Internal, Dir, AES_BLOCK_LEN>;

/// AES-192 in CFB128 mode.
#[allow(non_camel_case_types)]
pub type AES_CFB_192<'k, Dir> = CFBWorker<'k, AES192Internal, Dir, AES_BLOCK_LEN>;

/// AES-256 in CFB128 mode. See [`AES_CFB_128`].
#[allow(non_camel_case_types)]
pub type AES_CFB_256<'k, Dir> = CFBWorker<'k, AES256Internal, Dir, AES_BLOCK_LEN>;
