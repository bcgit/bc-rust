//! Type aliases for ARIA (RFC 5794, KS X 1213-1) in CFB mode (NIST SP 800-38A Sec 6.3). The docs
//! are on [`ARIA_CFB_128`], which the module root re-exports.

use crate::aria::BLOCK_LEN;
use crate::aria::hazmat::{ARIA128Internal, ARIA192Internal, ARIA256Internal};
use crate::modes::CFBWorker;

// Imports needed for docs
#[allow(unused_imports)]
use bouncycastle_core::symmetric_key::{SymmetricDecryptionKey, SymmetricEncryptionKey};
// end of imports needed for docs

/// ARIA-128 in CFB128 mode. `Dir` is [`crate::Encrypting`] or
/// [`crate::Decrypting`]; the wrong direction is a compile error, not a runtime
/// check.
///
/// See `bouncycastle_symmetric::modes::cfb` for the construction. The alias is a stream cipher: the
/// data is a `&mut [u8]` of any length, encrypted or decrypted in place. It comes from a key,
/// [`ARIA128Key<CFB>`](crate::aria::ARIA128Key), through the [`SymmetricEncryptionKey`] /
/// [`SymmetricDecryptionKey`] pair; the IV is one block, drawn from the caller's RNG by encryption
/// and returned, or supplied to the key's `hazmat` `_iv` forms by a caller who then must make it
/// unpredictable (SP 800-38A Appendix C).
///
/// The segment size is the full block, so this is **CFB128**. SP 800-38A's `s = 8` variant is a
/// different, non-interoperable mode with its own alias, [`ARIA_CFB8_128`](crate::aria::ARIA_CFB8_128),
/// and `s = 1` is not implemented; see the `bouncycastle_symmetric::modes::CFBWorker` docs.
///
/// ```
/// use bouncycastle_symmetric::aria::ARIA128Key;
/// use bouncycastle_symmetric::modes::CFB;
/// use bouncycastle_core::key_material::{KeyMaterial, KeyType};
/// use bouncycastle_core::symmetric_key::{FromKeyMaterial, SymmetricDecryptionKey};
/// use bouncycastle_core::symmetric_key::SymmetricEncryptionKey;
/// use bouncycastle_core::traits::{StreamCipherDecryptor, StreamCipherEncryptor};
/// use bouncycastle_rng::HashDRBG_SHA512;
///
/// let mut rng = HashDRBG_SHA512::new_from_os();
/// let material = KeyMaterial::<16>::from_bytes_as_type(&[0x42; 16], KeyType::SymmetricCipherKey)
///     .expect("a 16-byte symmetric cipher key");
/// let key = ARIA128Key::<CFB>::from_key_material(&material).expect("a valid ARIA-128 key");
///
/// // 47 bytes: a stream cipher does not need a whole number of blocks.
/// let message = [0u8; 47];
/// let mut data = message;
/// let (iv, _) = key.encrypt_inplace(&mut rng, &mut data).unwrap();
/// assert_ne!(data, message);
/// key.decrypt_inplace(&iv, &mut data).unwrap();
/// assert_eq!(data, message);
///
/// // Streaming, at any byte boundary:
/// let (iv, mut enc) = key.create_encryptor(&mut rng).unwrap();
/// let mut first = [0u8; 5];
/// let mut rest = [1u8; 30];
/// enc.do_encrypt_inplace(&mut first).unwrap();
/// enc.do_encrypt_inplace(&mut rest).unwrap();
/// let mut dec = key.create_decryptor(&iv);
/// dec.do_decrypt_inplace(&mut first).unwrap();
/// dec.do_decrypt_inplace(&mut rest).unwrap();
/// assert_eq!(first, [0u8; 5]);
/// assert_eq!(rest, [1u8; 30]);
/// ```
#[allow(non_camel_case_types)]
pub type ARIA_CFB_128<'k, Dir> = CFBWorker<'k, ARIA128Internal, Dir, BLOCK_LEN>;

/// ARIA-192 in CFB128 mode. See [`ARIA_CFB_128`].
#[allow(non_camel_case_types)]
pub type ARIA_CFB_192<'k, Dir> = CFBWorker<'k, ARIA192Internal, Dir, BLOCK_LEN>;

/// ARIA-256 in CFB128 mode. See [`ARIA_CFB_128`].
#[allow(non_camel_case_types)]
pub type ARIA_CFB_256<'k, Dir> = CFBWorker<'k, ARIA256Internal, Dir, BLOCK_LEN>;
