//! Type aliases for ARIA (RFC 5794, KS X 1213-1) in CTR mode (NIST SP 800-38A Sec 6.5). The docs
//! are on [`ARIA_CTR_128`], which the module root re-exports.

use crate::aria::BLOCK_LEN;
use crate::aria::hazmat::{ARIA128Internal, ARIA192Internal, ARIA256Internal};
use crate::modes::CTRWorker;

// Imports needed for docs
#[allow(unused_imports)]
use bouncycastle_core::symmetric_key::{SymmetricDecryptionKey, SymmetricEncryptionKey};
// end of imports needed for docs

/// The nonce length these aliases use, leaving a 4-byte counter.
pub const CTR_NONCE_LEN: usize = 12;

/// ARIA-128 in CTR mode with a 12-byte nonce. `Dir` is [`crate::Encrypting`] or
/// [`crate::Decrypting`]; the wrong direction is a compile error, not a runtime
/// check.
///
/// See `bouncycastle_symmetric::modes::ctr` for the construction. The alias is a stream cipher: the
/// data is a `&mut [u8]` of any length, encrypted or decrypted in place. It comes from a key,
/// [`ARIA128Key<CTR>`](crate::aria::ARIA128Key), through the [`SymmetricEncryptionKey`] /
/// [`SymmetricDecryptionKey`] pair; the nonce is drawn from the caller's RNG by encryption and
/// returned, or supplied to the key's `_nonce` forms by a caller who then must never repeat it
/// under the key (SP 800-38A Appendix B).
///
/// # The nonce length is 12, so the counter is 4
///
/// `CTRWorker` splits the counter block into a nonce and a counter by the length of its init data, and
/// this alias, like `CTR`'s default, chooses a **12-byte nonce** ([`CTR_NONCE_LEN`]), leaving the
/// 4-byte counter that is the mode's maximum. That allows 2^32 blocks -- 64 GiB -- in one message,
/// and past it the mode errors rather than repeating keystream. A shorter message limit in exchange
/// for more nonce bits is available by naming `CTR<13>`, `CTR<14>` or `CTR<15>` as the key's mode.
///
/// ```
/// use bouncycastle_symmetric::aria::ARIA128Key;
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
/// let key = ARIA128Key::<CTR>::from_key_material(&material).expect("a valid ARIA-128 key");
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
pub type ARIA_CTR_128<'k, Dir> = CTRWorker<'k, ARIA128Internal, Dir, BLOCK_LEN, CTR_NONCE_LEN>;

/// ARIA-192 in CTR mode with a 12-byte nonce. See [`ARIA_CTR_128`].
#[allow(non_camel_case_types)]
pub type ARIA_CTR_192<'k, Dir> = CTRWorker<'k, ARIA192Internal, Dir, BLOCK_LEN, CTR_NONCE_LEN>;

/// ARIA-256 in CTR mode with a 12-byte nonce. See [`ARIA_CTR_128`].
#[allow(non_camel_case_types)]
pub type ARIA_CTR_256<'k, Dir> = CTRWorker<'k, ARIA256Internal, Dir, BLOCK_LEN, CTR_NONCE_LEN>;
