//! Type aliases for ARIA (RFC 5794, KS X 1213-1) in CBC mode (NIST SP 800-38A Sec 6.2), with
//! padding. The docs are on [`ARIA_CBC_128`], which the module root re-exports.

use crate::Direction;
use crate::aria::BLOCK_LEN;
use crate::aria::hazmat::{ARIA128Internal, ARIA192Internal, ARIA256Internal};
use crate::modes::CBCWorker;
use crate::padding::{PaddedBlockCipherDecryptor, PaddedBlockCipherEncryptor};
use crate::{Decrypting, Encrypting};

// Imports needed for docs
#[allow(unused_imports)]
use crate::padding::{NoPadding, PKCS7};
#[allow(unused_imports)]
use bouncycastle_core::symmetric_key::{SymmetricDecryptionKey, SymmetricEncryptionKey};
// end of imports needed for docs

/// ARIA-128 in CBC mode with a padding scheme: what an [`ARIA128Key`](crate::aria::ARIA128Key) under
/// `CBC<Pad>` hands out. `Dir` is [`Encrypting`] or [`Decrypting`] and `Pad` is [`PKCS7`] or
/// [`NoPadding`]; the wrong direction is a compile error, not a runtime check.
///
/// See `bouncycastle_symmetric::modes::cbc` for the construction. The alias names the padded worker,
/// which accepts input of any size; `NoPadding` accepts only whole blocks but goes through the same
/// adapter. `ARIA128Key<CBC<PKCS7>>` (or `CBC<NoPadding>`) hands the workers out through the
/// [`SymmetricEncryptionKey`] / [`SymmetricDecryptionKey`] pair, and `ARIA128Key<CBC<Blocks>>`
/// hands out the unpadded `CBCWorker` itself through the block pair.
///
/// CBC is defined only on whole blocks (SP 800-38A Sec 5.2), so CBC on data of any other length is
/// always CBC *plus a padding scheme*, and the scheme changes the ciphertext and must be agreed by
/// both ends. Naming it in the key's mode makes that choice explicit and makes a mismatched pair a
/// compile error.
///
/// ```
/// use bouncycastle_symmetric::aria::ARIA128Key;
/// use bouncycastle_symmetric::modes::CBC;
/// use bouncycastle_symmetric::padding::PKCS7;
/// use bouncycastle_core::key_material::{KeyMaterial, KeyType};
/// use bouncycastle_core::symmetric_key::{FromKeyMaterial, SymmetricDecryptionKey};
/// use bouncycastle_core::symmetric_key::SymmetricEncryptionKey;
/// use bouncycastle_rng::HashDRBG_SHA512;
///
/// let mut rng = HashDRBG_SHA512::new_from_os();
/// let material = KeyMaterial::<16>::from_bytes_as_type(&[0x42; 16], KeyType::SymmetricCipherKey)
///     .expect("a 16-byte symmetric cipher key");
/// let key = ARIA128Key::<CBC<PKCS7>>::from_key_material(&material).expect("a valid ARIA-128 key");
/// let message = b"a message of no particular length";
///
/// // The IV is drawn from `rng` and returned; the `hazmat` `encrypt_iv` takes one from the
/// // caller, who must then make it unpredictable (SP 800-38A Appendix C).
/// let (iv, ciphertext) = key.encrypt(&mut rng, message).expect("encryption");
/// let recovered = key.decrypt(&iv, &ciphertext).expect("decryption");
/// assert_eq!(recovered, message);
/// ```
///
/// With [`NoPadding`] nothing is added, and a message that is not a whole number of blocks is an
/// error rather than something silently padded:
///
/// ```
/// use bouncycastle_symmetric::aria::ARIA128Key;
/// use bouncycastle_symmetric::modes::CBC;
/// use bouncycastle_symmetric::padding::NoPadding;
/// use bouncycastle_core::key_material::{KeyMaterial, KeyType};
/// use bouncycastle_core::symmetric_key::{FromKeyMaterial, SymmetricEncryptionKey};
/// use bouncycastle_rng::HashDRBG_SHA512;
///
/// let mut rng = HashDRBG_SHA512::new_from_os();
/// let material = KeyMaterial::<16>::from_bytes_as_type(&[0x42; 16], KeyType::SymmetricCipherKey)
///     .unwrap();
/// let key = ARIA128Key::<CBC<NoPadding>>::from_key_material(&material).unwrap();
///
/// let mut out = [0u8; 16];
/// let (_iv, written) = key.encrypt_out(&mut rng, &[0u8; 16], &mut out).expect("aligned");
/// assert_eq!(written, 16);
/// assert!(key.encrypt_out(&mut rng, b"hello", &mut out).is_err());
/// ```
#[allow(non_camel_case_types)]
pub type ARIA_CBC_128<'k, Dir, Pad> = <Dir as Direction>::Select<
    PaddedBlockCipherEncryptor<
        CBCWorker<'k, ARIA128Internal, Encrypting, BLOCK_LEN>,
        Pad,
        BLOCK_LEN,
        BLOCK_LEN,
    >,
    PaddedBlockCipherDecryptor<
        CBCWorker<'k, ARIA128Internal, Decrypting, BLOCK_LEN>,
        Pad,
        BLOCK_LEN,
        BLOCK_LEN,
    >,
>;

/// ARIA-192 in CBC mode with a padding scheme. See [`ARIA_CBC_128`].
#[allow(non_camel_case_types)]
pub type ARIA_CBC_192<'k, Dir, Pad> = <Dir as Direction>::Select<
    PaddedBlockCipherEncryptor<
        CBCWorker<'k, ARIA192Internal, Encrypting, BLOCK_LEN>,
        Pad,
        BLOCK_LEN,
        BLOCK_LEN,
    >,
    PaddedBlockCipherDecryptor<
        CBCWorker<'k, ARIA192Internal, Decrypting, BLOCK_LEN>,
        Pad,
        BLOCK_LEN,
        BLOCK_LEN,
    >,
>;

/// ARIA-256 in CBC mode with a padding scheme. See [`ARIA_CBC_128`].
#[allow(non_camel_case_types)]
pub type ARIA_CBC_256<'k, Dir, Pad> = <Dir as Direction>::Select<
    PaddedBlockCipherEncryptor<
        CBCWorker<'k, ARIA256Internal, Encrypting, BLOCK_LEN>,
        Pad,
        BLOCK_LEN,
        BLOCK_LEN,
    >,
    PaddedBlockCipherDecryptor<
        CBCWorker<'k, ARIA256Internal, Decrypting, BLOCK_LEN>,
        Pad,
        BLOCK_LEN,
        BLOCK_LEN,
    >,
>;
