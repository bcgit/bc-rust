//! Type aliases for AES in CMAC (NIST SP 800-38B), and the `CMAC` mode impls that make
//! [`AES128Key<CMAC>`] and friends MAC keys. The docs are on [`AES_CMAC_128`], which the module root
//! re-exports.

use crate::aes::hazmat::{AES128Internal, AES192Internal, AES256Internal};
use crate::modes::CMACWorker;

/// AES-128 in CMAC. `Dir` is [`Encrypting`](crate::Encrypting) to generate a tag or
/// [`Decrypting`](crate::Decrypting) to verify one.
///
/// See [`crate::modes::cmac`] for the construction, the key requirements and
/// security considerations. [`AES_CMAC_128`] and friends name the worker, a [`MACGenerator`] or
/// [`MACVerifier`] with a 16-byte tag; it comes from a key, [`AES128Key<CMAC>`], which takes
/// [`KeyType::MACKey`] material, derives the subkeys once and hands out the workers through
/// [`MACGenerationKey`] and [`MACVerificationKey`].
///
/// # Usage Examples
///
/// ```
/// use bouncycastle_symmetric::aes::AES256Key;
/// use bouncycastle_symmetric::modes::CMAC;
/// use bouncycastle_core::key_material::{KeyMaterial256, KeyType};
/// use bouncycastle_core::symmetric_key::{FromKeyMaterial, MACGenerationKey, MACVerificationKey};
/// use bouncycastle_core::traits::MACGenerator;
///
/// let material = KeyMaterial256::from_bytes_as_type(&[0x42; 32], KeyType::MACKey).unwrap();
/// let key = AES256Key::<CMAC>::from_key_material(&material).expect("a valid AES-256 MAC key");
///
/// // A message that arrives in pieces, through the worker.
/// let mut generator = key.create_generator();
/// generator.do_update(b"a message that arrives ");
/// generator.do_update(b"in pieces");
/// let mut tag = [0u8; 16];
/// assert_eq!(generator.do_final_out(&mut tag), 16);
///
/// // One-shots on the key.
/// assert!(key.verify(b"a message that arrives in pieces", &tag).is_ok());
/// assert_eq!(key.mac(b"a message that arrives in pieces"), tag);
/// ```
///
/// # Memory Usage
///
/// A key is the expanded schedule plus the two 16-byte subkeys, and its strength: 212, 244 and
/// 276 bytes for AES-128, -192 and -256. A worker borrows that and adds the running `C_i`, the pending block
/// and its length: 48 bytes at every key length.
///
/// [`AES128Key<CMAC>`]: crate::aes::AES128Key
/// [`MACGenerator`]: bouncycastle_core::traits::MACGenerator
/// [`MACVerifier`]: bouncycastle_core::traits::MACVerifier
/// [`MACGenerationKey`]: bouncycastle_core::symmetric_key::MACGenerationKey
/// [`MACVerificationKey`]: bouncycastle_core::symmetric_key::MACVerificationKey
/// [`KeyType::MACKey`]: bouncycastle_core::key_material::KeyType::MACKey
#[allow(non_camel_case_types)]
pub type AES_CMAC_128<'k, Dir> = CMACWorker<'k, AES128Internal, Dir, 16>;

/// AES-192 in CMAC. See [`AES_CMAC_128`].
#[allow(non_camel_case_types)]
pub type AES_CMAC_192<'k, Dir> = CMACWorker<'k, AES192Internal, Dir, 16>;

/// AES-256 in CMAC. See [`AES_CMAC_128`].
#[allow(non_camel_case_types)]
pub type AES_CMAC_256<'k, Dir> = CMACWorker<'k, AES256Internal, Dir, 16>;
