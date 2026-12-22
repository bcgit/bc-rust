//! Type aliases for ARIA in CMAC (NIST SP 800-38B). The docs are on [`ARIA_CMAC_128`], which the
//! module root re-exports.

use crate::aria::hazmat::{ARIA128Internal, ARIA192Internal, ARIA256Internal};
use crate::modes::CMACWorker;

/// ARIA-128 in CMAC: the `CMACWorker` worker of `bouncycastle_symmetric::modes` over the ARIA permutation, a
/// `MACGenerator` (`Dir = Encrypting`) or `MACVerifier` (`Dir = Decrypting`) with a 16-byte tag,
/// from an `ARIA128Key<CMAC>` of `KeyType::MACKey` material through `MACGenerationKey` and
/// `MACVerificationKey`. The construction, the key requirements and the security considerations
/// are those of [`crate::modes::cmac`] and, alias for alias, of `AES_CMAC_128` in
/// `bouncycastle_symmetric::aes`; only the permutation differs.
/// RFC 5794 Appendix B names it `id-aria128-cmac`.
///
/// # Usage Examples
///
/// ```
/// use bouncycastle_symmetric::aria::ARIA256Key;
/// use bouncycastle_symmetric::modes::CMAC;
/// use bouncycastle_core::key_material::{KeyMaterial, KeyType};
/// use bouncycastle_core::symmetric_key::{FromKeyMaterial, MACGenerationKey, MACVerificationKey};
/// use bouncycastle_core::traits::MACGenerator;
///
/// let material = KeyMaterial::<32>::from_bytes_as_type(&[0x42; 32], KeyType::MACKey).unwrap();
/// let key = ARIA256Key::<CMAC>::from_key_material(&material).expect("a valid ARIA-256 MAC key");
///
/// let mut generator = key.create_generator();
/// generator.do_update(b"a message that arrives ");
/// generator.do_update(b"in pieces");
/// let tag: [u8; 16] = generator.do_final();
/// assert!(key.verify(b"a message that arrives in pieces", &tag).is_ok());
/// assert!(key.verify(b"another message", &tag).is_err());
/// ```
///
/// # Memory Usage
///
/// A key is the expanded schedule plus the two 16-byte subkeys, and its strength: 248, 280 and
/// 312 bytes for ARIA-128, -192 and -256. A worker borrows that and adds 48 bytes, as under AES.
#[allow(non_camel_case_types)]
pub type ARIA_CMAC_128<'k, Dir> = CMACWorker<'k, ARIA128Internal, Dir, 16>;

/// ARIA-192 in CMAC. See [`ARIA_CMAC_128`].
#[allow(non_camel_case_types)]
pub type ARIA_CMAC_192<'k, Dir> = CMACWorker<'k, ARIA192Internal, Dir, 16>;

/// ARIA-256 in CMAC. See [`ARIA_CMAC_128`].
#[allow(non_camel_case_types)]
pub type ARIA_CMAC_256<'k, Dir> = CMACWorker<'k, ARIA256Internal, Dir, 16>;
