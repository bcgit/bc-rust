//! Type aliases for Camellia in GCM (NIST SP 800-38D). The docs are on [`Camellia_GCM_128`], which the
//! module root re-exports.

use crate::camellia::hazmat::{Camellia128Internal, Camellia192Internal, Camellia256Internal};
use crate::modes::GCMWorker;

/// Camellia-128 in GCM with a 128-bit tag: the `GCMWorker` worker of `bouncycastle_symmetric::modes` over the Camellia
/// permutation, from an `Camellia128Key<GCM>` through the `AEADEncryptionKey` / `AEADDecryptionKey`
/// pair. The construction, the API and its security considerations are those of
/// [`crate::modes::gcm`] and, alias for alias, of `AES_GCM_128` in
/// `bouncycastle_symmetric::aes`; only the permutation differs. RFC 6367 defines Camellia in GCM
/// for TLS.
///
/// # Usage Examples
///
/// ```
/// use bouncycastle_symmetric::camellia::Camellia256Key;
/// use bouncycastle_symmetric::modes::GCM;
/// use bouncycastle_core::key_material::{KeyMaterial, KeyType};
/// use bouncycastle_core::symmetric_key::{AEADDecryptionKey, AEADEncryptionKey, FromKeyMaterial};
/// use bouncycastle_rng::HashDRBG_SHA512;
///
/// let mut rng = HashDRBG_SHA512::new_from_os();
/// let material = KeyMaterial::<32>::from_bytes_as_type(&[0x42; 32], KeyType::SymmetricCipherKey)
///     .expect("a 32-byte symmetric cipher key");
/// let key = Camellia256Key::<GCM>::from_key_material(&material).expect("a valid Camellia-256 key");
///
/// let aad = b"header, sent in the clear";
/// let (nonce, ciphertext, tag) = key.encrypt_detached(&mut rng, aad, b"message").expect("encryption");
/// assert_eq!(key.decrypt_detached(&nonce, aad, &ciphertext, &tag).expect("decryption"), b"message");
/// assert!(key.decrypt_detached(&nonce, b"other header", &ciphertext, &tag).is_err());
/// ```
#[allow(non_camel_case_types)]
pub type Camellia_GCM_128<'k, Dir> = GCMWorker<'k, Camellia128Internal, Dir, 16>;

/// Camellia-192 in GCM with a 128-bit tag. See [`Camellia_GCM_128`].
#[allow(non_camel_case_types)]
pub type Camellia_GCM_192<'k, Dir> = GCMWorker<'k, Camellia192Internal, Dir, 16>;

/// Camellia-256 in GCM with a 128-bit tag. See [`Camellia_GCM_128`].
#[allow(non_camel_case_types)]
pub type Camellia_GCM_256<'k, Dir> = GCMWorker<'k, Camellia256Internal, Dir, 16>;
