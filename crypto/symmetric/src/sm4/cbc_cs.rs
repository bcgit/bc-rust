//! Type aliases for SM4 under CBC with ciphertext stealing (Addendum to NIST SP 800-38A): CBC-CS1,
//! CBC-CS2 and CBC-CS3, and CTS, another name for CBC-CS3. The docs are on [`SM4_CBC_CS1`], which
//! the module root re-exports.

use crate::modes::{CBCCSWorker, CS1, CS2, CS3};
use crate::sm4::hazmat::SM4Internal;

// Imports needed for docs
#[allow(unused_imports)]
use bouncycastle_core::symmetric_key::{SymmetricDecryptionKey, SymmetricEncryptionKey};
// end of imports needed for docs

/// SM4 under CBC-CS1 (Addendum to NIST SP 800-38A Sec 2): CBC on a message of any length of at
/// least one block, with no padding, so the ciphertext is exactly as long as the plaintext.
///
/// See [`crate::modes::cbc_cs`] for the three variants, the lengths they take and the security
/// considerations, all of which apply. The aliases here name the workers that
/// [`SM4Key<CBC_CS1>`](crate::sm4::SM4Key) and its `CBC_CS2`, `CBC_CS3` and `CTS` siblings hand out
/// through the [`SymmetricEncryptionKey`] / [`SymmetricDecryptionKey`] pair.
///
/// ```
/// use bouncycastle_symmetric::sm4::SM4Key;
/// use bouncycastle_symmetric::modes::CBC_CS3;
/// use bouncycastle_core::key_material::{KeyMaterial, KeyType};
/// use bouncycastle_core::symmetric_key::{
///     FromKeyMaterial, SymmetricDecryptionKey, SymmetricEncryptionKey,
/// };
/// use bouncycastle_rng::HashDRBG_SHA512;
///
/// let mut rng = HashDRBG_SHA512::new_from_os();
/// let material = KeyMaterial::<16>::from_bytes_as_type(&[0x42; 16], KeyType::SymmetricCipherKey)
///     .expect("a 16-byte symmetric cipher key");
/// let key = SM4Key::<CBC_CS3>::from_key_material(&material).expect("a valid key");
///
/// // Any length from one block up, with no padding: 50 bytes encrypt to 50 bytes.
/// let plaintext = [0x5Au8; 50];
/// let (iv, ciphertext) = key.encrypt(&mut rng, &plaintext).expect("encryption");
/// assert_eq!(ciphertext.len(), 50);
/// assert_eq!(key.decrypt(&iv, &ciphertext).expect("decryption"), plaintext);
/// ```
#[allow(non_camel_case_types)]
pub type SM4_CBC_CS1<'k, Dir> = CBCCSWorker<'k, SM4Internal, Dir, CS1>;

/// SM4 under CBC-CS2 (Addendum to NIST SP 800-38A Sec 3), which swaps the last two portions when
/// the last block is partial. See [`SM4_CBC_CS1`].
#[allow(non_camel_case_types)]
pub type SM4_CBC_CS2<'k, Dir> = CBCCSWorker<'k, SM4Internal, Dir, CS2>;

/// SM4 under CBC-CS3 (Addendum to NIST SP 800-38A Sec 4), which always swaps the last two portions;
/// also named [`SM4_CTS`]. See [`SM4_CBC_CS1`].
#[allow(non_camel_case_types)]
pub type SM4_CBC_CS3<'k, Dir> = CBCCSWorker<'k, SM4Internal, Dir, CS3>;

/// SM4 under CTS, which is CBC-CS3: the same type as [`SM4_CBC_CS3`]. A message of exactly one
/// block is its CBC encryption under the IV, where RFC 3962 Sec 5 encrypts it with the bare cipher.
#[allow(non_camel_case_types)]
pub type SM4_CTS<'k, Dir> = SM4_CBC_CS3<'k, Dir>;
