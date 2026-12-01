//! Type aliases for ARIA (RFC 5794, KS X 1213-1) under CBC with ciphertext stealing (Addendum to
//! NIST SP 800-38A): CBC-CS1, CBC-CS2 and CBC-CS3, and CTS, another name for CBC-CS3. The docs are
//! on [`ARIA_CBC_CS1_128`], which the module root re-exports.

use crate::aria::hazmat::{ARIA128Internal, ARIA192Internal, ARIA256Internal};
use crate::modes::{CBCCSWorker, CS1, CS2, CS3};

// Imports needed for docs
#[allow(unused_imports)]
use bouncycastle_core::symmetric_key::{SymmetricDecryptionKey, SymmetricEncryptionKey};
// end of imports needed for docs

/// ARIA-128 under CBC-CS1 (Addendum to NIST SP 800-38A Sec 2): CBC on a message of any length of at
/// least one block, with no padding, so the ciphertext is exactly as long as the plaintext.
///
/// See [`crate::modes::cbc_cs`] for the three variants, the lengths they take and the security
/// considerations, all of which apply. The aliases here name the workers that
/// [`ARIA128Key<CBC_CS1>`](crate::aria::ARIA128Key) and its `CBC_CS2`, `CBC_CS3` and `CTS` siblings
/// hand out through the [`SymmetricEncryptionKey`] / [`SymmetricDecryptionKey`] pair.
///
/// ```
/// use bouncycastle_symmetric::aria::ARIA128Key;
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
/// let key = ARIA128Key::<CBC_CS3>::from_key_material(&material).expect("a valid key");
///
/// // Any length from one block up, with no padding: 50 bytes encrypt to 50 bytes.
/// let plaintext = [0x5Au8; 50];
/// let (iv, ciphertext) = key.encrypt(&mut rng, &plaintext).expect("encryption");
/// assert_eq!(ciphertext.len(), 50);
/// assert_eq!(key.decrypt(&iv, &ciphertext).expect("decryption"), plaintext);
/// ```
#[allow(non_camel_case_types)]
pub type ARIA_CBC_CS1_128<'k, Dir> = CBCCSWorker<'k, ARIA128Internal, Dir, CS1>;

/// ARIA-192 under CBC-CS1. See [`ARIA_CBC_CS1_128`].
#[allow(non_camel_case_types)]
pub type ARIA_CBC_CS1_192<'k, Dir> = CBCCSWorker<'k, ARIA192Internal, Dir, CS1>;

/// ARIA-256 under CBC-CS1. See [`ARIA_CBC_CS1_128`].
#[allow(non_camel_case_types)]
pub type ARIA_CBC_CS1_256<'k, Dir> = CBCCSWorker<'k, ARIA256Internal, Dir, CS1>;

/// ARIA-128 under CBC-CS2 (Addendum to NIST SP 800-38A Sec 3), which swaps the last two portions
/// when the last block is partial. See [`ARIA_CBC_CS1_128`].
#[allow(non_camel_case_types)]
pub type ARIA_CBC_CS2_128<'k, Dir> = CBCCSWorker<'k, ARIA128Internal, Dir, CS2>;

/// ARIA-192 under CBC-CS2. See [`ARIA_CBC_CS2_128`].
#[allow(non_camel_case_types)]
pub type ARIA_CBC_CS2_192<'k, Dir> = CBCCSWorker<'k, ARIA192Internal, Dir, CS2>;

/// ARIA-256 under CBC-CS2. See [`ARIA_CBC_CS2_128`].
#[allow(non_camel_case_types)]
pub type ARIA_CBC_CS2_256<'k, Dir> = CBCCSWorker<'k, ARIA256Internal, Dir, CS2>;

/// ARIA-128 under CBC-CS3 (Addendum to NIST SP 800-38A Sec 4), which always swaps the last two
/// portions; also named [`ARIA_CTS_128`]. See [`ARIA_CBC_CS1_128`].
#[allow(non_camel_case_types)]
pub type ARIA_CBC_CS3_128<'k, Dir> = CBCCSWorker<'k, ARIA128Internal, Dir, CS3>;

/// ARIA-192 under CBC-CS3; also named [`ARIA_CTS_192`]. See [`ARIA_CBC_CS3_128`].
#[allow(non_camel_case_types)]
pub type ARIA_CBC_CS3_192<'k, Dir> = CBCCSWorker<'k, ARIA192Internal, Dir, CS3>;

/// ARIA-256 under CBC-CS3; also named [`ARIA_CTS_256`]. See [`ARIA_CBC_CS3_128`].
#[allow(non_camel_case_types)]
pub type ARIA_CBC_CS3_256<'k, Dir> = CBCCSWorker<'k, ARIA256Internal, Dir, CS3>;

/// ARIA-128 under CTS, which is CBC-CS3: the same type as [`ARIA_CBC_CS3_128`]. A message of
/// exactly one block is its CBC encryption under the IV, where RFC 3962 Sec 5 encrypts it with the
/// bare cipher.
#[allow(non_camel_case_types)]
pub type ARIA_CTS_128<'k, Dir> = ARIA_CBC_CS3_128<'k, Dir>;

/// ARIA-192 under CTS: the same type as [`ARIA_CBC_CS3_192`].
#[allow(non_camel_case_types)]
pub type ARIA_CTS_192<'k, Dir> = ARIA_CBC_CS3_192<'k, Dir>;

/// ARIA-256 under CTS: the same type as [`ARIA_CBC_CS3_256`].
#[allow(non_camel_case_types)]
pub type ARIA_CTS_256<'k, Dir> = ARIA_CBC_CS3_256<'k, Dir>;
