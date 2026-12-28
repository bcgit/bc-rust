//! Type aliases for AES in GMAC (NIST SP 800-38D Sec 5.2), and the nonce-bound MAC roles that
//! make [`AES128Key<GMAC>`] and friends GMAC keys. The docs are on [`AES_GMAC_128`], which the
//! module root re-exports.

use crate::aes::hazmat::{AES128Internal, AES192Internal, AES256Internal};
use crate::modes::GMACWorker;

// Imports needed for docs
#[allow(unused_imports)]
use crate::aes::AES128Key;
// end of imports needed for docs

/// AES-128 in GMAC with a 128-bit tag. `Dir` is [`Encrypting`](crate::Encrypting) to generate a tag or
/// [`Decrypting`](crate::Decrypting) to verify one.
///
/// See [`crate::modes::gmac`] for the construction, the nonce and the security
/// considerations. [`AES_GMAC_128`] and friends pin the permutation and its key length and fix
/// the tag at 128 bits, as the `AES_GCM_*` aliases do; for a shorter tag name
/// [`GMACWorker`] directly, or the key's mode as `GMAC<12>`.
///
/// A GMAC tag is bound to a nonce, so the key, [`AES128Key<GMAC>`], carries the nonce-bound role
/// pair [`NonceMACGenerationKey`] / [`NonceMACVerificationKey`]: the MAC roles' shape with the
/// nonce added, which is the AEAD roles' shape with no ciphertext.
///
/// # Usage Examples
///
/// ```
/// use bouncycastle_symmetric::aes::AES256Key;
/// use bouncycastle_symmetric::modes::GMAC;
/// use bouncycastle_core::key_material::{KeyMaterial256, KeyType};
/// use bouncycastle_core::symmetric_key::{FromKeyMaterial, NonceMACGenerationKey, NonceMACVerificationKey};
/// use bouncycastle_core::traits::MACGenerator;
/// use bouncycastle_rng::HashDRBG_SHA512;
///
/// let mut rng = HashDRBG_SHA512::new_from_os();   // one RNG, held across messages
/// let material = KeyMaterial256::from_bytes_as_type(&[0x42; 32], KeyType::MACKey).unwrap();
/// let key = AES256Key::<GMAC>::from_key_material(&material).expect("a valid AES-256 MAC key");
///
/// // The nonce is drawn from `rng` and returned; the Result is for that draw only.
/// let (nonce, mut generator) = key.create_generator(&mut rng).expect("nonce draw");
/// generator.do_update(b"a message that arrives ");
/// generator.do_update(b"in pieces");
/// let tag = generator.do_final();
///
/// // Verification needs the nonce the tag was made under.
/// assert!(key.verify(&nonce, b"a message that arrives in pieces", &tag).is_ok());
/// assert!(key.verify(&nonce, b"another message", &tag).is_err());
/// ```
///
/// # Memory Usage
///
/// A key is the expanded schedule plus the 16-byte hash subkey, and its strength, the same as a
/// GCM key: 200, 232 and 264 bytes for AES-128, -192 and -256. On an AArch64 or x86-64 build
/// with the `asm` feature both also keep `H` to `H^8` for the hardware GHASH and the CPU proof,
/// 136 bytes more (on x86-64 `H` to `H^16`, 264 bytes, whether or not the CPU has the AVX-512
/// kernels that use the upper eight), over the schedule of the engine the build chooses, which
/// the module docs size. A worker is a `GCMWorker` of the same shape.
///
/// [`AES128Key<GMAC>`]: crate::aes::AES128Key
/// [`NonceMACGenerationKey`]: bouncycastle_core::symmetric_key::NonceMACGenerationKey
/// [`NonceMACVerificationKey`]: bouncycastle_core::symmetric_key::NonceMACVerificationKey
#[allow(non_camel_case_types)]
pub type AES_GMAC_128<'k, Dir> = GMACWorker<'k, AES128Internal, Dir, 16>;

/// AES-192 in GMAC with a 128-bit tag. See [`AES_GMAC_128`].
#[allow(non_camel_case_types)]
pub type AES_GMAC_192<'k, Dir> = GMACWorker<'k, AES192Internal, Dir, 16>;

/// AES-256 in GMAC with a 128-bit tag. See [`AES_GMAC_128`].
#[allow(non_camel_case_types)]
pub type AES_GMAC_256<'k, Dir> = GMACWorker<'k, AES256Internal, Dir, 16>;
