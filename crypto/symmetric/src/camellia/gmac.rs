//! Type aliases for Camellia in GMAC (NIST SP 800-38D Sec 5.2), and the nonce-bound MAC roles that
//! make `Camellia128Key<GMAC>` and friends GMAC keys. The docs are on [`Camellia_GMAC_128`], which the
//! module root re-exports.

use crate::camellia::hazmat::{Camellia128Internal, Camellia192Internal, Camellia256Internal};
use crate::modes::GMACWorker;

/// Camellia-128 in GMAC with a 128-bit tag: the `GMACWorker` worker of `bouncycastle_symmetric::modes` over the Camellia
/// permutation, `Dir` [`Encrypting`](crate::Encrypting) to generate a tag or [`Decrypting`](crate::Decrypting) to verify one. A GMAC
/// tag is bound to a nonce, so the key, `Camellia128Key<GMAC>` of `KeyType::MACKey` material,
/// carries the nonce-bound role pair `NonceMACGenerationKey` / `NonceMACVerificationKey`:
/// `create_generator` draws the nonce, `create_generator_nonce` takes the caller's, and
/// `create_verifier` checks under it. The construction, the nonce rule and the security
/// considerations are those of [`crate::modes::gmac`] and, alias for alias, of
/// `AES_GMAC_128` in `bouncycastle_symmetric::aes`; only the permutation differs.
///
/// # Usage Examples
///
/// ```
/// use bouncycastle_symmetric::camellia::Camellia256Key;
/// use bouncycastle_symmetric::modes::GMAC;
/// use bouncycastle_core::key_material::{KeyMaterial, KeyType};
/// use bouncycastle_core::symmetric_key::{FromKeyMaterial, NonceMACGenerationKey, NonceMACVerificationKey};
/// use bouncycastle_core::traits::MACGenerator;
/// use bouncycastle_rng::HashDRBG_SHA512;
///
/// let mut rng = HashDRBG_SHA512::new_from_os();
/// let material = KeyMaterial::<32>::from_bytes_as_type(&[0x42; 32], KeyType::MACKey).unwrap();
/// let key = Camellia256Key::<GMAC>::from_key_material(&material).expect("a valid Camellia-256 MAC key");
///
/// let (nonce, mut generator) = key.create_generator(&mut rng).expect("nonce draw");
/// generator.do_update(b"a message that arrives ");
/// generator.do_update(b"in pieces");
/// let tag = generator.do_final();
///
/// assert!(key.verify(&nonce, b"a message that arrives in pieces", &tag).is_ok());
/// assert!(key.verify(&nonce, b"another message", &tag).is_err());
/// ```
#[allow(non_camel_case_types)]
pub type Camellia_GMAC_128<'k, Dir> = GMACWorker<'k, Camellia128Internal, Dir, 16>;

/// Camellia-192 in GMAC with a 128-bit tag. See [`Camellia_GMAC_128`].
#[allow(non_camel_case_types)]
pub type Camellia_GMAC_192<'k, Dir> = GMACWorker<'k, Camellia192Internal, Dir, 16>;

/// Camellia-256 in GMAC with a 128-bit tag. See [`Camellia_GMAC_128`].
#[allow(non_camel_case_types)]
pub type Camellia_GMAC_256<'k, Dir> = GMACWorker<'k, Camellia256Internal, Dir, 16>;
