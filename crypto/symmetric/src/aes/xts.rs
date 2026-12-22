//! Type aliases for XTS-AES (NIST SP 800-38E; IEEE Std 1619-2007). The docs are on
//! [`XTS_AES_128_Key`], which the module root re-exports.

use crate::aes::hazmat::{AES128Internal, AES256Internal};
use crate::modes::XTSKey;

/// XTS-AES-128 (NIST SP 800-38E; IEEE Std 1619-2007): a 256-bit key `Key_1 | Key_2`, each half
/// an AES-128 key, `Key_1` for the data and `Key_2` for the tweak.
///
/// It is the key object of [`crate::modes::xts`], which describes the tweak and the
/// security considerations; read those before using XTS, which is unauthenticated and meant for
/// storage. The key is built once with [`FromKeyMaterial`] and encrypts and decrypts one data
/// unit at a time, in place: [`encrypt_inplace`](XTSKey::encrypt_inplace) and
/// [`decrypt_inplace`](XTSKey::decrypt_inplace). A data unit is from 16 bytes to 2^20 blocks,
/// and one outside that range is refused. SP 800-38E Sec 4 names two key sizes, 256 bits for
/// XTS-AES-128 and 512 for XTS-AES-256, so there is no XTS-AES-192.
///
/// # Usage Examples
///
/// NIST's ACVP sample vector ACVP-AES-XTS-2.0 tcId 125, a 23-byte data unit -- one block and
/// seven bytes, so the last two blocks are ciphertext-stolen -- under sequence number 202:
///
/// ```
/// use bouncycastle_symmetric::aes::XTS_AES_128_Key;
/// use bouncycastle_core::key_material::{KeyMaterial, KeyType};
/// use bouncycastle_core::symmetric_key::FromKeyMaterial;
///
/// let key_bytes = [
///     0xc3, 0xd3, 0xdc, 0x0b, 0x7a, 0x34, 0x5c, 0xcf, 0xe4, 0x8b, 0x23, 0x20, 0x75, 0xe4,
///     0x72, 0x99, 0xeb, 0xf1, 0x1e, 0x5c, 0x40, 0xe1, 0xbf, 0xe4, 0x2a, 0xcf, 0x96, 0xe1,
///     0x84, 0x0b, 0x73, 0x53,
/// ];
/// let material = KeyMaterial::<32>::from_bytes_as_type(&key_bytes, KeyType::SymmetricCipherKey)
///     .expect("a 32-byte symmetric cipher key");
/// let key = XTS_AES_128_Key::from_key_material(&material).expect("a valid XTS-AES-128 key");
///
/// let plaintext = [
///     0xea, 0xfd, 0xbd, 0x33, 0x05, 0x11, 0xba, 0xa1, 0xc9, 0x12, 0xea, 0x24, 0xb7, 0xb1,
///     0x30, 0x35, 0x07, 0xab, 0x3a, 0xab, 0xe6, 0x62, 0x1c,
/// ];
/// // The tweak is the data unit's sequence number.
/// let sequence_number = 202;
///
/// let mut data_unit = plaintext;
/// assert_eq!(key.encrypt_data_unit_inplace(sequence_number, &mut data_unit), Ok(23));
/// assert_eq!(
///     data_unit,
///     [
///         0xb0, 0xc6, 0x8b, 0x8a, 0x8c, 0x23, 0x0a, 0x35, 0x67, 0x63, 0x38, 0x54, 0x6d, 0x36,
///         0x1e, 0x15, 0x17, 0x8b, 0x8c, 0xc3, 0x42, 0x6e, 0x31,
///     ]
/// );
/// // The byte form takes the same number as the 16 bytes of its little-endian encoding.
/// let tweak = 202u128.to_le_bytes();
/// key.decrypt_inplace(&tweak, &mut data_unit).expect("a 23-byte data unit");
/// assert_eq!(data_unit, plaintext);
/// ```
///
/// A run of 4096-byte sectors under a fresh XTS-AES-256 key, each under its own sequence number:
///
/// ```
/// use bouncycastle_core::traits::KeyPairGenerator;
/// use bouncycastle_symmetric::aes::XTS_AES_256_Key;
/// use bouncycastle_core::symmetric_key::FromKeyMaterial;
/// use bouncycastle_rng::HashDRBG_SHA512;
///
/// let mut rng = HashDRBG_SHA512::new_from_os();
/// let key = XTS_AES_256_Key::generate(&mut rng).expect("a 256-bit RNG");
///
/// let mut disk = vec![0u8; 8 * 4096];
/// for (n, sector) in (100u128..).zip(disk.chunks_exact_mut(4096)) {
///     key.encrypt_data_unit_inplace(n, sector).expect("a 4096-byte sector");
/// }
/// // Equal plaintext sectors, under different sequence numbers, encrypt differently.
/// assert_ne!(disk[..4096], disk[4096..2 * 4096]);
/// ```
///
/// # Memory Usage
///
/// A key is two AES schedules and its strength: 356 bytes for XTS-AES-128 and 484 for
/// XTS-AES-256. A call works in
/// the caller's buffer, so its stack does not grow with the data unit. Measured as the deepest
/// frame chain below each call in the release build on x86-64 (return addresses included, the
/// caller's buffer not), over `mem_usage_benches/src/bench_aes_mem_usage.rs`, on rustc 1.97
/// nightly:
///
/// | Call | XTS-AES-128 | XTS-AES-256 |
/// |---|---|---|
/// | `from_key_material` (without its stack wipe) | 1 992 B | 2 568 B |
/// | `encrypt_inplace` | 496 B | 496 B |
/// | `decrypt_inplace` | 680 B | 680 B |
///
/// The peak of a call is on its four-block path: the masks of the four blocks in flight, and the
/// permutation's four-block frame below them. A key's construction ends in a stack wipe, whose
/// frame is 2.9 kB.
///
/// [`FromKeyMaterial`]: bouncycastle_core::symmetric_key::FromKeyMaterial
#[allow(non_camel_case_types)]
pub type XTS_AES_128_Key = XTSKey<AES128Internal>;

/// XTS-AES-256 (NIST SP 800-38E; IEEE Std 1619-2007): a 512-bit key `Key_1 | Key_2`, each half
/// an AES-256 key. See [`XTS_AES_128_Key`].
#[allow(non_camel_case_types)]
pub type XTS_AES_256_Key = XTSKey<AES256Internal>;

// No padding in either key.
const _: () = {
    let () = XTS_AES_128_Key::NO_PADDING;
    let () = XTS_AES_256_Key::NO_PADDING;
};
