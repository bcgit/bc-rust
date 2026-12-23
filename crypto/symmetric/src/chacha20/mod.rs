//! IETF ChaCha20, as specified in [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439).
//!
//! [`ChaCha20Key`] is the key object: built once from 32 bytes of key material through
//! [`FromKeyMaterial`], it hands out [`ChaCha20`] stream ciphers through
//! [`SymmetricEncryptionKey`] / [`SymmetricDecryptionKey`], drawing the nonce from the RNG it is
//! given and starting the block counter at zero. Both implement [`SeekableStreamCipher`], whose
//! position `64 * c` is the start of the block with counter `c`. The raw keystream, with a caller-chosen nonce and counter
//! for constructions that derive material from it, is [`hazmat::keystream_at`]. Only the RFC's
//! 32-byte key and 12-byte nonce variant is supported. A message in progress is paused by holding
//! its worker; the workers do not suspend (#173).
//!
//! # Usage Examples
//!
//! One-shot, in place:
//!
//! ```
//! use bouncycastle_symmetric::chacha20::ChaCha20Key;
//! use bouncycastle_core::key_material::{KeyMaterial, KeyType};
//! use bouncycastle_core::symmetric_key::{FromKeyMaterial, SymmetricDecryptionKey, SymmetricEncryptionKey};
//! use bouncycastle_rng::HashDRBG_SHA512;
//! let material = KeyMaterial::<32>::from_bytes_as_type(&[0x42; 32], KeyType::SymmetricCipherKey).unwrap();
//! let key = ChaCha20Key::from_key_material(&material).unwrap();
//! let mut message = *b"message";
//! let (nonce, _) = key.encrypt_inplace(&mut HashDRBG_SHA512::new_from_os(), &mut message).unwrap();
//! key.decrypt_inplace(&nonce, &mut message).unwrap();
//! assert_eq!(&message, b"message");
//! ```
//!
//! Streaming, in pieces of any length:
//!
//! ```
//! use bouncycastle_symmetric::chacha20::ChaCha20Key;
//! use bouncycastle_core::key_material::{KeyMaterial, KeyType};
//! use bouncycastle_core::symmetric_key::{FromKeyMaterial, SymmetricDecryptionKey, SymmetricEncryptionKey};
//! use bouncycastle_core::traits::{StreamCipherDecryptor, StreamCipherEncryptor};
//! use bouncycastle_rng::HashDRBG_SHA512;
//! let material = KeyMaterial::<32>::from_bytes_as_type(&[0x42; 32], KeyType::SymmetricCipherKey).unwrap();
//! let key = ChaCha20Key::from_key_material(&material).unwrap();
//! let mut data = [0x5au8; 100];
//! let (nonce, mut enc) = key.create_encryptor(&mut HashDRBG_SHA512::new_from_os()).unwrap();
//! for piece in data.chunks_mut(7) {
//!     enc.do_encrypt_inplace(piece).unwrap();
//! }
//! let mut dec = key.create_decryptor(&nonce);
//! dec.do_decrypt_inplace(&mut data).unwrap();
//! assert_eq!(data, [0x5au8; 100]);
//! ```
//!
//! Random access: a decryptor seeks to any byte of the message and decrypts from there.
//!
//! ```
//! use bouncycastle_symmetric::chacha20::ChaCha20Key;
//! use bouncycastle_core::key_material::{KeyMaterial, KeyType};
//! use bouncycastle_core::symmetric_key::{FromKeyMaterial, SymmetricDecryptionKey, SymmetricEncryptionKey};
//! use bouncycastle_core::traits::{SeekableStreamCipher, StreamCipherDecryptor, StreamCipherEncryptor};
//! use bouncycastle_rng::HashDRBG_SHA512;
//! let material = KeyMaterial::<32>::from_bytes_as_type(&[0x42; 32], KeyType::SymmetricCipherKey).unwrap();
//! let key = ChaCha20Key::from_key_material(&material).unwrap();
//! let mut data = [0x5au8; 200];
//! let (nonce, mut enc) = key.create_encryptor(&mut HashDRBG_SHA512::new_from_os()).unwrap();
//! enc.do_encrypt_inplace(&mut data).unwrap();
//!
//! let mut dec = key.create_decryptor(&nonce);
//! dec.seek_to(150).unwrap();
//! dec.do_decrypt_inplace(&mut data[150..]).unwrap();
//! assert_eq!(data[150..], [0x5au8; 50]);
//! assert_eq!(dec.position(), 200);
//! ```
//!
//! # Memory Usage
//!
//! | Type | In-memory size (bytes) |
//! |------|------------------------|
//! | [`ChaCha20Key`] | 36 |
//! | [`ChaCha20`] | 104 |
//! | [`hazmat::ChaCha20KeyStream`] | 32 |
//!
//! "In-memory size" is `core::mem::size_of` on a 64-bit target. There are no heap allocations and
//! no message-sized buffers.
//!
//! Per-call stack usage does not depend on the data length. Measured as the deepest frame chain
//! below each entry point in the release build (x86-64 Linux, rustc 1.97.0-nightly, return
//! addresses included; `bench_chacha20_mem_usage` has the harness and the method):
//!
//! | Entry point | Stack |
//! |---|---|
//! | `ChaCha20Key::from_key_material` (once per key, with its stack wipe) | 688 B |
//! | `create_encryptor` (with the nonce draw) | 96 B |
//! | `create_decryptor` | 8 B |
//! | `do_encrypt_inplace` / `do_decrypt_inplace` | 344 B |
//! | `encrypt_inplace` / `decrypt_inplace` (one-shots) | 552 B / 472 B |
//!
//! # 🚨 Security Considerations 🚨
//!
//! - Never reuse a nonce under the same key, or overlap counter ranges for that key and nonce
//!   through [`hazmat::keystream_at`] or a seek: the keystream repeats and the XOR of the two
//!   plaintexts is revealed.
//! - ChaCha20 provides no authentication: flipping a ciphertext bit flips the same plaintext bit.
//!   Use ChaCha20-Poly1305 unless the ciphertext is authenticated by other means.
//!
//! # The `fips` feature
//!
//! ChaCha20 is not a FIPS-approved algorithm and has no self-test. It is a service of the FIPS
//! 140-3 module all the same, so with the crate's off-by-default `fips` cargo feature it is
//! behind the module-wide gate (`bouncycastle_digest::integrity::module_gate`):
//! [`ChaCha20Key`]'s constructors return `SymmetricCipherError::SelfTestNotPassed`, before any
//! check of the key, in the error state, and in a program built with
//! `--cfg bouncycastle_fips_integrity` unless its software integrity test passes. A key or
//! cipher that exists when the module enters the error state panics before it generates
//! keystream or uses what an earlier call left: data output is inhibited in that state.

pub mod hazmat;

use crate::stream::StreamCipher;
use crate::stream::hazmat::stream_cipher_over;
use crate::{Decrypting, Encrypting};
use bouncycastle_core::errors::SymmetricCipherError;
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::symmetric_key::SymmetricNonceEncryptionKey;
use bouncycastle_core::symmetric_key::{
    FromKeyMaterial, KeyStrength, SymmetricDecryptionKey, SymmetricEncryptionKey,
};
use bouncycastle_core::traits::{Algorithm, RNG, RNGExt};
use bouncycastle_utils::stack_wipe::in_wiped_frame;
use hazmat::{ChaCha20KeyState, ChaCha20KeyStream};

// Imports needed for docs
#[allow(unused_imports)]
use bouncycastle_core::traits::SeekableStreamCipher;
// end of imports needed for docs

/// How much stack making a key wipes below itself, in 64-bit words: the construction builds the
/// key's words in one frame and moves them through others. The least that leaves nothing, by
/// `dev_scripts/check_symmetric_stack.sh` with the wipe's margin taken out, was 20 words in the
/// x86-64 release build on rustc 1.100 (none on 1.88 and 1.97-nightly), and none on arm64
/// Linux on rustc 1.88 and 1.100. A least is of one binary, and has moved by as much as 20
/// words with what else the harness holds, which is what the rest of this size is for.
pub(crate) const KEY_WIPED_STACK_WORDS: usize = 50;

/// Key length in bytes.
pub const KEY_LEN: usize = 32;
/// Nonce length in bytes.
pub const NONCE_LEN: usize = 12;
/// Keystream block length in bytes.
pub const BLOCK_LEN: usize = 64;

/// ChaCha20 with a 96-bit nonce and initial block counter zero, as a [`ChaCha20Key`] makes it,
/// borrowing the key for `'k`. `Dir` is [`Encrypting`] or [`Decrypting`].
///
/// A message may be at most `2^32` blocks of 64 bytes; a call that would run past that returns
/// [`SymmetricCipherError::DataLimitExceeded`] and consumes nothing, and so does a
/// [`seek_to`](SeekableStreamCipher::seek_to) past byte `2^38`.
pub type ChaCha20<'k, Dir> = StreamCipher<ChaCha20KeyStream<'k>, Dir, NONCE_LEN, BLOCK_LEN>;

/// A ChaCha20 key: the 256-bit key of RFC 8439 Sec 2.3, validated once, from which the stream
/// cipher for each message is made. Built through [`FromKeyMaterial`] from material tagged
/// [`KeyType::SymmetricCipherKey`] of 256-bit strength. The key words live in a `Secret`,
/// zeroized on drop; there is no `Debug` and no way to read them back. Two keys compare equal
/// exactly when their material does, in constant time.
#[derive(Clone)]
pub struct ChaCha20Key {
    // Reached from outside only through `hazmat::keystream_at`.
    pub(in crate::chacha20) state: ChaCha20KeyState,
}

// Two keys are equal when their key words are, which the state decides in constant time, so the
// comparison follows the material without exposing it.
impl PartialEq for ChaCha20Key {
    fn eq(&self, other: &Self) -> bool {
        self.state == other.state
    }
}

impl Eq for ChaCha20Key {}

impl FromKeyMaterial<KEY_LEN> for ChaCha20Key {
    const KEY_TYPE: KeyType = KeyType::SymmetricCipherKey;

    /// # Errors
    /// * [`KeyMaterialError::InvalidLength`](bouncycastle_core::errors::KeyMaterialError::InvalidLength)
    ///   if the key is not 32 bytes long.
    /// * [`KeyMaterialError::InvalidKeyType`](bouncycastle_core::errors::KeyMaterialError::InvalidKeyType)
    ///   if the key is not a `SymmetricCipherKey`.
    /// * [`KeyMaterialError::SecurityStrength`](bouncycastle_core::errors::KeyMaterialError::SecurityStrength)
    ///   if the key carries a strength below 256 bits.
    /// * With the `fips` cargo feature, `SymmetricCipherError::SelfTestNotPassed`, before any
    ///   check of the key, if the module is in the FIPS 140-3 error state or the software
    ///   integrity test of a program built with it fails; see
    ///   [the module docs](crate::chacha20#the-fips-feature).
    fn from_key_material(key: &KeyMaterial<KEY_LEN>) -> Result<Self, SymmetricCipherError> {
        // FIPS 140-3: ChaCha20 has no self-test, so its key passes the module-wide gate, before
        // any check of the key and above the wiped frame.
        crate::service_gate::admit_key()?;
        in_wiped_frame::<KEY_WIPED_STACK_WORDS, _>(|| Self::from_key_material_unwiped(key, false))
    }

    /// As [`from_key_material`](Self::from_key_material) but for the strength: the key is
    /// taken at the strength it carries, which [`KeyStrength::security_strength`] then reports.
    fn from_key_material_allow_weak(
        key: &KeyMaterial<KEY_LEN>,
    ) -> Result<Self, SymmetricCipherError> {
        // FIPS 140-3: ChaCha20 has no self-test, so its key passes the module-wide gate, before
        // any check of the key and above the wiped frame.
        crate::service_gate::admit_key()?;
        in_wiped_frame::<KEY_WIPED_STACK_WORDS, _>(|| Self::from_key_material_unwiped(key, true))
    }
}

impl ChaCha20Key {
    /// The construction without its wipe, which leaves the key's words in its frames: for a
    /// caller that runs it in a wiped frame of its own, of [`KEY_WIPED_STACK_WORDS`], as
    /// [`FromKeyMaterial`]'s two constructors here and the ChaCha20-Poly1305 key's do.
    /// `allow_weak` skips the strength check and no other. The caller asks the module-wide
    /// gate of the `fips` feature first (`service_gate::admit_key`), above its frame: nothing
    /// here does.
    pub(crate) fn from_key_material_unwiped(
        key: &KeyMaterial<KEY_LEN>,
        allow_weak: bool,
    ) -> Result<Self, SymmetricCipherError> {
        Ok(Self { state: ChaCha20KeyState::new(key, allow_weak)? })
    }
}

impl KeyStrength for ChaCha20Key {
    fn security_strength(&self) -> SecurityStrength {
        self.state.strength
    }
}

impl SymmetricEncryptionKey<KEY_LEN, NONCE_LEN, 0> for ChaCha20Key {
    type Encryptor<'k>
        = ChaCha20<'k, Encrypting>
    where
        Self: 'k;

    fn create_encryptor<'k>(
        &'k self,
        rng: &mut dyn RNG,
    ) -> Result<([u8; NONCE_LEN], Self::Encryptor<'k>), SymmetricCipherError> {
        // FIPS 140-3: before the draw.
        crate::service_gate::assert_operational(ChaCha20KeyStream::ALG_NAME);
        let nonce = rng.next_array::<NONCE_LEN>()?;
        Ok((nonce, stream_cipher_over(ChaCha20KeyStream::start_at(&self.state, &nonce, 0))))
    }
}

impl SymmetricNonceEncryptionKey<KEY_LEN, NONCE_LEN, 0> for ChaCha20Key {
    /// Under a nonce the caller supplies, for the protocols RFC 8439 Sec 2.4 has in mind ("In some
    /// protocols, this is known as the Initialization Vector"); it "MUST not be repeated for the
    /// same key", which is then the caller's to ensure.
    fn create_encryptor_nonce<'k>(&'k self, nonce: &[u8; NONCE_LEN]) -> Self::Encryptor<'k> {
        stream_cipher_over(ChaCha20KeyStream::start_at(&self.state, nonce, 0))
    }
}

impl SymmetricDecryptionKey<KEY_LEN, NONCE_LEN, 0> for ChaCha20Key {
    type Decryptor<'k>
        = ChaCha20<'k, Decrypting>
    where
        Self: 'k;

    fn create_decryptor<'k>(&'k self, nonce: &[u8; NONCE_LEN]) -> Self::Decryptor<'k> {
        stream_cipher_over(ChaCha20KeyStream::start_at(&self.state, nonce, 0))
    }
}
