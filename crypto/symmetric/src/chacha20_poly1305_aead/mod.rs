//! ChaCha20-Poly1305 AEAD from [RFC 8439, section 2.8](https://www.rfc-editor.org/rfc/rfc8439#section-2.8).
//!
//! [`ChaCha20Poly1305Key`] is the key object: built once from 32 bytes of key material through
//! [`FromKeyMaterial`], it hands out [`ChaCha20_Poly1305<Encrypting>`] /
//! [`ChaCha20_Poly1305<Decrypting>`] workers through [`AEADEncryptionKey`] /
//! [`AEADDecryptionKey`], whose one-shots and the workers' [`AEADCipherEncryptor`] /
//! [`AEADCipherDecryptor`] streaming methods take the 16-byte tag inline or detached. Keys are 32
//! bytes and nonces 12 bytes. Encryption draws the nonce from the RNG it is given; protocols that
//! supply their own may use [`AEADEncryptionKey::create_encryptor_nonce`], taking responsibility
//! for nonce uniqueness. A key/nonce may encrypt at most `64 * (2^32 - 1)` bytes. AAD must precede
//! all non-empty data updates; an empty data update, like empty AAD, is a no-op. Secret state is
//! zeroized on drop; streaming and output-buffer methods do not allocate. This is the IETF
//! construction, not the original 64-bit-nonce variant or XChaCha20. A message in progress is
//! paused by holding its worker; the workers neither suspend nor clone (#173).
//!
//! # Usage Examples
//!
//! One-shot, with a detached tag:
//!
//! ```
//! use bouncycastle_symmetric::chacha20_poly1305_aead::ChaCha20Poly1305Key;
//! use bouncycastle_core::key_material::{KeyMaterial, KeyType};
//! use bouncycastle_core::symmetric_key::{AEADDecryptionKey, AEADEncryptionKey, FromKeyMaterial};
//! use bouncycastle_rng::HashDRBG_SHA512;
//!
//! let material = KeyMaterial::<32>::from_bytes_as_type(&[0x42; 32], KeyType::SymmetricCipherKey).unwrap();
//! let key = ChaCha20Poly1305Key::from_key_material(&material).unwrap();
//! let mut rng = HashDRBG_SHA512::new_from_os();
//! let mut ciphertext = [0u8; 7];
//! let (nonce, n, tag) = key.encrypt_detached_out(&mut rng, b"header", b"message", &mut ciphertext).unwrap();
//! let mut plaintext = [0u8; 7];
//! key.decrypt_detached_out(&nonce, b"header", &ciphertext[..n], &tag, &mut plaintext).unwrap();
//! assert_eq!(&plaintext, b"message");
//! ```
//!
//! Streaming, with the tag inline after the ciphertext:
//!
//! ```
//! use bouncycastle_symmetric::chacha20_poly1305_aead::ChaCha20Poly1305Key;
//! use bouncycastle_core::key_material::{KeyMaterial, KeyType};
//! use bouncycastle_core::symmetric_key::{AEADDecryptionKey, AEADEncryptionKey, FromKeyMaterial};
//! use bouncycastle_core::traits::{
//!     AEADCipherDecryptor, AEADCipherEncryptor, SymmetricCipherDecryptor, SymmetricCipherEncryptor,
//! };
//! use bouncycastle_rng::HashDRBG_SHA512;
//!
//! let material = KeyMaterial::<32>::from_bytes_as_type(&[0x42; 32], KeyType::SymmetricCipherKey).unwrap();
//! let key = ChaCha20Poly1305Key::from_key_material(&material).unwrap();
//! let (nonce, mut enc) = key.create_encryptor(&mut HashDRBG_SHA512::new_from_os()).unwrap();
//! enc.do_update_aad(b"header").unwrap();
//! let mut sealed = Vec::new();
//! for piece in [&b"first part, "[..], &b"second part"[..]] {
//!     let mut out = [0u8; 32];
//!     let n = enc.do_encrypt_out(piece, &mut out).unwrap();
//!     sealed.extend_from_slice(&out[..n]);
//! }
//! let tag = enc.do_encrypt_final().unwrap();
//! sealed.extend_from_slice(&tag);
//!
//! let mut dec = key.create_decryptor(&nonce);
//! dec.do_update_aad(b"header").unwrap();
//! let mut plaintext = vec![0u8; sealed.len()];
//! let n = dec.do_decrypt_out(&sealed, &mut plaintext).unwrap();
//! // Only once do_decrypt_final succeeds is plaintext[..n] authenticated.
//! let m = dec.do_decrypt_final().unwrap().len();
//! assert_eq!(&plaintext[..n + m], b"first part, second part");
//! ```
//!
//! # Memory Usage
//!
//! | Type | In-memory size (bytes) |
//! |------|------------------------|
//! | [`ChaCha20Poly1305Key`] | 36 |
//! | [`ChaCha20_Poly1305<Encrypting>`] | 344 |
//! | [`ChaCha20_Poly1305<Decrypting>`] | 344 |
//!
//! "In-memory size" is `core::mem::size_of` on a 64-bit target. There are no heap allocations and
//! no message-sized buffers.
//!
//! Per-call stack usage does not depend on the data length. Measured as the deepest frame chain
//! below each entry point in the release build (x86-64 Linux, rustc 1.97.0-nightly, return
//! addresses included; `bench_chacha20_poly1305_mem_usage` has the harness):
//!
//! | Entry point | Encrypting | Decrypting |
//! |---|---|---|
//! | `ChaCha20Poly1305Key::from_key_material` (once per key) | 184 B | 184 B |
//! | `create_encryptor` / `create_decryptor` (the one-time key) | 648 B | 456 B |
//! | `do_update_aad` | 152 B | 152 B |
//! | `do_encrypt_out` / `do_decrypt_out` | 328 B | 472 B |
//! | `do_encrypt_final` / `do_decrypt_final` | 488 B | 888 B |
//! | `encrypt_out` / `decrypt_out` (one-shots) | 1800 B | 1640 B |
//!
//! These are of the operations themselves. A one-shot's wipe then writes 2.4 kB of stack below
//! it, a worker's final or drop 1.6 kB, and a key's construction 0.7 kB.
//!
//! # 🚨 Security Considerations 🚨
//!
//! - Never reuse a nonce under the same key. The key's `create_encryptor` and its one-shots draw
//!   one; a caller of [`AEADEncryptionKey::create_encryptor_nonce`] or the `_nonce` one-shots is
//!   responsible for uniqueness. Reuse exposes the XOR of the plaintexts and lets an attacker forge
//!   tags.
//! - The ChaCha20 block function and Poly1305 leave key stream, the one-time key and the
//!   accumulator in dead stack frames. A one-shot wipes the stack it used once for the message. A
//!   worker wipes once, in its final or when it is dropped, from the frame that call is made in:
//!   until then what its calls left is still there, and calls made from a deeper frame than the
//!   final are reached only as far as the wipe goes. The wipes are sized for x86-64 and arm64 release
//!   build and checked by `dev_scripts/check_symmetric_stack.sh`. A key's construction is not
//!   wiped. A worker moved into a by-value final (`do_encrypt_final` and the like) leaves its
//!   state where it was moved from: half of the one-time key (`s`), `r` and `5r` in limbs, the
//!   accumulator, buffered key stream and, decrypting, held plaintext; a worker moved into a
//!   `Box` leaves `s`, `r` and `5r` likewise.
//! - Streaming decryption releases **unauthenticated** bytes: do not use them until finalization
//!   succeeds, and erase them on failure. The key's one-shots erase their output on tag failure.
//!
//! # The `fips` feature
//!
//! ChaCha20-Poly1305 is not a FIPS-approved algorithm and has no self-test. It is a service of
//! the FIPS 140-3 module all the same, so with the crate's off-by-default `fips` cargo feature
//! it is behind the module-wide gate (`bouncycastle_digest::integrity::module_gate`):
//! [`ChaCha20Poly1305Key`]'s constructors return `SymmetricCipherError::SelfTestNotPassed`,
//! before any check of the key, in the error state, and in a program built with
//! `--cfg bouncycastle_fips_integrity` unless its software integrity test passes. Once the module
//! is in the error state a key that exists panics when asked for an encryptor or a decryptor,
//! or for a one-shot, and one of those that exists panics at its next non-empty AAD, its next
//! data or its final: data output is inhibited in that state.

use crate::chacha20::hazmat::{ChaCha20KeyStream, keystream_at};
use crate::chacha20::{ChaCha20, ChaCha20Key, KEY_WIPED_STACK_WORDS};
use crate::poly1305::hazmat::key_from_bytes;
use crate::poly1305::{Poly1305, Poly1305Key};
use crate::stream::hazmat::stream_cipher_over;
use crate::{Decrypting, Encrypting};
use bouncycastle_core::errors::SymmetricCipherError;
use bouncycastle_core::hazmat::{KeyStream, finish_token};
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::symmetric_key::{
    AEADDecryptionKey, AEADEncryptionKey, AEADInPlaceDecryptionKey, AEADInPlaceEncryptionKey,
    FromKeyMaterial, KeyStrength,
};
use bouncycastle_core::traits::{
    AEADCipherDecryptor, AEADCipherEncryptor, Algorithm, FinishToken, MACGenerator, MACVerifier,
    RNG, RNGExt, StreamCipherDecryptor, StreamCipherEncryptor, SymmetricCipherDecryptor,
    SymmetricCipherEncryptor,
};
use bouncycastle_utils::secret::Secret;
use bouncycastle_utils::stack_wipe::{in_wiped_frame, wipe_stack_below};

/// Key length in bytes.
pub const KEY_LEN: usize = 32;
/// Nonce length in bytes.
pub const NONCE_LEN: usize = 12;
/// Tag length, also the streaming final-buffer length, in bytes.
pub const TAG_LEN: usize = 16;
/// Maximum plaintext or ciphertext length (excluding the tag) per key/nonce.
pub const MAX_MESSAGE_LEN: u64 = u32::MAX as u64 * 64;

/// How much stack a one-shot wipes below itself, in 64-bit words: the ChaCha20 block function
/// and Poly1305 leave key stream, the one-time key and the accumulator there, and the one-shots
/// from one buffer to another their worker. In the x86-64 release build 208 words clear it (200
/// leave 12 bytes), on rustc 1.88, 1.100 and 1.97-nightly, by
/// `dev_scripts/check_symmetric_stack.sh` with the wipe's margin taken out, and 208 clear it
/// on arm64 under rustc 1.88 and 1.100, measured the same way; this is a quarter more.
const WIPED_STACK_WORDS: usize = 260;

/// The same for a worker a caller holds, wiped once, by its final or when it is dropped: 136
/// words clear it on x86-64 (128 leave 4 bytes) and on arm64, measured as above.
const WORKER_WIPED_STACK_WORDS: usize = 170;

/// ChaCha20-Poly1305 (RFC 8439 Sec 2.8) in one direction: `Dir` is [`Encrypting`] or
/// [`Decrypting`], and only that direction's methods exist on the type, so the wrong direction is a
/// compile error. One instance performs one operation under one (key, nonce) pair, and is made by
/// a [`ChaCha20Poly1305Key`].
///
/// ```compile_fail
/// # use bouncycastle_symmetric::chacha20_poly1305_aead::ChaCha20Poly1305Key;
/// # use bouncycastle_core::key_material::{KeyMaterial, KeyType};
/// # use bouncycastle_core::symmetric_key::{AEADDecryptionKey, FromKeyMaterial};
/// # use bouncycastle_core::traits::{SymmetricCipherDecryptor, SymmetricCipherEncryptor};
/// # let material = KeyMaterial::<32>::from_bytes_as_type(&[7; 32], KeyType::SymmetricCipherKey).unwrap();
/// # let key = ChaCha20Poly1305Key::from_key_material(&material).unwrap();
/// let mut dec = key.create_decryptor(&[0u8; 12]);
/// dec.do_encrypt_out(&[0u8; 4], &mut [0u8; 4]); // no such method on the decrypting type
/// ```
///
/// A worker borrows its key for `'k`, and cannot be cloned, since two copies of one encryptor
/// would encrypt two messages under one nonce:
///
/// ```compile_fail
/// # use bouncycastle_symmetric::chacha20_poly1305_aead::ChaCha20_Poly1305;
/// # use bouncycastle_symmetric::Encrypting;
/// fn cloneable<T: Clone>() {}
/// cloneable::<ChaCha20_Poly1305<'static, Encrypting>>();
/// ```
///
/// which compiles without its last line:
///
/// ```
/// # use bouncycastle_symmetric::chacha20_poly1305_aead::ChaCha20_Poly1305;
/// # use bouncycastle_symmetric::Encrypting;
/// fn cloneable<T: Clone>() {}
/// let _ = core::mem::size_of::<ChaCha20_Poly1305<'static, Encrypting>>();
/// ```
#[allow(non_camel_case_types)]
pub struct ChaCha20_Poly1305<'k, Dir> {
    // The data keystream, from block counter 1. Decrypting, it is RFC 8439 Sec 2.8's "ChaCha20
    // encryption function ... applied to the ciphertext": both directions are the same XOR.
    cipher: ChaCha20<'k, Dir>,
    // The one-time MAC in the same direction: generating the tag, or verifying it.
    mac: Poly1305<Dir>,
    aad_len: u64,
    data_len: u64,
    data_started: bool,
    // Decrypting only: the newest up to `TAG_LEN` bytes of ciphertext, not yet released because
    // they may be the inline tag. Ciphertext, so not a `Secret`; the encrypting side carries them
    // unused, as `GCMWorker` and `Ascon_AEAD128` do.
    held: [u8; TAG_LEN],
    held_len: usize,
    // Whether this worker still owes the wipe of the stack its calls have used: set on a worker
    // handed to a caller, cleared by the final. The in-place one-shots' worker never owes one,
    // since they wipe a frame of their own.
    wipe_owed: bool,
}

/// A worker dropped before its final wipes the stack as the final would have; what its calls left
/// lies below the frames they were made from, so this reaches it when the drop is no shallower.
impl<Dir> Drop for ChaCha20_Poly1305<'_, Dir> {
    #[inline(always)]
    fn drop(&mut self) {
        self.wipe_stack();
    }
}

impl<Dir> ChaCha20_Poly1305<'_, Dir> {
    /// The one wipe a caller's worker owes, of the stack below the calling frame.
    #[inline(always)]
    fn wipe_stack(&mut self) {
        if self.wipe_owed {
            wipe_stack_below::<WORKER_WIPED_STACK_WORDS>();
            self.wipe_owed = false;
        }
    }

    /// A final's `work` in a frame of its own, and then the wipe, from the frame the final was
    /// called from: the finals that come here are inlined, so that the wipe starts where the
    /// stack of the worker's earlier calls did.
    #[inline(always)]
    fn finish_and_wipe<R>(&mut self, work: impl FnOnce(&mut Self) -> R) -> R {
        #[inline(never)]
        fn own_frame<W, R>(worker: &mut W, work: impl FnOnce(&mut W) -> R) -> R {
            work(worker)
        }
        let result = own_frame(self, work);
        self.wipe_stack();
        result
    }
}

impl<Dir> Algorithm for ChaCha20_Poly1305<'_, Dir> {
    const ALG_NAME: &'static str = "ChaCha20-Poly1305";
    // The cipher key has 256-bit strength; authentication is limited by the 128-bit tag.
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_256bit;
}

/// The one-time MAC in either direction: its constructor and `do_update` are the generator's
/// and the verifier's, two traits' methods, and the code both directions share is generic over
/// `Dir`.
trait OneTimeMac {
    fn from_key(key: Poly1305Key) -> Self;
    fn absorb(&mut self, data: &[u8]);
}

impl OneTimeMac for Poly1305<Encrypting> {
    fn from_key(key: Poly1305Key) -> Self {
        key.into_generator()
    }

    fn absorb(&mut self, data: &[u8]) {
        self.do_update(data)
    }
}

impl OneTimeMac for Poly1305<Decrypting> {
    fn from_key(key: Poly1305Key) -> Self {
        key.into_verifier()
    }

    fn absorb(&mut self, data: &[u8]) {
        self.do_update(data)
    }
}

// The bound names a private trait: it is how the two directions share this block, and nothing a
// caller can satisfy or needs to, since `Dir` is only ever `Encrypting` or `Decrypting`.
#[allow(private_bounds)]
impl<'k, Dir> ChaCha20_Poly1305<'k, Dir>
where
    Poly1305<Dir>: OneTimeMac,
{
    /// The setup of both directions from the message's keystream at block counter 0.
    fn new(mut keystream: ChaCha20KeyStream<'k>) -> Self {
        // RFC 8439 Sec 2.8: the one-time key is the first 32 bytes of block 0 (Sec 2.6.1,
        // poly1305_key_gen), and the data is encrypted "with the initial counter set to 1".
        // Taking block 0 leaves the keystream at counter 1, so the same keystream carries the data.
        let mut block = Secret::new();
        // A derived one-time key, including the (possible) all-zero value. Key strength was
        // already enforced on the parent cipher key; no entropy heuristic applies here.
        let mac = Poly1305::from_key(key_from_bytes(poly1305_key_gen(&mut keystream, &mut block)));
        Self {
            cipher: stream_cipher_over(keystream),
            mac,
            aad_len: 0,
            data_len: 0,
            data_started: false,
            held: [0u8; TAG_LEN],
            held_len: 0,
            wipe_owed: false,
        }
    }

    /// As [`Self::new`], for a worker handed to a caller, which wipes the stack when it finishes
    /// or is dropped. Never inlined: what making the one-time key leaves then lies below the
    /// caller's frame, where that wipe reaches it.
    #[inline(never)]
    fn new_for_caller(keystream: ChaCha20KeyStream<'k>) -> Self {
        let mut worker = Self::new(keystream);
        worker.wipe_owed = true;
        worker
    }

    fn absorb_aad(&mut self, aad: &[u8]) -> Result<(), SymmetricCipherError> {
        // Ahead of the returns that reach neither the MAC nor the cipher, which ask too.
        crate::service_gate::assert_operational(Self::ALG_NAME);
        if aad.is_empty() {
            return Ok(());
        }
        if self.data_started {
            return Err(SymmetricCipherError::StateError(
                "AAD must precede ciphertext or plaintext",
            ));
        }
        let length = self
            .aad_len
            .checked_add(aad.len() as u64)
            .ok_or(SymmetricCipherError::StateError("ChaCha20-Poly1305 AAD length overflow"))?;
        self.mac.absorb(aad);
        self.aad_len = length;
        Ok(())
    }

    // The cipher started at counter 1 and has processed exactly `data_len` bytes, so this is its
    // own limit. Checking it here, before the MAC absorbs anything or the AAD phase ends, is what
    // keeps a refused call free of side effects.
    fn check_data_len(&self, length: usize) -> Result<(), SymmetricCipherError> {
        if length as u64 > MAX_MESSAGE_LEN - self.data_len {
            return Err(SymmetricCipherError::DataLimitExceeded);
        }
        Ok(())
    }

    fn start_data(&mut self) {
        if !self.data_started {
            self.mac.absorb(&[0u8; 15][..padding_len(self.aad_len)]);
            self.data_started = true;
        }
    }

    /// Absorbs the rest of RFC 8439 Sec 2.8's input into the MAC, the data's padding and the two
    /// lengths, leaving it ready for its final.
    fn finish_mac(&mut self, _token: &FinishToken) {
        self.start_data();
        self.mac.absorb(&[0u8; 15][..padding_len(self.data_len)]);
        self.mac.absorb(&self.aad_len.to_le_bytes());
        self.mac.absorb(&self.data_len.to_le_bytes());
    }
}

impl ChaCha20_Poly1305<'_, Encrypting> {
    fn finish_tag(&mut self, token: &FinishToken) -> [u8; TAG_LEN] {
        self.finish_mac(token);
        let mut tag = [0u8; TAG_LEN];
        self.mac.finish_mac_into(token, &mut tag);
        tag
    }

    fn encrypt_bytes(&mut self, data: &mut [u8]) -> Result<(), SymmetricCipherError> {
        // Every caller has already checked the length.
        self.start_data();
        self.cipher.do_encrypt_inplace(data)?;
        self.mac.do_update(data);
        self.data_len += data.len() as u64;
        Ok(())
    }

    /// A whole message encrypted where it lies, tag detached: the body of the key's
    /// [`AEADInPlaceEncryptionKey`] methods, on a worker nothing has been fed to. On an error
    /// `buf` is unchanged.
    fn encrypt_message_inplace(
        &mut self,
        token: &FinishToken,
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<[u8; TAG_LEN], SymmetricCipherError> {
        self.absorb_aad(aad)?;
        if !buf.is_empty() {
            self.check_data_len(buf.len())?;
            self.encrypt_bytes(buf)?;
        }
        Ok(self.finish_tag(token))
    }
}

impl ChaCha20_Poly1305<'_, Decrypting> {
    fn decrypt_bytes(&mut self, data: &mut [u8]) -> Result<(), SymmetricCipherError> {
        // Every caller has already checked the length, before copying anything.
        self.start_data();
        self.mac.do_update(data);
        self.cipher.do_decrypt_inplace(data)?;
        self.data_len += data.len() as u64;
        Ok(())
    }

    fn verify_tag(
        &mut self,
        token: &FinishToken,
        tag: &[u8; TAG_LEN],
    ) -> Result<(), SymmetricCipherError> {
        self.finish_mac(token);
        // Poly1305's finish_mac_verify compares in constant time.
        self.mac.finish_mac_verify(token, tag).map_err(|_| SymmetricCipherError::AEADTagCheckFailed)
    }

    /// A whole message decrypted where it lies and checked against `tag`: the body of the key's
    /// [`AEADInPlaceDecryptionKey`] method, on a worker nothing has been fed to. On any error
    /// `buf` is zeroized, since it may hold plaintext the tag has not vouched for.
    fn decrypt_message_inplace(
        &mut self,
        token: &FinishToken,
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<(), SymmetricCipherError> {
        let result = self.absorb_aad(aad).and_then(|()| {
            if !buf.is_empty() {
                self.check_data_len(buf.len())?;
                self.decrypt_bytes(buf)?;
            }
            self.verify_tag(token, tag)
        });
        if result.is_err() {
            buf.fill(0);
        }
        result
    }
}

fn padding_len(length: u64) -> usize {
    ((16 - (length & 15)) & 15) as usize
}

/// RFC 8439 Sec 2.6.1's `poly1305_key_gen`: block 0 of the message's keystream into `block`, whose
/// first 32 bytes are returned as the one-time key. Leaves `keystream` at counter 1.
fn poly1305_key_gen<'b>(
    keystream: &mut ChaCha20KeyStream<'_>,
    block: &'b mut Secret<[[u8; 64]; 1]>,
) -> &'b [u8; 32] {
    keystream.apply_blocks(&mut **block);
    // infallible: the slice is exactly the 32 bytes of the one-time key.
    block[0][..32].try_into().unwrap()
}

impl SymmetricCipherEncryptor<NONCE_LEN, TAG_LEN> for ChaCha20_Poly1305<'_, Encrypting> {
    fn do_encrypt_out_len(&self, input_len: usize) -> usize {
        input_len
    }

    fn do_encrypt_out(
        &mut self,
        plaintext: &[u8],
        ciphertext: &mut [u8],
    ) -> Result<usize, SymmetricCipherError> {
        #[cfg(feature = "fips")]
        crate::service_gate::assert_operational(Self::ALG_NAME);
        ciphertext.fill(0);
        // An empty call is a no-op that leaves the AAD phase open, the family's rule (see the
        // core trait's do_update_aad); data begins with its first byte.
        if plaintext.is_empty() {
            return Ok(0);
        }
        if ciphertext.len() < plaintext.len() {
            return Err(SymmetricCipherError::OutputBufferTooSmall(plaintext.len()));
        }
        self.check_data_len(plaintext.len())?;
        let out = &mut ciphertext[..plaintext.len()];
        out.copy_from_slice(plaintext);
        self.encrypt_bytes(out)?;
        Ok(plaintext.len())
    }

    #[inline(always)]
    fn finish_encrypt(
        &mut self,
        token: &FinishToken,
    ) -> Result<([u8; TAG_LEN], usize), SymmetricCipherError> {
        Ok((self.finish_and_wipe(|worker| worker.finish_tag(token)), TAG_LEN))
    }

    fn encrypt_out_len(plaintext_len: usize) -> usize {
        plaintext_len.saturating_add(TAG_LEN)
    }
}

impl AEADCipherEncryptor<NONCE_LEN, TAG_LEN, TAG_LEN> for ChaCha20_Poly1305<'_, Encrypting> {
    fn do_update_aad(&mut self, aad: &[u8]) -> Result<(), SymmetricCipherError> {
        self.absorb_aad(aad)
    }

    /// Nothing is ever held back to flush, so `ciphertext` is left zeroed.
    #[inline(always)]
    fn finish_encrypt_detached_into(
        &mut self,
        token: &FinishToken,
        ciphertext: &mut [u8; TAG_LEN],
    ) -> Result<(usize, [u8; TAG_LEN]), SymmetricCipherError> {
        ciphertext.fill(0);
        Ok((0, self.finish_and_wipe(|worker| worker.finish_tag(token))))
    }
}

impl SymmetricCipherDecryptor<NONCE_LEN, TAG_LEN> for ChaCha20_Poly1305<'_, Decrypting> {
    fn do_decrypt_out_len(&self, input_len: usize) -> usize {
        input_len.saturating_sub(TAG_LEN - self.held_len)
    }

    fn do_decrypt_out(
        &mut self,
        ciphertext: &[u8],
        plaintext: &mut [u8],
    ) -> Result<usize, SymmetricCipherError> {
        #[cfg(feature = "fips")]
        crate::service_gate::assert_operational(Self::ALG_NAME);
        plaintext.fill(0);
        // An empty call is a no-op that leaves the AAD phase open, as on the encrypting side. A
        // non-empty one ends it even when every byte is held back as a possible tag: those bytes
        // are ciphertext or tag, and AAD after them would be absorbed out of order.
        if ciphertext.is_empty() {
            return Ok(0);
        }
        let release = self.do_decrypt_out_len(ciphertext.len());
        if plaintext.len() < release {
            return Err(SymmetricCipherError::OutputBufferTooSmall(release));
        }
        self.check_data_len(release)?;
        let from_held = release.min(self.held_len);
        let from_input = release - from_held;
        let out = &mut plaintext[..release];
        out[..from_held].copy_from_slice(&self.held[..from_held]);
        out[from_held..].copy_from_slice(&ciphertext[..from_input]);
        self.decrypt_bytes(out)?;
        let kept = self.held_len - from_held;
        self.held.copy_within(from_held..self.held_len, 0);
        let new_len = kept + ciphertext.len() - from_input;
        self.held[kept..new_len].copy_from_slice(&ciphertext[from_input..]);
        self.held_len = new_len;
        Ok(release)
    }

    #[inline(always)]
    fn finish_decrypt_into(
        &mut self,
        token: &FinishToken,
        out: &mut [u8; TAG_LEN],
    ) -> Result<usize, SymmetricCipherError> {
        // Asked here because a tag of the wrong length returns before the MAC is.
        crate::service_gate::assert_operational(Self::ALG_NAME);
        out.fill(0);
        if self.held_len != TAG_LEN {
            return Err(SymmetricCipherError::DecryptionFailed);
        }
        let tag = self.held;
        self.finish_and_wipe(|worker| worker.verify_tag(token, &tag))?;
        Ok(0)
    }

    fn decrypt_out_len(ciphertext_len: usize) -> usize {
        ciphertext_len.saturating_sub(TAG_LEN)
    }
}

impl AEADCipherDecryptor<NONCE_LEN, TAG_LEN, TAG_LEN> for ChaCha20_Poly1305<'_, Decrypting> {
    fn do_update_aad(&mut self, aad: &[u8]) -> Result<(), SymmetricCipherError> {
        self.absorb_aad(aad)
    }

    #[inline(always)]
    fn finish_decrypt_detached_into(
        &mut self,
        token: &FinishToken,
        tag: &[u8; TAG_LEN],
        plaintext: &mut [u8; TAG_LEN],
    ) -> Result<usize, SymmetricCipherError> {
        // Asked here because a message over the limit returns before the MAC or the cipher is.
        crate::service_gate::assert_operational(Self::ALG_NAME);
        plaintext.fill(0);
        let n = self.held_len;
        self.check_data_len(n)?;
        // Decrypted aside and copied out only once the tag verifies, so a failed check never
        // writes unauthenticated bytes to `plaintext`.
        let mut last: Secret<[u8; TAG_LEN]> = Secret::new();
        last[..n].copy_from_slice(&self.held[..n]);
        self.finish_and_wipe(|worker| {
            worker.decrypt_bytes(&mut last[..n])?;
            worker.verify_tag(token, tag)
        })?;
        plaintext[..n].copy_from_slice(&last[..n]);
        Ok(n)
    }
}

/// A ChaCha20-Poly1305 key: the 256-bit key of RFC 8439 Sec 2.8, validated once, from which the
/// encryptor and decryptor for each message are made. Built through [`FromKeyMaterial`] from
/// material tagged [`KeyType::SymmetricCipherKey`] of 256-bit strength. The key words live in a
/// `Secret`, zeroized on drop; there is no `Debug` and no way to read them back. Two keys compare
/// equal exactly when their material does, in constant time.
#[derive(Clone)]
pub struct ChaCha20Poly1305Key {
    // The key as a ChaCha20 key, which is what it is (RFC 8439 Sec 2.8).
    key: ChaCha20Key,
}

// The ChaCha20 key's equality, which is constant time.
impl PartialEq for ChaCha20Poly1305Key {
    fn eq(&self, other: &Self) -> bool {
        self.key == other.key
    }
}

impl Eq for ChaCha20Poly1305Key {}

impl FromKeyMaterial<KEY_LEN> for ChaCha20Poly1305Key {
    const KEY_TYPE: KeyType = KeyType::SymmetricCipherKey;

    /// # Errors
    /// As [`ChaCha20Key`]'s.
    fn from_key_material(key: &KeyMaterial<KEY_LEN>) -> Result<Self, SymmetricCipherError> {
        // FIPS 140-3: the module-wide gate, before any check of the key and above the wiped
        // frame; `ChaCha20Key::from_key_material_unwiped` asks none.
        crate::service_gate::admit_key()?;
        in_wiped_frame::<KEY_WIPED_STACK_WORDS, _>(|| {
            Ok(Self { key: ChaCha20Key::from_key_material_unwiped(key, false)? })
        })
    }

    /// As [`ChaCha20Key`]'s.
    fn from_key_material_allow_weak(
        key: &KeyMaterial<KEY_LEN>,
    ) -> Result<Self, SymmetricCipherError> {
        // FIPS 140-3: the module-wide gate, before any check of the key and above the wiped
        // frame; `ChaCha20Key::from_key_material_unwiped` asks none.
        crate::service_gate::admit_key()?;
        in_wiped_frame::<KEY_WIPED_STACK_WORDS, _>(|| {
            Ok(Self { key: ChaCha20Key::from_key_material_unwiped(key, true)? })
        })
    }
}

impl KeyStrength for ChaCha20Poly1305Key {
    fn security_strength(&self) -> SecurityStrength {
        self.key.security_strength()
    }
}

impl AEADEncryptionKey<KEY_LEN, NONCE_LEN, TAG_LEN, TAG_LEN> for ChaCha20Poly1305Key {
    type Encryptor<'k>
        = ChaCha20_Poly1305<'k, Encrypting>
    where
        Self: 'k;

    fn create_encryptor<'k>(
        &'k self,
        rng: &mut dyn RNG,
    ) -> Result<([u8; NONCE_LEN], Self::Encryptor<'k>), SymmetricCipherError> {
        // FIPS 140-3: before the draw.
        crate::service_gate::assert_operational(ChaCha20_Poly1305::<Encrypting>::ALG_NAME);
        let nonce = rng.next_array::<NONCE_LEN>()?;
        Ok((nonce, ChaCha20_Poly1305::new_for_caller(keystream_at(&self.key, &nonce, 0))))
    }

    /// Under a nonce the caller supplies, who takes on the obligation that it never repeat under
    /// this key: RFC 8439 Sec 2.8's nonce is "different for each invocation with the same key".
    fn create_encryptor_nonce<'k>(&'k self, nonce: &[u8; NONCE_LEN]) -> Self::Encryptor<'k> {
        ChaCha20_Poly1305::new_for_caller(keystream_at(&self.key, nonce, 0))
    }

    // The one-shots are the trait's own, run over `OneShotKey` in one wiped frame each.

    fn encrypt_out(
        &self,
        rng: &mut dyn RNG,
        aad: &[u8],
        plaintext: &[u8],
        ciphertext: &mut [u8],
    ) -> Result<([u8; NONCE_LEN], usize), SymmetricCipherError> {
        in_wiped_frame::<WIPED_STACK_WORDS, _>(|| {
            OneShotKey(&self.key).encrypt_out(rng, aad, plaintext, ciphertext)
        })
    }

    fn encrypt_detached_out(
        &self,
        rng: &mut dyn RNG,
        aad: &[u8],
        plaintext: &[u8],
        ciphertext: &mut [u8],
    ) -> Result<([u8; NONCE_LEN], usize, [u8; TAG_LEN]), SymmetricCipherError> {
        in_wiped_frame::<WIPED_STACK_WORDS, _>(|| {
            OneShotKey(&self.key).encrypt_detached_out(rng, aad, plaintext, ciphertext)
        })
    }

    fn encrypt_nonce_out(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
        ciphertext: &mut [u8],
    ) -> Result<usize, SymmetricCipherError> {
        in_wiped_frame::<WIPED_STACK_WORDS, _>(|| {
            OneShotKey(&self.key).encrypt_nonce_out(nonce, aad, plaintext, ciphertext)
        })
    }

    fn encrypt_detached_nonce_out(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
        ciphertext: &mut [u8],
    ) -> Result<(usize, [u8; TAG_LEN]), SymmetricCipherError> {
        in_wiped_frame::<WIPED_STACK_WORDS, _>(|| {
            OneShotKey(&self.key).encrypt_detached_nonce_out(nonce, aad, plaintext, ciphertext)
        })
    }
}

impl AEADDecryptionKey<KEY_LEN, NONCE_LEN, TAG_LEN, TAG_LEN> for ChaCha20Poly1305Key {
    type Decryptor<'k>
        = ChaCha20_Poly1305<'k, Decrypting>
    where
        Self: 'k;

    fn create_decryptor<'k>(&'k self, nonce: &[u8; NONCE_LEN]) -> Self::Decryptor<'k> {
        ChaCha20_Poly1305::new_for_caller(keystream_at(&self.key, nonce, 0))
    }

    fn decrypt_out(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        ciphertext: &[u8],
        plaintext: &mut [u8],
    ) -> Result<usize, SymmetricCipherError> {
        in_wiped_frame::<WIPED_STACK_WORDS, _>(|| {
            OneShotKey(&self.key).decrypt_out(nonce, aad, ciphertext, plaintext)
        })
    }

    fn decrypt_detached_out(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        ciphertext: &[u8],
        tag: &[u8; TAG_LEN],
        plaintext: &mut [u8],
    ) -> Result<usize, SymmetricCipherError> {
        in_wiped_frame::<WIPED_STACK_WORDS, _>(|| {
            OneShotKey(&self.key).decrypt_detached_out(nonce, aad, ciphertext, tag, plaintext)
        })
    }
}

/// The key as the one-shots use it inside their wiped frame: its workers owe no wipe of their
/// own, and its one-shots are the traits' provided ones.
struct OneShotKey<'a>(&'a ChaCha20Key);

impl AEADEncryptionKey<KEY_LEN, NONCE_LEN, TAG_LEN, TAG_LEN> for OneShotKey<'_> {
    type Encryptor<'k>
        = ChaCha20_Poly1305<'k, Encrypting>
    where
        Self: 'k;

    fn create_encryptor<'k>(
        &'k self,
        rng: &mut dyn RNG,
    ) -> Result<([u8; NONCE_LEN], Self::Encryptor<'k>), SymmetricCipherError> {
        // FIPS 140-3: before the draw.
        crate::service_gate::assert_operational(ChaCha20_Poly1305::<Encrypting>::ALG_NAME);
        let nonce = rng.next_array::<NONCE_LEN>()?;
        Ok((nonce, self.create_encryptor_nonce(&nonce)))
    }

    fn create_encryptor_nonce<'k>(&'k self, nonce: &[u8; NONCE_LEN]) -> Self::Encryptor<'k> {
        ChaCha20_Poly1305::new(keystream_at(self.0, nonce, 0))
    }
}

impl AEADDecryptionKey<KEY_LEN, NONCE_LEN, TAG_LEN, TAG_LEN> for OneShotKey<'_> {
    type Decryptor<'k>
        = ChaCha20_Poly1305<'k, Decrypting>
    where
        Self: 'k;

    fn create_decryptor<'k>(&'k self, nonce: &[u8; NONCE_LEN]) -> Self::Decryptor<'k> {
        ChaCha20_Poly1305::new(keystream_at(self.0, nonce, 0))
    }
}

impl AEADInPlaceEncryptionKey<KEY_LEN, NONCE_LEN, TAG_LEN> for ChaCha20Poly1305Key {
    fn encrypt_detached_inplace(
        &self,
        rng: &mut dyn RNG,
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<([u8; NONCE_LEN], usize, [u8; TAG_LEN]), SymmetricCipherError> {
        // FIPS 140-3: before the draw.
        crate::service_gate::assert_operational(ChaCha20_Poly1305::<Encrypting>::ALG_NAME);
        let nonce = rng.next_array::<NONCE_LEN>()?;
        let (written, tag) = self.encrypt_detached_inplace_nonce(&nonce, aad, buf)?;
        Ok((nonce, written, tag))
    }

    fn encrypt_detached_inplace_nonce(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<(usize, [u8; TAG_LEN]), SymmetricCipherError> {
        in_wiped_frame::<WIPED_STACK_WORDS, _>(|| {
            let mut enc = ChaCha20_Poly1305::<Encrypting>::new(keystream_at(&self.key, nonce, 0));
            let tag = enc.encrypt_message_inplace(&finish_token(), aad, buf)?;
            Ok((buf.len(), tag))
        })
    }
}

impl AEADInPlaceDecryptionKey<KEY_LEN, NONCE_LEN, TAG_LEN> for ChaCha20Poly1305Key {
    fn decrypt_detached_inplace(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<usize, SymmetricCipherError> {
        in_wiped_frame::<WIPED_STACK_WORDS, _>(|| {
            let mut dec = ChaCha20_Poly1305::<Decrypting>::new(keystream_at(&self.key, nonce, 0));
            dec.decrypt_message_inplace(&finish_token(), aad, buf, tag)
        })?;
        Ok(buf.len())
    }
}

#[cfg(test)]
mod tests {
    //! The message and AAD length limits. Reaching them through the public API means processing
    //! 256 GiB of data, or 2^64 bytes of AAD, so these position the private state next to the
    //! boundary instead: the "cannot be tested from integration tests" case QUALITY_AND_STYLE.md
    //! carves out for unit tests.

    use super::*;

    fn key() -> ChaCha20Key {
        let material =
            KeyMaterial::<KEY_LEN>::from_bytes_as_type(&[7; 32], KeyType::SymmetricCipherKey);
        ChaCha20Key::from_key_material(&material.unwrap()).unwrap()
    }

    fn fresh<Dir>(key: &ChaCha20Key) -> ChaCha20_Poly1305<'_, Dir>
    where
        Poly1305<Dir>: OneTimeMac,
    {
        ChaCha20_Poly1305::new(keystream_at(key, &[9; 12], 0))
    }

    /// One block of data left: the keystream at its last counter, and `data_len` to match.
    fn near_limit<Dir>(key: &ChaCha20Key) -> ChaCha20_Poly1305<'_, Dir>
    where
        Poly1305<Dir>: OneTimeMac,
    {
        let mut cipher = fresh(key);
        // `check_data_len` relies on MAX_MESSAGE_LEN being exactly the data keystream's capacity.
        assert_eq!(cipher.cipher.keystream().remaining_blocks() * 64, MAX_MESSAGE_LEN);
        cipher.cipher = stream_cipher_over(keystream_at(key, &[9; 12], u32::MAX));
        cipher.data_len = MAX_MESSAGE_LEN - 64;
        cipher
    }

    #[test]
    fn encryption_limit_errors_leave_state_and_output_untouched() {
        let key = key();
        let mut enc = near_limit::<Encrypting>(&key);
        let mut out = [0xa5; 65];
        assert!(matches!(
            enc.do_encrypt_out(&[0; 65], &mut out),
            Err(SymmetricCipherError::DataLimitExceeded)
        ));
        assert_eq!(out, [0; 65], "a refused call zeroizes its output buffer");
        assert!(!enc.data_started);
        enc.do_update_aad(b"aad").unwrap();
        enc.do_encrypt_out(&[0; 63], &mut out[..63]).unwrap();
        assert_eq!(MAX_MESSAGE_LEN - enc.data_len, 1);
        let mut short = [0xa5; 2];
        assert!(matches!(
            enc.do_encrypt_out(&[0; 2], &mut short),
            Err(SymmetricCipherError::DataLimitExceeded)
        ));
        assert_eq!(short, [0; 2]);
        enc.do_encrypt_out(&[0], &mut out[63..64]).unwrap();
        assert_eq!(enc.data_len, MAX_MESSAGE_LEN);
        enc.do_encrypt_out(&[], &mut []).unwrap();
        let mut reference = near_limit::<Encrypting>(&key);
        reference.do_update_aad(b"aad").unwrap();
        let mut expected = [0; 64];
        reference.do_encrypt_out(&[0; 64], &mut expected).unwrap();
        assert_eq!(out[..64], expected);
        assert_eq!(enc.do_encrypt_final().unwrap(), reference.do_encrypt_final().unwrap());
    }

    #[test]
    fn inline_decryption_allows_the_last_ciphertext_block_plus_tag() {
        let key = key();
        let mut enc = near_limit::<Encrypting>(&key);
        let mut inline = [0; 80];
        enc.do_encrypt_out(&[0x42; 64], &mut inline[..64]).unwrap();
        inline[64..].copy_from_slice(&enc.do_encrypt_final().unwrap());
        let mut dec = near_limit::<Decrypting>(&key);
        let mut out = [0xa5; 65];
        assert!(matches!(
            dec.do_decrypt_out(&[0; 81], &mut out),
            Err(SymmetricCipherError::DataLimitExceeded)
        ));
        assert_eq!(out, [0; 65], "a refused call zeroizes its output buffer");
        assert_eq!(dec.held_len, 0);
        assert!(!dec.data_started);
        assert_eq!(dec.do_decrypt_out(&inline, &mut out).unwrap(), 64);
        assert_eq!(dec.data_len, MAX_MESSAGE_LEN);
        assert_eq!(dec.do_decrypt_final().unwrap().len(), 0);
        assert_eq!(&out[..64], &[0x42; 64]);
        assert_eq!(out[64], 0, "bytes past the returned count are zero");
    }

    #[test]
    fn detached_final_checks_the_limit_and_clears_its_buffer() {
        let key = key();
        let mut dec = near_limit::<Decrypting>(&key);
        // The update must reserve a possible inline tag. Only detached finalization can know
        // that these extra 16 bytes are actually ciphertext exceeding the counter limit.
        dec.do_decrypt_out(&[0; 80], &mut [0; 64]).unwrap();
        let mut out = [0xa5; 16];
        assert!(matches!(
            dec.do_decrypt_final_detached_out(&[0; 16], &mut out),
            Err(SymmetricCipherError::DataLimitExceeded)
        ));
        assert_eq!(out, [0; 16]);
    }

    #[test]
    fn aad_length_overflow_is_rejected_before_absorption() {
        let key = key();
        let mut cipher = fresh::<Encrypting>(&key);
        let mut reference = fresh::<Encrypting>(&key);
        cipher.aad_len = u64::MAX - 1;
        reference.aad_len = u64::MAX - 1;
        assert!(matches!(cipher.absorb_aad(&[1, 2]), Err(SymmetricCipherError::StateError(_))));
        assert_eq!(cipher.aad_len, u64::MAX - 1);
        cipher.absorb_aad(&[1]).unwrap();
        reference.absorb_aad(&[1]).unwrap();
        cipher.absorb_aad(&[]).unwrap();
        assert_eq!(cipher.aad_len, u64::MAX);
        assert_eq!(cipher.do_encrypt_final().unwrap(), reference.do_encrypt_final().unwrap());
    }
}
