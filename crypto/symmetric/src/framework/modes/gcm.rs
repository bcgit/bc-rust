//! Galois/Counter Mode (NIST SP 800-38D), the authenticated encryption mode built from CTR
//! and the GHASH universal hash.
//!
//! # Nonce and Tag
//!
//! [`GCMWorker`] fixes the nonce at 96 bits (12 bytes, [`GCM_NONCE_LEN`]): SP 800-38D Sec 5.2.1.1
//! recommends that implementations "restrict support to the length of 96 bits", and the other IV
//! lengths are not implemented. The nonce is drawn from the RNG the key is given, or supplied
//! through the `_nonce` forms, which put its uniqueness on the caller.
//!
//! The tag length is a const generic `TAG_LEN`, checked at compile time to lie in `12..=16` bytes
//! (96, 104, 112, 120 or 128 bits -- Sec 5.2.1.2's five recommended values). The 32- and 64-bit tags
//! Sec 5.2.1.2 permits "for certain applications" (Appendix C) are not supported.
//!
//! # Usage Examples
//!
//! [`GCMWorker`] is the worker a mode-bound key hands out -- [`GCM`] on a key type such as
//! `bouncycastle_symmetric::aes::AES128Key<GCM>`, whose AEAD role traits carry the one-shots -- and it
//! implements [`AEADCipherEncryptor`] / [`AEADCipherDecryptor`] with `FINAL_LEN = TAG_LEN`, and the
//! [`SymmetricCipherEncryptor`] / [`SymmetricCipherDecryptor`] traits they extend. The key holds a
//! [`GCMKeyState`] and starts each message from it; over the toy permutation the key is the test
//! [`BlockCipherKey`](crate::BlockCipherKey), as it is for AES.
//!
//! Through the SymmetricCipher methods there is no additional associated data (aad), and the tag
//! is inlined into the ciphertext as `ciphertext || tag`:
//!
//! ```
//! # mod toy { include!("../../../tests/common/toy_block_cipher.rs"); }
//! # use toy::ToyBlockCipher;
//! use bouncycastle_symmetric::BlockCipherKey;
//! use bouncycastle_core::errors::SymmetricCipherError;
//! use bouncycastle_core::key_material::{KeyMaterial128, KeyType};
//! use bouncycastle_symmetric::modes::GCM;
//! use bouncycastle_symmetric::prelude::*;
//! use bouncycastle_rng::HashDRBG_SHA512;
//!
//! let material = KeyMaterial128::from_bytes_as_type(&[0x42; 16], KeyType::SymmetricCipherKey)
//!     .expect("a 16-byte symmetric cipher key");
//! let key = BlockCipherKey::<ToyBlockCipher, GCM>::from_key_material(&material).expect("a valid key");
//! let plaintext: [u8; 16] = *b"attack at dawn!!";
//!
//! let (nonce, mut enc) =
//!     key.create_encryptor(&mut HashDRBG_SHA512::new_from_os()).expect("nonce draw");
//! let mut ciphertext = vec![0u8; 16 + 16];
//! let n = enc.do_encrypt_out(&plaintext, &mut ciphertext).expect("encrypt");
//! let tag = enc.do_encrypt_final().expect("the tag");
//! ciphertext[n..].copy_from_slice(&tag);
//!
//! let open = |ct: &[u8]| -> Result<Vec<u8>, SymmetricCipherError> {
//!     let mut dec = key.create_decryptor(&nonce);
//!     let mut pt = vec![0u8; ct.len()];
//!     let n = dec.do_decrypt_out(ct, &mut pt)?;
//!     let mut last = [0u8; 16];
//!     let last_len = dec.do_decrypt_final_out(&mut last)?;
//!     pt.truncate(n);
//!     pt.extend_from_slice(&last[..last_len]);
//!     Ok(pt)
//! };
//! assert_eq!(open(&ciphertext).expect("decrypt"), plaintext);
//!
//! // A tampered ciphertext will be caught by the tag
//! let mut tampered_ct = ciphertext.clone();
//! tampered_ct[1] ^= 0xFF;
//! assert_eq!(open(&tampered_ct).unwrap_err(), SymmetricCipherError::AEADTagCheckFailed);
//! ```
//!
//! The AEADCipher methods provide the AEAD-specific functionality, including accepting the aad,
//! and the `_detached` finals handle the tag separately, instead of inlined into the ciphertext.
//! The aad must be supplied before any plaintext or ciphertext; attempting to call
//! `do_update_aad()` after a `do_encrypt()` will result in a [`SymmetricCipherError::StateError`].
//!
//! ```
//! # mod toy { include!("../../../tests/common/toy_block_cipher.rs"); }
//! # use toy::ToyBlockCipher;
//! use bouncycastle_symmetric::BlockCipherKey;
//! use bouncycastle_core::key_material::{KeyMaterial, KeyType};
//! use bouncycastle_core::traits::{
//!     AEADCipherDecryptor, AEADCipherEncryptor, SymmetricCipherDecryptor, SymmetricCipherEncryptor,
//! };
//! use bouncycastle_core::symmetric_key::{AEADDecryptionKey, AEADEncryptionKey, FromKeyMaterial};
//! use bouncycastle_symmetric::modes::GCM;
//! use bouncycastle_rng::HashDRBG_SHA512;
//!
//! let material = KeyMaterial::<16>::from_bytes_as_type(&[0x07; 16], KeyType::SymmetricCipherKey)
//!     .expect("a 16-byte symmetric cipher key");
//! let key = BlockCipherKey::<ToyBlockCipher, GCM>::from_key_material(&material).expect("a valid key");
//! let aad = b"some associated data";
//! let message = b"a message that streams in over more than one call";
//!
//! let (nonce, mut enc) = key.create_encryptor(&mut HashDRBG_SHA512::new_from_os()).unwrap();
//! enc.do_update_aad(aad).unwrap();
//! let mut ct = vec![0u8; message.len()];
//! enc.do_encrypt_out(message, &mut ct).unwrap();
//! let (_, tag) = enc.do_encrypt_final_detached_out(&mut [0u8; 16]).unwrap();
//!
//! let mut dec = key.create_decryptor(&nonce);
//! dec.do_update_aad(aad).unwrap();
//! let mut pt = vec![0u8; ct.len()];
//! let written = dec.do_decrypt_out(&ct, &mut pt).unwrap();
//! let mut last = [0u8; 16];
//! let last_len = dec.do_decrypt_final_detached_out(&tag, &mut last).unwrap();
//! pt.truncate(written);
//! pt.extend_from_slice(&last[..last_len]);
//! assert_eq!(pt, message);
//! ```
//!
//! The same with an inline tag:
//!
//! ```
//! # mod toy { include!("../../../tests/common/toy_block_cipher.rs"); }
//! # use toy::ToyBlockCipher;
//! use bouncycastle_symmetric::BlockCipherKey;
//! use bouncycastle_core::key_material::{KeyMaterial, KeyType};
//! use bouncycastle_core::traits::{
//!     AEADCipherDecryptor, AEADCipherEncryptor, SymmetricCipherDecryptor, SymmetricCipherEncryptor,
//! };
//! use bouncycastle_core::symmetric_key::{AEADDecryptionKey, AEADEncryptionKey, FromKeyMaterial};
//! use bouncycastle_symmetric::modes::GCM;
//! use bouncycastle_rng::HashDRBG_SHA512;
//!
//! let material = KeyMaterial::<16>::from_bytes_as_type(&[0x07; 16], KeyType::SymmetricCipherKey)
//!     .expect("a 16-byte symmetric cipher key");
//! let key = BlockCipherKey::<ToyBlockCipher, GCM>::from_key_material(&material).expect("a valid key");
//! let aad = b"some associated data";
//! let message = b"a message that streams in over more than one call";
//!
//! let (nonce, mut enc) = key.create_encryptor(&mut HashDRBG_SHA512::new_from_os()).unwrap();
//! enc.do_update_aad(aad).unwrap();
//! let mut ct = vec![0u8; message.len()];
//! enc.do_encrypt_out(message, &mut ct).unwrap();
//! let tag_block = enc.do_encrypt_final().unwrap();
//! ct.extend_from_slice(&tag_block);
//!
//! let mut dec = key.create_decryptor(&nonce);
//! dec.do_update_aad(aad).unwrap();
//! let mut pt = vec![0u8; ct.len()];
//! let written = dec.do_decrypt_out(&ct, &mut pt).unwrap();
//! let mut last = [0u8; 16];
//! let last_len = dec.do_decrypt_final_out(&mut last).unwrap();
//! pt.truncate(written + last_len);
//! assert_eq!(pt, message);
//! ```
//!
//! A decryptor that learns the aad only after the ciphertext, as a reader of CMS
//! authenticated-enveloped-data does, gives all of it to
//! [`GCMWorker::do_decrypt_final_detached_late_aad_out`] in place of `do_update_aad`.
//!
//! # 🚨 Security Considerations 🚨
//!
//! ## Nonce uniqueness
//!
//! As with all symmetric cipher modes, repeated key and nonce for multiple messages is catastrophic
//! for security, which is why the key's `create_encryptor` draws the nonce from the caller's RNG.
//! The forms that take a supplied nonce, `create_encryptor_nonce` and the `_nonce` one-shots on
//! the key, leave uniqueness to the caller.
//!
//! ## Invocation limit
//!
//! NIST SP 800-38D Sec 8.3:
//!
//! > "the total number of invocations of the authenticated encryption function shall not exceed 2^32
//! > ... with the given key."
//!
//! This is a caller obligation this type cannot enforce across calls; rotate the key well
//!   before 2^32 messages.
//!
//! ## Forgery probability and failed-verification limits
//!
//! Appendix B: a targeted forgery over
//!   `n` blocks of AAD and ciphertext succeeds with probability about `n / 2^t`, and each success
//!   leaks information about `H`; "the system or protocol that implements GCM should monitor and, if
//!   necessary, limit the number of unsuccessful verification attempts for each key."
//!
//! ## Streaming decryption releases plaintext before the tag is checked
//!
//! [`SymmetricCipherDecryptor::do_decrypt_out`] hands back plaintext as it goes, which is
//! unauthenticated until the tag has been checked after the final block.
//! It is the application's responsibility not to take any action on the decrypted plaintext until
//! the end of the ciphertext has been reached, and the `do_decrypt_final` /
//! `do_decrypt_final_detached` succeeds.
//!
//! The one-shots (`decrypt_out`, `decrypt_detached_out`, `decrypt_out`) zeroize their
//! output buffer when the tag check fails, so nothing is released on failure.
//!
//! * **GMAC is GCM with no plaintext** (Sec 5.2): [`GMACWorker`](crate::modes::gmac) is this type fed
//!   only AAD, with the plaintext-free API.
//!
//! ## The stack
//!
//! The block function and GHASH leave `H`, key stream and round-key words in dead stack frames.
//! An in-place one-shot wipes the stack it used once for the message, and each call of a worker
//! wipes its own, so a one-shot from one buffer to another, which runs a worker, wipes two or
//! three times. The wipes are sized for this crate's ciphers in x86-64 and arm64 release builds and
//! checked by `dev_scripts/check_symmetric_stack.sh`; a key's construction is not wiped, and a
//! worker moved into a by-value final leaves its state where it was moved from.

use crate::modes::CTRWorker;
use crate::modes::ModeNames;
use crate::modes::hazmat::ctr_key_stream::CTRKeyStream;
use crate::{Decrypting, Direction, Encrypting};
use bouncycastle_core::errors::SymmetricCipherError;
use bouncycastle_core::hazmat::{
    AEADDecryptMode, AEADEncryptMode, AEADInPlaceDecryptMode, AEADInPlaceEncryptMode,
    BlockPermutation, ElectronicCodeBook, KeyStream, Mode, finish_token,
};
use bouncycastle_core::key_material::KeyType;
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{
    AEADCipherDecryptor, AEADCipherEncryptor, Algorithm, FinishToken, RNG, StreamCipherDecryptor,
    StreamCipherEncryptor, SymmetricCipherDecryptor, SymmetricCipherEncryptor,
};
use bouncycastle_utils::ct::ct_eq_bytes;
use bouncycastle_utils::secret::Secret;
use bouncycastle_utils::stack_wipe::in_wiped_frame;
use core::marker::PhantomData;
use ghash::{Ghash, GhashPowers};

/// The nonce (IV) length this type uses: 96 bits, SP 800-38D Sec 5.2.1.1's recommended length.
pub const GCM_NONCE_LEN: usize = 12;

/// Sec 5.2.1.1's `len(A) <= 2^64 - 1` bits, in bytes.
const MAX_AAD_LEN: u64 = (1 << 61) - 1;

/// Sec 5.2.1.1's `len(P) <= 2^39 - 256` bits, in bytes: the `2^32 - 2` counter blocks left once
/// `J0` and `inc32(J0)` are taken, which is also where the keystream runs out.
const MAX_DATA_LEN: u64 = (1 << 36) - 32;

/// How much stack an in-place one-shot overwrites when it returns, in 64-bit words: what it
/// leaves below its frame is `H` as the multiplier takes it apart, `CIPH_K(J0)`, GHASH's `Y_i`
/// and, for the ciphers that leave it, the key stream. In the x86-64 release build 160 words
/// clear every cipher (144 leave 54 bytes under ARIA), on rustc 1.88, 1.100 and 1.97-nightly, by
/// `dev_scripts/check_symmetric_stack.sh` with the wipe's margin taken out. On arm64 rustc 1.100
/// goes no deeper, and 1.88 leaves ARIA's residue 76 bytes past 160 words, so at most 170 clear
/// it there; this is over a quarter more than that.
const WIPED_STACK_WORDS: usize = 220;

/// The same for one call of a worker: 144 words clear every cipher (128 leave 43 bytes under
/// ARIA) on x86-64 and, by the same 76 bytes, at most 154 on arm64.
const WORKER_WIPED_STACK_WORDS: usize = 200;

/// What [`ModeNames::gcm_round_keys`] is called with. Its type has no path outside the crate, so
/// that method can be neither called nor given a body of its own there: a permutation of
/// another crate's keeps the provided `None`, and its GCM and CTR the portable steps.
///
/// ```compile_fail,E0603
/// use bouncycastle_symmetric::modes::{ModeNames, gcm};
///
/// struct Foreign;
/// impl ModeNames for Foreign {
///     const CBC_ALG_NAME: &'static str = "";
///     const CCM_ALG_NAME: &'static str = "";
///     const CFB_ALG_NAME: &'static str = "";
///     const CFB8_ALG_NAME: &'static str = "";
///     const CMAC_ALG_NAME: &'static str = "";
///     const CTR_ALG_NAME: &'static str = "";
///     const ECB_ALG_NAME: &'static str = "";
///     const GCM_ALG_NAME: &'static str = "";
///     const GMAC_ALG_NAME: &'static str = "";
///     const OFB_ALG_NAME: &'static str = "";
///     fn gcm_round_keys(&self, _: &gcm::KernelToken) -> Option<gcm::GCMRoundKeys<'_>> {
///         None
///     }
/// }
/// ```
#[cfg(all(
    feature = "asm",
    any(
        all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon",
            any(
                target_feature = "aes",
                target_os = "linux",
                target_os = "android",
                target_os = "macos",
                target_os = "ios",
                target_os = "windows"
            )
        ),
        all(target_arch = "x86_64", not(target_env = "sgx"))
    )
))]
mod kernel_token {
    /// See [`KernelToken`](super::KernelToken).
    pub struct KernelToken(());

    impl KernelToken {
        pub(crate) const fn new() -> Self {
            Self(())
        }
    }
}
#[cfg(all(
    feature = "asm",
    any(
        all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon",
            any(
                target_feature = "aes",
                target_os = "linux",
                target_os = "android",
                target_os = "macos",
                target_os = "ios",
                target_os = "windows"
            )
        ),
        all(target_arch = "x86_64", not(target_env = "sgx"))
    )
))]
pub(crate) use kernel_token::KernelToken;

#[cfg(all(
    feature = "asm",
    any(
        all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon",
            any(
                target_feature = "aes",
                target_os = "linux",
                target_os = "android",
                target_os = "macos",
                target_os = "ios",
                target_os = "windows"
            )
        ),
        all(target_arch = "x86_64", not(target_env = "sgx"))
    )
))]
#[doc(hidden)]
#[derive(Clone, Copy)]
/// The round keys of an AES engine on the CPU's AES instructions, with the engine's CPU proof, as
/// [`ModeNames::gcm_round_keys`] hands them to [`GCMWorker`] for the fused bulk loops and to CTR's
/// keystream. Opaque: it is made only by the AES engine, and its one use is to pick the kernel for
/// the key size.
pub struct GCMRoundKeys<'a>(
    RoundKeysRef<'a>,
    crate::asm::Aes,
    #[allow(dead_code, reason = "zero bytes in place of padding, never read")] [u8; ROUND_KEYS_PAD],
);

/// Zero bytes where [`GCMRoundKeys`]' layout would otherwise have padding after the CPU proof:
/// seven on x86-64, where the proof is one byte, none on AArch64, where it is zero-sized.
/// Padding is not written when a value is made, so a copy of the proof would carry whatever the
/// compiler's load brought with it from beside the proof in the engine, the round keys.
#[cfg(all(
    feature = "asm",
    any(
        all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon",
            any(
                target_feature = "aes",
                target_os = "linux",
                target_os = "android",
                target_os = "macos",
                target_os = "ios",
                target_os = "windows"
            )
        ),
        all(target_arch = "x86_64", not(target_env = "sgx"))
    )
))]
const ROUND_KEYS_PAD: usize = {
    let align = align_of::<RoundKeysRef<'static>>();
    (align - size_of::<crate::asm::Aes>() % align) % align
};

#[cfg(all(
    feature = "asm",
    any(
        all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon",
            any(
                target_feature = "aes",
                target_os = "linux",
                target_os = "android",
                target_os = "macos",
                target_os = "ios",
                target_os = "windows"
            )
        ),
        all(target_arch = "x86_64", not(target_env = "sgx"))
    )
))]
const _: () = assert!(
    size_of::<GCMRoundKeys<'static>>()
        == size_of::<RoundKeysRef<'static>>() + size_of::<crate::asm::Aes>() + ROUND_KEYS_PAD,
    "GCMRoundKeys has padding"
);

#[cfg(all(
    feature = "asm",
    any(
        all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon",
            any(
                target_feature = "aes",
                target_os = "linux",
                target_os = "android",
                target_os = "macos",
                target_os = "ios",
                target_os = "windows"
            )
        ),
        all(target_arch = "x86_64", not(target_env = "sgx"))
    )
))]
#[derive(Clone, Copy)]
enum RoundKeysRef<'a> {
    Aes128(&'a [[u8; 16]; 11]),
    Aes192(&'a [[u8; 16]; 13]),
    Aes256(&'a [[u8; 16]; 15]),
}

#[cfg(all(
    feature = "asm",
    any(
        all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon",
            any(
                target_feature = "aes",
                target_os = "linux",
                target_os = "android",
                target_os = "macos",
                target_os = "ios",
                target_os = "windows"
            )
        ),
        all(target_arch = "x86_64", not(target_env = "sgx"))
    )
))]
impl<'a> GCMRoundKeys<'a> {
    /// AES-128's `w`.
    pub(crate) fn aes128(w: &'a [[u8; 16]; 11], cx: crate::asm::Aes) -> Self {
        Self(RoundKeysRef::Aes128(w), cx, [0; ROUND_KEYS_PAD])
    }

    /// AES-192's `w`.
    pub(crate) fn aes192(w: &'a [[u8; 16]; 13], cx: crate::asm::Aes) -> Self {
        Self(RoundKeysRef::Aes192(w), cx, [0; ROUND_KEYS_PAD])
    }

    /// AES-256's `w`.
    pub(crate) fn aes256(w: &'a [[u8; 16]; 15], cx: crate::asm::Aes) -> Self {
        Self(RoundKeysRef::Aes256(w), cx, [0; ROUND_KEYS_PAD])
    }

    /// CTR's keystream for the counter blocks `iv + first`, `iv + first + 1`, ... XORed into
    /// `blocks` in place, through the CPU proof the engine holds; see `crate::asm::Aes`'s
    /// `ctr_xor`. The caller keeps `first + blocks.len()` inside its counter field.
    pub(in crate::framework::modes) fn ctr_xor(
        self,
        iv: &[u8; 16],
        first: u64,
        blocks: &mut [[u8; 16]],
    ) {
        match self.0 {
            RoundKeysRef::Aes128(w) => self.1.ctr_xor(w, iv, first, blocks),
            RoundKeysRef::Aes192(w) => self.1.ctr_xor(w, iv, first, blocks),
            RoundKeysRef::Aes256(w) => self.1.ctr_xor(w, iv, first, blocks),
        }
    }

    /// The eight-block fused kernel for this key size, in the direction `encrypting` says, in
    /// the hand-interleaved form when `interleaved` (see [`Ghash::fused`] for which caller takes
    /// which).
    // The kernel's arguments, plus the proof, the direction and the form.
    #[allow(clippy::too_many_arguments)]
    fn run8(
        self,
        cx: crate::asm::Aes,
        encrypting: bool,
        interleaved: bool,
        nonce: &[u8; 12],
        first: u32,
        h: &[[crate::asm::Power; 4]; 2],
        y: &mut [u64; 2],
        groups: &mut [[[u8; 16]; 8]],
    ) {
        match self.0 {
            RoundKeysRef::Aes128(w) => {
                run8_with(cx, w, encrypting, interleaved, nonce, first, h, y, groups)
            }
            RoundKeysRef::Aes192(w) => {
                run8_with(cx, w, encrypting, interleaved, nonce, first, h, y, groups)
            }
            RoundKeysRef::Aes256(w) => {
                run8_with(cx, w, encrypting, interleaved, nonce, first, h, y, groups)
            }
        }
    }

    /// `B` blocks through the forward cipher, for the single-shot path's last counter blocks and
    /// `CIPH_K(J0)`.
    fn encrypt_blocks<const B: usize>(self, cx: crate::asm::Aes, blocks: &mut [[u8; 16]; B]) {
        match self.0 {
            RoundKeysRef::Aes128(w) => cx.encrypt_blocks(w, blocks),
            RoundKeysRef::Aes192(w) => cx.encrypt_blocks(w, blocks),
            RoundKeysRef::Aes256(w) => cx.encrypt_blocks(w, blocks),
        }
    }

    /// The four-block fused kernel for this key size, in the direction `encrypting` says.
    // The kernel's arguments, plus the proof and the direction.
    #[allow(clippy::too_many_arguments)]
    fn run4(
        self,
        cx: crate::asm::Aes,
        encrypting: bool,
        nonce: &[u8; 12],
        first: u32,
        h: &[crate::asm::Power; 4],
        y: &mut [u64; 2],
        groups: &mut [[[u8; 16]; 4]],
    ) {
        match (self.0, encrypting) {
            (RoundKeysRef::Aes128(w), true) => cx.gcm_encrypt4(w, nonce, first, h, y, groups),
            (RoundKeysRef::Aes192(w), true) => cx.gcm_encrypt4(w, nonce, first, h, y, groups),
            (RoundKeysRef::Aes256(w), true) => cx.gcm_encrypt4(w, nonce, first, h, y, groups),
            (RoundKeysRef::Aes128(w), false) => cx.gcm_decrypt4(w, nonce, first, h, y, groups),
            (RoundKeysRef::Aes192(w), false) => cx.gcm_decrypt4(w, nonce, first, h, y, groups),
            (RoundKeysRef::Aes256(w), false) => cx.gcm_decrypt4(w, nonce, first, h, y, groups),
        }
    }

    /// The one- to three-block fused kernel for this key size, in the direction `encrypting` says.
    // The kernel's arguments, plus the proof and the direction.
    #[allow(clippy::too_many_arguments)]
    fn run_tail<const B: usize>(
        self,
        cx: crate::asm::Aes,
        encrypting: bool,
        nonce: &[u8; 12],
        first: u32,
        h: &[crate::asm::Power; 4],
        y: &mut [u64; 2],
        blocks: &mut [[u8; 16]; B],
    ) {
        match (self.0, encrypting) {
            (RoundKeysRef::Aes128(w), true) => cx.gcm_encrypt_tail(w, nonce, first, h, y, blocks),
            (RoundKeysRef::Aes192(w), true) => cx.gcm_encrypt_tail(w, nonce, first, h, y, blocks),
            (RoundKeysRef::Aes256(w), true) => cx.gcm_encrypt_tail(w, nonce, first, h, y, blocks),
            (RoundKeysRef::Aes128(w), false) => cx.gcm_decrypt_tail(w, nonce, first, h, y, blocks),
            (RoundKeysRef::Aes192(w), false) => cx.gcm_decrypt_tail(w, nonce, first, h, y, blocks),
            (RoundKeysRef::Aes256(w), false) => cx.gcm_decrypt_tail(w, nonce, first, h, y, blocks),
        }
    }

    /// The sixteen-block fused kernel for this key size, in the direction `encrypting` says: on
    /// x86-64 only, where the key keeps `H` to `H^16`.
    // The kernel's arguments, plus the proof and the direction.
    #[cfg(target_arch = "x86_64")]
    #[allow(clippy::too_many_arguments)]
    fn run16(
        self,
        cx: crate::asm::Aes,
        encrypting: bool,
        nonce: &[u8; 12],
        first: u32,
        h: &[[crate::asm::Power; 4]; 4],
        y: &mut [u64; 2],
        groups: &mut [[[u8; 16]; 16]],
    ) {
        match (self.0, encrypting) {
            (RoundKeysRef::Aes128(w), true) => cx.gcm_encrypt16(w, nonce, first, h, y, groups),
            (RoundKeysRef::Aes192(w), true) => cx.gcm_encrypt16(w, nonce, first, h, y, groups),
            (RoundKeysRef::Aes256(w), true) => cx.gcm_encrypt16(w, nonce, first, h, y, groups),
            (RoundKeysRef::Aes128(w), false) => cx.gcm_decrypt16(w, nonce, first, h, y, groups),
            (RoundKeysRef::Aes192(w), false) => cx.gcm_decrypt16(w, nonce, first, h, y, groups),
            (RoundKeysRef::Aes256(w), false) => cx.gcm_decrypt16(w, nonce, first, h, y, groups),
        }
    }
}

#[cfg(all(
    feature = "asm",
    any(
        all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon",
            any(
                target_feature = "aes",
                target_os = "linux",
                target_os = "android",
                target_os = "macos",
                target_os = "ios",
                target_os = "windows"
            )
        ),
        all(target_arch = "x86_64", not(target_env = "sgx"))
    )
))]
/// [`GCMRoundKeys::run8`] for one key size's schedule `w`.
// The kernel's arguments, plus the proof, the direction and the form.
#[allow(clippy::too_many_arguments)]
fn run8_with<const N: usize>(
    cx: crate::asm::Aes,
    w: &[[u8; 16]; N],
    encrypting: bool,
    interleaved: bool,
    nonce: &[u8; 12],
    first: u32,
    h: &[[crate::asm::Power; 4]; 2],
    y: &mut [u64; 2],
    groups: &mut [[[u8; 16]; 8]],
) {
    match (encrypting, interleaved) {
        (true, false) => cx.gcm_encrypt8(w, nonce, first, h, y, groups),
        (true, true) => cx.gcm_encrypt8_interleaved(w, nonce, first, h, y, groups),
        (false, false) => cx.gcm_decrypt8(w, nonce, first, h, y, groups),
        (false, true) => cx.gcm_decrypt8_interleaved(w, nonce, first, h, y, groups),
    }
}

/// The GCM mode type: the `M` of a mode-bound key such as `AES128Key<GCM>`. `GCM` is GCM with
/// the full 128-bit tag; `GCM<12>` and so on select a shorter tag, within the `12..=16` byte range
/// [`GCMWorker`] accepts. The [`Mode`] and AEAD mode-trait impls below are generic over any
/// [`BlockPermutation`] with a 128-bit block, so a permutation module's key type needs nothing of
/// its own.
pub struct GCM<const TAG_LEN: usize = 16>;

impl<P, const TAG_LEN: usize> Mode<P> for GCM<TAG_LEN>
where
    P: BlockPermutation<16> + ModeNames + Clone,
{
    type KeyState = GCMKeyState<P>;
    const KEY_TYPE: KeyType = KeyType::SymmetricCipherKey;
    const ALG_NAME: &'static str = P::GCM_ALG_NAME;

    fn key_state(perm: P, _strength: SecurityStrength) -> Self::KeyState {
        // FIPS 140-3: the hash subkey is a block enciphered, over whatever permutation.
        perm.assert_operational();
        GCMKeyState::new(perm)
    }
}

impl<P, const KEY_LEN: usize, const TAG_LEN: usize>
    AEADEncryptMode<P, KEY_LEN, GCM_NONCE_LEN, TAG_LEN, TAG_LEN> for GCM<TAG_LEN>
where
    P: ElectronicCodeBook<KEY_LEN, 16> + ModeNames + Clone,
{
    type Encryptor<'k>
        = GCMWorker<'k, P, Encrypting, TAG_LEN>
    where
        P: 'k;

    fn encrypt_init<'k>(
        state: &'k Self::KeyState,
        rng: &mut dyn RNG,
    ) -> Result<([u8; GCM_NONCE_LEN], Self::Encryptor<'k>), SymmetricCipherError> {
        state.assert_operational();
        #[cfg(feature = "fips")]
        crate::service_gate::admit_mode()?;
        GCMWorker::<P, Encrypting, TAG_LEN>::from_key_state(state, rng)
    }

    fn encrypt_init_nonce<'k>(
        state: &'k Self::KeyState,
        nonce: &[u8; GCM_NONCE_LEN],
    ) -> Self::Encryptor<'k> {
        state.assert_operational();
        #[cfg(feature = "fips")]
        crate::service_gate::require(P::ALG_NAME);
        GCMWorker::<P, Encrypting, TAG_LEN>::from_key_state_nonce(state, nonce)
    }
}

impl<P, const KEY_LEN: usize, const TAG_LEN: usize>
    AEADDecryptMode<P, KEY_LEN, GCM_NONCE_LEN, TAG_LEN, TAG_LEN> for GCM<TAG_LEN>
where
    P: ElectronicCodeBook<KEY_LEN, 16> + ModeNames + Clone,
{
    type Decryptor<'k>
        = GCMWorker<'k, P, Decrypting, TAG_LEN>
    where
        P: 'k;

    fn decrypt_init<'k>(
        state: &'k Self::KeyState,
        nonce: &[u8; GCM_NONCE_LEN],
    ) -> Self::Decryptor<'k> {
        state.assert_operational();
        #[cfg(feature = "fips")]
        crate::service_gate::require(P::ALG_NAME);
        GCMWorker::<P, Decrypting, TAG_LEN>::from_key_state(state, nonce)
    }
}

impl<P, const KEY_LEN: usize, const TAG_LEN: usize>
    AEADInPlaceEncryptMode<P, KEY_LEN, GCM_NONCE_LEN, TAG_LEN> for GCM<TAG_LEN>
where
    P: ElectronicCodeBook<KEY_LEN, 16> + ModeNames + Clone,
{
    fn encrypt_detached_inplace(
        state: &Self::KeyState,
        rng: &mut dyn RNG,
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<([u8; GCM_NONCE_LEN], usize, [u8; TAG_LEN]), SymmetricCipherError> {
        state.assert_operational();
        #[cfg(feature = "fips")]
        crate::service_gate::admit_mode()?;
        let nonce = crate::modes::iv::random_iv::<GCM_NONCE_LEN>(rng)?;
        let (written, tag) = Self::encrypt_detached_inplace_nonce(state, &nonce, aad, buf)?;
        Ok((nonce, written, tag))
    }

    fn encrypt_detached_inplace_nonce(
        state: &Self::KeyState,
        nonce: &[u8; GCM_NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<(usize, [u8; TAG_LEN]), SymmetricCipherError> {
        state.assert_operational();
        #[cfg(feature = "fips")]
        crate::service_gate::admit_mode()?;
        in_wiped_frame::<WIPED_STACK_WORDS, _>(|| {
            #[cfg(all(
                feature = "asm",
                any(
                    all(
                        target_arch = "aarch64",
                        target_endian = "little",
                        target_feature = "neon",
                        any(
                            target_feature = "aes",
                            target_os = "linux",
                            target_os = "android",
                            target_os = "macos",
                            target_os = "ios",
                            target_os = "windows"
                        )
                    ),
                    all(target_arch = "x86_64", not(target_env = "sgx"))
                )
            ))]
            if let Some(round_keys) = state.perm.gcm_round_keys(&KernelToken::new())
                && let Some(cx) = state.powers.aes()
            {
                GCMWorker::<P, Encrypting, TAG_LEN>::check_shape();
                let mut full: Secret<[u8; 16]> = Secret::new();
                whole_message(state, round_keys, cx, nonce, aad, buf, true, &mut full)?;
                let mut tag = [0u8; TAG_LEN];
                tag.copy_from_slice(&full[..TAG_LEN]);
                return Ok((buf.len(), tag));
            }
            let mut enc = GCMWorker::<P, Encrypting, TAG_LEN>::setup_from_state(state, *nonce);
            enc.absorb_aad_unwiped(aad)?;
            enc.encrypt_inplace(buf)?;
            Ok((buf.len(), enc.finish_unwiped(&finish_token())))
        })
    }
}

impl<P, const KEY_LEN: usize, const TAG_LEN: usize>
    AEADInPlaceDecryptMode<P, KEY_LEN, GCM_NONCE_LEN, TAG_LEN> for GCM<TAG_LEN>
where
    P: ElectronicCodeBook<KEY_LEN, 16> + ModeNames + Clone,
{
    fn decrypt_detached_inplace(
        state: &Self::KeyState,
        nonce: &[u8; GCM_NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<usize, SymmetricCipherError> {
        state.assert_operational();
        #[cfg(feature = "fips")]
        crate::service_gate::admit_mode()?;
        let result = in_wiped_frame::<WIPED_STACK_WORDS, _>(|| {
            // Either route compares the tag in constant time.
            #[cfg(all(
                feature = "asm",
                any(
                    all(
                        target_arch = "aarch64",
                        target_endian = "little",
                        target_feature = "neon",
                        any(
                            target_feature = "aes",
                            target_os = "linux",
                            target_os = "android",
                            target_os = "macos",
                            target_os = "ios",
                            target_os = "windows"
                        )
                    ),
                    all(target_arch = "x86_64", not(target_env = "sgx"))
                )
            ))]
            if let Some(round_keys) = state.perm.gcm_round_keys(&KernelToken::new())
                && let Some(cx) = state.powers.aes()
            {
                GCMWorker::<P, Decrypting, TAG_LEN>::check_shape();
                let mut full: Secret<[u8; 16]> = Secret::new();
                whole_message(state, round_keys, cx, nonce, aad, buf, false, &mut full)?;
                return if ct_eq_bytes(&full[..TAG_LEN], tag) {
                    Ok(())
                } else {
                    Err(SymmetricCipherError::AEADTagCheckFailed)
                };
            }
            let mut dec = GCMWorker::<P, Decrypting, TAG_LEN>::setup_from_state(state, *nonce);
            dec.absorb_aad_unwiped(aad)?;
            dec.decrypt_inplace(buf)?;
            dec.finish_unwiped(&finish_token(), tag)
        });
        // The plaintext was written into `buf` before the tag could be checked.
        if let Err(e) = result {
            buf.fill(0);
            return Err(e);
        }
        Ok(buf.len())
    }
}

/// GCM over a whole message in place (Algorithms 4 and 5), for the single-shot calls when the
/// permutation is AES on the CPU's instructions: the AAD through GHASH's four-block fold, the
/// whole groups of eight and four blocks through [`Ghash::fused`], then the rest -- fewer than
/// four blocks, the last of them perhaps partial -- with `CIPH_K(J0)` in one AES call of four
/// or eight blocks, then the length block. `encrypting` says which side of the XOR is
/// ciphertext, the side GHASH takes. Writes `S ⊕ CIPH_K(J0)`, the untruncated tag, to `out`.
///
/// # Errors
/// The worker's limits, checked before anything is processed: AAD longer than Sec 5.2.1.1's
/// `2^64 - 1` bits is [`SymmetricCipherError::StateError`], data longer than its `2^39 - 256`
/// bits [`SymmetricCipherError::DataLimitExceeded`].
#[cfg(all(
    feature = "asm",
    any(
        all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon",
            any(
                target_feature = "aes",
                target_os = "linux",
                target_os = "android",
                target_os = "macos",
                target_os = "ios",
                target_os = "windows"
            )
        ),
        all(target_arch = "x86_64", not(target_env = "sgx"))
    )
))]
// The message and its parts, plus the key's round keys, the proof and the direction.
#[allow(clippy::too_many_arguments)]
fn whole_message<P, const KEY_LEN: usize>(
    state: &GCMKeyState<P>,
    round_keys: GCMRoundKeys<'_>,
    cx: crate::asm::Aes,
    nonce: &[u8; GCM_NONCE_LEN],
    aad: &[u8],
    buf: &mut [u8],
    encrypting: bool,
    out: &mut Secret<[u8; 16]>,
) -> Result<(), SymmetricCipherError>
where
    P: ElectronicCodeBook<KEY_LEN, 16>,
{
    if aad.len() as u64 > MAX_AAD_LEN {
        return Err(SymmetricCipherError::StateError(
            "GCM: additional authenticated data longer than SP 800-38D Sec 5.2.1.1's 2^64 - 1 bits",
        ));
    }
    if buf.len() as u64 > MAX_DATA_LEN {
        return Err(SymmetricCipherError::DataLimitExceeded);
    }
    // The kernels make no block call of the permutation's, so its check is made here.
    state.perm.assert_operational();

    let mut ghash = Ghash::new(&state.h, &state.powers);
    ghash.update(aad);
    ghash.pad_to_block();

    // Step 3 / step 4: GCTR from inc32(J0), whose counter field is 2.
    let (aad_bits, data_bits) = (aad.len() as u64 * 8, buf.len() as u64 * 8);
    let (blocks, _) = buf.as_chunks_mut::<16>();
    let done = ghash.fused(round_keys, nonce, 2, blocks, encrypting, false);
    let rest = &mut buf[done * 16..];

    // `CIPH_K(J0)` first, then the counter blocks of the rest: at most four after the groups.
    // `done` is below 2^32 by the length check, and the counter is `inc32`'s, modulo 2^32.
    let mut ks: Secret<[[u8; 16]; 8]> = Secret::new();
    let first = (done as u32).wrapping_add(2);
    for (i, block) in ks.iter_mut().enumerate() {
        block[..GCM_NONCE_LEN].copy_from_slice(nonce);
        let counter = if i == 0 { 1 } else { first.wrapping_add(i as u32 - 1) };
        block[GCM_NONCE_LEN..].copy_from_slice(&counter.to_be_bytes());
    }
    if rest.len() <= 3 * 16 {
        let four = ks.first_chunk_mut::<4>().expect("eight blocks hold four");
        round_keys.encrypt_blocks(cx, four);
    } else {
        round_keys.encrypt_blocks(cx, &mut ks);
    }
    // Steps 5 and 6: the rest of the ciphertext, the `0^u` padding and the length block in one
    // fold (Algorithm 2 over at most five blocks), then the mask. Decryption hashes the ciphertext
    // before the XOR, so that fold does not wait on the keystream.
    if !encrypting {
        ghash.finish_tail(&finish_token(), rest, aad_bits, data_bits, out);
    }
    for (b, k) in rest.iter_mut().zip(ks[1..].as_flattened()) {
        *b ^= k;
    }
    if encrypting {
        ghash.finish_tail(&finish_token(), rest, aad_bits, data_bits, out);
    }
    for (o, m) in out.iter_mut().zip(ks[0].iter()) {
        *o ^= m;
    }
    Ok(())
}

/// What a GCM key keeps per key: the keyed permutation, the hash subkey `H = CIPH_K(0^128)`
/// (SP 800-38D Algorithm 4 step 1) and, where GHASH runs on the CPU's carry-less multiply, its
/// powers to `H^8`, all derived once here rather than once per message. It is the `KeyState` of
/// [`GCM`] over any permutation, built and consumed through the mode impls; a key object reaches
/// it only to resume a suspended worker.
pub struct GCMKeyState<P> {
    perm: P,
    h: Secret<[u8; 16]>,
    /// `H`'s powers and the CPU proof for the hardware path, derived from `h` (no field of its own
    /// on a build without that path).
    powers: GhashPowers,
}

const _: () = {
    let () = GCMKeyState::<crate::aes::hazmat::AES128Internal>::NO_PADDING;
    let () = GCMKeyState::<crate::aes::hazmat::AES192Internal>::NO_PADDING;
    let () = GCMKeyState::<crate::aes::hazmat::AES256Internal>::NO_PADDING;
    let () = GCMKeyState::<crate::aria::hazmat::ARIA128Internal>::NO_PADDING;
    let () = GCMKeyState::<crate::aria::hazmat::ARIA192Internal>::NO_PADDING;
    let () = GCMKeyState::<crate::aria::hazmat::ARIA256Internal>::NO_PADDING;
    let () = GCMKeyState::<crate::sm4::hazmat::SM4Internal>::NO_PADDING;
};

// Camellia's schedule has an alignment of eight, so its GCM state does too and is left out
// above; it has no padding of its own.
const _: () = {
    use crate::camellia::hazmat::{Camellia128Internal, Camellia192Internal, Camellia256Internal};
    assert!(
        size_of::<GCMKeyState<Camellia128Internal>>()
            == size_of::<Camellia128Internal>()
                + size_of::<Secret<[u8; 16]>>()
                + size_of::<GhashPowers>()
            && size_of::<GCMKeyState<Camellia192Internal>>()
                == size_of::<Camellia192Internal>()
                    + size_of::<Secret<[u8; 16]>>()
                    + size_of::<GhashPowers>()
            && size_of::<GCMKeyState<Camellia256Internal>>()
                == size_of::<Camellia256Internal>()
                    + size_of::<Secret<[u8; 16]>>()
                    + size_of::<GhashPowers>(),
        "GCMKeyState has padding"
    );
};

impl<P: Clone> Clone for GCMKeyState<P> {
    // Never inlined, so that the copy is written where it is returned to: a clone inlined into
    // a key's builds the fields in a frame of that function's before moving them, and nothing
    // wipes the frame.
    #[inline(never)]
    fn clone(&self) -> Self {
        Self { perm: self.perm.clone(), h: self.h.clone(), powers: self.powers.clone() }
    }
}

// The permutation and `H` are compared (the powers are derived from `H`), joined with `&` rather
// than `&&` so that the time taken does not say which of them differed. `P`'s equality is expected
// to be constant-time, as a keyed permutation's must be; `H`'s is `Secret`'s.
impl<P: PartialEq> PartialEq for GCMKeyState<P> {
    fn eq(&self, other: &Self) -> bool {
        (self.perm == other.perm) & (self.h == other.h)
    }
}

impl<P: Eq> Eq for GCMKeyState<P> {}

impl<P> GCMKeyState<P> {
    /// The permutation, `H` and the powers, with nothing between or after them, and an
    /// alignment of at most four, which divides the eight bytes the strength `BlockCipherKey`
    /// keeps beside the state is filled out to; evaluated below for each permutation the
    /// hardware GHASH serves whose own alignment is at most four.
    // rustc 1.88 does not count a use from a `const _` item.
    #[allow(dead_code)]
    const NO_PADDING: () = assert!(
        size_of::<Self>()
            == size_of::<P>() + size_of::<Secret<[u8; 16]>>() + size_of::<GhashPowers>()
            && align_of::<Self>() <= 4,
        "GCMKeyState has padding"
    );

    /// The permutation's `BlockPermutation::assert_operational`, for [`GCM`]'s and
    /// [`GMAC`](super::GMAC)'s mode impls, which make a worker over this state.
    #[inline]
    pub(in crate::framework::modes) fn assert_operational(&self)
    where
        P: BlockPermutation<16>,
    {
        self.perm.assert_operational();
    }

    /// Derives `H` from `perm`. GHASH runs on the CPU proof of `perm`'s engine where it has
    /// one, so that a key's AES and its GHASH are on the same tier, and on the crate's own
    /// otherwise.
    pub(in crate::framework::modes) fn new(perm: P) -> Self
    where
        P: BlockPermutation<16> + ModeNames,
    {
        // Encrypted in place inside a `Secret` so that `H` is never held in an unzeroized stack
        // array (Sec 5.3; Appendix A on what `H` gives an attacker).
        let mut h: Secret<[u8; 16]> = Secret::new();
        perm.encrypt_block(&mut h);
        #[cfg(all(
            feature = "asm",
            any(
                all(
                    target_arch = "aarch64",
                    target_endian = "little",
                    target_feature = "neon",
                    any(
                        target_feature = "aes",
                        target_os = "linux",
                        target_os = "android",
                        target_os = "macos",
                        target_os = "ios",
                        target_os = "windows"
                    )
                ),
                all(target_arch = "x86_64", not(target_env = "sgx"))
            )
        ))]
        let powers = match perm.gcm_round_keys(&KernelToken::new()) {
            Some(keys) => GhashPowers::with_proof(&h, Some(keys.1)),
            None => GhashPowers::new(&h),
        };
        #[cfg(not(all(
            feature = "asm",
            any(
                all(
                    target_arch = "aarch64",
                    target_endian = "little",
                    target_feature = "neon",
                    any(
                        target_feature = "aes",
                        target_os = "linux",
                        target_os = "android",
                        target_os = "macos",
                        target_os = "ios",
                        target_os = "windows"
                    )
                ),
                all(target_arch = "x86_64", not(target_env = "sgx"))
            )
        )))]
        let powers = GhashPowers::new(&h);
        Self { perm, h, powers }
    }
}

/// Which category of bytes `GCMWorker` is currently absorbing into GHASH: additional authenticated data,
/// or plaintext/ciphertext. AAD is only accepted in the first phase (SP 800-38D Algorithm 4 absorbs
/// `A` before `C`); the transition also pads the AAD to a block boundary (the `0^v` of step 5).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Aad,
    Data,
}

/// Galois/Counter Mode over any [`ElectronicCodeBook`] permutation, direction typed as
/// [`Encrypting`] / [`Decrypting`]. See the module docs for the two APIs this type exposes and
/// [`GCM_NONCE_LEN`] / `TAG_LEN` for what is fixed and what is chosen. A worker borrows the key
/// state it was made from for `'k`: the schedule and `H` stay in the key.
pub struct GCMWorker<'k, P, Dir, const TAG_LEN: usize>
where
    P: BlockPermutation<16> + ModeNames,
{
    /// `GCTR_K(inc32(J0), .)`: Algorithm 4 step 3 / Algorithm 5 step 4, started at counter 2 (see
    /// [`GCMWorker::setup`]).
    ctr: CTRWorker<'k, P, Dir, 16, GCM_NONCE_LEN>,
    /// `GHASH_H` over `A || 0^v || C || 0^u`, Algorithm 4/5 step 5/6.
    ghash: Ghash<'k>,
    /// `len(A)` in bytes so far; converted to bits at [`GCMWorker::tag_block`].
    aad_len: u64,
    /// `len(C)` in bytes so far; converted to bits at [`GCMWorker::tag_block`].
    data_len: u64,
    phase: Phase,
    /// The last up to `TAG_LEN` bytes of ciphertext seen by [`SymmetricCipherDecryptor::do_decrypt_out`]
    /// but not yet released, because they might be the tag. Meaningful only on the `Decrypting`
    /// side; kept on both directions rather than splitting the struct by `Dir` -- seeded random
    /// bytes are indistinguishable from a design that carries them deliberately, so this trades
    /// `TAG_LEN` bytes of unused state on the encryptor for one struct definition instead of two.
    tail: Secret<[u8; TAG_LEN]>,
    /// How many bytes of `tail` are meaningful, `0..=TAG_LEN`.
    tail_len: usize,
    /// The permutation's round keys for the fused bulk loops, where it is AES on the Crypto
    /// Extensions ([`ModeNames::gcm_round_keys`]); `None` keeps every block on the separate CTR
    /// and GHASH steps.
    #[cfg(all(
        feature = "asm",
        any(
            all(
                target_arch = "aarch64",
                target_endian = "little",
                target_feature = "neon",
                any(
                    target_feature = "aes",
                    target_os = "linux",
                    target_os = "android",
                    target_os = "macos",
                    target_os = "ios",
                    target_os = "windows"
                )
            ),
            all(target_arch = "x86_64", not(target_env = "sgx"))
        )
    ))]
    round_keys: Option<GCMRoundKeys<'k>>,
    _dir: PhantomData<Dir>,
}

impl<'k, P, Dir, const TAG_LEN: usize> GCMWorker<'k, P, Dir, TAG_LEN>
where
    P: BlockPermutation<16> + ModeNames,
    Dir: Direction,
{
    /// The compile-time shape check: `TAG_LEN` must be one of Sec 5.2.1.2's five recommended tag
    /// lengths in bytes (96, 104, 112, 120, 128 bits -- Appendix C's 32- and 64-bit tags are a
    /// documented non-goal; see the module docs). Called from every constructor.
    #[inline]
    fn check_shape() {
        const {
            assert!(
                TAG_LEN >= 12 && TAG_LEN <= 16,
                "GCM tag length must be 12..=16 bytes (96, 104, 112, 120 or 128 bits), \
                 SP 800-38D Sec 5.2.1.2"
            );
        };
    }

    /// The permutation's `BlockPermutation::assert_operational`: the first statement of every
    /// step that takes in or gives out data.
    #[inline]
    fn assert_operational(&self) {
        self.ctr.keystream().assert_operational();
    }

    /// Algorithm 4 steps 2 and 3, over a key state that already holds step 1's `H`, which the
    /// worker borrows for `'k`. Nothing here depends on the key: the first block call is the
    /// first of the key stream, or the tag's.
    fn setup_from_state(state: &'k GCMKeyState<P>, nonce: [u8; GCM_NONCE_LEN]) -> Self {
        Self::check_shape();
        let GCMKeyState { perm, h, powers } = state;

        // Step 3's inc32(J0): J0 = IV || 0^31 || 1 (step 2, the len(IV) = 96 branch, the only
        // one this type implements), so inc32(J0) has counter field 2.
        let ctr = CTRWorker::from_keystream(CTRKeyStream::start_at(perm, nonce, 2));

        Self {
            ctr,
            ghash: Ghash::new(h, powers),
            aad_len: 0,
            data_len: 0,
            phase: Phase::Aad,
            tail: Secret::new(),
            tail_len: 0,
            #[cfg(all(
                feature = "asm",
                any(
                    all(
                        target_arch = "aarch64",
                        target_endian = "little",
                        target_feature = "neon",
                        any(
                            target_feature = "aes",
                            target_os = "linux",
                            target_os = "android",
                            target_os = "macos",
                            target_os = "ios",
                            target_os = "windows"
                        )
                    ),
                    all(target_arch = "x86_64", not(target_env = "sgx"))
                )
            ))]
            round_keys: perm.gcm_round_keys(&KernelToken::new()),
            _dir: PhantomData,
        }
    }

    /// Absorbs additional authenticated data: the body of both directions'
    /// `AEADCipher*::do_update_aad`. Any number of calls before the first `do_update_out`; a
    /// non-empty call after data has started is [`SymmetricCipherError::StateError`] (Algorithm 4
    /// absorbs `A` before `C` in one GHASH pass, D4). Empty AAD is always a no-op.
    pub(in crate::framework::modes) fn absorb_aad(
        &mut self,
        aad: &[u8],
    ) -> Result<(), SymmetricCipherError> {
        // Ahead of the shortcut: a step that only buffers stops too.
        self.assert_operational();
        // Bytes that only wait for the rest of their block are multiplied by nothing.
        if self.ghash.only_buffers(aad.len()) {
            return self.absorb_aad_unwiped(aad);
        }
        in_wiped_frame::<WORKER_WIPED_STACK_WORDS, _>(|| self.absorb_aad_unwiped(aad))
    }

    /// [`absorb_aad`](Self::absorb_aad) for a caller that wipes the stack under it.
    fn absorb_aad_unwiped(&mut self, aad: &[u8]) -> Result<(), SymmetricCipherError> {
        if self.phase == Phase::Data {
            if aad.is_empty() {
                return Ok(());
            }
            return Err(SymmetricCipherError::StateError(
                "GCM: additional authenticated data must be supplied before any plaintext or \
                 ciphertext (SP 800-38D Algorithm 4 absorbs A before C in one GHASH pass)",
            ));
        }
        self.aad_len = match self.aad_len.checked_add(aad.len() as u64) {
            Some(total) if total <= MAX_AAD_LEN => total,
            _ => {
                return Err(SymmetricCipherError::StateError(
                    "GCM: additional authenticated data longer than SP 800-38D Sec 5.2.1.1's \
                     2^64 - 1 bits",
                ));
            }
        };
        self.ghash.update(aad);
        Ok(())
    }

    /// `data_len` after `len` more bytes, if that is still within Sec 5.2.1.1's plaintext limit.
    fn data_len_after(&self, len: usize) -> Result<u64, SymmetricCipherError> {
        match self.data_len.checked_add(len as u64) {
            Some(total) if total <= MAX_DATA_LEN => Ok(total),
            _ => Err(SymmetricCipherError::DataLimitExceeded),
        }
    }

    /// Whether `len` more data bytes can be taken: within Sec 5.2.1.1's plaintext limit and the
    /// keystream left under this nonce. Both directions ask before they copy anything into an
    /// output buffer, so a refused call leaves the step's bytes zeroed rather than holding the
    /// caller's plaintext, and before they absorb anything, so it leaves the state untouched.
    fn accepts_data(&self, len: usize) -> Result<(), SymmetricCipherError> {
        self.data_len_after(len)?;
        self.ctr.accepts(len)
    }

    /// The AAD-to-data transition: pads the AAD to a block boundary (the `0^v` of step 5) the
    /// first time data arrives. A no-op on every later call.
    fn begin_data_if_needed(&mut self) {
        if self.phase == Phase::Aad {
            self.ghash.pad_to_block();
            self.phase = Phase::Data;
        }
    }

    /// Absorbs `data` -- always ciphertext, whichever direction is calling -- into GHASH and
    /// tracks its length. Shared by the encryptor (which calls this *after* GCTR has turned
    /// plaintext into ciphertext in place) and the decryptor (which calls this *before* GCTR turns
    /// the ciphertext back into plaintext): either way GHASH must see ciphertext, never plaintext.
    fn absorb_data(&mut self, data: &[u8]) -> Result<(), SymmetricCipherError> {
        // An empty call is a no-op that leaves the AAD phase open, the rule CCM and the AEAD
        // suite in the test framework hold the family to; data begins with its first byte.
        if data.is_empty() {
            return Ok(());
        }
        self.data_len = self.data_len_after(data.len())?;
        self.begin_data_if_needed();
        self.ghash.update(data);
        Ok(())
    }

    /// How many leading bytes of a call of `len` bytes to take the ordinary way so that the rest
    /// starts on a block boundary: the bytes that complete the partial block an earlier call left,
    /// when the fused kernels can take at least one four-block group after them. Zero otherwise.
    /// The keystream and GHASH are both `data_len` bytes into the data, so one boundary serves both.
    fn unaligned_head(&self, len: usize) -> usize {
        #[cfg(all(
            feature = "asm",
            any(
                all(
                    target_arch = "aarch64",
                    target_endian = "little",
                    target_feature = "neon",
                    any(
                        target_feature = "aes",
                        target_os = "linux",
                        target_os = "android",
                        target_os = "macos",
                        target_os = "ios",
                        target_os = "windows"
                    )
                ),
                all(target_arch = "x86_64", not(target_env = "sgx"))
            )
        ))]
        if self.round_keys.is_some() {
            let head = (16 - (self.data_len % 16) as usize) % 16;
            if len >= head + 16 {
                return head;
            }
        }
        let _ = len;
        0
    }

    /// The leading whole blocks of `data` through [`Ghash::fused`], which runs GCTR and GHASH on
    /// them in one pass, when the permutation has handed over its round keys and both the
    /// keystream and GHASH are at a block boundary. Returns how many bytes it did, a multiple of
    /// 64, and zero when it did nothing; the caller takes the rest through the ordinary path. The
    /// caller has checked the whole of `data` against the limits.
    fn fused_data(
        &mut self,
        data: &mut [u8],
        encrypting: bool,
    ) -> Result<usize, SymmetricCipherError> {
        #[cfg(all(
            feature = "asm",
            any(
                all(
                    target_arch = "aarch64",
                    target_endian = "little",
                    target_feature = "neon",
                    any(
                        target_feature = "aes",
                        target_os = "linux",
                        target_os = "android",
                        target_os = "macos",
                        target_os = "ios",
                        target_os = "windows"
                    )
                ),
                all(target_arch = "x86_64", not(target_env = "sgx"))
            )
        ))]
        if let Some(round_keys) = self.round_keys
            && data.len() >= 16
            && let Some(next) = self.ctr.next_whole_block()
            && let Ok(first) = u32::try_from(next)
        {
            // The AAD-to-data transition first, so GHASH is at a block boundary too.
            self.begin_data_if_needed();
            let nonce = *self.ctr.keystream().nonce();
            // The kernels make no block call of the permutation's, so its check is made here.
            self.ctr.keystream().assert_operational();
            let (blocks, _) = data.as_chunks_mut::<16>();
            // Below four blocks there is no group, and the remainder goes to the tail kernel.
            let mut done = if blocks.len() >= 4 {
                self.ghash.fused(round_keys, &nonce, first, blocks, encrypting, true)
            } else {
                0
            };
            // The one to three whole blocks after the groups, through the small fused kernel. The
            // groups' block count is below 2^32 (`first` fits, and the data limit is far below).
            if let Some(rest) = blocks.get_mut(done..)
                && let Ok(done32) = u32::try_from(done)
            {
                done += self.ghash.fused_tail(
                    round_keys,
                    &nonce,
                    first.wrapping_add(done32),
                    rest,
                    encrypting,
                );
            }
            self.ctr.skip_blocks(done as u64)?;
            let bytes = done * 16;
            self.data_len = self.data_len_after(bytes)?;
            return Ok(bytes);
        }
        let _ = (data, encrypting);
        Ok(0)
    }

    /// Algorithm 4 steps 4-6 / Algorithm 5 steps 5-7: pads GHASH to the block boundary (the `0^u`
    /// of step 5), appends `[len(A)]_64 || [len(C)]_64`, and masks the result with `CIPH_K(J0)`.
    /// Writes the full 16-byte block to `out`; callers truncate to `TAG_LEN`. `out` is a `Secret`
    /// because on the decrypting side it is the expected tag `T'`, which forges the rejected
    /// ciphertext if it survives a failed comparison.
    ///
    /// The byte-to-bit multiplication (`* 8`) cannot overflow: `aad_len` and `data_len` are held
    /// under [`MAX_AAD_LEN`] and [`MAX_DATA_LEN`] at every absorption.
    fn tag_block(&mut self, token: &FinishToken, out: &mut Secret<[u8; 16]>) {
        // A permutation that has stopped (a FIPS module in its error state) is asked here, so
        // neither direction releases a tag or a verdict.
        self.assert_operational();
        // `finish` pads whatever is pending (the `0^u`, or the `0^v` when no data came) and folds
        // it with the length block.
        let aad_bits = self.aad_len * 8;
        let data_bits = self.data_len * 8;
        self.ghash.finish_tail(token, &[], aad_bits, data_bits, out);
        // Step 6: GCTR_K(J0, S) is S (+) CIPH_K(J0), S being exactly one block (Algorithm 3 with
        // a single, complete input block), with J0 = IV || 0^31 || 1 of step 2.
        let mut mask: Secret<[u8; 16]> = Secret::new();
        mask[..GCM_NONCE_LEN].copy_from_slice(self.ctr.keystream().nonce());
        mask[15] = 1;
        self.ctr.keystream().perm().encrypt_block(&mut mask);
        for (o, m) in out.iter_mut().zip(mask.iter()) {
            *o ^= m;
        }
    }
}

impl<'k, P, Dir, const TAG_LEN: usize> Algorithm for GCMWorker<'k, P, Dir, TAG_LEN>
where
    P: BlockPermutation<16> + ModeNames,
    Dir: Direction,
{
    const ALG_NAME: &'static str = P::GCM_ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = P::MAX_SECURITY_STRENGTH;
}

impl<'k, P, const TAG_LEN: usize> GCMWorker<'k, P, Encrypting, TAG_LEN>
where
    P: BlockPermutation<16> + ModeNames,
{
    /// Begins an encryption over a key's stored state under a nonce drawn from `rng`: the
    /// encryption constructor [`GCM`]'s `AEADEncryptMode` impl calls. Nothing is copied out of
    /// `state`; the worker reads the schedule and `H` through the borrow and cannot outlive it.
    ///
    /// # Errors
    /// [`SymmetricCipherError::RNGError`] if the nonce draw fails; nothing else can.
    pub(in crate::framework::modes) fn from_key_state(
        state: &'k GCMKeyState<P>,
        rng: &mut dyn RNG,
    ) -> Result<([u8; GCM_NONCE_LEN], Self), SymmetricCipherError> {
        Self::check_shape();
        let nonce = crate::modes::iv::random_iv::<GCM_NONCE_LEN>(rng)?;
        Ok((nonce, Self::from_key_state_nonce(state, &nonce)))
    }

    /// As [`Self::from_key_state`] under a nonce the caller supplies: the constructor [`GCM`]'s
    /// `AEADEncryptMode::encrypt_init_nonce` impl calls.
    pub(in crate::framework::modes) fn from_key_state_nonce(
        state: &'k GCMKeyState<P>,
        nonce: &[u8; GCM_NONCE_LEN],
    ) -> Self {
        Self::setup_from_state(state, *nonce)
    }

    /// Encrypts `data` in place (GCTR, Algorithm 4 step 3) and absorbs the resulting ciphertext
    /// into GHASH (step 5). Nothing is held back.
    ///
    /// # Errors
    /// [`SymmetricCipherError::DataLimitExceeded`] if `data` would take the message past the
    /// SP 800-38D Sec 5.2.1.1 bound `len(P) <= 2^39 - 256` bits, which is where the `CTRWorker`
    /// counter would be exhausted. Nothing is consumed in that case.
    fn encrypt_inplace(&mut self, data: &mut [u8]) -> Result<(), SymmetricCipherError> {
        self.accepts_data(data.len())?;
        let (head, data) = data.split_at_mut(self.unaligned_head(data.len()));
        if !head.is_empty() {
            self.ctr.do_encrypt_inplace(head)?;
            self.absorb_data(head)?;
        }
        let done = self.fused_data(data, true)?;
        let rest = &mut data[done..];
        // After the fused kernels, which asked the permutation, an empty rest needs no call. With
        // nothing fused the call is made even when empty, so an empty call still asks it.
        if done == 0 || !rest.is_empty() {
            self.ctr.do_encrypt_inplace(rest)?;
            self.absorb_data(rest)?;
        }
        Ok(())
    }

    /// Algorithm 4 steps 4-6: finishes the message and returns the detached authentication tag,
    /// truncated to `TAG_LEN` bytes (`MSB_t`, step 6). Ends the encryptor's message.
    pub(in crate::framework::modes) fn finish(&mut self, token: &FinishToken) -> [u8; TAG_LEN] {
        in_wiped_frame::<WORKER_WIPED_STACK_WORDS, _>(|| self.finish_unwiped(token))
    }

    /// [`finish`](Self::finish) for a caller that wipes the stack under it.
    fn finish_unwiped(&mut self, token: &FinishToken) -> [u8; TAG_LEN] {
        // Covers an AAD-only or entirely empty message, where no data was ever encrypted.
        self.begin_data_if_needed();
        let mut full: Secret<[u8; 16]> = Secret::new();
        self.tag_block(token, &mut full);
        let mut tag = [0u8; TAG_LEN];
        tag.copy_from_slice(&full[..TAG_LEN]);
        tag
    }
}

impl<'k, P, const TAG_LEN: usize> SymmetricCipherEncryptor<GCM_NONCE_LEN, TAG_LEN>
    for GCMWorker<'k, P, Encrypting, TAG_LEN>
where
    P: BlockPermutation<16> + ModeNames,
{
    /// The identity: GCM's encryptor holds nothing back.
    fn do_encrypt_out_len(&self, input_len: usize) -> usize {
        input_len
    }

    fn do_encrypt_out(
        &mut self,
        plaintext: &[u8],
        ciphertext: &mut [u8],
    ) -> Result<usize, SymmetricCipherError> {
        self.assert_operational();
        // The step's own bytes are cleared, the first `do_encrypt_out_len`, and no more: a
        // caller may pass the rest of a large buffer to every call.
        if ciphertext.len() < plaintext.len() {
            ciphertext.fill(0);
            return Err(SymmetricCipherError::OutputBufferTooSmall(plaintext.len()));
        }
        let out = &mut ciphertext[..plaintext.len()];
        out.fill(0);
        self.accepts_data(plaintext.len())?;
        out.copy_from_slice(plaintext);
        let result = in_wiped_frame::<WORKER_WIPED_STACK_WORDS, _>(|| self.encrypt_inplace(out));
        if result.is_err() {
            out.fill(0);
        }
        result.map(|()| plaintext.len())
    }

    fn finish_encrypt(
        &mut self,
        token: &FinishToken,
    ) -> Result<([u8; TAG_LEN], usize), SymmetricCipherError> {
        let tag = self.finish(token);
        Ok((tag, TAG_LEN))
    }

    fn encrypt_out_len(plaintext_len: usize) -> usize {
        plaintext_len + TAG_LEN
    }
}

/// The AEAD view: [`AEADCipherEncryptor`] over the [`SymmetricCipherEncryptor`] impl above, with
/// `FINAL_LEN = TAG_LEN`. The encryptor holds nothing back, so the detached final flushes nothing
/// and returns only the tag.
impl<'k, P, const TAG_LEN: usize> AEADCipherEncryptor<GCM_NONCE_LEN, TAG_LEN, TAG_LEN>
    for GCMWorker<'k, P, Encrypting, TAG_LEN>
where
    P: BlockPermutation<16> + ModeNames,
{
    fn do_update_aad(&mut self, aad: &[u8]) -> Result<(), SymmetricCipherError> {
        self.absorb_aad(aad)
    }

    /// Algorithm 4 steps 4-6; nothing is held back, so `ciphertext` is left zeroed.
    fn finish_encrypt_detached_into(
        &mut self,
        token: &FinishToken,
        ciphertext: &mut [u8; TAG_LEN],
    ) -> Result<(usize, [u8; TAG_LEN]), SymmetricCipherError> {
        ciphertext.fill(0);
        Ok((0, self.finish(token)))
    }
}

impl<'k, P, const TAG_LEN: usize> GCMWorker<'k, P, Decrypting, TAG_LEN>
where
    P: BlockPermutation<16> + ModeNames,
{
    /// Begins the decryption of a message encrypted under `nonce` from a key's stored state: the
    /// decryption constructor [`GCM`]'s `AEADDecryptMode` impl calls. Infallible: the state is
    /// already keyed and the nonce length is in the type.
    pub(in crate::framework::modes) fn from_key_state(
        state: &'k GCMKeyState<P>,
        nonce: &[u8; GCM_NONCE_LEN],
    ) -> Self {
        Self::setup_from_state(state, *nonce)
    }

    /// Absorbs `data` (ciphertext) into GHASH, then decrypts it in place. Order matters and is the
    /// reverse of the encryptor's: GHASH must see ciphertext on both sides, so it is absorbed
    /// *before* GCTR turns it into plaintext here.
    ///
    /// The plaintext this releases is **not yet authenticated**; see the module docs' Security
    /// Considerations section.
    ///
    /// # Errors
    /// As `encrypt_inplace`.
    fn decrypt_inplace(&mut self, data: &mut [u8]) -> Result<(), SymmetricCipherError> {
        self.accepts_data(data.len())?;
        let (head, data) = data.split_at_mut(self.unaligned_head(data.len()));
        if !head.is_empty() {
            self.absorb_data(head)?;
            self.ctr.do_decrypt_inplace(head)?;
        }
        let done = self.fused_data(data, false)?;
        let rest = &mut data[done..];
        // As in `encrypt_inplace`.
        if done == 0 || !rest.is_empty() {
            self.absorb_data(rest)?;
            self.ctr.do_decrypt_inplace(rest)?;
        }
        Ok(())
    }

    /// Algorithm 5 steps 5-8: recomputes `T'` and compares it against `tag` in constant time.
    /// Ends the decryptor's message; `Ok(())` is the only thing that makes the plaintext released so far
    /// trustworthy.
    ///
    /// # Errors
    /// [`SymmetricCipherError::AEADTagCheckFailed`] if the tag does not match.
    pub(in crate::framework::modes) fn finish(
        &mut self,
        token: &FinishToken,
        tag: &[u8; TAG_LEN],
    ) -> Result<(), SymmetricCipherError> {
        in_wiped_frame::<WORKER_WIPED_STACK_WORDS, _>(|| self.finish_unwiped(token, tag))
    }

    /// [`finish`](Self::finish) for a caller that wipes the stack under it.
    fn finish_unwiped(
        &mut self,
        token: &FinishToken,
        tag: &[u8; TAG_LEN],
    ) -> Result<(), SymmetricCipherError> {
        self.begin_data_if_needed();
        let mut full: Secret<[u8; 16]> = Secret::new();
        self.tag_block(token, &mut full);
        if ct_eq_bytes(&full[..TAG_LEN], tag) {
            Ok(())
        } else {
            Err(SymmetricCipherError::AEADTagCheckFailed)
        }
    }
}

impl<'k, P, const TAG_LEN: usize> GCMWorker<'k, P, Decrypting, TAG_LEN>
where
    P: BlockPermutation<16> + ModeNames,
{
    /// [`do_decrypt_final_detached_out`](AEADCipherDecryptor::do_decrypt_final_detached_out)
    /// for a message whose additional authenticated data is known only after its ciphertext,
    /// as CMS authenticated-enveloped-data's is (RFC 5083 Section 2.1 puts `authAttrs` after
    /// the content): `aad` is all of it, and none may have been given to
    /// [`do_update_aad`](AEADCipherDecryptor::do_update_aad). The tag is the one Algorithm 5
    /// computes over `aad` and the ciphertext; see `Ghash::prepend` for how.
    ///
    /// # Errors
    /// [`SymmetricCipherError::StateError`] if this worker was given additional authenticated
    /// data before, or `aad` is longer than Sec 5.2.1.1 allows, and
    /// [`SymmetricCipherError::AEADTagCheckFailed`] if the tag does not verify. `plaintext`
    /// is left zeroized.
    pub fn do_decrypt_final_detached_late_aad_out(
        mut self,
        aad: &[u8],
        tag: &[u8; TAG_LEN],
        plaintext: &mut [u8; TAG_LEN],
    ) -> Result<usize, SymmetricCipherError> {
        self.assert_operational();
        plaintext.fill(0);
        if self.aad_len != 0 {
            return Err(SymmetricCipherError::StateError(
                "GCM: additional authenticated data given both before and after the ciphertext",
            ));
        }
        if aad.len() as u64 > MAX_AAD_LEN {
            return Err(SymmetricCipherError::StateError(
                "GCM: additional authenticated data longer than SP 800-38D Sec 5.2.1.1's \
                 2^64 - 1 bits",
            ));
        }
        let n = self.tail_len;
        self.accepts_data(n)?;
        plaintext[..n].copy_from_slice(&self.tail[..n]);
        let result = in_wiped_frame::<WORKER_WIPED_STACK_WORDS, _>(|| {
            self.decrypt_inplace(&mut plaintext[..n])?;

            // The hash so far is over `C || 0^u` alone (Algorithm 5 step 6 with an empty `A`):
            // `A || 0^v` goes in front of its ceil(len(C) / 128) blocks.
            self.begin_data_if_needed();
            self.ghash.pad_to_block();
            self.ghash.prepend(aad, self.data_len.div_ceil(16));
            self.aad_len = aad.len() as u64;

            self.finish_unwiped(&finish_token(), tag)
        });
        if let Err(e) = result {
            plaintext.fill(0);
            return Err(e);
        }
        Ok(n)
    }
}

impl<'k, P, const TAG_LEN: usize> SymmetricCipherDecryptor<GCM_NONCE_LEN, TAG_LEN>
    for GCMWorker<'k, P, Decrypting, TAG_LEN>
where
    P: BlockPermutation<16> + ModeNames,
{
    /// `tail_len + input_len`, minus up to `TAG_LEN` bytes held back because they might be the tag.
    fn do_decrypt_out_len(&self, input_len: usize) -> usize {
        (self.tail_len + input_len).saturating_sub(TAG_LEN)
    }

    /// Releases every byte of `tail ++ ciphertext` except the last (up to) `TAG_LEN`, which become
    /// the new tail. Decrypts (via `decrypt_inplace`) exactly the bytes released this call, so
    /// GHASH absorbs each ciphertext byte exactly once across the whole stream.
    fn do_decrypt_out(
        &mut self,
        ciphertext: &[u8],
        plaintext: &mut [u8],
    ) -> Result<usize, SymmetricCipherError> {
        self.assert_operational();
        // As `do_encrypt_out`: the first `do_decrypt_out_len` bytes are cleared and no more.
        let release = self.do_decrypt_out_len(ciphertext.len());
        if plaintext.len() < release {
            plaintext.fill(0);
            return Err(SymmetricCipherError::OutputBufferTooSmall(release));
        }
        plaintext[..release].fill(0);
        self.accepts_data(release)?;
        // Bytes of the old tail that are now known to be ciphertext, then bytes of the new input
        // that are also released this call.
        let tail_release = release.min(self.tail_len);
        let input_release = release - tail_release;
        if tail_release > 0 {
            plaintext[..tail_release].copy_from_slice(&self.tail[..tail_release]);
        }
        if input_release > 0 {
            plaintext[tail_release..release].copy_from_slice(&ciphertext[..input_release]);
        }
        let result = in_wiped_frame::<WORKER_WIPED_STACK_WORDS, _>(|| {
            // Data has started even if every byte is still held back as a possible tag, so the
            // AAD phase ends here rather than at the first byte released: otherwise a
            // `do_update_aad` after a first call shorter than `TAG_LEN` would be accepted, and
            // absorbed as if it came before the ciphertext (Algorithm 5 absorbs `A` before `C`).
            // An empty call, though, is a no-op that leaves the phase open (see `absorb_data`).
            if !ciphertext.is_empty() {
                self.begin_data_if_needed();
            }
            if release > 0 {
                self.decrypt_inplace(&mut plaintext[..release])?;
            }
            Ok::<(), SymmetricCipherError>(())
        });
        if let Err(e) = result {
            plaintext[..release].fill(0);
            return Err(e);
        }

        // The new tail is whatever of (old tail ++ ciphertext) survives past `release` bytes --
        // at most TAG_LEN bytes, by construction of `release` above.
        // Built in place in the `Secret`: the kept bytes of the old tail move to its front and the
        // kept input follows them.
        let old_tail_kept = self.tail_len - tail_release;
        self.tail.copy_within(tail_release..self.tail_len, 0);
        let input_kept = ciphertext.len() - input_release;
        self.tail[old_tail_kept..old_tail_kept + input_kept]
            .copy_from_slice(&ciphertext[input_release..]);
        self.tail_len = old_tail_kept + input_kept;

        Ok(release)
    }

    /// If fewer than `TAG_LEN` bytes were ever seen, the ciphertext was too short to carry a tag at
    /// all (Algorithm 5 step 1's "lengths not supported"). Otherwise checks the tag held in `tail`
    /// against the GHASH state built up by every prior `do_update_out` call. Releases nothing: an
    /// authenticated cipher's final output may be empty once the tag has been checked.
    fn finish_decrypt_into(
        &mut self,
        token: &FinishToken,
        out: &mut [u8; TAG_LEN],
    ) -> Result<usize, SymmetricCipherError> {
        self.assert_operational();
        out.fill(0);
        if self.tail_len < TAG_LEN {
            return Err(SymmetricCipherError::DecryptionFailed);
        }
        let tag = *self.tail;
        self.finish(token, &tag)?;
        Ok(0)
    }

    fn decrypt_out_len(ciphertext_len: usize) -> usize {
        ciphertext_len.saturating_sub(TAG_LEN)
    }
}

/// The AEAD view: [`AEADCipherDecryptor`] over the [`SymmetricCipherDecryptor`] impl above, with
/// `FINAL_LEN = TAG_LEN`. The one-shots are the key's provided ones, which zeroize the output on
/// a failed tag check.
impl<'k, P, const TAG_LEN: usize> AEADCipherDecryptor<GCM_NONCE_LEN, TAG_LEN, TAG_LEN>
    for GCMWorker<'k, P, Decrypting, TAG_LEN>
where
    P: BlockPermutation<16> + ModeNames,
{
    fn do_update_aad(&mut self, aad: &[u8]) -> Result<(), SymmetricCipherError> {
        self.absorb_aad(aad)
    }

    /// The detached layout: the up to `TAG_LEN` bytes held back as a possible tag are ciphertext
    /// after all, so they are decrypted into `plaintext` before the tag is checked against `tag`
    /// (Algorithm 5 steps 5-8). On failure `plaintext` is zeroized before the error is returned.
    fn finish_decrypt_detached_into(
        &mut self,
        token: &FinishToken,
        tag: &[u8; TAG_LEN],
        plaintext: &mut [u8; TAG_LEN],
    ) -> Result<usize, SymmetricCipherError> {
        // Asked here because a message over the limit returns before the permutation is.
        self.assert_operational();
        plaintext.fill(0);
        let n = self.tail_len;
        self.accepts_data(n)?;
        plaintext[..n].copy_from_slice(&self.tail[..n]);
        let result = in_wiped_frame::<WORKER_WIPED_STACK_WORDS, _>(|| {
            self.decrypt_inplace(&mut plaintext[..n])?;
            self.finish_unwiped(token, tag)
        });
        if let Err(e) = result {
            plaintext.fill(0);
            return Err(e);
        }
        Ok(n)
    }
}

pub(super) mod ghash {
    //! GHASH: the universal hash function GCM builds its authentication on (NIST SP 800-38D Sec 6.3,
    //! 6.4), and the GF(2^128) multiplication it is defined over.
    //!
    //! This is the only new cryptographic code GCM needs; everything else in this file is
    //! plumbing around this and [`crate::modes::CTRWorker`].
    //!
    //! It is a submodule of GCM, not a top-level Hash function, because it is not used as a
    //! standalone hash function: GCM uses it, and POLYVAL (`modes::polyval`) borrows [`mul`].
    //!
    //! # Field element representation
    //!
    //! A block of `GF(2^128)` is represented as `[u64; 2]`: `x[0]` is the first eight bytes of the
    //! 16-byte block read big-endian, `x[1]` the last eight -- the same `asLongs`/`asBytes` convention
    //! BC Java's `GCMUtil` uses. Sec 6.3 fixes the bit convention as "little endian": bit `x_0`, the
    //! *leftmost* (most significant) bit of the first byte, is the coefficient of `u^0`. In this `u64`
    //! pair form that means `x_0` is the *top* bit of `x[0]`, `x_63` is its bottom bit, `x_64` is the
    //! top bit of `x[1]`, and `x_127` is its bottom bit. So Algorithm 1's "V >> 1" (discard the
    //! rightmost bit of the whole 128-bit string, prepend a zero on the left) is a right shift across
    //! the `x[0], x[1]` pair carrying the bottom bit of `x[0]` into the top bit of `x[1]`, and `R`
    //! (`11100001 || 0^120`, Sec 6.3) is the block whose first byte is `0xE1` and the rest zero, i.e.
    //! `[0xE1 << 56, 0]` in this representation.
    //!
    //! # The hardware path
    //!
    //! With the `asm` feature (on by default), on little-endian AArch64 where the CPU has
    //! `FEAT_AES`, `FEAT_PMULL` and NEON, and on x86-64 where it has AES-NI, `PCLMULQDQ` and
    //! SSE4.1 -- always, on a build that declares them; as found at run time, on one that does
    //! not -- every multiply is the `asm` module's `PMULL` or `PCLMULQDQ` kernel and
    //! [`Ghash::update`] folds whole blocks four at a time through its four-product kernel, which
    //! sums four products under one reduction. That is
    //! Sec 6.4's "In effect, the GHASH function calculates `X1•H^m ⊕ X2•H^(m-1) ⊕ ... ⊕ Xm•H`"
    //! taken four terms at a time: `Y = (Y ⊕ X1)•H^4 ⊕ X2•H^3 ⊕ X3•H^2 ⊕ X4•H`. `H` to `H^8`
    //! are made once per key, in a [`GhashPowers`] the GCM or GMAC key state holds and every
    //! [`Ghash`] of that key borrows: the four lowest for this fold, and all eight for
    //! [`Ghash::fused`], through which GCM runs whole groups of blocks through the counter-mode AES
    //! and GHASH in one pass when the permutation is AES on the CPU's instructions. Elsewhere, and
    //! on a CPU without them, the portable multiplier runs; the tests pin the two against each
    //! other and both against Algorithm 1.
    //!
    //! The CPU check is the crate's one, `crate::asm::Aes::detect()` within the engine cap
    //! (`aes::set_engine_cap`) and, with `fips`, behind the AES self-test, which tests these
    //! kernels, made once per key in [`GhashPowers::new`] and stored: every
    //! multiply and every [`Ghash::update`] reads the stored proof. It costs a cached atomic load
    //! or two per key.

    use bouncycastle_core::traits::FinishToken;
    use bouncycastle_utils::secret::Secret;

    #[cfg(all(
        feature = "asm",
        any(
            all(
                target_arch = "aarch64",
                target_endian = "little",
                target_feature = "neon",
                any(
                    target_feature = "aes",
                    target_os = "linux",
                    target_os = "android",
                    target_os = "macos",
                    target_os = "ios",
                    target_os = "windows"
                )
            ),
            all(target_arch = "x86_64", not(target_env = "sgx"))
        )
    ))]
    use crate::asm::{Aes, Power, power};

    /// A block of `GF(2^128)`, in the two-`u64` form described in the module docs.
    pub(in crate::framework::modes) type Block = [u64; 2];

    /// `R = 11100001 || 0^120` (Sec 6.3): first byte `0xE1`, the rest zero. Used only by
    /// [`mul_reference`]: [`mul`] folds the same constant into its own reduction step directly, as
    /// literal shift amounts rather than a named block.
    #[cfg(test)]
    const R: Block = [0xE100_0000_0000_0000, 0];

    /// `x[0]` is the first eight bytes of `b` read big-endian, `x[1]` the last eight.
    fn block_from_bytes(b: &[u8; 16]) -> Block {
        [
            u64::from_be_bytes(
                b[..8].try_into().expect("first half of a 16-byte block is 8 bytes"),
            ),
            u64::from_be_bytes(
                b[8..].try_into().expect("second half of a 16-byte block is 8 bytes"),
            ),
        ]
    }

    /// Inverse of [`block_from_bytes`]. Used only by the tests: [`Ghash::finish`] writes `S` straight
    /// into the caller's `Secret` rather than returning it through a stack array.
    #[cfg(test)]
    fn block_to_bytes(x: &Block) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[..8].copy_from_slice(&x[0].to_be_bytes());
        out[8..].copy_from_slice(&x[1].to_be_bytes());
        out
    }

    /// Algorithm 1 (Sec 6.3), a direct transcription, computed bit-serially with masks so it is itself
    /// constant time. This is the *oracle*: [`mul`] is checked against it in the test module below, and
    /// it is never used outside `#[cfg(test)]`. Kept short and boring on purpose.
    #[cfg(test)]
    fn mul_reference(x: &Block, y: &Block) -> Block {
        // Step 2: Z_0 = 0^128, V_0 = Y.
        let mut z: Block = [0, 0];
        let mut v: Block = *y;
        // Step 3: for i = 0 to 127 ...
        for i in 0..128u32 {
            // Step 1 / step 3: bit x_i of X. x_0 is the top bit of x[0] (see module docs), so bit i
            // for i < 64 is bit (63 - i) of x[0], and for i >= 64 is bit (127 - i) of x[1].
            let bit = if i < 64 { (x[0] >> (63 - i)) & 1 } else { (x[1] >> (127 - i)) & 1 };
            // All-ones if x_i = 1, all-zero if x_i = 0 -- a constant-time select, standing in for the
            // spec's "Z_{i+1} = Z_i if x_i = 0; Z_i (+) V_i if x_i = 1".
            let m = 0u64.wrapping_sub(bit);
            z[0] ^= v[0] & m;
            z[1] ^= v[1] & m;

            // "V_{i+1} = V_i >> 1 if LSB_1(V_i) = 0; (V_i >> 1) (+) R if LSB_1(V_i) = 1." LSB_1 of the
            // 128-bit string V is the bottom bit of v[1]; ">> 1" is a right shift across the pair.
            let lsb = v[1] & 1;
            let lm = 0u64.wrapping_sub(lsb);
            let carry_in = v[0] & 1;
            v[0] >>= 1;
            v[1] = (v[1] >> 1) | (carry_in << 63);
            v[0] ^= R[0] & lm;
            v[1] ^= R[1] & lm;
        }
        // Step 4: return Z_128.
        z
    }

    /// The masked-lane carry-less multiply of two 64-bit halves.
    ///
    /// Ported from BC Java's `GCMUtil.implMul64(long, long)`
    /// (`crypto/modes/gcm/GCMUtil.java`). Four lane masks (`0x1111...`, `0x2222...`, `0x4444...`,
    /// `0x8888...`) space the input bits four apart, so the sixteen masked products summed into each
    /// output lane carry at most fifteen ways -- never enough for an integer carry to reach a live lane
    /// -- which is what makes ordinary `u64` multiplication (relying on the CPU's integer multiplier
    /// being constant time, the same assumption the rest of this library's constant-time code makes)
    /// compute a carry-less (XOR-add) product on each lane. Masking again after summing discards the
    /// garbage that leaked into the gaps between lanes.
    fn impl_mul64(x: u64, y: u64) -> u64 {
        let x0 = x & 0x1111_1111_1111_1111;
        let x1 = x & 0x2222_2222_2222_2222;
        let x2 = x & 0x4444_4444_4444_4444;
        let x3 = x & 0x8888_8888_8888_8888;

        let y0 = y & 0x1111_1111_1111_1111;
        let y1 = y & 0x2222_2222_2222_2222;
        let y2 = y & 0x4444_4444_4444_4444;
        let y3 = y & 0x8888_8888_8888_8888;

        let z0 =
            x0.wrapping_mul(y0) ^ x1.wrapping_mul(y3) ^ x2.wrapping_mul(y2) ^ x3.wrapping_mul(y1);
        let z1 =
            x0.wrapping_mul(y1) ^ x1.wrapping_mul(y0) ^ x2.wrapping_mul(y3) ^ x3.wrapping_mul(y2);
        let z2 =
            x0.wrapping_mul(y2) ^ x1.wrapping_mul(y1) ^ x2.wrapping_mul(y0) ^ x3.wrapping_mul(y3);
        let z3 =
            x0.wrapping_mul(y3) ^ x1.wrapping_mul(y2) ^ x2.wrapping_mul(y1) ^ x3.wrapping_mul(y0);

        let z0 = z0 & 0x1111_1111_1111_1111;
        let z1 = z1 & 0x2222_2222_2222_2222;
        let z2 = z2 & 0x4444_4444_4444_4444;
        let z3 = z3 & 0x8888_8888_8888_8888;

        // The four lanes are disjoint (each mask owns one bit in every nibble), so `|` and `^` agree
        // here; `cargo mutants` is expected to report this substitution as a surviving, equivalent
        // mutant rather than a missing test.
        z0 | z1 | z2 | z3
    }

    /// The constant-time, table-free `GF(2^128)` product `x . y` (Sec 6.3's `*` operator).
    ///
    /// Ported from BC Java's `GCMUtil.multiply(long[], long[])`: a "three-way recursion" (Karatsuba
    /// over the two 64-bit halves, per Bernstein's "Batch binary Edwards") built on [`impl_mul64`], with
    /// a bit-reversal trick (`rev(x)*rev(y) == rev((x*y) << 1)`) to reach the high 64 bits of each
    /// 64x64 product without a 128-bit multiply, followed by the standard two-step reduction by `R`.
    /// Variable names (`h0..h5`, `z0..z3`) match the Java source so the two can be diffed side by side.
    pub(in crate::framework::modes) fn mul_portable(x: &Block, y: &Block) -> Block {
        let (x0, x1) = (x[0], x[1]);
        let (y0, y1) = (y[0], y[1]);
        let (x0r, x1r) = (x0.reverse_bits(), x1.reverse_bits());
        let (y0r, y1r) = (y0.reverse_bits(), y1.reverse_bits());

        let h0 = impl_mul64(x0r, y0r).reverse_bits();
        let h1 = impl_mul64(x0, y0) << 1;
        let h2 = impl_mul64(x1r, y1r).reverse_bits();
        let h3 = impl_mul64(x1, y1) << 1;
        let h4 = impl_mul64(x0r ^ x1r, y0r ^ y1r).reverse_bits();
        let h5 = impl_mul64(x0 ^ x1, y0 ^ y1) << 1;

        let z0 = h0;
        let mut z1 = h1 ^ h0 ^ h2 ^ h4;
        let mut z2 = h2 ^ h1 ^ h3 ^ h5;
        let z3 = h3;

        // Reduction by R, step 1: fold z3 into z1 and z2. The commented-out `(z3 << 63)` term in BC
        // Java's source is dropped because it is folded into the `z2 ^= ... (z3 << 62) ...` line below
        // instead: `z3 << 63` contributes only its bit 63 (all lower bits are shifted out), which is the
        // same single bit that `(z3 << 62) << 1`, i.e. bit 62 of `(z3 << 62)`, would carry forward one
        // more position -- BC Java's own comment marks this as the intentional omission.
        z1 ^= z3 ^ (z3 >> 1) ^ (z3 >> 2) ^ (z3 >> 7);
        z2 ^= (z3 << 62) ^ (z3 << 57);

        let mut z0 = z0;
        // Reduction by R, step 2: fold the now-complete z2 into z0 and z1.
        z0 ^= z2 ^ (z2 >> 1) ^ (z2 >> 2) ^ (z2 >> 7);
        z1 ^= (z2 << 63) ^ (z2 << 62) ^ (z2 << 57);

        [z0, z1]
    }

    /// `x . y` (Sec 6.3's `*` operator) as a worker on this CPU computes it, for the tests: on
    /// `PMULL` or `PCLMULQDQ` where the CPU has it, else portable. A worker reads the proof
    /// [`Ghash::new`] stored.
    #[cfg(test)]
    fn mul(x: &Block, y: &Block) -> Block {
        #[cfg(all(
            feature = "asm",
            any(
                all(
                    target_arch = "aarch64",
                    target_endian = "little",
                    target_feature = "neon",
                    any(
                        target_feature = "aes",
                        target_os = "linux",
                        target_os = "android",
                        target_os = "macos",
                        target_os = "ios",
                        target_os = "windows"
                    )
                ),
                all(target_arch = "x86_64", not(target_env = "sgx"))
            )
        ))]
        if let Some(cx) = crate::aes::engine_cap::detect() {
            return cx.ghash_mul(x, y);
        }
        mul_portable(x, y)
    }

    /// What the hardware path keeps per key beside `H`: the CPU proof, asked for once, and `H` to
    /// `H^8` as `[[H^8, H^7, H^6, H^5], [H^4, H^3, H^2, H]]` (on x86-64 `H` to `H^16`, two rows
    /// more ahead of those), highest power first, the order
    /// [`Ghash::update`]'s four-block fold and the fused kernels pair them with consecutive blocks
    /// (Sec 6.4's `X1•H^m ⊕ ... ⊕ Xm•H`). A GCM or GMAC key holds one, made when the key is, so a
    /// message pays for none of it. Empty where the build has no hardware path; all zero and never
    /// read where the CPU lacks the instructions.
    /// Rows of four powers [`GhashPowers`] keeps: `H` to `H^16` on x86-64, whose AVX-512 kernels
    /// take sixteen blocks to a group, and `H` to `H^8` on AArch64.
    #[cfg(all(
        feature = "asm",
        any(
            all(
                target_arch = "aarch64",
                target_endian = "little",
                target_feature = "neon",
                any(
                    target_feature = "aes",
                    target_os = "linux",
                    target_os = "android",
                    target_os = "macos",
                    target_os = "ios",
                    target_os = "windows"
                )
            ),
            all(target_arch = "x86_64", not(target_env = "sgx"))
        )
    ))]
    const POWER_ROWS: usize = if cfg!(target_arch = "x86_64") { 4 } else { 2 };

    #[derive(Clone)]
    pub(in crate::framework::modes) struct GhashPowers {
        #[cfg(all(
            feature = "asm",
            any(
                all(
                    target_arch = "aarch64",
                    target_endian = "little",
                    target_feature = "neon",
                    any(
                        target_feature = "aes",
                        target_os = "linux",
                        target_os = "android",
                        target_os = "macos",
                        target_os = "ios",
                        target_os = "windows"
                    )
                ),
                all(target_arch = "x86_64", not(target_env = "sgx"))
            )
        ))]
        h: Secret<[[Power; 4]; POWER_ROWS]>,
        #[cfg(all(
            feature = "asm",
            any(
                all(
                    target_arch = "aarch64",
                    target_endian = "little",
                    target_feature = "neon",
                    any(
                        target_feature = "aes",
                        target_os = "linux",
                        target_os = "android",
                        target_os = "macos",
                        target_os = "ios",
                        target_os = "windows"
                    )
                ),
                all(target_arch = "x86_64", not(target_env = "sgx"))
            )
        ))]
        aes: Option<Aes>,
        // Zero bytes where the layout would otherwise have padding after `aes`; see `POWERS_PAD`.
        #[cfg(all(
            feature = "asm",
            any(
                all(
                    target_arch = "aarch64",
                    target_endian = "little",
                    target_feature = "neon",
                    any(
                        target_feature = "aes",
                        target_os = "linux",
                        target_os = "android",
                        target_os = "macos",
                        target_os = "ios",
                        target_os = "windows"
                    )
                ),
                all(target_arch = "x86_64", not(target_env = "sgx"))
            )
        ))]
        _pad: [u8; POWERS_PAD],
    }

    /// Zero bytes that bring [`GhashPowers`] to a multiple of eight after the CPU proof: seven,
    /// `Option<Aes>` being one byte. The powers are byte rows, so the struct has an alignment of
    /// one and adds none to the GCM key state around it, and the eight keeps that state free of
    /// padding over a permutation of any alignment up to eight (Camellia's). Padding is not
    /// written when a value is made, so it would hold whatever lay under it, and a copy of the key
    /// would carry that along.
    #[cfg(all(
        feature = "asm",
        any(
            all(
                target_arch = "aarch64",
                target_endian = "little",
                target_feature = "neon",
                any(
                    target_feature = "aes",
                    target_os = "linux",
                    target_os = "android",
                    target_os = "macos",
                    target_os = "ios",
                    target_os = "windows"
                )
            ),
            all(target_arch = "x86_64", not(target_env = "sgx"))
        )
    ))]
    const POWERS_PAD: usize = (8 - size_of::<Option<Aes>>() % 8) % 8;

    #[cfg(all(
        feature = "asm",
        any(
            all(
                target_arch = "aarch64",
                target_endian = "little",
                target_feature = "neon",
                any(
                    target_feature = "aes",
                    target_os = "linux",
                    target_os = "android",
                    target_os = "macos",
                    target_os = "ios",
                    target_os = "windows"
                )
            ),
            all(target_arch = "x86_64", not(target_env = "sgx"))
        )
    ))]
    const _: () = assert!(
        size_of::<GhashPowers>()
            == size_of::<Secret<[[Power; 4]; POWER_ROWS]>>()
                + size_of::<Option<Aes>>()
                + POWERS_PAD
            && align_of::<GhashPowers>() <= 4,
        "GhashPowers has padding"
    );

    impl GhashPowers {
        /// The CPU proof, `Some` where the hardware path runs.
        #[cfg(all(
            feature = "asm",
            any(
                all(
                    target_arch = "aarch64",
                    target_endian = "little",
                    target_feature = "neon",
                    any(
                        target_feature = "aes",
                        target_os = "linux",
                        target_os = "android",
                        target_os = "macos",
                        target_os = "ios",
                        target_os = "windows"
                    )
                ),
                all(target_arch = "x86_64", not(target_env = "sgx"))
            )
        ))]
        pub(in crate::framework::modes) fn aes(&self) -> Option<Aes> {
            self.aes
        }

        /// `[[H^8, ..., H^5], [H^4, ..., H]]`, the last two rows, for the eight-block kernels.
        #[cfg(all(
            feature = "asm",
            any(
                all(
                    target_arch = "aarch64",
                    target_endian = "little",
                    target_feature = "neon",
                    any(
                        target_feature = "aes",
                        target_os = "linux",
                        target_os = "android",
                        target_os = "macos",
                        target_os = "ios",
                        target_os = "windows"
                    )
                ),
                all(target_arch = "x86_64", not(target_env = "sgx"))
            )
        ))]
        fn low8(&self) -> &[[Power; 4]; 2] {
            let (pairs, _) = self.h.as_chunks::<2>();
            match pairs.last() {
                Some(low) => low,
                // `POWER_ROWS` is 2 or 4, so there is at least one pair.
                None => unreachable!("POWER_ROWS is at least 2"),
            }
        }

        /// `[H^4, H^3, H^2, H]`, the last row, for the four-block fold and kernels.
        #[cfg(all(
            feature = "asm",
            any(
                all(
                    target_arch = "aarch64",
                    target_endian = "little",
                    target_feature = "neon",
                    any(
                        target_feature = "aes",
                        target_os = "linux",
                        target_os = "android",
                        target_os = "macos",
                        target_os = "ios",
                        target_os = "windows"
                    )
                ),
                all(target_arch = "x86_64", not(target_env = "sgx"))
            )
        ))]
        fn low4(&self) -> &[Power; 4] {
            &self.low8()[1]
        }

        /// [`Self::new`] on the multiplier `aes` proves the CPU has, or the portable one for
        /// `None`.
        #[cfg(all(
            feature = "asm",
            any(
                all(
                    target_arch = "aarch64",
                    target_endian = "little",
                    target_feature = "neon",
                    any(
                        target_feature = "aes",
                        target_os = "linux",
                        target_os = "android",
                        target_os = "macos",
                        target_os = "ios",
                        target_os = "windows"
                    )
                ),
                all(target_arch = "x86_64", not(target_env = "sgx"))
            )
        ))]
        pub(in crate::framework::modes) fn with_proof(h: &[u8; 16], aes: Option<Aes>) -> Self {
            let mut p: Secret<[[Power; 4]; POWER_ROWS]> = Secret::new();
            if let Some(cx) = aes {
                let hb = block_from_bytes(h);
                let n = 4 * POWER_ROWS;
                p[POWER_ROWS - 1][3] = power(&hb);
                let mut next = hb;
                for i in (0..n - 1).rev() {
                    // Position `i` of the flattened powers holds `H^(n-i)`.
                    next = cx.ghash_mul(&next, &hb);
                    p[i / 4][i % 4] = power(&next);
                }
            }
            Self { h: p, aes, _pad: [0; POWERS_PAD] }
        }

        /// The powers of the hash subkey `h`: `H^(i+1) = H^i • H` (Sec 6.3).
        pub(in crate::framework::modes) fn new(h: &[u8; 16]) -> Self {
            #[cfg(all(
                feature = "asm",
                any(
                    all(
                        target_arch = "aarch64",
                        target_endian = "little",
                        target_feature = "neon",
                        any(
                            target_feature = "aes",
                            target_os = "linux",
                            target_os = "android",
                            target_os = "macos",
                            target_os = "ios",
                            target_os = "windows"
                        )
                    ),
                    all(target_arch = "x86_64", not(target_env = "sgx"))
                )
            ))]
            let powers = Self::with_proof(h, crate::aes::engine_cap::detect_self_tested());
            #[cfg(not(all(
                feature = "asm",
                any(
                    all(
                        target_arch = "aarch64",
                        target_endian = "little",
                        target_feature = "neon",
                        any(
                            target_feature = "aes",
                            target_os = "linux",
                            target_os = "android",
                            target_os = "macos",
                            target_os = "ios",
                            target_os = "windows"
                        )
                    ),
                    all(target_arch = "x86_64", not(target_env = "sgx"))
                )
            )))]
            let powers = {
                let _ = h;
                Self {}
            };
            powers
        }
    }

    /// The `GHASH` accumulator (Algorithm 2, Sec 6.4).
    ///
    /// `Y_0 = 0^128` (step 2); each call to [`update`](Self::update) absorbs whole blocks via
    /// `Y_i = (Y_{i-1} (+) X_i) . H` (step 3), buffering any partial block for the next call so that a
    /// sequence of calls is equivalent to one call over the concatenation. [`finish`](Self::finish)
    /// returns `Y_m` (step 4) after appending the 64-bit AAD- and data-bit-length block that Algorithm
    /// 4 step 5 / Algorithm 5 step 6 fold into the same hash.
    ///
    /// `H` and the running hash `Y` are the GCM intermediates Sec 5.3 requires to be secret ("the
    /// intermediate values in the execution of the GCM functions shall be secret"), so both live in a
    /// [`Secret`] and are zeroized on drop; the pending partial block is live plaintext-or-ciphertext
    /// bytes still waiting to be absorbed and is wrapped for the same reason.
    pub(in crate::framework::modes) struct Ghash<'k> {
        /// The hash subkey `H = CIPH_K(0^128)`, borrowed from the key.
        h: &'k Secret<[u8; 16]>,
        /// The key's powers of `H` and CPU proof, made once per key (see [`GhashPowers`]).
        powers: &'k GhashPowers,
        /// `Y_i` of Algorithm 2.
        y: Secret<Block>,
        /// Bytes of the current block not yet absorbed.
        pending: Secret<[u8; 16]>,
        /// How many bytes of `pending` are meaningful, `0..=16`.
        pending_len: usize,
    }

    /// The hash subkey `h` as the block [`Ghash`] multiplies by.
    fn subkey(h: &[u8; 16]) -> Secret<Block> {
        let mut hs: Secret<Block> = Secret::new();
        *hs = block_from_bytes(h);
        hs
    }

    impl<'k> Ghash<'k> {
        /// `Y_0 = 0^128` (Algorithm 2 step 2), keyed by the hash subkey `H` and its powers, which
        /// must be [`GhashPowers::new`] of the same `H`.
        pub(in crate::framework::modes) fn new(
            h: &'k Secret<[u8; 16]>,
            powers: &'k GhashPowers,
        ) -> Self {
            Self { h, powers, y: Secret::new(), pending: Secret::new(), pending_len: 0 }
        }

        /// `x . y` on the CPU's multiply through the stored proof where there is one, else
        /// portable.
        fn mul(&self, x: &Block, y: &Block) -> Block {
            #[cfg(all(
                feature = "asm",
                any(
                    all(
                        target_arch = "aarch64",
                        target_endian = "little",
                        target_feature = "neon",
                        any(
                            target_feature = "aes",
                            target_os = "linux",
                            target_os = "android",
                            target_os = "macos",
                            target_os = "ios",
                            target_os = "windows"
                        )
                    ),
                    all(target_arch = "x86_64", not(target_env = "sgx"))
                )
            ))]
            if let Some(cx) = self.powers.aes {
                return cx.ghash_mul(x, y);
            }
            mul_portable(x, y)
        }

        /// Whether an [`update`](Self::update) of `len` bytes would complete no block.
        pub(in crate::framework::modes) fn only_buffers(&self, len: usize) -> bool {
            self.pending_len + len < 16
        }

        /// Absorbs whole blocks of `data` immediately and buffers any remainder for the next call.
        /// Chunking-independent: a sequence of calls over pieces of a message is equivalent to one call
        /// over the whole message.
        pub(in crate::framework::modes) fn update(&mut self, mut data: &[u8]) {
            // Nothing is multiplied while the data only fills the pending block.
            if self.only_buffers(data.len()) {
                (*self.pending)[self.pending_len..self.pending_len + data.len()]
                    .copy_from_slice(data);
                self.pending_len += data.len();
                return;
            }
            if self.pending_len > 0 {
                let need = 16 - self.pending_len;
                let take = need.min(data.len());
                (*self.pending)[self.pending_len..self.pending_len + take]
                    .copy_from_slice(&data[..take]);
                self.pending_len += take;
                data = &data[take..];
                if self.pending_len < 16 {
                    return;
                }
                let pending = core::slice::from_ref(&*self.pending);
                Self::absorb_blocks_into(&mut self.y, self.h, self.powers, pending);
                self.pending_len = 0;
            }

            let (blocks, rest) = data.as_chunks::<16>();
            // Many at a time on the CPU's multiply:
            // `Y = (Y (+) X_i) . H^n (+) ... (+) X_{i+n-1} . H`, Algorithm 2 step 3 applied `n`
            // times with the multiplications gathered under one reduction (Sec 6.4, "In effect, the
            // GHASH function calculates X1 . H^m (+) ..."): `n` is eight on AArch64, sixteen on
            // x86-64's AVX-512 tier and four on its AES-NI one, and the last one to three blocks
            // share one more reduction.
            self.absorb_blocks(blocks);
            (*self.pending)[..rest.len()].copy_from_slice(rest);
            self.pending_len = rest.len();
        }

        /// Runs whole groups of `blocks` through the counter-mode AES of Algorithm 3 and the GHASH
        /// fold of Algorithm 2 in one pass, on the fused kernels: eight-block groups, then one
        /// four-block group if four or more blocks are left. The counter blocks are `nonce ||
        /// [first + i]_32`. `encrypting` says which side of the XOR is ciphertext, the side GHASH
        /// takes. Returns how many leading blocks were done: zero when a partial block is pending
        /// or the CPU proof is absent. The caller does the rest the ordinary way.
        ///
        /// `interleaved` picks the eight-block kernel. The single-shot path (`whole_message`)
        /// takes the compiler-scheduled one, the faster on short messages. The streaming worker,
        /// whose callers have the long messages, takes the hand-interleaved one for every key size
        /// and direction. Measured back to back on an Apple M4 Max (256 MiB in 64 KiB chunks, MB/s,
        /// interleaved against scheduled): AES-128 encrypt 7698-7738 against 7323-7325 and decrypt
        /// 8456-8464 against 7662-7696; AES-192 encrypt 7783-7824 against 7632-7658 and decrypt 8458-8507 against
        /// 7818-7865; AES-256 encrypt 6964-6980 against 6953-7056, level, and decrypt 7803-7850
        /// against 7272-7320. The four-block group always takes the compiler-scheduled kernel: it
        /// runs at most once per call, so its form does not show in either.
        #[cfg(all(
            feature = "asm",
            any(
                all(
                    target_arch = "aarch64",
                    target_endian = "little",
                    target_feature = "neon",
                    any(
                        target_feature = "aes",
                        target_os = "linux",
                        target_os = "android",
                        target_os = "macos",
                        target_os = "ios",
                        target_os = "windows"
                    )
                ),
                all(target_arch = "x86_64", not(target_env = "sgx"))
            )
        ))]
        pub(in crate::framework::modes) fn fused(
            &mut self,
            round_keys: super::GCMRoundKeys<'_>,
            nonce: &[u8; 12],
            first: u32,
            blocks: &mut [[u8; 16]],
            encrypting: bool,
            interleaved: bool,
        ) -> usize {
            let Some(cx) = self.powers.aes else { return 0 };
            if self.pending_len != 0 {
                return 0;
            }
            // GCM's counter is 32 bits (Sec 6.2's `inc32`), and Sec 5.2.1.1's length limit keeps a
            // message well inside it. The groups' counters are offsets from `first` by the number
            // of blocks before them, counted in `u32` from the checked total.
            let Ok(total) = u32::try_from(blocks.len()) else { return 0 };
            // x86-64 keeps `H` to `H^16` for the AVX-512 kernels' sixteen-block groups; the proof
            // runs them on the four-block loop where the CPU has no AVX-512.
            #[cfg(target_arch = "x86_64")]
            let (blocks, before8, done16) = {
                let (sixteens, rest) = blocks.as_chunks_mut::<16>();
                if !sixteens.is_empty() {
                    round_keys
                        .run16(cx, encrypting, nonce, first, &self.powers.h, &mut self.y, sixteens);
                }
                (rest, total / 16 * 16, sixteens.len() * 16)
            };
            #[cfg(not(target_arch = "x86_64"))]
            let (before8, done16) = (0, 0);
            let (eights, rest) = blocks.as_chunks_mut::<8>();
            // Fewer than eight blocks are left, so this is at most one group.
            let (fours, _) = rest.as_chunks_mut::<4>();
            // `total - before8` is the length of `blocks` now, so neither step can wrap.
            let before4 = before8 + (total - before8) / 8 * 8;
            if !eights.is_empty() {
                round_keys.run8(
                    cx,
                    encrypting,
                    interleaved,
                    nonce,
                    first.wrapping_add(before8),
                    self.powers.low8(),
                    &mut self.y,
                    eights,
                );
            }
            let done = done16 + eights.len() * 8 + fours.len() * 4;
            if !fours.is_empty() {
                let first4 = first.wrapping_add(before4);
                round_keys.run4(
                    cx,
                    encrypting,
                    nonce,
                    first4,
                    self.powers.low4(),
                    &mut self.y,
                    fours,
                );
            }
            done
        }

        /// One to three whole `blocks` through the small fused kernel (GCTR and their GHASH fold
        /// under one reduction), for a streaming call's remainder after [`fused`](Self::fused)'s
        /// groups. The counter blocks are `nonce || [first + i]_32`. Returns how many blocks it
        /// did: all of them, or zero when there are none or more than three, a partial block is
        /// pending, or the CPU proof is absent.
        #[cfg(all(
            feature = "asm",
            any(
                all(
                    target_arch = "aarch64",
                    target_endian = "little",
                    target_feature = "neon",
                    any(
                        target_feature = "aes",
                        target_os = "linux",
                        target_os = "android",
                        target_os = "macos",
                        target_os = "ios",
                        target_os = "windows"
                    )
                ),
                all(target_arch = "x86_64", not(target_env = "sgx"))
            )
        ))]
        pub(in crate::framework::modes) fn fused_tail(
            &mut self,
            round_keys: super::GCMRoundKeys<'_>,
            nonce: &[u8; 12],
            first: u32,
            blocks: &mut [[u8; 16]],
            encrypting: bool,
        ) -> usize {
            let Some(cx) = self.powers.aes else { return 0 };
            if self.pending_len != 0 {
                return 0;
            }
            let h = self.powers.low4();
            // In place: each arm borrows the blocks as an array, so no copy of the data is made.
            match blocks.len() {
                1 => blocks.first_chunk_mut::<1>().map_or(0, |one| {
                    round_keys.run_tail(cx, encrypting, nonce, first, h, &mut self.y, one);
                    1
                }),
                2 => blocks.first_chunk_mut::<2>().map_or(0, |two| {
                    round_keys.run_tail(cx, encrypting, nonce, first, h, &mut self.y, two);
                    2
                }),
                3 => blocks.first_chunk_mut::<3>().map_or(0, |three| {
                    round_keys.run_tail(cx, encrypting, nonce, first, h, &mut self.y, three);
                    3
                }),
                _ => 0,
            }
        }

        /// The `0^v` / `0^u` zero-padding of Algorithm 4 step 5 / Algorithm 5 step 6: rounds the
        /// pending partial block up to a whole block with zero bytes and absorbs it. A no-op when
        /// nothing is pending, so it is safe to call unconditionally at a phase boundary.
        pub(in crate::framework::modes) fn pad_to_block(&mut self) {
            if self.pending_len == 0 {
                return;
            }
            (*self.pending)[self.pending_len..].fill(0);
            let pending = core::slice::from_ref(&*self.pending);
            Self::absorb_blocks_into(&mut self.y, self.h, self.powers, pending);
            self.pending_len = 0;
        }

        /// Accounts for `front`, zero-padded to whole blocks, as having been absorbed before the
        /// `blocks` blocks this hash has taken from its start, with nothing pending.
        ///
        /// Sec 6.4: GHASH "calculates X1.H^m (+) X2.H^(m-1) (+) ... (+) Xm.H", so the hash of
        /// `F || X` is the hash of `F` times `H^blocks`, plus the hash of `X`: each block of `F`
        /// sits `blocks` places further from the end. The power is by square and multiply over
        /// `blocks`, which is a length and not secret; the products are constant time.
        pub(in crate::framework::modes) fn prepend(&mut self, front: &[u8], blocks: u64) {
            debug_assert_eq!(self.pending_len, 0, "caller must pad_to_block before prepend");
            let mut hashed = Ghash::new(self.h, self.powers);
            hashed.update(front);
            hashed.pad_to_block();

            // `1 || 0^127` is the field's one (Sec 6.3's bit order).
            let mut power: Secret<Block> = Secret::new();
            power[0] = 1 << 63;
            let mut square = subkey(self.h);
            let mut remaining = blocks;
            while remaining != 0 {
                if remaining & 1 == 1 {
                    *power = self.mul(&power, &square);
                }
                *square = self.mul(&square, &square);
                remaining >>= 1;
            }
            *hashed.y = self.mul(&hashed.y, &power);
            self.y[0] ^= hashed.y[0];
            self.y[1] ^= hashed.y[1];
        }

        /// Appends `[aad_bits]_64 || [data_bits]_64` (Algorithm 4 step 5's final block) and writes
        /// `Y_m`, i.e. `S`, to `out` -- a `Secret`, since `S` is the tag with its mask removed.
        ///
        /// Takes `&mut self` rather than `self`, so that `GCMWorker` keeps the rest of its state
        /// around the call. Any pending partial block is padded with zeros (step 5's `0^u`, or the
        /// `0^v` when no data followed the AAD) and folded together with the length block. If data
        /// followed the AAD, the AAD must have been padded already
        /// ([`pad_to_block`](Self::pad_to_block)). No caller should call `update` or
        /// `pad_to_block` again afterward.
        ///
        /// With `tail`, the last bytes of the data not yet absorbed, hashed first: the
        /// pending bytes, then `tail`, zero-padded to whole blocks (the `0^u` of Algorithm 4 step
        /// 5), then the length block, all in one [`absorb_blocks`](Self::absorb_blocks) call, so
        /// that on the CPU's multiply they are folded under as few reductions as the kernel's
        /// groups allow (one, for up to four blocks) rather than one each. `tail` and the pending
        /// bytes together are at most 80 bytes.
        pub(in crate::framework::modes) fn finish_tail(
            &mut self,
            _token: &FinishToken,
            tail: &[u8],
            aad_bits: u64,
            data_bits: u64,
            out: &mut Secret<[u8; 16]>,
        ) {
            let used = self.pending_len + tail.len();
            debug_assert!(used <= 80, "at most five blocks before the length block");
            let mut len_block = [0u8; 16];
            len_block[..8].copy_from_slice(&aad_bits.to_be_bytes());
            len_block[8..].copy_from_slice(&data_bits.to_be_bytes());
            if used == 0 {
                // Only the length block, which is public.
                self.absorb_blocks(&[len_block]);
            } else {
                let mut blocks: Secret<[[u8; 16]; 6]> = Secret::new();
                {
                    let flat = blocks.as_flattened_mut();
                    flat[..self.pending_len].copy_from_slice(&self.pending[..self.pending_len]);
                    flat[self.pending_len..used].copy_from_slice(tail);
                }
                let n = used.div_ceil(16);
                blocks[n] = len_block;
                self.pending_len = 0;
                self.absorb_blocks(&blocks[..=n]);
            }
            out[..8].copy_from_slice(&self.y[0].to_be_bytes());
            out[8..].copy_from_slice(&self.y[1].to_be_bytes());
        }

        /// Absorbs whole blocks into `Y` (Algorithm 2 step 3, once per block): on the CPU's
        /// multiply through the hash-only kernel, else one block at a time.
        fn absorb_blocks(&mut self, blocks: &[[u8; 16]]) {
            Self::absorb_blocks_into(&mut self.y, self.h, self.powers, blocks);
        }

        /// [`absorb_blocks`](Self::absorb_blocks) on the fields it uses, so that a caller can
        /// pass blocks it holds in another field (the pending block).
        fn absorb_blocks_into(
            y: &mut Secret<Block>,
            h: &Secret<[u8; 16]>,
            powers: &GhashPowers,
            blocks: &[[u8; 16]],
        ) {
            #[cfg(all(
                feature = "asm",
                any(
                    all(
                        target_arch = "aarch64",
                        target_endian = "little",
                        target_feature = "neon",
                        any(
                            target_feature = "aes",
                            target_os = "linux",
                            target_os = "android",
                            target_os = "macos",
                            target_os = "ios",
                            target_os = "windows"
                        )
                    ),
                    all(target_arch = "x86_64", not(target_env = "sgx"))
                )
            ))]
            if let Some(cx) = powers.aes {
                cx.ghash_blocks(&powers.h, y, blocks);
                return;
            }
            let _ = powers;
            let h = subkey(h);
            for block in blocks {
                let x = block_from_bytes(block);
                y[0] ^= x[0];
                y[1] ^= x[1];
                **y = mul_portable(y, &h);
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use alloc::vec;
        use alloc::vec::Vec;
        use bouncycastle_core::hazmat::finish_token;

        /// A minimal xorshift64* generator, so the >= 10000 pseudo-random test pairs below do not need
        /// the `rand` crate (CLAUDE.md: no new runtime dependency, and this is test-only anyway).
        struct Lcg(u64);
        impl Lcg {
            fn next_u64(&mut self) -> u64 {
                let mut x = self.0;
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                self.0 = x;
                x
            }
            fn next_block(&mut self) -> Block {
                [self.next_u64(), self.next_u64()]
            }
        }

        /// The spec's `1`: `1 || 0^127`, the leftmost bit set and everything else zero. The
        /// multiplicative identity: `X . 1 == X` (Sec 6.3, "For a positive integer i, the ith power of a
        /// block X ... H^2 = H.H, H^3 = H.H.H").
        const ONE: Block = [0x8000_0000_0000_0000, 0];

        #[test]
        fn mul_matches_the_reference_on_zero() {
            let h: Block = [0x1122_3344_5566_7788, 0x99aa_bbcc_ddee_ff00];
            assert_eq!(mul(&[0, 0], &h), mul_reference(&[0, 0], &h));
            assert_eq!(mul(&h, &[0, 0]), mul_reference(&h, &[0, 0]));
        }

        #[test]
        fn mul_matches_the_reference_at_every_single_bit_position() {
            let h: Block = [0xdead_beef_cafe_babe, 0x0123_4567_89ab_cdef];
            for i in 0..128u32 {
                let x: Block = if i < 64 { [1u64 << (63 - i), 0] } else { [0, 1u64 << (127 - i)] };
                assert_eq!(mul(&x, &h), mul_reference(&x, &h), "bit position {i}");
            }
        }

        #[test]
        fn mul_matches_the_reference_on_all_ones() {
            let h: Block = [0xfeed_face_dead_beef, 0x0102_0304_0506_0708];
            let ones: Block = [u64::MAX, u64::MAX];
            assert_eq!(mul(&ones, &h), mul_reference(&ones, &h));
            assert_eq!(mul(&h, &ones), mul_reference(&h, &ones));
        }

        #[test]
        fn mul_matches_the_reference_on_ten_thousand_random_pairs() {
            let mut rng = Lcg(0x2545_f491_4f6c_dd1d);
            for _ in 0..10_000 {
                let x = rng.next_block();
                let y = rng.next_block();
                assert_eq!(mul(&x, &y), mul_reference(&x, &y), "x={x:?} y={y:?}");
            }
        }

        /// Where the CPU has `PMULL` or `PCLMULQDQ`, `mul` and the four-block path use it; the
        /// kernel must agree with the portable multiplier it replaces, not only with the
        /// bit-serial reference.
        #[cfg(all(
            feature = "asm",
            any(
                all(
                    target_arch = "aarch64",
                    target_endian = "little",
                    target_feature = "neon",
                    any(
                        target_feature = "aes",
                        target_os = "linux",
                        target_os = "android",
                        target_os = "macos",
                        target_os = "ios",
                        target_os = "windows"
                    )
                ),
                all(target_arch = "x86_64", not(target_env = "sgx"))
            )
        ))]
        #[test]
        fn pmull_matches_the_portable_multiplier_on_ten_thousand_random_pairs() {
            let Some(cx) = crate::aes::engine_cap::detect() else { return };
            let mut rng = Lcg(0x94d0_49bb_1331_11eb);
            for _ in 0..10_000 {
                let x = rng.next_block();
                let y = rng.next_block();
                assert_eq!(cx.ghash_mul(&x, &y), mul_portable(&x, &y), "x={x:?} y={y:?}");
            }
        }

        #[test]
        fn mul_by_one_is_the_identity() {
            let mut rng = Lcg(0x9e37_79b9_7f4a_7c15);
            for _ in 0..256 {
                let x = rng.next_block();
                assert_eq!(mul(&x, &ONE), x, "x . 1 == x for x={x:?}");
                assert_eq!(mul(&ONE, &x), x, "1 . x == x for x={x:?}");
            }
        }

        #[test]
        fn mul_is_commutative() {
            let mut rng = Lcg(0xbf58_476d_1ce4_e5b9);
            for _ in 0..256 {
                let x = rng.next_block();
                let y = rng.next_block();
                assert_eq!(mul(&x, &y), mul(&y, &x), "x={x:?} y={y:?}");
            }
        }

        /// A hand-checkable case for the oracle itself: `R . 1 == R`, the identity applied to the fixed
        /// reduction constant.
        #[test]
        fn reference_r_times_one_is_r() {
            assert_eq!(mul_reference(&R, &ONE), R);
        }

        /// `GHASH` over one, two and three blocks must equal folding [`mul_reference`] by hand, per
        /// Algorithm 2 step 3: `Y_i = (Y_{i-1} (+) X_i) . H`.
        #[test]
        fn ghash_matches_folding_the_reference_multiplier_by_hand() {
            let h_bytes = [0x42u8; 16];
            let powers = GhashPowers::new(&h_bytes);
            let h = block_from_bytes(&h_bytes);
            let mut subkey: Secret<[u8; 16]> = Secret::new();
            *subkey = h_bytes;

            let blocks: [[u8; 16]; 3] = [[0x11; 16], [0x22; 16], [0x33; 16]];

            let mut y = [0u64, 0u64];
            for block in &blocks {
                let xi = block_from_bytes(block);
                y[0] ^= xi[0];
                y[1] ^= xi[1];
                y = mul_reference(&y, &h);
            }

            for n in 1..=3 {
                let mut g = Ghash::new(&subkey, &powers);
                for block in &blocks[..n] {
                    g.update(block);
                }
                g.pad_to_block();
                // finish() also absorbs the zero-length block, so compare against one more fold step
                // over the all-zero length block for a fair comparison of the n-block prefix alone.
                let mut expected = [0u64, 0u64];
                for block in &blocks[..n] {
                    let xi = block_from_bytes(block);
                    expected[0] ^= xi[0];
                    expected[1] ^= xi[1];
                    expected = mul_reference(&expected, &h);
                }
                let zero_len_block = [0u8; 16];
                let xi = block_from_bytes(&zero_len_block);
                expected[0] ^= xi[0];
                expected[1] ^= xi[1];
                expected = mul_reference(&expected, &h);

                let mut s: Secret<[u8; 16]> = Secret::new();
                g.finish_tail(&finish_token(), &[], 0, 0, &mut s);
                assert_eq!(block_to_bytes(&expected), *s, "n={n}");
            }
            // Silence the unused full-message `y` computed above; it documents the general recurrence.
            let _ = y;
        }

        /// A front accounted for afterwards gives the hash of the two in order, at every pair of
        /// lengths around the block boundaries and for a rear of many blocks.
        #[test]
        fn prepend_is_absorbing_the_front_first() {
            let h_bytes: [u8; 16] = core::array::from_fn(|i| 0xa5 ^ (i as u8 * 17));
            let powers = GhashPowers::new(&h_bytes);
            let mut h: Secret<[u8; 16]> = Secret::new();
            *h = h_bytes;
            let bytes: [u8; 700] = core::array::from_fn(|i| (i * 7 + i / 13) as u8);
            let rears = [0usize, 1, 15, 16, 17, 32, 33, 100, 16 * 37, 699];
            for front_len in [0usize, 1, 15, 16, 17, 31, 32, 48, 65] {
                for rear_len in rears {
                    let (front, rear) = (&bytes[..front_len], &bytes[700 - rear_len..]);
                    let mut in_order = Ghash::new(&h, &powers);
                    in_order.update(front);
                    in_order.pad_to_block();
                    in_order.update(rear);
                    in_order.pad_to_block();
                    let mut expected: Secret<[u8; 16]> = Secret::new();
                    in_order.finish_tail(
                        &finish_token(),
                        &[],
                        8 * front_len as u64,
                        8 * rear_len as u64,
                        &mut expected,
                    );

                    let mut late = Ghash::new(&h, &powers);
                    late.update(rear);
                    late.pad_to_block();
                    late.prepend(front, rear_len.div_ceil(16) as u64);
                    let mut s: Secret<[u8; 16]> = Secret::new();
                    late.finish_tail(
                        &finish_token(),
                        &[],
                        8 * front_len as u64,
                        8 * rear_len as u64,
                        &mut s,
                    );
                    assert_eq!(*s, *expected, "front {front_len}, rear {rear_len}");
                }
            }
        }

        /// GHASH of `aad` then `data` as GCM hashes them (Algorithm 4 step 5: each zero-padded to
        /// whole blocks, then `[len(A)]_64 || [len(C)]_64`), folded one block at a time with the
        /// bit-serial [`mul_reference`] (Algorithm 2 over Algorithm 1): the oracle for the long
        /// inputs below, sharing no code with the kernels or the portable multiplier.
        fn ghash_reference(h: &[u8; 16], aad: &[u8], data: &[u8]) -> [u8; 16] {
            let hb = block_from_bytes(h);
            let mut y: Block = [0, 0];
            let mut lengths = [0u8; 16];
            lengths[..8].copy_from_slice(&(aad.len() as u64 * 8).to_be_bytes());
            lengths[8..].copy_from_slice(&(data.len() as u64 * 8).to_be_bytes());
            for part in [aad, data, &lengths[..]] {
                for chunk in part.chunks(16) {
                    let mut b = [0u8; 16];
                    b[..chunk.len()].copy_from_slice(chunk);
                    let x = block_from_bytes(&b);
                    y = mul_reference(&[y[0] ^ x[0], y[1] ^ x[1]], &hb);
                }
            }
            block_to_bytes(&y)
        }

        /// The powers of `h` for every multiplier this process can run, each named: the portable
        /// one, and where the CPU has the instructions the hash-only kernel at each tier from the
        /// narrowest up to the widest the engine cap allows (one on AArch64; AES-NI, VAES and
        /// AVX-512 on x86-64, as far as the CPU and the compiler have them).
        fn multipliers(h: &[u8; 16]) -> Vec<(alloc::string::String, GhashPowers)> {
            let mut out = vec![];
            #[cfg(all(
                feature = "asm",
                any(
                    all(
                        target_arch = "aarch64",
                        target_endian = "little",
                        target_feature = "neon",
                        any(
                            target_feature = "aes",
                            target_os = "linux",
                            target_os = "android",
                            target_os = "macos",
                            target_os = "ios",
                            target_os = "windows"
                        )
                    ),
                    all(target_arch = "x86_64", not(target_env = "sgx"))
                )
            ))]
            {
                out.push(("portable".into(), GhashPowers::with_proof(h, None)));
                if let Some(cx) = crate::aes::engine_cap::detect() {
                    // `each_tier` runs narrowest first, as `HARDWARE_TIERS` names them.
                    let names = crate::aes::HARDWARE_TIERS;
                    for (i, tier) in cx.each_tier().enumerate() {
                        let name = names.get(i).copied().unwrap_or("an unnamed tier");
                        out.push((
                            alloc::format!("kernel {name}"),
                            GhashPowers::with_proof(h, Some(tier)),
                        ));
                    }
                }
            }
            if out.is_empty() {
                out.push(("portable".into(), GhashPowers::new(h)));
            }
            out
        }

        /// Ways of cutting `len` bytes for [`Ghash::update`], each as its piece lengths, empty
        /// pieces included: whole; random pieces of 1..=40 with an empty call after every third;
        /// random pieces of 1..=20000 with empty calls; pieces cycling through sizes either side of
        /// the four-, eight- and sixteen-block groups the kernels fold.
        fn ghash_cuts(rng: &mut Lcg, len: usize) -> Vec<Vec<usize>> {
            let mut out = vec![vec![len]];
            for (hi, every) in [(40usize, 3usize), (20_000, 2)] {
                let (mut pieces, mut rest) = (vec![0], len);
                while rest > 0 {
                    let take = (1 + (rng.next_u64() as usize) % hi).min(rest);
                    pieces.push(take);
                    rest -= take;
                    if pieces.len() % every == 0 {
                        pieces.push(0);
                    }
                }
                out.push(pieces);
            }
            const ODD: [usize; 10] = [1, 15, 17, 63, 65, 127, 129, 255, 257, 1000];
            let (mut pieces, mut rest, mut i) = (vec![], len, 0);
            while rest > 0 {
                let take = ODD[i % ODD.len()].min(rest);
                pieces.push(take);
                rest -= take;
                i += 1;
            }
            out.push(pieces);
            out
        }

        /// Long AAD and data, of lengths that are not whole blocks and up to past 256 KiB, through
        /// [`Ghash`] over every multiplier this process has ([`multipliers`]: the portable one and
        /// each kernel tier, with the key's precomputed powers of `H` for the kernels) and every
        /// cutting of [`ghash_cuts`], AAD and data each: against [`ghash_reference`]. Each is also
        /// finished with the data's last bytes given to [`Ghash::finish_tail`] instead of
        /// [`Ghash::update`], as the single-shot GCM path does.
        #[test]
        fn long_inputs_match_the_bit_serial_reference_on_every_multiplier() {
            extern crate std;
            let mut rng = Lcg(0x4528_21e6_38d0_1377);
            let lengths: [(usize, usize); 13] = [
                (0, 0),
                (0, 1),
                (1, 0),
                (13, 37),
                (15, 17),
                (16, 16),
                (17, 255),
                (63, 129),
                (127, 1025),
                (4103, 16391),
                (16391, 65543),
                (37, 262_151),
                (262_147, 0),
            ];
            let mut checked = 0;
            for (aad_len, data_len) in lengths {
                let h_bytes: [u8; 16] = core::array::from_fn(|_| rng.next_u64() as u8);
                let aad: Vec<u8> = (0..aad_len).map(|_| rng.next_u64() as u8).collect();
                let data: Vec<u8> = (0..data_len).map(|_| rng.next_u64() as u8).collect();
                let want = ghash_reference(&h_bytes, &aad, &data);
                let mut h: Secret<[u8; 16]> = Secret::new();
                *h = h_bytes;
                let aad_cuts = ghash_cuts(&mut rng, aad_len);
                let data_cuts = ghash_cuts(&mut rng, data_len);
                let tail = data_len.min(64);
                for (name, powers) in multipliers(&h_bytes) {
                    for (c, (aad_cut, data_cut)) in aad_cuts.iter().zip(&data_cuts).enumerate() {
                        for with_tail in [false, true] {
                            let mut g = Ghash::new(&h, &powers);
                            let mut at = 0;
                            for &n in aad_cut {
                                g.update(&aad[at..at + n]);
                                at += n;
                            }
                            g.pad_to_block();
                            let body = if with_tail { data_len - tail } else { data_len };
                            let mut at = 0;
                            for &n in data_cut {
                                let n = n.min(body - at);
                                g.update(&data[at..at + n]);
                                at += n;
                            }
                            let mut s: Secret<[u8; 16]> = Secret::new();
                            g.finish_tail(
                                &finish_token(),
                                &data[at..],
                                aad_len as u64 * 8,
                                data_len as u64 * 8,
                                &mut s,
                            );
                            assert_eq!(
                                *s, want,
                                "{name}, AAD {aad_len} bytes, data {data_len} bytes, cutting {c}, \
                                 tail {with_tail}"
                            );
                            checked += 1;
                        }
                    }
                }
            }
            let names: Vec<_> = multipliers(&[0; 16]).into_iter().map(|(name, _)| name).collect();
            std::println!("{checked} hashes checked over {names:?}");
            assert_eq!(checked, 13 * 8 * names.len(), "every length, cutting and finish ran");
            // The kernels must not drop out unnoticed: where the process runs AES on the CPU's
            // instructions (`engine_name`, the crate's public report, not the `detect` call that
            // `multipliers` iterates), every tier up to and including that one is hashed, as many
            // as its place in `HARDWARE_TIERS`, which lists the tiers this compiler has narrowest
            // first.
            let engine = crate::aes::engine_name();
            if let Some(at) = crate::aes::HARDWARE_TIERS.iter().position(|&tier| tier == engine) {
                assert_eq!(
                    names.len() - 1,
                    at + 1,
                    "the process runs {engine}, so every tier up to it must be hashed: {names:?}"
                );
            } else {
                assert_eq!(names, ["portable"], "the process runs {engine}: {names:?}");
            }
        }

        /// Chunking independence: absorbing a 300-byte message in one call must equal absorbing it in
        /// two pieces, at every possible split point. Three hundred bytes is eighteen whole blocks
        /// and a partial one, so the splits land on every phase of the hardware path's four-block
        /// grouping as well as inside blocks. For `UNSAFE.md`'s whole-block-loop rule,
        /// that puts every pending length `0..=15` and every remainder `0..=3` before `update`.
        #[test]
        fn update_is_chunking_independent() {
            let h_bytes = [0x7eu8; 16];
            let powers = GhashPowers::new(&h_bytes);
            let mut h: Secret<[u8; 16]> = Secret::new();
            *h = h_bytes;
            let data: [u8; 300] = core::array::from_fn(|i| i as u8);

            let mut whole = Ghash::new(&h, &powers);
            whole.update(&data);
            whole.pad_to_block();
            let mut expected: Secret<[u8; 16]> = Secret::new();
            whole.finish_tail(&finish_token(), &[], 0, data.len() as u64 * 8, &mut expected);

            for split in 0..=data.len() {
                let mut g = Ghash::new(&h, &powers);
                g.update(&data[..split]);
                g.update(&data[split..]);
                g.pad_to_block();
                let mut s: Secret<[u8; 16]> = Secret::new();
                g.finish_tail(&finish_token(), &[], 0, data.len() as u64 * 8, &mut s);
                assert_eq!(*s, *expected, "split at {split}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    //! The SP 800-38D limits at the limit itself. A worker at `MAX_AAD_LEN`, `MAX_DATA_LEN` or
    //! the last counter block cannot be reached through the public API (it would take 2^61 bytes
    //! of AAD, 2^36 of data or 2^32 blocks), so these set the private counts directly -- the
    //! "high-risk code that cannot be reached through the public API" case QUALITY_AND_STYLE.md
    //! reserves a unit test for.

    use super::*;
    use crate::modes::modes_common::{Toy, toy_key};
    use bouncycastle_core::hazmat::KeyExpansion;

    fn key_state() -> GCMKeyState<Toy> {
        <GCM<16> as Mode<Toy>>::key_state(Toy::new(&toy_key()).unwrap(), Toy::MAX_SECURITY_STRENGTH)
    }

    /// An encryptor that has absorbed AAD and nothing else, so its AAD phase is still open and
    /// its counter is at `inc32(J0)`, with the nonce it runs under.
    fn aad_only_encryptor(
        state: &GCMKeyState<Toy>,
    ) -> (GCMWorker<'_, Toy, Encrypting, 16>, [u8; GCM_NONCE_LEN]) {
        let nonce = [0x24u8; GCM_NONCE_LEN];
        let mut enc: GCMWorker<'_, Toy, Encrypting, 16> = GCMWorker::setup_from_state(state, nonce);
        enc.do_update_aad(b"header").unwrap();
        (enc, nonce)
    }

    /// The CTR half positioned at the last counter block under `nonce`: 16 bytes of keystream
    /// left, as a worker that had encrypted `2^32 - 3` blocks would have.
    fn ctr_at_the_last_block<Dir: Direction>(
        state: &GCMKeyState<Toy>,
        nonce: [u8; GCM_NONCE_LEN],
    ) -> CTRWorker<'_, Toy, Dir, 16, GCM_NONCE_LEN> {
        CTRWorker::from_keystream(CTRKeyStream::start_at(&state.perm, nonce, (1 << 32) - 1))
    }

    /// At Sec 5.2.1.1's `len(A)` and `len(P)` limits the final completes, where the length
    /// block's multiplication by 8 cannot overflow, and one more byte is refused.
    #[test]
    fn the_length_counts_are_held_to_the_spec_limits() {
        let state = key_state();

        let (mut at_limit, _) = aad_only_encryptor(&state);
        at_limit.aad_len = MAX_AAD_LEN;
        assert!(at_limit.do_update_aad(b"").is_ok());
        assert!(matches!(at_limit.do_update_aad(b"x"), Err(SymmetricCipherError::StateError(_))));
        let _ = at_limit.do_encrypt_final().expect("the length block is formed without overflow");

        let (mut at_limit, _) = aad_only_encryptor(&state);
        at_limit.data_len = MAX_DATA_LEN;
        let mut out = [0xEEu8; 1];
        assert!(matches!(
            at_limit.do_encrypt_out(&[0x41], &mut out),
            Err(SymmetricCipherError::DataLimitExceeded)
        ));
        assert_eq!(out, [0], "a refused call leaves the output zeroed");
        let _ = at_limit.do_encrypt_final().expect("the length block is formed without overflow");
    }

    /// A call the keystream cannot cover is refused before the caller's input is copied into the
    /// output, so the buffer holds zeros rather than the plaintext, and the state is untouched:
    /// the bytes that do fit still go through afterwards.
    #[test]
    fn a_call_past_the_keystream_limit_leaves_no_plaintext_in_the_output() {
        let state = key_state();
        let (mut enc, nonce) = aad_only_encryptor(&state);
        enc.ctr = ctr_at_the_last_block(&state, nonce);

        let plaintext = [0x41u8; 32];
        let mut ciphertext = [0xEEu8; 32];
        assert!(matches!(
            enc.do_encrypt_out(&plaintext, &mut ciphertext),
            Err(SymmetricCipherError::DataLimitExceeded)
        ));
        assert_eq!(ciphertext, [0u8; 32]);
        let mut last_block = [0u8; 16];
        assert_eq!(enc.do_encrypt_out(&plaintext[..16], &mut last_block).unwrap(), 16);
        assert_ne!(last_block, plaintext[..16]);
        assert!(matches!(
            enc.do_encrypt_out(&plaintext[..1], &mut [0u8; 1]),
            Err(SymmetricCipherError::DataLimitExceeded)
        ));
        let tag = enc.do_encrypt_final().unwrap();

        // The decryptor at the same counter: a call that would release more than the keystream
        // covers is refused with the output zeroed, and the block that fits then verifies.
        let mut dec = GCMWorker::<'_, Toy, Decrypting, 16>::setup_from_state(&state, nonce);
        dec.do_update_aad(b"header").unwrap();
        dec.ctr = ctr_at_the_last_block(&state, nonce);
        let mut stream = last_block.to_vec();
        stream.extend_from_slice(&last_block);
        stream.extend_from_slice(&tag);
        let mut out = [0xEEu8; 32];
        assert!(matches!(
            dec.do_decrypt_out(&stream, &mut out),
            Err(SymmetricCipherError::DataLimitExceeded)
        ));
        assert_eq!(out, [0u8; 32]);
        let mut out = [0u8; 16];
        assert_eq!(dec.do_decrypt_out(&stream[16..], &mut out).unwrap(), 16);
        assert_eq!(out, plaintext[..16]);
        assert!(dec.do_decrypt_final().is_ok());
    }

    /// A decryptor at the data limit that holds bytes back answers its detached final with
    /// `DataLimitExceeded` before it reaches the permutation, so the final asks the
    /// permutation's `assert_operational` first: over one that has stopped it panics.
    #[test]
    fn the_detached_final_of_a_stopped_decryptor_at_the_limit_asks_first() {
        extern crate std;
        use core::sync::atomic::{AtomicBool, Ordering};
        use std::string::String;

        static STOPPED: AtomicBool = AtomicBool::new(false);
        const HOOK_PANIC: &str = "StoppedToy: assert_operational after stop";

        /// [`Toy`], whose `assert_operational` panics once `STOPPED` is set.
        #[derive(Clone)]
        struct StoppedToy(Toy);
        impl Algorithm for StoppedToy {
            const ALG_NAME: &'static str = "StoppedToy";
            const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_128bit;
        }
        impl ModeNames for StoppedToy {
            const CBC_ALG_NAME: &'static str = "StoppedToy_CBC";
            const CCM_ALG_NAME: &'static str = "StoppedToy_CCM";
            const CFB_ALG_NAME: &'static str = "StoppedToy_CFB";
            const CFB8_ALG_NAME: &'static str = "StoppedToy_CFB8";
            const CMAC_ALG_NAME: &'static str = "StoppedToy_CMAC";
            const CTR_ALG_NAME: &'static str = "StoppedToy_CTR";
            const ECB_ALG_NAME: &'static str = "StoppedToy_ECB";
            const GCM_ALG_NAME: &'static str = "StoppedToy_GCM";
            const GMAC_ALG_NAME: &'static str = "StoppedToy_GMAC";
            const OFB_ALG_NAME: &'static str = "StoppedToy_OFB";
        }
        impl BlockPermutation<16> for StoppedToy {
            fn encrypt_block(&self, block: &mut [u8; 16]) {
                self.0.encrypt_block(block)
            }
            fn decrypt_block(&self, block: &mut [u8; 16]) {
                self.0.decrypt_block(block)
            }
            fn encrypt_2blocks(&self, blocks: &mut [[u8; 16]; 2]) {
                self.0.encrypt_2blocks(blocks)
            }
            fn decrypt_2blocks(&self, blocks: &mut [[u8; 16]; 2]) {
                self.0.decrypt_2blocks(blocks)
            }
            fn encrypt_4blocks(&self, blocks: &mut [[u8; 16]; 4]) {
                self.0.encrypt_4blocks(blocks)
            }
            fn decrypt_4blocks(&self, blocks: &mut [[u8; 16]; 4]) {
                self.0.decrypt_4blocks(blocks)
            }
            fn assert_operational(&self) {
                assert!(!STOPPED.load(Ordering::SeqCst), "{HOOK_PANIC}");
            }
        }

        let state = <GCM<16> as Mode<StoppedToy>>::key_state(
            StoppedToy(Toy::new(&toy_key()).unwrap()),
            SecurityStrength::_128bit,
        );
        let at_the_limit = || {
            let mut dec =
                GCMWorker::<'_, StoppedToy, Decrypting, 16>::setup_from_state(&state, [0x24; 12]);
            assert_eq!(dec.do_decrypt_out(&[0x70; 3], &mut [0u8; 3]), Ok(0));
            dec.data_len = MAX_DATA_LEN;
            dec
        };
        // While the permutation runs, the limit is what the final answers with.
        let mut out = [0xEEu8; 16];
        assert_eq!(
            at_the_limit().do_decrypt_final_detached_out(&[0u8; 16], &mut out),
            Err(SymmetricCipherError::DataLimitExceeded)
        );
        assert_eq!(out, [0u8; 16]);

        let dec = at_the_limit();
        STOPPED.store(true, Ordering::SeqCst);
        let mut out = [0xEEu8; 16];
        let payload = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            dec.do_decrypt_final_detached_out(&[0u8; 16], &mut out)
        }))
        .expect_err("the final of a stopped decryptor panics");
        assert_eq!(payload.downcast_ref::<String>().map(String::as_str), Some(HOOK_PANIC));
        assert_eq!(out, [0xEE; 16], "nothing was written");
    }
}
