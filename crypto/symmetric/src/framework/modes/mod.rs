//! Block cipher modes of operation (NIST SP 800-38A, SP 800-38C and SP 800-38D).
//!
//! The module is deliberately cipher-agnostic: it depends on no concrete block cipher, only on the
//! traits.
//!
//! A mode turns a keyed block permutation -- `bouncycastle_symmetric::aes`'s `AES128Internal` and friends, or
//! anything else implementing [`ElectronicCodeBook`] and [`ModeNames`] -- into something that can
//! encrypt more than one block.
//!
//! This module provides:
//!
//! | Mode | Mod | Spec | Notes |
//! |---|---|---|---|
//! | CBC | [`cbc`] | SP 800-38A Sec 6.2 | Cipher Block Chaining |
//! | CBC-CS1, CBC-CS2, CBC-CS3 | [`cbc_cs`] | SP 800-38A Addendum (October 2010) | CBC with ciphertext stealing: any length from one block up, the ciphertext as long as the plaintext; [`CTS`] is CBC-CS3 |
//! | CCM | [`ccm`] | SP 800-38C | Counter with CBC-MAC. **Authenticated**: CTR plus CBC-MAC, with a tag and AAD |
//! | CMAC | [`cmac`] | SP 800-38B | A MAC ([`MACGenerator`] / [`MACVerifier`]), not a cipher: 64- or 128-bit block ciphers, one block of tag |
//! | CFB | [`cfb`] | SP 800-38A Sec 6.3 | Cipher Feedback, full-block segment (`s = b`), i.e. CFB128 for AES |
//! | CFB8 | [`cfb8`] | SP 800-38A Sec 6.3 | Cipher Feedback, 8-bit segment (`s = 8`) |
//! | CTR | [`ctr`] | SP 800-38A Sec 6.5 | Counter. Nonce plus counter, both directions parallel |
//! | ECB | [`hazmat`] | SP 800-38A Sec 6.1 | Electronic Codebook. **Not confidential for data**; interoperability and test vectors only |
//! | GCM | [`gcm`] | SP 800-38D | **Authenticated**: 96-bit nonce, 96-128-bit tag, no padding; AAD before data |
//! | GCM-SIV | [`gcm_siv`] | RFC 8452 | **Authenticated**, nonce misuse-resistant: AES-128 and AES-256 only, 96-bit nonce, 128-bit tag; whole message in place |
//! | GMAC | [`gmac`] | SP 800-38D Sec 5.2 | A MAC, not a cipher: GCM with no plaintext, so the tag is bound to a 96-bit nonce |
//! | OFB | [`ofb`] | SP 800-38A Sec 6.4 | Output Feedback. Keystream from the IV alone, serial in both directions |
//! | KW | [`kw`] | SP 800-38F Sec 6.2 | Key Wrap (RFC 3394). **Authenticated**, deterministic, no IV; whole 8-byte semiblocks only |
//! | KWP | [`kwp`] | SP 800-38F Sec 6.3 | Key Wrap with Padding (RFC 5649). As KW, for data of any length |
//! | KW_INV, KWP_INV | [`kw`], [`kwp`] | SP 800-38F Sec 5.1 | KW and KWP with the inverse cipher as the designated cipher function. Only where a protocol or a validation asks for it |
//! | TKW | [`tkw`] | SP 800-38F Sec 7 | TDEA Key Wrap: KW at 64-bit blocks and 32-bit semiblocks. **Legacy only** |
//! | XTS | [`xts`] | SP 800-38E (IEEE Std 1619-2007) | XEX with ciphertext stealing, for storage: one data unit at a time under a tweak, no expansion |
//!
//! They divide three ways, plus ciphertext stealing, the key-wrap trio and XTS.
//!
//! **ECB and CBC are block ciphers** ([`BlockCipherEncryptor`] / [`BlockCipherDecryptor`]): whole
//! blocks in, whole blocks out, and arbitrary-length data needs the padding layer.
//!
//! **CBC-CS1, CBC-CS2 and CBC-CS3 are CBC with ciphertext stealing** ([`SymmetricCipherEncryptor`]
//! / [`SymmetricCipherDecryptor`]): data of any length of at least one block, with no padding, so
//! the ciphertext is exactly as long as the plaintext. The three differ only in the order of the
//! last two portions of the ciphertext; see [`cbc_cs`].
//!
//! **CFB, CFB8, OFB and CTR are stream ciphers** ([`StreamCipherEncryptor`] /
//! [`StreamCipherDecryptor`]): any length in, the same length out, no padding, no finalization --
//! see [Block alignment, and which modes need it](#block-alignment-and-which-modes-need-it).
//!
//! **CCM and GCM are AEADs**: they authenticate the ciphertext to detect ciphertext tampering, and
//! can also take additional (non-encrypted) data (AAD) that is protected by the same
//! authentication tag. The traits above have nowhere to put the AAD or the tag, so both implement
//! [`AEADCipherEncryptor`] / [`AEADCipherDecryptor`] instead, and through them
//! [`SymmetricCipherEncryptor`] / [`SymmetricCipherDecryptor`] with no option to provide AAD, and
//! the tag inline.
//!
//! **KW, KWP and TKW are key-wrap algorithms** ([`KeyWrapper`] / [`KeyUnwrapper`]): one-shot,
//! deterministic and authenticated, with no IV and no streaming API, for wrapping a key (or a
//! small, non-repeating secret) under a key encryption key. SP 800-38F Sec 3.1 approves them for
//! general data as well, but they are deterministic, so for data that may repeat an AEAD is the
//! better fit (see the [`kw`] security notes).
//!
//! **XTS is a storage mode** ([`XTSKey`]): it encrypts one data unit, such as a disk sector, in
//! place under a tweak naming its position, and its ciphertext is no longer than the plaintext.
//! It is unauthenticated and has no streaming API; see the [`xts`] security notes.
//!
//! CBC, CBC-CS, CFB, CFB8, OFB and CTR all generate their own init data, or take the caller's: a
//! nonce through the key's `_nonce` forms for OFB and CTR, an IV that must be unpredictable
//! through the `hazmat` `_iv` forms for CBC, CBC-CS, CFB and CFB8. CTR's nonce is shorter than a
//! block because the rest of the counter block is the counter. ECB has
//! none at all (`INIT_DATA_LEN = 0`) and is the raw permutation applied block by block, which is
//! why it lives under [`hazmat`] -- see [`hazmat::ecb::ECBWorker`] and
//! [Choosing between the modes](#choosing-between-the-modes).
//!
//! Each mode is also a **mode type** -- [`CBC`], [`CBC_CS1`], [`CBC_CS2`], [`CBC_CS3`] (and its
//! other name [`CTS`]), [`CCM`], [`CCM_Packet`], [`CFB`], [`CFB8`],
//! [`CTR`], [`GCM`], [`GCM_SIV`], [`OFB`], [`hazmat::ecb::ECB`], the MACs [`CMAC`] and [`GMAC`], and the key
//! wraps [`KW`], [`KWP`], [`KW_INV`], [`KWP_INV`] and [`TKW`] -- the `M` a mode-bound key such as
//! `bouncycastle_symmetric::aes::AES128Key<M>` is parameterised by. The mode type implements the hazmat mode
//! traits of [`bouncycastle_core::hazmat`], which is how a key hands out the mode's encryptors and
//! decryptors through the role traits of `bouncycastle_core::symmetric_key`; a key is bound to one
//! mode, and which role traits it carries follow from that mode. The modes with a padded and a
//! whole-block form, CBC and ECB, take the padding scheme or [`Blocks`] as a parameter, and the two
//! forms are two key types.
//!
//! [Choosing between the modes](#choosing-between-the-modes) covers when each is the right answer
//! -- which, for a new design, one of them usually is.
//!
//! # Usage Examples
//!
//! These usage examples are for implementing a concrete cipher on top of a mode. They are intended
//! for library developers, not end-users.
//!
//! They are written over `ToyBlockCipher`, a deliberately insecure stand-in with AES-128's key and
//! block sizes, defined in hidden lines from this crate's `tests/common/toy_block_cipher.rs`, so
//! that this module's documentation does not depend on any real cipher (`bouncycastle_symmetric::aes`
//! and the like are built on this module; only the unit tests of [`gcm_siv`] use AES). Substitute
//! any [`ElectronicCodeBook`] implementor, such as
//! `bouncycastle_symmetric::aes::hazmat::AES128Internal`; the `bouncycastle_symmetric::aes`
//! aliases carry runnable examples over the real thing.
//!
//! [`ElectronicCodeBook`]: bouncycastle_core::hazmat::ElectronicCodeBook
//!
//! ## Defining type aliases
//!
//! Define a one-line alias for the combination you use -- or use the ready-made `AES_CBC_128` /
//! `AES_CCM_128` / `AES_CFB_128` / `AES_CFB8_128` / `AES_CTR_128` / `AES_ECB_128` / `AES_GCM_128` /
//! `AES_OFB_128` and friends from `bouncycastle_symmetric::aes`. Those aliases are not all the same shape: the
//! two block modes take a padding scheme as well as a direction, since neither is usable on data of
//! arbitrary length without one, the four stream modes take only the direction, CCM takes the
//! direction in its type name, plus its nonce and tag lengths, its AAD capacity and its frame
//! length, and GCM takes the direction and its tag length:
//!
//! ```
//! # mod toy { include!("../../../tests/common/toy_block_cipher.rs"); }
//! # use toy::ToyBlockCipher;
//! use bouncycastle_symmetric::modes::{CBCWorker, CCMPacketDecryptor, CCMPacketEncryptor, CFBWorker, CFB8Worker, CTRWorker, GCMWorker, OFBWorker};
//!
//! // Every worker borrows its key state for `'k`. CBC, CFB, CFB8 and OFB then take a permutation,
//! // a direction and a block length; the key length is the key's business, not the worker's.
//! type ToyCbc<'k, Dir> = CBCWorker<'k, ToyBlockCipher, Dir, 16>;
//! type ToyCfb<'k, Dir> = CFBWorker<'k, ToyBlockCipher, Dir, 16>;
//! type ToyCfb8<'k, Dir> = CFB8Worker<'k, ToyBlockCipher, Dir, 16>;
//! type ToyOfb<'k, Dir> = OFBWorker<'k, ToyBlockCipher, Dir, 16>;
//!
//! // CTR takes one more parameter: the nonce length, which fixes the counter width at
//! // `BLOCK_LEN - NONCE_LEN`. 12 bytes of nonce leaves the maximum 4-byte counter.
//! type ToyCtr<'k, Dir> = CTRWorker<'k, ToyBlockCipher, Dir, 16, 12>;
//!
//! // CCM takes the permutation and block length like the rest, plus the nonce length and the
//! // tag length -- both CCM-specific choices rather than cipher params.
//! // The nonce length caps the payload (SP 800-38C A.1: `n + q = 15`, `p < 2^8q`) and the tag
//! // length is the forgery bound; 12 and 16 are the usual pair.
//! // Each direction is its own type here, and the frame follows: `AAD_LEN` of AAD capacity and
//! // frames of exactly `DATA_LEN` bytes, since CCM commits to the payload length up front.
//! type ToyCcmEnc<'k> = CCMPacketEncryptor<'k, ToyBlockCipher, 16, 12, 16, 64, 1024>;
//! type ToyCcmDec<'k> = CCMPacketDecryptor<'k, ToyBlockCipher, 16, 12, 16, 64, 1024>;
//!
//! // GCM mode is specified in NIST SP 800-38D. `GCMWorker` fixes the nonce at 12 bytes (Sec 5.2.1.1
//! // recommends restricting support to 96 bits), and the block is always 16, so neither is a
//! // parameter.
//! type ToyGcm<'k, Dir> = GCMWorker<'k, ToyBlockCipher, Dir, 16>;
//! ```
//!
//! ## Encrypting and decrypting
//!
//! See each sub-module for usage docs.
//!
//! # Choosing between the modes
//!
//! **For a new design, use [`gcm`].** It is authenticated, and an unauthenticated
//! mode is almost never what a new protocol wants: the unauthenticated ones leave the ciphertext malleable in
//! specific, exploitable ways. While it is possible to bolt a MAC on afterwards,
//! this design has some subtleties that most people get wrong.
//!
//! [`ccm`] is also authenticated, however its design predates GCM. CCM must know the payload
//! length before it starts, so it suits a packet protocol whose frame is fixed or declared up
//! front and cannot stream a message of unknown length the way GCM can.
//!
//! [`gcm_siv`] is authenticated too, and unlike the other two it survives a repeated nonce, which
//! then reveals only that two messages were equal. It is the mode for a system that cannot
//! guarantee unique nonces; it is defined over AES only and takes each message whole, in memory.
//!
//! ECB is not a candidate for data at all (below). Between the unauthenticated modes:
//!
//! The block cipher modes: [`cbc`], [`cbc_cs`], [`ctr`], [`cfb`], [`cfb8`] and [`ofb`], while they do provide
//! reasonable confidentiality, do not provide ciphertext authentication, meaning that they do not
//! protect against ciphertext malleability attacks where an active attacker will manipulate the
//! ciphertext and then hand it to a decryption oracle to see how the oracle behaves. As such, these
//! modes should be considered antiquated and only used when a protocol requires them.
//!
//! # A permutation that stops
//!
//! Every mode asks its permutation whether it may still be used
//! (`BlockPermutation::assert_operational`) as the first thing it does where it makes a worker,
//! and at each step of a worker that takes in or gives out data, and panics if it may not. A
//! step that needs no block call -- one that only buffers, or that uses keystream or a tag mask
//! computed earlier -- therefore stops with the permutation too. An `_out` step of CTR,
//! OFB, CFB, CFB8 or CBC-CS asks before it writes to the output or takes input in, so one that
//! is refused leaves no input in the output buffer and the worker where it was. The hook is
//! asked in every build: it is the permutation's, and one from outside the crate (a device's,
//! say) may stop for its own reasons.
//!
//! This is for the `fips` cargo feature: in the FIPS 140-3 error state a module gives out no
//! data. The ciphers of this crate refuse in that state, and the provided body of the hook
//! refuses in it for a permutation from outside the crate, whose block methods have no check;
//! the mode is this crate's whatever it runs over. A key's constructor refuses in that state as
//! well, with an error, and so does each function that makes a worker or runs a one-shot, once
//! it has asked the permutation, with an error where it returns one. Those pass the module-wide
//! gate, which in a program built with `--cfg bouncycastle_fips_integrity` also runs the
//! software integrity test, so a mode reached through the hazmat `Mode` traits, with no key,
//! gives out nothing before that test has passed. Without the feature nothing of this crate's
//! ever refuses.
//!
//! Two things for a Security Policy to state:
//!
//! * If another thread puts the module in the error state while a decryption call is running,
//!   that call can end in a panic with part of its buffer decrypted and the tag unchecked. A
//!   caller that catches the panic must discard the buffer.
//! * `seek_to` on a stream cipher worker gives out no data and asks nothing of its own: to a
//!   position inside a block it generates that block of keystream into the worker, which a
//!   cipher of this crate refuses in the error state and a keystream from outside it does not.
//!   The next step that takes in or gives out data asks.
//!
//! # 🚨 Security Considerations 🚨
//!
//! See sub-modules for mode-specific security considerations.
//!
//! ## The IV must be unpredictable
//!
//! Modes that require an Initialisation Vector (IV) or a nonce typically require that it be
//! unpredictable -- ie not guessable by an attacker prior to the honest party performing the
//! encryption -- and that it be unique per encryption invocation.
//!
//! Generally, the best-practice is to pull it from a cryptographic RNG as part of the `encrypt()`
//! operation, which most of the provided modes offer and do automatically. However, some modes
//! allow the user to provide the IV / nonce, in which case they become responsible for its
//! randomness.
//!
//! ## Key, IV reuse and content limits
//!
//! In general, it is acceptable for the same key being used for many messages, which is fine provided
//! each encryption gets a fresh unpredictable IV / nonce. IV / nonce reuse often leads
//! to immediate total loss of security.
//!
//! Additionally, some ciphers and modes will specify a
//! maximum amount of data that can be encrypted under a given key / IV before there is a risk that
//! blocks start repeating.

pub mod cbc;
pub mod cbc_cs;
pub mod ccm;
pub mod cfb;
pub mod cfb8;
pub mod cmac;
pub mod ctr;
pub mod gcm;
pub mod gcm_siv;
pub mod gmac;
pub mod hazmat;
mod iv;
pub mod kw;
pub mod kwp;
/// The toys the `tests/modes` integration tests use, shared with the unit tests in this module's
/// files rather than copied.
#[cfg(test)]
#[path = "../../../tests/modes/common/mod.rs"]
pub(in crate::framework::modes) mod modes_common;
pub mod ofb;
mod polyval;
pub mod tkw;
pub mod xts;

// `#[doc(no_inline)]` on each: the targets are below the private `framework`, so rustdoc would
// otherwise inline them and document every one twice, here and in its own module.
#[doc(no_inline)]
pub use cbc::{CBC, CBCWorker};
#[doc(no_inline)]
pub use cbc_cs::{
    CBC_CS, CBC_CS_FINAL_LEN, CBC_CS1, CBC_CS2, CBC_CS3, CBCCSNames, CBCCSWorker, CS1, CS2, CS3,
    CSVariant, CTS,
};
#[doc(no_inline)]
pub use ccm::{
    CCM, CCM_8, CCM_NONCE_LEN, CCM_Packet, CCM_TAG_LEN, CCMDecryptor, CCMEncryptor,
    CCMPacketDecryptor, CCMPacketEncryptor,
};
#[doc(no_inline)]
pub use cfb::{CFB, CFBWorker};
#[doc(no_inline)]
pub use cfb8::{CFB8, CFB8Worker};
#[doc(no_inline)]
pub use cmac::{CMAC, CMACKeyState, CMACWorker};
#[doc(no_inline)]
pub use ctr::{CTR, CTR_NONCE_LEN, CTRWorker};
#[doc(no_inline)]
pub use gcm::{GCM, GCM_NONCE_LEN, GCMKeyState, GCMWorker};
#[doc(no_inline)]
pub use gcm_siv::{GCM_SIV, GCM_SIV_NONCE_LEN, GCM_SIV_TAG_LEN, GCMSIVKeyState};
#[doc(no_inline)]
pub use gmac::{GMAC, GMACWorker};
#[doc(no_inline)]
pub use kw::{KW, KW_BLOCK_LEN, KW_INV, KWInvNames, KWNames, KWWorker, SEMIBLOCK_LEN};
#[doc(no_inline)]
pub use kwp::{KWP, KWP_INV, KWPWorker};
#[doc(no_inline)]
pub use ofb::{OFB, OFBWorker};
#[doc(no_inline)]
pub use tkw::{TKW, TKW_BLOCK_LEN, TKW_SEMIBLOCK_LEN, TKWWorker};
#[doc(no_inline)]
pub use xts::{XTS_MAX_DATA_UNIT_LEN, XTS_MIN_DATA_UNIT_LEN, XTS_TWEAK_LEN, XTSKey};

/// Selects the whole-block form of a mode that also has a padded form: `CBC<Blocks>` is a key
/// for the block-aligned [`CBCWorker`] itself, on the block key path, where `CBC<PKCS7>` is one for
/// the padded adapter over it, on the symmetric path. Likewise `ECB<Blocks>` under
/// [`hazmat`]. Not a padding scheme: it adds nothing.
///
/// `CBC<Blocks>` and `CBC<`[`NoPadding`](crate::padding::NoPadding)`>` give the same bytes. Take
/// `Blocks` for whole blocks transformed where they lie, with no allocation and no final call:
/// its workers take `[[u8; BLOCK_LEN]]`, so their alignment is checked by the compiler, and its
/// one-shots take a byte slice and refuse a misaligned one with `DataNotBlockAligned`. Take
/// `NoPadding` for aligned data that arrives in pieces of any length, through the streaming
/// shape the padded keys have, where the alignment is checked at the final call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Blocks;

/// A table of algorithm names used to populate [`Algorithm`] for each Mode-Permutation-Size combination.
///
/// For permutations that do not implement all modes, simply leave the NAME for that mode as the empty-string.
pub trait ModeNames {
    /// Reported by [`CBCWorker`].
    const CBC_ALG_NAME: &'static str;
    /// Reported by [`CCMPacketEncryptor`] and [`CCMPacketDecryptor`].
    const CCM_ALG_NAME: &'static str;
    /// Reported by [`CFBWorker`].
    const CFB_ALG_NAME: &'static str;
    /// Reported by [`CFB8Worker`].
    const CFB8_ALG_NAME: &'static str;
    /// Reported by [`CMACWorker`].
    const CMAC_ALG_NAME: &'static str;
    /// Reported by [`CTRWorker`], through its keystream.
    const CTR_ALG_NAME: &'static str;
    /// Reported by [`hazmat::ecb::ECBWorker`].
    const ECB_ALG_NAME: &'static str;
    /// Reported by [`GCMWorker`].
    const GCM_ALG_NAME: &'static str;
    /// Reported by [`GMACWorker`].
    const GMAC_ALG_NAME: &'static str;
    /// Reported by [`OFBWorker`], through its keystream.
    const OFB_ALG_NAME: &'static str;

    /// The round keys of an AES engine running on the CPU's AES instructions, with its CPU proof,
    /// which [`GCMWorker`] hands to the fused bulk loops in the `asm` module so that the
    /// counter-mode AES and the GHASH fold run in one pass, and CTR's keystream to the kernels
    /// that make the counter blocks in registers and XOR the keystream into the data. `None`, the
    /// provided body, keeps GCM on its separate CTR and GHASH steps and CTR on its batched
    /// counter blocks, which is what every other permutation does; the results are the same
    /// either way. Only this crate can call it or give it another body: the token's type has
    /// no path outside the crate.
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
    fn gcm_round_keys(&self, _: &gcm::KernelToken) -> Option<gcm::GCMRoundKeys<'_>> {
        None
    }
}

// Imports needed for docs
#[allow(unused_imports)]
use bouncycastle_core::hazmat::ElectronicCodeBook;
#[allow(unused_imports)]
use bouncycastle_core::traits::{
    AEADCipherDecryptor, AEADCipherEncryptor, Algorithm, BlockCipherDecryptor,
    BlockCipherEncryptor, KeyUnwrapper, KeyWrapper, MACGenerator, MACVerifier,
    StreamCipherDecryptor, StreamCipherEncryptor, SymmetricCipherDecryptor,
    SymmetricCipherEncryptor,
};
// end of imports needed for docs
