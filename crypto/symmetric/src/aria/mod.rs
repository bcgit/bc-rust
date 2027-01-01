//! A constant-time, table-free, low-memory ARIA block cipher engine (RFC 5794), ported from
//! Bouncy Castle Java's `ARIAEngine`.
//!
//! This module provides ARIA -- a 128-bit block cipher with 128-, 192- and 256-bit keys, the Korean
//! standard block cipher (KS X 1213:2004) described in RFC 5794, which is the specification every
//! comment in this module cites -- under the library's key objects: [`ARIA128Key<M>`],
//! [`ARIA192Key<M>`] and [`ARIA256Key<M>`], a key bound to one mode `M`, validated and expanded
//! once, handing out that mode's encryptors and decryptors. The engines underneath,
//! [`ARIA128Internal`] and friends, evaluate the four S-boxes as Boolean circuits over bit-planes
//! rather than looking them up in tables, so they are constant-time and carry no tables at all;
//! the planes are 16 bits wide so that the working set stays small, which is what "lowmemory"
//! means here. See [Design](#design).
//!
//! An engine is a *permutation*, not a cipher you can encrypt data with, which is why it lives
//! under [`hazmat`]. See [Security Considerations](#-security-considerations-).
//!
//! # Usage Examples
//!
//! ## Modes of operation
//!
//! A key is built once, under a mode from `bouncycastle_symmetric::modes`, and used for as many
//! messages as needed: `CBC<PKCS7>` for CBC (NIST SP 800-38A Sec 6.2) with PKCS#7 padding, `CFB`
//! for CFB128 (Sec 6.3), `CFB8` for the `s = 8` segment size, a different and non-interoperable
//! mode costing one ARIA call per byte, `OFB` for OFB (Sec 6.4), and `CTR` for CTR (Sec 6.5) with a
//! 12-byte nonce and a 4-byte counter; `GCM` and `CCM<N, T>` for the authenticated modes (NIST SP
//! 800-38D and 800-38C), `CMAC` and `GMAC` for the MACs, and `KW` and `KWP` for the key wraps (SP
//! 800-38F; RFC 5794 Appendix B). The aliases [`ARIA_CBC_128`], [`ARIA_CFB_128`],
//! [`ARIA_CFB8_128`], [`ARIA_OFB_128`], [`ARIA_CTR_128`], [`ARIA_GCM_128`], [`ARIA_CCM_128`],
//! [`ARIA_CMAC_128`], [`ARIA_GMAC_128`], [`ARIA_KW_128`], [`ARIA_KWP_128`] and their `_192` /
//! `_256` siblings name the workers the keys hand out.
//! `CBC_CS1`, `CBC_CS2` and `CBC_CS3` (and `CTS`, which is `CBC_CS3`) are CBC with ciphertext
//! stealing (Addendum to NIST SP 800-38A), whose workers [`ARIA_CBC_CS1_128`] and its
//! siblings name.
//!
//! CBC is a block cipher, so it is defined only on whole blocks and the key's mode carries a
//! padding scheme to bridge the difference; the CFB modes, OFB and CTR are stream ciphers and take
//! any length with no padding at all; GCM and CCM authenticate as well as encrypt, and are the
//! modes to prefer. See the `bouncycastle_symmetric::modes` module docs for the comparison.
//!
//! ```
//! use bouncycastle_symmetric::aria::ARIA256Key;
//! use bouncycastle_symmetric::modes::CBC;
//! use bouncycastle_symmetric::padding::PKCS7;
//! use bouncycastle_core::key_material::{KeyMaterial, KeyType};
//! use bouncycastle_core::symmetric_key::{FromKeyMaterial, SymmetricDecryptionKey};
//! use bouncycastle_core::symmetric_key::SymmetricEncryptionKey;
//! use bouncycastle_rng::HashDRBG_SHA512;
//!
//! let mut rng = HashDRBG_SHA512::new_from_os();   // one RNG, held across messages
//! let material = KeyMaterial::<32>::from_bytes_as_type(&[0x42; 32], KeyType::SymmetricCipherKey)
//!     .expect("a 32-byte symmetric cipher key");
//! let key = ARIA256Key::<CBC<PKCS7>>::from_key_material(&material)
//!     .expect("a valid ARIA-256 key");
//!
//! // Any length: PKCS#7 pads it out to whole blocks, so 50 bytes is as good as 48.
//! let plaintext = [0x5Au8; 50];
//!
//! // The IV is drawn from `rng` and returned; the `hazmat` `encrypt_iv` takes one from the
//! // caller, who must then make it unpredictable (SP 800-38A Appendix C).
//! let (iv, ciphertext) = key.encrypt(&mut rng, &plaintext).expect("encryption");
//! assert_eq!(ciphertext.len(), 64, "50 bytes padded out to four blocks");
//!
//! let recovered = key.decrypt(&iv, &ciphertext).expect("decryption");
//! assert_eq!(recovered, plaintext);
//! ```
//!
//! The stream modes take any length and return the initialisation data the same way:
//!
//! ```
//! use bouncycastle_symmetric::aria::ARIA256Key;
//! use bouncycastle_symmetric::modes::CTR;
//! use bouncycastle_core::key_material::{KeyMaterial, KeyType};
//! use bouncycastle_core::symmetric_key::{FromKeyMaterial, SymmetricDecryptionKey};
//! use bouncycastle_core::symmetric_key::SymmetricEncryptionKey;
//! use bouncycastle_rng::HashDRBG_SHA512;
//!
//! let mut rng = HashDRBG_SHA512::new_from_os();
//! let material = KeyMaterial::<32>::from_bytes_as_type(&[0x42; 32], KeyType::SymmetricCipherKey)
//!     .expect("a 32-byte symmetric cipher key");
//! let key = ARIA256Key::<CTR>::from_key_material(&material)
//!     .expect("a valid ARIA-256 key");
//!
//! // 50 bytes, and the ciphertext is 50 bytes: no padding anywhere.
//! let plaintext = [0x5Au8; 50];
//! let mut data = plaintext;
//! let (nonce, _) = key.encrypt_inplace(&mut rng, &mut data).expect("encryption");
//! assert_ne!(data, plaintext);
//!
//! key.decrypt_inplace(&nonce, &mut data).expect("decryption");
//! assert_eq!(data, plaintext);
//! ```
//!
//! For the block-aligned API -- whole blocks in place, through the block role pair -- make the
//! key under `CBC<Blocks>`; the padded aliases wrap the same worker.
//!
//! ## The raw permutation
//!
//! The engine transforms one block, and `KeyExpansion::new` on it is the one-shot:
//!
//! ```
//! use bouncycastle_symmetric::aria::hazmat::ARIA128Internal;
//! use bouncycastle_core::hazmat::{BlockPermutation, ElectronicCodeBook, KeyExpansion};
//! use bouncycastle_core::key_material::{KeyMaterial, KeyType};
//!
//! // RFC 5794 Appendix A.1, "128-Bit Key".
//! let key = KeyMaterial::<16>::from_bytes_as_type(
//!     &[0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
//!       0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f],
//!     KeyType::SymmetricCipherKey,
//! ).expect("a 16-byte symmetric cipher key");
//!
//! let aria = ARIA128Internal::new(&key).expect("a valid ARIA-128 key");
//!
//! let mut block = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
//!                  0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
//! aria.encrypt_block(&mut block);
//! assert_eq!(block, [0xd7, 0x18, 0xfb, 0xd6, 0xab, 0x64, 0x4c, 0x73,
//!                    0x9d, 0xa9, 0x5f, 0x3b, 0xe6, 0x45, 0x17, 0x78]);
//!
//! // The same value decrypts, from the same round keys -- there is no separate decryptor.
//! aria.decrypt_block(&mut block);
//! assert_eq!(block, [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
//!                    0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
//! ```
//!
//! The 192- and 256-bit variants are [`ARIA192Internal`] and [`ARIA256Internal`], constructed
//! from a `KeyMaterial<24>` and a `KeyMaterial<32>`; a key of the wrong length does not compile.
//!
//! ## Four blocks at a time
//!
//! Each S-box circuit substitutes 16 bytes per pass and a substitution layer sends four bytes of
//! every block through each of the four S-boxes, so four independent blocks cost the same as one.
//! Where a caller has four, [`ARIAInternal::encrypt_4blocks`] is four times the throughput of four
//! `encrypt_block` calls, and it is also the four-block batch `BlockPermutation::encrypt_4blocks`
//! offers to modes:
//!
//! ```
//! use bouncycastle_symmetric::aria::hazmat::ARIA256Internal;
//! use bouncycastle_symmetric::aria::LANES;
//! use bouncycastle_core::hazmat::{BlockPermutation, ElectronicCodeBook, KeyExpansion};
//! use bouncycastle_core::key_material::{KeyMaterial, KeyType};
//!
//! let key = KeyMaterial::<32>::from_bytes_as_type(&[0x42; 32], KeyType::SymmetricCipherKey)
//!     .expect("a 32-byte symmetric cipher key");
//! let aria = ARIA256Internal::new(&key).expect("a valid ARIA-256 key");
//!
//! let mut blocks: [[u8; 16]; LANES] = core::array::from_fn(|i| [i as u8; 16]);
//! let original = blocks;
//! aria.encrypt_4blocks(&mut blocks);
//! aria.decrypt_4blocks(&mut blocks);
//! assert_eq!(blocks, original);
//! ```
//!
//! # Design
//!
//! ARIA is a substitution-permutation network of 12, 14 or 16 rounds (Sec 2.3). A round XORs a
//! 128-bit round key into the state, puts each of the 16 bytes through one of four 8-bit S-boxes
//! -- `SB1`, `SB2` and their inverses `SB3`, `SB4`, assigned by byte position and alternating
//! between two patterns in odd and even rounds (Sec 2.4.2) -- and mixes the bytes with the
//! diffusion layer `A`, a 16x16 binary matrix in which every output byte is the XOR of seven input
//! bytes (Sec 2.4.3). The last round substitutes without diffusing and adds an extra round key. The
//! key schedule (Sec 2.2) runs three rounds of the same functions over the key with fixed
//! constants derived from `1/pi`, then takes every round key as an XOR of two rotated results.
//! Decryption is the same network with the round keys reversed and passed through `A`.
//!
//! ## Why not a lookup table
//!
//! Sec 2.4.2 presents the S-boxes as tables, and a straightforward implementation stores the four
//! 256-byte tables. A table indexed by a byte of the state is indexed by secret data, so on any
//! CPU with a data cache the memory access pattern, and hence the timing, depends on the key and
//! the data.
//! That is the classic cache-timing attack on table-driven block ciphers, and it is not fixable
//! while the lookup remains -- in the cipher or in the key schedule, whose three `FO`/`FE` calls go
//! through the S-boxes too.
//!
//! ## The S-boxes as circuits
//!
//! This module has no table outside its tests. `SB1` is the AES S-box, and every one of the four
//! S-boxes is inversion in GF(2^8) between two affine maps -- for `SB2` a fact **found by
//! exhaustive search** against the Sec 2.4.2 table, not taken from recall: of the 256 possible
//! input constants exactly one admits such a decomposition, and it is unique up to the inverse's
//! own symmetries. So the 62-gate non-linear section of the Boyar-Peralta AES circuit does the
//! inversion in all four, with generated affine top and bottom layers pinned by exhaustive
//! 256-input tests; `SB1` uses the Boyar-Peralta program verbatim. Each S-box is a circuit of
//! roughly 120 gates; the `sbox` module docs give the exact counts and the derivation.
//!
//! A substitution layer sends four bytes of each block through each S-box -- the four bytes of one
//! *class word*, the column of the 4x4 byte matrix -- and each circuit's eight `u16` planes hold 16
//! byte positions, so the engine works on **four blocks at once**: each round transposes every
//! block's rows into class words, runs each of the four circuits once on that class word from all
//! four blocks, transposes back, and diffuses per block. The blocks never mix. The diffusion layer
//! is computed in the word-level form the 32-bit implementations use (a per-word byte parity, six
//! word XORs, three fixed byte permutations, six word XORs again), a decomposition verified against
//! the sixteen equations of Sec 2.4.3 rather than recalled; see the `round` module.
//!
//! Beyond the S-boxes, this module stores one schedule that serves both directions (a
//! direction-aware engine typically lays the keys out differently per direction at
//! initialisation; here the decryption keys of Sec 2.2 are derived from the stored encryption
//! keys as each round needs them); the block methods are infallible (the run-time buffer and
//! initialisation checks are compile-time facts here); and the constructors require a key tagged
//! as a symmetric cipher key of at least the strength its length implies, as every cipher in this
//! workspace does.
//!
//! ## Why "lowmemory"
//!
//! Two things. First, no tables: the S-boxes are code, as [above](#why-not-a-lookup-table).
//! Second, the working set. Eight `u32` planes would take eight blocks per pass and double the
//! throughput, but every per-call buffer -- the block state, the planes -- would double with them.
//! Four lanes over `u16` planes keep the per-call working state -- the block state, the class
//! words and the planes -- near 100 bytes; what a call costs on the stack with the circuits'
//! spills and the frames under it is in [Memory Usage](#memory-usage).
//!
//! # Memory Usage
//!
//! No heap allocation and no lookup tables. The persistent state is the encryption round keys of
//! Sec 2.2, one more than the number of rounds, 16 bytes each, held once in the key; a worker adds
//! the mode's own state and a reference to the key:
//!
//! | Type | Key | Rounds | Round keys (persistent) | Tables |
//! |---|---|---|---|---|
//! | [`ARIA128Internal`] | 16 B | 12 | 13 x 16 = 208 B | 0 B |
//! | [`ARIA192Internal`] | 24 B | 14 | 15 x 16 = 240 B | 0 B |
//! | [`ARIA256Internal`] | 32 B | 16 | 17 x 16 = 272 B | 0 B |
//!
//! Per-call stack usage is the four-block working state -- four words per block, 64 bytes -- plus
//! the four class words being substituted (16 bytes), the eight `u16` planes (16 bytes), one round
//! key (16 bytes) and the circuits' temporaries. Every entry point runs the same four-lane circuit,
//! so the cost is the same at every key length, and only key expansion depends on it. Measured as
//! the deepest frame chain below each entry point's `measure` closure in
//! `mem_usage_benches/src/bench_aria_mem_usage.rs`: the closure, then the out-of-line
//! `encrypt_4blocks` / `decrypt_4blocks` (or the schedule's `expand`), `fo` / `fe`,
//! `substitution_layer` and `ortho` frames under it, from the compiler's frame-layout remarks and
//! the disassembly of the release build (x86-64, rustc 1.97 nightly, return addresses included):
//!
//! | Entry point | ARIA-128 | ARIA-192 | ARIA-256 |
//! |---|---|---|---|
//! | `new` (key expansion) | 1040 B | 1136 B | 1232 B |
//! | `encrypt_block` | 416 B | 416 B | 416 B |
//! | `decrypt_block` | 496 B | 496 B | 496 B |
//! | `encrypt_2blocks` | 432 B | 432 B | 432 B |
//! | `decrypt_2blocks` | 496 B | 496 B | 496 B |
//! | `encrypt_4blocks` | 320 B | 320 B | 320 B |
//! | `decrypt_4blocks` | 400 B | 400 B | 400 B |
//!
//! Decryption costs more than encryption because it derives each round's decryption key from
//! the stored encryption keys (one diffusion-layer application per round, see `schedule`) rather
//! than reading a second schedule; the one- and two-block calls go through the four-block
//! circuit with the spare lanes filled, and carry its frame on top of their own.
//!
//! For comparison, a straightforward implementation carries 1 KiB of S-box tables on top of a
//! round-key array of the same size as here (plus 256 bytes of diffusion masks).
//!
//! # 🚨 Security Considerations 🚨
//!
//! ## A block permutation is not a cipher
//!
//! [`ARIA128Internal`] and its siblings transform exactly 16 bytes. Using one directly on data
//! means ECB, which is not confidential: identical plaintext blocks produce identical ciphertext
//! blocks, so structure in the plaintext survives encryption. **Do not do it.** Use a mode of
//! operation, and prefer an authenticated one so that ciphertext tampering is detected. RFC 5794
//! Appendix B assigns object identifiers to ARIA in ECB, CBC, CFB, OFB, CTR, CMAC, OCB2, GCM, CCM
//! and key-wrap modes; the ECB one exists for completeness, not as a recommendation. That is why
//! the permutation lives under [`hazmat`]; [`bouncycastle_core::hazmat`] lists the supported uses.
//! An `ARIA128Key<ECB<PKCS7>>`, `<ECB<NoPadding>>` or `<ECB<Blocks>>` hands out ECB through the
//! key API as well, and the same warning applies to it. The authenticated modes are
//! `ARIA128Key<GCM>` and `<CCM<N, T>>`.
//!
//! ## Constant-time properties
//!
//! By construction there is no secret-dependent memory access and no secret-dependent branch, in
//! the cipher *or* in the key schedule: the three `FO`/`FE` calls of Sec 2.2 go through the same
//! circuits as the rounds. The only branches are the round loop and the lane loops, which count
//! over public constants, and the odd/even test on the public round counter.
//!
//! Caveats worth stating plainly:
//!
//! * The Rust compiler makes no guarantee it will preserve this. The code is written so that the
//!   natural code generation is straight-line, and `#![forbid(unsafe_code)]` rules out the usual
//!   ways of forcing the issue, but the property is not contractual.
//! * The four-block working state is not scrubbed after a call. The round keys, and during
//!   expansion `KL`, `KR`, `W0 .. W3` and the candidate round keys, are wrapped in `Secret` and
//!   so zeroized on drop; the by-value temporaries of the rounds and of key expansion are not.
//! * The diffusion layer's byte parity is a secret, so step 1 of `diffuse` is written as
//!   rotations and XORs: a multiply by `0x0101_0101`, and the shift-and-OR broadcast that LLVM
//!   folds back into one, would put it through the multiplier. No source-level test can see that,
//!   so the check is on the release assembly: `cargo rustc -p bouncycastle-symmetric --release --lib
//!   -- --emit asm`, then `grep -c imul target/release/deps/bouncycastle_symmetric-*.s`, which must be
//!   zero. It was 44 with the shift-and-OR form.
//! * Constant-time execution says nothing about power or electromagnetic side channels.
//!
//! ## Security strength
//!
//! RFC 5794 Sec 3 reports ARIA "designed to be resistant to all known attacks on block ciphers",
//! with an independent analysis by the COSIC group finding no flaw. Each variant's
//! `MAX_SECURITY_STRENGTH` is its key length: 128, 192 or 256 bits.
//!
//! # The `fips` feature
//!
//! ARIA is not a FIPS-approved algorithm and has no self-test. It is a service of the FIPS
//! 140-3 module all the same, so with the crate's off-by-default `fips` cargo feature it is
//! behind the module-wide gate (`bouncycastle_digest::integrity::module_gate`), as
//! every service with no self-test of its own is:
//!
//! * No ARIA key of any kind -- every mode, every key length and the raw permutation under
//!   [`hazmat`] -- is made in the error state (`bouncycastle_core::fips::error_state()`), nor,
//!   in a program built with `--cfg bouncycastle_fips_integrity`, unless its software integrity
//!   test passes; the first such constructor runs that test. The constructors return
//!   `SymmetricCipherError::SelfTestNotPassed`, before any check of the key.
//! * A key or worker that exists when the module enters the error state panics on its next block
//!   operation, or before it releases buffered keystream or a GCM or GMAC tag
//!   (`BlockPermutation::assert_operational`): data output is inhibited in that state.
//!
//! # Provenance
//!
//! * **Source engine.** The constants, byte-array `A`, `SL1`/`SL2`, `FO`/`FE` and key schedule
//!   this module reproduces, and the S-box tables the circuits are verified against, come from
//!   Bouncy Castle Java's `ARIAEngine`. A direct transcription of it, including its fused
//!   multiply-broadcast round, lives in the tests (`tests/aria_common/mod.rs`) and this engine is
//!   checked against it on thousands of inputs.
//! * **Normative reference: RFC 5794**, "A Description of the ARIA Encryption Algorithm" (Lee,
//!   Lee, Kim, Kwon, Kim; March 2010). Every function cites its section. The S-box tables, the
//!   diffusion equations and the constants were extracted mechanically from the text of the RFC.
//! * **The non-linear section of the S-box circuits** is from the 113-gate straight-line program
//!   `SLP_AES_113.txt` in Peralta's circuit collection, described in J. Boyar and R. Peralta, "A
//!   new combinational logic minimization technique with applications to cryptology",
//!   <https://eprint.iacr.org/2009/191.pdf>, as transcribed in `bouncycastle_symmetric::aes`.
//! * **The bit-plane transpose** is translated from BearSSL's `aes_ct` by Thomas Pornin (MIT
//!   licence), as in the AES module.
//! * Verified against RFC 5794 Appendix A -- the three ciphertexts, and for the 128-bit key every
//!   round key `ek1 .. ek13` and every intermediate value `P1 .. P11`; the ECB, CBC, CFB128, CFB8,
//!   OFB and CTR vectors of OpenSSL's `evpciph_aria.txt`, which are KISA's published ARIA test
//!   vectors (10 blocks under each key length); the vectors and invariants of
//!   `tests/aria/aria_bc_java_tests.rs`; the transcription of the source engine on thousands of keys and
//!   blocks in every lane, both directions; and Project Wycheproof's `aria_cbc_pkcs5_test.json`
//!   through the padded CBC keys, with `aria_ccm_test.json` and `aria_gcm_test.json` through the
//!   `CCM` and `GCM` mode traits over the engines.

mod bitslice;
mod cbc;
mod cbc_cs;
mod ccm;
mod cfb;
mod cfb8;
mod cmac;
mod ctr;
mod gcm;
mod gmac;
pub mod hazmat;
mod key;
mod kw;
mod ofb;
mod round;
mod sbox;
mod schedule;

/// The ARIA block length in bytes: 16 (RFC 5794 Sec 1.1, "encrypts 128-bit blocks").
pub const BLOCK_LEN: usize = 16;

/// The number of blocks the bit-sliced S-box circuits substitute at once. See
/// [`ARIAInternal::encrypt_4blocks`].
pub const LANES: usize = 4;

pub use cbc::{ARIA_CBC_128, ARIA_CBC_192, ARIA_CBC_256};
pub use cbc_cs::{
    ARIA_CBC_CS1_128, ARIA_CBC_CS1_192, ARIA_CBC_CS1_256, ARIA_CBC_CS2_128, ARIA_CBC_CS2_192,
    ARIA_CBC_CS2_256, ARIA_CBC_CS3_128, ARIA_CBC_CS3_192, ARIA_CBC_CS3_256, ARIA_CTS_128,
    ARIA_CTS_192, ARIA_CTS_256,
};
pub use ccm::{ARIA_CCM_128, ARIA_CCM_192, ARIA_CCM_256};
pub use cfb::{ARIA_CFB_128, ARIA_CFB_192, ARIA_CFB_256};
pub use cfb8::{ARIA_CFB8_128, ARIA_CFB8_192, ARIA_CFB8_256};
pub use cmac::{ARIA_CMAC_128, ARIA_CMAC_192, ARIA_CMAC_256};
pub use ctr::{ARIA_CTR_128, ARIA_CTR_192, ARIA_CTR_256};
pub use gcm::{ARIA_GCM_128, ARIA_GCM_192, ARIA_GCM_256};
pub use gmac::{ARIA_GMAC_128, ARIA_GMAC_192, ARIA_GMAC_256};
pub use key::{ARIA128Key, ARIA192Key, ARIA256Key};
pub use kw::{ARIA_KW_128, ARIA_KW_192, ARIA_KW_256, ARIA_KWP_128, ARIA_KWP_192, ARIA_KWP_256};
pub use ofb::{ARIA_OFB_128, ARIA_OFB_192, ARIA_OFB_256};
pub use schedule::{ARIA128Params, ARIA192Params, ARIA256Params, ARIAParams};

// Imports needed for docs
#[allow(unused_imports)]
use hazmat::{ARIA128Internal, ARIA192Internal, ARIA256Internal, ARIAInternal};
// end of imports needed for docs
