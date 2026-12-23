//! A constant-time, table-free Triple DES block cipher (NIST SP 800-67 Rev 2, TDEA), under the
//! library's key objects.
//!
//! [`TDES3Key<M>`] is a three-key TDEA bundle under the mode `M`, and the decryption-only
//! [`TDES2Key<M>`] a two-key one; each hands out the mode's workers through the role traits in
//! `bouncycastle_core::symmetric_key`. The engines underneath, [`TDESInternal`] and
//! [`TDES2Internal`], are implemented as a Boolean circuit over bit-planes rather than by lookups
//! in S-box tables, which makes them constant-time; see [Design](#design). They are
//! *permutations*, not ciphers you can encrypt data with, which is why they live under [`hazmat`],
//! and TDEA is a **legacy algorithm**: see [Security Considerations](#-security-considerations-)
//! before using it for anything new.
//!
//! # Usage Examples
//!
//! ## Modes of operation
//!
//! A key is built once, under a mode from `bouncycastle_symmetric::modes`, and used for as many
//! messages as the data limit allows: `CBC<PKCS7>` for CBC (SP 800-38A Sec 6.2) with PKCS#7
//! padding, `CFB` for CFB64 (Sec 6.3), `CFB8` for the `s = 8` segment size, a different and
//! non-interoperable mode costing one TDES call per byte, `OFB` for OFB (Sec 6.4), `CTR<6, 8>`
//! for CTR (Sec 6.5) with a
//! 6-byte nonce and a 2-byte counter, and `ECB<PKCS7>` for ECB (Sec 6.1), which has no IV and is
//! for interoperability and test vectors only -- see
//! [A block permutation is not a cipher](#a-block-permutation-is-not-a-cipher); and `TKW` for
//! TDEA Key Wrap (SP 800-38F Sec 7), legacy only. The aliases [`TDES_CBC`], [`TDES_CFB`],
//! [`TDES_CFB8`], [`TDES_OFB`], [`TDES_CTR`], [`TDES_ECB`] and [`TDES_TKW`] name the workers the
//! key hands out.
//!
//! SP 800-38A Appendix E is what makes these the standard TDEA modes: "the TECB, TCBC, and TOFB
//! modes in ANSI X9.52 are equivalent to the ECB, CBC, and OFB modes in this recommendation, with
//! the TDEA as the underlying block cipher", TCFB likewise to CFB, and
//! CTR with TDEA is explicitly allowed as well.
//!
//! CBC is a block cipher, so it is defined only on whole blocks and the key's mode carries a
//! padding scheme to bridge the difference; the CFB modes, OFB and CTR are stream ciphers and take
//! any length with no padding at all. See the `bouncycastle_symmetric::modes` module docs for the
//! comparison, and [`TDES_CBC`] for why the scheme is named in the type.
//!
//! ```
//! use bouncycastle_symmetric::tdes::TDES3Key;
//! use bouncycastle_symmetric::modes::CBC;
//! use bouncycastle_symmetric::padding::PKCS7;
//! use bouncycastle_core::key_material::{KeyMaterial, KeyType};
//! use bouncycastle_core::symmetric_key::{FromKeyMaterial, SymmetricDecryptionKey};
//! use bouncycastle_core::symmetric_key::SymmetricEncryptionKey;
//! use bouncycastle_rng::HashDRBG_SHA512;
//!
//! let mut rng = HashDRBG_SHA512::new_from_os();   // one RNG, held across messages
//!
//! // Three distinct component keys; see `TDESInternal` for what a key bundle must satisfy.
//! let bytes: [u8; 24] = core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(1));
//! let material = KeyMaterial::<24>::from_bytes_as_type(&bytes, KeyType::SymmetricCipherKey)
//!     .expect("a 24-byte symmetric cipher key");
//! let key = TDES3Key::<CBC<PKCS7>>::from_key_material(&material).expect("a valid key bundle");
//!
//! // Any length: PKCS#7 pads it out to whole blocks, so 50 bytes is as good as 48.
//! let plaintext = [0x5Au8; 50];
//!
//! // The IV is drawn from `rng` and returned; the `hazmat` `encrypt_iv` takes one from the
//! // caller, who must then make it unpredictable (SP 800-38A Appendix C).
//! let (iv, ciphertext) = key.encrypt(&mut rng, &plaintext).expect("encryption");
//! assert_eq!(ciphertext.len(), 56, "50 bytes padded out to seven 8-byte blocks");
//!
//! let recovered = key.decrypt(&iv, &ciphertext).expect("decryption");
//! assert_eq!(recovered, plaintext);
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
//! use bouncycastle_symmetric::tdes::hazmat::TDESInternal;
//! use bouncycastle_core::hazmat::{BlockPermutation, ElectronicCodeBook, KeyExpansion};
//! use bouncycastle_core::key_material::{KeyMaterial, KeyType};
//!
//! // NIST CAVP TECBMMT3.rsp, [ENCRYPT] COUNT = 0: KEY1 || KEY2 || KEY3.
//! let key = KeyMaterial::<24>::from_bytes_as_type(
//!     &[0xe9, 0x7c, 0x83, 0x13, 0xba, 0x26, 0x5d, 0x43,
//!       0x25, 0x4c, 0xbf, 0x9e, 0x8f, 0x7c, 0x2a, 0xa8,
//!       0xa7, 0x54, 0xd6, 0x5e, 0x8a, 0xe9, 0x97, 0xe3],
//!     KeyType::SymmetricCipherKey,
//! ).expect("a 24-byte symmetric cipher key");
//!
//! let tdes = TDESInternal::new(&key).expect("a valid TDES key bundle");
//!
//! let mut block = [0x46, 0x56, 0xed, 0x81, 0xa8, 0xbc, 0x58, 0xa9];
//! tdes.encrypt_block(&mut block);
//! assert_eq!(block, [0x42, 0x6a, 0x0a, 0xc2, 0x65, 0x86, 0xbf, 0x6c]);
//!
//! // The same value decrypts, from the same schedule -- there is no separate decryptor.
//! tdes.decrypt_block(&mut block);
//! assert_eq!(block, [0x46, 0x56, 0xed, 0x81, 0xa8, 0xbc, 0x58, 0xa9]);
//! ```
//!
//! ## What a key bundle must satisfy
//!
//! A [`TDES3Key`] takes a 24-byte `Key1 || Key2 || Key3` and rejects it if the three component
//! keys are not pairwise distinct (SP 800-67r2 Sec 3.1) or if any of them is one of the 64 weak,
//! semi-weak or possibly weak DES keys (Sec 3.3.2). Parity bits are ignored throughout, as the
//! algorithm ignores them. The checks are listed at [`TDESInternal`].
//!
//! ## Two-key TDEA: decryption only
//!
//! [`TDES2Key`] takes the 16-byte `Key1 || Key2` of two-key TDEA (`Key3 = Key1`), which SP 800-131A
//! Rev 2 Table 1 lists as "Disallowed" for encryption and "Legacy use" for decryption. Its engine
//! sets `BlockPermutation::DECRYPT_ONLY`, so no encrypting worker can be made over it: the key's
//! `create_encryptor` refuses to compile under every mode, while its decryptors work. That gate
//! stops accidental encryption through the encrypting APIs, not deliberate use of the forward
//! cipher function: CTR and OFB decryption *are* their encryption, and a CFB decryptor under a
//! chosen IV maps a zero block to `CIPH(IV)`, so two-key encryption can be assembled from those
//! decryptors with the safe API alone (SP 800-38A defines the modes that way). A deployment that
//! must rule two-key encryption out altogether should expose only the CBC and ECB decryptors. The
//! aliases [`TDES2_CBC`], [`TDES2_CFB`], [`TDES2_CFB8`], [`TDES2_OFB`], [`TDES2_CTR`] and
//! [`TDES2_ECB`] are those decryptors, with the IV or nonce supplied by the caller as it was
//! received, and [`TDES2_TKW`] is the key unwrapper, with no wrapper beside it. CMAC follows the
//! same line: SP 800-131A Rev 2 Table 9 lists two-key TDEA CMAC generation as "Disallowed" and
//! verification as "Legacy use", and `CMAC`'s generating constructor carries the same compile-time
//! check, so a two-key key under CMAC verifies tags and cannot produce them. [`TDESKey`] carries no
//! MAC role at all; CMAC over either bundle is reached through the generic
//! `bouncycastle_symmetric::BlockCipherKey` (`BlockCipherKey<TDES2Internal, CMAC<8>>`), a hazmat type
//! name.
//!
//! ```
//! use bouncycastle_symmetric::tdes::TDES2Key;
//! use bouncycastle_symmetric::modes::CBC;
//! use bouncycastle_symmetric::padding::NoPadding;
//! use bouncycastle_core::key_material::{KeyMaterial, KeyType};
//! use bouncycastle_core::symmetric_key::{FromKeyMaterial, SymmetricDecryptionKey};
//!
//! // NIST CAVP TCBCMMT2.rsp, [DECRYPT] COUNT = 0.
//! let material = KeyMaterial::<16>::from_bytes_as_type(
//!     &[0xbc, 0xfe, 0x7f, 0x25, 0xf2, 0xb0, 0xa7, 0x2c,
//!       0x62, 0x76, 0xae, 0x1f, 0x38, 0x9d, 0x8a, 0xe9],
//!     KeyType::SymmetricCipherKey,
//! ).expect("a 16-byte symmetric cipher key");
//! let key = TDES2Key::<CBC<NoPadding>>::from_key_material(&material)
//!     .expect("a valid two-key bundle");
//! let iv = [0xf2, 0x9d, 0x4b, 0xa5, 0x17, 0x2f, 0xd2, 0x97];
//! let ciphertext = [0x1b, 0x38, 0x89, 0xc9, 0xdb, 0xe1, 0x0d, 0x03];
//!
//! let plaintext = key.decrypt(&iv, &ciphertext).expect("decryption");
//! assert_eq!(plaintext, [0x06, 0x11, 0xa4, 0x74, 0xfb, 0x09, 0x09, 0x78]);
//! ```
//!
//! # FIPS 140-3 self-test
//!
//! With the `fips` cargo feature (off by default, for `bouncycastle-fips` to turn on), three-key
//! TDEA has a power-on cryptographic algorithm self-test (CAST), `self_test()`: TDEA-CBC
//! encryption and decryption of two blocks against known answers from the NIST CAVP
//! `TCBCMMT3.rsp` vectors, and TDEA-CMAC generation and verification against the NIST ACVP
//! `CMAC-TDES` vectors (keying option 1), all compiled in. No three-key key -- [`TDES3Key`] under
//! every mode, `BlockCipherKey<TDESInternal, _>` (CMAC, TKW) and [`TDESInternal`]'s own
//! `KeyExpansion::new` -- is made until it has passed. If it has not run, the first such
//! constructor called runs it (others called meanwhile wait for that run) and makes the key only
//! if it passes; otherwise the constructors return `SymmetricCipherError::SelfTestNotPassed`.
//! `self_test_status()` says where it stands. If it,
//! or any other algorithm's self-test, fails, the module enters the error state
//! (`bouncycastle_core::fips::error_state`) for the rest of the process: new keys are refused and
//! a three-key key or worker that already exists panics on its next block, or before it releases
//! keystream buffered by an earlier CTR, OFB or CFB call.
//!
//! **Two-key TDEA is outside the self-test, and behind the module-wide gate.** SP 800-131A Rev 2
//! allows two-key TDEA for legacy decryption only, which is all this library offers of it; it is
//! not an approved service, so this CAST does not cover it and making a [`TDES2Key`] or a
//! [`TDES2Internal`] neither waits for the CAST nor runs it. It is still a service of the module,
//! whose data output is inhibited in the error state: there its constructors return
//! `SymmetricCipherError::SelfTestNotPassed`, as they do if the software integrity test of a
//! program built with it fails, and a two-key key or worker that already exists panics on its
//! next block, or before it releases buffered keystream.
//!
//! # Design
//!
//! ## Why not a lookup table
//!
//! The DEA's eight selection functions S1..S8 are given as tables (SP 800-67r2 Appendix A), and
//! nearly every implementation, Bouncy Castle's `DESEngine` in the Java and C# ports among them,
//! stores them as such -- usually pre-combined with the permutation `P` into eight 64-entry word
//! tables. A table indexed by six bits of `K xor E(R)` is indexed by secret data, so on any CPU
//! with a data cache the memory access pattern, and hence the timing, depends on the key.
//!
//! ## An S-box layer with no table
//!
//! This module has no tables at run time. The eight S-boxes are treated as thirty-two 6-to-1-bit
//! Boolean functions, and each of those has an algebraic normal form: an XOR of ANDs of its inputs.
//! The ANF coefficients are derived from the spec's tables at compile time, in a `const fn`, and
//! the round function evaluates all thirty-two ANFs at once by Horner's scheme -- 63 ANDs and 63
//! XORs on `u32` words, with the six input bits of every S-box held one per word, replicated
//! across the four bit positions of the S-box's output nibble. Nothing is ever indexed by a
//! secret, and nothing branches on one. The `sbox` and `des` module docs give the full derivation
//! and the bit layout; they are the place to start when reading the source.
//!
//! The rest of the round is masks and rotations: `E` is never materialised as a 48-bit value but
//! read straight out of `R`'s nibbles and their neighbours, and `P` is nineteen mask-and-rotate
//! groups. The key schedule stores each round key in two words shaped to be XORed into that
//! layout, so no PC-2 or rearrangement happens per round.
//!
//! ## One schedule, both directions
//!
//! SP 800-67r2 Sec 2.2: the inverse transformation is "the very same algorithm" with the round
//! keys used in the opposite order. So the inverse cipher operation reads the same stored schedule
//! backwards, and one [`TDESInternal`] value encrypts and decrypts. TDEA's `IP^-1` at the end of
//! one DEA transformation and `IP` at the start of the next cancel, and are skipped, which changes
//! no intermediate value the spec defines.
//!
//! ## The key holds the engine, the workers borrow it
//!
//! For every TDEA mode the key's state is the expanded engine itself, and the workers a key hands
//! out borrow it, so `create_encryptor` and `create_decryptor` copy no schedule. That is the
//! shape `bouncycastle_symmetric::aes` has, and [`TDESKey`] is generic over the engine for the same reason
//! `AESKey` is over its parameters.
//!
//! # Memory Usage
//!
//! There are no lookup tables and no heap allocation. The only persistent state is the DEA key
//! schedules, held once in the key:
//!
//! | Type | Key | Rounds | Schedule (persistent) | Tables |
//! |---|---|---|---|---|
//! | [`TDESInternal`] | 24 B | 3 x 16 | 384 B | 0 B |
//! | [`TDES2Internal`] | 16 B | 3 x 16 | 256 B | 0 B |
//!
//! A [`TDESKey`] is the engine and four bytes for the strength it reports, 388 and 260 bytes
//! under every mode. The generic `BlockCipherKey` over an engine keeps eight bytes for the
//! strength, 392 and 264 bytes under TKW, and under CMAC the two 8-byte subkeys as well, 408 and
//! 280 bytes.
//!
//! Each round key is 48 bits stored as two 32-bit words (see the `schedule` module for the
//! packing), so 128 bytes per DEA key. Per-call stack usage is a few words of block state, the
//! six 4-byte input planes, and a 128-byte working array for the ANF evaluation, most of which the
//! compiler keeps in registers. A worker adds the mode's own state (an IV or counter block) and a
//! reference to the key. Measured as the deepest frame chain below each entry point's `measure`
//! closure in `mem_usage_benches/src/bench_tdes_mem_usage.rs`, from the compiler's frame-layout
//! remarks and the disassembly of the release build (x86-64, rustc 1.97 nightly, return addresses
//! included): `new` and the one-block calls keep a frame under the closure, the engine's `new`
//! with the schedule's `expand` below it and the out-of-line `encrypt_block` / `decrypt_block`,
//! while the two- and four-block calls are inlined into the closure. The two-key engine is
//! decryption-only, so only its decrypting entry points are measured:
//!
//! | Entry point | [`TDESInternal`] | [`TDES2Internal`] |
//! |---|---|---|
//! | `new` (key expansion) | 1304 B | 920 B |
//! | `encrypt_block` / `decrypt_block` | 104 B | 104 B (decrypt) |
//! | `encrypt_2blocks` / `decrypt_2blocks` | 80 B | 80 B (decrypt) |
//! | `encrypt_4blocks` / `decrypt_4blocks` | 112 B | 112 B (decrypt) |
//!
//! For comparison, the table-driven `DESEngine` carries 2 KiB of combined S/P tables.
//!
//! # 🚨 Security Considerations 🚨
//!
//! ## TDEA is a legacy algorithm
//!
//! NIST withdrew SP 800-67 Rev 2 on 1 January 2024. Its announcement
//! (<https://csrc.nist.gov/news/2023/nist-to-withdraw-sp-800-67-rev-2>): "The scheduled
//! withdrawal of SP 800-67 Rev. 2 will signify that TDEA is no longer an approved block cipher.
//! TDEA will continue to be allowed for the decryption, key unwrapping, and verification of MACs
//! of already-protected data".
//! SP 800-131A Rev 2, Table 1, gives the transition: three-key TDEA encryption "Deprecated through
//! 2023, Disallowed after 2023", three-key decryption "Legacy use", two-key encryption
//! "Disallowed". Its Table 6 says the same of key wrapping: two-key wrapping "Disallowed",
//! three-key wrapping "Deprecated through 2023, Disallowed after 2023" unless other NIST guidance
//! allows it, and unwrapping under either "Legacy use". SP 800-57 Part 1 Rev 5, Table 2, rates
//! 3TDEA at 112 bits of security, which is what [`TDESInternal`] reports as its maximum strength.
//!
//! This module exists so that data and protocols that still depend on TDEA can be handled. Do not
//! choose it for a new design; use AES from `bouncycastle_symmetric::aes`.
//!
//! `BlockPermutation::DECRYPT_ONLY` records this library's policy, not NIST's status: it is set
//! for two-key TDEA alone. Three-key TDEA encryption, which SP 800-131A Rev 2 also disallows
//! after 2023, stays available here because the OpenSSL provider this library serves exposes it,
//! and three-key TKW wrapping, the one SP 800-38F key wrap over TDEA, and three-key CMAC
//! generation (Table 9: "Deprecated through 2023, Disallowed after 2023", reachable only through
//! `bouncycastle_symmetric::BlockCipherKey`) are kept on the same terms; a deployment that must not
//! encrypt, wrap or generate tags under TDEA should not use [`TDES3Key`]'s encrypting and
//! wrapping roles or a `BlockCipherKey<TDESInternal, CMAC<8>>`.
//!
//! ## The 64-bit block, and the data limit
//!
//! SP 800-67r2 Sec 3.4: "One key bundle shall not be used to apply cryptographic protection (e.g.,
//! encrypt) more than 2^20 64-bit data blocks" -- in total, across all messages, and counted as the
//! blocks TDEA processes: 8 MiB of plaintext for ECB, CBC, CFB64, OFB and CTR, 1 MiB for CFB8 (one
//! block operation per byte), and 699,048 bytes of TKW plaintext (six block operations per 4-byte
//! semiblock), which is where the `tdes-*` CLI commands stop. The limit exists because a 64-bit
//! block cipher in CBC or CFB leaks plaintext relationships once about 2^32 blocks have been seen
//! under one key (the birthday bound). This module cannot count blocks across the uses of a key, so
//! the limit has to be enforced by whoever manages the key.
//!
//! The CTR alias has a further constraint from the small block, explained at [`TDES_CTR`].
//!
//! ## A block permutation is not a cipher
//!
//! [`TDESInternal`] transforms exactly 8 bytes. Using it directly on data means ECB, which is not
//! confidential: identical plaintext blocks produce identical ciphertext blocks, so structure in
//! the plaintext survives encryption. **Do not do it.** Use a mode of operation, and prefer an
//! authenticated one so that ciphertext tampering is detected.
//!
//! The [`TDES_ECB`] alias gives that same block-by-block operation the mode API, so that systems
//! and specifications which require ECB -- and test-vector harnesses -- can use it through the
//! same interface as the other modes. Like the CBC alias it carries a padding scheme, which is
//! what lets it accept data of any length. Neither the mode API nor the padding makes ECB
//! confidential. That is why the permutations and the ECB aliases live under [`hazmat`];
//! [`bouncycastle_core::hazmat`] lists the supported uses.
//!
//! ## Constant-time properties
//!
//! By construction there is no secret-dependent memory access and no secret-dependent branch, in
//! the cipher *or* in the key schedule (PC-1 and PC-2 iterate over public tables and shift the key
//! by public amounts) *or* in the weak-key check (a structural test on `C0` and `D0`, not a table
//! comparison). The only branches are the round loops and the public direction flag.
//!
//! Caveats worth stating plainly:
//!
//! * The Rust compiler makes no guarantee it will preserve this. The code is written so that the
//!   natural code generation is straight-line, and `#![forbid(unsafe_code)]` rules out the usual
//!   ways of forcing the issue, but the property is not contractual.
//! * The working state of a block is not scrubbed after the call. Only the key schedule is wrapped
//!   in `Secret`, and so only it is guaranteed to be zeroized on drop; the three 64-bit key words
//!   examined during construction are ordinary locals.
//! * Constant-time execution says nothing about power or electromagnetic side channels.
//!
//! # Provenance
//!
//! * Normative reference: **NIST SP 800-67 Rev 2** (withdrawn January 2024), for the DEA engine
//!   (Sec 2, Appendix A), TDEA (Sec 3.1), the key requirements (Sec 3.3) and the data limit (Sec
//!   3.4). Every table is transcribed from it and cross-checked against **FIPS 46-3**, whose
//!   Appendix 1 is identical. Modes: **NIST SP 800-38A**, Appendix E for TDEA. Status: **SP
//!   800-131A Rev 2** Table 1; strength: **SP 800-57 Part 1 Rev 5** Table 2.
//! * The view of the S-boxes as thirty-two "T-boxes" evaluated in parallel by a tree of
//!   `a ^ (x & b)` steps is from Thomas Pornin's `des_ct.c` in BearSSL (MIT licence). This module
//!   derives the tree's constants from the spec tables at compile time rather than hard-coding
//!   them. The `IP` / `IP^-1` swap network is Richard Outerbridge's, via Crypto++ (public domain)
//!   and BearSSL's `des_support.c`; the rotation groups of `P` were regenerated from Table 3.
//!   Each is pinned to the spec's table by a unit-vector test, which for a bit permutation is
//!   exhaustive.
//! * Behavioural cross-reference: Bouncy Castle Java's `DESedeEngine` and `DESedeParameters`.
//!   Where this module is stricter -- it rejects the 48 possibly-weak keys as well as the 16 weak
//!   and semi-weak ones, requires distinct component keys, and confines two-key TDEA to a
//!   decryption-only key -- the module docs say so and cite the SP 800-67r2 and SP 800-131A Rev 2
//!   text that motivates it.
//! * Verified against the NIST CAVP TDES Multi-block Message Test vectors `TECBMMT{2,3}`,
//!   `TCBCMMT{2,3}`, `TCFB64MMT{2,3}`, `TCFB8MMT{2,3}` and `TOFBMMT{2,3}`, from the `bc-test-data`
//!   repository.

mod cbc;
mod cfb;
mod cfb8;
mod ctr;
mod des;
pub mod hazmat;
mod key;
mod ofb;
mod sbox;
mod schedule;
#[cfg(feature = "fips")]
mod self_test;
mod tkw;

/// The DEA block length in bytes: 64 bits (SP 800-67r2 Sec 2).
pub const BLOCK_LEN: usize = 8;

/// The length of a three-key TDEA key bundle in bytes: three 64-bit DEA keys,
/// `Key1 || Key2 || Key3` (SP 800-67r2 Sec 3.1).
pub const KEY_LEN: usize = 24;

/// The length of a two-key TDEA key bundle in bytes: `Key1 || Key2`, with `Key3 = Key1`
/// (SP 800-67r2 Sec 3.1).
pub const KEY_LEN_2KEY: usize = 16;

pub use cbc::{TDES_CBC, TDES2_CBC};
pub use cfb::{TDES_CFB, TDES2_CFB};
pub use cfb8::{TDES_CFB8, TDES2_CFB8};
pub use ctr::{CTR_NONCE_LEN, TDES_CTR, TDES2_CTR};
pub use key::{TDES2Key, TDES3Key, TDESEngine, TDESKey};
pub use ofb::{TDES_OFB, TDES2_OFB};
#[cfg(feature = "fips")]
pub use self_test::{self_test, self_test_status};
pub use tkw::{TDES_TKW, TDES2_TKW};

// Imports needed for docs
#[allow(unused_imports)]
use hazmat::{TDES_ECB, TDES2_ECB, TDES2Internal, TDESInternal};
// end of imports needed for docs
