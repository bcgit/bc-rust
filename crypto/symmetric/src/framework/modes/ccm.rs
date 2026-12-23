//! The CCM mode of operation: Counter with Cipher Block Chaining-Message Authentication Code
//! (NIST SP 800-38C, May 2004, errata update 07-20-2007).
//! Sec 6.1, the generation-encryption process, and Sec 6.2, the decryption-verification process.
//!
//! CCM is an *authenticated* mode: it produces a tag as well as a ciphertext, and decryption either
//! returns the plaintext or a [`SymmetricCipherError::AEADTagCheckFailed`].
//! It is built from two mechanisms under a single key: (Sec 5.2):
//! "The same key, K, is used for both the CTR and CBC-MAC mechanisms within CCM".
//!
//! Only the forward cipher function is ever used, in both directions, so a
//! permutation that implements nothing but `encrypt_block` works here.
//!
//! # Usage Examples
//!
//! CCM must know the payload length before it starts (Sec 3). A key bound to [`CCM`] takes the
//! lengths per message through the AEAD *declared-length* role pair, and the in-place role pair's
//! one-shots take any length with no second buffer; a key bound to [`CCM_Packet`] fixes them in the type, as the
//! [`CCMPacketEncryptor`] / [`CCMPacketDecryptor`] streams it hands out do: `DATA_LEN` bytes of payload
//! exactly, up to `AAD_LEN` of AAD. The nonce is drawn unless a `_nonce` form is used; CCM needs
//! it unique, not random (Sec 5.3), so a caller with a counter supplies its own. The AAD is
//! authenticated but not encrypted, and the tag is the extra output.
//!
//! The key holds the mode's key state and calls the mode traits, which is the route over the toy
//! permutation:
//!
//! ```
//! # mod toy { include!("../../../tests/common/toy_block_cipher.rs"); }
//! # use bouncycastle_core::traits::Algorithm;
//! # use toy::ToyBlockCipher;
//! use bouncycastle_core::errors::SymmetricCipherError;
//! use bouncycastle_core::hazmat::{AEADInPlaceDecryptMode, AEADInPlaceEncryptMode, ElectronicCodeBook, KeyExpansion, Mode};
//! use bouncycastle_core::key_material::{KeyMaterial128, KeyType};
//! use bouncycastle_symmetric::modes::CCM;
//!
//! // A 12-byte nonce and a 16-byte tag.
//! type Mode12 = CCM;
//!
//! let key = KeyMaterial128::from_bytes_as_type(&[0x42; 16], KeyType::SymmetricCipherKey)
//!     .expect("a 16-byte symmetric cipher key");
//! let state = <Mode12 as Mode<ToyBlockCipher>>::key_state(ToyBlockCipher::new(&key).unwrap(), ToyBlockCipher::MAX_SECURITY_STRENGTH);
//! let nonce = [0x01u8; 12];
//! let header = b"authenticated, not encrypted";
//! let message = b"any length: CCM pads internally";
//!
//! // In place, with the tag detached.
//! let mut buf = message.to_vec();
//! let (_, tag) =
//!     Mode12::encrypt_detached_inplace_nonce(&state, &nonce, header, &mut buf).expect("encryption");
//! let ciphertext = buf.clone();
//! Mode12::decrypt_detached_inplace(&state, &nonce, header, &mut buf, &tag).expect("decryption");
//! assert_eq!(&buf[..], message);
//!
//! // Tampering with the ciphertext, or changing the AAD, fails the tag check.
//! let mut tampered = ciphertext.clone();
//! tampered[0] ^= 1;
//! assert_eq!(Mode12::decrypt_detached_inplace(&state, &nonce, header, &mut tampered, &tag).unwrap_err(),
//!            SymmetricCipherError::AEADTagCheckFailed);
//! let mut other = ciphertext.clone();
//! assert_eq!(Mode12::decrypt_detached_inplace(&state, &nonce, b"other header", &mut other, &tag).unwrap_err(),
//!            SymmetricCipherError::AEADTagCheckFailed);
//! ```
//!
//! # CCM is not a stream cipher
//!
//! It does not have an indefinite-length streaming mode.
//! The reason is `B0`. Appendix A.2.1 puts `Q`, the payload's octet length, *inside the first block
//! the CBC-MAC absorbs*, so nothing at all can be authenticated until the total payload length is
//! known.
//!
//! Sec 3 is explicit:
//!
//! > CCM is intended for use in a packet environment, i.e., when all of the data is available in
//! > storage before CCM is applied; CCM is not designed to support partial processing or stream
//! > processing.
//!
//! The streaming methods still take the payload in pieces, and the AAD too, within the frame the
//! type declares.
//!
//! # 🚨 Security Considerations 🚨
//!
//! **The nonce must never repeat under one key.**
//! Sec 5.3: "any two distinct data pairs to be
//! protected by CCM during the lifetime of the key shall be assigned distinct nonces".
//! A repeat is worse here than in an unauthenticated mode: it reuses the CTR keystream, and Appendix B.1's
//! footnote describes the resulting forgery -- an attacker who can "induce the
//! decryption-verification process to reuse the nonce" can flip any chosen bit of the payload. The
//! nonce is *not* required to be random, only unique, so
//! a counter is a valid and often better choice; every deterministic entry point here takes the
//! nonce from the caller, and should be drawn from the library's DRBG.
//!
//! **`TAG_LEN` is a security parameter.** Sec B.2: "a value of Tlen that is less than 64 shall not
//! be used without a careful analysis of the risks of accepting inauthentic data as authentic", and
//! it gives the bound `Tlen >= lg(MaxErrs / Risk)`. A `TAG_LEN` of 4 or 6 bytes is permitted by A.1 and
//! accepted here: the spec's own Appendix C.1 and C.2 examples use `Tlen=32` and `Tlen=48`.
//!
//! **The stack is wiped.** The block function leaves CBC-MAC chaining values, key stream and
//! round-key words in dead stack frames. An in-place one-shot wipes the stack it used once for the
//! message, and each call of a worker wipes its own; a worker holds nothing made with the key
//! until its first call. The wipes are sized for this crate's ciphers in x86-64 and arm64 release
//! builds and checked by `dev_scripts/check_symmetric_stack.sh`; a key's construction is not wiped, and
//! a worker moved into a by-value final leaves its state where it was moved from.
//!
//! **The key is for CCM only.** Sec 5.1: "The key shall be kept secret and shall only be used for
//! the CCM mode", and "The total number of invocations of the block cipher algorithm during the
//! lifetime of the key shall be limited to 2^61".

use crate::modes::ModeNames;
use crate::modes::ctr::apply_counter_blocks;
use crate::modes::iv::random_iv;
use crate::stream::{KeyStreamPolicy, StreamCipher};
use bouncycastle_core::errors::SymmetricCipherError;
use bouncycastle_core::hazmat::{
    AEADDeclaredDecryptMode, AEADDeclaredEncryptMode, AEADDecryptMode, AEADEncryptMode,
    AEADInPlaceDecryptMode, AEADInPlaceEncryptMode, BlockPermutation, ElectronicCodeBook,
    KeyStream, Mode, finish_token,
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

use crate::{Decrypting, Direction, Encrypting};

/// How much stack an in-place one-shot wipes below itself, in 64-bit words: the cipher's block
/// function leaves the CBC-MAC's chaining values, the key stream and round-key words there. Sized
/// for the deepest of the crate's ciphers; a permutation from outside the crate with deeper frames
/// is not covered. In the x86-64 release build 200 words clear every cipher (192 leave 26
/// bytes), on rustc 1.88, 1.100 and 1.97-nightly, by `dev_scripts/check_symmetric_stack.sh`
/// with the wipe's margin taken out. On arm64 rustc 1.100 goes no deeper, and 1.88 leaves ARIA's
/// residue 28 bytes past 200 words, so at most 204 clear it there; this is over a quarter more.
const WIPED_STACK_WORDS: usize = 260;

/// The same for one call of a worker: 144 words clear every cipher (136 leave 26 bytes) on
/// x86-64 and, ARIA's residue lying 44 bytes past them under rustc 1.88, at most 150 on arm64.
const WORKER_WIPED_STACK_WORDS: usize = 190;

/// CCM (SP 800-38C) over any [`ElectronicCodeBook`] with a 128-bit block, for Sec 3's "packet
/// environment, i.e., when all of the data is available in storage before CCM is applied": the
/// AAD and payload lengths are declared per message, and the nonce is the caller's. Crate-private:
/// the trait-implementing pair, [`CCMPacketEncryptor`] / [`CCMPacketDecryptor`], is built on it, and the
/// [`CCM`] mode's in-place one-shots run it over a message's own length.
///
/// `Dir` is [`Encrypting`] or [`Decrypting`]: `CCMWorker<'k, P, Encrypting, ..>` has Sec 6.1's
/// methods and nothing else, and `CCMWorker<'k, P, Decrypting, ..>` has Sec 6.2's. A.1's shape
/// conditions on `NONCE_LEN` and `TAG_LEN` are asserted at compile time in `check_shape`, which
/// every constructor runs; the pair's docs carry the `compile_fail` cases.
pub(in crate::framework::modes) struct CCMWorker<
    'k,
    P,
    Dir,
    const BLOCK_LEN: usize,
    const NONCE_LEN: usize,
    const TAG_LEN: usize,
> where
    P: BlockPermutation<BLOCK_LEN> + ModeNames,
{
    // The CTR half (Sec 6.1 steps 5-8): the payload keystream `S1 || S2 || ...`, and the key
    // schedule, which the CBC-MAC half below shares (Sec 5.2).
    ctr: StreamCipher<CCMKeyStream<'k, P, BLOCK_LEN, NONCE_LEN>, Dir, NONCE_LEN, BLOCK_LEN>,
    // The CBC-MAC chaining value: `Y0` once the constructor has absorbed `B0` (Sec 6.1 step 2),
    // then `Yi` as further blocks arrive (step 3). Bytes are XORed into it in place, so part-way
    // through a block it holds `Yi-1 XOR (the part of Bi seen so far)`.
    //
    // `Yr`'s low `TAG_LEN` bytes are the raw tag `T` before it is masked with `S0` (`finish_mac`),
    // and every intermediate `Yi` is key-dependent CBC-MAC state, so this gets the same treatment
    // as the keystream rather than a plain array.
    y: Secret<[u8; BLOCK_LEN]>,
    // How many bytes of the current CBC-MAC input block have been XORed into `y`: below
    // `BLOCK_LEN`.
    mac_pos: u8,
    // How much of the AAD length declared at construction has not yet been supplied. The length is
    // encoded in front of the AAD (A.2.2), so, as for the payload below, a different amount is
    // refused. While it is non-zero the AAD phase is open and no payload is accepted: A.2.3 puts
    // the payload blocks after the AAD blocks.
    aad_owed: usize,
    // How much of the payload length declared at construction has not yet been supplied. That
    // length is committed to inside `B0`, so supplying a different amount would authenticate a
    // message no verifier could reproduce; both directions refuse instead of doing it.
    owed: usize,
    // Whether Sec 6.1 step 1's header (`B0` and the encoding of `a`) is still to be absorbed, for
    // `aad_owed` bytes of AAD: see `absorb_owed_header`.
    header_owed: bool,
    // Which of the two Sec 6 processes this value runs. Zero-sized: the direction costs no memory.
    _dir: PhantomData<Dir>,
}

impl<'k, P, Dir, const BLOCK_LEN: usize, const NONCE_LEN: usize, const TAG_LEN: usize>
    CCMWorker<'k, P, Dir, BLOCK_LEN, NONCE_LEN, TAG_LEN>
where
    P: BlockPermutation<BLOCK_LEN> + ModeNames,
    Dir: Direction,
{
    /// The spec's `q`: the octet length of the payload-length field `Q`. A.1 requires `n + q = 15`.
    const Q_LEN: usize = CCMKeyStream::<P, BLOCK_LEN, NONCE_LEN>::Q_LEN;

    /// The largest payload this parameterization can carry, from A.1's "by definition, p<2^8q".
    ///
    /// `q = 8` would make `2^8q` exactly `2^64`, which does not fit a `u64`; there the bound is
    /// `p <= 2^64 - 1`, i.e. `u64::MAX`, which is no bound at all on a `usize` length. Callers
    /// outside the crate have it as [`CCM::MAX_PAYLOAD_LEN`].
    pub(in crate::framework::modes) const MAX_PAYLOAD_LEN: u64 =
        if Self::Q_LEN >= 8 { u64::MAX } else { (1u64 << (8 * Self::Q_LEN)) - 1 };

    /// The compile-time shape check, from Appendix A.1 and Sec 5.1; run from the constructor.
    ///
    /// Every one of these is a property of the const parameters alone, so each is a compile error
    /// at the call site. `q` is not checked separately: `NONCE_LEN` in `7..=13` with `q = 15 - n`
    /// gives exactly A.1's `q` in `2..=8`.
    #[inline]
    fn check_shape() {
        const {
            // Sec 5.1: "For CCM, the block size of the block cipher algorithm shall be 128 bits".
            assert!(
                BLOCK_LEN == 16,
                "CCM requires a 128-bit block cipher (SP 800-38C Sec 5.1): BLOCK_LEN must be 16"
            );
            // A.1: "n is an element of {7, 8, 9, 10, 11, 12, 13}".
            assert!(
                NONCE_LEN >= 7 && NONCE_LEN <= 13,
                "CCM nonce length must be 7..=13 bytes (SP 800-38C A.1)"
            );
            // A.1: "t is an element of {4, 6, 8, 10, 12, 14, 16}", i.e. even and in 4..=16. Sec 5.4
            // gives the same lower bound from the other side: "No value of Tlen smaller than 32
            // shall be valid".
            assert!(
                TAG_LEN >= 4 && TAG_LEN <= 16 && TAG_LEN.is_multiple_of(2),
                "CCM tag length must be one of 4, 6, 8, 10, 12, 14, 16 bytes (SP 800-38C A.1)"
            );
        };
    }

    /// The permutation's `BlockPermutation::assert_operational`: the first statement of every
    /// step of the public workers that takes in or gives out data.
    #[inline]
    fn assert_operational(&self) {
        self.ctr.keystream().perm.assert_operational();
    }

    /// From a key schedule that has already been expanded: the constructor a mode-bound key's
    /// in-place one-shots use, where the key was validated once at construction.
    ///
    /// # Errors
    /// [`SymmetricCipherError::GenericError`] if `payload_len` exceeds A.1's `2^8q - 1`.
    pub(in crate::framework::modes) fn from_perm(
        perm: &'k P,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        payload_len: usize,
    ) -> Result<Self, SymmetricCipherError> {
        let mut ccm = Self::from_perm_with_lengths(perm, nonce, aad.len(), payload_len)?;
        ccm.absorb_aad(aad);
        Ok(ccm)
    }

    /// Draws a nonce for an encryption, under the floor every drawing form has: the
    /// random-collision bound is only useful from 96 bits up, so a `NONCE_LEN` below 12 is a
    /// compile error at the call that would draw, and nowhere else.
    ///
    /// # Errors
    /// [`SymmetricCipherError::RNGError`] if the draw fails.
    pub(in crate::framework::modes) fn random_nonce(
        rng: &mut dyn RNG,
    ) -> Result<[u8; NONCE_LEN], SymmetricCipherError> {
        const {
            assert!(
                NONCE_LEN >= 12,
                "CCM: a generated nonce needs NONCE_LEN >= 12; supply the nonce for a shorter one"
            );
        }
        Ok(random_iv::<NONCE_LEN>(rng)?)
    }

    /// Supplies the next piece of the AAD whose length was declared at construction. A sequence of
    /// calls is equivalent to one call over the concatenation. An empty `aad` is a no-op.
    ///
    /// When the last declared byte arrives, the AAD is zero-padded to a block boundary (A.2.2's
    /// "minimum number of '0' bits"), which is what opens the payload phase.
    ///
    /// # Errors
    /// [`SymmetricCipherError::StateError`] if `aad` would take the total past the declared AAD
    /// length -- which includes any non-empty AAD once the declared amount is complete, and so any
    /// after construction, which declares exactly the AAD it is given. Nothing is absorbed in that
    /// case.
    pub(in crate::framework::modes) fn do_update_aad(
        &mut self,
        aad: &[u8],
    ) -> Result<(), SymmetricCipherError> {
        if aad.len() > self.aad_owed {
            return Err(SymmetricCipherError::StateError(
                "CCM was given more AAD than the declared AAD length, which the AAD length \
                 encoding commits to",
            ));
        }
        self.absorb_aad(aad);
        Ok(())
    }

    /// Absorbs `aad`, which must be at most the AAD still owed, which the caller has
    /// established. An empty `aad` is a no-op.
    fn absorb_aad(&mut self, aad: &[u8]) {
        if aad.is_empty() {
            return;
        }
        self.mac_absorb(aad);
        self.aad_owed -= aad.len();
        if self.aad_owed == 0 {
            // The AAD's own blocks `B1 ... Bu` end on a block boundary, and A.2.3's payload blocks
            // are `Bu+1 ...`. So the zero pad happens *here*, not once at the very end.
            self.mac_pad();
        }
    }

    /// From a key schedule that has already been expanded, with the AAD's length declared rather
    /// than the AAD itself: formats and absorbs `B0` and, if there is any AAD, the encoding of
    /// its length, leaving the AAD itself to [`Self::absorb_aad`].
    fn from_perm_with_lengths(
        perm: &'k P,
        nonce: &[u8; NONCE_LEN],
        aad_len: usize,
        payload_len: usize,
    ) -> Result<Self, SymmetricCipherError> {
        Self::check_shape();
        if payload_len as u64 > Self::MAX_PAYLOAD_LEN {
            return Err(Self::payload_too_long());
        }
        let mut ccm = Self::from_perm_unformatted(perm, nonce, payload_len);
        ccm.format_header(aad_len);
        Ok(ccm)
    }

    /// As [`Self::from_perm_with_lengths`], for a worker handed to a caller, with the header left
    /// to [`Self::absorb_owed_header`]: the worker holds nothing made with the key until its
    /// first call, which absorbs the header in the frame it wipes.
    fn from_perm_with_lengths_deferred(
        perm: &'k P,
        nonce: &[u8; NONCE_LEN],
        aad_len: usize,
        payload_len: usize,
    ) -> Result<Self, SymmetricCipherError> {
        Self::check_shape();
        if payload_len as u64 > Self::MAX_PAYLOAD_LEN {
            return Err(Self::payload_too_long());
        }
        let mut ccm = Self::from_perm_unformatted(perm, nonce, payload_len);
        ccm.aad_owed = aad_len;
        ccm.header_owed = true;
        Ok(ccm)
    }

    /// The header of a worker from [`Self::from_perm_with_lengths_deferred`], the first time it
    /// is called; every call of such a worker that reaches the CBC-MAC comes here first.
    fn absorb_owed_header(&mut self) {
        if self.header_owed {
            self.header_owed = false;
            self.format_header(self.aad_owed);
        }
    }

    fn payload_too_long() -> SymmetricCipherError {
        SymmetricCipherError::GenericError(
            "CCM payload longer than 2^8q - 1, the limit the nonce length implies (A.1)",
        )
    }

    /// The state *before* Sec 6.1 step 1: the keystream is positioned at `S1` and `payload_len`
    /// is owed, but nothing has been absorbed into the CBC-MAC, not even `B0`.
    ///
    /// Crate-private, for [`CCMPacketEncryptor`] / [`CCMPacketDecryptor`]: the trait constructor they
    /// implement is handed a key and no AAD, and `B0`'s Adata bit (A.2.2: "'0' if a=0 and '1' if
    /// a>0") cannot be set until the AAD is complete. They call [`Self::format_header`] when it
    /// is, and nothing else may touch the MAC before that. `payload_len` must already be at most
    /// `Self::MAX_PAYLOAD_LEN`; the adapters assert theirs at compile time.
    fn from_perm_unformatted(perm: &'k P, nonce: &[u8; NONCE_LEN], payload_len: usize) -> Self {
        Self::check_shape();
        Self {
            ctr: StreamCipher::from_keystream(CCMKeyStream::from_perm(perm, nonce)),
            // Sec 6.1 step 2 is `Y0 = CIPH_K(B0)`, with no XOR, unlike step 3's `Bi XOR Yi-1`.
            // Starting the chaining value at zero unifies the two: `B0 XOR 0 = B0`, so absorbing
            // `B0` through the same path as every other block yields exactly `Y0`.
            y: Secret::new(),
            mac_pos: 0,
            aad_owed: 0,
            owed: payload_len,
            header_owed: false,
            _dir: PhantomData,
        }
    }

    /// Sec 6.1 step 1's formatting of `N`, `a` and `Plen`: absorbs `B0` (A.2.1) and, if `a > 0`,
    /// the encoding of `a` (A.2.2), and opens the AAD phase for `aad_len` bytes. Called exactly
    /// once, on a value from [`Self::from_perm_unformatted`] that has absorbed nothing yet, which
    /// is why `B0`'s payload length is simply what is still owed.
    fn format_header(&mut self, aad_len: usize) {
        self.aad_owed = aad_len;
        let nonce = self.ctr.keystream().nonce();
        self.mac_absorb(&Self::format_b0(&nonce, aad_len > 0, self.owed as u64));

        // A.2.2: if `a > 0`, "the encoding of a is concatenated with the associated data A,
        // followed by the minimum number of '0' bits, possibly none, such that the resulting string
        // can be partitioned into 16-octet blocks". The encoding goes in now; `A` and the pad
        // follow through `absorb_aad`. If `a = 0` there are no AAD blocks at all, so nothing is
        // absorbed and nothing is padded, and `B0` has already ended on a block boundary.
        if aad_len > 0 {
            let (encoded, encoded_len) = Self::encode_aad_len(aad_len as u64);
            self.mac_absorb(&encoded[..encoded_len]);
        }
    }

    /// The encoding of `a`, the AAD's octet length, which A.2.2 places in front of the AAD.
    ///
    /// Returns the bytes and how many of them are used; the buffer is sized for the longest case.
    /// A.2.2 gives three, quoted verbatim:
    ///
    /// ```text
    /// * If 0 < a < 2^16-2^8, then a is encoded as [a]_16, i.e., two octets.
    /// * If 2^16-2^8 <= a < 2^32, then a is encoded as 0xff || 0xfe || [a]_32, i.e., six octets.
    /// * If 2^32 <= a < 2^64, then a is encoded as 0xff || 0xff || [a]_64, i.e., ten octets.
    /// ```
    ///
    /// The first boundary is `2^16 - 2^8` (65280), **not** `2^16`: A.2.2 reserves the encodings
    /// whose first octet is `0xff` so that the three cases can be told apart, and `[a]_16` for
    /// `a >= 65280` would collide with them ("in the first case, the first octet will not be 0xff
    /// as it will for the second and third cases"). Getting that bound wrong is the kind of error
    /// that only shows up on a 64 KiB AAD, which is why this is a separate function with its own
    /// tests rather than three inline branches: the third case's `2^32` boundary is not reachable
    /// through the public API at all without a 4 GiB allocation, but it is trivially reachable here.
    ///
    /// `a` is a `usize` at every call site, so A.1's `a < 2^64` holds for free and there is nothing
    /// to reject; the third case is reachable in practice only on a target with a >32-bit `usize`.
    #[inline]
    fn encode_aad_len(a: u64) -> ([u8; 10], usize) {
        let mut out = [0u8; 10];
        if a < (1 << 16) - (1 << 8) {
            out[..2].copy_from_slice(&(a as u16).to_be_bytes());
            (out, 2)
        } else if a < (1u64 << 32) {
            out[0] = 0xff;
            out[1] = 0xfe;
            out[2..6].copy_from_slice(&(a as u32).to_be_bytes());
            (out, 6)
        } else {
            out[0] = 0xff;
            out[1] = 0xff;
            out[2..10].copy_from_slice(&a.to_be_bytes());
            (out, 10)
        }
    }

    /// `B0`, the first block of the formatted input (A.2.1).
    ///
    /// Table 1 gives the flags octet:
    ///
    /// ```text
    /// Bit number  7         6      5   4   3   2   1   0
    /// Contents    Reserved  Adata  [(t-2)/2]_3    [q-1]_3
    /// ```
    ///
    /// with the Reserved bit "reserved to enable future extensions of the formatting; it shall be
    /// set to '0'", and A.2.2's rule for the other flag: "The Adata bit is '0' if a=0 and '1' if
    /// a>0", which is what `has_aad` carries. Table 2 gives the rest:
    ///
    /// ```text
    /// Octet number  0      1 ... 15-q  16-q ... 15
    /// Contents      Flags  N           Q
    /// ```
    ///
    /// Neither three-bit field can be zero -- A.1 notes "the encoding 000 in both cases does not
    /// correspond to a permitted value of t or q" -- which is what [`Self::check_shape`] enforces
    /// and what keeps `B0` distinct from every counter block (A.3).
    #[inline]
    fn format_b0(nonce: &[u8; NONCE_LEN], has_aad: bool, payload_len: u64) -> [u8; BLOCK_LEN] {
        let mut b0 = [0u8; BLOCK_LEN];
        // The three fields occupy disjoint bit ranges -- bit 6, bits 5-3, bits 2-0 -- and
        // `check_shape` bounds the two encoded values so neither can overflow its field. So these
        // `|`s are exactly equivalent to `^`, and `cargo mutants` reports that substitution as a
        // surviving mutant; it is one of the OR/XOR equivalences CLAUDE.md calls acceptable, not a
        // gap in the tests. `|` is written because these are field assignments, not a combination.
        b0[0] = (u8::from(has_aad) << 6)
            | ((((TAG_LEN - 2) / 2) as u8) << 3)
            | ((Self::Q_LEN - 1) as u8);
        b0[1..1 + NONCE_LEN].copy_from_slice(nonce);
        CCMKeyStream::<P, BLOCK_LEN, NONCE_LEN>::put_q_field(&mut b0, payload_len);
        b0
    }

    /// Absorbs `data` into the CBC-MAC as the next bytes of the formatted block string.
    ///
    /// Implements Sec 6.1 steps 2 and 3 together, incrementally: bytes are XORed into `y` at
    /// `mac_pos`, and each time a whole block has gone in, `CIPH_K` is applied. Since `y` holds
    /// `Yi-1` when a block starts, XORing `Bi` in byte by byte and then enciphering is exactly
    /// `Yi = CIPH_K(Bi XOR Yi-1)`, whatever chunking `data` arrives in.
    #[inline]
    fn mac_absorb(&mut self, data: &[u8]) {
        let mut rest = data;
        while !rest.is_empty() {
            let pos = usize::from(self.mac_pos);
            let take = core::cmp::min(BLOCK_LEN - pos, rest.len());
            let (now, later) = rest.split_at(take);
            for (slot, b) in self.y[pos..].iter_mut().zip(now) {
                *slot ^= *b;
            }
            if pos + take == BLOCK_LEN {
                self.ctr.keystream().perm.encrypt_block(&mut self.y);
                self.mac_pos = 0;
            } else {
                // Below `BLOCK_LEN`, which is 16.
                self.mac_pos = (pos + take) as u8;
            }
            rest = later;
        }
    }

    /// Finishes a partly-filled CBC-MAC block by zero-padding it: A.2.2 for the AAD and A.2.3 for
    /// the payload, both "concatenated with the minimum number of '0' bits, possibly none".
    ///
    /// The pad itself is free. [`Self::mac_absorb`] XORs into `y`, and XORing zero changes nothing,
    /// so all that is left to do is apply `CIPH_K` to the block already sitting there. "Possibly
    /// none" is the `mac_pos == 0` case, where the string already ends on a block boundary and
    /// adding a whole block of zeros would be wrong.
    #[inline]
    fn mac_pad(&mut self) {
        if self.mac_pos != 0 {
            self.ctr.keystream().perm.encrypt_block(&mut self.y);
            self.mac_pos = 0;
        }
    }

    /// Whether `len` bytes of payload would be accepted now: refused while declared AAD is still
    /// outstanding, or past the payload length declared at construction. Checked by the
    /// `_out` workers before they copy anything into the caller's buffer, and again by
    /// [`take_owed`](Self::take_owed) when the bytes are debited.
    #[inline]
    pub(in crate::framework::modes) fn accepts_payload(
        &self,
        len: usize,
    ) -> Result<(), SymmetricCipherError> {
        if len > 0 && self.aad_owed != 0 {
            return Err(SymmetricCipherError::StateError(
                "CCM was given payload before all of the declared AAD; A.2.3 puts the payload \
                 after the AAD",
            ));
        }
        if len > self.owed {
            return Err(SymmetricCipherError::StateError(
                "CCM was given more payload than the declared payload length, which B0 commits to",
            ));
        }
        Ok(())
    }

    /// Debits `len` bytes from the payload length declared at construction, refusing any payload
    /// while declared AAD is still outstanding.
    #[inline]
    fn take_owed(&mut self, len: usize) -> Result<(), SymmetricCipherError> {
        self.accepts_payload(len)?;
        self.owed -= len;
        Ok(())
    }

    /// Completes the CBC-MAC and returns the transmitted tag: step 4's `T = MSB_Tlen(Yr)`,
    /// encrypted as step 8's `T XOR MSB_Tlen(S0)`.
    ///
    /// `S0 = CIPH_K(Ctr0)` is computed here rather than at construction because `Ctr0` is used
    /// exactly once, at the end; the payload keystream starts at `S1` (step 7).
    fn finish_mac(&mut self, _token: &FinishToken) -> [u8; TAG_LEN] {
        // A.2.3: the payload's own blocks are zero-padded to a block boundary.
        self.mac_pad();

        // A keystream block of exactly the kind the payload keystream produces, so it gets the same `Secret` treatment
        // rather than a plain local that outlives this function's stack frame unzeroed.
        let keystream = self.ctr.keystream();
        let mut s0: Secret<[u8; BLOCK_LEN]> = Secret::new();
        *s0 = CCMKeyStream::<P, BLOCK_LEN, NONCE_LEN>::counter_block(&keystream.ctr_template, 0);
        keystream.perm.encrypt_block(&mut s0);

        // `MSB_Tlen` of a byte-aligned value is its first `TAG_LEN` bytes; A.1 makes `t` an octet
        // count, so `Tlen` is always a multiple of 8 here.
        let mut tag = [0u8; TAG_LEN];
        for (t, (y, s)) in tag.iter_mut().zip(self.y.iter().zip(s0.iter())) {
            *t = *y ^ *s;
        }
        tag
    }
}

/// Sec 6.1, the generation-encryption process. Present only on the encrypting direction, so a
/// decryptor cannot be asked to produce a tag.
impl<'k, P, const BLOCK_LEN: usize, const NONCE_LEN: usize, const TAG_LEN: usize>
    CCMWorker<'k, P, Encrypting, BLOCK_LEN, NONCE_LEN, TAG_LEN>
where
    P: BlockPermutation<BLOCK_LEN> + ModeNames,
{
    /// Encrypts `data` in place and authenticates it.
    ///
    /// Step 8 XORs the *plaintext* with the keystream, and step 1 formats the *plaintext* into the
    /// blocks the MAC covers, so the plaintext is absorbed before it is overwritten.
    ///
    /// # Errors
    /// [`SymmetricCipherError::StateError`] if `data` would take the total past the declared
    /// payload length, or if it is non-empty while declared AAD is still outstanding. Nothing is
    /// consumed in either case.
    pub(in crate::framework::modes) fn do_encrypt_inplace(
        &mut self,
        data: &mut [u8],
    ) -> Result<(), SymmetricCipherError> {
        self.take_owed(data.len())?;
        self.mac_absorb(data);
        self.ctr.do_encrypt_inplace(data)?;
        Ok(())
    }

    /// Finishes an encryption and returns the tag (Sec 6.1 steps 4 and 8).
    ///
    /// # Errors
    /// [`SymmetricCipherError::StateError`] if less payload was supplied than the length declared
    /// at construction -- `B0` commits to that length, so a short message would produce a tag no
    /// verifier could reproduce -- or less AAD than declared, for the same reason.
    pub(in crate::framework::modes) fn finish_tag(
        &mut self,
        token: &FinishToken,
    ) -> Result<[u8; TAG_LEN], SymmetricCipherError> {
        if self.aad_owed != 0 {
            return Err(SymmetricCipherError::StateError(
                "CCM was given less AAD than the declared AAD length",
            ));
        }
        if self.owed != 0 {
            return Err(SymmetricCipherError::StateError(
                "CCM was given less payload than the declared payload length, which B0 commits to",
            ));
        }
        Ok(self.finish_mac(token))
    }
}

/// Sec 6.2, the decryption-verification process. Present only on the decrypting direction, so an
/// encryptor cannot be asked to verify a tag.
impl<'k, P, const BLOCK_LEN: usize, const NONCE_LEN: usize, const TAG_LEN: usize>
    CCMWorker<'k, P, Decrypting, BLOCK_LEN, NONCE_LEN, TAG_LEN>
where
    P: BlockPermutation<BLOCK_LEN> + ModeNames,
{
    /// Decrypts `data` in place and authenticates the recovered plaintext.
    ///
    /// The mirror of [`Self::do_encrypt_inplace`] with the two steps swapped: Sec 6.2 recovers `P` in
    /// step 5 and only then formats `(N, A, P)` in step 7, so the MAC is fed the plaintext here too,
    /// never the ciphertext.
    ///
    /// The bytes this writes are **not authenticated** until [`Self::verify_tag`] returns
    /// `Ok`.
    ///
    /// # Errors
    /// [`SymmetricCipherError::StateError`] if `data` would take the total past the declared
    /// payload length, or if it is non-empty while declared AAD is still outstanding. Nothing is
    /// consumed in either case.
    pub(in crate::framework::modes) fn do_decrypt_inplace(
        &mut self,
        data: &mut [u8],
    ) -> Result<(), SymmetricCipherError> {
        self.take_owed(data.len())?;
        self.ctr.do_decrypt_inplace(data)?;
        self.mac_absorb(data);
        Ok(())
    }

    /// Finishes a decryption by checking `tag`: Sec 6.2 step 10, "If T != MSB_Tlen(Yr), then return
    /// INVALID, else return P".
    ///
    /// The comparison is [`ct_eq_bytes`], so it does not leak how much of the tag matched. Sec 6.2
    /// also requires that a caller cannot tell step 7's failure from step 10's; step 7 cannot fail
    /// here, so there is nothing to distinguish -- see the module's security considerations.
    ///
    /// # Errors
    /// [`SymmetricCipherError::AEADTagCheckFailed`] if the tag does not verify, and
    /// [`SymmetricCipherError::StateError`] if less ciphertext was supplied than the length declared
    /// at construction, or less AAD than declared.
    pub(in crate::framework::modes) fn verify_tag(
        &mut self,
        token: &FinishToken,
        tag: &[u8; TAG_LEN],
    ) -> Result<(), SymmetricCipherError> {
        if self.aad_owed != 0 {
            return Err(SymmetricCipherError::StateError(
                "CCM was given less AAD than the declared AAD length",
            ));
        }
        if self.owed != 0 {
            return Err(SymmetricCipherError::StateError(
                "CCM was given less ciphertext than the declared payload length, which B0 commits to",
            ));
        }
        if ct_eq_bytes(&self.finish_mac(token), tag) {
            Ok(())
        } else {
            Err(SymmetricCipherError::AEADTagCheckFailed)
        }
    }
}

impl<'k, P, Dir, const BLOCK_LEN: usize, const NONCE_LEN: usize, const TAG_LEN: usize> Algorithm
    for CCMWorker<'k, P, Dir, BLOCK_LEN, NONCE_LEN, TAG_LEN>
where
    P: BlockPermutation<BLOCK_LEN> + ModeNames,
    Dir: Direction,
{
    /// The permutation's name for this mode, [`ModeNames::CCM_ALG_NAME`].
    const ALG_NAME: &'static str = P::CCM_ALG_NAME;
    /// A mode does not change the strength of the underlying cipher.
    const MAX_SECURITY_STRENGTH: SecurityStrength = P::MAX_SECURITY_STRENGTH;
}

/// The CTR half of CCM: the keystream `Sj = CIPH_K(Ctrj)` for `j = 1, 2, ...` (Sec 6.1 steps 5-7),
/// over counter blocks formatted as A.3 specifies.
///
/// Crate-private: CCM's CTR half alone is an unauthenticated cipher, and is only reachable
/// through `CCMWorker`. It shares its key schedule with the CBC-MAC half, which reaches it through
/// [`StreamCipher::keystream`].
struct CCMKeyStream<'k, P, const BLOCK_LEN: usize, const NONCE_LEN: usize>
where
    P: BlockPermutation<BLOCK_LEN> + ModeNames,
{
    perm: &'k P,
    // `Ctr_i` with its counter field zeroed (A.3, Table 3): the flags octet and the nonce, which
    // are the same in every counter block. Public data -- flags and nonce travel in the clear --
    // so deliberately not a `Secret`.
    ctr_template: [u8; BLOCK_LEN],
    // The index `j` of the next keystream block. Starts at 1: step 7 sets `S = S1 || ... || Sm`,
    // and `S0` is reserved for the tag.
    next_ctr: u64,
}

impl<'k, P, const BLOCK_LEN: usize, const NONCE_LEN: usize>
    CCMKeyStream<'k, P, BLOCK_LEN, NONCE_LEN>
where
    P: BlockPermutation<BLOCK_LEN> + ModeNames,
{
    /// The spec's `q`: the octet length of the payload-length field `Q`, which is also the width
    /// of the counter field. A.1 requires `n + q = 15`.
    const Q_LEN: usize = 15 - NONCE_LEN;

    /// The largest counter value the `q`-octet counter field can hold, `2^8q - 1`; `q = 8` makes
    /// that `u64::MAX`.
    const MAX_COUNTER: u64 =
        if Self::Q_LEN >= 8 { u64::MAX } else { (1u64 << (8 * Self::Q_LEN)) - 1 };

    /// Formats the counter template and positions the keystream at `S1`.
    fn from_perm(perm: &'k P, nonce: &[u8; NONCE_LEN]) -> Self {
        // A.3, Tables 3 and 4: `Ctr_i` is `Flags || N || [i]_8q`, and its flags octet has both
        // reserved bits and bits 3, 4 and 5 zero -- "to ensure that all the counter blocks are
        // distinct from B0", whose bits 3..5 encode `t` and so cannot all be zero -- leaving bits
        // 0..2 to hold "the same encoding of q as in B0".
        let mut ctr_template = [0u8; BLOCK_LEN];
        ctr_template[0] = (Self::Q_LEN - 1) as u8;
        ctr_template[1..1 + NONCE_LEN].copy_from_slice(nonce);
        Self { perm, ctr_template, next_ctr: 1 }
    }

    /// The nonce `N`, read back out of the counter template: A.3 Table 3 puts it in octets
    /// `1 ... 15-q`, which is `1 ... NONCE_LEN` since `n + q = 15`. It is the same `N` that
    /// `B0` carries (A.2.1 Table 2), so `CCMWorker::format_header` needs no second copy of it.
    fn nonce(&self) -> [u8; NONCE_LEN] {
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&self.ctr_template[1..1 + NONCE_LEN]);
        nonce
    }

    /// Writes `[x]_8q` into the trailing `Q_LEN` octets of `block`: the `Q` field of `B0` (A.2.1,
    /// Table 2) and the counter field of `Ctr_i` (A.3, Table 3), which occupy the same octets.
    ///
    /// `Q_LEN <= 8`, so the low `Q_LEN` bytes of a big-endian `u64` are exactly `[x]_8q`. Nothing
    /// is ever truncated in a way that matters: `CCMWorker`'s constructors refuse a payload above
    /// `CCMWorker::MAX_PAYLOAD_LEN`, and the counter cannot pass that either, since there is one
    /// counter block per `BLOCK_LEN` payload bytes.
    #[inline]
    fn put_q_field(block: &mut [u8; BLOCK_LEN], x: u64) {
        let be = x.to_be_bytes();
        block[BLOCK_LEN - Self::Q_LEN..].copy_from_slice(&be[8 - Self::Q_LEN..]);
    }

    /// Builds `Ctrj` (A.3, Table 3) for counter index `j` from the template, without encrypting
    /// it. An associated function rather than a method so that [`KeyStream::apply_blocks`] can call
    /// it while it holds the counter mutably.
    #[inline]
    fn counter_block(template: &[u8; BLOCK_LEN], j: u64) -> [u8; BLOCK_LEN] {
        let mut ctr = *template;
        Self::put_q_field(&mut ctr, j);
        ctr
    }
}

impl<'k, P, const BLOCK_LEN: usize, const NONCE_LEN: usize> Algorithm
    for CCMKeyStream<'k, P, BLOCK_LEN, NONCE_LEN>
where
    P: BlockPermutation<BLOCK_LEN> + ModeNames,
{
    const ALG_NAME: &'static str = P::CCM_ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = P::MAX_SECURITY_STRENGTH;
}

impl<'k, P, const BLOCK_LEN: usize, const NONCE_LEN: usize> crate::framework::sealed::Sealed
    for CCMKeyStream<'k, P, BLOCK_LEN, NONCE_LEN>
where
    P: BlockPermutation<BLOCK_LEN> + ModeNames,
{
}

impl<'k, P, const BLOCK_LEN: usize, const NONCE_LEN: usize> KeyStreamPolicy
    for CCMKeyStream<'k, P, BLOCK_LEN, NONCE_LEN>
where
    P: BlockPermutation<BLOCK_LEN> + ModeNames,
{
    const DECRYPT_ONLY: bool = P::DECRYPT_ONLY;
}

impl<'k, P, const BLOCK_LEN: usize, const NONCE_LEN: usize> KeyStream<NONCE_LEN, BLOCK_LEN>
    for CCMKeyStream<'k, P, BLOCK_LEN, NONCE_LEN>
where
    P: BlockPermutation<BLOCK_LEN> + ModeNames,
{
    /// Every counter value from `next_ctr` to `2^8q - 1`. Never the binding limit in practice:
    /// `CCMWorker`'s constructors cap the payload at `2^8q - 1` bytes, far fewer than that many blocks.
    fn remaining_blocks(&self) -> u64 {
        Self::MAX_COUNTER - self.next_ctr + 1
    }

    /// Step 8's `P XOR MSB_Plen(S)` and Sec 6.2 step 5's `MSB(C) XOR MSB(S)` -- the same operation
    /// -- over whole blocks; see [`apply_counter_blocks`].
    fn apply_blocks(&mut self, blocks: &mut [[u8; BLOCK_LEN]]) {
        let template = &self.ctr_template;
        apply_counter_blocks(
            self.perm,
            &mut self.next_ctr,
            |j| Self::counter_block(template, j),
            blocks,
        );
    }

    /// The permutation's check: the keystream is its output.
    fn assert_operational(&self) {
        self.perm.assert_operational();
    }
}

/// What [`CCMPacketEncryptor`] and [`CCMPacketDecryptor`] share: the `CCMWorker` state, which the trait
/// constructor builds before it has seen any AAD, and the AAD itself, held back until it is
/// complete.
///
/// The trait's AAD is optional and open-ended, and A.2.2 puts the encoding of its length `a` in
/// front of it -- and `B0`'s Adata bit before that -- so no AAD byte can reach the CBC-MAC until
/// the last one has arrived. The first non-empty payload update, or the final, is what says so;
/// [`Self::begin_data`] then runs Sec 6.1 step 1 over the whole of it at once. That is the only
/// buffer in either adapter, and `AAD_LEN` is its capacity: header-sized, by the caller's choice.
///
/// `DATA_LEN` is an exact length, not a capacity, and is committed to `B0` here: the payload
/// then streams through `CCMWorker`'s own `owed` accounting, which refuses more and whose finals
/// refuse less.
struct CCMAdapter<
    'k,
    P,
    Dir,
    const BLOCK_LEN: usize,
    const NONCE_LEN: usize,
    const TAG_LEN: usize,
    const AAD_LEN: usize,
    const DATA_LEN: usize,
> where
    P: BlockPermutation<BLOCK_LEN> + ModeNames,
{
    ccm: CCMWorker<'k, P, Dir, BLOCK_LEN, NONCE_LEN, TAG_LEN>,
    // Associated data is authenticated but not encrypted, and travels in the clear, so it is not
    // secret and is not wrapped.
    aad: [u8; AAD_LEN],
    aad_len: usize,
    // Whether `begin_data` has run: Sec 6.1 step 1 has been absorbed and the AAD phase is over.
    formatted: bool,
}

impl<
    'k,
    P,
    Dir,
    const BLOCK_LEN: usize,
    const NONCE_LEN: usize,
    const TAG_LEN: usize,
    const AAD_LEN: usize,
    const DATA_LEN: usize,
> CCMAdapter<'k, P, Dir, BLOCK_LEN, NONCE_LEN, TAG_LEN, AAD_LEN, DATA_LEN>
where
    P: BlockPermutation<BLOCK_LEN> + ModeNames,
    Dir: Direction,
{
    /// The compile-time check for the trait adapters, run from both [`CCMPacketEncryptor`]'s and
    /// [`CCMPacketDecryptor`]'s constructors and from their one-shots, which never build an adapter, so
    /// that a parameter set either names a usable pair or does not compile at all.
    /// `CCMWorker::check_shape`'s own checks run as well, from the `CCMWorker` constructor underneath,
    /// and the floor for a generated nonce is `CCMPacketEncryptor::check_random_nonce`'s, run only from
    /// the forms that draw one: every A.1 nonce length from 7 through 13 is usable here under a
    /// supplied nonce.
    #[inline]
    fn check_shape() {
        const {
            // `B0` could not carry it (A.1's `p < 2^8q`), and this is the one place the length is
            // known at compile time, so it is a compile error rather than the constructor's `Err`.
            assert!(
                DATA_LEN as u64
                    <= CCMWorker::<P, Dir, BLOCK_LEN, NONCE_LEN, TAG_LEN>::MAX_PAYLOAD_LEN,
                "CCM: DATA_LEN exceeds the payload limit 2^8q - 1 that NONCE_LEN implies (A.1)"
            );
        }
    }

    /// Readies the keystream and commits `DATA_LEN` as the payload length; the CBC-MAC absorbs
    /// nothing until [`Self::begin_data`].
    fn new(perm: &'k P, nonce: &[u8; NONCE_LEN]) -> Self {
        Self::check_shape();
        Self {
            ccm: CCMWorker::from_perm_unformatted(perm, nonce, DATA_LEN),
            aad: [0u8; AAD_LEN],
            aad_len: 0,
            formatted: false,
        }
    }

    /// Holds back `aad`. A sequence of calls is equivalent to one call over the concatenation,
    /// which is what A.2.2 needs: the AAD is length-prefixed, so it can only be absorbed once all
    /// of it is in hand. An empty `aad` is a no-op at any point.
    ///
    /// # Errors
    /// [`SymmetricCipherError::StateError`] for a non-empty `aad` once the payload has begun, and
    /// [`SymmetricCipherError::GenericError`] if the total would exceed `AAD_LEN`. Nothing is
    /// held in either case.
    fn do_update_aad(&mut self, aad: &[u8]) -> Result<(), SymmetricCipherError> {
        if aad.is_empty() {
            return Ok(());
        }
        if self.formatted {
            return Err(SymmetricCipherError::StateError(
                "CCM: do_update_aad after the payload has begun; A.2.3 puts the AAD before the \
                 payload",
            ));
        }
        let end = self.aad_len + aad.len();
        if end > AAD_LEN {
            return Err(Self::aad_too_long());
        }
        self.aad[self.aad_len..end].copy_from_slice(aad);
        self.aad_len = end;
        Ok(())
    }

    fn aad_too_long() -> SymmetricCipherError {
        SymmetricCipherError::GenericError("CCM: associated data longer than AAD_LEN")
    }

    fn plaintext_too_long() -> SymmetricCipherError {
        SymmetricCipherError::StateError(
            "CCM: plaintext longer than DATA_LEN, the payload length the type declares",
        )
    }

    fn ciphertext_too_long() -> SymmetricCipherError {
        SymmetricCipherError::StateError(
            "CCM: ciphertext longer than DATA_LEN + TAG_LEN, the payload length the type \
             declares plus an inline tag",
        )
    }

    /// Ends the AAD phase, the first time it is called: runs Sec 6.1 step 1 -- `B0`, the encoding
    /// of `a`, the AAD and its zero pad -- over the AAD held so far, which is now known to be all
    /// of it. Called before any payload byte goes through `CCMWorker`, and from every final, so a
    /// message with no payload at all still gets its header. Later calls do nothing.
    fn begin_data(&mut self) {
        if !self.formatted {
            self.formatted = true;
            self.ccm.format_header(self.aad_len);
            // Exactly the length just declared, so nothing is left owed.
            self.ccm.absorb_aad(&self.aad[..self.aad_len]);
        }
    }
}

/// Adapts `CCMWorker` to [`AEADCipherEncryptor`] and, through it, [`SymmetricCipherEncryptor`], for a
/// payload of exactly `DATA_LEN` bytes.
///
/// An AEAD key's `create_encryptor` is handed a nonce and nothing else, but CCM cannot
/// form `B0` -- and so cannot authenticate anything -- until it knows the payload length
/// (Appendix A.2.1; see the module docs). Rather than hold the message until the final call
/// reveals that length, this type fixes the payload length as the const parameter `DATA_LEN`.
/// The streaming
/// methods then stream: every ciphertext byte is released by the call that produces it,
/// [`do_encrypt_out_len`](SymmetricCipherEncryptor::do_encrypt_out_len) is the identity, and
/// `FINAL_LEN` is `TAG_LEN`, exactly as for GCM. The price is that they accept exactly
/// `DATA_LEN` bytes of payload -- the fixed frame of SP 800-38C Sec 3's "packet environment" --
/// and refuse any other amount, more at the update that would exceed it and less at the final.
/// The one-shots a key bound to [`CCM_Packet`] provides are written over this worker, so they
/// carry the same frame: a payload of exactly `DATA_LEN` bytes and up to `AAD_LEN` of AAD. A
/// message of another length goes through [`CCM`], whose constructors take the lengths.
///
/// `AAD_LEN` is a capacity, not an exact length: the trait's AAD is optional and open-ended, and
/// the inherited [`SymmetricCipherEncryptor`] methods are this AEAD with none at all. Up to
/// `AAD_LEN` bytes of it are held until the first payload byte, or the final, marks it complete;
/// see `CCMAdapter`. More is refused.
///
/// ```
/// # mod toy { include!("../../../tests/common/toy_block_cipher.rs"); }
/// # use bouncycastle_core::traits::Algorithm;
/// # use toy::ToyBlockCipher;
/// use bouncycastle_core::hazmat::{AEADDecryptMode, AEADEncryptMode, ElectronicCodeBook, KeyExpansion, Mode};
/// use bouncycastle_core::key_material::{KeyMaterial128, KeyType};
/// use bouncycastle_core::traits::{AEADCipherDecryptor, AEADCipherEncryptor, SymmetricCipherDecryptor, SymmetricCipherEncryptor};
/// use bouncycastle_symmetric::modes::CCM_Packet;
/// use bouncycastle_rng::HashDRBG_SHA512;
///
/// // Frames of exactly 40 payload bytes, with up to 16 bytes of header, as a key is bound to them.
/// type Frame = CCM_Packet<12, 16, 16, 40>;
///
/// let key = KeyMaterial128::from_bytes_as_type(&[0x42; 16], KeyType::SymmetricCipherKey)
///     .expect("a 16-byte symmetric cipher key");
/// let state = <Frame as Mode<ToyBlockCipher>>::key_state(ToyBlockCipher::new(&key).unwrap(), ToyBlockCipher::MAX_SECURITY_STRENGTH);
/// let header = b"frame 7";
/// let frame = [0x5Au8; 40];
///
/// let (nonce, mut enc) = Frame::encrypt_init(&state, &mut HashDRBG_SHA512::new_from_os()).expect("nonce draw");
/// enc.do_update_aad(header).expect("within AAD_LEN");
/// let mut ct = [0u8; 40];
/// // Every byte comes straight out; the chunking is the caller's business.
/// let mut written = 0;
/// for piece in frame.chunks(7) {
///     written += enc.do_encrypt_out(piece, &mut ct[written..]).expect("within DATA_LEN");
/// }
/// assert_eq!(written, 40);
/// let (_, tag) = enc.do_encrypt_final_detached().expect("exactly DATA_LEN was supplied");
///
/// let mut dec = Frame::decrypt_init(&state, &nonce);
/// dec.do_update_aad(header).expect("within AAD_LEN");
/// let mut pt = [0u8; 40];
/// dec.do_decrypt_out(&ct, &mut pt).expect("released, but not yet authenticated");
/// dec.do_decrypt_final_detached(&tag).expect("...until the tag verifies");
/// assert_eq!(pt, frame);
///
/// // 39 bytes is not a frame: the final refuses rather than authenticate a length `B0` did not commit to.
/// let mut short = Frame::encrypt_init_nonce(&state, &nonce);
/// short.do_encrypt_out(&frame[..39], &mut ct).expect("within DATA_LEN");
/// assert!(short.do_encrypt_final().is_err());
/// ```
///
/// # Nonce length
///
/// The forms that generate a nonce need `NONCE_LEN` of at least 12, to keep the random-collision
/// bound useful; the check runs only when one of them is instantiated. The forms that take the
/// caller's nonce -- the `_nonce` constructor and one-shots of a key bound to [`CCM_Packet`] -- and
/// [`CCMPacketDecryptor`] accept every A.1 nonce length from 7 through 13, as the inherent `CCMWorker`
/// API does, with uniqueness the caller's to guarantee. So a short nonce compiles when it is
/// supplied:
///
/// ```
/// # mod toy { include!("../../../tests/common/toy_block_cipher.rs"); }
/// # use bouncycastle_core::traits::Algorithm;
/// # use toy::ToyBlockCipher;
/// use bouncycastle_core::hazmat::{AEADEncryptMode, ElectronicCodeBook, KeyExpansion, Mode};
/// use bouncycastle_core::key_material::{KeyMaterial, KeyType};
/// use bouncycastle_core::traits::{AEADCipherEncryptor, SymmetricCipherEncryptor};
/// use bouncycastle_symmetric::modes::CCM_Packet;
///
/// let key = KeyMaterial::<16>::from_bytes_as_type(&[0x42; 16], KeyType::SymmetricCipherKey).unwrap();
/// let state = <CCM_Packet<8, 16, 64, 256> as Mode<ToyBlockCipher>>::key_state(ToyBlockCipher::new(&key).unwrap(), ToyBlockCipher::MAX_SECURITY_STRENGTH);
/// // n = 8 is permitted by A.1; the caller's counter supplies it.
/// let counter = 7u64.to_be_bytes();
/// let mut enc = CCM_Packet::<8, 16, 64, 256>::encrypt_init_nonce(&state, &counter);
/// enc.do_update_aad(b"hdr").unwrap();
/// let mut sealed = [0u8; 256 + 16];
/// let n = enc.do_encrypt_out(&[0x5A; 256], &mut sealed).unwrap();
/// let tag = enc.do_encrypt_final().unwrap();
/// sealed[n..].copy_from_slice(&tag);
/// assert_eq!(n + tag.len(), 256 + 16);
/// ```
///
/// ...and not when it would be drawn:
///
/// ```compile_fail,E0080
/// # mod toy { include!("../../../tests/common/toy_block_cipher.rs"); }
/// # use bouncycastle_core::traits::Algorithm;
/// # use toy::ToyBlockCipher;
/// use bouncycastle_core::hazmat::{AEADEncryptMode, KeyExpansion, Mode};
/// use bouncycastle_core::key_material::{KeyMaterial, KeyType};
/// use bouncycastle_symmetric::modes::CCM_Packet;
/// use bouncycastle_rng::HashDRBG_SHA512;
///
/// let key = KeyMaterial::<16>::from_bytes_as_type(&[0x42; 16], KeyType::SymmetricCipherKey).unwrap();
/// let state = <CCM_Packet<8, 16, 64, 256> as Mode<ToyBlockCipher>>::key_state(ToyBlockCipher::new(&key).unwrap(), ToyBlockCipher::MAX_SECURITY_STRENGTH);
/// // n = 8 is permitted by A.1, but too short for a random draw.
/// let _ = CCM_Packet::<8, 16, 64, 256>::encrypt_init(&state, &mut HashDRBG_SHA512::new_from_os());
/// ```
///
/// Nor does a `DATA_LEN` that `B0` could not carry under this `NONCE_LEN` (A.1's `p < 2^8q`):
///
/// ```compile_fail,E0080
/// # mod toy { include!("../../../tests/common/toy_block_cipher.rs"); }
/// # use bouncycastle_core::traits::Algorithm;
/// # use toy::ToyBlockCipher;
/// use bouncycastle_core::hazmat::{AEADEncryptMode, KeyExpansion, Mode};
/// use bouncycastle_core::key_material::{KeyMaterial, KeyType};
/// use bouncycastle_symmetric::modes::CCM_Packet;
/// use bouncycastle_rng::HashDRBG_SHA512;
///
/// let key = KeyMaterial::<16>::from_bytes_as_type(&[0x42; 16], KeyType::SymmetricCipherKey).unwrap();
/// let state = <CCM_Packet<13, 16, 64, 65536> as Mode<ToyBlockCipher>>::key_state(ToyBlockCipher::new(&key).unwrap(), ToyBlockCipher::MAX_SECURITY_STRENGTH);
/// // n = 13 leaves q = 2, so the payload is at most 65535 bytes.
/// let _ = CCM_Packet::<13, 16, 64, 65536>::encrypt_init(&state, &mut HashDRBG_SHA512::new_from_os());
/// ```
///
/// # Memory
///
/// A value is the fixed-size `CCMWorker` state, the `AAD_LEN`-byte AAD buffer and two words of
/// bookkeeping, independent of `DATA_LEN`; the finals return and write only the tag. Nothing
/// scales with the message.
///
/// A nonce length A.1 does not permit does not compile, whichever form is used:
///
/// ```compile_fail,E0080
/// # mod toy { include!("../../../tests/common/toy_block_cipher.rs"); }
/// # use bouncycastle_core::traits::Algorithm;
/// # use toy::ToyBlockCipher;
/// use bouncycastle_core::hazmat::{AEADEncryptMode, KeyExpansion, Mode};
/// use bouncycastle_core::key_material::{KeyMaterial, KeyType};
/// use bouncycastle_symmetric::modes::CCM_Packet;
///
/// let key = KeyMaterial::<16>::from_bytes_as_type(&[0x42; 16], KeyType::SymmetricCipherKey)
///     .unwrap();
/// let state = <CCM_Packet<6, 16, 64, 256> as Mode<ToyBlockCipher>>::key_state(ToyBlockCipher::new(&key).unwrap(), ToyBlockCipher::MAX_SECURITY_STRENGTH);
/// // n = 6 is not in {7, ..., 13}: it would make q = 9, which A.1 does not allow.
/// let _ = CCM_Packet::<6, 16, 64, 256>::encrypt_init_nonce(&state, &[0u8; 6]);
/// ```
///
/// Nor does an odd tag length:
///
/// ```compile_fail,E0080
/// # mod toy { include!("../../../tests/common/toy_block_cipher.rs"); }
/// # use bouncycastle_core::traits::Algorithm;
/// # use toy::ToyBlockCipher;
/// use bouncycastle_core::hazmat::{AEADEncryptMode, KeyExpansion, Mode};
/// use bouncycastle_core::key_material::{KeyMaterial, KeyType};
/// use bouncycastle_symmetric::modes::CCM_Packet;
///
/// let key = KeyMaterial::<16>::from_bytes_as_type(&[0x42; 16], KeyType::SymmetricCipherKey)
///     .unwrap();
/// let state = <CCM_Packet<12, 15, 64, 256> as Mode<ToyBlockCipher>>::key_state(ToyBlockCipher::new(&key).unwrap(), ToyBlockCipher::MAX_SECURITY_STRENGTH);
/// // t = 15 is not in {4, 6, 8, 10, 12, 14, 16}.
/// let _ = CCM_Packet::<12, 15, 64, 256>::encrypt_init_nonce(&state, &[0u8; 12]);
/// ```
pub struct CCMPacketEncryptor<
    'k,
    P,
    const BLOCK_LEN: usize,
    const NONCE_LEN: usize,
    const TAG_LEN: usize,
    const AAD_LEN: usize,
    const DATA_LEN: usize,
>(CCMAdapter<'k, P, Encrypting, BLOCK_LEN, NONCE_LEN, TAG_LEN, AAD_LEN, DATA_LEN>)
where
    P: BlockPermutation<BLOCK_LEN> + ModeNames;

impl<
    'k,
    P,
    const BLOCK_LEN: usize,
    const NONCE_LEN: usize,
    const TAG_LEN: usize,
    const AAD_LEN: usize,
    const DATA_LEN: usize,
> Algorithm for CCMPacketEncryptor<'k, P, BLOCK_LEN, NONCE_LEN, TAG_LEN, AAD_LEN, DATA_LEN>
where
    P: BlockPermutation<BLOCK_LEN> + ModeNames,
{
    const ALG_NAME: &'static str = P::CCM_ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = P::MAX_SECURITY_STRENGTH;
}

impl<
    'k,
    P,
    const BLOCK_LEN: usize,
    const NONCE_LEN: usize,
    const TAG_LEN: usize,
    const AAD_LEN: usize,
    const DATA_LEN: usize,
> CCMPacketEncryptor<'k, P, BLOCK_LEN, NONCE_LEN, TAG_LEN, AAD_LEN, DATA_LEN>
where
    P: BlockPermutation<BLOCK_LEN> + ModeNames,
{
    /// Every final comes here: Sec 6.1 steps 4 and 8, the tag. The header goes in first if no
    /// payload call put it there, which is the `DATA_LEN = 0` message.
    ///
    /// # Errors
    /// [`SymmetricCipherError::StateError`] if fewer than `DATA_LEN` payload bytes were supplied:
    /// `B0` committed to `DATA_LEN`, so a shorter message would get a tag no verifier could
    /// reproduce, and `CCMWorker::finish_tag` refuses to produce one.
    fn finish(&mut self, token: &FinishToken) -> Result<[u8; TAG_LEN], SymmetricCipherError> {
        in_wiped_frame::<WORKER_WIPED_STACK_WORDS, _>(|| {
            self.0.begin_data();
            self.0.ccm.finish_tag(token)
        })
    }

    /// Begins an encryption from a key schedule that has already been expanded, under a nonce
    /// drawn from `rng`: the constructor a mode-bound key's `encrypt_init` uses.
    ///
    /// # Errors
    /// [`SymmetricCipherError::RNGError`] if the nonce draw fails; nothing else can.
    pub(in crate::framework::modes) fn from_perm(
        perm: &'k P,
        rng: &mut dyn RNG,
    ) -> Result<([u8; NONCE_LEN], Self), SymmetricCipherError> {
        Self::check_random_nonce();
        let nonce = random_iv::<NONCE_LEN>(rng)?;
        Ok((nonce, Self::from_perm_nonce(perm, &nonce)))
    }

    /// As [`Self::from_perm`] under a nonce the caller supplies, at any A.1 length: the
    /// constructor a mode-bound key's `encrypt_init_nonce` uses.
    pub(in crate::framework::modes) fn from_perm_nonce(
        perm: &'k P,
        nonce: &[u8; NONCE_LEN],
    ) -> Self {
        Self(CCMAdapter::new(perm, nonce))
    }

    /// The floor for a generated nonce, run from every form that draws one: the random-collision
    /// bound is only useful from 96 bits up. A const block in a generic function is evaluated
    /// when that function is instantiated, so a `NONCE_LEN` below the floor is a compile error
    /// at the call that would draw, and nowhere else: the supplied-nonce forms and the decryptor
    /// take any A.1 length.
    #[inline]
    fn check_random_nonce() {
        const {
            assert!(
                NONCE_LEN >= 12,
                "CCM: a generated nonce needs NONCE_LEN >= 12; supply the nonce (do_encrypt_init_nonce, the _nonce one-shots, or CCMWorker) for a shorter one"
            );
        }
    }
}

impl<
    'k,
    P,
    const BLOCK_LEN: usize,
    const NONCE_LEN: usize,
    const TAG_LEN: usize,
    const AAD_LEN: usize,
    const DATA_LEN: usize,
> SymmetricCipherEncryptor<NONCE_LEN, TAG_LEN>
    for CCMPacketEncryptor<'k, P, BLOCK_LEN, NONCE_LEN, TAG_LEN, AAD_LEN, DATA_LEN>
where
    P: BlockPermutation<BLOCK_LEN> + ModeNames,
{
    /// The identity: nothing is held back, since `B0` is already committed to `DATA_LEN`.
    fn do_encrypt_out_len(&self, input_len: usize) -> usize {
        input_len
    }

    /// Sec 6.1 steps 3 and 8 over `plaintext`, written to `ciphertext`: the plaintext goes
    /// through the CBC-MAC and the CTR keystream, and every byte comes out. A non-empty call ends
    /// the AAD phase; an empty one is a no-op that leaves it open.
    ///
    /// # Errors
    /// [`SymmetricCipherError::OutputBufferTooSmall`] if `ciphertext` is shorter than
    /// `plaintext`, and [`SymmetricCipherError::StateError`] if `plaintext` would take the total
    /// past `DATA_LEN`. Nothing is consumed in either case and `ciphertext` is left zeroed, as on
    /// every call, though a non-empty call refused for its length has still ended the AAD phase.
    fn do_encrypt_out(
        &mut self,
        plaintext: &[u8],
        ciphertext: &mut [u8],
    ) -> Result<usize, SymmetricCipherError> {
        self.0.ccm.assert_operational();
        ciphertext.fill(0);
        if plaintext.is_empty() {
            return Ok(0);
        }
        if ciphertext.len() < plaintext.len() {
            return Err(SymmetricCipherError::OutputBufferTooSmall(plaintext.len()));
        }
        in_wiped_frame::<WORKER_WIPED_STACK_WORDS, _>(|| {
            // Before the length check, so that a refused oversized call still closes the AAD
            // phase: the phase order is about call history, and this call happened.
            self.0.begin_data();
            // `CCMWorker::do_encrypt_inplace` would refuse this too, but only after the plaintext
            // had been copied into the caller's output buffer, and a refused call must not leave
            // plaintext there.
            if plaintext.len() > self.0.ccm.owed {
                return Err(CCMAdapter::<
                    P,
                    Encrypting,
                    BLOCK_LEN,
                    NONCE_LEN,
                    TAG_LEN,
                    AAD_LEN,
                    DATA_LEN,
                >::plaintext_too_long());
            }
            let out = &mut ciphertext[..plaintext.len()];
            out.copy_from_slice(plaintext);
            self.0.ccm.do_encrypt_inplace(out)?;
            Ok(plaintext.len())
        })
    }

    /// The tag, and nothing else: all of the ciphertext has already been released.
    ///
    /// # Errors
    /// As [`AEADCipherEncryptor::do_encrypt_final_detached_out`].
    fn finish_encrypt(
        &mut self,
        token: &FinishToken,
    ) -> Result<([u8; TAG_LEN], usize), SymmetricCipherError> {
        self.0.ccm.assert_operational();
        Ok((self.finish(token)?, TAG_LEN))
    }

    /// The ciphertext, which is as long as the plaintext, followed by the tag.
    fn encrypt_out_len(plaintext_len: usize) -> usize {
        plaintext_len + TAG_LEN
    }
}

/// The AEAD view, with `FINAL_LEN = TAG_LEN`: the encryptor holds nothing back, so the detached
/// final flushes nothing and returns only the tag.
impl<
    'k,
    P,
    const BLOCK_LEN: usize,
    const NONCE_LEN: usize,
    const TAG_LEN: usize,
    const AAD_LEN: usize,
    const DATA_LEN: usize,
> AEADCipherEncryptor<NONCE_LEN, TAG_LEN, TAG_LEN>
    for CCMPacketEncryptor<'k, P, BLOCK_LEN, NONCE_LEN, TAG_LEN, AAD_LEN, DATA_LEN>
where
    P: BlockPermutation<BLOCK_LEN> + ModeNames,
{
    /// Holds back `aad` until the payload begins; see `CCMAdapter`.
    ///
    /// # Errors
    /// [`SymmetricCipherError::StateError`] for a non-empty `aad` after the first non-empty
    /// [`do_encrypt_out`](SymmetricCipherEncryptor::do_encrypt_out), and
    /// [`SymmetricCipherError::GenericError`] if the total would exceed `AAD_LEN`.
    fn do_update_aad(&mut self, aad: &[u8]) -> Result<(), SymmetricCipherError> {
        self.0.ccm.assert_operational();
        self.0.do_update_aad(aad)
    }

    /// Sec 6.1 steps 4 and 8: the tag. Nothing is held back, so `ciphertext` is left zeroed.
    ///
    /// # Errors
    /// [`SymmetricCipherError::StateError`] if fewer than `DATA_LEN` payload bytes were supplied.
    fn finish_encrypt_detached_into(
        &mut self,
        token: &FinishToken,
        ciphertext: &mut [u8; TAG_LEN],
    ) -> Result<(usize, [u8; TAG_LEN]), SymmetricCipherError> {
        self.0.ccm.assert_operational();
        ciphertext.fill(0);
        Ok((0, self.finish(token)?))
    }
}

/// Adapts `CCMWorker` to [`AEADCipherDecryptor`] and, through it, [`SymmetricCipherDecryptor`], for
/// a payload of exactly `DATA_LEN` bytes; the mirror of [`CCMPacketEncryptor`], and see it for the
/// parameters, the nonce floor and the memory.
///
/// Knowing the payload length has a consequence no other decryptor in this crate enjoys: there is
/// nothing to guess about where the tag starts. The first `DATA_LEN` bytes of the stream are
/// ciphertext and are decrypted and released by the call that brings them; anything after them
/// can only be an inline tag (Sec 6.2 step 6's `LSB_Tlen(C)`), and only those bytes -- at most
/// `TAG_LEN` -- are held back for the final to check. A `C` of any other length than `DATA_LEN`
/// (detached) or `DATA_LEN + TAG_LEN` (inline) is refused as malformed, by the one-shots of a key
/// bound to [`CCM_Packet`] as much as by the streaming methods; see [`CCMPacketEncryptor`].
///
/// # 🚨 Security Considerations 🚨
///
/// **The plaintext this releases is not authenticated until the final call returns `Ok`.** Sec 6.2
/// recovers `P` (step 5) before it can verify it (step 10), and this type releases `P` as it is
/// recovered rather than hold the whole frame back, so a forged ciphertext yields attacker-chosen
/// bytes that only the final's [`SymmetricCipherError::AEADTagCheckFailed`] disowns. That is
/// [`AEADCipherDecryptor`]'s general streaming caveat, and the inherent
/// `CCMWorker::do_decrypt_inplace` has it too. Sec 6.2's "the payload P and the MAC T shall not be
/// revealed" on INVALID is honoured by the one-shots, which zeroize what they wrote before
/// returning the error.
pub struct CCMPacketDecryptor<
    'k,
    P,
    const BLOCK_LEN: usize,
    const NONCE_LEN: usize,
    const TAG_LEN: usize,
    const AAD_LEN: usize,
    const DATA_LEN: usize,
> where
    P: BlockPermutation<BLOCK_LEN> + ModeNames,
{
    inner: CCMAdapter<'k, P, Decrypting, BLOCK_LEN, NONCE_LEN, TAG_LEN, AAD_LEN, DATA_LEN>,
    // The bytes past the `DATA_LEN`th, as they arrive: an inline tag, if the final says the
    // layout is inline, and excess ciphertext if it says detached. Public either way (the tag
    // travels in the clear), so not wrapped.
    tag: [u8; TAG_LEN],
    tag_len: usize,
}

impl<
    'k,
    P,
    const BLOCK_LEN: usize,
    const NONCE_LEN: usize,
    const TAG_LEN: usize,
    const AAD_LEN: usize,
    const DATA_LEN: usize,
> Algorithm for CCMPacketDecryptor<'k, P, BLOCK_LEN, NONCE_LEN, TAG_LEN, AAD_LEN, DATA_LEN>
where
    P: BlockPermutation<BLOCK_LEN> + ModeNames,
{
    const ALG_NAME: &'static str = P::CCM_ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = P::MAX_SECURITY_STRENGTH;
}

impl<
    'k,
    P,
    const BLOCK_LEN: usize,
    const NONCE_LEN: usize,
    const TAG_LEN: usize,
    const AAD_LEN: usize,
    const DATA_LEN: usize,
> CCMPacketDecryptor<'k, P, BLOCK_LEN, NONCE_LEN, TAG_LEN, AAD_LEN, DATA_LEN>
where
    P: BlockPermutation<BLOCK_LEN> + ModeNames,
{
    /// Begins a decryption from a key schedule that has already been expanded: the constructor a
    /// mode-bound key's `decrypt_init` uses. Infallible, as [`AEADDecryptMode::decrypt_init`] is.
    ///
    /// [`AEADDecryptMode::decrypt_init`]: bouncycastle_core::hazmat::AEADDecryptMode::decrypt_init
    pub(in crate::framework::modes) fn from_perm(perm: &'k P, nonce: &[u8; NONCE_LEN]) -> Self {
        Self { inner: CCMAdapter::new(perm, nonce), tag: [0u8; TAG_LEN], tag_len: 0 }
    }

    /// Every final comes here once it has settled which bytes are the tag: Sec 6.2 step 10,
    /// through `CCMWorker::verify_tag`. The header goes in first if no payload call put it
    /// there, which is the `DATA_LEN = 0` message.
    ///
    /// # Errors
    /// [`SymmetricCipherError::AEADTagCheckFailed`] if the tag does not verify. The callers have
    /// already refused a short payload, so `CCMWorker::verify_tag`'s own refusal of one is not
    /// reachable from here; it stays as the backstop it is for the inherent API.
    fn finish(
        &mut self,
        token: &FinishToken,
        tag: &[u8; TAG_LEN],
    ) -> Result<(), SymmetricCipherError> {
        in_wiped_frame::<WORKER_WIPED_STACK_WORDS, _>(|| {
            self.inner.begin_data();
            self.inner.ccm.verify_tag(token, tag)
        })
    }
}

impl<
    'k,
    P,
    const BLOCK_LEN: usize,
    const NONCE_LEN: usize,
    const TAG_LEN: usize,
    const AAD_LEN: usize,
    const DATA_LEN: usize,
> SymmetricCipherDecryptor<NONCE_LEN, TAG_LEN>
    for CCMPacketDecryptor<'k, P, BLOCK_LEN, NONCE_LEN, TAG_LEN, AAD_LEN, DATA_LEN>
where
    P: BlockPermutation<BLOCK_LEN> + ModeNames,
{
    /// Every byte of `input_len` that is still inside the declared payload; the rest can only be
    /// the tag, and is held back.
    fn do_decrypt_out_len(&self, input_len: usize) -> usize {
        input_len.min(self.inner.ccm.owed)
    }

    /// Sec 6.2 steps 5 and 7 over the payload part of `ciphertext`, written to `plaintext`
    /// **unauthenticated** (see the type's security considerations), with whatever follows the
    /// `DATA_LEN`th byte held back as the possible tag. A non-empty call ends the AAD phase; an
    /// empty one is a no-op that leaves it open.
    ///
    /// # Errors
    /// [`SymmetricCipherError::OutputBufferTooSmall`] if `plaintext` is shorter than
    /// [`do_decrypt_out_len`](Self::do_decrypt_out_len), and [`SymmetricCipherError::StateError`]
    /// if `ciphertext` would take the total past `DATA_LEN + TAG_LEN`, more than either layout
    /// can be. Nothing is consumed in either case and `plaintext` is left zeroed, as on every
    /// call, though a non-empty call refused for its length has still ended the AAD phase.
    fn do_decrypt_out(
        &mut self,
        ciphertext: &[u8],
        plaintext: &mut [u8],
    ) -> Result<usize, SymmetricCipherError> {
        self.inner.ccm.assert_operational();
        plaintext.fill(0);
        if ciphertext.is_empty() {
            return Ok(0);
        }
        let release = SymmetricCipherDecryptor::do_decrypt_out_len(self, ciphertext.len());
        if plaintext.len() < release {
            return Err(SymmetricCipherError::OutputBufferTooSmall(release));
        }
        in_wiped_frame::<WORKER_WIPED_STACK_WORDS, _>(|| {
            // Before the length check, as on the encryptor: a refused oversized call still closes
            // the AAD phase.
            self.inner.begin_data();
            let (data, tail) = ciphertext.split_at(release);
            if tail.len() > TAG_LEN - self.tag_len {
                return Err(CCMAdapter::<
                    P,
                    Decrypting,
                    BLOCK_LEN,
                    NONCE_LEN,
                    TAG_LEN,
                    AAD_LEN,
                    DATA_LEN,
                >::ciphertext_too_long());
            }
            // `release` is within what is owed, so `CCMWorker` cannot refuse it.
            plaintext[..release].copy_from_slice(data);
            self.inner.ccm.do_decrypt_inplace(&mut plaintext[..release])?;
            self.tag[self.tag_len..self.tag_len + tail.len()].copy_from_slice(tail);
            self.tag_len += tail.len();
            Ok(release)
        })
    }

    /// The inline layout: the `TAG_LEN` bytes held back after the payload are the tag (Sec 6.2
    /// step 6's `LSB_Tlen(C)`), and Sec 6.2 runs over everything before them. Releases nothing:
    /// every plaintext byte went out as it was recovered.
    ///
    /// # Errors
    /// [`SymmetricCipherError::DecryptionFailed`] if fewer than `DATA_LEN + TAG_LEN` bytes were
    /// supplied -- Sec 6.2 step 1's "If Clen <= Tlen, then return INVALID", for a `C` whose
    /// length is fixed; [`SymmetricCipherError::AEADTagCheckFailed`] if the tag does not verify.
    fn finish_decrypt_into(
        &mut self,
        token: &FinishToken,
        out: &mut [u8; TAG_LEN],
    ) -> Result<usize, SymmetricCipherError> {
        self.inner.ccm.assert_operational();
        out.fill(0);
        // Tag bytes are only held once the whole payload has been released, so a full tag means
        // a full payload too; a short payload shows up here as no tag at all.
        if self.tag_len < TAG_LEN {
            return Err(SymmetricCipherError::DecryptionFailed);
        }
        let tag = self.tag;
        self.finish(token, &tag)?;
        Ok(0)
    }

    /// `C` less its inline tag, as for any AEAD; the frame's own bound is
    /// [`do_decrypt_out_len`](Self::do_decrypt_out_len).
    fn decrypt_out_len(ciphertext_len: usize) -> usize {
        ciphertext_len.saturating_sub(TAG_LEN)
    }
}

/// The AEAD view, with `FINAL_LEN = TAG_LEN`; the one-shots over it carry the frame, see
/// [`CCMPacketEncryptor`].
impl<
    'k,
    P,
    const BLOCK_LEN: usize,
    const NONCE_LEN: usize,
    const TAG_LEN: usize,
    const AAD_LEN: usize,
    const DATA_LEN: usize,
> AEADCipherDecryptor<NONCE_LEN, TAG_LEN, TAG_LEN>
    for CCMPacketDecryptor<'k, P, BLOCK_LEN, NONCE_LEN, TAG_LEN, AAD_LEN, DATA_LEN>
where
    P: BlockPermutation<BLOCK_LEN> + ModeNames,
{
    /// As [`CCMPacketEncryptor::do_update_aad`](AEADCipherEncryptor::do_update_aad); the concatenation
    /// must match the encryptor's byte for byte or the tag check fails.
    fn do_update_aad(&mut self, aad: &[u8]) -> Result<(), SymmetricCipherError> {
        self.inner.ccm.assert_operational();
        self.inner.do_update_aad(aad)
    }

    /// The detached layout: every byte of `C` is ciphertext, so `C` is exactly `DATA_LEN` long
    /// and Sec 6.2 runs over all of it against `tag`. Releases nothing, so `plaintext` is left
    /// zeroed: every plaintext byte went out as it was recovered.
    ///
    /// # Errors
    /// [`SymmetricCipherError::DecryptionFailed`] if `C` was not exactly `DATA_LEN` bytes -- a
    /// payload still owed, or bytes held back as a possible inline tag that this layout has no
    /// place for; [`SymmetricCipherError::AEADTagCheckFailed`] if the tag does not verify.
    fn finish_decrypt_detached_into(
        &mut self,
        token: &FinishToken,
        tag: &[u8; TAG_LEN],
        plaintext: &mut [u8; TAG_LEN],
    ) -> Result<usize, SymmetricCipherError> {
        self.inner.ccm.assert_operational();
        plaintext.fill(0);
        if self.tag_len != 0 || self.inner.ccm.owed != 0 {
            return Err(SymmetricCipherError::DecryptionFailed);
        }
        self.finish(token, tag)?;
        Ok(0)
    }
}

/// The nonce length [`CCM`] defaults to, the one to use unless there is a reason not to: 12 bytes,
/// which leaves `q = 3` and so a payload of up to 16 MiB - 1 bytes.
pub const CCM_NONCE_LEN: usize = 12;

/// The tag length [`CCM`] defaults to, the one to use unless there is a reason not to: the full 16
/// bytes, the largest Appendix A.1 permits.
pub const CCM_TAG_LEN: usize = 16;

/// The CCM mode type: the `M` of a mode-bound key such as `AES128Key<CCM>`.
///
/// `NONCE_LEN` and `TAG_LEN` are in bytes and default to 12 and 16, so the common profile is
/// written with no numbers to put in the wrong order; [`CCM_8`] is the same with an 8-byte tag.
/// Any other A.1 pair is named in full, nonce length first: `CCM<13, 8>`.
///
/// CCM must commit to the AAD and payload lengths before its first byte (`B0` carries the
/// payload length, A.2.2 length-prefixes the AAD), so the key's constructors take them: `CCM`
/// implements the declared-length mode traits, and its workers, [`CCMEncryptor`] /
/// [`CCMDecryptor`], then take exactly those amounts in any chunking and hold nothing
/// back. The generic-trait pair with the frame in its type, [`CCMPacketEncryptor`] /
/// [`CCMPacketDecryptor`], is the other way onto the same mode.
pub struct CCM<const NONCE_LEN: usize = CCM_NONCE_LEN, const TAG_LEN: usize = CCM_TAG_LEN>;

/// CCM with a 12-byte nonce and an 8-byte tag. Over AES it is the profile RFC 6655 Sections 6.1
/// and 6.2 name `AEAD_AES_128_CCM_8` and `AEAD_AES_256_CCM_8`: Section 6.1 has the first
/// "identical to the AEAD_AES_128_CCM algorithm ..., except that it uses 8 octets for
/// authentication, instead of the full 16 octets". A shorter tag is easier to forge; see the
/// module docs on Sec B.2 before choosing it.
#[allow(non_camel_case_types)]
pub type CCM_8 = CCM<12, 8>;

impl<const NONCE_LEN: usize, const TAG_LEN: usize> CCM<NONCE_LEN, TAG_LEN> {
    /// The largest payload this nonce length can carry, from A.1's "by definition, p<2^8q" with
    /// `q = 15 - n`. At `n = 7`, `2^8q` is `2^64`, which does not fit a `u64`; there the bound is
    /// `u64::MAX`, no bound at all on a `usize` length.
    pub const MAX_PAYLOAD_LEN: u64 =
        if 15 - NONCE_LEN >= 8 { u64::MAX } else { (1u64 << (8 * (15 - NONCE_LEN))) - 1 };
}

/// The encrypting worker a `CCM` key produces: Sec 6.1 over the lengths declared at
/// construction, released as it is processed. The direction is in the type.
pub struct CCMEncryptor<'k, P, const NONCE_LEN: usize, const TAG_LEN: usize>(
    CCMWorker<'k, P, Encrypting, 16, NONCE_LEN, TAG_LEN>,
)
where
    P: BlockPermutation<16> + ModeNames;

/// The decrypting worker a `CCM` key produces: Sec 6.2 over the lengths declared at
/// construction. The payload is released as it is recovered, up to the declared length; what
/// follows can only be the inline tag, and is held back for the final.
pub struct CCMDecryptor<'k, P, const NONCE_LEN: usize, const TAG_LEN: usize>
where
    P: BlockPermutation<16> + ModeNames,
{
    ccm: CCMWorker<'k, P, Decrypting, 16, NONCE_LEN, TAG_LEN>,
    // Public either way (the tag travels in the clear), so not wrapped.
    tag: [u8; TAG_LEN],
    tag_len: usize,
}

impl<'k, P, const NONCE_LEN: usize, const TAG_LEN: usize> Algorithm
    for CCMEncryptor<'k, P, NONCE_LEN, TAG_LEN>
where
    P: BlockPermutation<16> + ModeNames,
{
    const ALG_NAME: &'static str = P::CCM_ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = P::MAX_SECURITY_STRENGTH;
}

impl<'k, P, const NONCE_LEN: usize, const TAG_LEN: usize>
    SymmetricCipherEncryptor<NONCE_LEN, TAG_LEN> for CCMEncryptor<'k, P, NONCE_LEN, TAG_LEN>
where
    P: BlockPermutation<16> + ModeNames,
{
    /// The identity: nothing is held back, since `B0` is already committed to the length.
    fn do_encrypt_out_len(&self, input_len: usize) -> usize {
        input_len
    }

    fn do_encrypt_out(
        &mut self,
        plaintext: &[u8],
        ciphertext: &mut [u8],
    ) -> Result<usize, SymmetricCipherError> {
        self.0.assert_operational();
        ciphertext.fill(0);
        if ciphertext.len() < plaintext.len() {
            return Err(SymmetricCipherError::OutputBufferTooSmall(plaintext.len()));
        }
        // Before the copy: `CCMWorker::do_encrypt_inplace` would refuse this too, but only after the
        // plaintext had been copied into the caller's buffer, and a refused call must not leave
        // plaintext there.
        self.0.accepts_payload(plaintext.len())?;
        let out = &mut ciphertext[..plaintext.len()];
        out.copy_from_slice(plaintext);
        in_wiped_frame::<WORKER_WIPED_STACK_WORDS, _>(|| {
            self.0.absorb_owed_header();
            self.0.do_encrypt_inplace(out)
        })?;
        Ok(plaintext.len())
    }

    fn finish_encrypt(
        &mut self,
        token: &FinishToken,
    ) -> Result<([u8; TAG_LEN], usize), SymmetricCipherError> {
        self.0.assert_operational();
        let tag = in_wiped_frame::<WORKER_WIPED_STACK_WORDS, _>(|| {
            self.0.absorb_owed_header();
            self.0.finish_tag(token)
        })?;
        Ok((tag, TAG_LEN))
    }

    fn encrypt_out_len(plaintext_len: usize) -> usize {
        plaintext_len + TAG_LEN
    }
}

impl<'k, P, const NONCE_LEN: usize, const TAG_LEN: usize>
    AEADCipherEncryptor<NONCE_LEN, TAG_LEN, TAG_LEN> for CCMEncryptor<'k, P, NONCE_LEN, TAG_LEN>
where
    P: BlockPermutation<16> + ModeNames,
{
    fn do_update_aad(&mut self, aad: &[u8]) -> Result<(), SymmetricCipherError> {
        self.0.assert_operational();
        in_wiped_frame::<WORKER_WIPED_STACK_WORDS, _>(|| {
            self.0.absorb_owed_header();
            self.0.do_update_aad(aad)
        })
    }

    fn finish_encrypt_detached_into(
        &mut self,
        token: &FinishToken,
        ciphertext: &mut [u8; TAG_LEN],
    ) -> Result<(usize, [u8; TAG_LEN]), SymmetricCipherError> {
        self.0.assert_operational();
        ciphertext.fill(0);
        let tag = in_wiped_frame::<WORKER_WIPED_STACK_WORDS, _>(|| {
            self.0.absorb_owed_header();
            self.0.finish_tag(token)
        })?;
        Ok((0, tag))
    }

    fn encrypt_detached_out_len(plaintext_len: usize) -> usize {
        plaintext_len
    }
}

impl<'k, P, const NONCE_LEN: usize, const TAG_LEN: usize> Algorithm
    for CCMDecryptor<'k, P, NONCE_LEN, TAG_LEN>
where
    P: BlockPermutation<16> + ModeNames,
{
    const ALG_NAME: &'static str = P::CCM_ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = P::MAX_SECURITY_STRENGTH;
}

impl<'k, P, const NONCE_LEN: usize, const TAG_LEN: usize>
    SymmetricCipherDecryptor<NONCE_LEN, TAG_LEN> for CCMDecryptor<'k, P, NONCE_LEN, TAG_LEN>
where
    P: BlockPermutation<16> + ModeNames,
{
    /// Every byte still inside the declared payload; the rest can only be the tag, and is held.
    fn do_decrypt_out_len(&self, input_len: usize) -> usize {
        input_len.min(self.ccm.owed)
    }

    fn do_decrypt_out(
        &mut self,
        ciphertext: &[u8],
        plaintext: &mut [u8],
    ) -> Result<usize, SymmetricCipherError> {
        self.ccm.assert_operational();
        plaintext.fill(0);
        let take = ciphertext.len().min(self.ccm.owed);
        let rest = ciphertext.len() - take;
        if self.tag_len + rest > TAG_LEN {
            return Err(SymmetricCipherError::StateError(
                "CCM was given more than the declared payload length and a tag",
            ));
        }
        if plaintext.len() < take {
            return Err(SymmetricCipherError::OutputBufferTooSmall(take));
        }
        // Before the copy, as for the encryptor: a refused call must leave nothing behind.
        self.ccm.accepts_payload(take)?;
        let out = &mut plaintext[..take];
        out.copy_from_slice(&ciphertext[..take]);
        in_wiped_frame::<WORKER_WIPED_STACK_WORDS, _>(|| {
            self.ccm.absorb_owed_header();
            self.ccm.do_decrypt_inplace(out)
        })?;
        self.tag[self.tag_len..self.tag_len + rest].copy_from_slice(&ciphertext[take..]);
        self.tag_len += rest;
        Ok(take)
    }

    /// Sec 6.2 step 1 on the inline layout: the ciphertext must be exactly the declared
    /// payload and a whole tag, else it is malformed.
    fn finish_decrypt_into(
        &mut self,
        token: &FinishToken,
        out: &mut [u8; TAG_LEN],
    ) -> Result<usize, SymmetricCipherError> {
        self.ccm.assert_operational();
        out.fill(0);
        if self.ccm.owed != 0 || self.tag_len != TAG_LEN {
            return Err(SymmetricCipherError::DecryptionFailed);
        }
        let tag = self.tag;
        in_wiped_frame::<WORKER_WIPED_STACK_WORDS, _>(|| {
            self.ccm.absorb_owed_header();
            self.ccm.verify_tag(token, &tag)
        })?;
        Ok(0)
    }

    fn decrypt_out_len(ciphertext_len: usize) -> usize {
        ciphertext_len.saturating_sub(TAG_LEN)
    }
}

impl<'k, P, const NONCE_LEN: usize, const TAG_LEN: usize>
    AEADCipherDecryptor<NONCE_LEN, TAG_LEN, TAG_LEN> for CCMDecryptor<'k, P, NONCE_LEN, TAG_LEN>
where
    P: BlockPermutation<16> + ModeNames,
{
    fn do_update_aad(&mut self, aad: &[u8]) -> Result<(), SymmetricCipherError> {
        self.ccm.assert_operational();
        in_wiped_frame::<WORKER_WIPED_STACK_WORDS, _>(|| {
            self.ccm.absorb_owed_header();
            self.ccm.do_update_aad(aad)
        })
    }

    /// Detached: the ciphertext must be exactly the declared payload, with nothing after it.
    fn finish_decrypt_detached_into(
        &mut self,
        token: &FinishToken,
        tag: &[u8; TAG_LEN],
        plaintext: &mut [u8; TAG_LEN],
    ) -> Result<usize, SymmetricCipherError> {
        self.ccm.assert_operational();
        plaintext.fill(0);
        if self.ccm.owed != 0 || self.tag_len != 0 {
            return Err(SymmetricCipherError::DecryptionFailed);
        }
        in_wiped_frame::<WORKER_WIPED_STACK_WORDS, _>(|| {
            self.ccm.absorb_owed_header();
            self.ccm.verify_tag(token, tag)
        })?;
        Ok(0)
    }

    fn decrypt_detached_out_len(ciphertext_len: usize) -> usize {
        ciphertext_len
    }
}

// The mode impls are generic over the permutation: `Mode<P>` needs no `KEY_LEN`, since CCM keeps
// nothing per key but the schedule, and the declared-length mode traits carry what else they need.

impl<P: Clone + ModeNames, const NONCE_LEN: usize, const TAG_LEN: usize> Mode<P>
    for CCM<NONCE_LEN, TAG_LEN>
{
    type KeyState = P;
    const KEY_TYPE: KeyType = KeyType::SymmetricCipherKey;
    const ALG_NAME: &'static str = P::CCM_ALG_NAME;

    fn key_state(perm: P, _strength: SecurityStrength) -> Self::KeyState {
        perm
    }
}

impl<P, const KEY_LEN: usize, const NONCE_LEN: usize, const TAG_LEN: usize>
    AEADDeclaredEncryptMode<P, KEY_LEN, NONCE_LEN, TAG_LEN, TAG_LEN> for CCM<NONCE_LEN, TAG_LEN>
where
    P: ElectronicCodeBook<KEY_LEN, 16> + ModeNames + Clone,
{
    type Encryptor<'k>
        = CCMEncryptor<'k, P, NONCE_LEN, TAG_LEN>
    where
        P: 'k;

    fn encrypt_init<'k>(
        state: &'k Self::KeyState,
        rng: &mut dyn RNG,
        aad_len: usize,
        payload_len: usize,
    ) -> Result<([u8; NONCE_LEN], Self::Encryptor<'k>), SymmetricCipherError> {
        state.assert_operational();
        #[cfg(feature = "fips")]
        crate::service_gate::admit_mode()?;
        let nonce = CCMWorker::<P, Encrypting, 16, NONCE_LEN, TAG_LEN>::random_nonce(rng)?;
        Ok((nonce, Self::encrypt_init_nonce(state, &nonce, aad_len, payload_len)?))
    }

    fn encrypt_init_nonce<'k>(
        state: &'k Self::KeyState,
        nonce: &[u8; NONCE_LEN],
        aad_len: usize,
        payload_len: usize,
    ) -> Result<Self::Encryptor<'k>, SymmetricCipherError> {
        state.assert_operational();
        #[cfg(feature = "fips")]
        crate::service_gate::admit_mode()?;
        Ok(CCMEncryptor(CCMWorker::from_perm_with_lengths_deferred(
            state, nonce, aad_len, payload_len,
        )?))
    }
}

impl<P, const KEY_LEN: usize, const NONCE_LEN: usize, const TAG_LEN: usize>
    AEADDeclaredDecryptMode<P, KEY_LEN, NONCE_LEN, TAG_LEN, TAG_LEN> for CCM<NONCE_LEN, TAG_LEN>
where
    P: ElectronicCodeBook<KEY_LEN, 16> + ModeNames + Clone,
{
    type Decryptor<'k>
        = CCMDecryptor<'k, P, NONCE_LEN, TAG_LEN>
    where
        P: 'k;

    fn decrypt_init<'k>(
        state: &'k Self::KeyState,
        nonce: &[u8; NONCE_LEN],
        aad_len: usize,
        payload_len: usize,
    ) -> Result<Self::Decryptor<'k>, SymmetricCipherError> {
        state.assert_operational();
        #[cfg(feature = "fips")]
        crate::service_gate::admit_mode()?;
        Ok(CCMDecryptor {
            ccm: CCMWorker::from_perm_with_lengths_deferred(state, nonce, aad_len, payload_len)?,
            tag: [0u8; TAG_LEN],
            tag_len: 0,
        })
    }
}

// The lengths CCM must declare are the buffers' own, and each message is one wiped frame over
// `CCMWorker`.

impl<P, const KEY_LEN: usize, const NONCE_LEN: usize, const TAG_LEN: usize>
    AEADInPlaceEncryptMode<P, KEY_LEN, NONCE_LEN, TAG_LEN> for CCM<NONCE_LEN, TAG_LEN>
where
    P: ElectronicCodeBook<KEY_LEN, 16> + ModeNames + Clone,
{
    fn encrypt_detached_inplace(
        state: &Self::KeyState,
        rng: &mut dyn RNG,
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<([u8; NONCE_LEN], usize, [u8; TAG_LEN]), SymmetricCipherError> {
        state.assert_operational();
        #[cfg(feature = "fips")]
        crate::service_gate::admit_mode()?;
        let nonce = CCMWorker::<P, Encrypting, 16, NONCE_LEN, TAG_LEN>::random_nonce(rng)?;
        let (written, tag) = <Self as AEADInPlaceEncryptMode<P, KEY_LEN, NONCE_LEN, TAG_LEN>>::encrypt_detached_inplace_nonce(state, &nonce, aad, buf)?;
        Ok((nonce, written, tag))
    }

    fn encrypt_detached_inplace_nonce(
        state: &Self::KeyState,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<(usize, [u8; TAG_LEN]), SymmetricCipherError> {
        state.assert_operational();
        #[cfg(feature = "fips")]
        crate::service_gate::admit_mode()?;
        in_wiped_frame::<WIPED_STACK_WORDS, _>(|| {
            let mut ccm = CCMWorker::<P, Encrypting, 16, NONCE_LEN, TAG_LEN>::from_perm(
                state,
                nonce,
                aad,
                buf.len(),
            )?;
            ccm.do_encrypt_inplace(buf)?;
            let tag = ccm.finish_tag(&finish_token())?;
            Ok((buf.len(), tag))
        })
    }
}

impl<P, const KEY_LEN: usize, const NONCE_LEN: usize, const TAG_LEN: usize>
    AEADInPlaceDecryptMode<P, KEY_LEN, NONCE_LEN, TAG_LEN> for CCM<NONCE_LEN, TAG_LEN>
where
    P: ElectronicCodeBook<KEY_LEN, 16> + ModeNames + Clone,
{
    /// `buf` is untouched if the lengths are refused, and zeroized on any error after that: the
    /// plaintext is in it before the tag is checked.
    fn decrypt_detached_inplace(
        state: &Self::KeyState,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<usize, SymmetricCipherError> {
        state.assert_operational();
        #[cfg(feature = "fips")]
        crate::service_gate::admit_mode()?;
        if buf.len() as u64 > Self::MAX_PAYLOAD_LEN {
            return Err(CCMWorker::<P, Decrypting, 16, NONCE_LEN, TAG_LEN>::payload_too_long());
        }
        let result = in_wiped_frame::<WIPED_STACK_WORDS, _>(|| {
            let mut ccm = CCMWorker::<P, Decrypting, 16, NONCE_LEN, TAG_LEN>::from_perm(
                state,
                nonce,
                aad,
                buf.len(),
            )?;
            ccm.do_decrypt_inplace(buf)?;
            ccm.verify_tag(&finish_token(), tag)
        });
        if result.is_err() {
            buf.fill(0);
        }
        result.map(|()| buf.len())
    }
}

/// The mode type of the fixed-frame pair: the `M` of a mode-bound key such as
/// `AES128Key<CCM_Packet<12, 16, 64, 1024>>`, on the AEAD key path with [`CCMPacketEncryptor`] /
/// [`CCMPacketDecryptor`] as its workers, which take exactly `DATA_LEN` bytes of payload and up to
/// `AAD_LEN` of AAD. The one-shots a key provides are written over those workers, so they take
/// the frame length too; a message of any length goes through [`CCM`], whose constructors take
/// the lengths. The key state is the keyed permutation alone, as for [`CCM`].
#[allow(non_camel_case_types)]
pub struct CCM_Packet<
    const NONCE_LEN: usize,
    const TAG_LEN: usize,
    const AAD_LEN: usize,
    const DATA_LEN: usize,
>;

impl<
    P: Clone + ModeNames,
    const NONCE_LEN: usize,
    const TAG_LEN: usize,
    const AAD_LEN: usize,
    const DATA_LEN: usize,
> Mode<P> for CCM_Packet<NONCE_LEN, TAG_LEN, AAD_LEN, DATA_LEN>
{
    type KeyState = P;
    const KEY_TYPE: KeyType = KeyType::SymmetricCipherKey;
    const ALG_NAME: &'static str = P::CCM_ALG_NAME;

    fn key_state(perm: P, _strength: SecurityStrength) -> Self::KeyState {
        perm
    }
}

impl<
    P,
    const KEY_LEN: usize,
    const NONCE_LEN: usize,
    const TAG_LEN: usize,
    const AAD_LEN: usize,
    const DATA_LEN: usize,
> AEADEncryptMode<P, KEY_LEN, NONCE_LEN, TAG_LEN, TAG_LEN>
    for CCM_Packet<NONCE_LEN, TAG_LEN, AAD_LEN, DATA_LEN>
where
    P: ElectronicCodeBook<KEY_LEN, 16> + ModeNames + Clone,
{
    type Encryptor<'k>
        = CCMPacketEncryptor<'k, P, 16, NONCE_LEN, TAG_LEN, AAD_LEN, DATA_LEN>
    where
        P: 'k;

    fn encrypt_init<'k>(
        state: &'k Self::KeyState,
        rng: &mut dyn RNG,
    ) -> Result<([u8; NONCE_LEN], Self::Encryptor<'k>), SymmetricCipherError> {
        state.assert_operational();
        #[cfg(feature = "fips")]
        crate::service_gate::admit_mode()?;
        CCMPacketEncryptor::from_perm(state, rng)
    }

    fn encrypt_init_nonce<'k>(
        state: &'k Self::KeyState,
        nonce: &[u8; NONCE_LEN],
    ) -> Self::Encryptor<'k> {
        state.assert_operational();
        #[cfg(feature = "fips")]
        crate::service_gate::require(P::ALG_NAME);
        CCMPacketEncryptor::from_perm_nonce(state, nonce)
    }
}

impl<
    P,
    const KEY_LEN: usize,
    const NONCE_LEN: usize,
    const TAG_LEN: usize,
    const AAD_LEN: usize,
    const DATA_LEN: usize,
> AEADDecryptMode<P, KEY_LEN, NONCE_LEN, TAG_LEN, TAG_LEN>
    for CCM_Packet<NONCE_LEN, TAG_LEN, AAD_LEN, DATA_LEN>
where
    P: ElectronicCodeBook<KEY_LEN, 16> + ModeNames + Clone,
{
    type Decryptor<'k>
        = CCMPacketDecryptor<'k, P, 16, NONCE_LEN, TAG_LEN, AAD_LEN, DATA_LEN>
    where
        P: 'k;

    fn decrypt_init<'k>(state: &'k Self::KeyState, nonce: &[u8; NONCE_LEN]) -> Self::Decryptor<'k> {
        state.assert_operational();
        #[cfg(feature = "fips")]
        crate::service_gate::require(P::ALG_NAME);
        CCMPacketDecryptor::from_perm(state, nonce)
    }
}

// One wiped frame over `CCMWorker` for each message, with the frame's lengths checked as the
// fixed-frame workers check them, and before `buf` is touched. The workers' AAD buffer is not
// needed: the AAD is all here.

impl<
    P,
    const KEY_LEN: usize,
    const NONCE_LEN: usize,
    const TAG_LEN: usize,
    const AAD_LEN: usize,
    const DATA_LEN: usize,
> AEADInPlaceEncryptMode<P, KEY_LEN, NONCE_LEN, TAG_LEN>
    for CCM_Packet<NONCE_LEN, TAG_LEN, AAD_LEN, DATA_LEN>
where
    P: ElectronicCodeBook<KEY_LEN, 16> + ModeNames + Clone,
{
    fn encrypt_detached_inplace(
        state: &Self::KeyState,
        rng: &mut dyn RNG,
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<([u8; NONCE_LEN], usize, [u8; TAG_LEN]), SymmetricCipherError> {
        state.assert_operational();
        #[cfg(feature = "fips")]
        crate::service_gate::admit_mode()?;
        CCMPacketEncryptor::<P, 16, NONCE_LEN, TAG_LEN, AAD_LEN, DATA_LEN>::check_random_nonce();
        let nonce = random_iv::<NONCE_LEN>(rng)?;
        let (written, tag) = <Self as AEADInPlaceEncryptMode<P, KEY_LEN, NONCE_LEN, TAG_LEN>>::encrypt_detached_inplace_nonce(state, &nonce, aad, buf)?;
        Ok((nonce, written, tag))
    }

    fn encrypt_detached_inplace_nonce(
        state: &Self::KeyState,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<(usize, [u8; TAG_LEN]), SymmetricCipherError> {
        state.assert_operational();
        #[cfg(feature = "fips")]
        crate::service_gate::admit_mode()?;
        CCMAdapter::<P, Encrypting, 16, NONCE_LEN, TAG_LEN, AAD_LEN, DATA_LEN>::check_shape();
        if aad.len() > AAD_LEN {
            return Err(CCMAdapter::<P, Encrypting, 16, NONCE_LEN, TAG_LEN, AAD_LEN, DATA_LEN>::aad_too_long());
        }
        if buf.len() > DATA_LEN {
            return Err(CCMAdapter::<P, Encrypting, 16, NONCE_LEN, TAG_LEN, AAD_LEN, DATA_LEN>::plaintext_too_long());
        }
        in_wiped_frame::<WIPED_STACK_WORDS, _>(|| {
            let mut ccm = CCMWorker::<P, Encrypting, 16, NONCE_LEN, TAG_LEN>::from_perm(
                state, nonce, aad, DATA_LEN,
            )?;
            ccm.do_encrypt_inplace(buf)?;
            // Refuses a `buf` shorter than `DATA_LEN`, which `B0` has committed to.
            let tag = ccm.finish_tag(&finish_token())?;
            Ok((buf.len(), tag))
        })
    }
}

impl<
    P,
    const KEY_LEN: usize,
    const NONCE_LEN: usize,
    const TAG_LEN: usize,
    const AAD_LEN: usize,
    const DATA_LEN: usize,
> AEADInPlaceDecryptMode<P, KEY_LEN, NONCE_LEN, TAG_LEN>
    for CCM_Packet<NONCE_LEN, TAG_LEN, AAD_LEN, DATA_LEN>
where
    P: ElectronicCodeBook<KEY_LEN, 16> + ModeNames + Clone,
{
    fn decrypt_detached_inplace(
        state: &Self::KeyState,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<usize, SymmetricCipherError> {
        state.assert_operational();
        #[cfg(feature = "fips")]
        crate::service_gate::admit_mode()?;
        CCMAdapter::<P, Decrypting, 16, NONCE_LEN, TAG_LEN, AAD_LEN, DATA_LEN>::check_shape();
        let result = if aad.len() > AAD_LEN {
            Err(CCMAdapter::<P, Decrypting, 16, NONCE_LEN, TAG_LEN, AAD_LEN, DATA_LEN>::aad_too_long())
        } else if buf.len() > DATA_LEN + TAG_LEN {
            Err(CCMAdapter::<P, Decrypting, 16, NONCE_LEN, TAG_LEN, AAD_LEN, DATA_LEN>::ciphertext_too_long())
        } else if buf.len() != DATA_LEN {
            // Sec 6.2 step 1, for a `C` whose length the type fixes.
            Err(SymmetricCipherError::DecryptionFailed)
        } else {
            in_wiped_frame::<WIPED_STACK_WORDS, _>(|| {
                let mut ccm = CCMWorker::<P, Decrypting, 16, NONCE_LEN, TAG_LEN>::from_perm(
                    state, nonce, aad, DATA_LEN,
                )?;
                ccm.do_decrypt_inplace(buf)?;
                ccm.verify_tag(&finish_token(), tag)
            })
        };
        if result.is_err() {
            buf.fill(0);
        }
        result.map(|()| buf.len())
    }
}

#[cfg(test)]
mod tests {
    //! Tests for the private formatting helpers, which are what a reviewer with SP 800-38C open
    //! most needs to check and which no public API exposes directly.
    //!
    //! The expected values are the `B` and `Ctr_i` strings printed in the spec's own Appendix C
    //! examples, transcribed from the errata-updated PDF. Appendix C gives the formatted block
    //! string for each example, so these pin the flags octet, the placement of `N` and `Q`, and
    //! the AAD length encoding against the document rather than against this implementation.

    use super::*;
    use bouncycastle_core::hazmat::KeyExpansion;
    use bouncycastle_core::key_material::{KeyMaterial, KeyType};

    /// A stand-in permutation: the identity. `B0` and `Ctr_i` are formatted *before* any cipher
    /// call, so the identity is enough to read them back out of the state, and it keeps these
    /// tests about the formatting function rather than about AES.
    struct Identity;

    impl Algorithm for Identity {
        const ALG_NAME: &'static str = "identity";
        const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_128bit;
    }

    impl ModeNames for Identity {
        const CBC_ALG_NAME: &'static str = "identity_CBC";
        const CCM_ALG_NAME: &'static str = "identity_CCM";
        const CFB_ALG_NAME: &'static str = "identity_CFB";
        const CFB8_ALG_NAME: &'static str = "identity_CFB8";
        const CMAC_ALG_NAME: &'static str = "identity_CMAC";
        const CTR_ALG_NAME: &'static str = "identity_CTR";
        const ECB_ALG_NAME: &'static str = "identity_ECB";
        const GCM_ALG_NAME: &'static str = "identity_GCM";
        const GMAC_ALG_NAME: &'static str = "identity_GMAC";
        const OFB_ALG_NAME: &'static str = "identity_OFB";
    }

    impl KeyExpansion<16> for Identity {
        fn new(_key: &KeyMaterial<16>) -> Result<Self, SymmetricCipherError> {
            Ok(Identity)
        }
    }

    impl BlockPermutation<16> for Identity {
        fn encrypt_block(&self, _block: &mut [u8; 16]) {}
        fn decrypt_block(&self, _block: &mut [u8; 16]) {}
        fn encrypt_2blocks(&self, _blocks: &mut [[u8; 16]; 2]) {}
        fn decrypt_2blocks(&self, _blocks: &mut [[u8; 16]; 2]) {}
        fn encrypt_4blocks(&self, _blocks: &mut [[u8; 16]; 4]) {}
        fn decrypt_4blocks(&self, _blocks: &mut [[u8; 16]; 4]) {}
    }

    fn key() -> KeyMaterial<16> {
        KeyMaterial::<16>::from_bytes_as_type(
            &[
                0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d,
                0x4e, 0x4f,
            ],
            KeyType::SymmetricCipherKey,
        )
        .expect("Appendix C's 128-bit key")
    }

    /// Appendix C.1: `Tlen=32, Nlen=56, Alen=64, Plen=32`, so `t = 4`, `n = 7`, `q = 8`.
    ///
    /// The spec prints `B` as
    /// `4f101112 13141516 00000000 00000004 | 00080001 02030405 06070000 00000000 | ...`,
    /// so `B0` is `4f` then the 7-byte nonce then `[4]_64`, and `B1` is `[8]_16` then the 8-byte
    /// AAD then six zero bytes of pad.
    ///
    /// C.1's AAD is 8 bytes, so its Adata bit is set.
    #[test]
    fn c1_b0_matches_the_spec() {
        let nonce = [0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16];
        assert_eq!(
            CCMWorker::<Identity, Encrypting, 16, 7, 4>::format_b0(&nonce, true, 4),
            [0x4f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0, 0, 0, 0, 0, 0, 0, 4],
            "C.1 B0: flags 0x4f = Adata 1 | [(4-2)/2]_3 = 001 | [8-1]_3 = 111, then Q = [4]_64"
        );
    }

    /// A.2.2: the Adata bit is "'0' if a=0 and '1' if a>0", and it is bit 6 -- so clearing it must
    /// take C.1's `0x4f` to `0x0f` and change nothing else in the block.
    #[test]
    fn adata_flag_is_bit_6_of_the_flags_octet() {
        let nonce = [0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16];
        let with = CCMWorker::<Identity, Encrypting, 16, 7, 4>::format_b0(&nonce, true, 4);
        let without = CCMWorker::<Identity, Encrypting, 16, 7, 4>::format_b0(&nonce, false, 4);
        assert_eq!(without[0], 0x0f, "a = 0 clears bit 6, leaving the t and q fields alone");
        assert_eq!(with[0] ^ without[0], 1 << 6, "Adata is bit 6 and nothing else");
        assert_eq!(with[1..], without[1..], "the flag must not disturb N or Q");
    }

    /// The constructor really does absorb the `B0` that [`CCMWorker::format_b0`] built. With the identity
    /// permutation the CBC-MAC chaining value after one block is that block itself, so a
    /// no-AAD, no-payload construction leaves `B0` sitting in `y`.
    ///
    /// Without this, `format_b0` could be correct and unused.
    #[test]
    fn the_constructor_absorbs_b0() {
        let nonce = [0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16];
        let identity = Identity::new(&key()).unwrap();
        let ccm = CCMWorker::<Identity, Encrypting, 16, 7, 4>::from_perm_with_lengths(
            &identity, &nonce, 0, 4,
        )
        .unwrap();
        assert_eq!(
            *ccm.y,
            CCMWorker::<Identity, Encrypting, 16, 7, 4>::format_b0(&nonce, false, 4)
        );
        assert_eq!(ccm.mac_pos, 0, "a whole block was absorbed, so nothing is part-filled");
    }

    /// Appendix C.4: `Tlen=112, Nlen=104, Plen=256`, so `t = 14`, `n = 13`, `q = 2`; the spec
    /// prints `B0` as `71101112 13141516 1718191a 1b1c0020`.
    ///
    /// This is the other end of the `q` range from C.1, so between them the two tests pin the
    /// `[q-1]_3` encoding and the fact that `Q` is `q` octets wide, not a fixed width.
    #[test]
    fn c4_b0_matches_the_spec() {
        let nonce = [0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c];
        assert_eq!(
            CCMWorker::<Identity, Encrypting, 16, 13, 14>::format_b0(&nonce, true, 32),
            [
                0x71, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c,
                0x00, 0x20
            ],
            "C.4 B0: flags 0x71 = Adata 1 | [(14-2)/2]_3 = 110 | [2-1]_3 = 001, then Q = [32]_16"
        );
    }

    /// Appendix C.1 prints `Ctr0` as `07101112 13141516 00000000 00000000` and `Ctr1` as the same
    /// with a trailing `01`; C.4's are `01101112 ... 1b1c0000` and `... 1b1c0001`.
    ///
    /// Table 4 makes the counter flags `[q-1]_3` alone, with every other bit zero -- which is what
    /// keeps them distinct from `B0`, whose `t` field cannot be zero.
    #[test]
    fn counter_blocks_match_the_spec() {
        let nonce_c1 = [0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16];
        let mut ks = CCMKeyStream::<Identity, 16, 7>::from_perm(&Identity, &nonce_c1);
        // `Ctr0` is the template with a zero counter field.
        let ctr0 = CCMKeyStream::<Identity, 16, 7>::counter_block(&ks.ctr_template, 0);
        assert_eq!(
            ctr0,
            [0x07, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0, 0, 0, 0, 0, 0, 0, 0],
            "C.1 Ctr0"
        );
        // The first payload keystream block is `S1`, so the first block the keystream XORs in must
        // be `Ctr1`: under the identity permutation, XORed into zeros, that is `Ctr1` itself.
        let mut s1 = [[0u8; 16]];
        ks.apply_blocks(&mut s1);
        let mut ctr1 = ctr0;
        ctr1[15] = 1;
        assert_eq!(s1[0], ctr1, "C.1 Ctr1 (the identity permutation leaves S1 = Ctr1)");

        let nonce_c4 =
            [0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c];
        let ks4 = CCMKeyStream::<Identity, 16, 13>::from_perm(&Identity, &nonce_c4);
        assert_eq!(
            CCMKeyStream::<Identity, 16, 13>::counter_block(&ks4.ctr_template, 0),
            [
                0x01, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c,
                0x00, 0x00
            ],
            "C.4 Ctr0"
        );
    }

    /// A fresh keystream has every counter value but `Ctr0` left: step 7's `S1 || S2 || ...` runs
    /// from `j = 1` to the largest `q`-octet counter, `2^8q - 1`, and `S0` is the tag mask. Pinned
    /// absolutely because the limit can never bind through the public API -- A.1 caps the payload
    /// at `2^8q - 1` bytes, far fewer than that many blocks -- so nothing else would notice an
    /// off-by-one here.
    #[test]
    fn a_fresh_keystream_has_every_counter_but_ctr0_left() {
        // n = 13, so q = 2: counters 1 ..= 65535.
        let ks = CCMKeyStream::<Identity, 16, 13>::from_perm(&Identity, &[0u8; 13]);
        assert_eq!(ks.remaining_blocks(), 65535);
        // n = 7, so q = 8: counters 1 ..= 2^64 - 1, which is `u64::MAX` of them.
        let ks = CCMKeyStream::<Identity, 16, 7>::from_perm(&Identity, &[0u8; 7]);
        assert_eq!(ks.remaining_blocks(), u64::MAX);
    }

    /// CCM's keystream against the shared [`KeyStream`] conformance suite. A unit test rather than
    /// an integration test because `CCMKeyStream` is crate-private. Over the keyed toy rather than
    /// the identity, which ignores the key and so could not pass the key-policy checks.
    #[test]
    fn ccm_keystream_conforms_to_the_key_stream_framework() {
        mod toy {
            include!("../../../tests/common/toy_block_cipher.rs");
        }
        use bouncycastle_core_test_framework::key_stream::TestFrameworkKeyStream;
        use toy::ToyBlockCipher;
        let perm = ToyBlockCipher::new(&key()).unwrap();
        let framework = TestFrameworkKeyStream::new();
        framework.test::<7, 16, _>(|nonce| {
            CCMKeyStream::<ToyBlockCipher, 16, 7>::from_perm(&perm, nonce)
        });
        framework.test::<13, 16, _>(|nonce| {
            CCMKeyStream::<ToyBlockCipher, 16, 13>::from_perm(&perm, nonce)
        });
    }

    /// A.2.2's three AAD length encodings, at and around both boundaries.
    ///
    /// Two of these values come from the spec itself: C.1's `a = 8` is printed as `0008`, and
    /// C.4's `a = 65536` (`Alen = 524288` bits) is printed as
    /// `11111111 11111110 00000000 00000001 00000000 00000000`, i.e. `ff fe 00 01 00 00`.
    ///
    /// The rest pin the boundaries, which is the part no end-to-end test can reach: the first is
    /// `2^16 - 2^8` = 65280 rather than the obvious-but-wrong `2^16`, and the second is `2^32`,
    /// which through the public API would need a 4 GiB AAD.
    #[test]
    fn aad_length_encoding_matches_a_2_2() {
        type Mode<'k> = CCMWorker<'k, Identity, Encrypting, 16, 7, 4>;

        // Case 1: 0 < a < 2^16 - 2^8, two octets, `[a]_16`.
        assert_eq!(
            Mode::encode_aad_len(8),
            ([0x00, 0x08, 0, 0, 0, 0, 0, 0, 0, 0], 2),
            "C.1's a = 8"
        );
        assert_eq!(Mode::encode_aad_len(1).1, 2);
        // 65279 = 2^16 - 2^8 - 1 is the largest value still in the first case.
        assert_eq!(
            Mode::encode_aad_len(65279),
            ([0xfe, 0xff, 0, 0, 0, 0, 0, 0, 0, 0], 2),
            "65279 is still [a]_16"
        );

        // Case 2: 2^16 - 2^8 <= a < 2^32, six octets, `0xff || 0xfe || [a]_32`. 65280 is the first.
        assert_eq!(
            Mode::encode_aad_len(65280),
            ([0xff, 0xfe, 0x00, 0x00, 0xff, 0x00, 0, 0, 0, 0], 6),
            "65280 crosses into the six-octet case; a two-octet 0xff00 would be ambiguous"
        );
        assert_eq!(
            Mode::encode_aad_len(65536),
            ([0xff, 0xfe, 0x00, 0x01, 0x00, 0x00, 0, 0, 0, 0], 6),
            "C.4's a = 65536"
        );
        // 2^32 - 1 is the largest value still in the second case.
        assert_eq!(
            Mode::encode_aad_len(u32::MAX as u64),
            ([0xff, 0xfe, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0], 6),
            "2^32 - 1 is still the six-octet case"
        );

        // Case 3: 2^32 <= a < 2^64, ten octets, `0xff || 0xff || [a]_64`.
        assert_eq!(
            Mode::encode_aad_len(1u64 << 32),
            ([0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00], 10),
            "2^32 is the first ten-octet case"
        );
        assert_eq!(
            Mode::encode_aad_len(u64::MAX),
            ([0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], 10)
        );

        // A.2.2's whole point: the three cases are distinguishable by their leading octets, so no
        // two distinct lengths can encode to the same prefix. The first octet is 0xff only in the
        // second and third cases, and the second octet separates those.
        for a in [1u64, 8, 65279] {
            assert_ne!(Mode::encode_aad_len(a).0[0], 0xff, "case 1 must not lead with 0xff");
        }
    }

    /// The constructor really uses `CCMWorker::encode_aad_len`, and puts it *before* the AAD.
    ///
    /// With the identity permutation the CBC-MAC is `y = B0 ^ B1 ^ ... ^ Br`, so with a one-block
    /// all-zero AAD the only nonzero contributions are `B0` and the length encoding. That makes the
    /// encoding readable back out, which is what pins the ordering rather than just the value.
    #[test]
    fn the_constructor_prefixes_the_aad_with_its_length() {
        type Mode<'k> = CCMWorker<'k, Identity, Encrypting, 16, 7, 4>;
        let nonce = [0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16];
        // 14 zero bytes of AAD: the 2-byte length plus 14 bytes is exactly one 16-byte block, so
        // there is no padding to reason about.
        let identity = Identity::new(&key()).unwrap();
        let mut ccm = Mode::from_perm_with_lengths(&identity, &nonce, 14, 0).unwrap();
        ccm.absorb_aad(&[0u8; 14]);

        let b0 = Mode::format_b0(&nonce, true, 0);
        let mut b1 = [0u8; 16];
        b1[..2].copy_from_slice(&14u16.to_be_bytes());
        let expected: [u8; 16] = core::array::from_fn(|i| b0[i] ^ b1[i]);
        assert_eq!(*ccm.y, expected, "y must be B0 ^ B1, with B1 starting with [14]_16");
    }
}
