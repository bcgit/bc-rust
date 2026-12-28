//! Stream ciphers built from a [`KeyStream`].
//!
//! [`StreamCipher`] turns any [`KeyStream`] into a [`StreamCipherEncryptor`] /
//! [`StreamCipherDecryptor`] pair, and with it the [`SymmetricCipherEncryptor`] /
//! [`SymmetricCipherDecryptor`] supertraits, as a block cipher mode turns an
//! [`ElectronicCodeBook`](bouncycastle_core::hazmat::ElectronicCodeBook) into a block cipher. A keystream
//! implementor writes the keystream; the nonce, the partly-used block held between calls and the
//! refusal to run past the end of the keystream are written once, here.
//!
//! A mode whose keystream depends on the data, such as CFB, implements the traits itself.

use super::sealed;
use crate::{Decrypting, Direction, Encrypting};
use bouncycastle_core::errors::SymmetricCipherError;
use bouncycastle_core::hazmat::KeyStream;
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{
    Algorithm, FinishToken, SeekableStreamCipher, StreamCipherDecryptor, StreamCipherEncryptor,
    SymmetricCipherDecryptor, SymmetricCipherEncryptor,
};
use bouncycastle_utils::secret::Secret;
use core::marker::PhantomData;

/// A stream cipher over any [`KeyStream`], with the direction encoded in the type.
///
/// `Dir` is [`Encrypting`] or [`Decrypting`].
///
/// `INIT_DATA_LEN` and `BLOCK_LEN` must both be non-zero, checked at compile time: a keystream
/// with no init data would repeat for every message under a key.
///
/// # State
///
/// The keystream, the current keystream block and how much of it has been used. A call can end
/// part-way through a keystream block, and the remainder is kept for the next call so the caller's
/// chunking is invisible in the output. Those bytes are live keystream for the next bytes of the
/// message, so the block is a [`Secret`] and is zeroized on drop.
///
/// # The keystream is finite, and running out is an error
///
/// A call that would need more keystream than [`KeyStream::remaining_blocks`] can still supply
/// returns [`SymmetricCipherError::DataLimitExceeded`] and consumes nothing: the check is made up front,
/// against the whole call, so a message is never half-processed before the cipher notices. Past
/// that point the keystream would repeat, which is the two-time-pad failure within one message.
pub struct StreamCipher<KS, Dir, const INIT_DATA_LEN: usize, const BLOCK_LEN: usize>
where
    KS: KeyStream<INIT_DATA_LEN, BLOCK_LEN>,
{
    keystream: KS,
    /// The keystream block currently being consumed. Meaningful only while `used < BLOCK_LEN`.
    pending: Secret<[u8; BLOCK_LEN]>,
    /// Bytes of `pending` already consumed, `0..=BLOCK_LEN`. `BLOCK_LEN` means none is pending
    /// and the next byte needs a fresh keystream block.
    used: usize,
    _marker: PhantomData<Dir>,
}

/// Whether a keystream's permutation decrypts only (`BlockPermutation::DECRYPT_ONLY`), so that
/// [`StreamCipher`] can refuse, at compile time, to be made in the encrypting direction over it,
/// whatever constructor makes it. `KeyStream` itself is `dyn`-compatible and so carries no
/// constant; this sealed trait is implemented for the crate's keystream types. A keystream from
/// outside the crate reaches [`StreamCipher`] only through [`hazmat::stream_cipher_over`], whose
/// marker trait is the implementor's promise that no such permutation is under it.
///
/// It cannot be implemented outside this crate, so a foreign keystream cannot declare a policy
/// of its own:
///
/// ```compile_fail,E0603
/// use bouncycastle_core::hazmat::KeyStream;
/// use bouncycastle_core::security_strength::SecurityStrength;
/// use bouncycastle_core::traits::AlgorithmInfo;
/// # struct Mine;
/// # impl AlgorithmInfo for Mine {
/// #     fn alg_name(&self) -> &'static str { "mine" }
/// #     fn max_security_strength(&self) -> SecurityStrength { SecurityStrength::None }
/// # }
/// # impl KeyStream<12, 64> for Mine {
/// #     fn remaining_blocks(&self) -> u64 { u64::MAX }
/// #     fn apply_blocks(&mut self, _blocks: &mut [[u8; 64]]) {}
/// # }
/// use bouncycastle_symmetric::stream::KeyStreamPolicy;
///
/// // `Mine` is a `KeyStream<12, 64>` defined here.
/// # // What the impl below needs first. E0603: the supertrait is not nameable from outside.
/// # impl bouncycastle_symmetric::framework::sealed::Sealed for Mine {}
/// impl KeyStreamPolicy for Mine {
///     const DECRYPT_ONLY: bool = false;
/// }
/// ```
///
/// The same keystream reaches [`StreamCipher`] through [`hazmat::stream_cipher_over`]:
///
/// ```
/// use bouncycastle_core::hazmat::KeyStream;
/// use bouncycastle_core::security_strength::SecurityStrength;
/// use bouncycastle_core::traits::AlgorithmInfo;
/// # struct Mine;
/// # impl AlgorithmInfo for Mine {
/// #     fn alg_name(&self) -> &'static str { "mine" }
/// #     fn max_security_strength(&self) -> SecurityStrength { SecurityStrength::None }
/// # }
/// # impl KeyStream<12, 64> for Mine {
/// #     fn remaining_blocks(&self) -> u64 { u64::MAX }
/// #     fn apply_blocks(&mut self, _blocks: &mut [[u8; 64]]) {}
/// # }
/// use bouncycastle_symmetric::Encrypting;
/// use bouncycastle_symmetric::stream::hazmat::{PermutationFreeKeyStream, stream_cipher_over};
///
/// // `Mine` is a `KeyStream<12, 64>` defined here.
/// impl PermutationFreeKeyStream for Mine {}
/// let _cipher = stream_cipher_over::<_, Encrypting, 12, 64>(Mine);
/// ```
pub trait KeyStreamPolicy: sealed::Sealed {
    /// The permutation's `DECRYPT_ONLY`.
    const DECRYPT_ONLY: bool;
}

impl<KS, Dir, const INIT_DATA_LEN: usize, const BLOCK_LEN: usize>
    StreamCipher<KS, Dir, INIT_DATA_LEN, BLOCK_LEN>
where
    KS: KeyStream<INIT_DATA_LEN, BLOCK_LEN>,
{
    /// Wraps a keystream that has already been constructed and positioned, such as one that
    /// starts part-way into its counter space (GCM's GCTR starts at `inc32(J0)`).
    ///
    /// Private to the framework: it bypasses init-data generation (the keystream's nonce is
    /// whatever it was constructed with, and a repeat under the key is the two-time pad), and a
    /// decryptor's keystream wrapped in the encrypting direction would be an encryptor over a
    /// permutation that decrypts only. A key's `create_encryptor` is the public path.
    pub(in crate::framework) fn from_keystream(keystream: KS) -> Self
    where
        KS: KeyStreamPolicy,
        Dir: Direction,
    {
        const {
            assert!(
                !(Dir::IS_ENCRYPTING && KS::DECRYPT_ONLY),
                "this keystream's permutation decrypts only (BlockPermutation::DECRYPT_ONLY): no encrypting stream cipher may be made over it"
            )
        };
        Self::check_shape();
        Self { keystream, pending: Secret::new(), used: BLOCK_LEN, _marker: PhantomData }
    }

    /// The wrapped keystream, for a construction that shares its key schedule with something
    /// else (CCM's CBC-MAC). Shared access only: producing keystream takes `&mut`, so this cannot
    /// be used to step the keystream behind this value's back.
    pub fn keystream(&self) -> &KS {
        &self.keystream
    }

    /// The compile-time shape check, run from every constructor.
    ///
    /// A keystream with no init data would produce the same keystream for every message under a
    /// key; the traits' init-data contract exists to prevent exactly that. A zero-length block
    /// could not carry any keystream at all.
    #[inline]
    fn check_shape() {
        const {
            assert!(
                INIT_DATA_LEN > 0,
                "a stream cipher needs init data, or it repeats its keystream for every message"
            );
            assert!(BLOCK_LEN > 0, "a keystream block must be at least one byte");
        };
    }

    /// Whether `len` more bytes fit in the keystream this init data has left: the check every
    /// call makes before it consumes anything, on its own for a construction that must know
    /// before it copies the caller's input into an output buffer (GCM).
    ///
    /// # Errors
    /// [`SymmetricCipherError::DataLimitExceeded`] if the call would need more keystream than
    /// remains for this init data, and continuing would repeat keystream.
    pub(in crate::framework) fn accepts(&self, len: usize) -> Result<(), SymmetricCipherError> {
        let pending_len = BLOCK_LEN - self.used;
        // Saturating: a keystream with no practical limit reports `u64::MAX` blocks.
        let capacity = (pending_len as u64)
            .saturating_add(self.keystream.remaining_blocks().saturating_mul(BLOCK_LEN as u64));
        if len as u64 > capacity {
            return Err(SymmetricCipherError::DataLimitExceeded);
        }
        Ok(())
    }

    /// The whole data path, shared by both directions: a keystream cipher's encryption and
    /// decryption are the same XOR, so there is one implementation and the direction is only a
    /// type.
    ///
    /// Splits into the bytes that finish an already-open keystream block, the whole blocks that
    /// follow -- handed to [`KeyStream::apply_blocks`] in one call, so the keystream batches them
    /// however suits it -- and the short tail, whose keystream block is generated into `pending`
    /// and kept for the next call.
    ///
    /// # Errors
    /// [`SymmetricCipherError::DataLimitExceeded`] if the keystream cannot cover the call; nothing
    /// is consumed in that case.
    fn apply(&mut self, data: &mut [u8]) -> Result<usize, SymmetricCipherError> {
        // The head below uses keystream from an earlier call and makes no `apply_blocks` call, so
        // a keystream that has stopped since (a FIPS module in its error state) is asked here.
        self.keystream.assert_operational();
        self.accepts(data.len())?;
        let pending_len = BLOCK_LEN - self.used;
        let head_len = core::cmp::min(pending_len, data.len());
        let (head, rest) = data.split_at_mut(head_len);
        for (b, k) in head.iter_mut().zip(self.pending[self.used..].iter()) {
            *b ^= *k;
        }
        self.used += head_len;

        let (blocks, tail) = rest.as_chunks_mut::<BLOCK_LEN>();
        self.keystream.apply_blocks(blocks);

        if !tail.is_empty() {
            // `rest` is non-empty, so `head` used up every pending byte and `used == BLOCK_LEN`.
            // The keystream block is generated in place inside the `Secret` -- XORed into zeros --
            // so no copy of it is left on the stack unzeroized.
            *self.pending = [0u8; BLOCK_LEN];
            self.keystream.apply_blocks(core::slice::from_mut(&mut *self.pending));
            for (b, k) in tail.iter_mut().zip(self.pending.iter()) {
                *b ^= *k;
            }
            self.used = tail.len();
        }
        Ok(data.len())
    }
}

impl<KS, Dir, const INIT_DATA_LEN: usize, const BLOCK_LEN: usize> Algorithm
    for StreamCipher<KS, Dir, INIT_DATA_LEN, BLOCK_LEN>
where
    KS: KeyStream<INIT_DATA_LEN, BLOCK_LEN> + Algorithm,
{
    /// The keystream's name.
    const ALG_NAME: &'static str = KS::ALG_NAME;
    /// Wrapping a keystream does not change its strength.
    const MAX_SECURITY_STRENGTH: SecurityStrength = KS::MAX_SECURITY_STRENGTH;
}

impl<KS, const INIT_DATA_LEN: usize, const BLOCK_LEN: usize>
    SymmetricCipherEncryptor<INIT_DATA_LEN, 0>
    for StreamCipher<KS, Encrypting, INIT_DATA_LEN, BLOCK_LEN>
where
    KS: KeyStream<INIT_DATA_LEN, BLOCK_LEN> + Algorithm,
{
    /// Every input byte produces exactly one output byte.
    fn do_encrypt_out_len(&self, input_len: usize) -> usize {
        input_len
    }

    /// Copies `plaintext` into `ciphertext` and works in place there, so the caller's input is left
    /// untouched. The whole of `ciphertext` is zeroized first.
    ///
    /// # Errors
    /// [`SymmetricCipherError::OutputBufferTooSmall`] if `ciphertext` is shorter than `plaintext`,
    /// checked before anything is consumed.
    fn do_encrypt_out(
        &mut self,
        plaintext: &[u8],
        ciphertext: &mut [u8],
    ) -> Result<usize, SymmetricCipherError> {
        self.keystream.assert_operational();
        ciphertext.fill(0);
        if ciphertext.len() < plaintext.len() {
            return Err(SymmetricCipherError::OutputBufferTooSmall(plaintext.len()));
        }
        let out = &mut ciphertext[..plaintext.len()];
        out.copy_from_slice(plaintext);
        self.apply(out)?;
        Ok(plaintext.len())
    }

    /// Nothing is held back, so there is nothing to finish.
    fn finish_encrypt(
        &mut self,
        _token: &FinishToken,
    ) -> Result<([u8; 0], usize), SymmetricCipherError> {
        // FIPS 140-3: asked before the return, which has no data to stop at.
        self.keystream.assert_operational();
        Ok(([], 0))
    }

    /// A stream cipher never changes the length of its data.
    fn encrypt_out_len(plaintext_len: usize) -> usize {
        plaintext_len
    }
}

impl<KS, const INIT_DATA_LEN: usize, const BLOCK_LEN: usize> StreamCipherEncryptor<INIT_DATA_LEN>
    for StreamCipher<KS, Encrypting, INIT_DATA_LEN, BLOCK_LEN>
where
    KS: KeyStream<INIT_DATA_LEN, BLOCK_LEN> + Algorithm,
{
    /// XORs the next `data.len()` keystream bytes into `data`.
    ///
    /// # Errors
    /// [`SymmetricCipherError::DataLimitExceeded`] if the keystream cannot cover the call. Nothing
    /// is consumed in that case; see [`StreamCipher`].
    fn do_encrypt_inplace(&mut self, data: &mut [u8]) -> Result<usize, SymmetricCipherError> {
        self.apply(data)
    }
}

impl<KS, const INIT_DATA_LEN: usize, const BLOCK_LEN: usize>
    SymmetricCipherDecryptor<INIT_DATA_LEN, 0>
    for StreamCipher<KS, Decrypting, INIT_DATA_LEN, BLOCK_LEN>
where
    KS: KeyStream<INIT_DATA_LEN, BLOCK_LEN> + Algorithm,
{
    /// Nothing is held back, so every input byte can be released immediately.
    fn do_decrypt_out_len(&self, input_len: usize) -> usize {
        input_len
    }

    /// Copies `ciphertext` into `plaintext` and works in place there, so the caller's input is left
    /// untouched. The whole of `plaintext` is zeroized first.
    ///
    /// # Errors
    /// [`SymmetricCipherError::OutputBufferTooSmall`] if `plaintext` is shorter than `ciphertext`,
    /// checked before anything is consumed.
    fn do_decrypt_out(
        &mut self,
        ciphertext: &[u8],
        plaintext: &mut [u8],
    ) -> Result<usize, SymmetricCipherError> {
        self.keystream.assert_operational();
        plaintext.fill(0);
        if plaintext.len() < ciphertext.len() {
            return Err(SymmetricCipherError::OutputBufferTooSmall(ciphertext.len()));
        }
        let out = &mut plaintext[..ciphertext.len()];
        out.copy_from_slice(ciphertext);
        self.apply(out)?;
        Ok(ciphertext.len())
    }

    /// Nothing is held back, so there is nothing to finish.
    fn finish_decrypt_into(
        &mut self,
        _token: &FinishToken,
        _out: &mut [u8; 0],
    ) -> Result<usize, SymmetricCipherError> {
        // FIPS 140-3: asked before the return, which has no data to stop at.
        self.keystream.assert_operational();
        Ok(0)
    }

    /// Exact rather than an upper bound: a stream cipher never changes the length of its data.
    fn decrypt_out_len(ciphertext_len: usize) -> usize {
        ciphertext_len
    }
}

impl<KS, const INIT_DATA_LEN: usize, const BLOCK_LEN: usize> StreamCipherDecryptor<INIT_DATA_LEN>
    for StreamCipher<KS, Decrypting, INIT_DATA_LEN, BLOCK_LEN>
where
    KS: KeyStream<INIT_DATA_LEN, BLOCK_LEN> + Algorithm,
{
    /// The same XOR as encryption.
    ///
    /// # Errors
    /// As [`StreamCipherEncryptor::do_encrypt_inplace`].
    fn do_decrypt_inplace(&mut self, data: &mut [u8]) -> Result<usize, SymmetricCipherError> {
        self.apply(data)
    }
}

// A keystream whose blocks can be generated in any order, so that a `StreamCipher` over it can
// seek: CTR's and ChaCha20's, whose block `j` is a function of the key, the nonce and `j` alone.
// Not OFB's, whose block `j` needs block `j - 1`. Unnameable outside the crate, so that only the
// `StreamCipher` that checks the position against the keystream's end calls `set_next_block`.
pub(crate) mod seekable {
    pub trait SeekableKeyStream {
        // The index of the next block, counted from block 0 of this init data's keystream, so
        // that `next_block() + remaining_blocks()` is the keystream's length in blocks.
        fn next_block(&self) -> u64;
        // The block the keystream was constructed at. A seek goes no lower, so a keystream
        // started past blocks its creator uses for something else (ChaCha20-Poly1305's one-time
        // key is block 0) cannot be moved back onto them.
        fn first_block(&self) -> u64;
        // Makes `block` the next block. The caller keeps `block <= next_block() +
        // remaining_blocks()`.
        fn set_next_block(&mut self, block: u64);
    }
}

// A seek moves the keystream to the block holding the position and, part-way into a block,
// generates that block and marks its leading bytes used, so that the bytes after a seek are the
// ones a straight run gives at that offset.
impl<KS, Dir, const INIT_DATA_LEN: usize, const BLOCK_LEN: usize> SeekableStreamCipher
    for StreamCipher<KS, Dir, INIT_DATA_LEN, BLOCK_LEN>
where
    KS: KeyStream<INIT_DATA_LEN, BLOCK_LEN> + seekable::SeekableKeyStream,
{
    fn position(&self) -> u64 {
        // While `used < BLOCK_LEN`, `pending` is the block before `next_block`, of which
        // `BLOCK_LEN - used` bytes are not yet consumed.
        self.keystream.next_block() * BLOCK_LEN as u64 - (BLOCK_LEN - self.used) as u64
    }

    fn seek_to(&mut self, position: u64) -> Result<(), SymmetricCipherError> {
        // FIPS 140-3: before the range check.
        self.keystream.assert_operational();
        let block_len = BLOCK_LEN as u64;
        let end_blocks = self.keystream.next_block() + self.keystream.remaining_blocks();
        let start = self.keystream.first_block().saturating_mul(block_len);
        if position < start || position > end_blocks.saturating_mul(block_len) {
            return Err(SymmetricCipherError::DataLimitExceeded);
        }
        // The keystream held for the old position is wiped, whatever happens next.
        *self.pending = [0u8; BLOCK_LEN];
        self.keystream.set_next_block(position / block_len);
        let offset = (position % block_len) as usize;
        if offset == 0 {
            self.used = BLOCK_LEN;
        } else {
            // Part-way into a block, which is before the end (checked above): generate it in
            // place inside the `Secret`, as `apply` does for a tail, and skip its leading bytes.
            self.keystream.apply_blocks(core::slice::from_mut(&mut *self.pending));
            self.used = offset;
        }
        Ok(())
    }
}

// What GCM's fused loops on the CPU's AES instructions need, which generate and consume keystream
// blocks in a kernel of their own: where the next whole block is, and a way past the blocks the
// kernel used, under the same end check a seek makes.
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
impl<KS, Dir, const INIT_DATA_LEN: usize, const BLOCK_LEN: usize>
    StreamCipher<KS, Dir, INIT_DATA_LEN, BLOCK_LEN>
where
    KS: KeyStream<INIT_DATA_LEN, BLOCK_LEN> + seekable::SeekableKeyStream,
{
    /// The index of the next keystream block, or `None` while part of a block is pending.
    pub(in crate::framework) fn next_whole_block(&self) -> Option<u64> {
        (self.used == BLOCK_LEN).then(|| self.keystream.next_block())
    }

    /// Moves past `blocks` whole keystream blocks that the caller generated and consumed itself,
    /// from a block boundary ([`next_whole_block`](Self::next_whole_block) was `Some`).
    ///
    /// # Errors
    /// [`SymmetricCipherError::DataLimitExceeded`] if fewer than `blocks` remain; nothing moves.
    pub(in crate::framework) fn skip_blocks(
        &mut self,
        blocks: u64,
    ) -> Result<(), SymmetricCipherError> {
        if self.used != BLOCK_LEN || blocks > self.keystream.remaining_blocks() {
            return Err(SymmetricCipherError::DataLimitExceeded);
        }
        let next = self.keystream.next_block();
        self.keystream.set_next_block(next + blocks);
        Ok(())
    }
}

/// Raw ways into [`StreamCipher`] whose safe use is the caller's responsibility; see
/// [`bouncycastle_core::hazmat`] for what the path means and the supported uses.
pub mod hazmat {
    use super::StreamCipher;
    use bouncycastle_core::hazmat::KeyStream;
    use bouncycastle_utils::secret::Secret;
    use core::marker::PhantomData;

    /// A keystream that runs over no [`BlockPermutation`](bouncycastle_core::hazmat::BlockPermutation),
    /// such as ChaCha20's, and so has no decrypt-only permutation for [`stream_cipher_over`] to
    /// refuse. Implemented beside such a keystream's definition, and deliberately unsealed:
    /// implementing it is the implementor's promise that no permutation that decrypts only is
    /// under the keystream. The keystreams of this crate's modes do not implement it.
    pub trait PermutationFreeKeyStream {}

    /// A [`StreamCipher`] over a keystream that is already constructed and positioned, for a
    /// keystream defined outside this crate.
    ///
    /// # 🚨 Security Considerations 🚨
    /// The nonce and the starting counter are whatever the keystream was constructed with: no
    /// init data is drawn, and a nonce or counter range repeated under the key is the two-time
    /// pad. A key's `create_encryptor`, which draws the nonce, is the cipher to use.
    ///
    /// # Panics
    /// With the `fips` feature, if the module is in the FIPS 140-3 error state or, in a program
    /// built with `--cfg bouncycastle_fips_integrity`, its software integrity test fails.
    pub fn stream_cipher_over<KS, Dir, const INIT_DATA_LEN: usize, const BLOCK_LEN: usize>(
        keystream: KS,
    ) -> StreamCipher<KS, Dir, INIT_DATA_LEN, BLOCK_LEN>
    where
        KS: KeyStream<INIT_DATA_LEN, BLOCK_LEN> + PermutationFreeKeyStream,
    {
        StreamCipher::<KS, Dir, INIT_DATA_LEN, BLOCK_LEN>::check_shape();
        #[cfg(feature = "fips")]
        crate::service_gate::require(keystream.alg_name());
        StreamCipher { keystream, pending: Secret::new(), used: BLOCK_LEN, _marker: PhantomData }
    }
}
