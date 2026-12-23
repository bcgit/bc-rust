//! The Cipher Feedback mode of operation (NIST SP 800-38A Sec 6.3), 8-bit segment.
//!
//! CFB and CBF8 are the same construction at two segment sizes, resulting in different,
//! non-interoperable modes. See [`cfb`] for the primary docs on this mode.
//!
//! The difference is the segment size `s` of Sec 6.3. `CFBWorker` uses `s = b`: each cipher call yields a
//! whole block of keystream, and the next input block is simply the previous ciphertext block.
//! `CFB8Worker` uses `s = 8` bits: each call to the underlying block permutation yields one keystream byte,
//! the other `b - 8` are discarded, and the input block is a shift register. NIST SP 800-38A
//! Sec 6.3:
//!
//! > "the bits of the first input block circularly shift s positions to the left, and then the
//! > ciphertext segment replaces the s least significant bits of the result".
//!
//! The smaller segment is not a security gain, but it makes the mode self-synchronising
//! at byte granularity: after a dropped or inserted byte the shift register refills from ciphertext
//! and decryption recovers `b/s` bytes later on its own, where `CFBWorker` and every other mode need the
//! alignment "restored externally".
//!
//! # One cipher call per byte
//!
//! Using only one byte from each invocation of the underlying block cipher dramatically reduces
//! performance, so on a typical 16-byte block cipher it does **16 times** the cipher work of
//! [`cfb`] for the same data. That is inherent to the mode, not to this implementation.
//!
//! # 🚨 Security Considerations 🚨
//!
//! CFB and CFB8 largely share their security considerations, with only a few differences.
//! Therefore, everything in the Security Considerations of [`crate::modes::cfb`] applies here as well.
//!
//! ## Increased attack precision
//!
//! In CFB, the security implications happen at a block granularity, whereas in CFB8 they happen at
//! a byte granularity.
//! This means, for example, key and IV reuse now tells a passive attacker at which exact byte
//! two messages begin to differ.
//!
//! ## Self-synchronization cuts both ways
//!
//! The self-synchronization property, while providing great robustness, also allows attackers to
//! drop or insert content, including content taken from other messages under the same key. This
//! results in `b/s` bytes of garbage (16 with AES) and then a fully recovered plaintext stream
//! thereafter, possibly now decrypting a different document than the one before the cut.
//! This means that, for example, a malicious cut right before a long random number, such as an account
//! number or ID number, could still yield a syntactically-correct message and therefore be completely
//! undetectable.

use crate::modes::ModeNames;
use crate::modes::iv::random_iv;
use crate::{Decrypting, Encrypting};
use bouncycastle_core::errors::SymmetricCipherError;
use bouncycastle_core::hazmat::{
    BlockPermutation, ElectronicCodeBook, Mode, SymmetricDecryptMode, SymmetricEncryptMode,
};
use bouncycastle_core::key_material::KeyType;
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{
    Algorithm, FinishToken, RNG, StreamCipherDecryptor, StreamCipherEncryptor,
    SymmetricCipherDecryptor, SymmetricCipherEncryptor,
};
use core::marker::PhantomData;

// Imports needed for docs
#[allow(unused_imports)]
use crate::modes::cfb;
// End imports needed for docs

/// The CFB8 mode type: the `M` of a mode-bound key such as `AES128Key<CFB8>`, on the symmetric
/// key path with [`CFB8Worker`] as its worker. Its key state is the keyed permutation alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CFB8;

/// A CFB IV must be unpredictable (SP 800-38A Appendix C), at any segment size.
impl bouncycastle_core::hazmat::UnpredictableIVMode for CFB8 {}

impl<P: Clone + ModeNames> Mode<P> for CFB8 {
    type KeyState = P;
    const KEY_TYPE: KeyType = KeyType::SymmetricCipherKey;
    const ALG_NAME: &'static str = P::CFB8_ALG_NAME;

    fn key_state(perm: P, _strength: SecurityStrength) -> Self::KeyState {
        perm
    }
}

impl<P, const KEY_LEN: usize, const BLOCK_LEN: usize> SymmetricEncryptMode<P, KEY_LEN, BLOCK_LEN, 0>
    for CFB8
where
    P: ElectronicCodeBook<KEY_LEN, BLOCK_LEN> + ModeNames + Clone,
{
    type Encryptor<'k>
        = CFB8Worker<'k, P, Encrypting, BLOCK_LEN>
    where
        P: 'k;

    fn encrypt_init<'k>(
        state: &'k Self::KeyState,
        rng: &mut dyn RNG,
    ) -> Result<([u8; BLOCK_LEN], Self::Encryptor<'k>), SymmetricCipherError> {
        state.assert_operational();
        #[cfg(feature = "fips")]
        crate::service_gate::admit_mode()?;
        const {
            assert!(
                !P::DECRYPT_ONLY,
                "this permutation decrypts only (BlockPermutation::DECRYPT_ONLY): no encrypting worker may be made over it"
            )
        };
        // `I1 = IV`.
        let iv = random_iv::<BLOCK_LEN>(rng)?;
        Ok((iv, CFB8Worker { perm: state, chain: iv, _dir: PhantomData }))
    }

    fn encrypt_init_nonce<'k>(
        state: &'k Self::KeyState,
        iv: &[u8; BLOCK_LEN],
    ) -> Self::Encryptor<'k> {
        state.assert_operational();
        #[cfg(feature = "fips")]
        crate::service_gate::require(P::ALG_NAME);
        const {
            assert!(
                !P::DECRYPT_ONLY,
                "this permutation decrypts only (BlockPermutation::DECRYPT_ONLY): no encrypting worker may be made over it"
            )
        };
        CFB8Worker { perm: state, chain: *iv, _dir: PhantomData }
    }
}

impl<P, const KEY_LEN: usize, const BLOCK_LEN: usize> SymmetricDecryptMode<P, KEY_LEN, BLOCK_LEN, 0>
    for CFB8
where
    P: ElectronicCodeBook<KEY_LEN, BLOCK_LEN> + ModeNames + Clone,
{
    type Decryptor<'k>
        = CFB8Worker<'k, P, Decrypting, BLOCK_LEN>
    where
        P: 'k;

    fn decrypt_init<'k>(
        state: &'k Self::KeyState,
        init_data: &[u8; BLOCK_LEN],
    ) -> Self::Decryptor<'k> {
        state.assert_operational();
        #[cfg(feature = "fips")]
        crate::service_gate::require(P::ALG_NAME);
        CFB8Worker { perm: state, chain: *init_data, _dir: PhantomData }
    }
}

/// CFB8 mode over any [`ElectronicCodeBook`], with the direction encoded in the type.
///
/// The segment size is one byte (`s = 8`); see the module docs, and note that this is **not**
/// interoperable with [`cfb`], which is `s = b`.
///
/// `Dir` is [`Encrypting`] or [`Decrypting`]. [`StreamCipherEncryptor`] is implemented only for the
/// former and [`StreamCipherDecryptor`] only for the latter, so a `CFB8Worker<'k, _, Encrypting, _, _>` has
/// no decryption methods at all -- using one in the wrong direction is a compile error rather than
/// a runtime check.
///
/// The initialization data is one block, so `INIT_DATA_LEN == BLOCK_LEN`.
///
/// # State
///
/// Two fields, the same size as `CBCWorker`: a reference to the permutation, whose key schedule stays
/// in the key, and one block holding the shift register `Ij`. `Ij` is built from the IV and ciphertext bytes, both of which are public, so it
/// is deliberately not wrapped in a `Secret`.
///
/// Note what is *not* stored: the output block `Oj`. It is recomputed from the register on each
/// byte and lives only in a local, so no keystream outlives the call that used it. No partial
/// segment is stored either, because a segment is one byte.
pub struct CFB8Worker<'k, P, Dir, const BLOCK_LEN: usize>
where
    P: BlockPermutation<BLOCK_LEN> + ModeNames,
{
    perm: &'k P,
    /// `Ij`: the IV, then the shift register. See the module docs.
    chain: [u8; BLOCK_LEN],
    _dir: PhantomData<Dir>,
}

impl<'k, P, Dir, const BLOCK_LEN: usize> CFB8Worker<'k, P, Dir, BLOCK_LEN>
where
    P: BlockPermutation<BLOCK_LEN> + ModeNames,
{
    /// `I_{j+1} = LSB_{b-8}(Ij) | Cj`: shift the register one byte left and put the ciphertext byte
    /// in the least significant position.
    ///
    /// This is Sec 6.3's alternative description verbatim -- "the bits of the first input block
    /// circularly shift s positions to the left, and then the ciphertext segment replaces the s
    /// least significant bits of the result" -- so the rotate is the spec's rotate, and overwriting
    /// the last byte is what discards the byte the rotate carried round.
    #[inline]
    fn shift_in(&mut self, ciphertext_byte: u8) {
        self.chain.rotate_left(1);
        // BLOCK_LEN is non-zero for any permutation: a zero-length block has no cipher.
        self.chain[BLOCK_LEN - 1] = ciphertext_byte;
    }

    /// `MSB_8(Oj)`, the one keystream byte this segment uses: `Oj = CIPH_K(Ij)`, first byte kept,
    /// the other `b - 8` discarded as Sec 6.3 requires.
    ///
    /// The forward cipher function, in both directions -- see the module docs.
    #[inline]
    fn keystream_byte(&self) -> u8 {
        let mut o = self.chain;
        self.perm.encrypt_block(&mut o);
        o[0]
    }

    /// Decrypts `N` consecutive bytes with one batched forward-cipher call.
    ///
    /// The input blocks are built in series first -- each is the previous one shifted with the
    /// previous *ciphertext* byte appended, which decryption already has -- so the `N` forward
    /// ciphers are independent. This is precisely the parallelism Sec 6.3 describes, with the input
    /// blocks "first constructed (in series) from the IV and the ciphertext".
    ///
    /// `batch` is the permutation's `N`-block method; the scratch array holds the input blocks on
    /// the way in and the output blocks on the way out.
    #[inline]
    fn decrypt_batch<const N: usize>(
        &mut self,
        bytes: &mut [u8; N],
        batch: impl Fn(&P, &mut [[u8; BLOCK_LEN]; N]),
    ) {
        let mut blocks = [[0u8; BLOCK_LEN]; N];
        for (block, c) in blocks.iter_mut().zip(bytes.iter()) {
            *block = self.chain;
            // I_{j+1} = LSB(Ij) | C#_j: the ciphertext byte is what is fed back, and on this side
            // it is the byte that came in, before the XOR below turns it into plaintext.
            self.shift_in(*c);
        }
        batch(self.perm, &mut blocks);
        for (byte, o) in bytes.iter_mut().zip(blocks.iter()) {
            *byte ^= o[0];
        }
    }
}

impl<'k, P, Dir, const BLOCK_LEN: usize> Algorithm for CFB8Worker<'k, P, Dir, BLOCK_LEN>
where
    P: BlockPermutation<BLOCK_LEN> + ModeNames,
{
    /// The permutation's name for this mode, [`ModeNames::CFB8_ALG_NAME`].
    const ALG_NAME: &'static str = P::CFB8_ALG_NAME;
    /// A mode does not change the strength of the underlying cipher.
    const MAX_SECURITY_STRENGTH: SecurityStrength = P::MAX_SECURITY_STRENGTH;
}

impl<'k, P, const BLOCK_LEN: usize> SymmetricCipherEncryptor<BLOCK_LEN, 0>
    for CFB8Worker<'k, P, Encrypting, BLOCK_LEN>
where
    P: BlockPermutation<BLOCK_LEN> + ModeNames,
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
        self.perm.assert_operational();
        ciphertext.fill(0);
        if ciphertext.len() < plaintext.len() {
            return Err(SymmetricCipherError::OutputBufferTooSmall(plaintext.len()));
        }
        let out = &mut ciphertext[..plaintext.len()];
        out.copy_from_slice(plaintext);
        self.do_encrypt_inplace(out)?;
        Ok(plaintext.len())
    }

    /// Nothing is held back, so there is nothing to finish.
    fn finish_encrypt(
        &mut self,
        _token: &FinishToken,
    ) -> Result<([u8; 0], usize), SymmetricCipherError> {
        // FIPS 140-3: asked before the return, which has no data to stop at.
        self.perm.assert_operational();
        Ok(([], 0))
    }

    /// A stream cipher never changes the length of its data.
    fn encrypt_out_len(plaintext_len: usize) -> usize {
        plaintext_len
    }
}

impl<'k, P, const BLOCK_LEN: usize> StreamCipherEncryptor<BLOCK_LEN>
    for CFB8Worker<'k, P, Encrypting, BLOCK_LEN>
where
    P: BlockPermutation<BLOCK_LEN> + ModeNames,
{
    /// Encrypts `data`, of any length, in place: `Cj = Pj XOR MSB_8(CIPH_K(Ij))` for each byte,
    /// then `Cj` shifts into the register.
    ///
    /// Strictly serial, one forward cipher per byte: `I_{j+1}` needs `Cj`, which is the result of
    /// the XOR that the cipher call produced. See the module docs. Never fails: CFB has no per-IV
    /// data limit.
    fn do_encrypt_inplace(&mut self, data: &mut [u8]) -> Result<usize, SymmetricCipherError> {
        self.perm.assert_operational();
        for byte in data.iter_mut() {
            *byte ^= self.keystream_byte();
            self.shift_in(*byte);
        }
        Ok(data.len())
    }
}

impl<'k, P, const BLOCK_LEN: usize> SymmetricCipherDecryptor<BLOCK_LEN, 0>
    for CFB8Worker<'k, P, Decrypting, BLOCK_LEN>
where
    P: BlockPermutation<BLOCK_LEN> + ModeNames,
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
        self.perm.assert_operational();
        plaintext.fill(0);
        if plaintext.len() < ciphertext.len() {
            return Err(SymmetricCipherError::OutputBufferTooSmall(ciphertext.len()));
        }
        let out = &mut plaintext[..ciphertext.len()];
        out.copy_from_slice(ciphertext);
        self.do_decrypt_inplace(out)?;
        Ok(ciphertext.len())
    }

    /// Nothing is held back, so there is nothing to finish.
    fn finish_decrypt_into(
        &mut self,
        _token: &FinishToken,
        _out: &mut [u8; 0],
    ) -> Result<usize, SymmetricCipherError> {
        // FIPS 140-3: asked before the return, which has no data to stop at.
        self.perm.assert_operational();
        Ok(0)
    }

    /// Exact rather than an upper bound: a stream cipher never changes the length of its data.
    fn decrypt_out_len(ciphertext_len: usize) -> usize {
        ciphertext_len
    }
}

impl<'k, P, const BLOCK_LEN: usize> StreamCipherDecryptor<BLOCK_LEN>
    for CFB8Worker<'k, P, Decrypting, BLOCK_LEN>
where
    P: BlockPermutation<BLOCK_LEN> + ModeNames,
{
    /// Decrypts `data`, of any length, in place: `Pj = Cj XOR MSB_8(CIPH_K(Ij))` for each byte,
    /// with the *ciphertext* byte -- the one that came in, not the plaintext going out -- shifted
    /// into the register.
    ///
    /// Walks the data in fours through the permutation's *forward* four-block path, then in pairs
    /// through its forward pair path, then the remaining bytes singly (Sec 6.3's parallel
    /// decryption; see the module docs). Never fails: CFB has no per-IV data limit.
    fn do_decrypt_inplace(&mut self, data: &mut [u8]) -> Result<usize, SymmetricCipherError> {
        self.perm.assert_operational();
        let len = data.len();
        let (fours, rest) = data.as_chunks_mut::<4>();
        for four in fours.iter_mut() {
            self.decrypt_batch(four, P::encrypt_4blocks);
        }
        let (pairs, tail) = rest.as_chunks_mut::<2>();
        for pair in pairs.iter_mut() {
            self.decrypt_batch(pair, P::encrypt_2blocks);
        }
        for byte in tail.iter_mut() {
            let c = *byte;
            *byte ^= self.keystream_byte();
            self.shift_in(c);
        }
        Ok(len)
    }
}
