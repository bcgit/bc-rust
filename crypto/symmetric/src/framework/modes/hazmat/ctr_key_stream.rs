//! The CTR keystream (NIST SP 800-38A Sec 6.5), [`CTRKeyStream`]: a raw [`KeyStream`], used
//! through [`CTRWorker`].

use crate::modes::ModeNames;
use crate::modes::ctr::apply_counter_blocks;
use crate::stream::seekable::SeekableKeyStream;
use bouncycastle_core::hazmat::{BlockPermutation, KeyStream};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::Algorithm;

// Imports needed for docs
#[allow(unused_imports)]
use crate::modes::CTRWorker;
#[allow(unused_imports)]
use crate::stream::{KeyStreamPolicy, StreamCipher};
// end of imports needed for docs

/// The CTR keystream `Oj = CIPH_K(Tj)` (SP 800-38A Sec 6.5) over any [`BlockPermutation`], with
/// `Tj = N | [j]m` (SP 800-38A Appendix B.2); see the module docs. Use it through [`CTRWorker`].
///
/// # 🚨 Security Considerations 🚨
/// A raw [`KeyStream`]: constructed directly, it takes the nonce from the caller and does not
/// refuse to run past the counter. See [`KeyStream`]'s security notes and
/// [`bouncycastle_core::hazmat`] for the supported uses.
///
/// # State
///
/// A reference to the permutation, which the key owns, the nonce and the next counter value. The
/// nonce and the counter are both public, so they are plain fields; no keystream is kept between
/// calls.
pub struct CTRKeyStream<'k, P, const BLOCK_LEN: usize, const INIT_DATA_LEN: usize>
where
    P: BlockPermutation<BLOCK_LEN> + ModeNames,
{
    perm: &'k P,
    /// `N`: the message nonce, the leading bytes of every counter block.
    nonce: [u8; INIT_DATA_LEN],
    /// The counter of the *next* block to use, as an integer: `Tj = N | [next_counter]m`.
    ///
    /// Held as a `u64` rather than as the counter bytes so that exhaustion is representable. The
    /// counter field itself is at most 4 bytes, so it wraps to zero at `2^m` and a mode that read
    /// its state back out of those bytes could not tell "just started" from "completely used up".
    /// This counts to `BLOCK_LIMIT` and stops there.
    next_counter: u64,
    /// The counter of the first block, below which a seek does not go. Below `BLOCK_LIMIT`, so
    /// it fits.
    first_counter: u32,
}

impl<'k, P, const BLOCK_LEN: usize, const INIT_DATA_LEN: usize>
    CTRKeyStream<'k, P, BLOCK_LEN, INIT_DATA_LEN>
where
    P: BlockPermutation<BLOCK_LEN> + ModeNames,
{
    /// Bytes of counter at the end of each block: whatever the nonce leaves.
    const CTR_LEN: usize = BLOCK_LEN - INIT_DATA_LEN;

    /// The number of counter blocks available, `2^(8 * CTR_LEN)`.
    ///
    /// `CTR_LEN <= 4` is asserted at construction, so this is at most `2^32` and cannot overflow
    /// the `u64`.
    const BLOCK_LIMIT: u64 = 1u64 << (8 * Self::CTR_LEN as u64);

    /// The compile-time shape check, run from both constructors.
    ///
    /// A zero-length counter could not count, and this type caps the counter at 4 bytes; see the
    /// module docs. Both are properties of the const parameters, so both are compile errors at the
    /// call site rather than a runtime `Err`.
    #[inline]
    fn check_shape() {
        const {
            assert!(
                INIT_DATA_LEN < BLOCK_LEN,
                "CTR needs at least one byte of counter: the nonce must be shorter than the block"
            );
            assert!(
                BLOCK_LEN - INIT_DATA_LEN <= 4,
                "CTR counter is capped at 4 bytes: the nonce must be at least BLOCK_LEN - 4 bytes"
            );
        };
    }

    /// `T1 = N | [0]m`: the nonce, then a zero counter, over a key's stored permutation, which
    /// the keystream borrows. What the [`CTR`](crate::modes::CTR) mode impls build.
    #[inline]
    pub fn from_perm(perm: &'k P, nonce: [u8; INIT_DATA_LEN]) -> Self {
        Self::start_at(perm, nonce, 0)
    }

    /// As [`from_perm`](Self::from_perm), but the counter of the *next* block is `counter` instead of 0.
    ///
    /// GCM's GCTR (SP 800-38D Sec 6.5) runs the data through this mode starting at `inc32(J0)`,
    /// whose counter field is `2` -- see `gcm.rs`. Crate-private because the public API's contract
    /// is that a message starts at counter 0; only `gcm.rs` needs otherwise.
    #[inline]
    pub(in crate::framework::modes) fn start_at(
        perm: &'k P,
        nonce: [u8; INIT_DATA_LEN],
        counter: u64,
    ) -> Self {
        Self::check_shape();
        debug_assert!(
            counter < Self::BLOCK_LIMIT,
            "start_at must not be handed an already-exhausted counter"
        );
        Self { perm, nonce, next_counter: counter, first_counter: counter as u32 }
    }

    /// The permutation the key stream is made with.
    #[inline]
    pub(in crate::framework::modes) fn perm(&self) -> &'k P {
        self.perm
    }

    /// The message nonce.
    #[inline]
    pub(in crate::framework::modes) fn nonce(&self) -> &[u8; INIT_DATA_LEN] {
        &self.nonce
    }

    /// `Tj = N | [j]m`: the nonce followed by the counter `j`, big-endian, in the trailing
    /// `CTR_LEN` bytes.
    ///
    /// Taking the low `CTR_LEN` bytes of the big-endian `u64` is the `mod 2^m` of Appendix B.1's
    /// standard incrementing function, though the truncation never actually discards anything:
    /// [`StreamCipher`] refuses the call before the counter could reach `2^m`.
    #[inline]
    fn counter_block(nonce: &[u8; INIT_DATA_LEN], j: u64) -> [u8; BLOCK_LEN] {
        let mut t = [0u8; BLOCK_LEN];
        t[..INIT_DATA_LEN].copy_from_slice(nonce);
        let be = j.to_be_bytes();
        t[INIT_DATA_LEN..].copy_from_slice(&be[be.len() - Self::CTR_LEN..]);
        t
    }
}

impl<'k, P, const BLOCK_LEN: usize, const INIT_DATA_LEN: usize> Algorithm
    for CTRKeyStream<'k, P, BLOCK_LEN, INIT_DATA_LEN>
where
    P: BlockPermutation<BLOCK_LEN> + ModeNames,
{
    /// The permutation's name for this mode, [`ModeNames::CTR_ALG_NAME`].
    const ALG_NAME: &'static str = P::CTR_ALG_NAME;
    /// A mode does not change the strength of the underlying cipher.
    const MAX_SECURITY_STRENGTH: SecurityStrength = P::MAX_SECURITY_STRENGTH;
}

impl<'k, P, const BLOCK_LEN: usize, const INIT_DATA_LEN: usize> crate::framework::sealed::Sealed
    for CTRKeyStream<'k, P, BLOCK_LEN, INIT_DATA_LEN>
where
    P: BlockPermutation<BLOCK_LEN> + ModeNames,
{
}

impl<'k, P, const BLOCK_LEN: usize, const INIT_DATA_LEN: usize> KeyStreamPolicy
    for CTRKeyStream<'k, P, BLOCK_LEN, INIT_DATA_LEN>
where
    P: BlockPermutation<BLOCK_LEN> + ModeNames,
{
    const DECRYPT_ONLY: bool = P::DECRYPT_ONLY;
}

impl<'k, P, const BLOCK_LEN: usize, const INIT_DATA_LEN: usize> KeyStream<INIT_DATA_LEN, BLOCK_LEN>
    for CTRKeyStream<'k, P, BLOCK_LEN, INIT_DATA_LEN>
where
    P: BlockPermutation<BLOCK_LEN> + ModeNames,
{
    /// A whole block for every counter value left.
    fn remaining_blocks(&self) -> u64 {
        Self::BLOCK_LIMIT - self.next_counter
    }

    /// `Cj = Pj XOR CIPH_K(Tj)` (or `Pj = Cj XOR CIPH_K(Tj)`, the same operation) for the next
    /// `blocks.len()` counter blocks; see `apply_counter_blocks`.
    fn apply_blocks(&mut self, blocks: &mut [[u8; BLOCK_LEN]]) {
        // AES on the CPU's instructions: the kernel makes the counter blocks in registers and
        // XORs the keystream into the data, so no keystream is stored. The counter blocks are
        // `Tj = N | [j]m` as below: `N | [0]m` with `j` added into its trailing bytes, which the
        // block limit keeps from carrying into `N`.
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
        if let (16, Some(round_keys)) =
            (BLOCK_LEN, self.perm.gcm_round_keys(&crate::modes::gcm::KernelToken::new()))
        {
            let iv_block = Self::counter_block(&self.nonce, 0);
            let (wide, rest) = blocks.as_flattened_mut().as_chunks_mut::<16>();
            if let (Some(iv), true) = (iv_block.first_chunk::<16>(), rest.is_empty()) {
                round_keys.ctr_xor(iv, self.next_counter, wide);
                // `blocks.len()` blocks were within the limit the caller checked, so this is
                // below `BLOCK_LIMIT`.
                self.next_counter += wide.len() as u64;
                return;
            }
        }
        let nonce = &self.nonce;
        apply_counter_blocks(
            self.perm,
            &mut self.next_counter,
            |j| Self::counter_block(nonce, j),
            blocks,
        );
    }

    /// The permutation's check: the keystream is its output.
    fn assert_operational(&self) {
        self.perm.assert_operational();
    }
}

impl<'k, P, const BLOCK_LEN: usize, const INIT_DATA_LEN: usize> SeekableKeyStream
    for CTRKeyStream<'k, P, BLOCK_LEN, INIT_DATA_LEN>
where
    P: BlockPermutation<BLOCK_LEN> + ModeNames,
{
    /// The counter value of the next block: `Tj = N | [j]m` is block `j` of the nonce's keystream.
    fn next_block(&self) -> u64 {
        self.next_counter
    }

    fn first_block(&self) -> u64 {
        u64::from(self.first_counter)
    }

    fn set_next_block(&mut self, block: u64) {
        self.next_counter = block;
    }
}

#[cfg(test)]
mod tests {
    //! Unit tests for [`CTRKeyStream`], which is `pub(in crate::framework::modes)` and so cannot be
    //! reached from `tests/modes/ctr_tests.rs` -- exactly the "high-risk code that cannot be
    //! reached through the public API" case QUALITY_AND_STYLE.md carves out for a unit test here
    //! rather than an integration test.

    use super::*;
    use crate::Encrypting;
    use crate::modes::modes_common::{ForwardOnlyToy, TOY_LEN, Toy};
    use bouncycastle_core::hazmat::KeyExpansion;
    use bouncycastle_core::key_material::{KeyMaterial, KeyType};
    use bouncycastle_core::traits::StreamCipherEncryptor;
    use bouncycastle_core_test_framework::key_stream::TestFrameworkKeyStream;
    use toy::ToyBlockCipher;

    mod toy {
        include!("../../../../tests/common/toy_block_cipher.rs");
    }

    type ToyKeyStream<'k> = CTRKeyStream<'k, ToyBlockCipher, 16, 12>;
    type ToyCtr<'k> = CTRWorker<'k, ToyBlockCipher, Encrypting, 16, 12>;

    fn key() -> KeyMaterial<16> {
        KeyMaterial::<16>::from_bytes_as_type(&[0x5Au8; 16], KeyType::SymmetricCipherKey)
            .expect("a valid 16-byte key")
    }

    /// `start_at(.., 2)` must produce the same keystream as `start` after its first two blocks
    /// (32 bytes) have been discarded. This is what lets GCM's GCTR (SP 800-38D Sec 6.5) begin at
    /// `inc32(J0)`, whose counter field is 2 -- see `gcm.rs`.
    #[test]
    fn start_at_matches_start_after_discarding_blocks() {
        let nonce = [0x11u8; 12];

        let perm = ToyBlockCipher::new(&key()).unwrap();
        let mut from_start = ToyCtr::from_keystream(ToyKeyStream::from_perm(&perm, nonce));
        let mut discarded = [0u8; 32];
        from_start.do_encrypt_inplace(&mut discarded).unwrap();

        let mut from_start_at = ToyCtr::from_keystream(ToyKeyStream::start_at(&perm, nonce, 2));

        let mut a = [0x42u8; 48];
        let mut b = a;
        from_start.do_encrypt_inplace(&mut a).unwrap();
        from_start_at.do_encrypt_inplace(&mut b).unwrap();
        assert_eq!(a, b, "start_at(.., 2) must agree with start() past its first two blocks");
    }

    /// The capacity left after starting at counter 2 is exactly `2^32 - 2` blocks -- the SP
    /// 800-38D Sec 5.2.1.1 plaintext length bound (`len(P) <= 2^39 - 256` bits, i.e. `2^32 - 2`
    /// 128-bit blocks) that GCM relies on `CTRWorker`'s existing "counter exhausted" error to enforce.
    #[test]
    fn start_at_capacity_is_block_limit_minus_the_starting_counter() {
        let perm = ToyBlockCipher::new(&key()).unwrap();
        let ks = ToyKeyStream::start_at(&perm, [0u8; 12], 2);
        assert_eq!(ks.remaining_blocks(), ToyKeyStream::BLOCK_LIMIT - 2);
    }

    /// The keystream under the mode, on its own: over the toy at the default nonce length and at
    /// the one-byte-counter length, and over [`ForwardOnlyToy`] so that whatever the framework
    /// drives through the batch paths is shown to get there without the inverse cipher.
    #[test]
    fn ctr_keystream_conforms_to_the_key_stream_framework() {
        let framework = TestFrameworkKeyStream::new();
        let toy = Toy::new(&key()).unwrap();
        framework.test::<12, TOY_LEN, _>(|nonce| {
            CTRKeyStream::<Toy, TOY_LEN, 12>::from_perm(&toy, *nonce)
        });
        framework.test::<15, TOY_LEN, _>(|nonce| {
            CTRKeyStream::<Toy, TOY_LEN, 15>::from_perm(&toy, *nonce)
        });
        let forward_only = ForwardOnlyToy::new(&key()).unwrap();
        framework.test::<12, TOY_LEN, _>(|nonce| {
            CTRKeyStream::<ForwardOnlyToy, TOY_LEN, 12>::from_perm(&forward_only, *nonce)
        });
    }

    /// The keystream reports the permutation's CTR name, not its bare `ALG_NAME`; `CTRWorker` forwards
    /// it, which `tests/modes/alg_name_tests.rs` checks.
    #[test]
    fn ctr_keystream_reports_the_ctr_name() {
        assert_eq!(CTRKeyStream::<Toy, 16, 12>::ALG_NAME, Toy::CTR_ALG_NAME);
        assert_eq!(CTRKeyStream::<Toy, 16, 12>::MAX_SECURITY_STRENGTH, Toy::MAX_SECURITY_STRENGTH);
    }
}
