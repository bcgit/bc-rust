//! A keyed keystream generator: the raw primitive under a stream cipher, as
//! [`ElectronicCodeBook`] is the raw primitive under a block cipher mode.

use crate::traits::AlgorithmInfo;

// Imports needed for docs
#[allow(unused_imports)]
use crate::hazmat::ElectronicCodeBook;
#[allow(unused_imports)]
use crate::key_material::KeyType;
#[allow(unused_imports)]
use crate::traits::{BlockCipherEncryptor, StreamCipherDecryptor, StreamCipherEncryptor};
// end of imports needed for docs

/// A keyed keystream generator: the raw primitive under a stream cipher, as
/// [`ElectronicCodeBook`] is the raw primitive under a block cipher mode.
///
/// It is positioned by its init data over an already-keyed permutation it borrows, and XORs
/// successive keystream blocks into whatever it is handed. It has no direction and no init-data
/// policy: generating the nonce, buffering a partly-used block between calls, and refusing a call
/// that would run past the end of the keystream all belong to
/// `bouncycastle_symmetric::stream::StreamCipher`, which turns any `KeyStream` into a
/// [`StreamCipherEncryptor`] / [`StreamCipherDecryptor`] pair.
///
/// Only a keystream that is independent of the data fits: CTR and OFB do, CFB does not, since its
/// next keystream block is the encryption of the last ciphertext block.
///
/// # 🚨 Security Considerations 🚨
/// A keystream is started at init data the caller chose, so nothing here stops a caller reusing
/// a nonce under a key -- which repeats the keystream and reveals the XOR of the two plaintexts
/// -- and nothing stops it running past [`KeyStream::remaining_blocks`]. A key object's
/// `create_encryptor` draws the init data and `StreamCipher` enforces the limit; use those. See
/// the [module docs](crate::hazmat) for the supported uses of the raw trait.
///
/// Implementors borrow the key, which keeps its schedule in a zeroize-on-drop wrapper as for
/// [`ElectronicCodeBook`]. Any keystream they produce into scratch space of their own is live
/// key material until it has been XORed in, and gets the same treatment.
pub trait KeyStream<const INIT_DATA_LEN: usize, const BLOCK_LEN: usize>: AlgorithmInfo {
    /// How many more keystream blocks this value can produce before its keystream would repeat.
    /// A keystream with no practical limit returns `u64::MAX`.
    fn remaining_blocks(&self) -> u64;

    /// XORs the next `blocks.len()` keystream blocks into `blocks`, in place, and advances past
    /// them. A sequence of calls is equivalent to one call over the concatenation; how to batch
    /// the blocks is the implementor's decision, as for
    /// [`BlockCipherEncryptor::do_encrypt_blocks_inplace`].
    ///
    /// Infallible because the caller has already checked `blocks.len()` against
    /// [`Self::remaining_blocks`]. Asking for more is a programmer error, and the implementor may
    /// panic or repeat keystream.
    fn apply_blocks(&mut self, blocks: &mut [[u8; BLOCK_LEN]]);

    /// Panics if this keystream may no longer be used, as [`Self::apply_blocks`] would. Without
    /// the `fips` cargo feature the provided body never panics; with it, the provided body
    /// panics while the FIPS 140-3 module is in its error state, naming
    /// [`AlgorithmInfo::alg_name`]. A keystream over a permutation forwards to the permutation's
    /// `BlockPermutation::assert_operational`.
    ///
    /// `bouncycastle_symmetric::stream::StreamCipher` calls this at the entry of every data
    /// call. That covers keystream bytes produced by an earlier call, whose use takes no
    /// [`Self::apply_blocks`] call, and it is what stops the module's stream cipher over a
    /// keystream from outside it: data output is inhibited in the error state whatever the
    /// keystream (AS03.07, quoted in the `bouncycastle-fips` crate docs).
    ///
    /// # Panics
    /// Exactly when [`Self::apply_blocks`] would and, with the `fips` feature and the provided
    /// body, if the module is in the FIPS 140-3 error state.
    #[inline]
    fn assert_operational(&self) {
        #[cfg(feature = "fips")]
        crate::fips::assert_service_operational(self.alg_name());
    }
}
