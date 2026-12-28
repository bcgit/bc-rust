//! The Counter mode of operation (NIST SP 800-38A §6.5).
//!
//! CTR mode (SP 800-38A Sec 6.5) applies the forward cipher to a sequence of counter blocks T1, T2, …, Tn
//! and XORs the resulting output blocks with the plaintext, so encryption and decryption are the same
//! operation, every block can be computed in parallel or ahead of time, and the last block may be
//! partial with no padding. This makes it a stream cipher.
//!
//! # The counter is finite, and running out is an error
//!
//! A `CTR_LEN`-byte counter has `2^(8 * CTR_LEN)` distinct values, so a message can be at most
//! that many blocks: 2^32 blocks (64 GiB) for a 4-byte counter, down to 256 blocks (4 KiB) for a
//! 1-byte one. SP 800-38A Appendix B.1 is explicit that this is the bound -- counter blocks "satisfy the
//! uniqueness requirement within the given message provided that `n <= 2^m`" -- and past it the
//! counter would repeat, which for a keystream mode means reusing keystream: the two-time-pad
//! failure, within a single message.
//!
//! So [`CTRWorker`] **refuses** rather than wraps. Its keystream, `CTRKeyStream`, reports how many counter values are
//! left, and a call that would need more keystream than that returns
//! [`SymmetricCipherError::DataLimitExceeded`] and consumes nothing -- [`StreamCipher`] makes the check up
//! front, against the whole call, so a message is never half-encrypted before the mode notices.
//!
//! # Everything is parallel
//!
//! Sec 6.5: "In both CTR encryption and CTR decryption, the forward cipher functions can be
//! performed in parallel". Counter blocks depend on nothing but the nonce and the index, so unlike
//! CBC and CFB there is no feed-forward between blocks at all.
//! As such, both directions walk the block-aligned part of the data in sixteens through
//! [`BlockPermutation::encrypt_16blocks`], then eights through
//! [`BlockPermutation::encrypt_8blocks`], then fours through
//! [`BlockPermutation::encrypt_4blocks`], then pairs through [`BlockPermutation::encrypt_2blocks`].
//! Only a leftover single block, and the keystream block for a short tail at the end, go one block at a time.
//! AES on the CPU's instructions takes neither: `CTRKeyStream` hands its whole blocks to the
//! counter kernels in the `asm` module, which make the counter blocks in registers and XOR the
//! keystream into the data, so no keystream is stored.
//!
//! Like the rest of CFB and CTR, only the **forward** cipher function is ever used, in both
//! directions, so a permutation that implements only `encrypt_block` works here.
//!
//! # Usage Examples
//!
//! The direction is part of the type: [`CTRWorker<P, Encrypting, ..>`](CTRWorker) implements
//! [`StreamCipherEncryptor`] and [`CTRWorker<P, Decrypting, ..>`](CTRWorker) implements
//! [`StreamCipherDecryptor`]. The data can be any length, and the ciphertext is exactly as long as
//! the plaintext:
//!
//! ```
//! # mod toy { include!("../../../tests/common/toy_block_cipher.rs"); }
//! # use bouncycastle_core::traits::Algorithm;
//! # use toy::ToyBlockCipher;
//! use bouncycastle_core::hazmat::{ElectronicCodeBook, KeyExpansion, Mode, SymmetricDecryptMode, SymmetricEncryptMode};
//! use bouncycastle_core::key_material::{KeyMaterial128, KeyType};
//! use bouncycastle_core::traits::{StreamCipherDecryptor, StreamCipherEncryptor};
//! use bouncycastle_symmetric::modes::CTR;
//! use bouncycastle_rng::HashDRBG_SHA512;
//!
//! let key = KeyMaterial128::from_bytes_as_type(&[0x42; 16], KeyType::SymmetricCipherKey)
//!     .expect("a 16-byte symmetric cipher key");
//! // `CTR`'s defaults: a 12-byte nonce, leaving a 4-byte counter on a 16-byte block.
//! let state = <CTR<12, 16> as Mode<ToyBlockCipher>>::key_state(ToyBlockCipher::new(&key).unwrap(), ToyBlockCipher::MAX_SECURITY_STRENGTH);
//!
//! let plaintext = b"the quick brown fox!!";
//! let mut data = *plaintext;
//!
//! let (nonce, mut encryptor) =
//!     CTR::<12, 16>::encrypt_init(&state, &mut HashDRBG_SHA512::new_from_os()).expect("nonce draw");
//! let bytes_written = encryptor.do_encrypt_inplace(&mut data).expect("encryption");
//! assert_eq!(bytes_written, plaintext.len());
//!
//! CTR::<12, 16>::decrypt_init(&state, &nonce).do_decrypt_inplace(&mut data).expect("decryption");
//! assert_eq!(data, *plaintext);
//! ```
//!
//! Streaming works with chunks of any size:
//!
//! ```
//! # mod toy { include!("../../../tests/common/toy_block_cipher.rs"); }
//! # use bouncycastle_core::traits::Algorithm;
//! # use toy::ToyBlockCipher;
//! use bouncycastle_core::hazmat::{ElectronicCodeBook, KeyExpansion, Mode, SymmetricDecryptMode, SymmetricEncryptMode};
//! use bouncycastle_core::key_material::{KeyMaterial128, KeyType};
//! use bouncycastle_core::traits::{StreamCipherDecryptor, StreamCipherEncryptor};
//! use bouncycastle_symmetric::modes::CTR;
//! use bouncycastle_rng::HashDRBG_SHA512;
//!
//! let key = KeyMaterial128::from_bytes_as_type(&[0x42; 16], KeyType::SymmetricCipherKey)
//!     .expect("a 16-byte symmetric cipher key");
//! let state = <CTR<12, 16> as Mode<ToyBlockCipher>>::key_state(ToyBlockCipher::new(&key).unwrap(), ToyBlockCipher::MAX_SECURITY_STRENGTH);
//! let mut data = [0x5Au8; 40];
//!
//! let (nonce, mut encryptor) =
//!     CTR::<12, 16>::encrypt_init(&state, &mut HashDRBG_SHA512::new_from_os()).expect("nonce draw");
//!
//! // Just to prove that this can handle arbitrary sizes, we'll feed in
//! //  7 bytes, then 33: neither is a whole block.
//! let bytes_written = encryptor.do_encrypt_inplace(&mut data[..7]).expect("first chunk");
//! assert_eq!(bytes_written, 7);
//!
//! let bytes_written = encryptor.do_encrypt_inplace(&mut data[7..]).expect("the rest");
//! assert_eq!(bytes_written, 33);
//!
//! // Decrypting in a different chunking must also agree.
//! let mut decryptor = CTR::<12, 16>::decrypt_init(&state, &nonce);
//! decryptor.do_decrypt_inplace(&mut data[..19]).expect("first chunk");
//! decryptor.do_decrypt_inplace(&mut data[19..]).expect("the rest");
//! assert_eq!(data, [0x5Au8; 40]);
//! ```
//!
//! A worker seeks ([`SeekableStreamCipher`]), so a decryptor can start at any byte of the
//! message:
//!
//! ```
//! # mod toy { include!("../../../tests/common/toy_block_cipher.rs"); }
//! # use bouncycastle_core::traits::Algorithm;
//! # use toy::ToyBlockCipher;
//! use bouncycastle_core::hazmat::{ElectronicCodeBook, KeyExpansion, Mode, SymmetricDecryptMode, SymmetricEncryptMode};
//! use bouncycastle_core::key_material::{KeyMaterial128, KeyType};
//! use bouncycastle_core::traits::{SeekableStreamCipher, StreamCipherDecryptor, StreamCipherEncryptor};
//! use bouncycastle_symmetric::modes::CTR;
//! use bouncycastle_rng::HashDRBG_SHA512;
//!
//! let key = KeyMaterial128::from_bytes_as_type(&[0x42; 16], KeyType::SymmetricCipherKey)
//!     .expect("a 16-byte symmetric cipher key");
//! let state = <CTR<12, 16> as Mode<ToyBlockCipher>>::key_state(ToyBlockCipher::new(&key).unwrap(), ToyBlockCipher::MAX_SECURITY_STRENGTH);
//! let mut data = [0x5Au8; 40];
//! let (nonce, mut encryptor) =
//!     CTR::<12, 16>::encrypt_init(&state, &mut HashDRBG_SHA512::new_from_os()).expect("nonce draw");
//! encryptor.do_encrypt_inplace(&mut data).expect("encryption");
//!
//! let mut decryptor = CTR::<12, 16>::decrypt_init(&state, &nonce);
//! decryptor.seek_to(21).expect("within the message");
//! decryptor.do_decrypt_inplace(&mut data[21..]).expect("decryption");
//! assert_eq!(data[21..], [0x5Au8; 19]);
//! ```
//!
//! # 🚨 Security Considerations 🚨
//!
//! The one security requirement of CTR mode is that every counter block be distinct across all
//! messages ever encrypted under a key, since:
//!
//! > "if any plaintext block that is encrypted using a given counter block is known, then the output
//! > of the forward cipher function can be determined easily from the associated ciphertext block"
//!
//! and used to recover any other plaintext encrypted under that same counter. That is why [`CTRWorker`]
//! refuses to overflow the counter and returns a [`SymmetricCipherError::DataLimitExceeded`]
//! instead, and why a key's `create_encryptor` draws the nonce: within one message the counter
//! cannot repeat, and across messages a fresh random nonce is what keeps the counter blocks
//! distinct. Its `create_encryptor_nonce` hands that obligation to the caller, and a
//! [`seek_to`](SeekableStreamCipher::seek_to) the obligation not to encrypt twice at one position.

use crate::modes::ModeNames;
use crate::modes::hazmat::ctr_key_stream::CTRKeyStream;
use crate::modes::iv::random_iv;
use crate::stream::StreamCipher;
use crate::{Decrypting, Encrypting};
use bouncycastle_core::errors::SymmetricCipherError;
use bouncycastle_core::hazmat::{
    BlockPermutation, ElectronicCodeBook, Mode, SymmetricDecryptMode, SymmetricEncryptMode,
};
use bouncycastle_core::key_material::KeyType;
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::RNG;
use bouncycastle_utils::secret::Secret;

// Imports needed for docs
#[allow(unused_imports)]
use bouncycastle_core::traits::{
    SeekableStreamCipher, StreamCipherDecryptor, StreamCipherEncryptor,
};
// end of imports needed for docs

/// The nonce length [`CTR`] defaults to on a 16-byte block, and the `*_CTR_*` aliases of the
/// 128-bit block ciphers use: 12 bytes, leaving a 4-byte counter. TDEA, with its 8-byte block, has
/// its own in `tdes`.
pub const CTR_NONCE_LEN: usize = 12;

/// The CTR mode type: the `M` of a mode-bound key such as `AES128Key<CTR>`, on the symmetric key
/// path with [`CTRWorker`] as its worker. `NONCE_LEN` is the init data length, `BLOCK_LEN - NONCE_LEN`
/// the counter width; the defaults are a 12-byte nonce on a 16-byte block, the `AES_CTR_*`
/// aliases' shape. The block length is a parameter because the nonce does not fix it, and
/// stable Rust cannot tie it to the permutation's from inside the mode impl. Its key state is the
/// keyed permutation alone.
pub struct CTR<const NONCE_LEN: usize = CTR_NONCE_LEN, const BLOCK_LEN: usize = 16>;

/// A CTR nonce need only be unique (SP 800-38A Appendix B).
impl<const NONCE_LEN: usize, const BLOCK_LEN: usize> bouncycastle_core::hazmat::NonceInitMode
    for CTR<NONCE_LEN, BLOCK_LEN>
{
}

impl<P: Clone + ModeNames, const NONCE_LEN: usize, const BLOCK_LEN: usize> Mode<P>
    for CTR<NONCE_LEN, BLOCK_LEN>
{
    type KeyState = P;
    const KEY_TYPE: KeyType = KeyType::SymmetricCipherKey;
    const ALG_NAME: &'static str = P::CTR_ALG_NAME;

    fn key_state(perm: P, _strength: SecurityStrength) -> Self::KeyState {
        perm
    }
}

impl<P, const KEY_LEN: usize, const BLOCK_LEN: usize, const NONCE_LEN: usize>
    SymmetricEncryptMode<P, KEY_LEN, NONCE_LEN, 0> for CTR<NONCE_LEN, BLOCK_LEN>
where
    P: ElectronicCodeBook<KEY_LEN, BLOCK_LEN> + ModeNames + Clone,
{
    type Encryptor<'k>
        = CTRWorker<'k, P, Encrypting, BLOCK_LEN, NONCE_LEN>
    where
        P: 'k;

    fn encrypt_init<'k>(
        state: &'k Self::KeyState,
        rng: &mut dyn RNG,
    ) -> Result<([u8; NONCE_LEN], Self::Encryptor<'k>), SymmetricCipherError> {
        state.assert_operational();
        #[cfg(feature = "fips")]
        crate::service_gate::admit_mode()?;
        const {
            assert!(
                !P::DECRYPT_ONLY,
                "this permutation decrypts only (BlockPermutation::DECRYPT_ONLY): no encrypting worker may be made over it"
            )
        };
        let nonce = random_iv::<NONCE_LEN>(rng)?;
        Ok((nonce, StreamCipher::from_keystream(CTRKeyStream::from_perm(state, nonce))))
    }

    fn encrypt_init_nonce<'k>(
        state: &'k Self::KeyState,
        nonce: &[u8; NONCE_LEN],
    ) -> Self::Encryptor<'k> {
        state.assert_operational();
        #[cfg(feature = "fips")]
        crate::service_gate::require(P::ALG_NAME);
        StreamCipher::from_keystream(CTRKeyStream::from_perm(state, *nonce))
    }
}

impl<P, const KEY_LEN: usize, const BLOCK_LEN: usize, const NONCE_LEN: usize>
    SymmetricDecryptMode<P, KEY_LEN, NONCE_LEN, 0> for CTR<NONCE_LEN, BLOCK_LEN>
where
    P: ElectronicCodeBook<KEY_LEN, BLOCK_LEN> + ModeNames + Clone,
{
    type Decryptor<'k>
        = CTRWorker<'k, P, Decrypting, BLOCK_LEN, NONCE_LEN>
    where
        P: 'k;

    fn decrypt_init<'k>(
        state: &'k Self::KeyState,
        init_data: &[u8; NONCE_LEN],
    ) -> Self::Decryptor<'k> {
        state.assert_operational();
        #[cfg(feature = "fips")]
        crate::service_gate::require(P::ALG_NAME);
        StreamCipher::from_keystream(CTRKeyStream::from_perm(state, *init_data))
    }
}

/// CTR mode over any [`ElectronicCodeBook`] permutation function, with the direction encoded in the type: the
/// crate-private CTR keystream, `CTRKeyStream`, wrapped in a [`StreamCipher`].
///
/// The counter block is the init data (the nonce) followed by a counter filling the rest of the
/// block, so `INIT_DATA_LEN` chooses the counter length; see the module docs. `Dir` is
/// [`Encrypting`] or [`Decrypting`].
///
/// Both directions implement [`SeekableStreamCipher`]: position `BLOCK_LEN * c` is the start of
/// the block whose counter field is `c` (SP 800-38A Sec 6.5: a plaintext block "can be recovered
/// independently from the other plaintext blocks if the corresponding counter block can be
/// determined"). A seek past byte `BLOCK_LEN * 2^(8 * (BLOCK_LEN - INIT_DATA_LEN))`, the end of
/// the counter, returns [`SymmetricCipherError::DataLimitExceeded`].
///
/// # The counter width is checked at compile time
///
/// The counter must be at least one byte and at most four, so on a 16-byte block the nonce is 12,
/// 13, 14 or 15 bytes. Both bounds are inline `const` assertions in the constructors, so a nonce
/// length outside that range is a **compile** error at the call site rather than a runtime `Err`.
///
/// The permitted lengths all work, here through the mode type [`CTR`] a key is bound to:
///
/// ```
/// # mod toy { include!("../../../tests/common/toy_block_cipher.rs"); }
/// # use bouncycastle_core::traits::Algorithm;
/// # use toy::ToyBlockCipher;
/// use bouncycastle_core::hazmat::{ElectronicCodeBook, KeyExpansion, Mode, SymmetricEncryptMode};
/// use bouncycastle_core::key_material::{KeyMaterial, KeyType};
/// use bouncycastle_symmetric::modes::CTR;
/// use bouncycastle_rng::HashDRBG_SHA512;
///
/// let key = KeyMaterial::<16>::from_bytes_as_type(&[0x42; 16], KeyType::SymmetricCipherKey).unwrap();
/// let perm = ToyBlockCipher::new(&key).unwrap();
/// let mut rng = HashDRBG_SHA512::new_from_os();
/// // 4-byte counter
/// let _ = CTR::<12>::encrypt_init(&<CTR<12> as Mode<ToyBlockCipher>>::key_state(perm.clone(), ToyBlockCipher::MAX_SECURITY_STRENGTH), &mut rng).unwrap();
/// // 1-byte counter
/// let _ = CTR::<15>::encrypt_init(&<CTR<15> as Mode<ToyBlockCipher>>::key_state(perm, ToyBlockCipher::MAX_SECURITY_STRENGTH), &mut rng).unwrap();
/// ```
pub type CTRWorker<'k, P, Dir, const BLOCK_LEN: usize, const INIT_DATA_LEN: usize> =
    StreamCipher<CTRKeyStream<'k, P, BLOCK_LEN, INIT_DATA_LEN>, Dir, INIT_DATA_LEN, BLOCK_LEN>;

/// XORs `Oj = CIPH_K(Tj)` into `blocks` for the next `blocks.len()` counter values, starting at
/// `*next` and advancing it past them, where `Tj = counter_block(j)`.
///
/// Shared by [`CTRKeyStream`] and CCM's keystream (SP 800-38C Sec 6.1 steps 5-7), which differ
/// only in how a counter block is formatted. Walks the blocks in sixteens through
/// [`BlockPermutation::encrypt_16blocks`], then eights, fours, pairs and a single block: the
/// counter blocks depend only on `j`, not on the data or on each other's cipher output, so the
/// forward ciphers in a batch are independent. This is the parallelism SP 800-38A Sec 6.5
/// describes, and it applies to both directions.
///
/// The keystream scratch is one [`Secret`] of sixteen blocks per call, whose first `N` blocks
/// each batch uses, so every block of `Oj` is zeroized when this returns.
pub(in crate::framework::modes) fn apply_counter_blocks<P, const BLOCK_LEN: usize>(
    perm: &P,
    next: &mut u64,
    counter_block: impl Fn(u64) -> [u8; BLOCK_LEN],
    blocks: &mut [[u8; BLOCK_LEN]],
) where
    P: BlockPermutation<BLOCK_LEN> + ModeNames,
{
    let mut ks: Secret<[[u8; BLOCK_LEN]; 16]> = Secret::new();
    let (sixteens, rest) = blocks.as_chunks_mut::<16>();
    for sixteen in sixteens.iter_mut() {
        apply_batch(perm, next, &counter_block, sixteen, &mut ks, P::encrypt_16blocks);
    }
    let (eights, rest) = rest.as_chunks_mut::<8>();
    for eight in eights.iter_mut() {
        apply_batch(perm, next, &counter_block, eight, &mut ks, P::encrypt_8blocks);
    }
    let (fours, rest) = rest.as_chunks_mut::<4>();
    for four in fours.iter_mut() {
        apply_batch(perm, next, &counter_block, four, &mut ks, P::encrypt_4blocks);
    }
    let (pairs, single) = rest.as_chunks_mut::<2>();
    for pair in pairs.iter_mut() {
        apply_batch(perm, next, &counter_block, pair, &mut ks, P::encrypt_2blocks);
    }
    for block in single.iter_mut() {
        apply_batch(perm, next, &counter_block, core::array::from_mut(block), &mut ks, |p, b| {
            p.encrypt_block(&mut b[0])
        });
    }
}

/// One batch of [`apply_counter_blocks`]: builds `N` counter blocks into the first `N` blocks of
/// `scratch`, encrypts them with one `batch` call, and XORs the result into `blocks`.
#[inline]
fn apply_batch<P, const BLOCK_LEN: usize, const N: usize>(
    perm: &P,
    next: &mut u64,
    counter_block: &impl Fn(u64) -> [u8; BLOCK_LEN],
    blocks: &mut [[u8; BLOCK_LEN]; N],
    scratch: &mut [[u8; BLOCK_LEN]; 16],
    batch: impl Fn(&P, &mut [[u8; BLOCK_LEN]; N]),
) where
    P: BlockPermutation<BLOCK_LEN> + ModeNames,
{
    // `N` is 16, 8, 4, 2 or 1, so the scratch has its first `N` blocks.
    let Some(keystream) = scratch.first_chunk_mut::<N>() else {
        unreachable!("a batch is at most sixteen blocks")
    };
    for slot in keystream.iter_mut() {
        *slot = counter_block(*next);
        *next += 1;
    }
    batch(perm, keystream);
    for (block, o) in blocks.iter_mut().zip(keystream.iter()) {
        for (b, o) in block.iter_mut().zip(o.iter()) {
            *b ^= *o;
        }
    }
}
