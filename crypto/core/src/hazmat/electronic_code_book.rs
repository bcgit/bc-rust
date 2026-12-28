//! The [`BlockPermutation`] trait, a keyed block permutation; [`KeyExpansion`], its construction
//! from key material; and [`ElectronicCodeBook`], the two together.

use crate::errors::SymmetricCipherError;
use crate::key_material::KeyMaterial;
use crate::traits::Algorithm;

// Imports needed for docs
#[allow(unused_imports)]
use crate::key_material::KeyType;
// end of imports needed for docs

/// A keyed block permutation: the `CIPH_K` / `CIPH^-1_K` of NIST SP 800-38A Sec 5.1, already
/// keyed. A key object builds it through [`KeyExpansion::new`]; the modes in
/// `bouncycastle_symmetric::modes` bound on this trait alone.
///
/// # 🚨 Security Considerations 🚨
/// A permutation applied to data block by block is ECB: equal plaintext blocks give equal
/// ciphertext blocks, so the structure of the plaintext survives. This is the primitive under
/// CBC, CTR, GCM and the rest of `bouncycastle_symmetric::modes`, not a cipher for data; see the
/// [module docs](crate::hazmat) for the supported uses.
///
/// Implementors are expected to hold the key schedule in a zeroize-on-drop wrapper
/// (`bouncycastle_utils::secret::Secret`), so it is scrubbed when the value is dropped.
///
/// # Why the block methods are infallible
///
/// Every length here is fixed by a type, and a constructed value is always ready to use, so there
/// is nothing a caller can get wrong once [`KeyExpansion::new`] has returned; that
/// constructor is the one fallible step, and only because of the key.
pub trait BlockPermutation<const BLOCK_LEN: usize>: Algorithm + Sized {
    /// The forward cipher function, in place.
    fn encrypt_block(&self, block: &mut [u8; BLOCK_LEN]);

    /// The inverse cipher function, in place.
    fn decrypt_block(&self, block: &mut [u8; BLOCK_LEN]);

    /// Whether this library allows the permutation to decrypt only: no encrypting worker may be
    /// made over it, by a key's `create_encryptor` or by any other constructor of one, a key
    /// wrapper and a MAC generator included (a MAC verifier may be, as decryption may). A mode
    /// checks this in an inline `const` in every such constructor, so
    /// the refusal is a compile error (reported after monomorphization, so by `cargo build` or
    /// `cargo test` rather than `cargo check`).
    ///
    /// This records the library's policy, not a standard's status. It is `true` for two-key TDEA
    /// alone, which NIST SP 800-131A Rev 2 Table 1 lists as "Disallowed" for encryption and
    /// "Legacy use" for decryption, whose key wrapping its Table 6 lists as "Disallowed", and
    /// whose CMAC generation its Table 9 lists as "Disallowed" with verification "Legacy use".
    /// Three-key TDEA encryption, which Table 1 disallows
    /// after 2023, keeps `false` because the OpenSSL provider this library serves still exposes
    /// it; the tdes crate's Security Considerations say so.
    ///
    /// The block methods themselves are not gated: a decrypting CFB or CTR needs the forward
    /// cipher function, and a raw permutation is not something to encrypt data with in any case
    /// (see the trait docs). Those decryptors are therefore an encryption capability in a
    /// determined caller's hands, which the tdes crate's docs spell out.
    const DECRYPT_ONLY: bool = false;

    /// The forward cipher function on two *independent* blocks, in place.
    ///
    /// Required, with no default, so that every implementor decides for itself how to run a pair.
    /// A bit-sliced engine whose natural unit is a pair (see `bouncycastle_symmetric::aes`) runs both blocks
    /// in one pass for barely more than the cost of one; an engine with no unit wider than a block
    /// makes two [`BlockPermutation::encrypt_block`] calls. A default of two single-block calls
    /// would be right only for the second kind, and silently wrong -- twice the work, with nothing
    /// failing -- for a wider engine that forgot to override it.
    ///
    /// Must be indistinguishable from two [`BlockPermutation::encrypt_block`] calls, including
    /// the order of the two results. `TestFrameworkElectronicCodeBook` pins that.
    ///
    /// Modes whose structure is parallel -- CBC decryption, CFB decryption, CTR -- should prefer
    /// this. CBC and CFB *encryption* cannot use it: each input block depends on the previous
    /// output.
    fn encrypt_2blocks(&self, blocks: &mut [[u8; BLOCK_LEN]; 2]);

    /// The inverse cipher function on two *independent* blocks, in place.
    /// See [`BlockPermutation::encrypt_2blocks`].
    fn decrypt_2blocks(&self, blocks: &mut [[u8; BLOCK_LEN]; 2]);

    /// The forward cipher function on four *independent* blocks, in place.
    ///
    /// Required for the same reason as [`BlockPermutation::encrypt_2blocks`]. An engine whose
    /// natural unit is a pair runs the four as two pair calls; a bit-sliced engine whose S-box
    /// circuit substitutes four blocks per pass runs them as one full pass rather than two
    /// half-empty pair calls. Four is the unit because it is the widest any engine in this library
    /// fills: AES fills a pair, and the `u16`- and `u32`-plane engines (SM4, Camellia, ARIA) fill
    /// four.
    /// Must be indistinguishable from four [`BlockPermutation::encrypt_block`] calls, including
    /// the order of the four results. `TestFrameworkElectronicCodeBook` pins that.
    ///
    /// Modes with parallel structure chunk their data into fours first, then pairs, then single
    /// blocks; see CBC decryption in `bouncycastle_symmetric::modes`.
    fn encrypt_4blocks(&self, blocks: &mut [[u8; BLOCK_LEN]; 4]);

    /// The inverse cipher function on four *independent* blocks, in place.
    /// See [`BlockPermutation::encrypt_4blocks`].
    fn decrypt_4blocks(&self, blocks: &mut [[u8; BLOCK_LEN]; 4]);

    /// The forward cipher function on eight *independent* blocks, in place.
    ///
    /// Provided, unlike the pair and four-block forms, as two [`BlockPermutation::encrypt_4blocks`]
    /// calls; a permutation that runs eight blocks together for less than that overrides it.
    /// Must be indistinguishable from eight [`BlockPermutation::encrypt_block`] calls, including
    /// the order of the eight results.
    ///
    /// Modes with parallel structure chunk their data into eights first, then fours, pairs and
    /// single blocks; see CTR in `bouncycastle_symmetric::modes`.
    fn encrypt_8blocks(&self, blocks: &mut [[u8; BLOCK_LEN]; 8]) {
        let (halves, _) = blocks.as_chunks_mut::<4>();
        for half in halves {
            self.encrypt_4blocks(half);
        }
    }

    /// The inverse cipher function on eight *independent* blocks, in place.
    /// See [`BlockPermutation::encrypt_8blocks`].
    fn decrypt_8blocks(&self, blocks: &mut [[u8; BLOCK_LEN]; 8]) {
        let (halves, _) = blocks.as_chunks_mut::<4>();
        for half in halves {
            self.decrypt_4blocks(half);
        }
    }

    /// The forward cipher function on sixteen *independent* blocks, in place.
    ///
    /// Provided as two [`BlockPermutation::encrypt_8blocks`] calls; a permutation that runs
    /// sixteen blocks together for less than that overrides it. Must be indistinguishable from
    /// sixteen [`BlockPermutation::encrypt_block`] calls, including the order of the results.
    /// Modes with parallel structure take sixteens before eights.
    fn encrypt_16blocks(&self, blocks: &mut [[u8; BLOCK_LEN]; 16]) {
        let (halves, _) = blocks.as_chunks_mut::<8>();
        for half in halves {
            self.encrypt_8blocks(half);
        }
    }

    /// The inverse cipher function on sixteen *independent* blocks, in place.
    /// See [`BlockPermutation::encrypt_16blocks`].
    fn decrypt_16blocks(&self, blocks: &mut [[u8; BLOCK_LEN]; 16]) {
        let (halves, _) = blocks.as_chunks_mut::<8>();
        for half in halves {
            self.decrypt_8blocks(half);
        }
    }

    /// Panics if this permutation may no longer be used, as its block methods would. Without the
    /// `fips` cargo feature the provided body never panics; with it, the provided body panics
    /// while the FIPS 140-3 module is in its error state, naming [`Algorithm::ALG_NAME`].
    ///
    /// A mode calls this at the entry of every step that takes in or gives out data, and where
    /// it makes a worker. That covers output that needs no block call of its own -- bytes of a
    /// keystream block computed by an earlier call, or a tag masked with a block computed when
    /// the worker was made -- and it is what stops a mode of the module over a permutation from
    /// outside it, whose block methods have no check: data output is inhibited in the error
    /// state whatever the permutation (AS03.07, quoted in the `bouncycastle-fips` crate docs).
    /// An implementor whose block methods can start refusing after construction -- every cipher
    /// of `bouncycastle-symmetric` with the `fips` feature -- overrides it with the same check,
    /// so a worker that already exists stops at once rather than at its next block.
    ///
    /// # Panics
    /// Exactly when the block methods would and, with the `fips` feature and the provided body,
    /// if the module is in the FIPS 140-3 error state.
    #[inline]
    fn assert_operational(&self) {
        #[cfg(feature = "fips")]
        crate::fips::assert_service_operational(Self::ALG_NAME);
    }
}

/// A permutation that is built from `KEY_LEN` bytes of key material: what a key object does once,
/// when it is made. The key length is the trait's parameter so that a generic key object can be
/// constructed over any implementor without naming the block length, which the mode traits tie
/// in through [`ElectronicCodeBook`].
pub trait KeyExpansion<const KEY_LEN: usize>: Sized {
    /// Expands the key.
    ///
    /// # Errors
    /// Rejects a key whose [`KeyType`] is not [`KeyType::SymmetricCipherKey`], and one whose
    /// security strength is below [`Algorithm::MAX_SECURITY_STRENGTH`], both as a
    /// [`SymmetricCipherError::KeyMaterialError`], with whatever else the algorithm checks of
    /// its keys.
    fn new(key: &KeyMaterial<KEY_LEN>) -> Result<Self, SymmetricCipherError>;

    /// As [`new`](Self::new) without the strength check: the key is expanded whatever strength
    /// it carries, and the caller answers for the strength it then claims. The provided body is
    /// `new`, for a permutation with no weak form.
    ///
    /// # Errors
    /// As [`new`](Self::new), but for the security strength where the implementor has a weak
    /// form.
    fn new_allow_weak(key: &KeyMaterial<KEY_LEN>) -> Result<Self, SymmetricCipherError> {
        Self::new(key)
    }
}

/// A [`BlockPermutation`] with its [`KeyExpansion`]: the bound the modes in
/// `bouncycastle_symmetric::modes` place on their permutation, tying the key length a mode trait
/// names to the block length the permutation has. Implemented for every type that implements
/// both; implement those two, not this.
pub trait ElectronicCodeBook<const KEY_LEN: usize, const BLOCK_LEN: usize>:
    KeyExpansion<KEY_LEN> + BlockPermutation<BLOCK_LEN>
{
}

impl<P, const KEY_LEN: usize, const BLOCK_LEN: usize> ElectronicCodeBook<KEY_LEN, BLOCK_LEN> for P where
    P: KeyExpansion<KEY_LEN> + BlockPermutation<BLOCK_LEN>
{
}
