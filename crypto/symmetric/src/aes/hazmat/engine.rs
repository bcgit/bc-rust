//! The engines behind [`AESInternal`](crate::aes::hazmat::AESInternal): the key schedule and the
//! round functions, behind one sealed trait so that the type, its trait impls and every mode
//! built on it are written once whichever implementation runs the rounds.
//!
//! [`Bitsliced`] is the portable, table-free engine the crate docs describe. `Hardware` runs the
//! rounds on the AArch64 Crypto Extensions or on AES-NI through the `asm` module's kernels, and
//! `Detected` picks one of those two when the key is set, by asking the CPU. [`DefaultEngine`]
//! is, with the `asm` feature (on by default):
//!
//! * `Hardware` on a little-endian AArch64 build that declares `target_feature = "aes"`, and on
//!   an x86-64 build that declares `aes`, `pclmulqdq` and `sse4.1`;
//! * `Detected` on any other little-endian AArch64 build for Linux, Android, macOS, iOS or
//!   Windows, and on any other x86-64 build outside SGX;
//! * [`Bitsliced`] everywhere else, and on every build without the feature.
//!
//! `AES128Internal` and friends use the default; naming an engine explicitly, as
//! `AESInternal<AES128Params, Bitsliced<AES128Params>>`, is for tests that compare engines and
//! for callers with a reason to pin one.
//!
//! An engine holds the expanded key and nothing else. It is constructed only through
//! `AESInternal`'s constructors, which validate the key first, so `expand` takes the key as
//! [`AESParams::Key`], an array whose type carries its length. Nothing outside the crate can
//! call an engine: [`Engine`] and [`RoundKeys`] are bounds with no methods of their own, and the
//! `asm` module, whose kernels a hardware engine runs, is private to the crate.

use crate::aes::AESParams;
use crate::aes::bitslice::{Block, BlockPlanes, PlaneWord, Planes};
use crate::aes::round::{add_round_key, inv_mix_columns, inv_shift_rows, mix_columns, shift_rows};
use crate::aes::sbox::{inv_sbox, sbox};
use crate::aes::schedule::{expand, round_key};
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
use crate::asm::Aes;
use bouncycastle_core::errors::SymmetricCipherError;
use bouncycastle_utils::secret::{NoPadding, Secret, ZeroizablePrimitive};

/// What an engine does: the key schedule and the block functions, and with the `fips` feature
/// what the AES self-test asks of it. Visible to this crate alone, which does two things. No
/// engine can be added outside the crate: every engine is reviewed against the FIPS 197
/// vectors and the constant-time claims in the crate docs before it can sit behind
/// `AESInternal`. And no code outside the crate can call an engine: a key is expanded, and a
/// block transformed, only through `AESInternal`, whose constructors apply the engine cap
/// ([`set_engine_cap`](crate::aes::set_engine_cap)) and, with the `fips` feature, the AES
/// self-test gate. Neither a path through [`Engine`] nor an engine's own name reaches a method,
/// nor does a bound on `Engine`:
///
/// ```compile_fail,E0576
/// use bouncycastle_symmetric::aes::AES128Params;
/// use bouncycastle_symmetric::aes::hazmat::engine::{DefaultEngine, Engine};
///
/// let _ = <DefaultEngine<AES128Params> as Engine<AES128Params>>::expand(&[0u8; 16]);
/// ```
///
/// ```compile_fail,E0599
/// use bouncycastle_symmetric::aes::AES128Params;
/// use bouncycastle_symmetric::aes::hazmat::engine::Bitsliced;
///
/// let _ = Bitsliced::<AES128Params>::expand(&[0u8; 16]);
/// ```
///
/// ```compile_fail,E0624
/// use bouncycastle_symmetric::aes::AES128Params;
/// use bouncycastle_symmetric::aes::hazmat::engine::Engine;
///
/// fn encrypt<E: Engine<AES128Params>>(engine: &E, block: &mut [u8; 16]) {
///     engine.encrypt_block(block);
/// }
/// ```
///
/// The ten block functions are the
/// [`ElectronicCodeBook`](bouncycastle_core::hazmat::ElectronicCodeBook) entry points, with the
/// same contract: a form for two, four, eight or sixteen blocks must be indistinguishable from
/// that many single-block calls, and exists so that an engine can run independent blocks together
/// for little more than the cost of one. The eight-block forms are provided as two four-block
/// calls and the sixteen-block forms as two eight-block calls, which is right for [`Bitsliced`],
/// whose widest pass is four; `Hardware` overrides them.
pub(crate) trait EngineInternalTrait<P: AESParams>: Sized {
    /// KEYEXPANSION() (FIPS 197 Sec 5.2). `key`'s type is its length, `P::KEY_LEN` bytes.
    ///
    /// # Errors
    /// [`SymmetricCipherError::EngineUnavailable`] in a process whose `BC_AES_ENGINE` named no
    /// engine the build can run: no engine expands a key there.
    fn expand(key: &P::Key) -> Result<Self, SymmetricCipherError>;
    /// CIPHER() (FIPS 197 Sec 5.1) on one block, in place.
    fn encrypt_block(&self, block: &mut Block);
    /// The inverse of CIPHER() on one block, in place.
    fn decrypt_block(&self, block: &mut Block);
    /// CIPHER() on two independent blocks, in place.
    fn encrypt_2blocks(&self, blocks: &mut [Block; 2]);
    /// The inverse of CIPHER() on two independent blocks, in place.
    fn decrypt_2blocks(&self, blocks: &mut [Block; 2]);
    /// CIPHER() on four independent blocks, in place.
    fn encrypt_4blocks(&self, blocks: &mut [Block; 4]);
    /// The inverse of CIPHER() on four independent blocks, in place.
    fn decrypt_4blocks(&self, blocks: &mut [Block; 4]);
    /// CIPHER() on eight independent blocks, in place.
    fn encrypt_8blocks(&self, blocks: &mut [Block; 8]) {
        let (halves, _) = blocks.as_chunks_mut::<4>();
        for half in halves {
            self.encrypt_4blocks(half);
        }
    }
    /// The inverse of CIPHER() on eight independent blocks, in place.
    fn decrypt_8blocks(&self, blocks: &mut [Block; 8]) {
        let (halves, _) = blocks.as_chunks_mut::<4>();
        for half in halves {
            self.decrypt_4blocks(half);
        }
    }
    /// CIPHER() on sixteen independent blocks, in place.
    fn encrypt_16blocks(&self, blocks: &mut [Block; 16]) {
        let (halves, _) = blocks.as_chunks_mut::<8>();
        for half in halves {
            self.encrypt_8blocks(half);
        }
    }
    /// The inverse of CIPHER() on sixteen independent blocks, in place.
    fn decrypt_16blocks(&self, blocks: &mut [Block; 16]) {
        let (halves, _) = blocks.as_chunks_mut::<8>();
        for half in halves {
            self.decrypt_8blocks(half);
        }
    }
    /// Whether a process on [`DefaultEngine`] runs this engine. With the `fips` feature a key
    /// is made only on such an engine, the one the AES self-test has run: FIPS 140-3 IG 10.3.A
    /// has each implementation of an algorithm self-tested separately.
    #[cfg(feature = "fips")]
    fn in_use() -> bool;
    /// How many implementations of AES this engine has in this process, each of which the AES
    /// self-test runs: one, but for an engine on x86-64's instructions, which has one for each
    /// tier from AES-NI up to the tier it uses.
    #[cfg(feature = "fips")]
    fn tiers() -> usize {
        1
    }
    /// [`Self::expand`] on the `tier`th of those implementations, narrowest first, for the AES
    /// self-test, and as private as `expand`:
    ///
    /// ```compile_fail,E0599
    /// use bouncycastle_symmetric::aes::AES128Params;
    /// use bouncycastle_symmetric::aes::hazmat::engine::DefaultEngine;
    ///
    /// let _ = DefaultEngine::<AES128Params>::expand_at_tier(&[0u8; 16], 0);
    /// ```
    ///
    /// # Errors
    /// As [`Self::expand`], and [`SymmetricCipherError::GenericError`] if there are not that
    /// many.
    #[cfg(feature = "fips")]
    fn expand_at_tier(key: &P::Key, tier: usize) -> Result<Self, SymmetricCipherError> {
        if tier == 0 { Self::expand(key) } else { Err(NO_SUCH_TIER) }
    }
    /// The round keys GCM's fused loops on the CPU's instructions run on: `Some` for an engine
    /// that holds them in the form the kernels take, `None` (the provided body) otherwise.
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
    fn gcm_round_keys(&self) -> Option<crate::modes::gcm::GCMRoundKeys<'_>> {
        None
    }
}

/// What [`EngineInternalTrait::expand_at_tier`] reports for a tier the engine lacks.
#[cfg(feature = "fips")]
const NO_SUCH_TIER: SymmetricCipherError =
    SymmetricCipherError::GenericError("AES: the engine has no such tier");

/// An implementation of AES that [`AESInternal`](crate::aes::hazmat::AESInternal) can run on:
/// the bound on its engine parameter, and nothing else.
///
/// Sealed: only the engines in this module implement it. It has no methods a caller can reach:
/// an engine's key schedule and block functions belong to a trait private to the crate, so a
/// key is made, and a block transformed, only through `AESInternal`.
///
/// Two engines are equal when their expanded keys are, and `AESInternal`'s equality is the
/// engine's; an implementation decides it in constant time, through [`Secret`]'s equality,
/// which inspects every byte.
#[allow(private_bounds, reason = "the private supertrait is what seals the trait and its methods")]
pub trait Engine<P: AESParams>: EngineInternalTrait<P> + Clone + PartialEq + Eq {}

impl<P: AESParams> Engine<P> for Bitsliced<P> {}

/// The [`Hardware`] engine's kernels for one key size's `[Block; Nr + 1]`, where the build has
/// that engine. Visible to this crate alone, like [`EngineInternalTrait`] and for its second
/// reason: they are AES past the engine cap and the FIPS gate. It also keeps [`RoundKeys`] from being implemented outside the crate.
///
/// The kernels take the round keys as `[Block; Nr + 1]`, and `Nr + 1` cannot be written as an
/// expression over `P` on stable const generics (the same reason `AESParams::Schedule` is an
/// associated type). An engine must implement [`Engine<P>`] for every `P`, since the key types
/// name `AESInternal<P>` for any `P`, so [`Hardware`] reaches the kernels for its size through
/// this trait rather than naming `N`. Only `expand` differs between the sizes; the block
/// functions are the same kernels. Every method takes the [`Aes`] proof the kernels need, which
/// this crate alone can make, and none is a path or a method outside it:
///
/// ```compile_fail,E0576
/// use bouncycastle_symmetric::aes::hazmat::engine::RoundKeys;
///
/// let _ = <[[u8; 16]; 11] as RoundKeys>::expand;
/// ```
///
/// ```compile_fail,E0599
/// let w = [[0u8; 16]; 11];
/// w.encrypt_blocks((), &mut [[0u8; 16]; 1]);
/// ```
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
pub(crate) trait RoundKeysInternalTrait: Sized {
    /// KEYEXPANSION()'s `w` for a key of this size, written into `w`; `key`'s type is that
    /// size's length.
    fn expand(cx: Aes, key: &<Self as RoundKeys>::Key, w: &mut Self)
    where
        Self: RoundKeys;
    /// KEYEXPANSIONEIC()'s `dw`, written into `dw`: `self` with INVMIXCOLUMNS() applied to round
    /// keys `1..=Nr-1`.
    fn equivalent_inverse(&self, cx: Aes, dw: &mut Self);
    /// CIPHER() on `B` independent blocks, in place, with `self` as `w`.
    fn encrypt_blocks<const B: usize>(&self, cx: Aes, blocks: &mut [Block; B]);
    /// The equivalent inverse cipher on `B` independent blocks, in place, with `self` as `dw`.
    fn decrypt_blocks<const B: usize>(&self, cx: Aes, blocks: &mut [Block; B]);
    /// `self` as `w`, for GCM's fused loops, which pick their kernel by the key size.
    fn gcm(&self, cx: Aes) -> crate::modes::gcm::GCMRoundKeys<'_>;
}

/// Keeps [`RoundKeys`] from being implemented outside this crate: the three AES sizes are the
/// only round-key arrays.
#[cfg(not(all(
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
)))]
pub(crate) trait RoundKeysInternalTrait {}

#[cfg(not(all(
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
)))]
impl RoundKeysInternalTrait for [Block; 11] {}
#[cfg(not(all(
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
)))]
impl RoundKeysInternalTrait for [Block; 13] {}
#[cfg(not(all(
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
)))]
impl RoundKeysInternalTrait for [Block; 15] {}

/// `[Block; Nr + 1]` for one key size: the bound on [`AESParams::RoundKeys`], sealed and
/// implemented for the three AES sizes. It has no methods: what an engine does with its round
/// keys is private to the crate.
#[allow(private_bounds, reason = "the private supertrait is what seals the trait and its methods")]
pub trait RoundKeys: ZeroizablePrimitive + NoPadding + RoundKeysInternalTrait {
    /// The key this size expands from, `[u8; KEY_LEN]`.
    type Key;
}

impl RoundKeys for [Block; 11] {
    type Key = [u8; 16];
}
impl RoundKeys for [Block; 13] {
    type Key = [u8; 24];
}
impl RoundKeys for [Block; 15] {
    type Key = [u8; 32];
}

/// The engine `AESInternal` uses unless one is named: [`Bitsliced`], because this build can
/// neither assume nor detect the AArch64 Crypto Extensions or AES-NI.
#[cfg(not(all(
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
)))]
pub type DefaultEngine<P> = Bitsliced<P>;

/// The engine `AESInternal` uses unless one is named: [`Hardware`], because this build declares the
/// AArch64 Crypto Extensions or AES-NI.
#[cfg(all(
    feature = "asm",
    any(
        all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "aes",
            target_feature = "neon"
        ),
        all(
            target_arch = "x86_64",
            not(target_env = "sgx"),
            all(target_feature = "aes", target_feature = "pclmulqdq", target_feature = "sse4.1")
        )
    )
))]
pub type DefaultEngine<P> = Hardware<P>;

/// The engine `AESInternal` uses unless one is named: [`Detected`], because this build can ask
/// the CPU whether it has the AArch64 Crypto Extensions or AES-NI.
#[cfg(all(
    feature = "asm",
    any(
        all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon",
            not(target_feature = "aes"),
            any(
                target_os = "linux",
                target_os = "android",
                target_os = "macos",
                target_os = "ios",
                target_os = "windows"
            )
        ),
        all(
            target_arch = "x86_64",
            not(target_env = "sgx"),
            not(all(
                target_feature = "aes",
                target_feature = "pclmulqdq",
                target_feature = "sse4.1"
            ))
        )
    )
))]
pub type DefaultEngine<P> = Detected<P>;

/// The portable engine: the bit-sliced, table-free implementation described in the crate docs.
///
/// Its only state is the bit-sliced schedule in a [`Secret`]. Both directions work from that one
/// schedule (see `inv_cipher`), so there is no second copy and no transformation at construction
/// time, which is what keeps it at 176, 208 or 240 bytes.
pub struct Bitsliced<P: AESParams> {
    schedule: Secret<P::Schedule>,
}

// Written out rather than derived: a derive would demand `P: Clone`, and the parameter set is a
// marker that nothing clones.
impl<P: AESParams> Clone for Bitsliced<P> {
    fn clone(&self) -> Self {
        Self { schedule: self.schedule.clone() }
    }
}

// Round key 0 is the key itself (FIPS 197 Sec 5.2), so two schedules are equal exactly when the
// keys are; `Secret`'s equality inspects every byte.
impl<P: AESParams> PartialEq for Bitsliced<P> {
    fn eq(&self, other: &Self) -> bool {
        self.schedule == other.schedule
    }
}

impl<P: AESParams> Eq for Bitsliced<P> {}

impl<P: AESParams> Bitsliced<P> {
    /// CIPHER() on every block in the state at once (FIPS 197 Sec 5.1, Algorithm 1).
    ///
    /// `T` is the plane width, and so the number of blocks: one, two or four. The body is the
    /// same at every width; see [`crate::aes::bitslice`].
    ///
    /// Algorithm 1 line by line: line 3 is the initial ADDROUNDKEY() with `w[0..3]`; lines 4-9 are
    /// the `Nr - 1` full rounds; lines 10-12 are the final round, which omits MIXCOLUMNS(); line
    /// 13 returns the state.
    fn cipher<T: PlaneWord>(&self, q: &mut Planes<T>) {
        // line 3: state = state XOR w[0..3]
        add_round_key(q, &round_key::<P, T>(&self.schedule, 0));

        // lines 4-9: for round from 1 to Nr - 1
        for round in 1..P::NR {
            sbox(q); // line 5, SUBBYTES()
            shift_rows(q); // line 6, SHIFTROWS()
            mix_columns(q); // line 7, MIXCOLUMNS()
            add_round_key(q, &round_key::<P, T>(&self.schedule, round)); // line 8
        }

        // lines 10-12: the final round has no MIXCOLUMNS()
        sbox(q);
        shift_rows(q);
        add_round_key(q, &round_key::<P, T>(&self.schedule, P::NR));
    }

    /// INVCIPHER() on every block in the state at once (FIPS 197 Sec 5.3, Algorithm 3).
    ///
    /// This is the **straight** inverse cipher of Algorithm 3, not the equivalent inverse cipher
    /// of Sec 5.3.5. That matters: Algorithm 3 applies INVMIXCOLUMNS() *after* ADDROUNDKEY(),
    /// which lets it use the ordinary key schedule, whereas Sec 5.3.5 reorders the round to put
    /// the two the other way round and needs a separate schedule with INVMIXCOLUMNS() applied to
    /// each round key (Algorithm 5, KEYEXPANSIONEIC()).
    ///
    /// Following Algorithm 3 is therefore what allows one [`Bitsliced`] value to encrypt *and* decrypt
    /// from a single stored schedule, with no second copy and no transformation at construction
    /// time -- which is the whole reason this crate can offer both directions at 176-240 bytes of
    /// state.
    ///
    /// Line by line: line 3 is ADDROUNDKEY() with the last round key; lines 4-9 are the
    /// `Nr - 1` full inverse rounds; lines 10-12 are the final one, which omits INVMIXCOLUMNS();
    /// line 13 returns the state.
    fn inv_cipher<T: PlaneWord>(&self, q: &mut Planes<T>) {
        // line 3: state = state XOR w[4*Nr .. 4*Nr+3]
        add_round_key(q, &round_key::<P, T>(&self.schedule, P::NR));

        // lines 4-9: for round from Nr - 1 down to 1
        for round in (1..P::NR).rev() {
            inv_shift_rows(q); // line 5, INVSHIFTROWS()
            inv_sbox(q); // line 6, INVSUBBYTES()
            add_round_key(q, &round_key::<P, T>(&self.schedule, round)); // line 7
            inv_mix_columns(q); // line 8, INVMIXCOLUMNS()
        }

        // lines 10-12: the final inverse round has no INVMIXCOLUMNS()
        inv_shift_rows(q);
        inv_sbox(q);
        add_round_key(q, &round_key::<P, T>(&self.schedule, 0));
    }

    /// Encrypts the blocks a `T`-wide state holds, in place: transpose in, [`Self::cipher`],
    /// transpose out.
    #[inline(always)]
    fn encrypt<T: BlockPlanes>(&self, blocks: &mut T::Blocks) {
        let mut q = T::pack(blocks);
        self.cipher(&mut q);
        T::unpack(&mut q, blocks);
    }

    /// Decrypts the blocks a `T`-wide state holds, in place: transpose in, [`Self::inv_cipher`],
    /// transpose out.
    #[inline(always)]
    fn decrypt<T: BlockPlanes>(&self, blocks: &mut T::Blocks) {
        let mut q = T::pack(blocks);
        self.inv_cipher(&mut q);
        T::unpack(&mut q, blocks);
    }
}

impl<P: AESParams> EngineInternalTrait<P> for Bitsliced<P> {
    fn expand(key: &P::Key) -> Result<Self, SymmetricCipherError> {
        crate::aes::engine_cap::check()?;
        Ok(Self { schedule: expand::<P>(key) })
    }

    /// Where it is the default engine, and where the default is `Detected` and finds no
    /// instructions it may use.
    #[cfg(feature = "fips")]
    fn in_use() -> bool {
        bitsliced_in_use()
    }

    /// On `u16` planes: the state holds exactly one block, so nothing is wasted.
    fn encrypt_block(&self, block: &mut Block) {
        self.encrypt::<u16>(core::array::from_mut(block));
    }

    /// On `u16` planes.
    fn decrypt_block(&self, block: &mut Block) {
        self.decrypt::<u16>(core::array::from_mut(block));
    }

    /// On `u32` planes, for about the cost of one block.
    fn encrypt_2blocks(&self, blocks: &mut [Block; 2]) {
        self.encrypt::<u32>(blocks);
    }

    /// On `u32` planes.
    fn decrypt_2blocks(&self, blocks: &mut [Block; 2]) {
        self.decrypt::<u32>(blocks);
    }

    /// On `u64` planes, for about the cost of one block.
    fn encrypt_4blocks(&self, blocks: &mut [Block; 4]) {
        self.encrypt::<u64>(blocks);
    }

    /// On `u64` planes.
    fn decrypt_4blocks(&self, blocks: &mut [Block; 4]) {
        self.decrypt::<u64>(blocks);
    }
}

/// [`Bitsliced`]'s `Engine::in_use`: it is the default engine of this build.
#[cfg(all(
    feature = "fips",
    not(all(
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
    ))
))]
fn bitsliced_in_use() -> bool {
    true
}

/// [`Bitsliced`]'s `Engine::in_use`: the default engine is on the CPU's instructions where the
/// build declares them, and where it does not, wherever the CPU has them and the engine cap
/// allows them.
#[cfg(all(
    feature = "fips",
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
fn bitsliced_in_use() -> bool {
    let declared = cfg!(any(
        all(target_arch = "aarch64", target_feature = "aes"),
        all(
            target_arch = "x86_64",
            target_feature = "aes",
            target_feature = "pclmulqdq",
            target_feature = "sse4.1"
        )
    ));
    !declared && crate::aes::engine_cap::detect().is_none()
}

/// The engine on the CPU's AES instructions, over the kernels in the `asm` module: the AArch64
/// Crypto Extensions (`arm64_le::aes`) or AES-NI (`x86_64::aes`).
///
/// CIPHER() runs on `AESE`/`AESMC` or `AESENC`, and decryption is the equivalent inverse cipher of
/// FIPS 197 Sec 5.3.5 on `AESD`/`AESIMC` or `AESDEC`, which is what those instructions compute.
/// This engine holds only `w` from KEYEXPANSION(), 176, 208 or 240 bytes, the size of
/// [`Bitsliced`]'s schedule: a decryption makes KEYEXPANSIONEIC()'s `dw` from it, in a [`Secret`]
/// on its own stack, for each call. The key is moved by value as it is built, and a schedule
/// twice the size made every frame of that deeper; modes that only encrypt (CTR, GCM, CCM,
/// GCM-SIV) never make `dw`. On x86-64 the `Aes` proof adds a byte: it records the widest
/// kernels the CPU allows (AES-NI, or VAES for eight and sixteen blocks), decided once when the
/// proof is made. The expansion itself is table-free: SUBWORD() goes through `AESE` or
/// `AESENCLAST`.
///
/// The schedule is expanded straight into its [`Secret`]; the compiler may still leave register
/// spills of round keys in the dead frame of a kernel, which is the same caveat the crate's
/// Security Considerations make about working state.
///
/// It is built from the `Aes` proof it is given: the one the `asm` module detects, within the
/// engine cap ([`set_engine_cap`](crate::aes::set_engine_cap)). A build that declares the
/// instructions implements [`Engine`] for it; on any other build only `Detected` builds one.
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
pub struct Hardware<P: AESParams> {
    /// Proof that the CPU has the instructions, which the kernels need. Zero-sized.
    cx: Aes,
    /// KEYEXPANSION()'s `w`, as `Nr + 1` round keys.
    w: Secret<P::RoundKeys>,
    /// Zero bytes where the layout would otherwise have padding after the proof: see
    /// [`HARDWARE_PAD`].
    _pad: [u8; HARDWARE_PAD],
}

/// Zero bytes that bring [`Hardware`] to a multiple of four: three on x86-64, where the proof is
/// one byte, none on AArch64, where it is zero-sized (`w` is 11, 13 or 15 blocks). Padding is not
/// written when a value is made, so it would hold whatever lay under it, and every copy of the
/// key would carry that along; the four keeps [`Detected`], whose tag is four bytes, and the key
/// types around the engine, which fill out to an alignment of four, free of padding too.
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
const HARDWARE_PAD: usize = (4 - size_of::<Aes>() % 4) % 4;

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
mod hardware {
    #[cfg(any(
        all(target_arch = "aarch64", target_feature = "aes"),
        all(
            target_arch = "x86_64",
            target_feature = "aes",
            target_feature = "pclmulqdq",
            target_feature = "sse4.1"
        )
    ))]
    use super::{Engine, EngineInternalTrait};
    use super::{HARDWARE_PAD, Hardware, RoundKeysInternalTrait};
    use crate::aes::bitslice::Block;
    #[cfg(any(
        all(target_arch = "aarch64", target_feature = "aes"),
        all(
            target_arch = "x86_64",
            target_feature = "aes",
            target_feature = "pclmulqdq",
            target_feature = "sse4.1"
        )
    ))]
    use crate::aes::engine_cap::{UNAVAILABLE, detect};
    use crate::aes::{AES128Params, AES192Params, AES256Params, AESParams};
    use crate::asm::Aes;
    #[cfg(any(
        all(target_arch = "aarch64", target_feature = "aes"),
        all(
            target_arch = "x86_64",
            target_feature = "aes",
            target_feature = "pclmulqdq",
            target_feature = "sse4.1"
        )
    ))]
    use bouncycastle_core::errors::SymmetricCipherError;
    use bouncycastle_utils::secret::Secret;

    impl<P: AESParams> Clone for Hardware<P> {
        fn clone(&self) -> Self {
            Self { cx: self.cx, w: self.w.clone(), _pad: [0; HARDWARE_PAD] }
        }
    }

    // Both schedules are compared, joined with `&` rather than `&&` so that the time taken does
    // not say which of them differed; `Secret`'s equality inspects every byte. Round key 0 of `w`
    // is the key itself (FIPS 197 Sec 5.2), so two engines are equal exactly when the keys are.
    impl<P: AESParams> PartialEq for Hardware<P> {
        fn eq(&self, other: &Self) -> bool {
            self.w == other.w
        }
    }

    impl<P: AESParams> Eq for Hardware<P> {}

    const _: () = Hardware::<AES128Params>::NO_PADDING;
    const _: () = Hardware::<AES192Params>::NO_PADDING;
    const _: () = Hardware::<AES256Params>::NO_PADDING;

    impl<P: AESParams> Hardware<P> {
        /// The proof, `w` and the pad, with nothing between them, and an alignment of at most
        /// four, which is what the key types around the engine fill out to; evaluated for each
        /// key size by the `const _` items below.
        // rustc 1.88 does not count a use from a `const _` item.
        #[allow(dead_code)]
        const NO_PADDING: () = assert!(
            size_of::<Self>()
                == size_of::<Aes>() + size_of::<Secret<P::RoundKeys>>() + HARDWARE_PAD
                && size_of::<Self>().is_multiple_of(4)
                && align_of::<Self>() <= 4,
            "Hardware has padding"
        );

        /// KEYEXPANSION()'s `w` for `key`, on the kernels `cx` proves the CPU has. The only
        /// constructor. `w` is written in place in its `Secret`: round key 0 is the key itself
        /// (FIPS 197 Sec 5.2), so a schedule built in a temporary and moved would leave the key in
        /// a dead frame.
        pub(crate) fn new(cx: Aes, key: &P::Key) -> Self {
            let mut w = Secret::<P::RoundKeys>::new();
            P::RoundKeys::expand(cx, key, &mut w);
            Self { cx, w, _pad: [0; HARDWARE_PAD] }
        }

        /// How many tiers of kernels a process on `cx` can reach, each of which the AES
        /// self-test runs: every one from the narrowest up to `cx`'s own.
        #[cfg(feature = "fips")]
        pub(crate) fn tiers_of(cx: Aes) -> usize {
            cx.each_tier().count()
        }

        /// CIPHER() on `B` independent blocks, in place, through the stored proof. The arm crate
        /// asserts which `B` are admissible.
        pub(crate) fn encrypt_blocks<const B: usize>(&self, blocks: &mut [Block; B]) {
            self.w.encrypt_blocks(self.cx, blocks);
        }

        /// The equivalent inverse cipher on `B` independent blocks, in place, through the stored
        /// proof, with KEYEXPANSIONEIC()'s `dw` made from `w` for the call.
        pub(crate) fn decrypt_blocks<const B: usize>(&self, blocks: &mut [Block; B]) {
            let mut dw = Secret::<P::RoundKeys>::new();
            self.w.equivalent_inverse(self.cx, &mut dw);
            dw.decrypt_blocks(self.cx, blocks);
        }

        /// `w`, for GCM's fused loops.
        pub(crate) fn gcm_keys(&self) -> crate::modes::gcm::GCMRoundKeys<'_> {
            self.w.gcm(self.cx)
        }
    }

    // Only where the build declares the instructions, so that every CPU it runs on has them.
    #[cfg(any(
        all(target_arch = "aarch64", target_feature = "aes"),
        all(
            target_arch = "x86_64",
            target_feature = "aes",
            target_feature = "pclmulqdq",
            target_feature = "sse4.1"
        )
    ))]
    impl<P: AESParams> Engine<P> for Hardware<P> {}

    /// On the detected proof, which is of the declared tier or a wider one the CPU has, within
    /// the engine cap. Detection gives none only where the environment's cap was refused.
    #[cfg(any(
        all(target_arch = "aarch64", target_feature = "aes"),
        all(
            target_arch = "x86_64",
            target_feature = "aes",
            target_feature = "pclmulqdq",
            target_feature = "sse4.1"
        )
    ))]
    impl<P: AESParams> EngineInternalTrait<P> for Hardware<P> {
        fn expand(key: &P::Key) -> Result<Self, SymmetricCipherError> {
            detect().map(|cx| Self::new(cx, key)).ok_or(UNAVAILABLE)
        }
        /// It is the default engine wherever it is an engine.
        #[cfg(feature = "fips")]
        fn in_use() -> bool {
            true
        }
        #[cfg(feature = "fips")]
        fn tiers() -> usize {
            detect().map_or(1, Self::tiers_of)
        }
        #[cfg(feature = "fips")]
        fn expand_at_tier(key: &P::Key, tier: usize) -> Result<Self, SymmetricCipherError> {
            let cx = detect().ok_or(UNAVAILABLE)?;
            cx.each_tier().nth(tier).map(|cx| Self::new(cx, key)).ok_or(super::NO_SUCH_TIER)
        }
        fn encrypt_block(&self, block: &mut Block) {
            self.encrypt_blocks(core::array::from_mut(block));
        }
        fn decrypt_block(&self, block: &mut Block) {
            self.decrypt_blocks(core::array::from_mut(block));
        }
        fn encrypt_2blocks(&self, blocks: &mut [Block; 2]) {
            self.encrypt_blocks(blocks);
        }
        fn decrypt_2blocks(&self, blocks: &mut [Block; 2]) {
            self.decrypt_blocks(blocks);
        }
        fn encrypt_4blocks(&self, blocks: &mut [Block; 4]) {
            self.encrypt_blocks(blocks);
        }
        fn decrypt_4blocks(&self, blocks: &mut [Block; 4]) {
            self.decrypt_blocks(blocks);
        }
        fn encrypt_8blocks(&self, blocks: &mut [Block; 8]) {
            self.encrypt_blocks(blocks);
        }
        fn decrypt_8blocks(&self, blocks: &mut [Block; 8]) {
            self.decrypt_blocks(blocks);
        }
        fn encrypt_16blocks(&self, blocks: &mut [Block; 16]) {
            self.encrypt_blocks(blocks);
        }
        fn decrypt_16blocks(&self, blocks: &mut [Block; 16]) {
            self.decrypt_blocks(blocks);
        }
        fn gcm_round_keys(&self) -> Option<crate::modes::gcm::GCMRoundKeys<'_>> {
            Some(self.gcm_keys())
        }
    }

    impl RoundKeysInternalTrait for [Block; 11] {
        fn expand(cx: Aes, key: &[u8; 16], w: &mut Self) {
            cx.expand_128(key, w)
        }
        fn equivalent_inverse(&self, cx: Aes, dw: &mut Self) {
            cx.equivalent_inverse_round_keys(self, dw)
        }
        fn encrypt_blocks<const B: usize>(&self, cx: Aes, blocks: &mut [Block; B]) {
            cx.encrypt_blocks(self, blocks);
        }
        fn decrypt_blocks<const B: usize>(&self, cx: Aes, blocks: &mut [Block; B]) {
            cx.decrypt_blocks(self, blocks);
        }
        fn gcm(&self, cx: Aes) -> crate::modes::gcm::GCMRoundKeys<'_> {
            crate::modes::gcm::GCMRoundKeys::aes128(self, cx)
        }
    }

    impl RoundKeysInternalTrait for [Block; 13] {
        fn expand(cx: Aes, key: &[u8; 24], w: &mut Self) {
            cx.expand_192(key, w)
        }
        fn equivalent_inverse(&self, cx: Aes, dw: &mut Self) {
            cx.equivalent_inverse_round_keys(self, dw)
        }
        fn encrypt_blocks<const B: usize>(&self, cx: Aes, blocks: &mut [Block; B]) {
            cx.encrypt_blocks(self, blocks);
        }
        fn decrypt_blocks<const B: usize>(&self, cx: Aes, blocks: &mut [Block; B]) {
            cx.decrypt_blocks(self, blocks);
        }
        fn gcm(&self, cx: Aes) -> crate::modes::gcm::GCMRoundKeys<'_> {
            crate::modes::gcm::GCMRoundKeys::aes192(self, cx)
        }
    }

    impl RoundKeysInternalTrait for [Block; 15] {
        fn expand(cx: Aes, key: &[u8; 32], w: &mut Self) {
            cx.expand_256(key, w)
        }
        fn equivalent_inverse(&self, cx: Aes, dw: &mut Self) {
            cx.equivalent_inverse_round_keys(self, dw)
        }
        fn encrypt_blocks<const B: usize>(&self, cx: Aes, blocks: &mut [Block; B]) {
            cx.encrypt_blocks(self, blocks);
        }
        fn decrypt_blocks<const B: usize>(&self, cx: Aes, blocks: &mut [Block; B]) {
            cx.decrypt_blocks(self, blocks);
        }
        fn gcm(&self, cx: Aes) -> crate::modes::gcm::GCMRoundKeys<'_> {
            crate::modes::gcm::GCMRoundKeys::aes256(self, cx)
        }
    }
}

/// The engine chosen when the key is set: [`Hardware`] if the CPU has the AArch64 Crypto
/// Extensions or AES-NI, [`Bitsliced`] if not. [`DefaultEngine`] on an AArch64 build for Linux,
/// Android, macOS, iOS or Windows, or an x86-64 build, that has the `asm` feature (on by default)
/// and does not declare the instructions, so that one binary uses them wherever it runs on them.
///
/// The CPU is asked once per key, in key expansion, and the query behind that (the operating
/// system on AArch64, `CPUID` on x86-64) caches its answer. Each block call is then a match on
/// the variant, which depends on the CPU and never on the key or data. The size is
/// [`Hardware`]'s plus the discriminant.
#[cfg(all(
    feature = "asm",
    any(
        all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon",
            not(target_feature = "aes"),
            any(
                target_os = "linux",
                target_os = "android",
                target_os = "macos",
                target_os = "ios",
                target_os = "windows"
            )
        ),
        all(
            target_arch = "x86_64",
            not(target_env = "sgx"),
            not(all(
                target_feature = "aes",
                target_feature = "pclmulqdq",
                target_feature = "sse4.1"
            ))
        )
    )
))]
// A 32-bit discriminant, written whole, and zero bytes after the bit-sliced schedule to the
// size of `Hardware`, so that the enum has no padding and an alignment of four, as
// `Detected::NO_PADDING` asserts.
#[repr(u32)]
pub enum Detected<P: AESParams> {
    /// The CPU has the instructions.
    Hardware(Hardware<P>),
    /// The CPU lacks them; zero bytes to the size of the other variant.
    Bitsliced(Bitsliced<P>, [u8; BITSLICED_PAD]),
}

/// What fills the bit-sliced variant of [`Detected`] out to the hardware one: the proof and
/// [`HARDWARE_PAD`], since both schedules are the same size.
#[cfg(all(
    feature = "asm",
    any(
        all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon",
            not(target_feature = "aes"),
            any(
                target_os = "linux",
                target_os = "android",
                target_os = "macos",
                target_os = "ios",
                target_os = "windows"
            )
        ),
        all(
            target_arch = "x86_64",
            not(target_env = "sgx"),
            not(all(
                target_feature = "aes",
                target_feature = "pclmulqdq",
                target_feature = "sse4.1"
            ))
        )
    )
))]
const BITSLICED_PAD: usize = size_of::<Aes>() + HARDWARE_PAD;

#[cfg(all(
    feature = "asm",
    any(
        all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon",
            not(target_feature = "aes"),
            any(
                target_os = "linux",
                target_os = "android",
                target_os = "macos",
                target_os = "ios",
                target_os = "windows"
            )
        ),
        all(
            target_arch = "x86_64",
            not(target_env = "sgx"),
            not(all(
                target_feature = "aes",
                target_feature = "pclmulqdq",
                target_feature = "sse4.1"
            ))
        )
    )
))]
mod detected {
    use super::{BITSLICED_PAD, Bitsliced, Detected, Engine, EngineInternalTrait, Hardware};
    use crate::aes::bitslice::Block;
    use crate::aes::engine_cap::detect;
    use crate::aes::{AES128Params, AES192Params, AES256Params, AESParams};
    use bouncycastle_core::errors::SymmetricCipherError;

    // Written out rather than derived, for the reason `Bitsliced`'s is.
    impl<P: AESParams> Clone for Detected<P> {
        fn clone(&self) -> Self {
            match self {
                Self::Hardware(e) => Self::Hardware(e.clone()),
                Self::Bitsliced(e, _) => Self::Bitsliced(e.clone(), [0; BITSLICED_PAD]),
            }
        }
    }

    // Which variant a key expanded into depends on the CPU, never on the key, so the match says
    // nothing about the key; the engines' own equality is constant-time.
    impl<P: AESParams> PartialEq for Detected<P> {
        fn eq(&self, other: &Self) -> bool {
            match (self, other) {
                (Self::Hardware(a), Self::Hardware(b)) => a == b,
                (Self::Bitsliced(a, _), Self::Bitsliced(b, _)) => a == b,
                _ => false,
            }
        }
    }

    impl<P: AESParams> Eq for Detected<P> {}

    const _: () = Detected::<AES128Params>::NO_PADDING;
    const _: () = Detected::<AES192Params>::NO_PADDING;
    const _: () = Detected::<AES256Params>::NO_PADDING;

    impl<P: AESParams> Detected<P> {
        /// The 32-bit discriminant, then either variant's fields with nothing between or after
        /// them, and an alignment of four; evaluated for each key size by the `const _` items below.
        // rustc 1.88 does not count a use from a `const _` item.
        #[allow(dead_code)]
        const NO_PADDING: () = assert!(
            size_of::<Self>() == size_of::<u32>() + size_of::<Hardware<P>>()
                && size_of::<Self>()
                    == size_of::<u32>() + size_of::<Bitsliced<P>>() + BITSLICED_PAD
                && align_of::<Self>() == 4,
            "Detected has padding"
        );
    }

    impl<P: AESParams> Engine<P> for Detected<P> {}

    impl<P: AESParams> EngineInternalTrait<P> for Detected<P> {
        fn expand(key: &P::Key) -> Result<Self, SymmetricCipherError> {
            match detect() {
                Some(cx) => Ok(Self::Hardware(Hardware::new(cx, key))),
                // Without a proof for want of the instructions or under the portable cap; where
                // the environment's cap was refused, the bit-sliced engine refuses.
                None => Ok(Self::Bitsliced(Bitsliced::expand(key)?, [0; BITSLICED_PAD])),
            }
        }
        /// It is the default engine wherever it is an engine.
        #[cfg(feature = "fips")]
        fn in_use() -> bool {
            true
        }
        #[cfg(feature = "fips")]
        fn tiers() -> usize {
            detect().map_or(1, Hardware::<P>::tiers_of)
        }
        #[cfg(feature = "fips")]
        fn expand_at_tier(key: &P::Key, tier: usize) -> Result<Self, SymmetricCipherError> {
            match detect() {
                Some(cx) => cx
                    .each_tier()
                    .nth(tier)
                    .map(|cx| Self::Hardware(Hardware::new(cx, key)))
                    .ok_or(super::NO_SUCH_TIER),
                None if tier == 0 => Self::expand(key),
                None => Err(super::NO_SUCH_TIER),
            }
        }
        fn encrypt_block(&self, block: &mut Block) {
            match self {
                Self::Hardware(e) => e.encrypt_blocks(core::array::from_mut(block)),
                Self::Bitsliced(e, _) => e.encrypt_block(block),
            }
        }
        fn decrypt_block(&self, block: &mut Block) {
            match self {
                Self::Hardware(e) => e.decrypt_blocks(core::array::from_mut(block)),
                Self::Bitsliced(e, _) => e.decrypt_block(block),
            }
        }
        fn encrypt_2blocks(&self, blocks: &mut [Block; 2]) {
            match self {
                Self::Hardware(e) => e.encrypt_blocks(blocks),
                Self::Bitsliced(e, _) => e.encrypt_2blocks(blocks),
            }
        }
        fn decrypt_2blocks(&self, blocks: &mut [Block; 2]) {
            match self {
                Self::Hardware(e) => e.decrypt_blocks(blocks),
                Self::Bitsliced(e, _) => e.decrypt_2blocks(blocks),
            }
        }
        fn encrypt_4blocks(&self, blocks: &mut [Block; 4]) {
            match self {
                Self::Hardware(e) => e.encrypt_blocks(blocks),
                Self::Bitsliced(e, _) => e.encrypt_4blocks(blocks),
            }
        }
        fn decrypt_4blocks(&self, blocks: &mut [Block; 4]) {
            match self {
                Self::Hardware(e) => e.decrypt_blocks(blocks),
                Self::Bitsliced(e, _) => e.decrypt_4blocks(blocks),
            }
        }
        fn encrypt_8blocks(&self, blocks: &mut [Block; 8]) {
            match self {
                Self::Hardware(e) => e.encrypt_blocks(blocks),
                Self::Bitsliced(e, _) => e.encrypt_8blocks(blocks),
            }
        }
        fn decrypt_8blocks(&self, blocks: &mut [Block; 8]) {
            match self {
                Self::Hardware(e) => e.decrypt_blocks(blocks),
                Self::Bitsliced(e, _) => e.decrypt_8blocks(blocks),
            }
        }
        fn encrypt_16blocks(&self, blocks: &mut [Block; 16]) {
            match self {
                Self::Hardware(e) => e.encrypt_blocks(blocks),
                Self::Bitsliced(e, _) => e.encrypt_16blocks(blocks),
            }
        }
        fn decrypt_16blocks(&self, blocks: &mut [Block; 16]) {
            match self {
                Self::Hardware(e) => e.decrypt_blocks(blocks),
                Self::Bitsliced(e, _) => e.decrypt_16blocks(blocks),
            }
        }
        fn gcm_round_keys(&self) -> Option<crate::modes::gcm::GCMRoundKeys<'_>> {
            match self {
                Self::Hardware(e) => Some(e.gcm_keys()),
                Self::Bitsliced(..) => None,
            }
        }
    }
}
