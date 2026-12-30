//! Implements CTR_DRBG (Deterministic Random Bit Generator) from NIST SP 800-90A Rev. 1,
//! Section 10.2.1, over AES, with and without the derivation function (`Block_Cipher_df`, Section
//! 10.3.2), checked against the CAVP `CTR_DRBG.rsp` vectors in `tests/`. The counter field is the
//! whole block (`ctr_len = blocklen`).
//!
//! # Without the derivation function
//!
//! Section 10.2.1: "The use of the derivation function is optional if either an approved RBG or
//! an entropy source provides full entropy output when entropy input is requested by the DRBG
//! mechanism. Otherwise, the derivation function shall be used." The library cannot check that an
//! input has full entropy, and does not assume it of an operating system's RNG, so the `_NoDF`
//! types have no `new_from_os` and no `Default`: the caller seeds them.
//!
//! Their rules are Section 10.2.1.3.1's and Table 3's: the entropy input is exactly `seedlen`
//! bytes, the key length and a block (32, 40 or 48, for AES-128, AES-192 and AES-256), whatever
//! the strength asked for, at instantiation and at a reseed, and has full entropy; there is no
//! nonce; and a personalization string or an additional input is at most `seedlen` bytes. A
//! seed of another length is a [`RNGError::KeyMaterialError`], and a nonce or a longer string an
//! [`RNGError::GenericError`].
//!
//! ```
//! # #[cfg(feature = "std")]
//! let _ = bouncycastle_rng::CTRDRBG_AES256::new_from_os();
//! ```
//! ```compile_fail,E0599
//! let _ = bouncycastle_rng::CTRDRBG_AES256_NoDF::new_from_os();
//! ```
//!
//! # With the derivation function
//!
//! The lengths asked of the entropy input and the nonce are those of
//! [`SP800_90A_DRBG::instantiate`]. What is limited above is the input of one derivation, whose
//! length Section 10.3.2 has "represented as a 32-bit integer": the entropy input, nonce and
//! personalization string together at instantiation, the entropy input and additional input
//! together at a reseed, and the additional input of a request, are each under 2^32 bytes, or
//! the call returns an [`RNGError::GenericError`].
//!
//! With the `fips` feature it has a FIPS 140-3 self-test of its own, `ctr_drbg_self_test`, which
//! every constructor waits for; see [the `fips` feature](crate#the-fips-feature).

// This is here cause CTRDRBG80090AParams is private on purpose so that people can't instantiate new parameter sets other than the ones prescribed by NIST.
#![allow(private_bounds)]

use crate::hazmat::NewUninitialized;
use crate::{MIN_NONCE_LEN, SP800_90A_DRBG};

use bouncycastle_core::errors::{KeyMaterialError, RNGError, SymmetricCipherError};
use bouncycastle_core::hazmat::{BlockPermutation, KeyExpansion, do_hazardous_operations};
#[cfg(feature = "std")]
use bouncycastle_core::key_material::KeyMaterial512;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{Algorithm, RNG};
use bouncycastle_symmetric::aes::hazmat::{AES128Internal, AES192Internal, AES256Internal};
use bouncycastle_utils::stack_wipe::in_wiped_frame;
use bouncycastle_utils::{min, secret::Secret};

use core::fmt::{Display, Formatter};

/// `blocklen`, in bytes, of AES (SP 800-90A Rev. 1 Table 3).
const BLOCK_LEN: usize = 16;
/// The largest `keylen`, in bytes: the backing array for `Key` is used as `[..KEY_LEN]`, since
/// stable Rust cannot size it by an associated constant.
const LARGEST_KEY_LEN: usize = 32;
/// The largest `seedlen`, in blocks: 384 bits, with AES-256.
const LARGEST_SEED_BLOCKS: usize = 3;
/// The largest `seedlen`, in bytes. As [`LARGEST_KEY_LEN`], used as `[..SEED_LEN]`.
const LARGEST_SEED_LEN: usize = LARGEST_SEED_BLOCKS * BLOCK_LEN;

/// `max_number_of_bits_per_request`, in bytes: 2^19 bits (Table 3, where B is far larger with a
/// 128-bit counter field).
const MAX_BYTES_PER_REQUEST: u64 = (1u64 << 19) / 8;
/// `reseed_interval`: 2^48 requests (Table 3).
const RESEED_INTERVAL: u64 = 1u64 << 48;
/// The longest `input_string` of `Block_Cipher_df`, in bytes: its length "shall be represented as
/// a 32-bit integer" (Section 10.3.2 step 2). Table 3 allows each input 2^35 bits, one byte more,
/// but every input goes through the derivation function, together with those it is concatenated
/// with.
const MAX_DF_INPUT_LEN: u64 = u32::MAX as u64;

/// How much stack below instantiate, reseed and generate is overwritten when each returns, in
/// 64-bit words. Each expands AES keys (Key, and the two of a derivation), and an expansion
/// leaves its schedule, with Key beside it, in the frames it was built and returned through.
/// Sized by measurement: the least that leaves nothing, by
/// `dev_scripts/check_symmetric_stack.sh` with the wipe's margin taken out, was 381 words in the
/// x86-64 release build with `fips` on rustc 1.101 (379 on 1.88, 345 on 1.100), on the portable
/// AES engine, and 309 without `fips` (295 on 1.88). This is a quarter more than the largest.
const WIPED_STACK_WORDS: usize = 480;

/// The block cipher of a CTR_DRBG.
trait DRBGCipher: BlockPermutation<BLOCK_LEN> {
    /// `keylen`, in bytes.
    const KEY_LEN: usize;
    /// `seedlen = outlen + keylen`, in bytes (Table 3).
    const SEED_LEN: usize = BLOCK_LEN + Self::KEY_LEN;

    /// Expands the first `KEY_LEN` bytes of `key`.
    fn expand(key: &[u8]) -> Result<Self, RNGError>;
}

impl DRBGCipher for AES128Internal {
    const KEY_LEN: usize = 16;
    fn expand(key: &[u8]) -> Result<Self, RNGError> {
        expand_key::<Self, 16>(key)
    }
}

impl DRBGCipher for AES192Internal {
    const KEY_LEN: usize = 24;
    fn expand(key: &[u8]) -> Result<Self, RNGError> {
        expand_key::<Self, 24>(key)
    }
}

impl DRBGCipher for AES256Internal {
    const KEY_LEN: usize = 32;
    fn expand(key: &[u8]) -> Result<Self, RNGError> {
        expand_key::<Self, 32>(key)
    }
}

// By not making this pub, nobody else should be able to impl it;
// ie the structs defined below will be the only allowed ones.
trait CTRDRBG80090AParams {
    type Cipher: DRBGCipher;
    /// Whether the derivation function is used.
    const USE_DF: bool;
}

/// The parameters that may be seeded from the operating system: those with the derivation
/// function (see the module docs).
#[cfg(feature = "std")]
trait OSSeeded: CTRDRBG80090AParams {}

/// The parameters for CTR_DRBG with AES-128 and the derivation function.
#[allow(non_camel_case_types)]
pub struct CTRDRBG80090AParams_AES128 {}
impl CTRDRBG80090AParams for CTRDRBG80090AParams_AES128 {
    type Cipher = AES128Internal;
    const USE_DF: bool = true;
}
#[cfg(feature = "std")]
impl OSSeeded for CTRDRBG80090AParams_AES128 {}

/// The parameters for CTR_DRBG with AES-192 and the derivation function.
#[allow(non_camel_case_types)]
pub struct CTRDRBG80090AParams_AES192 {}
impl CTRDRBG80090AParams for CTRDRBG80090AParams_AES192 {
    type Cipher = AES192Internal;
    const USE_DF: bool = true;
}
#[cfg(feature = "std")]
impl OSSeeded for CTRDRBG80090AParams_AES192 {}

/// The parameters for CTR_DRBG with AES-256 and the derivation function.
#[allow(non_camel_case_types)]
pub struct CTRDRBG80090AParams_AES256 {}
impl CTRDRBG80090AParams for CTRDRBG80090AParams_AES256 {
    type Cipher = AES256Internal;
    const USE_DF: bool = true;
}
#[cfg(feature = "std")]
impl OSSeeded for CTRDRBG80090AParams_AES256 {}

/// The parameters for CTR_DRBG with AES-128 and no derivation function.
#[allow(non_camel_case_types)]
pub struct CTRDRBG80090AParams_AES128_NoDF {}
impl CTRDRBG80090AParams for CTRDRBG80090AParams_AES128_NoDF {
    type Cipher = AES128Internal;
    const USE_DF: bool = false;
}

/// The parameters for CTR_DRBG with AES-192 and no derivation function.
#[allow(non_camel_case_types)]
pub struct CTRDRBG80090AParams_AES192_NoDF {}
impl CTRDRBG80090AParams for CTRDRBG80090AParams_AES192_NoDF {
    type Cipher = AES192Internal;
    const USE_DF: bool = false;
}

/// The parameters for CTR_DRBG with AES-256 and no derivation function.
#[allow(non_camel_case_types)]
pub struct CTRDRBG80090AParams_AES256_NoDF {}
impl CTRDRBG80090AParams for CTRDRBG80090AParams_AES256_NoDF {
    type Cipher = AES256Internal;
    const USE_DF: bool = false;
}

#[allow(private_bounds)]
/// Implementation of the CTR_DRBG algorithm as specified in NIST SP 800-90Ar1.
pub struct CTRDRBG80090A<H: CTRDRBG80090AParams> {
    _phantom: core::marker::PhantomData<H>,
    state: WorkingState,
    admin_info: AdministrativeInfo,
}

/// Section 10.2.1.1: the working state.
struct WorkingState {
    /// "The value V of blocklen bits, which is updated each time another blocklen bits of output
    /// are produced." Held as the big-endian integer the counter is.
    v: Secret<u128>,
    /// "The keylen-bit Key, which is updated whenever a predetermined number of output blocks are
    /// generated."
    key: Secret<[u8; LARGEST_KEY_LEN]>,

    /// "A counter (reseed_counter) that indicates the number of requests for pseudorandom bits
    /// since instantiation or reseeding."
    reseed_counter: Secret<u64>,
}

struct AdministrativeInfo {
    strength: SecurityStrength,
    instantiated: bool,
}

/// Explicit implementation of Display that prevents auto-generated ones from accidentally leaking secrets.
impl Display for WorkingState {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        write!(f, "CTRDRBG80090A::WorkingState")
    }
}

/// The constructors that seed from the operating system; without the `std` feature there are
/// none, and a DRBG is made by [`NewUninitialized`] and seeded by [`SP800_90A_DRBG::instantiate`].
#[cfg(feature = "std")]
impl<H: OSSeeded> CTRDRBG80090A<H> {
    /// Creates a new instance using the local OS RNG as a source of seed entropy.
    ///
    /// Only the types that use the derivation function have it (see the
    /// [module docs](crate::ctr_drbg80090a)).
    ///
    /// # Panics
    /// If the operating system's RNG fails, or if `BC_AES_ENGINE` names an AES engine that cannot
    /// run here (`bouncycastle_symmetric::aes::set_engine_cap`). With the `fips` feature, also if
    /// the CTR_DRBG self-test (`ctr_drbg_self_test`), or that of AES, fails or has failed, or the
    /// module is in the FIPS 140-3 error state; the gate of
    /// [`NewUninitialized::new_uninitialized`] is asked before any entropy is drawn.
    /// `bouncycastle_fips::power_on_self_tests()` at startup reports a failure as an `Err`
    /// instead; see [the `fips` feature](crate#the-fips-feature).
    pub fn new_from_os() -> Self {
        // First, so that with the `fips` feature its gate is asked before any entropy is drawn.
        let mut rng = Self::new_uninitialized();
        let ss = max_security_strength::<H>();
        // Twice the strength: with an empty nonce the entropy input carries at least 3/2 of it.
        let seed_len = 2 * ss.as_int() as usize / 8;
        let mut seed = KeyMaterial512::new();
        do_hazardous_operations(&mut seed, |seed| {
            seed.set_key_type(KeyType::Seed).unwrap();
            getrandom::fill(&mut seed.ref_to_bytes_mut().unwrap()[..seed_len]).unwrap();
            seed.set_key_len(seed_len).unwrap();
            seed.set_security_strength(ss).unwrap();
            Ok(())
        })
        .unwrap();

        rng.instantiate(false, seed, &KeyMaterial512::new(), "new_from_os".as_bytes(), ss).unwrap();
        rng
    }
}

impl<H: CTRDRBG80090AParams> NewUninitialized for CTRDRBG80090A<H> {
    /// The state is all zeros and `instantiated` is false, so every output method refuses until
    /// [`SP800_90A_DRBG::instantiate`] has run.
    ///
    /// With the `fips` feature, every constructor comes through here.
    ///
    /// # Panics
    /// With the `fips` feature, if the CTR_DRBG self-test (`ctr_drbg_self_test`) fails or has
    /// failed, the module is in the FIPS 140-3 error state, or `BC_AES_ENGINE` names an AES engine
    /// that cannot run here. The first CTR_DRBG created runs the self-test if it has not run (see
    /// the crate docs). `bouncycastle_fips::power_on_self_tests()` at startup reports a failure as
    /// an `Err` instead; see [the `fips` feature](crate#the-fips-feature).
    fn new_uninitialized() -> Self {
        #[cfg(feature = "fips")]
        crate::ctr_drbg_self_test::require_passed();
        Self::new_uninitialized_ungated()
    }
}

impl<H: CTRDRBG80090AParams> CTRDRBG80090A<H> {
    /// [`NewUninitialized::new_uninitialized`] without the FIPS 140-3 gate, for the self-test's
    /// DRBGs only.
    pub(crate) fn new_uninitialized_ungated() -> Self {
        Self {
            _phantom: core::marker::PhantomData,
            state: WorkingState {
                v: Secret::new(),
                key: Secret::new(),
                reseed_counter: Secret::new(),
            },
            admin_info: AdministrativeInfo {
                strength: max_security_strength::<H>(),
                instantiated: false,
            },
        }
    }
}

#[cfg(feature = "std")]
impl<H: OSSeeded> Default for CTRDRBG80090A<H> {
    /// Creates a new instance using the local OS RNG as a source of seed entropy.
    /// Alias for [`CTRDRBG80090A::new_from_os`].
    ///
    /// # Panics
    /// As [`CTRDRBG80090A::new_from_os`].
    fn default() -> Self {
        Self::new_from_os()
    }
}

impl<H: CTRDRBG80090AParams> CTRDRBG80090A<H> {
    /// Steps 2 to 6 of the generate process, whose limits have been checked.
    fn generate_checked(
        &mut self,
        additional_input: &[u8],
        out: &mut [u8],
    ) -> Result<(), RNGError> {
        // 2. If (additional_input ≠ Null), then
        //    additional_input = additional_input || 0^(seedlen - temp), or with the derivation
        //    function additional_input = Block_Cipher_df (additional_input, seedlen).
        //    (Key, V) = CTR_DRBG_Update (additional_input, Key, V).
        //    Else additional_input = 0^seedlen.
        let mut provided_data = Secret::new();
        if !additional_input.is_empty() {
            to_seedlen::<H>([additional_input, &[], &[]], &mut provided_data)?;
            ctr_drbg_update::<H::Cipher>(&mut self.state, &provided_data)?;
        }

        // 3. temp = Null.
        // 4. While (len (temp) < requested_number_of_bits) do:
        //   4.1 V = (V+1) mod 2^blocklen.
        //   4.2 output_block = Block_Encrypt (Key, V).
        //   4.3 temp = temp || output_block.
        // 5. returned_bits = leftmost (temp, requested_number_of_bits).
        output_blocks::<H::Cipher>(&mut self.state, out)?;

        // 6. (Key, V) = CTR_DRBG_Update (additional_input, Key, V).
        ctr_drbg_update::<H::Cipher>(&mut self.state, &provided_data)
    }
}

impl<H: CTRDRBG80090AParams> SP800_90A_DRBG for CTRDRBG80090A<H> {
    /// Output:
    /// 1. initial_working_state: The initial values for V, Key, and reseed_counter (see Section 10.2.1.1).
    ///
    /// With the `fips` feature it also returns `RNGError::SelfTestNotPassed` if AES's own
    /// gate refuses the key.
    fn instantiate(
        &mut self,
        prediction_resistance: bool,
        seed: impl KeyMaterialTrait,
        nonce: &impl KeyMaterialTrait,
        personalization_string: &[u8],
        security_strength: SecurityStrength,
    ) -> Result<(), RNGError> {
        // FIPS 140-3: no seed is taken in the error state, asked before any argument is looked
        // at.
        #[cfg(feature = "fips")]
        bouncycastle_core::fips::assert_operational(
            bouncycastle_core::fips::SelfTestedAlgorithm::CTR_DRBG,
        );

        if self.admin_info.instantiated {
            return Err(RNGError::GenericError(
                "This DRBG instance has already been instantiated.",
            ));
        }

        // Section 9.1, Instantiate Process step 2: "If prediction_resistance_flag is set, and
        // prediction resistance is not supported, then return (ERROR_FLAG, Invalid)."
        if prediction_resistance {
            return Err(RNGError::GenericError(
                "Prediction resistance is not supported by this DRBG instance.",
            ));
        }

        // Section 9.1, Instantiate Process step 4: "Set security_strength to the lowest security
        // strength greater than or equal to requested_instantiation_security_strength from the
        // set {112, 128, 192, 256}." The length checks below are against this strength.
        let security_strength = if security_strength < SecurityStrength::_112bit {
            SecurityStrength::_112bit
        } else {
            security_strength
        };
        if security_strength > max_security_strength::<H>() {
            Err(KeyMaterialError::SecurityStrength(
                "Requested security strength exceeds the maximum strength that this DRBG instance can provide.",
            ))?;
        }
        check_seed::<H, _>(&seed, &security_strength)?;
        check_nonce::<H>(seed.key_len(), nonce.key_len(), &security_strength)?;
        check_other_input::<H>(personalization_string)?;

        // CTR_DRBG Instantiate Process (Section 10.2.1.3.2, with the derivation function):
        // 1. seed_material = entropy_input || nonce || personalization_string.
        // 2. seed_material = df (seed_material, seedlen).
        // Section 10.2.1.3.1, without it: steps 1 and 2 pad personalization_string with zeros, and
        // 3. seed_material = entropy_input ⊕ personalization_string.
        let state = &mut self.state;
        in_wiped_frame::<WIPED_STACK_WORDS, _>(|| {
            let mut seed_material = Secret::new();
            to_seedlen::<H>(
                [seed.ref_to_bytes(), nonce.ref_to_bytes(), personalization_string],
                &mut seed_material,
            )?;

            // Key = 0^keylen.
            // V = 0^blocklen.
            state.key.fill(0);
            *state.v = 0;

            // (Key, V) = CTR_DRBG_Update (seed_material, Key, V).
            ctr_drbg_update::<H::Cipher>(state, &seed_material)
        })?;

        // reseed_counter = 1.
        *self.state.reseed_counter = 1;
        self.admin_info.strength = security_strength;
        self.admin_info.instantiated = true;

        // Return (V, Key, reseed_counter).
        Ok(())
    }

    fn reseed<K: KeyMaterialTrait + ?Sized>(
        &mut self,
        seed: &K,
        additional_input: &[u8],
    ) -> Result<(), RNGError> {
        // FIPS 140-3: no seed is taken in the error state, asked before any argument is looked
        // at.
        #[cfg(feature = "fips")]
        bouncycastle_core::fips::assert_operational(
            bouncycastle_core::fips::SelfTestedAlgorithm::CTR_DRBG,
        );

        if !self.admin_info.instantiated {
            return Err(RNGError::Uninitialized);
        }
        check_seed::<H, _>(seed, &self.admin_info.strength)?;
        check_other_input::<H>(additional_input)?;

        // CTR_DRBG Reseed Process (Section 10.2.1.4.2, with the derivation function):
        // 1. seed_material = entropy_input || additional_input.
        // 2. seed_material = df (seed_material, seedlen).
        // Section 10.2.1.4.1, without it: steps 1 and 2 pad additional_input with zeros, and
        // 3. seed_material = entropy_input ⊕ additional_input.
        let state = &mut self.state;
        in_wiped_frame::<WIPED_STACK_WORDS, _>(|| {
            let mut seed_material = Secret::new();
            to_seedlen::<H>([seed.ref_to_bytes(), additional_input, &[]], &mut seed_material)?;

            // (Key, V) = CTR_DRBG_Update (seed_material, Key, V).
            ctr_drbg_update::<H::Cipher>(state, &seed_material)
        })?;

        // reseed_counter = 1.
        *self.state.reseed_counter = 1;

        // Return (V, Key, reseed_counter).
        Ok(())
    }

    fn generate_out(&mut self, additional_input: &[u8], out: &mut [u8]) -> Result<usize, RNGError> {
        // CTR_DRBG Generate Process (Sections 10.2.1.5.1 and 10.2.1.5.2):
        // 1. If reseed_counter > reseed_interval, then return an indication that a reseed is required.
        // 2. to 6. are in generate_checked.
        // 7. reseed_counter = reseed_counter + 1.
        // 8. Return (SUCCESS, returned_bits, Key, V, reseed_counter).

        // Before any check, so that an error leaves no stale bytes in `out`.
        out.fill(0);

        // Every output of the DRBG comes through here; in the FIPS 140-3 error state none does.
        // A panic, as the module's other existing workers give: the error is the module's, not
        // this call's.
        #[cfg(feature = "fips")]
        bouncycastle_core::fips::assert_operational(
            bouncycastle_core::fips::SelfTestedAlgorithm::CTR_DRBG,
        );

        if !self.admin_info.instantiated {
            return Err(RNGError::Uninitialized);
        }
        if out.len() as u64 > MAX_BYTES_PER_REQUEST {
            return Err(RNGError::GenericError(
                "Requested number of bytes exceeds the maximum per request allowed by the DRBG instance",
            ));
        }
        check_other_input::<H>(additional_input)?;

        // 1. If reseed_counter > reseed_interval, then return an indication that a reseed is required.
        if *self.state.reseed_counter > RESEED_INTERVAL {
            return Err(RNGError::ReseedRequired);
        }

        // 2. to 6. An error here is a refusal by AES, which may come after some blocks were
        // written.
        if let Err(e) =
            in_wiped_frame::<WIPED_STACK_WORDS, _>(|| self.generate_checked(additional_input, out))
        {
            out.fill(0);
            return Err(e);
        }

        // 7. reseed_counter = reseed_counter + 1.
        *self.state.reseed_counter += 1;

        // 8. Return (SUCCESS, returned_bits, Key, V, reseed_counter).
        Ok(out.len())
    }

    fn generate_keymaterial_out<K: KeyMaterialTrait + ?Sized>(
        &mut self,
        additional_input: &[u8],
        out: &mut K,
    ) -> Result<usize, RNGError> {
        let mut ret: Result<usize, RNGError> = Ok(0);
        do_hazardous_operations(out, |out| {
            let out_ref = out.ref_to_bytes_mut()?;
            ret = self.generate_out(additional_input, out_ref);
            Ok(())
        })?;

        let bytes_written = ret?;

        do_hazardous_operations(out, |out| {
            out.set_key_len(bytes_written)?;
            out.set_key_type(KeyType::CryptographicRandom)?;
            let new_security_strength =
                *min(&self.admin_info.strength, &SecurityStrength::from_bits(bytes_written * 8));
            out.set_security_strength(new_security_strength)?;
            Ok(())
        })?;
        Ok(bytes_written)
    }
}

impl<H: CTRDRBG80090AParams> RNG for CTRDRBG80090A<H> {
    fn next_int(&mut self) -> Result<u32, RNGError> {
        let mut out = [0u8; 4];
        self.generate_out("next_int".as_bytes(), &mut out)?;
        Ok(u32::from_le_bytes(out))
    }

    fn next_bytes_out(&mut self, out: &mut [u8]) -> Result<usize, RNGError> {
        self.generate_out("next_bytes_out".as_bytes(), out)
    }

    fn fill_keymaterial_out(&mut self, out: &mut dyn KeyMaterialTrait) -> Result<usize, RNGError> {
        self.generate_keymaterial_out("fill_keymaterial".as_bytes(), out)
    }

    fn security_strength(&self) -> SecurityStrength {
        self.admin_info.strength
    }
}

/*** Internal Helper Functions ***/

/// `highest_supported_security_strength`: the cipher's, its key length.
fn max_security_strength<H: CTRDRBG80090AParams>() -> SecurityStrength {
    <H::Cipher as Algorithm>::MAX_SECURITY_STRENGTH
}

/// The checks on an entropy input, at instantiation and at a reseed, for a DRBG of `strength`.
/// The seed's own SecurityStrength field is not checked on purpose: it is assumed to be pure
/// entropy that no algorithm has touched yet.
fn check_seed<H: CTRDRBG80090AParams, K: KeyMaterialTrait + ?Sized>(
    seed: &K,
    strength: &SecurityStrength,
) -> Result<(), RNGError> {
    if seed.key_type() != KeyType::Seed {
        Err(KeyMaterialError::InvalidKeyType("RNG seed must be KeyType::Seed"))?;
    }
    if !H::USE_DF {
        // Table 3: the minimum and the maximum entropy input length are both seedlen, whatever
        // the strength.
        if seed.key_len() != H::Cipher::SEED_LEN {
            Err(KeyMaterialError::InvalidLength)?;
        }
        return Ok(());
    }
    if seed.key_len() < strength.as_int() as usize / 8 {
        Err(KeyMaterialError::SecurityStrength(
            "Provided seed must have a length that matches or exceeds the DRBG security strength.",
        ))?;
    }
    if seed.key_len() as u64 > MAX_DF_INPUT_LEN {
        Err(KeyMaterialError::SecurityStrength("Provided seed exceeds the maximum seed length."))?;
    }
    Ok(())
}

/// The checks on a nonce of `nonce_len` bytes, given with a seed of `seed_len`.
fn check_nonce<H: CTRDRBG80090AParams>(
    seed_len: usize,
    nonce_len: usize,
    strength: &SecurityStrength,
) -> Result<(), RNGError> {
    if !H::USE_DF {
        // Section 10.2.1.3.1: "full-entropy input is required, and a nonce is not used".
        if nonce_len != 0 {
            return Err(RNGError::GenericError(
                "A CTR_DRBG without the derivation function takes no nonce.",
            ));
        }
        return Ok(());
    }
    // Section 10.2.1.3.2: "a nonce is required". Section 9.1, instantiate parameter 2, allows its
    // entropy to come with the entropy input instead, the strength asked of that input "increased
    // by at least ½ security_strength".
    if nonce_len == 0 {
        if seed_len * 16 < strength.as_int() as usize * 3 {
            Err(KeyMaterialError::SecurityStrength(
                "Without a nonce, the seed must be at least 3/2 of the DRBG security strength.",
            ))?;
        }
    } else if nonce_len < MIN_NONCE_LEN {
        Err(KeyMaterialError::SecurityStrength(
            "A nonce must be at least MIN_NONCE_LEN (8) bytes.",
        ))?;
    }
    Ok(())
}

/// The limit on a personalization string or additional input (Table 3): seedlen without the
/// derivation function. With it the limit is on all that goes into one derivation, which
/// [`block_cipher_df`] checks.
fn check_other_input<H: CTRDRBG80090AParams>(input: &[u8]) -> Result<(), RNGError> {
    if !H::USE_DF && input.len() > H::Cipher::SEED_LEN {
        return Err(RNGError::GenericError(
            "Without the derivation function, a personalization string or additional input is at most seedlen bits.",
        ));
    }
    Ok(())
}

/// `key_material = key[..KEY_LEN]`, typed as a cipher key that claims no strength: it is Key, whose
/// strength is the instantiation's and is all zero to begin with, or a key of the derivation
/// function, the first of which is public. Only the hazardous form types an all-zero key.
fn set_cipher_key<const KEY_LEN: usize>(
    key_material: &mut KeyMaterial<KEY_LEN>,
    key: &[u8],
) -> Result<(), KeyMaterialError> {
    do_hazardous_operations(key_material, |k| {
        k.set_bytes_as_type(&key[..KEY_LEN], KeyType::SymmetricCipherKey)?;
        k.set_security_strength(SecurityStrength::None)
    })
}

/// `key[..KEY_LEN]` as an AES key. The strength check is skipped: the key claims none
/// ([`set_cipher_key`]), and the permutation keeps no label.
fn expand_key<C: KeyExpansion<KEY_LEN>, const KEY_LEN: usize>(key: &[u8]) -> Result<C, RNGError> {
    let mut key_material = KeyMaterial::<KEY_LEN>::new();
    set_cipher_key(&mut key_material, key)?;
    C::new_allow_weak(&key_material).map_err(|e| match e {
        SymmetricCipherError::KeyMaterialError(e) => RNGError::KeyMaterialError(e),
        #[cfg(feature = "fips")]
        SymmetricCipherError::SelfTestNotPassed(status) => RNGError::SelfTestNotPassed(status),
        SymmetricCipherError::EngineUnavailable => {
            RNGError::GenericError("BC_AES_ENGINE names an AES engine that cannot run here")
        }
        _ => RNGError::GenericError("AES refused the DRBG's key"),
    })
}

/// Fills `blocks` with successive values of `V = (V+1) mod 2^blocklen; Block_Encrypt (Key, V)`.
fn counter_blocks<C: DRBGCipher>(cipher: &C, v: &mut u128, blocks: &mut [[u8; BLOCK_LEN]]) {
    for block in blocks.iter_mut() {
        *v = v.wrapping_add(1);
        *block = v.to_be_bytes();
    }
    let (sixteens, rest) = blocks.as_chunks_mut::<16>();
    let (fours, rest) = rest.as_chunks_mut::<4>();
    let (pairs, rest) = rest.as_chunks_mut::<2>();
    sixteens.iter_mut().for_each(|b| cipher.encrypt_16blocks(b));
    fours.iter_mut().for_each(|b| cipher.encrypt_4blocks(b));
    pairs.iter_mut().for_each(|b| cipher.encrypt_2blocks(b));
    rest.iter_mut().for_each(|b| cipher.encrypt_block(b));
}

/// `CTR_DRBG_Update` (Section 10.2.1.2), with the first `seedlen` bytes of `provided_data`. An
/// error, which only the key expansion gives, leaves the state as it was.
fn ctr_drbg_update<C: DRBGCipher>(
    state: &mut WorkingState,
    provided_data: &[u8; LARGEST_SEED_LEN],
) -> Result<(), RNGError> {
    let cipher = C::expand(&*state.key)?;

    // 1. temp = Null.
    // 2. While (len (temp) < seedlen) do
    //   2.1 V = (V+1) mod 2^blocklen.
    //   2.2 output_block = Block_Encrypt (Key, V).
    //   2.3 temp = temp || output_block.
    let mut temp: Secret<[[u8; BLOCK_LEN]; LARGEST_SEED_BLOCKS]> = Secret::new();
    counter_blocks(&cipher, &mut state.v, &mut temp[..C::SEED_LEN.div_ceil(BLOCK_LEN)]);

    // 3. temp = leftmost (temp, seedlen).
    let temp = &mut temp.as_flattened_mut()[..C::SEED_LEN];
    // 4. temp = temp ⊕ provided_data.
    temp.iter_mut().zip(provided_data).for_each(|(t, p)| *t ^= p);
    // 5. Key = leftmost (temp, keylen).
    let (key, v) = temp.split_at(C::KEY_LEN);
    state.key[..C::KEY_LEN].copy_from_slice(key);
    // 6. V = rightmost (temp, blocklen).
    let mut block: Secret<[u8; BLOCK_LEN]> = Secret::new();
    block.copy_from_slice(v);
    *state.v = u128::from_be_bytes(*block);
    // 7. Return (Key, V).
    Ok(())
}

/// Steps 3 to 5 of the generate process (Section 10.2.1.5): fills `out` with successive output
/// blocks, the last one truncated. An empty `out` leaves `V` as it is.
fn output_blocks<C: DRBGCipher>(state: &mut WorkingState, out: &mut [u8]) -> Result<(), RNGError> {
    let cipher = C::expand(&*state.key)?;
    // Not in `out` itself: with `fips` a block call can panic, and would leave values of V there.
    let mut blocks: Secret<[[u8; BLOCK_LEN]; 16]> = Secret::new();
    for chunk in out.chunks_mut(16 * BLOCK_LEN) {
        counter_blocks(&cipher, &mut state.v, &mut blocks[..chunk.len().div_ceil(BLOCK_LEN)]);
        chunk.copy_from_slice(&blocks.as_flattened()[..chunk.len()]);
    }
    Ok(())
}

/// Fills the first `seedlen` bytes of `out`, which is all zero, from the parts of an input string,
/// an unused part being empty: `Block_Cipher_df` of their concatenation or, without the derivation
/// function, the XOR of the parts, each padded with zeros to `seedlen`. In that case none is longer
/// (`check_seed`, `check_nonce`, `check_other_input`).
fn to_seedlen<H: CTRDRBG80090AParams>(
    input: [&[u8]; 3],
    out: &mut [u8; LARGEST_SEED_LEN],
) -> Result<(), RNGError> {
    if H::USE_DF {
        return block_cipher_df::<H::Cipher>(input, out);
    }
    for part in input {
        out.iter_mut().zip(part).for_each(|(o, p)| *o ^= p);
    }
    Ok(())
}

/// `Block_Cipher_df` (Section 10.3.2), with `input_string` the concatenation of the parts of
/// `input` and `seedlen` the number of bits to return, into the front of `out`.
fn block_cipher_df<C: DRBGCipher>(
    input: [&[u8]; 3],
    out: &mut [u8; LARGEST_SEED_LEN],
) -> Result<(), RNGError> {
    // 2. L = len (input_string)/8, a 32-bit integer.
    // 3. N = number_of_bits_to_return/8, a 32-bit integer.
    let l = df_input_len(input.map(|part| part.len() as u64))?;
    let n = C::SEED_LEN as u32;

    // 8. K = leftmost (0x00010203...1D1E1F, keylen).
    let k: [u8; LARGEST_KEY_LEN] = core::array::from_fn(|i| i as u8);
    let cipher = C::expand(&k)?;

    // 6. temp = the Null string.
    // 7. i = 0, a 32-bit integer.
    // 9. While len (temp) < keylen + outlen, do
    let mut temp: Secret<[[u8; BLOCK_LEN]; LARGEST_SEED_BLOCKS]> = Secret::new();
    let blocks = &mut temp[..C::SEED_LEN.div_ceil(BLOCK_LEN)];
    for (i, chaining_value) in (0u32..).zip(blocks) {
        // 9.1 IV = i || 0^(outlen - len (i)).
        // 9.2 temp = temp || BCC (K, (IV || S)), where by steps 4 and 5
        //     S = L || N || input_string || 0x80, padded with zeros to a whole block.
        let mut bcc = BCC { cipher: &cipher, chaining_value, filled: 0 };
        bcc.do_update(&i.to_be_bytes());
        bcc.do_update(&[0; BLOCK_LEN - 4]);
        bcc.do_update(&l.to_be_bytes());
        bcc.do_update(&n.to_be_bytes());
        for part in input {
            bcc.do_update(part);
        }
        bcc.do_update(&[0x80]);
        bcc.do_final();
        // 9.3 i = i + 1.
    }

    // 10. K = leftmost (temp, keylen).
    // 11. X = select (temp, keylen+1, keylen+outlen).
    let (k, x) = temp.as_flattened()[..C::SEED_LEN].split_at(C::KEY_LEN);
    let cipher = C::expand(k)?;
    let mut block: Secret<[u8; BLOCK_LEN]> = Secret::new();
    block.copy_from_slice(x);

    // 12. temp = the Null string.
    // 13. While len (temp) < number_of_bits_to_return, do
    //   13.1 X = Block_Encrypt (K, X).
    //   13.2 temp = temp || X.
    // 14. requested_bits = leftmost (temp, number_of_bits_to_return).
    for chunk in out[..C::SEED_LEN].chunks_mut(BLOCK_LEN) {
        cipher.encrypt_block(&mut block);
        chunk.copy_from_slice(&block[..chunk.len()]);
    }
    Ok(())
}

/// `L` of [`block_cipher_df`], from the lengths of the parts of the input string.
fn df_input_len(parts: [u64; 3]) -> Result<u32, RNGError> {
    parts
        .into_iter()
        .try_fold(0u64, u64::checked_add)
        .and_then(|len| u32::try_from(len).ok())
        .ok_or(RNGError::GenericError(
            "The seed, nonce and personalization string, or the additional input, exceed the maximum length of the derivation function's input",
        ))
}

/// `BCC (Key, data)` (Section 10.3.3), its data given in pieces.
#[allow(clippy::upper_case_acronyms)]
struct BCC<'a, C> {
    cipher: &'a C,
    /// Zero to begin with (step 1), and the output block at the end.
    chaining_value: &'a mut [u8; BLOCK_LEN],
    /// How many bytes of the current block have been added to `chaining_value`.
    filled: usize,
}

impl<C: DRBGCipher> BCC<'_, C> {
    /// Step 4, for each block completed:
    /// 4.1 input_block = chaining_value ⊕ block_i.
    /// 4.2 chaining_value = Block_Encrypt (Key, input_block).
    fn do_update(&mut self, data: &[u8]) {
        for byte in data {
            self.chaining_value[self.filled] ^= byte;
            self.filled += 1;
            if self.filled == BLOCK_LEN {
                self.cipher.encrypt_block(self.chaining_value);
                self.filled = 0;
            }
        }
    }

    /// Pads a partial block with zeros (Section 10.3.2 step 5) and encrypts it.
    fn do_final(self) {
        if self.filled != 0 {
            self.cipher.encrypt_block(self.chaining_value);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    /// Display does not print the state data.
    #[test]
    fn working_state_display() {
        let state =
            WorkingState { v: Secret::new(), key: Secret::new(), reseed_counter: Secret::new() };
        assert_eq!(format!("{state}"), "CTRDRBG80090A::WorkingState");
    }

    /// Step 1 of the generate process: the request numbered `reseed_interval` is served, the next
    /// one is refused until a reseed, which starts the count again.
    #[test]
    fn a_reseed_is_required_after_the_reseed_interval() {
        fn check<H: CTRDRBG80090AParams>(nonce: &[u8]) {
            let seed =
                || KeyMaterial::<32>::from_bytes_as_type(&[0x5A; 32], KeyType::Seed).unwrap();
            let nonce = KeyMaterial::<32>::from_bytes_as_type(nonce, KeyType::Seed).unwrap();
            let mut drbg = CTRDRBG80090A::<H>::new_uninitialized_ungated();
            drbg.instantiate(false, seed(), &nonce, &[], SecurityStrength::_128bit).unwrap();
            assert_eq!(*drbg.state.reseed_counter, 1);

            // Table 3: reseed_interval is 2^48 requests.
            *drbg.state.reseed_counter = 1u64 << 48;
            let mut out = [0u8; 16];
            assert_eq!(drbg.generate_out(&[], &mut out), Ok(16));
            assert_eq!(*drbg.state.reseed_counter, (1u64 << 48) + 1);

            let mut out = [0xAAu8; 16];
            assert_eq!(drbg.generate_out(&[], &mut out), Err(RNGError::ReseedRequired));
            assert_eq!(out, [0u8; 16]);
            assert_eq!(drbg.next_int(), Err(RNGError::ReseedRequired));

            drbg.reseed(&seed(), &[]).unwrap();
            assert_eq!(*drbg.state.reseed_counter, 1);
            assert_eq!(drbg.generate_out(&[], &mut out), Ok(16));
        }
        check::<CTRDRBG80090AParams_AES128>(&[0x5A; 16]);
        check::<CTRDRBG80090AParams_AES128_NoDF>(&[]);
    }

    /// `V = (V+1) mod 2^blocklen`, over every width the blocks are encrypted at: each block is
    /// the single-block encryption of its own counter, across the wrap.
    #[test]
    fn the_counter_is_the_whole_block_and_wraps() {
        let cipher = <AES128Internal as DRBGCipher>::expand(&[0x5A; 16]).unwrap();
        let start = u128::MAX - 5;
        let mut v = start;
        let mut blocks = [[0u8; BLOCK_LEN]; 23];
        counter_blocks(&cipher, &mut v, &mut blocks);
        assert_eq!(v, 17);
        for (i, block) in (1u128..).zip(blocks) {
            let mut expected = start.wrapping_add(i).to_be_bytes();
            cipher.encrypt_block(&mut expected);
            assert_eq!(block, expected, "block {i}");
        }
    }

    /// `L` is a 32-bit integer (Section 10.3.2 step 2).
    #[test]
    fn the_derivation_function_input_is_under_2_to_the_32_bytes() {
        let max = u64::from(u32::MAX);
        assert_eq!(df_input_len([0, 0, 0]), Ok(0));
        assert_eq!(df_input_len([32, 16, 8]), Ok(56));
        assert_eq!(df_input_len([max - 48, 16, 32]), Ok(u32::MAX));
        for parts in [[max - 48, 16, 33], [max + 1, 0, 0], [0, 0, max + 1], [u64::MAX, 1, 0]] {
            assert!(matches!(df_input_len(parts), Err(RNGError::GenericError(_))));
        }
    }

    /// The key material an AES key is expanded from claims no strength, whatever its length and
    /// whether or not it is all zero.
    #[test]
    fn a_cipher_key_claims_no_strength() {
        for key in [[0x5A; LARGEST_KEY_LEN], [0; LARGEST_KEY_LEN]] {
            let mut key_material = KeyMaterial::<32>::new();
            set_cipher_key(&mut key_material, &key).unwrap();
            assert_eq!(key_material.key_type(), KeyType::SymmetricCipherKey);
            assert_eq!(key_material.security_strength(), SecurityStrength::None);
            assert_eq!(key_material.ref_to_bytes(), &key[..]);
        }
    }

    /// The all-zero key the instantiate process starts from is expanded, not refused as zeroized.
    #[test]
    fn an_all_zero_key_is_expanded() {
        // FIPS 197 AES-128 of the zero block under the zero key.
        let cipher = <AES128Internal as DRBGCipher>::expand(&[0; LARGEST_KEY_LEN]).unwrap();
        let mut block = [0u8; BLOCK_LEN];
        cipher.encrypt_block(&mut block);
        assert_eq!(block[..4], [0x66, 0xe9, 0x4b, 0xd4]);
    }
}
