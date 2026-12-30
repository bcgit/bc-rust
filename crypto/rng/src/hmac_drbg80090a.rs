//! Implements HMAC_DRBG (Deterministic Random Bit Generator) from NIST SP 800-90A Rev. 1,
//! Section 10.1.2, checked against the CAVP `HMAC_DRBG.rsp` vectors in `tests/`.
//!
//! With the `fips` feature it has a FIPS 140-3 self-test of its own, `hmac_drbg_self_test`, which
//! every constructor waits for; see [the `fips` feature](crate#the-fips-feature).

// This is here cause HMACDRBG80090AParams is private on purpose so that people can't instantiate new parameter sets other than the ones prescribed by NIST.
#![allow(private_bounds)]

use crate::hazmat::NewUninitialized;
use crate::{MIN_NONCE_LEN, SP800_90A_DRBG};

use bouncycastle_core::errors::{KeyMaterialError, MACError, RNGError};
use bouncycastle_core::hazmat::{do_hazardous_operations, finish_token};
#[cfg(feature = "std")]
use bouncycastle_core::key_material::KeyMaterial512;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::symmetric_key::{FromAnyKeyMaterial, MACGenerationKey};
use bouncycastle_core::traits::{HashAlgParams, MACGenerator, RNG};
use bouncycastle_digest::hmac::{HMACKey, HMACParams};
use bouncycastle_digest::sha2::{SHA256, SHA512};
use bouncycastle_utils::{min, secret::Secret};

use core::fmt::{Display, Formatter};

enum SupportedHash {
    SHA256,
    SHA512,
}

// By not making this pub, nobody else should be able to impl it;
// ie the structs defined below will be the only allowed ones.
trait HMACDRBG80090AParams {
    const HASH: SupportedHash;
    const MAX_SECURITY_STRENGTH: SecurityStrength;
}

/// `max_length` of the entropy input, in bytes: 2^35 bits (SP 800-90A Rev. 1 Table 2, whose
/// limits are the same for every hash).
const MAX_SEED_LEN: u64 = (1u64 << 35) / 8;
/// `max_personalization_string_length`, in bytes: 2^35 bits (Table 2).
const MAX_PERSONALIZATION_STRING_LEN: u64 = (1u64 << 35) / 8;
/// `max_additional_input_length`, in bytes: 2^35 bits (Table 2).
const MAX_ADDITIONAL_INPUT_LEN: u64 = (1u64 << 35) / 8;
/// `max_number_of_bits_per_request`, in bytes: 2^19 bits (Table 2).
const MAX_BYTES_PER_REQUEST: u64 = (1u64 << 19) / 8;
/// `reseed_interval`: 2^48 requests (Table 2).
const RESEED_INTERVAL: u64 = 1u64 << 48;

/// The parameters for HMAC_DRBG with SHA256.
#[allow(non_camel_case_types)]
pub struct HMACDRBG80090AParams_SHA256 {}
impl HMACDRBG80090AParams for HMACDRBG80090AParams_SHA256 {
    const HASH: SupportedHash = SupportedHash::SHA256;
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_128bit;
}

/// The parameters for HMAC_DRBG with SHA512.
#[allow(non_camel_case_types)]
pub struct HMACDRBG80090AParams_SHA512 {}
impl HMACDRBG80090AParams for HMACDRBG80090AParams_SHA512 {
    const HASH: SupportedHash = SupportedHash::SHA512;
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_256bit;
}

/// The backing arrays for `K` and `V` are sized for the largest `outlen` and used as
/// `[..OUTPUT_LEN]`, since stable Rust cannot size them by an associated constant.
const LARGEST_HASHER_OUTPUT_LEN: usize = SHA512::OUTPUT_LEN;

/// Implementation of the HMAC_DRBG algorithm as specified in NIST SP 800-90Ar1.
pub struct HMACDRBG80090A<H: HMACDRBG80090AParams> {
    _phantom: core::marker::PhantomData<H>,
    state: WorkingState,
    admin_info: AdministrativeInfo,
}

/// Section 10.1.2.1: the working state.
struct WorkingState {
    /// "The outlen-bit Key, which is updated at least once each time that the DRBG mechanism
    /// generates pseudorandom bits." Held as the MAC key HMAC takes, its first outlen bytes,
    /// so that no copy of it is made to key each HMAC.
    k: KeyMaterial<LARGEST_HASHER_OUTPUT_LEN>,
    /// "The value V of outlen bits, which is updated each time another outlen bits of output are
    /// produced".
    v: Secret<[u8; LARGEST_HASHER_OUTPUT_LEN]>,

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
        write!(f, "HMACDRBG80090A::WorkingState")
    }
}

/// The constructors that seed from the operating system; without the `std` feature there are
/// none, and a DRBG is made by [`NewUninitialized`] and seeded by [`SP800_90A_DRBG::instantiate`].
#[cfg(feature = "std")]
impl<H: HMACDRBG80090AParams> HMACDRBG80090A<H> {
    /// Creates a new instance using the local OS RNG as a source of seed entropy.
    ///
    /// # Panics
    /// If the operating system's RNG fails. With the `fips` feature, also if the HMAC_DRBG
    /// self-test (`hmac_drbg_self_test`), or that of the hash, fails or has failed, or the module
    /// is in the FIPS 140-3 error state; see [`NewUninitialized::new_uninitialized`], which this
    /// calls before it draws any entropy.
    /// `bouncycastle_fips::power_on_self_tests()` at startup reports a failure as an `Err`
    /// instead; see [the `fips` feature](crate#the-fips-feature).
    pub fn new_from_os() -> Self {
        // First, so that with the `fips` feature its gate is asked before any entropy is drawn.
        let mut rng = Self::new_uninitialized();
        // Twice the strength: with an empty nonce the entropy input carries at least 3/2 of it.
        let seed_len = 2 * H::MAX_SECURITY_STRENGTH.as_int() as usize / 8;
        let mut seed = KeyMaterial512::new();
        do_hazardous_operations(&mut seed, |seed| {
            seed.set_key_type(KeyType::Seed).unwrap();
            getrandom::fill(&mut seed.ref_to_bytes_mut().unwrap()[..seed_len]).unwrap();
            seed.set_key_len(seed_len).unwrap();
            seed.set_security_strength(H::MAX_SECURITY_STRENGTH).unwrap();
            Ok(())
        })
        .unwrap();

        let ss = H::MAX_SECURITY_STRENGTH;
        rng.instantiate(false, seed, &KeyMaterial512::new(), "new_from_os".as_bytes(), ss).unwrap();
        rng
    }
}

impl<H: HMACDRBG80090AParams> NewUninitialized for HMACDRBG80090A<H> {
    /// The state is all zeros and `instantiated` is false, so every output method refuses until
    /// [`SP800_90A_DRBG::instantiate`] has run.
    ///
    /// With the `fips` feature, every constructor comes through here.
    ///
    /// # Panics
    /// With the `fips` feature, if the HMAC_DRBG self-test (`hmac_drbg_self_test`) fails or has
    /// failed, or the module is in the FIPS 140-3 error state. The first HMAC_DRBG created runs the
    /// self-test if it has not run (see the crate docs).
    /// `bouncycastle_fips::power_on_self_tests()` at startup reports a failure as an `Err`
    /// instead; see [the `fips` feature](crate#the-fips-feature).
    fn new_uninitialized() -> Self {
        #[cfg(feature = "fips")]
        crate::hmac_drbg_self_test::require_passed();
        Self::new_uninitialized_ungated()
    }
}

impl<H: HMACDRBG80090AParams> HMACDRBG80090A<H> {
    /// [`NewUninitialized::new_uninitialized`] without the FIPS 140-3 gate, for the self-test's
    /// DRBG only.
    pub(crate) fn new_uninitialized_ungated() -> Self {
        Self {
            _phantom: core::marker::PhantomData,
            state: WorkingState {
                k: KeyMaterial::new(),
                v: Secret::new(),
                reseed_counter: Secret::new(),
            },
            admin_info: AdministrativeInfo {
                strength: H::MAX_SECURITY_STRENGTH,
                instantiated: false,
            },
        }
    }
}

#[cfg(feature = "std")]
impl<H: HMACDRBG80090AParams> Default for HMACDRBG80090A<H> {
    /// Creates a new instance using the local OS RNG as a source of seed entropy.
    /// Alias for [`HMACDRBG80090A::new_from_os`].
    ///
    /// # Panics
    /// As [`HMACDRBG80090A::new_from_os`].
    fn default() -> Self {
        Self::new_from_os()
    }
}

impl<H: HMACDRBG80090AParams> HMACDRBG80090A<H> {
    /// [`hmac_drbg_update`] over this instance's hash.
    fn update(&mut self, provided_data: [&[u8]; 3]) -> Result<(), RNGError> {
        match H::HASH {
            SupportedHash::SHA256 => {
                hmac_drbg_update::<SHA256, { SHA256::OUTPUT_LEN }>(&mut self.state, provided_data)
            }
            SupportedHash::SHA512 => {
                hmac_drbg_update::<SHA512, { SHA512::OUTPUT_LEN }>(&mut self.state, provided_data)
            }
        }
    }

    /// Steps 2 to 6 of the generate process, whose limits have been checked.
    fn generate_checked(
        &mut self,
        additional_input: &[u8],
        out: &mut [u8],
    ) -> Result<(), RNGError> {
        // 2. If additional_input ≠ Null, then
        //    (Key, V) = HMAC_DRBG_Update (additional_input, Key, V).
        if !additional_input.is_empty() {
            self.update([additional_input, &[], &[]])?;
        }

        // 3. temp = Null.
        // 4. While (len (temp) < requested_number_of_bits) do:
        //   4.1 V = HMAC (Key, V).
        //   4.2 temp = temp || V.
        // 5. returned_bits = leftmost (temp, requested_number_of_bits).
        match H::HASH {
            SupportedHash::SHA256 => {
                output_blocks::<SHA256, { SHA256::OUTPUT_LEN }>(&mut self.state, out)?
            }
            SupportedHash::SHA512 => {
                output_blocks::<SHA512, { SHA512::OUTPUT_LEN }>(&mut self.state, out)?
            }
        }

        // 6. (Key, V) = HMAC_DRBG_Update (additional_input, Key, V).
        self.update([additional_input, &[], &[]])
    }
}

impl<H: HMACDRBG80090AParams> SP800_90A_DRBG for HMACDRBG80090A<H> {
    /// Output:
    /// 1. initial_working_state: The initial values for V, Key and reseed_counter (see Section 10.1.2.1).
    ///
    /// With the `fips` feature it also returns `RNGError::SelfTestNotPassed` if the self-test of
    /// HMAC or of the hash, which the first use runs, refuses.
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
            bouncycastle_core::fips::SelfTestedAlgorithm::HMAC_DRBG,
        );

        // HMAC_DRBG Instantiate Process (Section 10.1.2.3):
        // 1. seed_material = entropy_input || nonce || personalization_string.
        // 2. Key = 0x00 00...00. Comment: outlen bits.
        // 3. V = 0x01 01...01. Comment: outlen bits.
        // 4. (Key, V) = HMAC_DRBG_Update (seed_material, Key, V).
        // 5. reseed_counter = 1.
        // 6. Return (V, Key, reseed_counter).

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

        if personalization_string.len() as u64 > MAX_PERSONALIZATION_STRING_LEN {
            return Err(RNGError::GenericError(
                "Personalization string exceeds the maximum length allowed by the DRBG instance",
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
        check_seed(&seed, security_strength)?;

        // Section 8.6.1: "a nonce shall be used". Section 9.1, instantiate parameter 2, allows
        // its entropy to come with the entropy input instead, the strength asked of that input
        // "increased by at least ½ security_strength".
        if nonce.key_len() == 0 {
            if seed.key_len() * 16 < security_strength.as_int() as usize * 3 {
                Err(KeyMaterialError::SecurityStrength(
                    "Without a nonce, the seed must be at least 3/2 of the DRBG security strength.",
                ))?;
            }
        } else if nonce.key_len() < MIN_NONCE_LEN {
            Err(KeyMaterialError::SecurityStrength(
                "A nonce must be at least MIN_NONCE_LEN (8) bytes.",
            ))?;
        }
        if security_strength > H::MAX_SECURITY_STRENGTH {
            Err(KeyMaterialError::SecurityStrength(
                "Requested security strength exceeds the maximum strength that this DRBG instance can provide.",
            ))?;
        }

        // 2. Key = 0x00 00...00.
        // 3. V = 0x01 01...01. The bytes past outlen are never read.
        let outlen = match H::HASH {
            SupportedHash::SHA256 => SHA256::OUTPUT_LEN,
            SupportedHash::SHA512 => SHA512::OUTPUT_LEN,
        };
        set_key(&mut self.state.k, &[0x00; LARGEST_HASHER_OUTPUT_LEN][..outlen])?;
        self.state.v.fill(0x01);

        // 1. seed_material = entropy_input || nonce || personalization_string.
        // 4. (Key, V) = HMAC_DRBG_Update (seed_material, Key, V).
        self.update([seed.ref_to_bytes(), nonce.ref_to_bytes(), personalization_string])?;

        // 5. reseed_counter = 1.
        *self.state.reseed_counter = 1;
        self.admin_info.strength = security_strength;
        self.admin_info.instantiated = true;

        // 6. Return (V, Key, reseed_counter).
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
            bouncycastle_core::fips::SelfTestedAlgorithm::HMAC_DRBG,
        );

        // HMAC_DRBG Reseed Process (Section 10.1.2.4):
        // 1. seed_material = entropy_input || additional_input.
        // 2. (Key, V) = HMAC_DRBG_Update (seed_material, Key, V).
        // 3. reseed_counter = 1.
        // 4. Return (V, Key, reseed_counter).

        if !self.admin_info.instantiated {
            return Err(RNGError::Uninitialized);
        }

        if additional_input.len() as u64 > MAX_ADDITIONAL_INPUT_LEN {
            return Err(RNGError::GenericError(
                "Additional input exceeds the maximum length allowed by the DRBG instance",
            ));
        }
        check_seed(seed, self.admin_info.strength)?;

        // 1. seed_material = entropy_input || additional_input.
        // 2. (Key, V) = HMAC_DRBG_Update (seed_material, Key, V).
        self.update([seed.ref_to_bytes(), additional_input, &[]])?;

        // 3. reseed_counter = 1.
        *self.state.reseed_counter = 1;

        // 4. Return (V, Key, reseed_counter).
        Ok(())
    }

    fn generate_out(&mut self, additional_input: &[u8], out: &mut [u8]) -> Result<usize, RNGError> {
        // HMAC_DRBG Generate Process (Section 10.1.2.5):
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
            bouncycastle_core::fips::SelfTestedAlgorithm::HMAC_DRBG,
        );

        if !self.admin_info.instantiated {
            return Err(RNGError::Uninitialized);
        }
        if out.len() as u64 > MAX_BYTES_PER_REQUEST {
            return Err(RNGError::GenericError(
                "Requested number of bytes exceeds the maximum per request allowed by the DRBG instance",
            ));
        }
        if additional_input.len() as u64 > MAX_ADDITIONAL_INPUT_LEN {
            return Err(RNGError::GenericError(
                "Additional input exceeds the maximum length allowed by the DRBG instance",
            ));
        }

        // 1. If reseed_counter > reseed_interval, then return an indication that a reseed is required.
        if *self.state.reseed_counter > RESEED_INTERVAL {
            return Err(RNGError::ReseedRequired);
        }

        // 2. to 6. An error here is a FIPS 140-3 refusal by HMAC, which may come after some
        // blocks were written.
        if let Err(e) = self.generate_checked(additional_input, out) {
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

impl<H: HMACDRBG80090AParams> RNG for HMACDRBG80090A<H> {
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

/// The checks on an entropy input, at instantiation and at a reseed, for a DRBG of `strength`.
/// The seed's own SecurityStrength field is not checked on purpose: it is assumed to be pure
/// entropy that no algorithm has touched yet.
fn check_seed<K: KeyMaterialTrait + ?Sized>(
    seed: &K,
    strength: SecurityStrength,
) -> Result<(), RNGError> {
    if seed.key_type() != KeyType::Seed {
        Err(KeyMaterialError::InvalidKeyType("RNG seed must be KeyType::Seed"))?;
    }
    if seed.key_len() < strength.as_int() as usize / 8 {
        Err(KeyMaterialError::SecurityStrength(
            "Provided seed must have a length that matches or exceeds the DRBG security strength.",
        ))?;
    }
    if seed.key_len() as u64 > MAX_SEED_LEN {
        Err(KeyMaterialError::SecurityStrength("Provided seed exceeds the maximum seed length."))?;
    }
    Ok(())
}

/// `Key = bytes`, written where Key sits and typed as the MAC key HMAC takes. The all-zero Key
/// of the instantiate process (Section 10.1.2.3 step 2) is written and then reported as
/// zeroized, a type HMAC takes too.
fn set_key(k: &mut KeyMaterial<LARGEST_HASHER_OUTPUT_LEN>, bytes: &[u8]) -> Result<(), RNGError> {
    match k.set_bytes_as_type(bytes, KeyType::MACKey) {
        Ok(()) | Err(KeyMaterialError::ActingOnZeroizedKey) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// Runs `f` with `Key` as an HMAC key. The strength check is skipped: the instantiate process
/// starts from an all-zero Key, and `Key` is internal state, not a caller's key.
///
/// The key's pad states are key-equivalent (RFC 2104 Section 4), so the key is used where HMAC
/// returned it and zeroized there by its drop: taken out of its `Result`, or returned from
/// here, it would leave a copy of them in a dead frame.
fn with_hmac_key<HASH: HMACParams>(
    k: &KeyMaterial<LARGEST_HASHER_OUTPUT_LEN>,
    f: impl FnOnce(&HMACKey<HASH>),
) -> Result<(), RNGError> {
    match HMACKey::<HASH>::from_key_material_allow_weak(k) {
        Ok(ref key) => {
            f(key);
            Ok(())
        }
        Err(MACError::KeyMaterialError(e)) => Err(RNGError::KeyMaterialError(e)),
        #[cfg(feature = "fips")]
        Err(MACError::SelfTestNotPassed(status)) => Err(RNGError::SelfTestNotPassed(status)),
        Err(_) => Err(RNGError::GenericError("HMAC refused the DRBG's key")),
    }
}

/// `out = HMAC (key, V || data)`, `data` being the concatenation of its parts.
fn hmac_v<HASH, const OUTPUT_LEN: usize>(
    key: &HMACKey<HASH>,
    v: &[u8],
    data: &[&[u8]],
    out: &mut [u8; OUTPUT_LEN],
) where
    HASH: HMACParams<MACKey = KeyMaterial<OUTPUT_LEN>>,
{
    let mut mac = key.create_generator();
    mac.do_update(v);
    for part in data {
        mac.do_update(part);
    }
    // Finished where it sits: a worker moved into its by-value final leaves the hash's buffered
    // message, which is V, where it was moved from.
    mac.finish_mac_into(&finish_token(), out);
}

/// `HMAC_DRBG_Update` (Section 10.1.2.2), with `provided_data` the concatenation of its three
/// parts: array concatenation is not available in a no_std / no_alloc build. An unused part is
/// empty, and `provided_data` is Null when all three are.
fn hmac_drbg_update<HASH, const OUTPUT_LEN: usize>(
    state: &mut WorkingState,
    provided_data: [&[u8]; 3],
) -> Result<(), RNGError>
where
    HASH: HMACParams<MACKey = KeyMaterial<OUTPUT_LEN>>,
{
    let [in1, in2, in3] = provided_data;
    let mut block: Secret<[u8; OUTPUT_LEN]> = Secret::new();

    // 1. Key = HMAC (Key, V || 0x00 || provided_data).
    // 2. V = HMAC (Key, V).
    // 3. If (provided_data = Null), then return Key and V.
    // 4. Key = HMAC (Key, V || 0x01 || provided_data).
    // 5. V = HMAC (Key, V).
    // 6. Return Key and V.
    for separator in [0x00u8, 0x01] {
        with_hmac_key::<HASH>(&state.k, |key| {
            hmac_v(key, &state.v[..OUTPUT_LEN], &[&[separator], in1, in2, in3], &mut block)
        })?;
        set_key(&mut state.k, &*block)?;

        with_hmac_key::<HASH>(&state.k, |key| {
            hmac_v(key, &state.v[..OUTPUT_LEN], &[], &mut block)
        })?;
        state.v[..OUTPUT_LEN].copy_from_slice(&*block);

        if provided_data.iter().all(|part| part.is_empty()) {
            break;
        }
    }
    Ok(())
}

/// Steps 3 to 5 of the generate process (Section 10.1.2.5): fills `out` with successive values
/// of `V = HMAC (Key, V)`, the last one truncated. An empty `out` leaves `V` as it is.
fn output_blocks<HASH, const OUTPUT_LEN: usize>(
    state: &mut WorkingState,
    out: &mut [u8],
) -> Result<(), RNGError>
where
    HASH: HMACParams<MACKey = KeyMaterial<OUTPUT_LEN>>,
{
    let WorkingState { k, v, .. } = state;
    with_hmac_key::<HASH>(k, |key| {
        let mut block: Secret<[u8; OUTPUT_LEN]> = Secret::new();
        for chunk in out.chunks_mut(OUTPUT_LEN) {
            hmac_v(key, &v[..OUTPUT_LEN], &[], &mut block);
            v[..OUTPUT_LEN].copy_from_slice(&*block);
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::HMACDRBG_SHA256;
    use std::format;

    /// Display does not print the state data.
    #[test]
    fn working_state_display() {
        let state =
            WorkingState { k: KeyMaterial::new(), v: Secret::new(), reseed_counter: Secret::new() };
        assert_eq!(format!("{state}"), "HMACDRBG80090A::WorkingState");
    }

    /// Section 10.1.2.5 step 1: the request numbered `reseed_interval` is served, the next one
    /// is refused until a reseed, which starts the count again.
    #[test]
    fn a_reseed_is_required_after_the_reseed_interval() {
        let seed = || KeyMaterial::<32>::from_bytes_as_type(&[0x5A; 32], KeyType::Seed).unwrap();
        let mut drbg = HMACDRBG_SHA256::new_uninitialized_ungated();
        drbg.instantiate(false, seed(), &seed(), &[], SecurityStrength::_128bit).unwrap();
        assert_eq!(*drbg.state.reseed_counter, 1);

        *drbg.state.reseed_counter = RESEED_INTERVAL;
        let mut out = [0u8; 16];
        assert_eq!(drbg.generate_out(&[], &mut out), Ok(16));
        assert_eq!(*drbg.state.reseed_counter, RESEED_INTERVAL + 1);

        let mut out = [0xAAu8; 16];
        assert_eq!(drbg.generate_out(&[], &mut out), Err(RNGError::ReseedRequired));
        assert_eq!(out, [0u8; 16]);
        assert_eq!(drbg.next_int(), Err(RNGError::ReseedRequired));

        drbg.reseed(&seed(), &[]).unwrap();
        assert_eq!(*drbg.state.reseed_counter, 1);
        assert_eq!(drbg.generate_out(&[], &mut out), Ok(16));
    }
}
