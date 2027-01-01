//! Implements Hash_DRBG (Deterministic Random Bit Generator) from NIST SP 800-90A Rev. 1,
//! Sections 10.1.1 and 10.3.1, checked against the CAVP `Hash_DRBG.rsp` vectors in `tests/`.

// This is here cause HashDRBG80090AParams is private on purpose so that people can't instantiate new parameter sets other than the ones prescribed by NIST.
#![allow(private_bounds)]

use crate::hazmat::NewUninitialized;
use crate::{MIN_NONCE_LEN, SP800_90A_DRBG};

use bouncycastle_core::errors::{KeyMaterialError, RNGError};
use bouncycastle_core::hazmat::{do_hazardous_operations, finish_token};
use bouncycastle_core::key_material::{KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{Hash, HashAlgParams, HashOneShot, RNG};
use bouncycastle_digest::sha2::{SHA256, SHA512};
use bouncycastle_utils::stack_wipe::in_wiped_frame;
use bouncycastle_utils::{min, secret::Secret};

use core::fmt::{Display, Formatter};

enum SupportedHash {
    SHA256,
    SHA512,
}

// By not making this pub, nobody else should be able to impl it;
// ie the structs defined below will be the only allowed ones.
trait HashDRBG80090AParams {
    const HASH: SupportedHash;
    /// `outlen` in bytes (SP 800-90A Rev. 1 Table 2).
    const OUTPUT_LEN: usize;
    const MAX_SECURITY_STRENGTH: SecurityStrength;
    /// `seedlen` in bytes: Table 2 gives 440 bits for SHA-256 and 888 for SHA-512. `V` and `C`
    /// are this long (Section 10.1.1.1), and every `mod 2^seedlen` in the generate algorithm is
    /// an addition over this many bytes.
    const SEED_LEN: usize;
    /// Table 2's limits, in bytes: `max_length` of the entropy input, the personalization string
    /// and the additional input are 2^35 bits, `max_number_of_bits_per_request` is 2^19 bits.
    const MAX_SEED_LEN: u64;
    const MAX_PERSONALIZATION_STRING_LEN: u64;
    const MAX_ADDITIONAL_INPUT_LEN: u64;
    const MAX_BYTES_PER_REQUEST: u64;
    const RESEED_INTERVAL: u64;
}

/// The parameters for HashDRBG with SHA256.
#[allow(non_camel_case_types)]
pub struct HashDRBG80090AParams_SHA256 {}

impl HashDRBG80090AParams for HashDRBG80090AParams_SHA256 {
    const HASH: SupportedHash = SupportedHash::SHA256;
    const OUTPUT_LEN: usize = SHA256::OUTPUT_LEN;
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_128bit;
    const SEED_LEN: usize = 440 / 8;
    const MAX_SEED_LEN: u64 = (1u64 << 35) / 8; // 2^35 bits
    const MAX_PERSONALIZATION_STRING_LEN: u64 = (1u64 << 35) / 8; // 2^35 bits
    const MAX_ADDITIONAL_INPUT_LEN: u64 = (1u64 << 35) / 8; // 2^35 bits
    const MAX_BYTES_PER_REQUEST: u64 = (1u64 << 19) / 8; // 2^19 bits
    const RESEED_INTERVAL: u64 = 1u64 << 48; // 2^48 requests
}

/// The parameters for HashDRBG with SHA256.
#[allow(non_camel_case_types)]
pub struct HashDRBG80090AParams_SHA512 {}
impl HashDRBG80090AParams for HashDRBG80090AParams_SHA512 {
    const HASH: SupportedHash = SupportedHash::SHA512;
    const OUTPUT_LEN: usize = SHA512::OUTPUT_LEN;
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_256bit;
    const SEED_LEN: usize = 888 / 8;
    const MAX_SEED_LEN: u64 = (1u64 << 35) / 8; // 2^35 bits
    const MAX_PERSONALIZATION_STRING_LEN: u64 = (1u64 << 35) / 8; // 2^35 bits
    const MAX_ADDITIONAL_INPUT_LEN: u64 = (1u64 << 35) / 8; // 2^35 bits
    const MAX_BYTES_PER_REQUEST: u64 = (1u64 << 19) / 8; // 2^19 bits
    const RESEED_INTERVAL: u64 = 1u64 << 48; // 2^48 requests
}

/// The backing arrays for `V` and `C` are sized for the largest `seedlen` (SHA-512's 111 bytes)
/// and used as `[..H::SEED_LEN]`, since stable Rust cannot size them by an associated constant.
const LARGEST_SEED_LEN: usize = 888 / 8;
/// The largest `outlen`, for the hash output buffers that are likewise sliced per hash.
const LARGEST_HASHER_OUTPUT_LEN: usize = SHA512::OUTPUT_LEN;

/// How much stack is overwritten after V and C are derived from seed material, at instantiation
/// and at a reseed, in 64-bit words: more than either call uses in all, which in an x86-64
/// release build is at most 1576 bytes (SHA-512; rustc 1.88, 1.100 and 1.101).
/// The hashes wipe their own compressions and the scratch values here are zeroized; what this
/// reaches is what a frame between them saved from a register that had held a piece of the
/// seed (rustc 1.88 with the `fips` feature left three bytes, 519 bytes down). Of the builds the
/// stack check runs, that is the only one that needs the wipe today.
const SEED_WIPED_STACK_WORDS: usize = 320;

#[allow(private_bounds)]
/// Implementation of the Hash_DRBG algorithm as specified in NIST SP 800-90Ar1.
pub struct HashDRBG80090A<H: HashDRBG80090AParams> {
    _phantom: core::marker::PhantomData<H>,
    state: WorkingState<LARGEST_SEED_LEN>,
    admin_info: AdministrativeInfo,
}

struct WorkingState<const SEED_LEN: usize> {
    v: Secret<[u8; SEED_LEN]>,
    c: Secret<[u8; SEED_LEN]>,

    /// s 8.3: "A count of the number of requests produced since the instantiation was seeded or reseeded."
    reseed_counter: Secret<u64>,
}

struct AdministrativeInfo {
    strength: SecurityStrength,
    prediction_resistance: bool,
    instantiated: bool,
}

/// Explicit implementation of Display that prevents auto-generated ones from accidentally leaking secrets.
impl<const SEED_LEN: usize> Display for WorkingState<SEED_LEN> {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        write!(f, "HashDRBG80090A::WorkingState::<{}>", SEED_LEN)
    }
}

#[test]
/// impl Display to not print the state data.
fn test_working_state_display() {
    use std::format;
    let ws =
        WorkingState::<32> { v: Secret::new(), c: Secret::new(), reseed_counter: Secret::new() };
    assert_eq!(format!("{}", ws), "HashDRBG80090A::WorkingState::<32>");
}

/// The constructors that seed from the operating system. Without the `std` feature there are
/// none, and a DRBG is seeded from the application's [`EntropySource`](crate::EntropySource), by a
/// [`ReseedingDRBG`](crate::ReseedingDRBG), or by hand.
#[cfg(feature = "std")]
impl<H: HashDRBG80090AParams> HashDRBG80090A<H> {
    /// Creates a new instance using the local OS RNG as a source of seed entropy.
    ///
    /// # Panics
    /// If the operating system's RNG fails. With the `fips` feature, also if the Hash_DRBG
    /// self-test (`hash_drbg_self_test`) fails or has failed, or the module is in the FIPS 140-3
    /// error state; see [`NewUninitialized::new_uninitialized`], which this calls.
    /// `bouncycastle_fips::power_on_self_tests()` at startup reports a failure as an `Err` instead;
    /// see [the `fips` feature](crate#the-fips-feature).
    pub fn new_from_os() -> Self {
        crate::entropy::new_from_os()
    }
}

impl<H: HashDRBG80090AParams> NewUninitialized for HashDRBG80090A<H> {
    /// The state is all zeros and `instantiated` is false, so every output method refuses until
    /// [`SP800_90A_DRBG::instantiate`] has run.
    ///
    /// With the `fips` feature, every constructor comes through here.
    ///
    /// # Panics
    /// With the `fips` feature, if the Hash_DRBG self-test (`hash_drbg_self_test`) fails or has
    /// failed, or the module is in the FIPS 140-3 error state. The first Hash_DRBG created runs the
    /// self-test if it has not run (see the crate docs). `bouncycastle_fips::power_on_self_tests()`
    /// at startup reports a failure as an `Err` instead; see [the `fips`
    /// feature](crate#the-fips-feature).
    fn new_uninitialized() -> Self {
        #[cfg(feature = "fips")]
        crate::hash_drbg_self_test::require_passed();
        Self::new_uninitialized_ungated()
    }
}

impl<H: HashDRBG80090AParams> HashDRBG80090A<H> {
    /// [`NewUninitialized::new_uninitialized`] without the FIPS 140-3 gate, for the self-test's
    /// DRBG only.
    pub(crate) fn new_uninitialized_ungated() -> Self {
        Self {
            _phantom: core::marker::PhantomData,
            state: WorkingState::<LARGEST_SEED_LEN> {
                v: Secret::<[u8; LARGEST_SEED_LEN]>::new(),
                c: Secret::<[u8; LARGEST_SEED_LEN]>::new(),
                reseed_counter: Secret::new(),
            },
            admin_info: AdministrativeInfo {
                strength: H::MAX_SECURITY_STRENGTH,
                prediction_resistance: false,
                instantiated: false,
            },
        }
    }
}

#[cfg(feature = "std")]
impl<H: HashDRBG80090AParams> Default for HashDRBG80090A<H> {
    /// Creates a new instance using the local OS RNG as a source of seed entropy.
    /// Alias for [`HashDRBG80090A::new_from_os`].
    ///
    /// # Panics
    /// As [`HashDRBG80090A::new_from_os`].
    fn default() -> Self {
        Self::new_from_os()
    }
}

impl<H: HashDRBG80090AParams> SP800_90A_DRBG for HashDRBG80090A<H> {
    const MAX_SECURITY_STRENGTH: SecurityStrength = H::MAX_SECURITY_STRENGTH;
    const FULL_ENTROPY_SEED_LEN: Option<usize> = None;
    const MAX_BYTES_PER_REQUEST: u64 = H::MAX_BYTES_PER_REQUEST;
    const MAX_PERSONALIZATION_STRING_LEN: u64 = H::MAX_PERSONALIZATION_STRING_LEN;
    const MAX_ADDITIONAL_INPUT_LEN: u64 = H::MAX_ADDITIONAL_INPUT_LEN;

    /// Output:
    /// 1. initial_working_state: The initial values for V, C, and reseed_counter (see Section 10.1.1.1).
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
            bouncycastle_core::fips::SelfTestedAlgorithm::Hash_DRBG,
        );

        // Hash_DRBG Instantiate Process:
        // 1. seed_material = entropy_input || nonce || personalization_string.
        // 2. seed = Hash_df (seed_material, seedlen).
        // 3. V = seed.
        // 4. C = Hash_df ((0x00 || V), seedlen). Comment: Precede V with a byte of zeros.
        // 5. reseed_counter = 1.
        // 6. Return (V, C, reseed_counter).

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

        if personalization_string.len() as u64 > H::MAX_PERSONALIZATION_STRING_LEN {
            return Err(RNGError::GenericError(
                "Personalization string exceeds the maximum length allowed by the DRBG instance",
            ));
        }

        if seed.key_type() != KeyType::Seed {
            Err(KeyMaterialError::InvalidKeyType("RNG seed must be KeyType::Seed"))?;
        }

        // Section 9.1, Instantiate Process step 4: "Set security_strength to the lowest security
        // strength greater than or equal to requested_instantiation_security_strength from the
        // set {112, 128, 192, 256}." The length checks below are against this strength.
        let security_strength = if security_strength < SecurityStrength::_112bit {
            SecurityStrength::_112bit
        } else {
            security_strength
        };

        if (seed.key_len() as u32) < security_strength.as_int() / 8 {
            Err(KeyMaterialError::SecurityStrength(
                "Provided seed must have a length that matches or exceeds the DRBG security strength.",
            ))?;
        }
        if (seed.key_len() as u64) > H::MAX_SEED_LEN {
            Err(KeyMaterialError::SecurityStrength(
                "Provided seed exceeds the maximum seed length.",
            ))?;
        }
        // Section 8.6.1: "a nonce shall be used". Section 9.1, instantiate parameter 2, allows
        // its entropy to come with the entropy input instead, the strength asked of that input
        // "increased by at least ½ security_strength".
        if nonce.key_len() == 0 {
            if (seed.key_len() as u32) * 16 < security_strength.as_int() * 3 {
                Err(KeyMaterialError::SecurityStrength(
                    "Without a nonce, the seed must be at least 3/2 of the DRBG security strength.",
                ))?;
            }
        } else if nonce.key_len() < MIN_NONCE_LEN {
            Err(KeyMaterialError::SecurityStrength(
                "A nonce must be at least MIN_NONCE_LEN (8) bytes.",
            ))?;
        }
        // On purpose not checking the SecurityStrength field of the seed,
        // because we assume it's pure entropy and hasn't been touched by any actual algorithms yet.
        if security_strength > H::MAX_SECURITY_STRENGTH {
            Err(KeyMaterialError::SecurityStrength(
                "Requested security strength exceeds the maximum strength that this DRBG instance can provide.",
            ))?;
        }

        // 1. seed_material = entropy_input || nonce || personalization_string.
        // 2. seed = Hash_df (seed_material, seedlen).
        // 3. V = seed.
        in_wiped_frame::<SEED_WIPED_STACK_WORDS, _>(|| {
            let v = &mut (*self.state.v)[..H::SEED_LEN];
            match H::HASH {
                SupportedHash::SHA256 => hash_df::<SHA256>(
                    seed.ref_to_bytes(),
                    nonce.ref_to_bytes(),
                    personalization_string,
                    &[0u8; 0],
                    v,
                ),
                SupportedHash::SHA512 => hash_df::<SHA512>(
                    seed.ref_to_bytes(),
                    nonce.ref_to_bytes(),
                    personalization_string,
                    &[0u8; 0],
                    v,
                ),
            }

            // 4. C = Hash_df ((0x00 || V), seedlen). Comment: Precede V with a byte of zeros.
            let v = &(*self.state.v)[..H::SEED_LEN];
            let c = &mut (*self.state.c)[..H::SEED_LEN];
            match H::HASH {
                SupportedHash::SHA256 => hash_df::<SHA256>(&[0u8], v, &[0u8; 0], &[0u8; 0], c),
                SupportedHash::SHA512 => hash_df::<SHA512>(&[0u8], v, &[0u8; 0], &[0u8; 0], c),
            }
        });

        // 5. reseed_counter = 1.
        *self.state.reseed_counter = 1;
        self.admin_info.strength = *min(&security_strength, &H::MAX_SECURITY_STRENGTH);
        self.admin_info.prediction_resistance = prediction_resistance;
        self.admin_info.instantiated = true;

        // 6. Return (V, C, reseed_counter).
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
            bouncycastle_core::fips::SelfTestedAlgorithm::Hash_DRBG,
        );

        // Hash_DRBG Reseed Process:
        // 1. seed_material = 0x01 || V || entropy_input || additional_input.
        // 2. seed = Hash_df (seed_material, seedlen).
        // 3. V = seed.
        // 4. C = Hash_df ((0x00 || V), seedlen). Comment: Preceed with a byte of all zeros.
        // 5. reseed_counter = 1.
        // 6. Return (V, C, and reseed_counter).

        if !self.admin_info.instantiated {
            return Err(RNGError::Uninitialized);
        }

        if additional_input.len() as u64 > H::MAX_ADDITIONAL_INPUT_LEN {
            return Err(RNGError::GenericError(
                "Additional input exceeds the maximum length allowed by the DRBG instance",
            ));
        }

        if seed.key_type() != KeyType::Seed {
            Err(KeyMaterialError::InvalidKeyType("RNG seed must be KeyType::Seed"))?;
        }

        // On purpose not checking the SecurityStrength field of the seed, because we assume it's pure entropy and hasn't been touched by any actual algorithms yet.

        if (seed.key_len() as u32) < self.admin_info.strength.as_int() / 8 {
            Err(KeyMaterialError::SecurityStrength(
                "Provided seed must have a length that matches or exceeds the DRBG security strength.",
            ))?;
        }
        if (seed.key_len() as u64) > H::MAX_SEED_LEN {
            Err(KeyMaterialError::SecurityStrength(
                "Provided seed exceeds the maximum seed length.",
            ))?;
        }

        // 1. seed_material = 0x01 || V || entropy_input || additional_input.
        // 2. seed = Hash_df (seed_material, seedlen).
        // 3. V = seed.
        in_wiped_frame::<SEED_WIPED_STACK_WORDS, _>(|| {
            let old_v = self.state.v.clone();
            let old_v = &(*old_v)[..H::SEED_LEN];
            let v = &mut (*self.state.v)[..H::SEED_LEN];
            match H::HASH {
                SupportedHash::SHA256 => {
                    hash_df::<SHA256>(&[0x01], old_v, seed.ref_to_bytes(), additional_input, v)
                }
                SupportedHash::SHA512 => {
                    hash_df::<SHA512>(&[0x01], old_v, seed.ref_to_bytes(), additional_input, v)
                }
            }

            // 4. C = Hash_df ((0x00 || V), seedlen). Comment: Preceed with a byte of all zeros.
            let v = &(*self.state.v)[..H::SEED_LEN];
            let c = &mut (*self.state.c)[..H::SEED_LEN];
            match H::HASH {
                SupportedHash::SHA256 => hash_df::<SHA256>(&[0u8], v, &[0u8; 0], &[0u8; 0], c),
                SupportedHash::SHA512 => hash_df::<SHA512>(&[0u8], v, &[0u8; 0], &[0u8; 0], c),
            }
        });

        // 5. reseed_counter = 1.
        *self.state.reseed_counter = 1;

        // 6. Return (V, C, and reseed_counter).
        Ok(())
    }

    fn generate_out(&mut self, additional_input: &[u8], out: &mut [u8]) -> Result<usize, RNGError> {
        // Hash_DRBG_Generate Process:
        // 1. If reseed_counter > reseed_interval, then return an indication that a reseed is required.
        // 2. If (additional_input ≠ Null), then do
        //   2.1 w = Hash (0x02 || V || additional_input).
        //   2.2 V = (V + w) mod 2^seedlen.
        // 3. (returned_bits) = Hashgen (requested_number_of_bits, V).
        // 4. H = Hash (0x03 || V).
        // 5. V = (V + H + C + reseed_counter) mod 2^seedlen.
        // 6. reseed_counter = reseed_counter + 1.
        // 7. Return (SUCCESS, returned_bits, V, C, reseed_counter).

        // Before any check, so that an error leaves no stale bytes in `out`.
        out.fill(0);

        // Every output of the DRBG comes through here; in the FIPS 140-3 error state none does.
        // A panic, as the module's other existing workers give: the error is the module's, not
        // this call's.
        #[cfg(feature = "fips")]
        bouncycastle_core::fips::assert_operational(
            bouncycastle_core::fips::SelfTestedAlgorithm::Hash_DRBG,
        );

        if !self.admin_info.instantiated {
            return Err(RNGError::Uninitialized);
        }
        if out.len() as u64 > H::MAX_BYTES_PER_REQUEST {
            return Err(RNGError::GenericError(
                "Requested number of bytes exceeds the maximum per request allowed by the DRBG instance",
            ));
        }
        if additional_input.len() as u64 > H::MAX_ADDITIONAL_INPUT_LEN {
            return Err(RNGError::GenericError(
                "Additional input exceeds the maximum length allowed by the DRBG instance",
            ));
        }

        // 1. If reseed_counter > reseed_interval, then return an indication that a reseed is required.
        if *self.state.reseed_counter > H::RESEED_INTERVAL {
            return Err(RNGError::ReseedRequired);
        }

        // 2. If (additional_input ≠ Null), then do
        //   2.1 w = Hash (0x02 || V || additional_input).
        //   2.2 V = (V + w) mod 2^seedlen.
        let v = &mut (*self.state.v)[..H::SEED_LEN];
        if !additional_input.is_empty() {
            match H::HASH {
                SupportedHash::SHA256 => {
                    let mut h = SHA256::new();
                    h.do_update(&[0x02]);
                    h.do_update(v);
                    h.do_update(additional_input);

                    let mut w: Secret<[u8; SHA256::OUTPUT_LEN]> = Secret::new();
                    h.finish_into(&finish_token(), &mut *w);
                    add_to_array(v, &*w);
                }
                SupportedHash::SHA512 => {
                    let mut h = SHA512::new();
                    h.do_update(&[0x02]);
                    h.do_update(v);
                    h.do_update(additional_input);

                    let mut w: Secret<[u8; SHA512::OUTPUT_LEN]> = Secret::new();
                    h.finish_into(&finish_token(), &mut *w);
                    add_to_array(v, &*w);
                }
            }
        }

        // 3. (returned_bits) = Hashgen (requested_number_of_bits, V).
        if !out.is_empty() {
            // If zero bytes of output is requested, we can skip the hashgen step because this step
            // is purely producing output and has no side-effect on the state.
            // But we do want to continue below to roll the state and increment the request counter.
            match H::HASH {
                SupportedHash::SHA256 => {
                    hashgen::<SHA256>(v, out);
                }
                SupportedHash::SHA512 => {
                    hashgen::<SHA512>(v, out);
                }
            }
        }

        // 4. H = Hash (0x03 || V). `h` is sliced to the hash's outlen: H is an outlen-bit
        // integer, added at the low end of V in step 5.
        let mut h: Secret<[u8; LARGEST_HASHER_OUTPUT_LEN]> = Secret::new();
        let h = &mut h[..H::OUTPUT_LEN];
        match H::HASH {
            SupportedHash::SHA256 => {
                let mut sha = SHA256::default();
                sha.do_update(&[0x03]);
                sha.do_update(v);
                sha.finish_into(&finish_token(), h);
            }
            SupportedHash::SHA512 => {
                let mut sha = SHA512::default();
                sha.do_update(&[0x03]);
                sha.do_update(v);
                sha.finish_into(&finish_token(), h);
            }
        };

        // 5. V = (V + H + C + reseed_counter) mod 2^seedlen. Every operand is a big-endian
        // integer aligned at the low end of V; the counter's bytes are its big-endian ones.
        add_to_array(v, h);
        add_to_array(v, &(*self.state.c)[..H::SEED_LEN]);
        add_to_array(v, &self.state.reseed_counter.to_be_bytes());

        // 6. reseed_counter = reseed_counter + 1.
        *self.state.reseed_counter += 1;

        // 7. Return (SUCCESS, returned_bits, V, C, reseed_counter).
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

impl<H: HashDRBG80090AParams> RNG for HashDRBG80090A<H> {
    fn next_int(&mut self) -> Result<u32, RNGError> {
        let mut out = [0u8; 4];
        self.generate_out("next_int".as_bytes(), &mut out)?;
        Ok(u32::from_le_bytes(out))
    }

    fn next_bytes_out(&mut self, out: &mut [u8]) -> Result<usize, RNGError> {
        out.fill(0);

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

/// `Hash_df` as defined in SP 800-90A Rev. 1 Section 10.3.1: `temp = temp || Hash(counter ||
/// no_of_bits_to_return || input_string)` for `len = ceil(no_of_bits_to_return / outlen)` blocks,
/// with `counter` an 8-bit value starting at 1 and `no_of_bits_to_return` "represented as a
/// 32-bit integer", i.e. as its four big-endian bytes, which is what the CAVP vectors use.
/// `no_of_bits_to_return` is eight times the length of the provided output buffer.
/// Because array concatenation is not available in a no_std / no_alloc build, this takes many input parameters.
// To leave a parameter unused, simply provide an empty array &[0u8;0]
fn hash_df<H: HashOneShot + HashAlgParams>(
    in1: &[u8],
    in2: &[u8],
    in3: &[u8],
    in4: &[u8],
    out: &mut [u8],
) {
    // Note: all lengths here are in bytes, whereas the spec uses bits.

    // The implementation panic! here because this is private and shouldn't get into weird inputs.
    if out.len() > 255 * H::OUTPUT_LEN {
        panic!("hash_df can't produce that much output!")
    }

    out.fill(0);

    // out is "temp" in SP 800-90Ar1
    let no_of_bits_to_return: u32 = (out.len() * 8) as u32;
    let len = u32::div_ceil(out.len() as u32, H::OUTPUT_LEN as u32);
    let mut counter: u8 = 0x01;

    // note: this could probably be performance optimized a tiny bit by pulling no_of_bits_to_return.to_le_bytes()
    // out of the loop and by merging i and counter into the same variable.
    for i in 1..len {
        let mut h = H::default();
        h.do_update(&[counter]);
        h.do_update(&no_of_bits_to_return.to_be_bytes());
        h.do_update(in1);
        h.do_update(in2);
        h.do_update(in3);
        h.do_update(in4);
        h.finish_into(
            &finish_token(),
            &mut out[((i - 1) as usize) * H::OUTPUT_LEN..(i as usize) * H::OUTPUT_LEN],
        );

        counter += 1;
    }

    // Handle the last block separately since not all of it will fit in the output buffer.
    // TODO: Check whether it is necessary to do a last block,
    // or was the requested number of bits already a multiple of the output length
    let bytes_written = (len - 1) as usize * H::OUTPUT_LEN;
    let remainder = out.len() - bytes_written;
    if remainder != 0 {
        let mut h = H::default();
        h.do_update(&[counter]);
        h.do_update(&no_of_bits_to_return.to_be_bytes());
        h.do_update(in1);
        h.do_update(in2);
        h.do_update(in3);
        h.do_update(in4);

        let mut temp: Secret<[u8; LARGEST_HASHER_OUTPUT_LEN]> = Secret::new();
        h.finish_into(&finish_token(), &mut *temp);

        // Copy only what we need from the last block.
        out[bytes_written..].copy_from_slice(&temp[..remainder]);
    }
}

/// Known answers computed independently in Python from Section 10.3.1 (`hashlib`, `counter` as
/// one byte from 1, `no_of_bits_to_return` as `to_bytes(4, "big")`), not from this function; the
/// previous expected value here was this function's own output and anchored a little-endian
/// length. The CAVP `Hash_DRBG.rsp` suites in `tests/` are the end-to-end check.
#[test]
fn test_hash_df() {
    use std::vec;
    use std::vec::Vec;
    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }
    // The four inputs concatenate to 01 02 03 04 05 06 07 08 09; 100 bytes of output.
    let mut out = [0u8; 100];
    hash_df::<SHA256>(&[0x01, 0x02, 0x03], &[0x04, 0x05], &[0x06, 0x07], &[0x08, 0x09], &mut out);
    assert_eq!(
        out.to_vec(),
        hex(
            "abeaf302decd192379a95a7a11d248a6e42a631b776d290d4e3003ad6d773f2c3d3943c83dbf789f45629ea0\
             3c48353bf16fc6d193d61422de4683a2b369a106aa4269a1a40acd90f572ef5206cd4370ac43366f0b8e9d85\
             314eaac6352274add09c4097"
        )
    );
    let mut out = [0u8; 100];
    hash_df::<SHA512>(&[0x01, 0x02, 0x03], &[0x04, 0x05], &[0x06, 0x07], &[0x08, 0x09], &mut out);
    assert_eq!(
        out.to_vec(),
        hex(
            "c056d412f5f174c371b71c63ca77eeaaacddca954ce583d09100504eed4f15e15439df83becf02b36967f51c\
             70dd8fa6bf4263c23635cd3cc512d8442e63ed700ddec045ea860082843abc26291c1fc763117eb274d81581\
             1a456eac69b0363ac6ecbc81"
        )
    );

    // Test success with out.len() at the maximum allowed for SHA256 (255 * 32 = 8160)
    let mut out_max_sha256 = vec![0u8; 255 * 32];
    hash_df::<SHA256>(&[0x01], &[0x02], &[0x03], &[0x04], &mut out_max_sha256);
    assert_ne!(out_max_sha256, vec![0u8; 255 * 32]);

    // Test panic with out.len() exceeding the maximum for SHA256
    let mut out_too_large_sha256 = vec![0u8; 255 * 32 + 1];
    let result_sha256 = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        hash_df::<SHA256>(&[0x01], &[0x02], &[0x03], &[0x04], &mut out_too_large_sha256);
    }));
    assert!(result_sha256.is_err());

    // Test success with out.len() at the maximum allowed for SHA512 (255 * 64 = 16320)
    let mut out_max_sha512 = vec![0u8; 255 * 64];
    hash_df::<SHA512>(&[0x01], &[0x02], &[0x03], &[0x04], &mut out_max_sha512);
    assert_ne!(out_max_sha512, vec![0u8; 255 * 64]);
    // make sure the last block got written to
    assert_ne!(out_max_sha512[254 * 64..], [0u8; 64]);

    // Test panic with out.len() exceeding the maximum for SHA512
    let mut out_too_large_sha512 = vec![0u8; 255 * 64 + 1];
    let result_sha512 = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        hash_df::<SHA512>(&[0x01], &[0x02], &[0x03], &[0x04], &mut out_too_large_sha512);
    }));
    assert!(result_sha512.is_err());
}

fn hashgen<H: HashOneShot + HashAlgParams>(v: &[u8], out: &mut [u8]) {
    // Hashgen Process:
    // 1. m = ceil(requested_no_of_bits / outlen)
    // 2. data = V.
    // 3. W = the Null string.
    // 4. For i = 1 to m
    //   4.1 w = Hash (data).
    //   4.2 W = W || w.
    //   4.3 data = (data + 1) mod 2^seedlen.
    // 5. returned_bits = leftmost (W, requested_no_of_bits).
    // 6. Return (returned_bits).

    // 1. m = ceil(requested_no_of_bits / outlen)
    out.fill(0);

    let m = u32::div_ceil(out.len() as u32, H::OUTPUT_LEN as u32);

    // requested_no_of_bits = out.len(); `data` is seedlen bytes, as `v` is.
    let mut data: Secret<[u8; LARGEST_SEED_LEN]> = Secret::new();
    let data = &mut data[..v.len()];
    data.copy_from_slice(v);
    // W = out

    // 4. For i = 1 to m
    //   4.1 w = Hash (data).
    //   4.2 W = W || w.
    //   4.3 data = (data + 1) mod 2^seedlen.
    for i in 1..m {
        H::hash_out(
            data,
            &mut out[((i - 1) as usize) * H::OUTPUT_LEN..(i as usize) * H::OUTPUT_LEN],
        );
        add_to_array(data, &[0x01]);
    }

    // Handle the last block separately since not all of it will fit in the output buffer.
    // TODO: Check whether it is necessary to do a last block,
    // or was the requested number of bits already a multiple of the output length
    let bytes_written = (m - 1) as usize * H::OUTPUT_LEN;
    let remainder = out.len() - bytes_written;
    if remainder != 0 {
        let mut temp: Secret<[u8; LARGEST_HASHER_OUTPUT_LEN]> = Secret::new();
        H::hash_out(data, &mut *temp);

        // Copy only what we need from the last block.
        out[bytes_written..].copy_from_slice(&temp[..remainder]);
    }
}

/// This will always add the shorter length byte array mathematically to the
/// longer length byte array.
/// Mathematically, this is
///   longer + shorter (mod longer.len())
/// Be careful....
fn add_to_array(longer: &mut [u8], shorter: &[u8]) {
    if shorter.len() > longer.len() {
        panic!("add_to_array: shorter array is longer than longer array!")
    }

    let mut carry: u8 = 0;

    // Add the overlapping portion
    for i in 1..=shorter.len() {
        let res = (longer[longer.len() - i] as u16)
            + (shorter[shorter.len() - i] as u16)
            + (carry as u16);
        carry = if res > 0xFF { 1 } else { 0 };
        longer[longer.len() - i] = res as u8;
    }

    // Propagate carry through the remaining bytes
    for i in (shorter.len() + 1)..=longer.len() {
        let res = (longer[longer.len() - i] as u16) + (carry as u16);
        carry = if res > 0xFF { 1 } else { 0 };
        longer[longer.len() - i] = res as u8;
    }
}

#[test]
fn test_add_to_array() {
    let mut longer = [0x0F, 0xFF, 0xFF, 0xFF];
    let shorter = [0x01];
    add_to_array(&mut longer, &shorter);
    assert_eq!(longer, [0x10, 0x00, 0x00, 0x00]);

    let mut longer = [0x0F, 0xFF, 0xFE, 0xFE];
    let shorter = [0x01];
    add_to_array(&mut longer, &shorter);
    assert_eq!(longer, [0x0F, 0xFF, 0xFE, 0xFF]);

    let mut longer = [0x0F, 0xFF, 0xFE, 0xFF];
    let shorter = [0x01];
    add_to_array(&mut longer, &shorter);
    assert_eq!(longer, [0x0F, 0xFF, 0xFF, 0x00]);

    let mut longer = [0x1F, 0xFF, 0xFF, 0xFF];
    let shorter = [0xE0, 0x00, 0x00, 0x02];
    add_to_array(&mut longer, &shorter);
    assert_eq!(longer, [0x00, 0x00, 0x00, 0x01]);

    let mut longer = [0xFF];
    let shorter = [0x01];
    add_to_array(&mut longer, &shorter);
    assert_eq!(longer, [0x00]);

    let mut longer = [0x00, 0x01];
    let shorter = [0xFF];
    add_to_array(&mut longer, &shorter);
    assert_eq!(longer, [0x01, 0x00]);

    let mut longer = [0x00, 0x00, 0xFF];
    let shorter = [0x00, 0x01];
    add_to_array(&mut longer, &shorter);
    assert_eq!(longer, [0x00, 0x01, 0x00]);

    let mut longer = [0x00, 0x00, 0xFF];
    let shorter = [0x0C, 0x01];
    add_to_array(&mut longer, &shorter);
    assert_eq!(longer, [0x00, 0x0D, 0x00]);

    let mut longer = [0x00, 0xFF];
    let shorter = [0x00, 0x01];
    add_to_array(&mut longer, &shorter);
    assert_eq!(longer, [0x01, 0x00]);

    let mut longer = [0x00, 0x00, 0xFF];
    let shorter = [0x00, 0x0C, 0x01];
    add_to_array(&mut longer, &shorter);
    assert_eq!(longer, [0x00, 0x0D, 0x00]);

    let mut longer = [0x00, 0x00, 0xFF];
    let shorter = [0x00, 0x0F, 0x01];
    add_to_array(&mut longer, &shorter);
    assert_eq!(longer, [0x00, 0x10, 0x00]);

    let mut longer = [0x00, 0x00, 0xFC];
    let shorter = [0x00, 0x0F, 0x01];
    add_to_array(&mut longer, &shorter);
    assert_eq!(longer, [0x00, 0x0F, 0xFD]);

    let mut longer = [0x00, 0x0F, 0xFC];
    let shorter = [0x00, 0x1F, 0x01];
    add_to_array(&mut longer, &shorter);
    assert_eq!(longer, [0x00, 0x2E, 0xFD]);
}

/// Section 10.1.1.4 step 1: the request numbered `reseed_interval` is served, the next one is
/// refused until a reseed, which starts the count again.
#[test]
fn a_reseed_is_required_after_the_reseed_interval() {
    use bouncycastle_core::key_material::KeyMaterial;

    fn check<H: HashDRBG80090AParams>() {
        let seed = || KeyMaterial::<32>::from_bytes_as_type(&[0x5A; 32], KeyType::Seed).unwrap();
        let mut drbg = HashDRBG80090A::<H>::new_uninitialized_ungated();
        drbg.instantiate(false, seed(), &seed(), &[], SecurityStrength::_128bit).unwrap();
        assert_eq!(*drbg.state.reseed_counter, 1);

        *drbg.state.reseed_counter = H::RESEED_INTERVAL;
        let mut out = [0u8; 16];
        assert_eq!(drbg.generate_out(&[], &mut out), Ok(16));
        assert_eq!(*drbg.state.reseed_counter, H::RESEED_INTERVAL + 1);

        let mut out = [0xAAu8; 16];
        assert_eq!(drbg.generate_out(&[], &mut out), Err(RNGError::ReseedRequired));
        assert_eq!(out, [0u8; 16]);
        assert_eq!(drbg.next_int(), Err(RNGError::ReseedRequired));

        drbg.reseed(&seed(), &[]).unwrap();
        assert_eq!(*drbg.state.reseed_counter, 1);
        assert_eq!(drbg.generate_out(&[], &mut out), Ok(16));
    }
    check::<HashDRBG80090AParams_SHA256>();
    check::<HashDRBG80090AParams_SHA512>();
}
