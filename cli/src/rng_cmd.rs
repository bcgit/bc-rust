//! The `rng` subcommand: bytes from a Hash_DRBG or an HMAC_DRBG (SP 800-90A Rev. 1 Sections 10.1.1
//! and 10.1.2), seeded from the operating system, or (not in the approved-mode CLI) from a
//! CTR_DRBG with its derivation function (Section 10.2.1), or from a file for a reproducible
//! stream.

use crate::error::CliError;
#[cfg(not(bc_approved_only))]
use crate::helpers::read_secret_file;
use crate::helpers::{CHUNK_LEN, flush_stdout, write_secret_bytes_or_hex, write_stdout};
#[cfg(not(bc_approved_only))]
use bouncycastle::core::hazmat::do_hazardous_operations;
#[cfg(not(bc_approved_only))]
use bouncycastle::core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle::core::security_strength::SecurityStrength;
use bouncycastle::core::traits::{RNG, RNGExt};
#[cfg(not(bc_approved_only))]
use bouncycastle::rng::SP800_90A_DRBG;
#[cfg(not(bc_approved_only))]
use bouncycastle::rng::hazmat::NewUninitialized;
#[cfg(not(bc_approved_only))]
use bouncycastle::rng::{CTRDRBG_AES128, CTRDRBG_AES192, CTRDRBG_AES256};
use bouncycastle::rng::{HMACDRBG_SHA256, HMACDRBG_SHA512, HashDRBG_SHA256, HashDRBG_SHA512};
use bouncycastle_utils::secret::Secret;
use clap::ValueEnum;

/// The DRBG mechanism of SP 800-90A Rev. 1: Hash_DRBG (Section 10.1.1), HMAC_DRBG (Section
/// 10.1.2) or CTR_DRBG with its derivation function (Section 10.2.1).
#[derive(ValueEnum, Clone, Copy, Debug)]
pub(crate) enum DrbgMechanism {
    Hash,
    Hmac,
    // Not self-tested, so not a service of the approved-mode CLI.
    #[cfg(not(bc_approved_only))]
    Ctr,
}

/// The hash under a Hash_DRBG or an HMAC_DRBG: SHA-256 gives a 128-bit instance, SHA-512 a
/// 256-bit one.
#[derive(ValueEnum, Clone, Copy, Debug)]
pub(crate) enum DrbgHash {
    Sha256,
    Sha512,
}

/// The block cipher under a CTR_DRBG, whose key length is the instance's strength.
#[cfg(not(bc_approved_only))]
#[derive(ValueEnum, Clone, Copy, Debug)]
pub(crate) enum DrbgCipher {
    Aes128,
    Aes192,
    Aes256,
}

/// What one invocation asks for, whichever DRBG gives it.
struct Request<'a> {
    len: Option<u32>,
    output_hex: bool,
    /// The approved-mode CLI has none: a DRBG instantiated from a caller's file gives the same
    /// stream every run, which is not an approved random bit generation service.
    #[cfg(not(bc_approved_only))]
    seed_file: &'a Option<String>,
    #[cfg(bc_approved_only)]
    _no_seed_file: core::marker::PhantomData<&'a ()>,
}

impl Request<'_> {
    /// The stream of a `D`: instantiated at `strength` from the seed file if there is one, and
    /// otherwise made by `from_os`.
    #[cfg(not(bc_approved_only))]
    fn stream<D: RNG + NewUninitialized + SP800_90A_DRBG>(
        &self,
        from_os: fn() -> D,
        strength: SecurityStrength,
    ) -> Result<(), CliError> {
        match self.seed_file {
            Some(file) => generate(seeded::<D>(file, strength)?, self.len, self.output_hex),
            None => generate(from_os(), self.len, self.output_hex),
        }
    }

    /// The stream of the `D` that `from_os` makes.
    #[cfg(bc_approved_only)]
    fn stream<D: RNG>(
        &self,
        from_os: fn() -> D,
        _strength: SecurityStrength,
    ) -> Result<(), CliError> {
        generate(from_os(), self.len, self.output_hex)
    }
}

/// `hash` is Hash_DRBG's and HMAC_DRBG's, SHA-512 if not given, and `cipher` CTR_DRBG's, AES-256
/// if not given; either given with the other's mechanism is refused.
pub(crate) fn rng_cmd(
    len: Option<u32>,
    mechanism: DrbgMechanism,
    hash: Option<DrbgHash>,
    #[cfg(not(bc_approved_only))] cipher: Option<DrbgCipher>,
    #[cfg(not(bc_approved_only))] seed_file: &Option<String>,
    output_hex: bool,
) -> Result<(), CliError> {
    const S128: SecurityStrength = SecurityStrength::_128bit;
    const S256: SecurityStrength = SecurityStrength::_256bit;
    let request = Request {
        len,
        output_hex,
        #[cfg(not(bc_approved_only))]
        seed_file,
        #[cfg(bc_approved_only)]
        _no_seed_file: core::marker::PhantomData,
    };
    // The hash of a Hash_DRBG or an HMAC_DRBG, which has no cipher.
    let hash_alone = || {
        #[cfg(not(bc_approved_only))]
        if cipher.is_some() {
            return Err(CliError::Error(
                "--cipher is for --mechanism ctr; with hash and hmac the choice is --hash".into(),
            ));
        }
        Ok(hash.unwrap_or(DrbgHash::Sha512))
    };
    match mechanism {
        DrbgMechanism::Hash => match hash_alone()? {
            DrbgHash::Sha256 => request.stream(HashDRBG_SHA256::new_from_os, S128),
            DrbgHash::Sha512 => request.stream(HashDRBG_SHA512::new_from_os, S256),
        },
        DrbgMechanism::Hmac => match hash_alone()? {
            DrbgHash::Sha256 => request.stream(HMACDRBG_SHA256::new_from_os, S128),
            DrbgHash::Sha512 => request.stream(HMACDRBG_SHA512::new_from_os, S256),
        },
        #[cfg(not(bc_approved_only))]
        DrbgMechanism::Ctr => {
            if hash.is_some() {
                return Err(CliError::Error(
                    "--hash is for --mechanism hash and hmac; with ctr the choice is --cipher"
                        .into(),
                ));
            }
            match cipher.unwrap_or(DrbgCipher::Aes256) {
                DrbgCipher::Aes128 => request.stream(CTRDRBG_AES128::new_from_os, S128),
                DrbgCipher::Aes192 => {
                    request.stream(CTRDRBG_AES192::new_from_os, SecurityStrength::_192bit)
                }
                DrbgCipher::Aes256 => request.stream(CTRDRBG_AES256::new_from_os, S256),
            }
        }
    }
}

/// A DRBG instantiated from the bytes of `file` as its entropy input, with an empty nonce and
/// personalization string (SP 800-90A Rev. 1 Section 10.1.1.2, 10.1.2.3 or 10.2.1.3.2): the same
/// file gives the same stream, which is the point, and the reason the help calls it hazardous.
/// With no nonce, the seed must carry 3/2 of the instance's strength (Section 9.1), which the
/// library checks by its length.
#[cfg(not(bc_approved_only))]
fn seeded<D: NewUninitialized + SP800_90A_DRBG>(
    file: &str,
    strength: SecurityStrength,
) -> Result<D, CliError> {
    let mut seed = read_secret_file(file)?;
    do_hazardous_operations(&mut seed, |seed| seed.set_key_type(KeyType::Seed))
        .map_err(|e| CliError::Error(format!("couldn't use the seed file: {e:?}")))?;
    let mut drbg = D::new_uninitialized();
    drbg.instantiate(false, seed, &KeyMaterial::<0>::new(), &[], strength).map_err(|e| {
        CliError::Error(format!(
            "couldn't instantiate the DRBG from the seed file (with no nonce it must be at least {} bytes): {e:?}",
            strength.as_int() * 3 / 16
        ))
    })?;
    Ok(drbg)
}

fn generate(mut rng: impl RNG, len: Option<u32>, output_hex: bool) -> Result<(), CliError> {
    // The output may be used as a key: the buffer is wiped when the function returns, a failed
    // write (the usual end of `rng | head -c N`) included.
    let mut buf = Secret::<[u8; CHUNK_LEN]>::new();

    let loop_forever = len.is_none();
    let mut bytes_left_to_write = len.unwrap_or(u32::MAX) as usize;
    while loop_forever || bytes_left_to_write > 0 {
        rng.next_bytes_exact_out(&mut *buf)
            .map_err(|e| CliError::Error(format!("the DRBG refused to generate: {e:?}")))?;

        let n = bytes_left_to_write.min(CHUNK_LEN);
        write_secret_bytes_or_hex(&buf[..n], output_hex)?;
        bytes_left_to_write -= n;
    }
    // Only a hex line gets a terminator: raw output is exactly `len` bytes, so that
    // `rng --len 16 > key.bin` is a 16-byte key and not a 17-byte one.
    if output_hex {
        write_stdout(b"\n")?;
    }
    drop(buf);
    drop(rng);
    flush_stdout()
}
