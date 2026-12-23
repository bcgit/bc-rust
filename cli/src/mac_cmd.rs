//! The MAC subcommands: `hmac-*`, `kmac*` and `kmacxof*`, `aes*-cmac` and `aes*-gmac`, and
//! `poly1305`. A MAC over stdin, computed or verified.

use crate::error::CliError;
#[cfg(bc_approved_only)]
use crate::helpers::block_mode_helpers::refuse_caller_iv;
use crate::helpers::block_mode_helpers::{load_iv, load_key_object_typed};
use crate::helpers::{
    SecretBytes, decode_hex_arg, load_mac_key, squeeze_to_stdout, stream_stdin, write_bytes_or_hex,
    write_stdout,
};
use crate::sha3_cmd::{MAX_FIXED_OUTPUT_LEN, Strength};
use bouncycastle::core::errors::MACError;
use bouncycastle::core::hazmat::finish_token;
use bouncycastle::core::key_material::KeyMaterialTrait;
use bouncycastle::core::key_material::{KeyMaterial, KeyType};
use bouncycastle::core::symmetric_key::{
    FromAnyKeyMaterial, FromKeyMaterial, MACGenerationKey, MACVerificationKey,
    NonceMACGenerationKey, NonceMACVerificationKey,
};
use bouncycastle::core::traits::{Hash, MACGenerator, MACVerifier, XOFSqueezer};
use bouncycastle::digest::hmac::{HMACKey, HMACParams};
#[cfg(not(bc_approved_only))]
use bouncycastle::digest::ripemd::RIPEMD160;
#[cfg(not(bc_approved_only))]
use bouncycastle::digest::sha1::SHA1;
use bouncycastle::digest::sha2::{SHA224, SHA256, SHA384, SHA512, SHA512_224, SHA512_256};
use bouncycastle::digest::sha3::{
    KMAC_MAX_OUTPUT_LEN, KMAC_MIN_OUTPUT_LEN, KMACXOF128, KMACXOF256, KMACXOFInternal,
};
use bouncycastle::digest::sha3::{SHA3_224, SHA3_256, SHA3_384, SHA3_512, SHAKEParams};
#[cfg(not(bc_approved_only))]
use bouncycastle::digest::sm3::SM3;
use bouncycastle::rng::HashDRBG_SHA512;
use bouncycastle::symmetric::aes::{AES128Key, AES192Key, AES256Key};
use bouncycastle::symmetric::modes::{CMAC, GMAC};
#[cfg(not(bc_approved_only))]
use bouncycastle::symmetric::poly1305;
#[cfg(not(bc_approved_only))]
use bouncycastle::symmetric::poly1305::hazmat::key_from_bytes;
use bouncycastle_utils::ct::ct_eq_bytes;

#[allow(non_camel_case_types)]
pub(crate) enum HMACVariant {
    SHA224,
    SHA256,
    SHA384,
    SHA512,
    SHA512_224,
    SHA512_256,
    SHA3_224,
    SHA3_256,
    SHA3_384,
    SHA3_512,
    #[cfg(not(bc_approved_only))]
    SM3,
    #[cfg(not(bc_approved_only))]
    RIPEMD160,
    #[cfg(not(bc_approved_only))]
    SHA1,
}

fn mac_key_error(e: MACError) -> CliError {
    CliError::Error(format!("couldn't build the MAC key: {e:?}"))
}

/// The refusal of a tag that did not verify.
fn verification_failed() -> CliError {
    CliError::Error("MAC verification failed.".to_string())
}

/// The shortest HMAC or KMAC key the approved-mode CLI takes where a short one is disallowed:
/// 112 bits.
#[cfg(bc_approved_only)]
const APPROVED_MIN_MAC_KEY_LEN: usize = 112 / 8;

/// In the approved-mode CLI, refuses `key` if it is shorter than 112 bits, before any input is
/// read. SP 800-131A Rev. 2 Table 9 disallows keys under 112 bits for "HMAC Generation" and for
/// "KMAC Generation and Verification", while "HMAC Verification" under them is "Legacy use"
/// (listed again in IG C.M), so `hmac-*` calls this to generate only and `kmac*` always.
///
/// The library's strength check is not the test here: it checks the strength a key's producer
/// stated, which a key read from the command line has none of, so the commands build their keys
/// allow-weak and the length is checked here instead.
#[cfg(bc_approved_only)]
fn refuse_short_mac_key(key: &SecretBytes, service: &str) -> Result<(), CliError> {
    if key.key_len() < APPROVED_MIN_MAC_KEY_LEN {
        return Err(CliError::Error(format!(
            "{service} needs a key of at least 112 bits ({APPROVED_MIN_MAC_KEY_LEN} bytes) in approved mode (SP 800-131A Rev. 2 Table 9); got {} bytes.",
            key.key_len()
        )));
    }
    Ok(())
}

/// HMAC over `H`, whose tags are `N` bytes, with the allow-weak key form, as every `hmac-*`
/// command uses: a CLI is used for test vectors and scripting, where a short or all-zero key is a
/// legitimate thing to want. The approved-mode CLI refuses a short key for generation first, see
/// `refuse_short_mac_key`.
fn hmac<const N: usize, H>(
    key: &SecretBytes,
    verify_val: &Option<String>,
    output_hex: bool,
) -> Result<(), CliError>
where
    H: HMACParams<MACKey = KeyMaterial<N>>,
{
    let hmac_key = HMACKey::<H>::from_key_material_allow_weak(key).map_err(mac_key_error)?;
    do_mac_with_key(&hmac_key, verify_val, output_hex)
}

pub(crate) fn mac_cmd(
    hmac_variant: HMACVariant,
    key: &Option<String>,
    key_file: &Option<String>,
    verify_val: &Option<String>,
    output_hex: bool,
) -> Result<(), CliError> {
    let key = load_mac_key(key, key_file, None)?;
    #[cfg(bc_approved_only)]
    if verify_val.is_none() {
        refuse_short_mac_key(&key, "HMAC generation")?;
    }
    match hmac_variant {
        HMACVariant::SHA224 => hmac::<28, SHA224>(&key, verify_val, output_hex),
        HMACVariant::SHA256 => hmac::<32, SHA256>(&key, verify_val, output_hex),
        HMACVariant::SHA384 => hmac::<48, SHA384>(&key, verify_val, output_hex),
        HMACVariant::SHA512 => hmac::<64, SHA512>(&key, verify_val, output_hex),
        HMACVariant::SHA512_224 => hmac::<28, SHA512_224>(&key, verify_val, output_hex),
        HMACVariant::SHA512_256 => hmac::<32, SHA512_256>(&key, verify_val, output_hex),
        HMACVariant::SHA3_224 => hmac::<28, SHA3_224>(&key, verify_val, output_hex),
        HMACVariant::SHA3_256 => hmac::<32, SHA3_256>(&key, verify_val, output_hex),
        HMACVariant::SHA3_384 => hmac::<48, SHA3_384>(&key, verify_val, output_hex),
        HMACVariant::SHA3_512 => hmac::<64, SHA3_512>(&key, verify_val, output_hex),
        #[cfg(not(bc_approved_only))]
        HMACVariant::SM3 => hmac::<32, SM3>(&key, verify_val, output_hex),
        #[cfg(not(bc_approved_only))]
        HMACVariant::RIPEMD160 => hmac::<20, RIPEMD160>(&key, verify_val, output_hex),
        #[cfg(not(bc_approved_only))]
        HMACVariant::SHA1 => hmac::<20, SHA1>(&key, verify_val, output_hex),
    }
}

/// KMAC (NIST SP 800-185 Sec 4), which unlike HMAC takes a customization string and a caller-
/// chosen tag length -- both are bound into the computation, so the verifier must use the same.
///
/// The library's KMAC key types carry the tag length as a const parameter, which a command-line
/// argument cannot name, so the command runs KMACXOF and binds the length at its final read:
/// SP 800-185 Sec 4.3.1 differs from Sec 4.3 only in the `right_encode` the final read absorbs,
/// so `KMACXOF`'s final read of `L` bytes is `KMAC(K, X, 8L, S)` exactly, which the `sha3` module's
/// sample-value tests pin against the published vectors.
pub(crate) fn kmac_cmd(
    strength: Strength,
    length: usize,
    customization: &[u8],
    key: &Option<String>,
    key_file: &Option<String>,
    verify_val: &Option<String>,
    output_hex: bool,
) -> Result<(), CliError> {
    if length > MAX_FIXED_OUTPUT_LEN {
        return Err(CliError::Error(format!(
            "a KMAC tag is computed whole; this command takes at most {MAX_FIXED_OUTPUT_LEN} bytes. Use kmacxof* for a long, streamed output."
        )));
    }
    if !(KMAC_MIN_OUTPUT_LEN..=KMAC_MAX_OUTPUT_LEN).contains(&length) {
        return Err(CliError::Error(format!(
            "a KMAC tag is from {KMAC_MIN_OUTPUT_LEN} bytes (SP 800-185 Sec 8.4.2) to {KMAC_MAX_OUTPUT_LEN}, got {length}."
        )));
    }
    let key = load_mac_key(key, key_file, None)?;
    #[cfg(bc_approved_only)]
    refuse_short_mac_key(&key, "KMAC")?;
    match strength {
        Strength::Bits128 => {
            let mut x = KMACXOF128::new(&key, customization, true).map_err(mac_key_error)?;
            kmac_run(&mut x, length, verify_val, output_hex)
        }
        Strength::Bits256 => {
            let mut x = KMACXOF256::new(&key, customization, true).map_err(mac_key_error)?;
            kmac_run(&mut x, length, verify_val, output_hex)
        }
    }
}

/// Streams stdin into `kmac` and binds `length` at the final read, then writes the tag or
/// verifies `--verify` against it in constant time, reporting through the exit status and an
/// `Error:` line as [`do_mac`] does; as there, a `--verify` of the wrong length is refused before
/// any input is read. The sponge holds the key, so it is borrowed and finished where it sits
/// rather than moved.
fn kmac_run<P: SHAKEParams>(
    kmac: &mut KMACXOFInternal<P>,
    length: usize,
    verify_val: &Option<String>,
    output_hex: bool,
) -> Result<(), CliError> {
    let expected = match verify_val {
        Some(verify_val) => {
            let expected = decode_hex_arg(verify_val, "verify")?;
            if expected.len() != length {
                return Err(CliError::Error(format!(
                    "the MAC must be {length} bytes, got {}.",
                    expected.len()
                )));
            }
            Some(expected)
        }
        None => None,
    };
    stream_stdin(|chunk| kmac.do_update(chunk))?;
    let mut tag = vec![0u8; length];
    kmac.finish_squeezer(&finish_token()).do_output_final_out(&mut tag);
    match expected {
        None => {
            write_bytes_or_hex(&tag, output_hex)?;
            write_stdout(b"\n")
        }
        Some(expected) => {
            if ct_eq_bytes(&expected, &tag) {
                return Ok(());
            }
            Err(verification_failed())
        }
    }
}

/// KMACXOF (SP 800-185 Sec 4.3.1): KMAC with the length not bound in, so the output is a
/// stream of any length from `kmac*`'s 4 bytes up. There is nothing to verify against: a reader
/// squeezes the same stream.
pub(crate) fn kmacxof_cmd(
    strength: Strength,
    output_len: usize,
    customization: &[u8],
    key: &Option<String>,
    key_file: &Option<String>,
    output_hex: bool,
) -> Result<(), CliError> {
    // SP 800-185 Sec 8.4.2: "When used as a MAC, applications of this Recommendation shall not
    // select an output length L that is less than 32 bits".
    if output_len < KMAC_MIN_OUTPUT_LEN {
        return Err(CliError::Error(format!(
            "a KMACXOF output is at least {KMAC_MIN_OUTPUT_LEN} bytes (SP 800-185 Sec 8.4.2), got {output_len}."
        )));
    }
    let key = load_mac_key(key, key_file, None)?;
    #[cfg(bc_approved_only)]
    refuse_short_mac_key(&key, "KMACXOF")?;
    match strength {
        Strength::Bits128 => {
            let mut x = KMACXOF128::new(&key, customization, true).map_err(mac_key_error)?;
            kmacxof_run(&mut x, output_len, output_hex)
        }
        Strength::Bits256 => {
            let mut x = KMACXOF256::new(&key, customization, true).map_err(mac_key_error)?;
            kmacxof_run(&mut x, output_len, output_hex)
        }
    }
}

/// `helpers::stream_xof` for a KMACXOF: the sponge holds the key, so it is finished where it
/// sits rather than moved into its squeezer.
fn kmacxof_run<P: SHAKEParams>(
    kmac: &mut KMACXOFInternal<P>,
    output_len: usize,
    output_hex: bool,
) -> Result<(), CliError> {
    stream_stdin(|chunk| kmac.do_update(chunk))?;
    squeeze_to_stdout(kmac.finish_squeezer(&finish_token()), output_len, output_hex)
}

/// AES-CMAC (NIST SP 800-38B) under the key the command's length selects.
pub(crate) fn cmac_cmd<K, const KEY_LEN: usize>(
    alg: &str,
    key: &Option<String>,
    key_file: &Option<String>,
    verify_val: &Option<String>,
    output_hex: bool,
) -> Result<(), CliError>
where
    K: FromKeyMaterial<KEY_LEN> + MACGenerationKey<16> + MACVerificationKey<16>,
{
    let key: K = load_key_object_typed(key, key_file, alg, KeyType::MACKey)?;
    do_mac_with_key(&key, verify_val, output_hex)
}

pub(crate) fn aes128_cmac_cmd(
    key: &Option<String>,
    key_file: &Option<String>,
    verify_val: &Option<String>,
    output_hex: bool,
) -> Result<(), CliError> {
    cmac_cmd::<AES128Key<CMAC>, 16>("AES-128", key, key_file, verify_val, output_hex)
}

pub(crate) fn aes192_cmac_cmd(
    key: &Option<String>,
    key_file: &Option<String>,
    verify_val: &Option<String>,
    output_hex: bool,
) -> Result<(), CliError> {
    cmac_cmd::<AES192Key<CMAC>, 24>("AES-192", key, key_file, verify_val, output_hex)
}

pub(crate) fn aes256_cmac_cmd(
    key: &Option<String>,
    key_file: &Option<String>,
    verify_val: &Option<String>,
    output_hex: bool,
) -> Result<(), CliError> {
    cmac_cmd::<AES256Key<CMAC>, 32>("AES-256", key, key_file, verify_val, output_hex)
}

/// The GMAC nonce length: GCM's 12 bytes (SP 800-38D Sec 5.2.1.1's recommended IV length).
const GMAC_NONCE_LEN: usize = 12;
/// The GMAC tag length the `aes*-gmac` commands fix, as `aes*-gcm` do: the full 128 bits.
const GMAC_TAG_LEN: usize = 16;

/// The approved-mode CLI's refusal of a caller's IV for GMAC generation, asked before the key
/// is made: a request that is refused runs no self-test.
#[cfg(bc_approved_only)]
fn refuse_gmac_caller_iv(
    iv: &Option<String>,
    iv_file: &Option<String>,
    verify_val: &Option<String>,
) -> Result<(), CliError> {
    refuse_caller_iv(verify_val.is_none() && (iv.is_some() || iv_file.is_some()), "GMAC generation")
}

/// AES-GMAC (NIST SP 800-38D Sec 5.2): a GCM tag over the data as AAD. A tag is bound to a
/// nonce, so the shape is the MAC commands' with the IV flags of `aes*-gcm` added. Without
/// `--iv` the nonce is drawn from the OS-backed DRBG and written ahead of the tag, so the
/// output is `nonce || tag` and a reader has what it needs; with `--iv` only the tag is
/// written. `--verify` takes the tag, with `--iv`, or the 28-byte `nonce || tag` without it. The
/// approved-mode CLI takes `--iv` to verify only, see
/// `helpers::block_mode_helpers::refuse_caller_iv`.
fn gmac_run<K>(
    key: &K,
    iv: Option<[u8; GMAC_NONCE_LEN]>,
    verify_val: &Option<String>,
    output_hex: bool,
) -> Result<(), CliError>
where
    K: NonceMACGenerationKey<GMAC_NONCE_LEN, GMAC_TAG_LEN>
        + NonceMACVerificationKey<GMAC_NONCE_LEN, GMAC_TAG_LEN>,
{
    match verify_val {
        None => {
            let (mut mac, generated) = match iv {
                Some(iv) => (key.create_generator_nonce(&iv), None),
                None => key
                    .create_generator(&mut HashDRBG_SHA512::new_from_os())
                    .map(|(nonce, mac)| (mac, Some(nonce)))
                    .map_err(|e| CliError::Error(format!("couldn't draw the nonce: {e:?}")))?,
            };
            stream_stdin(|chunk| mac.do_update(chunk))?;
            let tag = mac.do_final();
            if let Some(nonce) = generated {
                write_bytes_or_hex(&nonce, output_hex)?;
            }
            write_bytes_or_hex(&tag, output_hex)?;
            write_stdout(b"\n")
        }
        Some(verify_val) => {
            let given = decode_hex_arg(verify_val, "verify")?;
            let (nonce, tag): ([u8; GMAC_NONCE_LEN], &[u8]) = match iv {
                Some(iv) => (iv, &given),
                None => {
                    if given.len() != GMAC_NONCE_LEN + GMAC_TAG_LEN {
                        return Err(CliError::Error(format!(
                            "without --iv, --verify takes the {GMAC_NONCE_LEN}-byte nonce followed by the {GMAC_TAG_LEN}-byte tag."
                        )));
                    }
                    let (nonce, tag) = given.split_at(GMAC_NONCE_LEN);
                    (nonce.try_into().expect("split at the nonce length"), tag)
                }
            };
            let tag: &[u8; GMAC_TAG_LEN] = tag.try_into().map_err(|_| {
                CliError::Error(format!("the tag must be {GMAC_TAG_LEN} bytes, got {}.", tag.len()))
            })?;
            let mut mac = key.create_verifier(&nonce);
            stream_stdin(|chunk| mac.do_update(chunk))?;
            if mac.do_verify_final(tag).is_ok() {
                return Ok(());
            }
            Err(verification_failed())
        }
    }
}

pub(crate) fn aes128_gmac_cmd(
    key: &Option<String>,
    key_file: &Option<String>,
    iv: &Option<String>,
    iv_file: &Option<String>,
    verify_val: &Option<String>,
    output_hex: bool,
) -> Result<(), CliError> {
    #[cfg(bc_approved_only)]
    refuse_gmac_caller_iv(iv, iv_file, verify_val)?;
    let key: AES128Key<GMAC> = load_key_object_typed(key, key_file, "AES-128", KeyType::MACKey)?;
    gmac_run(&key, load_iv::<GMAC_NONCE_LEN>(iv, iv_file)?, verify_val, output_hex)
}

pub(crate) fn aes192_gmac_cmd(
    key: &Option<String>,
    key_file: &Option<String>,
    iv: &Option<String>,
    iv_file: &Option<String>,
    verify_val: &Option<String>,
    output_hex: bool,
) -> Result<(), CliError> {
    #[cfg(bc_approved_only)]
    refuse_gmac_caller_iv(iv, iv_file, verify_val)?;
    let key: AES192Key<GMAC> = load_key_object_typed(key, key_file, "AES-192", KeyType::MACKey)?;
    gmac_run(&key, load_iv::<GMAC_NONCE_LEN>(iv, iv_file)?, verify_val, output_hex)
}

pub(crate) fn aes256_gmac_cmd(
    key: &Option<String>,
    key_file: &Option<String>,
    iv: &Option<String>,
    iv_file: &Option<String>,
    verify_val: &Option<String>,
    output_hex: bool,
) -> Result<(), CliError> {
    #[cfg(bc_approved_only)]
    refuse_gmac_caller_iv(iv, iv_file, verify_val)?;
    let key: AES256Key<GMAC> = load_key_object_typed(key, key_file, "AES-256", KeyType::MACKey)?;
    gmac_run(&key, load_iv::<GMAC_NONCE_LEN>(iv, iv_file)?, verify_val, output_hex)
}

/// Poly1305 (RFC 8439 Sec 2.5) under a 32-byte one-time key, which must never MAC a second
/// message. The tag is always the full 16 bytes.
#[cfg(not(bc_approved_only))]
pub(crate) fn poly1305_cmd(
    key: &Option<String>,
    key_file: &Option<String>,
    verify_val: &Option<String>,
    output_hex: bool,
) -> Result<(), CliError> {
    let key = load_mac_key(key, key_file, None)?;
    // No key policy, as the other MAC commands take their allow-weak forms: a CLI is used for test
    // vectors and scripting, where a weak or all-zero key is a legitimate thing to want.
    let Ok(bytes) = <&[u8; poly1305::KEY_LEN]>::try_from(key.ref_to_bytes()) else {
        return Err(CliError::Error(format!(
            "Poly1305 needs a 32-byte one-time key, got {} bytes.",
            key.key_len()
        )));
    };
    // One key, one worker: whichever direction the command runs makes the one worker.
    do_mac(
        || key_from_bytes(bytes).into_generator(),
        || key_from_bytes(bytes).into_verifier(),
        verify_val,
        output_hex,
    )
}

/// [`do_mac`] over the workers a reusable MAC key hands out.
pub(crate) fn do_mac_with_key<const N: usize, K>(
    key: &K,
    verify_val: &Option<String>,
    output_hex: bool,
) -> Result<(), CliError>
where
    K: MACGenerationKey<N> + MACVerificationKey<N>,
{
    do_mac(|| key.create_generator(), || key.create_verifier(), verify_val, output_hex)
}

/// Streams stdin into a generator and writes the tag, or into a verifier and checks `--verify`
/// against it, reporting the outcome through the exit status (0 verified, 255 not) and an
/// `Error:` line. Only the direction the command runs is made.
pub(crate) fn do_mac<const N: usize, G: MACGenerator<N>, V: MACVerifier<N>>(
    make_generator: impl FnOnce() -> G,
    make_verifier: impl FnOnce() -> V,
    verify_val: &Option<String>,
    output_hex: bool,
) -> Result<(), CliError> {
    match verify_val {
        None => {
            let mut mac = make_generator();
            stream_stdin(|chunk| mac.do_update(chunk))?;
            write_bytes_or_hex(&mac.do_final(), output_hex)?;
            write_stdout(b"\n")
        }
        Some(verify_val) => {
            let expected = decode_hex_arg(verify_val, "verify")?;
            let Ok(expected) = <&[u8; N]>::try_from(expected.as_slice()) else {
                return Err(CliError::Error(format!(
                    "the MAC must be {N} bytes, got {}.",
                    expected.len()
                )));
            };
            let mut mac = make_verifier();
            stream_stdin(|chunk| mac.do_update(chunk))?;
            if mac.do_verify_final(expected).is_ok() {
                return Ok(());
            }
            Err(verification_failed())
        }
    }
}
