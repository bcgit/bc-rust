//! The `bc-rust` subcommands: the clap enum, and the dispatch from each to its command module.

// The command modules, declared in main.rs.
//
// Shared with the approved-mode CLI (`cli-fips/`), which compiles this file in by path and sets
// `bc_approved_only`: every subcommand that is not an approved service of the FIPS module carries
// `#[cfg(not(bc_approved_only))]` on its variant, its dispatch arm and the imports only it uses.
// A new subcommand that is not one needs it too (cli-fips/APPROVED_MODE.md).
use super::*;
#[cfg(not(bc_approved_only))]
use crate::blake2_cmd::BLAKE2Variant;
use crate::eccdh_cmd::ECCDHAction;
use crate::ecdsa_cmd::ECDSAAction;
#[cfg(not(bc_approved_only))]
use crate::ed448_cmd::{Ed448Action, Ed448Variant};
#[cfg(not(bc_approved_only))]
use crate::ed25519_cmd::{Ed25519Action, Ed25519Variant};
use crate::error::CliError;
use crate::helpers::PreHashAlg;
use crate::helpers::block_mode_helpers::CipherDirection;
#[cfg(not(bc_approved_only))]
use crate::helpers::block_mode_helpers::DecryptOnlyAction;
use crate::hkdf_cmd::HKDFVariant;
#[cfg(not(bc_approved_only))]
use crate::kbkdf_cmd::{
    CounterPositionArg, IterationCounterPositionArg, KbkdfKmac, KbkdfPrf, KdfInputs,
};
use crate::lms_cmd::LMSAction;
use crate::mac_cmd::HMACVariant;
use crate::mldsa_cmd::MLDSAAction;
#[cfg(not(bc_approved_only))]
use crate::mldsa_composite_cmd::{CompositeAction, CompositeAlg};
#[cfg(not(bc_approved_only))]
use crate::ripemd_cmd::RIPEMDVariant;
use crate::rng_cmd::{DrbgCipher, DrbgHash, DrbgMechanism};
#[cfg(not(bc_approved_only))]
use crate::rsa_cmd::{RSAAction, RSAHash, RSAScheme};
#[cfg(not(bc_approved_only))]
use crate::rsa_oaep_cmd::{OaepArgs, RSAOAEPAction, RSAOAEPHash};
#[cfg(not(bc_approved_only))]
use crate::rsasve_cmd::RSASVEAction;
use crate::sha2_cmd::SHA2Variant;
use crate::sha3_cmd::{SHA3Variant, Strength};
use crate::slhdsa_cmd::SLHDSAAction;
#[cfg(not(bc_approved_only))]
use crate::sm2_cmd::SM2Action;
#[cfg(not(bc_approved_only))]
use crate::sm2_encryption_cmd::SM2EncryptionAction;
#[cfg(not(bc_approved_only))]
use crate::tss1_cmd::TSS1Action;
use bouncycastle::digest::concatkdf::{
    ConcatKDF_SHA3_256, ConcatKDF_SHA3_384, ConcatKDF_SHA3_512, ConcatKDF_SHA256, ConcatKDF_SHA384,
    ConcatKDF_SHA512,
};
use bouncycastle::digest::x963kdf::{X963KDF_SHA256, X963KDF_SHA384, X963KDF_SHA512};
use bouncycastle::symmetric::aes::hazmat::{AES128Internal, AES192Internal, AES256Internal};
#[cfg(not(bc_approved_only))]
use bouncycastle::symmetric::aes::{AES_GCM_SIV_128_Key, AES_GCM_SIV_256_Key};
#[cfg(not(bc_approved_only))]
use bouncycastle::symmetric::aria::hazmat::{ARIA128Internal, ARIA192Internal, ARIA256Internal};
#[cfg(not(bc_approved_only))]
use bouncycastle::symmetric::camellia::hazmat::{
    Camellia128Internal, Camellia192Internal, Camellia256Internal,
};
use bouncycastle::symmetric::modes::{CS1, CS2, CS3};
#[cfg(not(bc_approved_only))]
use bouncycastle::symmetric::sm4::hazmat::SM4Internal;
#[cfg(not(bc_approved_only))]
use bouncycastle::symmetric::tss1::{Poly011B, Poly011D};
use clap::Subcommand;

/// `--hash` of the `hash-mldsa*` subcommands as the approved-mode CLI describes it, which has no
/// `--allow-weak-hash` to name.
#[cfg(bc_approved_only)]
const HASH_MLDSA_PRE_HASH_HELP: &str = "The pre-hash (FIPS 204 Section 5.4); it must be at least \
    as strong as the parameter set, so sha256 and shake128 fit hash-mldsa44 only";
/// The same of the `hash-slhdsa-*` subcommands.
#[cfg(bc_approved_only)]
const HASH_SLHDSA_PRE_HASH_HELP: &str = "The pre-hash. FIPS 205 Section 10.2 requires it to be at \
    least as strong as the parameter set, and Section 10.2.2 limits sha256 and shake128 to the \
    128-bit (category 1) sets, so a weaker one is refused";

#[allow(non_camel_case_types, clippy::upper_case_acronyms)]
#[derive(Subcommand)]
pub(crate) enum Subcommands {
    /// AES-128 in CBC mode (NIST SP 800-38A Sec 6.2) with PKCS7 padding, streaming stdin to stdout.
    ///
    /// On `encrypt`, a fresh unpredictable IV is generated and written as the FIRST 16 BYTES of
    /// the output; on `decrypt` it is read back from the first 16 bytes of the input, so the two
    /// compose directly in a pipeline.
    ///
    /// With `--iv` (hex) or `--iv-file` (raw bytes; hex with --hex-input), the IV is supplied instead: `encrypt` uses it
    /// and writes ONLY the ciphertext, and `decrypt` reads ONLY ciphertext from stdin. This is for
    /// a format that carries the IV itself, and for reproducing published vectors. The IV must
    /// then be unpredictable to an attacker (SP 800-38A Appendix C) and never reused under one
    /// key; that is the caller's responsibility, which the default takes care of.
    ///
    /// Input may be any length: it is padded with PKCS7 to a whole number of 16-byte blocks, so the
    /// ciphertext after the IV is 1 to 16 bytes longer than the plaintext, and `decrypt` rejects
    /// a ciphertext whose padding is malformed.
    ///
    /// WARNING: CBC provides confidentiality only. It does not detect tampering, and neither the
    /// ciphertext nor the IV is authenticated. Do not decrypt data you have not authenticated
    /// separately.
    ///
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    AES128_CBC {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 16-byte AES key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 16-byte AES key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 16-byte IV in hex. Supplied instead of generated: `encrypt` then writes none
        /// and `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 16-byte IV, (raw bytes; hex with --hex-input). If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// AES-128 in CBC-CS1 mode (CBC with ciphertext stealing, Addendum to NIST SP 800-38A Sec 2),
    /// streaming stdin to stdout.
    ///
    /// The IV is as for `aes128-cbc`: on `encrypt` a fresh unpredictable IV is generated and
    /// written as the FIRST 16 BYTES of the output, and on `decrypt` it is read back from the first
    /// 16 bytes of the input. With `--iv` (hex) or `--iv-file` (raw bytes; hex with --hex-input) it
    /// is supplied instead: `encrypt` writes ONLY the ciphertext and `decrypt` reads ONLY
    /// ciphertext, and the IV must then be unpredictable to an attacker (SP 800-38A Appendix C) and
    /// never reused under one key.
    ///
    /// There is no padding: the ciphertext after the IV is exactly as long as the plaintext. Input
    /// must be at least one block, 16 bytes; a shorter input is refused, in both directions. The
    /// three variants differ only in the order of the last two portions of the ciphertext: CS1
    /// keeps CBC's order, CS2 swaps them when the last block is partial, and CS3 (also
    /// `aes128-cts`) always swaps them. A ciphertext decrypts only under the variant that made it.
    ///
    /// WARNING: CBC-CS provides confidentiality only. It does not detect tampering, and neither the
    /// ciphertext nor the IV is authenticated. Do not decrypt data you have not authenticated
    /// separately.
    ///
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    AES128_CBC_CS1 {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 16-byte AES key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 16-byte AES key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 16-byte IV in hex. Supplied instead of generated: `encrypt` then writes none
        /// and `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 16-byte IV (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// AES-128 in CBC-CS2 mode (CBC with ciphertext stealing, Addendum to NIST SP 800-38A Sec 3),
    /// streaming stdin to stdout: the last two portions of the ciphertext swapped when the last
    /// block is partial.
    ///
    /// See `aes128-cbc-cs1` for the IV convention, the length rule and the warnings.
    AES128_CBC_CS2 {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 16-byte AES key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 16-byte AES key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 16-byte IV in hex. Supplied instead of generated: `encrypt` then writes none
        /// and `decrypt` reads none. See `aes128-cbc-cs1` for the IV convention.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 16-byte IV (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// AES-128 in CBC-CS3 mode (CBC with ciphertext stealing, Addendum to NIST SP 800-38A Sec 4),
    /// streaming stdin to stdout: the last two portions of the ciphertext always swapped, which is
    /// CTS as RFC 2040 Sec 8 defines it.
    ///
    /// See `aes128-cbc-cs1` for the IV convention, the length rule and the warnings.
    #[command(visible_alias = "aes128-cts")]
    AES128_CBC_CS3 {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 16-byte AES key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 16-byte AES key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 16-byte IV in hex. Supplied instead of generated: `encrypt` then writes none
        /// and `decrypt` reads none. See `aes128-cbc-cs1` for the IV convention.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 16-byte IV (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// AES-128 in CCM mode (NIST SP 800-38C): authenticated encryption of stdin to stdout.
    ///
    /// CCM is an AEAD: it protects both confidentiality and authenticity, and `decrypt` either
    /// writes the plaintext or fails, unlike aes*-cbc/-cfb/-ctr, which cannot detect tampering.
    ///
    /// The output of `encrypt` is `ciphertext || tag` -- SP 800-38C Sec 6.1 step 8's own layout --
    /// so it is `--tag-len` bytes longer than the input, and `decrypt` reads the tag back off the
    /// end. Both directions authenticate `--aad` as well as the payload.
    ///
    /// THE NONCE IS SUPPLIED, NOT GENERATED, and this is the only cipher command here that takes
    /// one. The other modes need an unpredictable IV, so they generate it; CCM needs the nonce to
    /// be UNIQUE but not unpredictable (Sec 5.3: "The nonce is not required to be random"), and a
    /// caller with a message counter can guarantee uniqueness better than a random draw. The nonce
    /// is NOT written to the output, so `decrypt` needs the same `--nonce` as `encrypt`.
    ///
    /// WARNING: never reuse a nonce under one key. For CCM a repeat is worse than for CTR: it
    /// reuses the keystream AND lets an attacker who can replay the nonce flip any chosen bit of
    /// the payload (Appendix B.1). Use a counter, or a random value long enough that a collision is
    /// negligible.
    ///
    /// Nonce length must be 7 to 13 bytes and `--tag-len` one of 4, 6, 8, 10, 12, 14, 16
    /// (Appendix A.1). The two are linked to the payload limit and the forgery bound respectively:
    /// a nonce of n bytes caps the payload at 2^(8*(15-n)) - 1 bytes, so 13 bytes allows only
    /// 64 KiB - 1 while 7 bytes is effectively unlimited; and Sec B.2 says a tag shorter than
    /// 8 bytes "shall not be used without a careful analysis of the risks". A 12-byte nonce with a
    /// 16-byte tag is the usual choice; `--tag-len` defaults to 16, while the nonce must be given.
    ///
    /// UNLIKE EVERY OTHER CIPHER COMMAND HERE, THIS ONE DOES NOT STREAM: it reads all of stdin
    /// before doing any work, so memory use is proportional to the input. That is inherent to CCM,
    /// not a limitation of this implementation -- Sec 3: "CCM is not designed to support partial
    /// processing or stream processing", because Appendix A.2.1 puts the payload length inside the
    /// first block the MAC covers. It does buy one thing: on `decrypt` NO plaintext is written
    /// until the tag has verified, so unlike `ascon-aead128` a non-zero exit leaves nothing to
    /// discard. For large inputs use `ascon-aead128`, which streams. The AAD is read whole as well.
    ///
    /// Input may be any length: CCM pads internally and the payload is not block-aligned.
    ///
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    AES128_CCM {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 16-byte AES key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 16-byte AES key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The nonce in hex, 7 to 13 bytes. MUST be unique per encryption under a given key.
        #[arg(long, visible_alias = "iv")]
        nonce: Option<String>,

        /// A file containing the nonce, (raw bytes; hex with --hex-input).
        #[arg(long, visible_alias = "iv-file")]
        nonce_file: Option<String>,

        /// Associated data in hex: authenticated but not encrypted. Must match on decrypt.
        #[arg(long)]
        aad: Option<String>,

        /// A file containing the associated data, as raw bytes (never hex-decoded). If both aad and
        /// aad_file options are provided, the file will be used.
        #[arg(long)]
        aad_file: Option<String>,

        /// Tag length in bytes: one of 4, 6, 8, 10, 12, 14, 16. Must match on decrypt.
        #[arg(long, default_value_t = 16, value_parser = ccm_cmd::tag_len_parser())]
        tag_len: usize,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// AES-128 in CFB128 mode (NIST SP 800-38A Sec 6.3), streaming stdin to stdout.
    ///
    /// The segment size is the full block, i.e. CFB128. SP 800-38A's 8-bit CFB is a different,
    /// non-interoperable mode; use `aes128-cfb8` for that. The 1-bit variant is not provided.
    ///
    /// On `encrypt`, a fresh unpredictable IV is generated and written as the FIRST 16 BYTES of
    /// the output; on `decrypt` it is read back from the first 16 bytes of the input, so the two
    /// compose directly in a pipeline.
    ///
    /// With `--iv` (hex) or `--iv-file` (raw bytes; hex with --hex-input), the IV is supplied instead: `encrypt` uses it
    /// and writes ONLY the ciphertext, and `decrypt` reads ONLY ciphertext from stdin. This is for
    /// a format that carries the IV itself, and for reproducing published vectors. The IV must
    /// then be unpredictable to an attacker (SP 800-38A Appendix C) and never reused under one
    /// key; that is the caller's responsibility, which the default takes care of.
    ///
    /// Input may be ANY length: CFB is a stream cipher, so nothing is padded and the ciphertext is
    /// exactly as long as the plaintext.
    ///
    /// WARNING: CFB provides confidentiality only. It does not detect tampering, and neither the
    /// ciphertext nor the IV is authenticated. Flipping a ciphertext bit flips the same bit of the
    /// plaintext in the same block, so tampering is directly exploitable. Do not decrypt data you
    /// have not authenticated separately.
    ///
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    AES128_CFB {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 16-byte AES key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 16-byte AES key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 16-byte IV in hex. Supplied instead of generated: `encrypt` then writes no IV and
        /// `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 16-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// AES-128 in OFB mode (NIST SP 800-38A Sec 6.4), streaming stdin to stdout.
    ///
    /// On `encrypt`, a fresh random IV is generated and written as the FIRST 16 BYTES of the
    /// output; on `decrypt` it is read back from the first 16 bytes of the input, so the two
    /// compose directly in a pipeline.
    ///
    /// With `--iv` (hex) or `--iv-file` (raw bytes; hex with --hex-input), the IV is supplied
    /// instead: `encrypt` uses it and writes ONLY the ciphertext, and `decrypt` reads ONLY
    /// ciphertext from stdin. This is for a format that carries the IV itself, and for reproducing
    /// published vectors. The IV must then never be reused under one key (SP 800-38A Appendix C): a
    /// repeated IV repeats the whole keystream. That is the caller's responsibility, which the
    /// default takes care of.
    ///
    /// Input may be ANY length: OFB is a stream cipher, so nothing is padded and the ciphertext is
    /// exactly as long as the plaintext.
    ///
    /// WARNING: OFB provides confidentiality only. It does not detect tampering, and neither the
    /// ciphertext nor the IV is authenticated. Flipping a ciphertext bit flips the same bit of the
    /// plaintext and no other block notices, so tampering is directly exploitable. Do not decrypt
    /// data you have not authenticated separately.
    ///
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    AES128_OFB {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 16-byte AES key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 16-byte AES key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 16-byte IV in hex. Supplied instead of generated: `encrypt` then writes no IV and
        /// `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 16-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// AES-128 in CFB8 mode (NIST SP 800-38A Sec 6.3, s = 8), streaming stdin to stdout.
    ///
    /// The segment size is one byte. This is a DIFFERENT, NON-INTEROPERABLE mode from the CFB128
    /// of `aes128-cfb`: the two ciphertexts agree only on their first byte. It also costs one AES
    /// call per byte, sixteen times the work of `aes128-cfb`, so prefer that unless a byte-granular
    /// self-synchronising stream is required or the format demands CFB8.
    ///
    /// On `encrypt`, a fresh unpredictable IV is generated and written as the FIRST 16 BYTES of
    /// the output; on `decrypt` it is read back from the first 16 bytes of the input, so the two
    /// compose directly in a pipeline.
    ///
    /// With `--iv` (hex) or `--iv-file` (raw bytes; hex with --hex-input), the IV is supplied instead: `encrypt` uses it
    /// and writes ONLY the ciphertext, and `decrypt` reads ONLY ciphertext from stdin. This is for
    /// a format that carries the IV itself, and for reproducing published vectors. The IV must
    /// then be unpredictable to an attacker (SP 800-38A Appendix C) and never reused under one
    /// key; that is the caller's responsibility, which the default takes care of.
    ///
    /// Input may be ANY length: CFB8's segment is a single byte, so nothing is padded and the
    /// ciphertext is exactly as long as the plaintext.
    ///
    /// WARNING: CFB8 provides confidentiality only. It does not detect tampering, and neither the
    /// ciphertext nor the IV is authenticated. Flipping a ciphertext bit flips the same bit of the
    /// same plaintext byte and corrupts the following 16 bytes, after which decryption
    /// resynchronises. Do not decrypt data you have not authenticated separately.
    ///
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    AES128_CFB8 {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 16-byte AES key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 16-byte AES key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 16-byte IV in hex. Supplied instead of generated: `encrypt` then writes no IV and
        /// `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 16-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// Compute or verify an AES-128 CMAC (NIST SP 800-38B) over the content provided on stdin:
    /// a 16-byte tag. Supports streaming update for low memory footprint.
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    AES128_CMAC {
        /// The MAC key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the MAC key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// A MAC value to be verified.
        /// Exits 0 if the value matches and 255 with an error message if not; nothing is written.
        #[arg(short, long)]
        verify: Option<String>,

        #[arg(short)]
        /// Output the tag in hex format.
        x: bool,
    },

    /// AES-128 in CTR mode (NIST SP 800-38A Sec 6.5), streaming stdin to stdout.
    ///
    /// The counter block is a 12-byte nonce followed by a 4-byte counter starting at zero, so one
    /// message can be up to 2^32 blocks (64 GiB); past that the command errors rather than
    /// repeating keystream.
    ///
    /// On `encrypt`, a fresh nonce is generated and written as the FIRST 12 BYTES of the output;
    /// on `decrypt` it is read back from the first 12 bytes of the input, so the two compose
    /// directly in a pipeline. Note that this is 12 bytes, not the 16 the other modes write.
    ///
    /// With `--iv` (hex) or `--iv-file` (raw bytes; hex with --hex-input), the 12-byte nonce is supplied instead:
    /// `encrypt` uses it and writes ONLY the ciphertext, and `decrypt` reads ONLY ciphertext from
    /// stdin. The counter block is then `nonce || 00000000`, which is how an OpenSSL `-iv` whose
    /// low four bytes are zero lines up with it. The nonce MUST be unique per message under one
    /// key; that is the caller's responsibility, which the default takes care of.
    ///
    /// Input may be ANY length: CTR is a stream cipher, so nothing is padded and the ciphertext is
    /// exactly as long as the plaintext.
    ///
    /// WARNING: CTR provides confidentiality only and is the most malleable mode here. It does not
    /// detect tampering, and flipping any ciphertext bit flips exactly the corresponding plaintext
    /// bit and nothing else, so an attacker can edit the plaintext at will with no garbling to give
    /// it away. A repeated nonce under one key leaks the XOR of the two messages outright. Do not
    /// decrypt data you have not authenticated separately.
    ///
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    AES128_CTR {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 16-byte AES key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 16-byte AES key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 12-byte nonce in hex. Supplied instead of generated: `encrypt` then writes none
        /// and `decrypt` reads none. See the nonce paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 12-byte nonce, (raw bytes; hex with --hex-input). If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// AES-128 in ECB mode (NIST SP 800-38A Sec 6.1), streaming stdin to stdout.
    ///
    /// WARNING: ECB is NOT a confidentiality mode for data. Under a given key every plaintext
    /// block maps to the same ciphertext block, so equal blocks stay visibly equal, the same input
    /// always gives the same output, and blocks can be reordered, repeated or removed undetectably.
    /// This command exists for interoperability with systems that require ECB and for test
    /// vectors. For data use aes*-cbc or aes*-cfb under separate authentication, or an AEAD.
    ///
    /// There is NO IV: nothing is prepended on `encrypt` and nothing is consumed on `decrypt`, so
    /// the output is exactly as long as the input.
    ///
    /// Input must be a whole number of 16-byte blocks: this command is block-aligned and applies
    /// no padding, so unaligned input is rejected rather than padded.
    ///
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    AES128_ECB {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 16-byte AES key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 16-byte AES key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// AES-128 in GCM (NIST SP 800-38D), streaming stdin to stdout.
    ///
    /// AUTHENTICATED, unlike the other AES modes here: tampering with the ciphertext, the AAD or
    /// the IV is detected rather than merely producing wrong plaintext.
    ///
    /// On `encrypt`, a fresh 12-byte IV is generated and written as the FIRST 12 BYTES of the
    /// output, the ciphertext follows, and the 16-byte tag is written last. `decrypt` reads the IV
    /// back from the first 12 bytes of input and streams the rest, checking the tag once input is
    /// exhausted. (SP 800-38D calls this value the IV, and defines it as a nonce.)
    ///
    /// With `--iv` (hex) or `--iv-file` (raw bytes; hex with --hex-input), the IV is supplied instead: `encrypt` uses it
    /// and writes ONLY `ciphertext || tag`, and `decrypt` reads ONLY that from stdin. The IV MUST
    /// be unique per message under one key (Sec 8), and a repeat is worse here than merely
    /// unwise: it lets an attacker recover the hash subkey (Appendix A). The default takes care of
    /// that; with `--iv` it is on the caller.
    ///
    /// `--aad` (hex) or `--aad-file` (raw bytes; hex with --hex-input) supply the additional authenticated data,
    /// which is covered by the tag but not encrypted; if neither is given, AAD is empty.
    ///
    /// Input may be ANY length: GCM needs no padding.
    ///
    /// WARNING: on `decrypt`, a tag failure may be reported only after plaintext has already been
    /// written to stdout, because this command streams the inline decryptor. A script MUST check
    /// the exit code before trusting anything already written; on failure this command prints
    /// `Error: authentication failed` and exits non-zero.
    ///
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    // The full CLI's `encrypt --iv` is not offered by the approved-mode one.
    #[cfg_attr(
        bc_approved_only,
        command(
            long_about = "AES-128 in GCM (NIST SP 800-38D), streaming stdin to stdout.\n\nAUTHENTICATED, unlike the other AES modes here: tampering with the ciphertext, the AAD or the IV is detected rather than merely producing wrong plaintext.\n\nOn `encrypt`, a fresh 12-byte IV is generated and written as the FIRST 12 BYTES of the output, the ciphertext follows, and the 16-byte tag is written last. `decrypt` reads the IV back from the first 12 bytes of input and streams the rest, checking the tag once input is exhausted. (SP 800-38D calls this value the IV, and defines it as a nonce.)\n\nWith `--iv` (hex) or `--iv-file` (raw bytes; hex with --hex-input), `decrypt` takes the IV from them and reads ONLY `ciphertext || tag` from stdin. `encrypt` takes neither: in approved mode the IV is always generated (FIPS 140-3 IG C.H), so that it is unique per message under one key.\n\n`--aad` (hex) or `--aad-file` (raw bytes; hex with --hex-input) supply the additional authenticated data, which is covered by the tag but not encrypted; if neither is given, AAD is empty.\n\nInput may be ANY length: GCM needs no padding.\n\nWARNING: on `decrypt`, a tag failure may be reported only after plaintext has already been written to stdout, because this command streams the inline decryptor. A script MUST check the exit code before trusting anything already written; on failure this command prints `Error: authentication failed` and exits non-zero.\n\nNote: in production uses, secrets should not be passed on the command-line because they get logged in shell history. Use the file-based input instead."
        )
    )]
    AES128_GCM {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 16-byte AES key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 16-byte AES key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 12-byte IV in hex. Supplied instead of generated: `encrypt` then writes none and
        /// `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        #[cfg_attr(
            bc_approved_only,
            arg(
                help = "The 12-byte IV in hex, for decrypt only, which then reads none from stdin; \
                        encrypt always generates its own"
            )
        )]
        iv: Option<String>,

        /// A file containing the 12-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        #[cfg_attr(
            bc_approved_only,
            arg(help = "A file containing the 12-byte IV (raw bytes; hex with --hex-input), for \
                        decrypt only. If both iv and iv_file options are provided, the file will \
                        be used")
        )]
        iv_file: Option<String>,

        /// The additional authenticated data, in hex. Covered by the tag but not encrypted.
        #[arg(long)]
        aad: Option<String>,

        /// A file containing the additional authenticated data, as raw bytes (never hex-decoded).
        /// If both aad and aad_file options are provided, the file will be used.
        #[arg(long)]
        aad_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// AES-128 in GCM-SIV mode (RFC 8452): nonce misuse-resistant authenticated encryption of
    /// stdin to stdout.
    ///
    /// The framing is `aes128-gcm`'s. On `encrypt`, a fresh 12-byte nonce is generated and written
    /// as the FIRST 12 BYTES of the output, the ciphertext follows, and the 16-byte tag is written
    /// last; `decrypt` reads the nonce back from the first 12 bytes of input.
    ///
    /// With `--nonce` (hex) or `--nonce-file` (raw bytes; hex with --hex-input), the nonce is
    /// supplied instead: `encrypt` uses it and writes ONLY `ciphertext || tag`, and `decrypt`
    /// reads ONLY that from stdin. A repeated nonce under one key reveals only whether two
    /// messages with the same AAD were equal, but RFC 8452 Section 9 still recommends random
    /// nonces and against a fixed one; the default takes care of that.
    ///
    /// `--aad` (hex) or `--aad-file` (raw bytes; hex with --hex-input) supply the additional
    /// authenticated data, which is covered by the tag but not encrypted; if neither is given,
    /// AAD is empty.
    ///
    /// LIKE `aes128-ccm`, THIS COMMAND DOES NOT STREAM: it reads all of stdin before doing any
    /// work, so memory use is proportional to the input. That is inherent to the mode: the tag is
    /// computed over the whole plaintext and is needed to produce the first ciphertext byte. On
    /// `decrypt` NO plaintext is written until the tag has verified, so a non-zero exit leaves
    /// nothing to discard. For large inputs use `aes128-gcm`, which streams.
    ///
    /// Input may be any length. There is no AES-192 form: RFC 8452 defines none.
    ///
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    AES128_GCM_SIV {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 16-byte AES key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 16-byte AES key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 12-byte nonce in hex. Supplied instead of generated: `encrypt` then writes none
        /// and `decrypt` reads none. See the nonce paragraph above.
        #[arg(long, visible_alias = "iv")]
        nonce: Option<String>,

        /// A file containing the 12-byte nonce, (raw bytes; hex with --hex-input).
        /// If both nonce and nonce_file options are provided, the file will be used.
        #[arg(long, visible_alias = "iv-file")]
        nonce_file: Option<String>,

        /// The additional authenticated data, in hex. Covered by the tag but not encrypted.
        #[arg(long)]
        aad: Option<String>,

        /// A file containing the additional authenticated data, as raw bytes (never hex-decoded).
        /// If both aad and aad_file options are provided, the file will be used.
        #[arg(long)]
        aad_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// Compute or verify an AES-128 GMAC (NIST SP 800-38D Sec 5.2) over the content provided on
    /// stdin: a 16-byte tag bound to a 12-byte nonce. Without `--iv` a fresh nonce is drawn and
    /// written FIRST, so the output is `nonce || tag`; with `--iv` only the tag is written. To
    /// verify, give `--verify` the tag along with `--iv`, or the 28-byte `nonce || tag` alone.
    /// A nonce MUST NOT repeat under one key (SP 800-38D Sec 8).
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    // The full CLI's generation under `--iv` is not offered by the approved-mode one.
    #[cfg_attr(bc_approved_only, command(about = "Compute or verify an AES-128 GMAC (NIST SP 800-38D Sec 5.2) over the content provided on stdin: a 16-byte tag bound to a 12-byte nonce. A fresh nonce is drawn for every tag (FIPS 140-3 IG C.H) and written FIRST, so the output is `nonce || tag`. To verify, give `--verify` the 28-byte `nonce || tag`, or the tag along with `--iv`. Note: in production uses, secrets should not be passed on the command-line because they get logged in shell history. Use the file-based input instead.", long_about = None))]
    AES128_GMAC {
        /// The MAC key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the MAC key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 12-byte nonce in hex. Hazardous: supplying it makes uniqueness the caller's
        /// responsibility.
        #[arg(long, visible_alias = "nonce")]
        #[cfg_attr(
            bc_approved_only,
            arg(help = "The 12-byte nonce in hex, with --verify only; a tag is always computed \
                        under a nonce this command generates")
        )]
        iv: Option<String>,

        /// A file containing the 12-byte nonce (raw bytes; hex with --hex-input); the same
        /// hazardous override.
        #[arg(long, visible_alias = "nonce-file")]
        #[cfg_attr(
            bc_approved_only,
            arg(help = "A file containing the 12-byte nonce (raw bytes; hex with --hex-input), \
                        with --verify only")
        )]
        iv_file: Option<String>,

        /// A MAC value to be verified: the tag (with --iv) or nonce || tag.
        /// Exits 0 if the value matches and 255 with an error message if not; nothing is written.
        #[arg(short, long)]
        verify: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// AES-192 in CBC mode (NIST SP 800-38A Sec 6.2) with PKCS7 padding, streaming stdin to stdout.
    ///
    /// See `aes128-cbc` for the IV convention, padding and warnings; only the
    /// key length differs.
    AES192_CBC {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 24-byte AES key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 24-byte AES key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 16-byte IV in hex. Supplied instead of generated: `encrypt` then writes none
        /// and `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 16-byte IV, (raw bytes; hex with --hex-input). If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// AES-192 in CBC-CS1 mode (CBC with ciphertext stealing, Addendum to NIST SP 800-38A Sec 2),
    /// streaming stdin to stdout.
    ///
    /// See `aes128-cbc-cs1` for the IV convention, the length rule and the warnings; only the key
    /// length differs.
    AES192_CBC_CS1 {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 24-byte AES key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 24-byte AES key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 16-byte IV in hex. Supplied instead of generated: `encrypt` then writes none
        /// and `decrypt` reads none. See `aes128-cbc-cs1` for the IV convention.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 16-byte IV (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// AES-192 in CBC-CS2 mode (CBC with ciphertext stealing, Addendum to NIST SP 800-38A Sec 3),
    /// streaming stdin to stdout: the last two portions of the ciphertext swapped when the last
    /// block is partial.
    ///
    /// See `aes128-cbc-cs1` for the IV convention, the length rule and the warnings; only the key
    /// length differs.
    AES192_CBC_CS2 {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 24-byte AES key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 24-byte AES key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 16-byte IV in hex. Supplied instead of generated: `encrypt` then writes none
        /// and `decrypt` reads none. See `aes128-cbc-cs1` for the IV convention.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 16-byte IV (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// AES-192 in CBC-CS3 mode (CBC with ciphertext stealing, Addendum to NIST SP 800-38A Sec 4),
    /// streaming stdin to stdout: the last two portions of the ciphertext always swapped, which is
    /// CTS as RFC 2040 Sec 8 defines it.
    ///
    /// See `aes128-cbc-cs1` for the IV convention, the length rule and the warnings; only the key
    /// length differs.
    #[command(visible_alias = "aes192-cts")]
    AES192_CBC_CS3 {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 24-byte AES key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 24-byte AES key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 16-byte IV in hex. Supplied instead of generated: `encrypt` then writes none
        /// and `decrypt` reads none. See `aes128-cbc-cs1` for the IV convention.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 16-byte IV (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// AES-192 in CCM mode (NIST SP 800-38C), authenticated encryption of stdin to stdout.
    ///
    /// See `aes128-ccm` for the nonce convention, the length rules, the non-streaming note and the
    /// warnings; only the key length differs.
    AES192_CCM {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 24-byte AES key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 24-byte AES key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The nonce in hex, 7 to 13 bytes. MUST be unique per encryption under a given key.
        #[arg(long, visible_alias = "iv")]
        nonce: Option<String>,

        /// A file containing the nonce, (raw bytes; hex with --hex-input).
        #[arg(long, visible_alias = "iv-file")]
        nonce_file: Option<String>,

        /// Associated data in hex: authenticated but not encrypted. Must match on decrypt.
        #[arg(long)]
        aad: Option<String>,

        /// A file containing the associated data, as raw bytes (never hex-decoded). If both aad and
        /// aad_file options are provided, the file will be used.
        #[arg(long)]
        aad_file: Option<String>,

        /// Tag length in bytes: one of 4, 6, 8, 10, 12, 14, 16. Must match on decrypt.
        #[arg(long, default_value_t = 16, value_parser = ccm_cmd::tag_len_parser())]
        tag_len: usize,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// AES-192 in CFB128 mode (NIST SP 800-38A Sec 6.3), streaming stdin to stdout.
    ///
    /// See `aes128-cfb` for the IV convention, input-length rule and warnings; only the key length
    /// differs.
    AES192_CFB {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 24-byte AES key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 24-byte AES key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 16-byte IV in hex. Supplied instead of generated: `encrypt` then writes no IV and
        /// `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 16-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// AES-192 in OFB mode (NIST SP 800-38A Sec 6.4), streaming stdin to stdout.
    ///
    /// See `aes128-ofb` for the IV convention, input-length rule and warnings; only the key length
    /// differs.
    AES192_OFB {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 24-byte AES key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 24-byte AES key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 16-byte IV in hex. Supplied instead of generated: `encrypt` then writes no IV and
        /// `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 16-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// AES-192 in CFB8 mode (NIST SP 800-38A Sec 6.3, s = 8), streaming stdin to stdout.
    ///
    /// See `aes128-cfb8` for the IV convention, input-length rule and warnings; only the key length
    /// differs.
    AES192_CFB8 {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 24-byte AES key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 24-byte AES key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 16-byte IV in hex. Supplied instead of generated: `encrypt` then writes no IV and
        /// `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 16-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// Compute or verify an AES-192 CMAC (NIST SP 800-38B) over the content provided on stdin:
    /// a 16-byte tag. Supports streaming update for low memory footprint.
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    AES192_CMAC {
        /// The MAC key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the MAC key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// A MAC value to be verified.
        /// Exits 0 if the value matches and 255 with an error message if not; nothing is written.
        #[arg(short, long)]
        verify: Option<String>,

        #[arg(short)]
        /// Output the tag in hex format.
        x: bool,
    },

    /// AES-192 in CTR mode (NIST SP 800-38A Sec 6.5), streaming stdin to stdout.
    ///
    /// See `aes128-ctr` for the nonce convention, input-length rule and warnings; only the key
    /// length differs.
    AES192_CTR {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 24-byte AES key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 24-byte AES key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 12-byte nonce in hex. Supplied instead of generated: `encrypt` then writes none
        /// and `decrypt` reads none. See the nonce paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 12-byte nonce, (raw bytes; hex with --hex-input). If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// AES-192 in ECB mode (NIST SP 800-38A Sec 6.1), streaming stdin to stdout.
    ///
    /// See `aes128-ecb` for the warning, the absence of an IV and the block-alignment requirement;
    /// only the key length differs.
    AES192_ECB {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 24-byte AES key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 24-byte AES key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// AES-192 in GCM (NIST SP 800-38D), streaming stdin to stdout.
    ///
    /// See `aes128-gcm` for the IV/tag framing, the AAD flags and the warnings; only the key
    /// length differs.
    AES192_GCM {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 24-byte AES key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 24-byte AES key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 12-byte IV in hex. Supplied instead of generated: `encrypt` then writes none and
        /// `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        #[cfg_attr(
            bc_approved_only,
            arg(
                help = "The 12-byte IV in hex, for decrypt only, which then reads none from stdin; \
                        encrypt always generates its own"
            )
        )]
        iv: Option<String>,

        /// A file containing the 12-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        #[cfg_attr(
            bc_approved_only,
            arg(help = "A file containing the 12-byte IV (raw bytes; hex with --hex-input), for \
                        decrypt only. If both iv and iv_file options are provided, the file will \
                        be used")
        )]
        iv_file: Option<String>,

        /// The additional authenticated data, in hex. Covered by the tag but not encrypted.
        #[arg(long)]
        aad: Option<String>,

        /// A file containing the additional authenticated data, as raw bytes (never hex-decoded).
        /// If both aad and aad_file options are provided, the file will be used.
        #[arg(long)]
        aad_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// Compute or verify an AES-192 GMAC (NIST SP 800-38D Sec 5.2) over the content provided on
    /// stdin: a 16-byte tag bound to a 12-byte nonce. Without `--iv` a fresh nonce is drawn and
    /// written FIRST, so the output is `nonce || tag`; with `--iv` only the tag is written. To
    /// verify, give `--verify` the tag along with `--iv`, or the 28-byte `nonce || tag` alone.
    /// A nonce MUST NOT repeat under one key (SP 800-38D Sec 8).
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    // The full CLI's generation under `--iv` is not offered by the approved-mode one.
    #[cfg_attr(bc_approved_only, command(about = "Compute or verify an AES-192 GMAC (NIST SP 800-38D Sec 5.2) over the content provided on stdin: a 16-byte tag bound to a 12-byte nonce. A fresh nonce is drawn for every tag (FIPS 140-3 IG C.H) and written FIRST, so the output is `nonce || tag`. To verify, give `--verify` the 28-byte `nonce || tag`, or the tag along with `--iv`. Note: in production uses, secrets should not be passed on the command-line because they get logged in shell history. Use the file-based input instead.", long_about = None))]
    AES192_GMAC {
        /// The MAC key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the MAC key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 12-byte nonce in hex. Hazardous: supplying it makes uniqueness the caller's
        /// responsibility.
        #[arg(long, visible_alias = "nonce")]
        #[cfg_attr(
            bc_approved_only,
            arg(help = "The 12-byte nonce in hex, with --verify only; a tag is always computed \
                        under a nonce this command generates")
        )]
        iv: Option<String>,

        /// A file containing the 12-byte nonce (raw bytes; hex with --hex-input); the same
        /// hazardous override.
        #[arg(long, visible_alias = "nonce-file")]
        #[cfg_attr(
            bc_approved_only,
            arg(help = "A file containing the 12-byte nonce (raw bytes; hex with --hex-input), \
                        with --verify only")
        )]
        iv_file: Option<String>,

        /// A MAC value to be verified: the tag (with --iv) or nonce || tag.
        /// Exits 0 if the value matches and 255 with an error message if not; nothing is written.
        #[arg(short, long)]
        verify: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// AES-256 in CBC mode (NIST SP 800-38A Sec 6.2) with PKCS7 padding, streaming stdin to stdout.
    ///
    /// See `aes128-cbc` for the IV convention, padding and warnings; only the
    /// key length differs.
    AES256_CBC {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 32-byte AES key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 32-byte AES key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 16-byte IV in hex. Supplied instead of generated: `encrypt` then writes none
        /// and `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 16-byte IV, (raw bytes; hex with --hex-input). If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// AES-256 in CBC-CS1 mode (CBC with ciphertext stealing, Addendum to NIST SP 800-38A Sec 2),
    /// streaming stdin to stdout.
    ///
    /// See `aes128-cbc-cs1` for the IV convention, the length rule and the warnings; only the key
    /// length differs.
    AES256_CBC_CS1 {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 32-byte AES key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 32-byte AES key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 16-byte IV in hex. Supplied instead of generated: `encrypt` then writes none
        /// and `decrypt` reads none. See `aes128-cbc-cs1` for the IV convention.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 16-byte IV (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// AES-256 in CBC-CS2 mode (CBC with ciphertext stealing, Addendum to NIST SP 800-38A Sec 3),
    /// streaming stdin to stdout: the last two portions of the ciphertext swapped when the last
    /// block is partial.
    ///
    /// See `aes128-cbc-cs1` for the IV convention, the length rule and the warnings; only the key
    /// length differs.
    AES256_CBC_CS2 {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 32-byte AES key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 32-byte AES key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 16-byte IV in hex. Supplied instead of generated: `encrypt` then writes none
        /// and `decrypt` reads none. See `aes128-cbc-cs1` for the IV convention.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 16-byte IV (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// AES-256 in CBC-CS3 mode (CBC with ciphertext stealing, Addendum to NIST SP 800-38A Sec 4),
    /// streaming stdin to stdout: the last two portions of the ciphertext always swapped, which is
    /// CTS as RFC 2040 Sec 8 defines it.
    ///
    /// See `aes128-cbc-cs1` for the IV convention, the length rule and the warnings; only the key
    /// length differs.
    #[command(visible_alias = "aes256-cts")]
    AES256_CBC_CS3 {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 32-byte AES key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 32-byte AES key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 16-byte IV in hex. Supplied instead of generated: `encrypt` then writes none
        /// and `decrypt` reads none. See `aes128-cbc-cs1` for the IV convention.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 16-byte IV (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// AES-256 in CCM mode (NIST SP 800-38C), authenticated encryption of stdin to stdout.
    ///
    /// See `aes128-ccm` for the nonce convention, the length rules, the non-streaming note and the
    /// warnings; only the key length differs.
    AES256_CCM {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 32-byte AES key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 32-byte AES key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The nonce in hex, 7 to 13 bytes. MUST be unique per encryption under a given key.
        #[arg(long, visible_alias = "iv")]
        nonce: Option<String>,

        /// A file containing the nonce, (raw bytes; hex with --hex-input).
        #[arg(long, visible_alias = "iv-file")]
        nonce_file: Option<String>,

        /// Associated data in hex: authenticated but not encrypted. Must match on decrypt.
        #[arg(long)]
        aad: Option<String>,

        /// A file containing the associated data, as raw bytes (never hex-decoded). If both aad and
        /// aad_file options are provided, the file will be used.
        #[arg(long)]
        aad_file: Option<String>,

        /// Tag length in bytes: one of 4, 6, 8, 10, 12, 14, 16. Must match on decrypt.
        #[arg(long, default_value_t = 16, value_parser = ccm_cmd::tag_len_parser())]
        tag_len: usize,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// AES-256 in CFB128 mode (NIST SP 800-38A Sec 6.3), streaming stdin to stdout.
    ///
    /// See `aes128-cfb` for the IV convention, input-length rule and warnings; only the key length
    /// differs.
    AES256_CFB {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 32-byte AES key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 32-byte AES key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 16-byte IV in hex. Supplied instead of generated: `encrypt` then writes no IV and
        /// `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 16-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// AES-256 in OFB mode (NIST SP 800-38A Sec 6.4), streaming stdin to stdout.
    ///
    /// See `aes128-ofb` for the IV convention, input-length rule and warnings; only the key length
    /// differs.
    AES256_OFB {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 32-byte AES key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 32-byte AES key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 16-byte IV in hex. Supplied instead of generated: `encrypt` then writes no IV and
        /// `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 16-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// AES-256 in CFB8 mode (NIST SP 800-38A Sec 6.3, s = 8), streaming stdin to stdout.
    ///
    /// See `aes128-cfb8` for the IV convention, input-length rule and warnings; only the key length
    /// differs.
    AES256_CFB8 {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 32-byte AES key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 32-byte AES key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 16-byte IV in hex. Supplied instead of generated: `encrypt` then writes no IV and
        /// `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 16-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// Compute or verify an AES-256 CMAC (NIST SP 800-38B) over the content provided on stdin:
    /// a 16-byte tag. Supports streaming update for low memory footprint.
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    AES256_CMAC {
        /// The MAC key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the MAC key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// A MAC value to be verified.
        /// Exits 0 if the value matches and 255 with an error message if not; nothing is written.
        #[arg(short, long)]
        verify: Option<String>,

        #[arg(short)]
        /// Output the tag in hex format.
        x: bool,
    },

    /// AES-256 in CTR mode (NIST SP 800-38A Sec 6.5), streaming stdin to stdout.
    ///
    /// See `aes128-ctr` for the nonce convention, input-length rule and warnings; only the key
    /// length differs.
    AES256_CTR {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 32-byte AES key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 32-byte AES key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 12-byte nonce in hex. Supplied instead of generated: `encrypt` then writes none
        /// and `decrypt` reads none. See the nonce paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 12-byte nonce, (raw bytes; hex with --hex-input). If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// The ECDSA signature algorithm over NIST P-256 (FIPS 186-5); `--deterministic` selects
    /// Deterministic ECDSA (RFC 6979). `ctx` has no effect: ECDSA has no context-string input.
    ECDSA_P256 {
        action: ECDSAAction,

        #[arg(long)]
        /// The private key file (in hex or binary) for signing
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (in hex or binary) for verifying
        pkfile: Option<String>,

        #[arg(long)]
        /// The signature value file (in hex or binary) for verifying
        sigfile: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,

        #[arg(long)]
        /// Deterministic ECDSA (FIPS 186-5 Section 6.3.2, RFC 6979): `k` is derived from the key
        /// and the message rather than drawn from the RNG, so signing is repeatable. Verification
        /// is the same either way.
        deterministic: bool,
    },

    /// The ECDSA signature algorithm over NIST P-384 (FIPS 186-5). See ecdsa-p256.
    ECDSA_P384 {
        action: ECDSAAction,

        #[arg(long)]
        /// The private key file (in hex or binary) for signing
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (in hex or binary) for verifying
        pkfile: Option<String>,

        #[arg(long)]
        /// The signature value file (in hex or binary) for verifying
        sigfile: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,

        #[arg(long)]
        /// Deterministic ECDSA (FIPS 186-5 Section 6.3.2, RFC 6979): `k` is derived from the key
        /// and the message rather than drawn from the RNG, so signing is repeatable. Verification
        /// is the same either way.
        deterministic: bool,
    },

    /// The ECDSA signature algorithm over NIST P-521 (FIPS 186-5). See ecdsa-p256.
    ECDSA_P521 {
        action: ECDSAAction,

        #[arg(long)]
        /// The private key file (in hex or binary) for signing
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (in hex or binary) for verifying
        pkfile: Option<String>,

        #[arg(long)]
        /// The signature value file (in hex or binary) for verifying
        sigfile: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,

        #[arg(long)]
        /// Deterministic ECDSA (FIPS 186-5 Section 6.3.2, RFC 6979): `k` is derived from the key
        /// and the message rather than drawn from the RNG, so signing is repeatable. Verification
        /// is the same either way.
        deterministic: bool,
    },

    /// The ECDSA signature algorithm over secp256k1 (SEC 2). See ecdsa-p256.
    ECDSA_SECP256K1 {
        action: ECDSAAction,

        #[arg(long)]
        /// The private key file (in hex or binary) for signing
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (in hex or binary) for verifying
        pkfile: Option<String>,

        #[arg(long)]
        /// The signature value file (in hex or binary) for verifying
        sigfile: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,

        #[arg(long)]
        /// Deterministic ECDSA (FIPS 186-5 Section 6.3.2, RFC 6979): `k` is derived from the key
        /// and the message rather than drawn from the RNG, so signing is repeatable. Verification
        /// is the same either way.
        deterministic: bool,
    },

    /// The ECDSA signature algorithm over brainpoolP256r1 (RFC 5639). See ecdsa-p256.
    ECDSA_BP256R1 {
        action: ECDSAAction,

        #[arg(long)]
        /// The private key file (in hex or binary) for signing
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (in hex or binary) for verifying
        pkfile: Option<String>,

        #[arg(long)]
        /// The signature value file (in hex or binary) for verifying
        sigfile: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,

        #[arg(long)]
        /// Deterministic ECDSA (FIPS 186-5 Section 6.3.2, RFC 6979): `k` is derived from the key
        /// and the message rather than drawn from the RNG, so signing is repeatable. Verification
        /// is the same either way.
        deterministic: bool,
    },

    /// The ECDSA signature algorithm over brainpoolP384r1 (RFC 5639). See ecdsa-p256.
    ECDSA_BP384R1 {
        action: ECDSAAction,

        #[arg(long)]
        /// The private key file (in hex or binary) for signing
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (in hex or binary) for verifying
        pkfile: Option<String>,

        #[arg(long)]
        /// The signature value file (in hex or binary) for verifying
        sigfile: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,

        #[arg(long)]
        /// Deterministic ECDSA (FIPS 186-5 Section 6.3.2, RFC 6979): `k` is derived from the key
        /// and the message rather than drawn from the RNG, so signing is repeatable. Verification
        /// is the same either way.
        deterministic: bool,
    },

    /// The ECDSA signature algorithm over brainpoolP512r1 (RFC 5639). See ecdsa-p256.
    ECDSA_BP512R1 {
        action: ECDSAAction,

        #[arg(long)]
        /// The private key file (in hex or binary) for signing
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (in hex or binary) for verifying
        pkfile: Option<String>,

        #[arg(long)]
        /// The signature value file (in hex or binary) for verifying
        sigfile: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,

        #[arg(long)]
        /// Deterministic ECDSA (FIPS 186-5 Section 6.3.2, RFC 6979): `k` is derived from the key
        /// and the message rather than drawn from the RNG, so signing is repeatable. Verification
        /// is the same either way.
        deterministic: bool,
    },

    /// ECC CDH key agreement over NIST P-256 (SP 800-56A Rev. 3 Section 5.7.1.2). `agree` writes
    /// the raw shared secret Z, which must be passed through a KDF before use as a key: write it
    /// to a file and give that to `hkdf-sha256 --ikm-file`, `x963kdf-sha256 --ikm-file` or
    /// `concatkdf-sha256 --ikm-file`, not the inline `--ikm`, which leaves Z in the command
    /// history. Keys are for key agreement
    /// only, never also for signing. `encaps` and `decaps` are DHKEM(P-256, HKDF-SHA256)
    /// (RFC 9180) on the same key pair: `encaps` writes the ciphertext to --ctfile and the shared
    /// secret to stdout, or with no --ctfile both to stdout in hex, the ciphertext first, one per
    /// line.
    // The DHKEM half of the full CLI's text is not offered by the approved-mode one.
    #[cfg_attr(bc_approved_only, command(about = "ECC CDH key agreement over NIST P-256 (SP 800-56A Rev. 3 Section 5.7.1.2). `agree` writes the raw shared secret Z, which must be passed through a KDF before use as a key: write it to a file and give that to `hkdf-sha256 --ikm-file`, `x963kdf-sha256 --ikm-file` or `concatkdf-sha256 --ikm-file`, not the inline `--ikm`, which leaves Z in the command history. Keys are for key agreement only, never also for signing.", long_about = None))]
    ECCDH_P256 {
        action: ECCDHAction,

        #[arg(long)]
        #[cfg_attr(
            bc_approved_only,
            arg(help = "The private key file (raw bytes; hex with --hex-input); stdin if absent")
        )]
        /// The private key file (raw bytes; hex with --hex-input); stdin if absent, except for decaps, which requires it
        skfile: Option<String>,

        #[arg(long)]
        #[cfg_attr(
            bc_approved_only,
            arg(help = "The public key file (raw bytes; hex with --hex-input): the own key for \
                        check-consistency, the peer's for agree (stdin if absent)")
        )]
        /// The public key file (raw bytes; hex with --hex-input): the own key for check-consistency, the peer's for agree, the recipient's for encaps (stdin if absent)
        pkfile: Option<String>,

        // DHKEM's, which the approved-mode CLI does not offer.
        #[cfg(not(bc_approved_only))]
        #[arg(long)]
        /// The ciphertext file (raw bytes; hex with --hex-input): written by encaps, read by decaps (stdin if absent).
        ctfile: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// ECC CDH key agreement over NIST P-384 (SP 800-56A Rev. 3 Section 5.7.1.2), and
    /// DHKEM(P-384, HKDF-SHA384) (RFC 9180). See eccdh-p256.
    // The DHKEM half of the full CLI's text is not offered by the approved-mode one.
    #[cfg_attr(bc_approved_only, command(about = "ECC CDH key agreement over NIST P-384 (SP 800-56A Rev. 3 Section 5.7.1.2). See eccdh-p256.", long_about = None))]
    ECCDH_P384 {
        action: ECCDHAction,

        #[arg(long)]
        #[cfg_attr(
            bc_approved_only,
            arg(help = "The private key file (raw bytes; hex with --hex-input); stdin if absent")
        )]
        /// The private key file (raw bytes; hex with --hex-input); stdin if absent, except for decaps, which requires it
        skfile: Option<String>,

        #[arg(long)]
        #[cfg_attr(
            bc_approved_only,
            arg(help = "The public key file (raw bytes; hex with --hex-input): the own key for \
                        check-consistency, the peer's for agree (stdin if absent)")
        )]
        /// The public key file (raw bytes; hex with --hex-input): the own key for check-consistency, the peer's for agree, the recipient's for encaps (stdin if absent)
        pkfile: Option<String>,

        // DHKEM's, which the approved-mode CLI does not offer.
        #[cfg(not(bc_approved_only))]
        #[arg(long)]
        /// The ciphertext file (raw bytes; hex with --hex-input): written by encaps, read by decaps (stdin if absent).
        ctfile: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// ECC CDH key agreement over NIST P-521 (SP 800-56A Rev. 3 Section 5.7.1.2), and
    /// DHKEM(P-521, HKDF-SHA512) (RFC 9180). See eccdh-p256.
    // The DHKEM half of the full CLI's text is not offered by the approved-mode one.
    #[cfg_attr(bc_approved_only, command(about = "ECC CDH key agreement over NIST P-521 (SP 800-56A Rev. 3 Section 5.7.1.2). See eccdh-p256.", long_about = None))]
    ECCDH_P521 {
        action: ECCDHAction,

        #[arg(long)]
        #[cfg_attr(
            bc_approved_only,
            arg(help = "The private key file (raw bytes; hex with --hex-input); stdin if absent")
        )]
        /// The private key file (raw bytes; hex with --hex-input); stdin if absent, except for decaps, which requires it
        skfile: Option<String>,

        #[arg(long)]
        #[cfg_attr(
            bc_approved_only,
            arg(help = "The public key file (raw bytes; hex with --hex-input): the own key for \
                        check-consistency, the peer's for agree (stdin if absent)")
        )]
        /// The public key file (raw bytes; hex with --hex-input): the own key for check-consistency, the peer's for agree, the recipient's for encaps (stdin if absent)
        pkfile: Option<String>,

        // DHKEM's, which the approved-mode CLI does not offer.
        #[cfg(not(bc_approved_only))]
        #[arg(long)]
        /// The ciphertext file (raw bytes; hex with --hex-input): written by encaps, read by decaps (stdin if absent).
        ctfile: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// ECC CDH key agreement over secp256k1 (SEC 2) (SP 800-56A Rev. 3 Section 5.7.1.2). See eccdh-p256.
    ECCDH_SECP256K1 {
        action: ECCDHAction,

        #[arg(long)]
        /// The private key file (raw bytes; hex with --hex-input); stdin if absent
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input): the own key for check-consistency, the peer's for agree
        pkfile: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// ECC CDH key agreement over brainpoolP256r1 (RFC 5639) (SP 800-56A Rev. 3 Section 5.7.1.2). See eccdh-p256.
    ECCDH_BP256R1 {
        action: ECCDHAction,

        #[arg(long)]
        /// The private key file (raw bytes; hex with --hex-input); stdin if absent
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input): the own key for check-consistency, the peer's for agree
        pkfile: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// ECC CDH key agreement over brainpoolP384r1 (RFC 5639) (SP 800-56A Rev. 3 Section 5.7.1.2). See eccdh-p256.
    ECCDH_BP384R1 {
        action: ECCDHAction,

        #[arg(long)]
        /// The private key file (raw bytes; hex with --hex-input); stdin if absent
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input): the own key for check-consistency, the peer's for agree
        pkfile: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// ECC CDH key agreement over brainpoolP512r1 (RFC 5639) (SP 800-56A Rev. 3 Section 5.7.1.2). See eccdh-p256.
    ECCDH_BP512R1 {
        action: ECCDHAction,

        #[arg(long)]
        /// The private key file (raw bytes; hex with --hex-input); stdin if absent
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input): the own key for check-consistency, the peer's for agree
        pkfile: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// AES-256 in ECB mode (NIST SP 800-38A Sec 6.1), streaming stdin to stdout.
    ///
    /// See `aes128-ecb` for the warning, the absence of an IV and the block-alignment requirement;
    /// only the key length differs.
    AES256_ECB {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 32-byte AES key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 32-byte AES key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// AES-256 in GCM (NIST SP 800-38D), streaming stdin to stdout.
    ///
    /// See `aes128-gcm` for the IV/tag framing, the AAD flags and the warnings; only the key
    /// length differs.
    AES256_GCM {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 32-byte AES key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 32-byte AES key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 12-byte IV in hex. Supplied instead of generated: `encrypt` then writes none and
        /// `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        #[cfg_attr(
            bc_approved_only,
            arg(
                help = "The 12-byte IV in hex, for decrypt only, which then reads none from stdin; \
                        encrypt always generates its own"
            )
        )]
        iv: Option<String>,

        /// A file containing the 12-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        #[cfg_attr(
            bc_approved_only,
            arg(help = "A file containing the 12-byte IV (raw bytes; hex with --hex-input), for \
                        decrypt only. If both iv and iv_file options are provided, the file will \
                        be used")
        )]
        iv_file: Option<String>,

        /// The additional authenticated data, in hex. Covered by the tag but not encrypted.
        #[arg(long)]
        aad: Option<String>,

        /// A file containing the additional authenticated data, as raw bytes (never hex-decoded).
        /// If both aad and aad_file options are provided, the file will be used.
        #[arg(long)]
        aad_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// AES-256 in GCM-SIV mode (RFC 8452), nonce misuse-resistant authenticated encryption of
    /// stdin to stdout.
    ///
    /// See `aes128-gcm-siv` for the nonce/tag framing, the AAD flags, the non-streaming note and
    /// the warnings; only the key length differs.
    AES256_GCM_SIV {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 32-byte AES key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 32-byte AES key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 12-byte nonce in hex. Supplied instead of generated: `encrypt` then writes none
        /// and `decrypt` reads none. See the nonce paragraph above.
        #[arg(long, visible_alias = "iv")]
        nonce: Option<String>,

        /// A file containing the 12-byte nonce, (raw bytes; hex with --hex-input).
        /// If both nonce and nonce_file options are provided, the file will be used.
        #[arg(long, visible_alias = "iv-file")]
        nonce_file: Option<String>,

        /// The additional authenticated data, in hex. Covered by the tag but not encrypted.
        #[arg(long)]
        aad: Option<String>,

        /// A file containing the additional authenticated data, as raw bytes (never hex-decoded).
        /// If both aad and aad_file options are provided, the file will be used.
        #[arg(long)]
        aad_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// Compute or verify an AES-256 GMAC (NIST SP 800-38D Sec 5.2) over the content provided on
    /// stdin: a 16-byte tag bound to a 12-byte nonce. Without `--iv` a fresh nonce is drawn and
    /// written FIRST, so the output is `nonce || tag`; with `--iv` only the tag is written. To
    /// verify, give `--verify` the tag along with `--iv`, or the 28-byte `nonce || tag` alone.
    /// A nonce MUST NOT repeat under one key (SP 800-38D Sec 8).
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    // The full CLI's generation under `--iv` is not offered by the approved-mode one.
    #[cfg_attr(bc_approved_only, command(about = "Compute or verify an AES-256 GMAC (NIST SP 800-38D Sec 5.2) over the content provided on stdin: a 16-byte tag bound to a 12-byte nonce. A fresh nonce is drawn for every tag (FIPS 140-3 IG C.H) and written FIRST, so the output is `nonce || tag`. To verify, give `--verify` the 28-byte `nonce || tag`, or the tag along with `--iv`. Note: in production uses, secrets should not be passed on the command-line because they get logged in shell history. Use the file-based input instead.", long_about = None))]
    AES256_GMAC {
        /// The MAC key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the MAC key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 12-byte nonce in hex. Hazardous: supplying it makes uniqueness the caller's
        /// responsibility.
        #[arg(long, visible_alias = "nonce")]
        #[cfg_attr(
            bc_approved_only,
            arg(help = "The 12-byte nonce in hex, with --verify only; a tag is always computed \
                        under a nonce this command generates")
        )]
        iv: Option<String>,

        /// A file containing the 12-byte nonce (raw bytes; hex with --hex-input); the same
        /// hazardous override.
        #[arg(long, visible_alias = "nonce-file")]
        #[cfg_attr(
            bc_approved_only,
            arg(help = "A file containing the 12-byte nonce (raw bytes; hex with --hex-input), \
                        with --verify only")
        )]
        iv_file: Option<String>,

        /// A MAC value to be verified: the tag (with --iv) or nonce || tag.
        /// Exits 0 if the value matches and 255 with an error message if not; nothing is written.
        #[arg(short, long)]
        verify: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// Ascon-AEAD128 authenticated encryption/decryption of the content provided on stdin
    /// (NIST SP 800-232).
    ///
    /// On encrypt, a fresh nonce is generated and written as the FIRST 16 BYTES of the output,
    /// followed by the ciphertext and then the 16-byte tag; on --decrypt the nonce is read back
    /// from the first 16 bytes of the input, so the two compose directly in a pipeline. This is
    /// the same convention the AES commands use for their IV. Decryption fails with a non-zero
    /// exit status if the tag does not verify.
    ///
    /// --nonce/--nonce-file override that: the nonce is then neither written on encrypt nor read
    /// on decrypt, and the stream is exactly ciphertext||tag in both directions. That override
    /// exists for reproducing known-answer vectors; repeating a nonce under one key destroys both
    /// the confidentiality and the authenticity of Ascon-AEAD128.
    ///
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    ///
    /// Security note: decryption streams its output, so plaintext bytes are written to stdout
    /// before the authentication tag (the last 16 bytes of input) can be checked. Do not treat
    /// the output as authentic until this command exits with status 0; a non-zero exit means the
    /// input was tampered with and any plaintext already written must be discarded.
    // The full CLI's `encrypt --nonce` is not offered by the approved-mode one.
    #[cfg_attr(
        bc_approved_only,
        command(
            long_about = "Ascon-AEAD128 authenticated encryption/decryption of the content provided on stdin (NIST SP 800-232).\n\nOn encrypt, a fresh nonce is generated and written as the FIRST 16 BYTES of the output, followed by the ciphertext and then the 16-byte tag; on decrypt the nonce is read back from the first 16 bytes of the input, so the two compose directly in a pipeline. This is the same convention the AES commands use for their IV. Decryption fails with a non-zero exit status if the tag does not verify.\n\nWith --nonce (hex) or --nonce-file (raw bytes; hex with --hex-input), decrypt takes the nonce from them and reads ONLY ciphertext||tag from stdin. Encrypt takes neither: in approved mode the nonce is always generated, so that it is distinct for each encryption under one key (SP 800-232 Sec 4.3 R3).\n\nNote: in production uses, secrets should not be passed on the command-line because they get logged in shell history. Use the file-based input instead.\n\nSecurity note: decryption streams its output, so plaintext bytes are written to stdout before the authentication tag (the last 16 bytes of input) can be checked. Do not treat the output as authentic until this command exits with status 0; a non-zero exit means the input was tampered with and any plaintext already written must be discarded."
        )
    )]
    AsconAEAD128 {
        /// The 128-bit key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 128-bit key (raw bytes; hex with --hex-input).
        #[arg(long)]
        key_file: Option<String>,

        /// The 128-bit nonce in hex. Hazardous override: supplying it keeps the nonce out of the
        /// stream (see above), and reusing one under a given key breaks the cipher.
        #[arg(long, visible_alias = "iv")]
        #[cfg_attr(
            bc_approved_only,
            arg(help = "The 128-bit nonce in hex, for decrypt only, which then reads none from \
                        stdin; encrypt always generates its own")
        )]
        nonce: Option<String>,

        /// A file containing a 128-bit nonce (raw bytes; hex with --hex-input); the same hazardous override.
        #[arg(long, visible_alias = "iv-file")]
        #[cfg_attr(
            bc_approved_only,
            arg(help = "A file containing the 128-bit nonce (raw bytes; hex with --hex-input), \
                        for decrypt only")
        )]
        nonce_file: Option<String>,

        /// Associated data in hex (authenticated but not encrypted).
        #[arg(long)]
        aad: Option<String>,

        /// A file holding the associated data (raw bytes; hex with --hex-input).
        #[arg(long)]
        aad_file: Option<String>,

        #[arg(short, long)]
        direction: CipherDirection,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// Perform Ascon-CXOF128 of the content provided on stdin. Requires the output length in bytes.
    /// Supports streaming update for low memory footprint.
    AsconCXOF128 {
        /// Length of the output in bytes.
        length: usize,

        /// Customization string Z, as the characters given (optional).
        #[arg(long)]
        customization: Option<String>,

        /// Customization string Z in hex, for bytes that are not text.
        #[arg(long)]
        customization_hex: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// Perform Ascon-Hash256 of the content provided on stdin.
    /// Supports streaming update for low memory footprint.
    AsconHash256 {
        #[arg(short)]
        /// Output the digest in hex format.
        x: bool,
    },

    /// Perform Ascon-XOF128 of the content provided on stdin. Requires the output length in bytes.
    /// Supports streaming update for low memory footprint.
    AsconXOF128 {
        /// Length of the output in bytes.
        length: usize,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// Decode base64 data from stdin to binary.
    /// Supports streaming for low memory footprint and continuous processing from stdin to stdout.
    Base64Decode,

    #[cfg(not(bc_approved_only))]
    /// Encode binary data from stdin to base64.
    /// Supports streaming for low memory footprint and continuous processing from stdin to stdout.
    Base64Encode,

    #[cfg(not(bc_approved_only))]
    /// ChaCha20 (RFC 8439 Sec 2.4), streaming stdin to stdout.
    ///
    /// On `encrypt`, a fresh nonce is generated and written as the FIRST 12 BYTES of the output;
    /// on `decrypt` it is read back from the first 12 bytes of the input, so the two compose
    /// directly in a pipeline. The block counter starts at 0.
    ///
    /// With `--iv` (hex) or `--iv-file` (raw bytes; hex with --hex-input), the 12-byte nonce is supplied instead:
    /// `encrypt` uses it and writes ONLY the ciphertext, and `decrypt` reads ONLY ciphertext from
    /// stdin, so a nonce left at the front of the input is decrypted as ciphertext. The nonce MUST
    /// be unique per message under one key: a repeat gives the same keystream, and the XOR of the
    /// two ciphertexts is then the XOR of the two plaintexts (RFC 8439 Sec 4). That is the
    /// caller's responsibility, which the default takes care of.
    ///
    /// Input may be ANY length, up to 2^32 64-byte blocks (256 GiB) per message, and the
    /// ciphertext is exactly as long as the plaintext.
    ///
    /// WARNING: ChaCha20 provides confidentiality only and is as malleable as CTR: flipping a
    /// ciphertext bit flips the same plaintext bit. Use `chacha20-poly1305` unless the ciphertext
    /// is authenticated separately.
    ///
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    CHACHA20 {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 32-byte key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 32-byte key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 12-byte nonce in hex. Supplied instead of generated: `encrypt` then writes none
        /// and `decrypt` reads none. See the nonce paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 12-byte nonce (raw bytes; hex with --hex-input). If both iv and
        /// iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// Perform cSHAKE128 (NIST SP 800-185 Sec 3) of the content provided on stdin, under a
    /// function name N and a customization string S; with both empty it is SHAKE128. Requires
    /// the output length in bytes. Supports streaming update for low memory footprint.
    CSHAKE128 {
        /// Length of the output in bytes.
        length: usize,

        #[arg(short = 'n', long)]
        /// Function name N, as the characters given (SP 800-185 reserves it for NIST-defined
        /// functions; leave it empty otherwise).
        function_name: Option<String>,

        #[arg(short = 's', long)]
        /// Customization string S, as the characters given.
        customization: Option<String>,

        #[arg(long)]
        /// Customization string S in hex, for bytes that are not text.
        customization_hex: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// ChaCha20-Poly1305 (RFC 8439 Sec 2.8), streaming stdin to stdout.
    ///
    /// On `encrypt`, a fresh 12-byte nonce is generated and written as the FIRST 12 BYTES of the
    /// output, the ciphertext follows, and the 16-byte tag is written last. `decrypt` reads the
    /// nonce back from the first 12 bytes of input and streams the rest, checking the tag once
    /// input is exhausted.
    ///
    /// With `--iv` (hex) or `--iv-file` (raw bytes; hex with --hex-input), the nonce is supplied instead: `encrypt` uses
    /// it and writes ONLY `ciphertext || tag`, and `decrypt` reads ONLY that from stdin, so a nonce
    /// left at the front of the input fails the tag check. The nonce MUST be unique per message
    /// under one key (RFC 8439 Sec 2.8), and a repeat is worse here than for `chacha20`: the two
    /// messages then share the keystream, which reveals the XOR of their plaintexts, and the
    /// one-time Poly1305 key (Sec 4), which must be unique per message (Sec 2.5) because two tags
    /// under it let an attacker forge others. The default takes care of that; with `--iv` it is on
    /// the caller.
    ///
    /// See `aes128-gcm` for the AAD flags and the streaming warning, which apply here unchanged.
    ///
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    CHACHA20_POLY1305 {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 32-byte key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 32-byte key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 12-byte nonce in hex. Supplied instead of generated: `encrypt` then writes none and
        /// `decrypt` reads none. See the nonce paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 12-byte nonce (raw bytes; hex with --hex-input). If both iv and
        /// iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        /// The additional authenticated data, in hex. Covered by the tag but not encrypted.
        #[arg(long)]
        aad: Option<String>,

        /// A file containing the additional authenticated data (raw bytes; hex with --hex-input).
        /// If both aad and aad_file options are provided, the file will be used.
        #[arg(long)]
        aad_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// Perform BLAKE2b-512 (RFC 7693) of the content provided on stdin.
    /// Supports streaming update for low memory footprint.
    BLAKE2b_512 {
        #[arg(short)]
        /// Output the digest in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// Perform BLAKE2s-256 (RFC 7693) of the content provided on stdin.
    /// Supports streaming update for low memory footprint.
    BLAKE2s_256 {
        #[arg(short)]
        /// Output the digest in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// Perform keyed BLAKE2b-512 (RFC 7693 Sec 3.3, BLAKE2's built-in MAC; not HMAC) of the
    /// content provided on stdin. The key is 1 to 64 bytes.
    /// Supports streaming update for low memory footprint.
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    BLAKE2b_512_MAC {
        /// The MAC key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the MAC key in binary.
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// A MAC value to be verified.
        /// The command will output either 0 for success or -1 for verification failure.
        #[arg(short, long)]
        verify: Option<String>,

        #[arg(short)]
        /// Output the tag in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// Perform keyed BLAKE2s-256 (RFC 7693 Sec 3.3, BLAKE2's built-in MAC; not HMAC) of the
    /// content provided on stdin. The key is 1 to 32 bytes.
    /// Supports streaming update for low memory footprint.
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    BLAKE2s_256_MAC {
        /// The MAC key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the MAC key in binary.
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// A MAC value to be verified.
        /// The command will output either 0 for success or -1 for verification failure.
        #[arg(short, long)]
        verify: Option<String>,

        #[arg(short)]
        /// Output the tag in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// Perform BLAKE3 of the content provided on stdin, with output of any length (32 bytes by
    /// default). Shorter outputs are prefixes of longer ones.
    /// Supports streaming update for low memory footprint.
    BLAKE3 {
        /// Length of the output in bytes.
        #[arg(short, long, default_value_t = blake3_cmd::BLAKE3_DEFAULT_OUT_LEN)]
        length: usize,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// Perform cSHAKE256 (NIST SP 800-185 Sec 3). See cshake128.
    CSHAKE256 {
        /// Length of the output in bytes.
        length: usize,

        #[arg(short = 'n', long)]
        /// Function name N, as the characters given.
        function_name: Option<String>,

        #[arg(short = 's', long)]
        /// Customization string S, as the characters given.
        customization: Option<String>,

        #[arg(long)]
        /// Customization string S in hex, for bytes that are not text.
        customization_hex: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// Perform BLAKE3 in keyed_hash mode (a MAC and PRF) of the content provided on stdin. The key
    /// must be exactly 32 bytes. Output of any length (32 bytes by default); --verify checks the
    /// 32-byte tag.
    /// Supports streaming update for low memory footprint.
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    BLAKE3_KeyedHash {
        /// The 32-byte MAC key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 32-byte MAC key in binary.
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// A 32-byte tag (hex) to be verified. Cannot be combined with --length.
        /// The command will output either 0 for success or -1 for verification failure.
        #[arg(short, long)]
        verify: Option<String>,

        /// Length of the output in bytes.
        #[arg(short, long, default_value_t = blake3_cmd::BLAKE3_DEFAULT_OUT_LEN)]
        length: usize,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// Perform BLAKE3 in derive_key mode: derive a key of any length (32 bytes by default) from
    /// the key material provided on stdin, under a context string. The context string should be
    /// hardcoded, globally unique and application-specific (BLAKE3 spec Sec 6.2).
    /// Supports streaming update for low memory footprint.
    BLAKE3_DeriveKey {
        /// The context string, e.g. "example.com 2019-12-25 16:18:03 session tokens v1" (BLAKE3
        /// spec Sec 6.2).
        #[arg(short, long)]
        context: String,

        /// Length of the derived key in bytes.
        #[arg(short, long, default_value_t = blake3_cmd::BLAKE3_DEFAULT_OUT_LEN)]
        length: usize,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// The HashML-DSA-44 signature algorithm, with the hash given by --hash (SHA-512 by default).
    HashMLDSA44 {
        action: MLDSAAction,

        #[arg(long, value_enum, default_value_t = PreHashAlg::Sha512)]
        /// The pre-hash (FIPS 204 Section 5.4); it must be at least as strong as the parameter
        /// set, so sha256 and shake128 fit hash-mldsa44 only, unless --allow-weak-hash.
        // The approved-mode CLI has no --allow-weak-hash to name.
        #[cfg_attr(bc_approved_only, arg(help = HASH_MLDSA_PRE_HASH_HELP))]
        hash: PreHashAlg,

        // A pre-hash weaker than the parameter set is not an approved service, so in the
        // approved-mode CLI this is no argument, and always false.
        #[cfg_attr(not(bc_approved_only), arg(long))]
        #[cfg_attr(bc_approved_only, arg(skip))]
        /// Accept a --hash weaker than the parameter set, when signing or verifying. This
        /// lowers the signature's strength to the hash's; it is for interoperability and
        /// validation testing.
        allow_weak_hash: bool,

        #[arg(long)]
        /// The file containing the context string (raw bytes; hex with --hex-input) for signing or verifying
        ctxfile: Option<String>,

        #[arg(long)]
        /// The private key file (raw bytes; hex with --hex-input) for signing
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input) for verifying
        pkfile: Option<String>,

        #[arg(long)]
        /// The signature value file (raw bytes; hex with --hex-input) for verifying
        sigfile: Option<String>,

        #[arg(long)]
        /// The message representative file (64 bytes; raw bytes; hex with --hex-input) for
        /// sign-mu and verify-mu; stdin without it.
        mufile: Option<String>,

        #[arg(long)]
        /// Sign with the deterministic variant (FIPS 204 Section 3.4: rnd all zero) rather than
        /// the hedged default.
        deterministic: bool,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// The HashML-DSA-65 signature algorithm, with the hash given by --hash (SHA-512 by default).
    HashMLDSA65 {
        action: MLDSAAction,

        #[arg(long, value_enum, default_value_t = PreHashAlg::Sha512)]
        /// The pre-hash (FIPS 204 Section 5.4); it must be at least as strong as the parameter
        /// set, so sha256 and shake128 fit hash-mldsa44 only, unless --allow-weak-hash.
        // The approved-mode CLI has no --allow-weak-hash to name.
        #[cfg_attr(bc_approved_only, arg(help = HASH_MLDSA_PRE_HASH_HELP))]
        hash: PreHashAlg,

        // A pre-hash weaker than the parameter set is not an approved service, so in the
        // approved-mode CLI this is no argument, and always false.
        #[cfg_attr(not(bc_approved_only), arg(long))]
        #[cfg_attr(bc_approved_only, arg(skip))]
        /// Accept a --hash weaker than the parameter set, when signing or verifying. This
        /// lowers the signature's strength to the hash's; it is for interoperability and
        /// validation testing.
        allow_weak_hash: bool,

        #[arg(long)]
        /// The file containing the context string (raw bytes; hex with --hex-input) for signing or verifying
        ctxfile: Option<String>,

        #[arg(long)]
        /// The private key file (raw bytes; hex with --hex-input) for signing
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input) for verifying
        pkfile: Option<String>,

        #[arg(long)]
        /// The signature value file (raw bytes; hex with --hex-input) for verifying
        sigfile: Option<String>,

        #[arg(long)]
        /// The message representative file (64 bytes; raw bytes; hex with --hex-input) for
        /// sign-mu and verify-mu; stdin without it.
        mufile: Option<String>,

        #[arg(long)]
        /// Sign with the deterministic variant (FIPS 204 Section 3.4: rnd all zero) rather than
        /// the hedged default.
        deterministic: bool,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// The HashML-DSA-87 signature algorithm, with the hash given by --hash (SHA-512 by default).
    HashMLDSA87 {
        action: MLDSAAction,

        #[arg(long, value_enum, default_value_t = PreHashAlg::Sha512)]
        /// The pre-hash (FIPS 204 Section 5.4); it must be at least as strong as the parameter
        /// set, so sha256 and shake128 fit hash-mldsa44 only, unless --allow-weak-hash.
        // The approved-mode CLI has no --allow-weak-hash to name.
        #[cfg_attr(bc_approved_only, arg(help = HASH_MLDSA_PRE_HASH_HELP))]
        hash: PreHashAlg,

        // A pre-hash weaker than the parameter set is not an approved service, so in the
        // approved-mode CLI this is no argument, and always false.
        #[cfg_attr(not(bc_approved_only), arg(long))]
        #[cfg_attr(bc_approved_only, arg(skip))]
        /// Accept a --hash weaker than the parameter set, when signing or verifying. This
        /// lowers the signature's strength to the hash's; it is for interoperability and
        /// validation testing.
        allow_weak_hash: bool,

        #[arg(long)]
        /// The file containing the context string (raw bytes; hex with --hex-input) for signing or verifying
        ctxfile: Option<String>,

        #[arg(long)]
        /// The private key file (raw bytes; hex with --hex-input) for signing
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input) for verifying
        pkfile: Option<String>,

        #[arg(long)]
        /// The signature value file (raw bytes; hex with --hex-input) for verifying
        sigfile: Option<String>,

        #[arg(long)]
        /// The message representative file (64 bytes; raw bytes; hex with --hex-input) for
        /// sign-mu and verify-mu; stdin without it.
        mufile: Option<String>,

        #[arg(long)]
        /// Sign with the deterministic variant (FIPS 204 Section 3.4: rnd all zero) rather than
        /// the hedged default.
        deterministic: bool,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// The HashSLH-DSA-SHA2-128s signature algorithm (FIPS 205 Algorithms 23 and 25), with the hash given
    /// by --hash (SHA-256 by default). It streams the message.
    HashSLHDSA_SHA2_128s {
        action: SLHDSAAction,

        #[arg(long, value_enum, default_value_t = PreHashAlg::Sha256)]
        /// The pre-hash. FIPS 205 Section 10.2 requires it to be at least as strong as the
        /// parameter set, and Section 10.2.2 limits sha256 and shake128 to the 128-bit
        /// (category 1) sets, so a weaker one is refused unless --allow-weak-hash.
        // The approved-mode CLI has no --allow-weak-hash to name.
        #[cfg_attr(bc_approved_only, arg(help = HASH_SLHDSA_PRE_HASH_HELP))]
        hash: PreHashAlg,

        // A pre-hash weaker than the parameter set is not an approved service, so in the
        // approved-mode CLI this is no argument, and always false.
        #[cfg_attr(not(bc_approved_only), arg(long))]
        #[cfg_attr(bc_approved_only, arg(skip))]
        /// Accept a --hash weaker than the parameter set, when signing or verifying. This
        /// lowers the signature's strength to the hash's; it is for interoperability and
        /// validation testing.
        allow_weak_hash: bool,

        #[arg(long)]
        /// The file containing the context string (raw bytes; hex with --hex-input) for signing or
        /// verifying; at most 255 bytes, empty without it.
        ctxfile: Option<String>,

        #[arg(long)]
        /// The private key file (raw bytes; hex with --hex-input) for signing
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input) for verifying
        pkfile: Option<String>,

        #[arg(long)]
        /// The signature value file (raw bytes; hex with --hex-input) for verifying
        sigfile: Option<String>,

        #[arg(long)]
        /// Sign with the deterministic variant (FIPS 205 Algorithm 23 with lines 4-7 skipped, so
        /// that Algorithm 19, line 2 uses PK.seed in place of the random addrnd) rather than the
        /// hedged default.
        deterministic: bool,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// The HashSLH-DSA-SHA2-128f signature algorithm (FIPS 205 Algorithms 23 and 25), with the hash given
    /// by --hash (SHA-256 by default). It streams the message.
    HashSLHDSA_SHA2_128f {
        action: SLHDSAAction,

        #[arg(long, value_enum, default_value_t = PreHashAlg::Sha256)]
        /// The pre-hash. FIPS 205 Section 10.2 requires it to be at least as strong as the
        /// parameter set, and Section 10.2.2 limits sha256 and shake128 to the 128-bit
        /// (category 1) sets, so a weaker one is refused unless --allow-weak-hash.
        // The approved-mode CLI has no --allow-weak-hash to name.
        #[cfg_attr(bc_approved_only, arg(help = HASH_SLHDSA_PRE_HASH_HELP))]
        hash: PreHashAlg,

        // A pre-hash weaker than the parameter set is not an approved service, so in the
        // approved-mode CLI this is no argument, and always false.
        #[cfg_attr(not(bc_approved_only), arg(long))]
        #[cfg_attr(bc_approved_only, arg(skip))]
        /// Accept a --hash weaker than the parameter set, when signing or verifying. This
        /// lowers the signature's strength to the hash's; it is for interoperability and
        /// validation testing.
        allow_weak_hash: bool,

        #[arg(long)]
        /// The file containing the context string (raw bytes; hex with --hex-input) for signing or
        /// verifying; at most 255 bytes, empty without it.
        ctxfile: Option<String>,

        #[arg(long)]
        /// The private key file (raw bytes; hex with --hex-input) for signing
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input) for verifying
        pkfile: Option<String>,

        #[arg(long)]
        /// The signature value file (raw bytes; hex with --hex-input) for verifying
        sigfile: Option<String>,

        #[arg(long)]
        /// Sign with the deterministic variant (FIPS 205 Algorithm 23 with lines 4-7 skipped, so
        /// that Algorithm 19, line 2 uses PK.seed in place of the random addrnd) rather than the
        /// hedged default.
        deterministic: bool,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// The HashSLH-DSA-SHA2-192s signature algorithm (FIPS 205 Algorithms 23 and 25), with the hash given
    /// by --hash (SHA-512 by default). It streams the message.
    HashSLHDSA_SHA2_192s {
        action: SLHDSAAction,

        #[arg(long, value_enum, default_value_t = PreHashAlg::Sha512)]
        /// The pre-hash. FIPS 205 Section 10.2 requires it to be at least as strong as the
        /// parameter set, and Section 10.2.2 limits sha256 and shake128 to the 128-bit
        /// (category 1) sets, so a weaker one is refused unless --allow-weak-hash.
        // The approved-mode CLI has no --allow-weak-hash to name.
        #[cfg_attr(bc_approved_only, arg(help = HASH_SLHDSA_PRE_HASH_HELP))]
        hash: PreHashAlg,

        // A pre-hash weaker than the parameter set is not an approved service, so in the
        // approved-mode CLI this is no argument, and always false.
        #[cfg_attr(not(bc_approved_only), arg(long))]
        #[cfg_attr(bc_approved_only, arg(skip))]
        /// Accept a --hash weaker than the parameter set, when signing or verifying. This
        /// lowers the signature's strength to the hash's; it is for interoperability and
        /// validation testing.
        allow_weak_hash: bool,

        #[arg(long)]
        /// The file containing the context string (raw bytes; hex with --hex-input) for signing or
        /// verifying; at most 255 bytes, empty without it.
        ctxfile: Option<String>,

        #[arg(long)]
        /// The private key file (raw bytes; hex with --hex-input) for signing
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input) for verifying
        pkfile: Option<String>,

        #[arg(long)]
        /// The signature value file (raw bytes; hex with --hex-input) for verifying
        sigfile: Option<String>,

        #[arg(long)]
        /// Sign with the deterministic variant (FIPS 205 Algorithm 23 with lines 4-7 skipped, so
        /// that Algorithm 19, line 2 uses PK.seed in place of the random addrnd) rather than the
        /// hedged default.
        deterministic: bool,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// The HashSLH-DSA-SHA2-192f signature algorithm (FIPS 205 Algorithms 23 and 25), with the hash given
    /// by --hash (SHA-512 by default). It streams the message.
    HashSLHDSA_SHA2_192f {
        action: SLHDSAAction,

        #[arg(long, value_enum, default_value_t = PreHashAlg::Sha512)]
        /// The pre-hash. FIPS 205 Section 10.2 requires it to be at least as strong as the
        /// parameter set, and Section 10.2.2 limits sha256 and shake128 to the 128-bit
        /// (category 1) sets, so a weaker one is refused unless --allow-weak-hash.
        // The approved-mode CLI has no --allow-weak-hash to name.
        #[cfg_attr(bc_approved_only, arg(help = HASH_SLHDSA_PRE_HASH_HELP))]
        hash: PreHashAlg,

        // A pre-hash weaker than the parameter set is not an approved service, so in the
        // approved-mode CLI this is no argument, and always false.
        #[cfg_attr(not(bc_approved_only), arg(long))]
        #[cfg_attr(bc_approved_only, arg(skip))]
        /// Accept a --hash weaker than the parameter set, when signing or verifying. This
        /// lowers the signature's strength to the hash's; it is for interoperability and
        /// validation testing.
        allow_weak_hash: bool,

        #[arg(long)]
        /// The file containing the context string (raw bytes; hex with --hex-input) for signing or
        /// verifying; at most 255 bytes, empty without it.
        ctxfile: Option<String>,

        #[arg(long)]
        /// The private key file (raw bytes; hex with --hex-input) for signing
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input) for verifying
        pkfile: Option<String>,

        #[arg(long)]
        /// The signature value file (raw bytes; hex with --hex-input) for verifying
        sigfile: Option<String>,

        #[arg(long)]
        /// Sign with the deterministic variant (FIPS 205 Algorithm 23 with lines 4-7 skipped, so
        /// that Algorithm 19, line 2 uses PK.seed in place of the random addrnd) rather than the
        /// hedged default.
        deterministic: bool,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// The HashSLH-DSA-SHA2-256s signature algorithm (FIPS 205 Algorithms 23 and 25), with the hash given
    /// by --hash (SHA-512 by default). It streams the message.
    HashSLHDSA_SHA2_256s {
        action: SLHDSAAction,

        #[arg(long, value_enum, default_value_t = PreHashAlg::Sha512)]
        /// The pre-hash. FIPS 205 Section 10.2 requires it to be at least as strong as the
        /// parameter set, and Section 10.2.2 limits sha256 and shake128 to the 128-bit
        /// (category 1) sets, so a weaker one is refused unless --allow-weak-hash.
        // The approved-mode CLI has no --allow-weak-hash to name.
        #[cfg_attr(bc_approved_only, arg(help = HASH_SLHDSA_PRE_HASH_HELP))]
        hash: PreHashAlg,

        // A pre-hash weaker than the parameter set is not an approved service, so in the
        // approved-mode CLI this is no argument, and always false.
        #[cfg_attr(not(bc_approved_only), arg(long))]
        #[cfg_attr(bc_approved_only, arg(skip))]
        /// Accept a --hash weaker than the parameter set, when signing or verifying. This
        /// lowers the signature's strength to the hash's; it is for interoperability and
        /// validation testing.
        allow_weak_hash: bool,

        #[arg(long)]
        /// The file containing the context string (raw bytes; hex with --hex-input) for signing or
        /// verifying; at most 255 bytes, empty without it.
        ctxfile: Option<String>,

        #[arg(long)]
        /// The private key file (raw bytes; hex with --hex-input) for signing
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input) for verifying
        pkfile: Option<String>,

        #[arg(long)]
        /// The signature value file (raw bytes; hex with --hex-input) for verifying
        sigfile: Option<String>,

        #[arg(long)]
        /// Sign with the deterministic variant (FIPS 205 Algorithm 23 with lines 4-7 skipped, so
        /// that Algorithm 19, line 2 uses PK.seed in place of the random addrnd) rather than the
        /// hedged default.
        deterministic: bool,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// The HashSLH-DSA-SHA2-256f signature algorithm (FIPS 205 Algorithms 23 and 25), with the hash given
    /// by --hash (SHA-512 by default). It streams the message.
    HashSLHDSA_SHA2_256f {
        action: SLHDSAAction,

        #[arg(long, value_enum, default_value_t = PreHashAlg::Sha512)]
        /// The pre-hash. FIPS 205 Section 10.2 requires it to be at least as strong as the
        /// parameter set, and Section 10.2.2 limits sha256 and shake128 to the 128-bit
        /// (category 1) sets, so a weaker one is refused unless --allow-weak-hash.
        // The approved-mode CLI has no --allow-weak-hash to name.
        #[cfg_attr(bc_approved_only, arg(help = HASH_SLHDSA_PRE_HASH_HELP))]
        hash: PreHashAlg,

        // A pre-hash weaker than the parameter set is not an approved service, so in the
        // approved-mode CLI this is no argument, and always false.
        #[cfg_attr(not(bc_approved_only), arg(long))]
        #[cfg_attr(bc_approved_only, arg(skip))]
        /// Accept a --hash weaker than the parameter set, when signing or verifying. This
        /// lowers the signature's strength to the hash's; it is for interoperability and
        /// validation testing.
        allow_weak_hash: bool,

        #[arg(long)]
        /// The file containing the context string (raw bytes; hex with --hex-input) for signing or
        /// verifying; at most 255 bytes, empty without it.
        ctxfile: Option<String>,

        #[arg(long)]
        /// The private key file (raw bytes; hex with --hex-input) for signing
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input) for verifying
        pkfile: Option<String>,

        #[arg(long)]
        /// The signature value file (raw bytes; hex with --hex-input) for verifying
        sigfile: Option<String>,

        #[arg(long)]
        /// Sign with the deterministic variant (FIPS 205 Algorithm 23 with lines 4-7 skipped, so
        /// that Algorithm 19, line 2 uses PK.seed in place of the random addrnd) rather than the
        /// hedged default.
        deterministic: bool,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// The HashSLH-DSA-SHAKE-128s signature algorithm (FIPS 205 Algorithms 23 and 25), with the hash given
    /// by --hash (SHAKE128 by default). It streams the message.
    HashSLHDSA_SHAKE_128s {
        action: SLHDSAAction,

        #[arg(long, value_enum, default_value_t = PreHashAlg::Shake128)]
        /// The pre-hash. FIPS 205 Section 10.2 requires it to be at least as strong as the
        /// parameter set, and Section 10.2.2 limits sha256 and shake128 to the 128-bit
        /// (category 1) sets, so a weaker one is refused unless --allow-weak-hash.
        // The approved-mode CLI has no --allow-weak-hash to name.
        #[cfg_attr(bc_approved_only, arg(help = HASH_SLHDSA_PRE_HASH_HELP))]
        hash: PreHashAlg,

        // A pre-hash weaker than the parameter set is not an approved service, so in the
        // approved-mode CLI this is no argument, and always false.
        #[cfg_attr(not(bc_approved_only), arg(long))]
        #[cfg_attr(bc_approved_only, arg(skip))]
        /// Accept a --hash weaker than the parameter set, when signing or verifying. This
        /// lowers the signature's strength to the hash's; it is for interoperability and
        /// validation testing.
        allow_weak_hash: bool,

        #[arg(long)]
        /// The file containing the context string (raw bytes; hex with --hex-input) for signing or
        /// verifying; at most 255 bytes, empty without it.
        ctxfile: Option<String>,

        #[arg(long)]
        /// The private key file (raw bytes; hex with --hex-input) for signing
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input) for verifying
        pkfile: Option<String>,

        #[arg(long)]
        /// The signature value file (raw bytes; hex with --hex-input) for verifying
        sigfile: Option<String>,

        #[arg(long)]
        /// Sign with the deterministic variant (FIPS 205 Algorithm 23 with lines 4-7 skipped, so
        /// that Algorithm 19, line 2 uses PK.seed in place of the random addrnd) rather than the
        /// hedged default.
        deterministic: bool,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// The HashSLH-DSA-SHAKE-128f signature algorithm (FIPS 205 Algorithms 23 and 25), with the hash given
    /// by --hash (SHAKE128 by default). It streams the message.
    HashSLHDSA_SHAKE_128f {
        action: SLHDSAAction,

        #[arg(long, value_enum, default_value_t = PreHashAlg::Shake128)]
        /// The pre-hash. FIPS 205 Section 10.2 requires it to be at least as strong as the
        /// parameter set, and Section 10.2.2 limits sha256 and shake128 to the 128-bit
        /// (category 1) sets, so a weaker one is refused unless --allow-weak-hash.
        // The approved-mode CLI has no --allow-weak-hash to name.
        #[cfg_attr(bc_approved_only, arg(help = HASH_SLHDSA_PRE_HASH_HELP))]
        hash: PreHashAlg,

        // A pre-hash weaker than the parameter set is not an approved service, so in the
        // approved-mode CLI this is no argument, and always false.
        #[cfg_attr(not(bc_approved_only), arg(long))]
        #[cfg_attr(bc_approved_only, arg(skip))]
        /// Accept a --hash weaker than the parameter set, when signing or verifying. This
        /// lowers the signature's strength to the hash's; it is for interoperability and
        /// validation testing.
        allow_weak_hash: bool,

        #[arg(long)]
        /// The file containing the context string (raw bytes; hex with --hex-input) for signing or
        /// verifying; at most 255 bytes, empty without it.
        ctxfile: Option<String>,

        #[arg(long)]
        /// The private key file (raw bytes; hex with --hex-input) for signing
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input) for verifying
        pkfile: Option<String>,

        #[arg(long)]
        /// The signature value file (raw bytes; hex with --hex-input) for verifying
        sigfile: Option<String>,

        #[arg(long)]
        /// Sign with the deterministic variant (FIPS 205 Algorithm 23 with lines 4-7 skipped, so
        /// that Algorithm 19, line 2 uses PK.seed in place of the random addrnd) rather than the
        /// hedged default.
        deterministic: bool,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// The HashSLH-DSA-SHAKE-192s signature algorithm (FIPS 205 Algorithms 23 and 25), with the hash given
    /// by --hash (SHAKE256 by default). It streams the message.
    HashSLHDSA_SHAKE_192s {
        action: SLHDSAAction,

        #[arg(long, value_enum, default_value_t = PreHashAlg::Shake256)]
        /// The pre-hash. FIPS 205 Section 10.2 requires it to be at least as strong as the
        /// parameter set, and Section 10.2.2 limits sha256 and shake128 to the 128-bit
        /// (category 1) sets, so a weaker one is refused unless --allow-weak-hash.
        // The approved-mode CLI has no --allow-weak-hash to name.
        #[cfg_attr(bc_approved_only, arg(help = HASH_SLHDSA_PRE_HASH_HELP))]
        hash: PreHashAlg,

        // A pre-hash weaker than the parameter set is not an approved service, so in the
        // approved-mode CLI this is no argument, and always false.
        #[cfg_attr(not(bc_approved_only), arg(long))]
        #[cfg_attr(bc_approved_only, arg(skip))]
        /// Accept a --hash weaker than the parameter set, when signing or verifying. This
        /// lowers the signature's strength to the hash's; it is for interoperability and
        /// validation testing.
        allow_weak_hash: bool,

        #[arg(long)]
        /// The file containing the context string (raw bytes; hex with --hex-input) for signing or
        /// verifying; at most 255 bytes, empty without it.
        ctxfile: Option<String>,

        #[arg(long)]
        /// The private key file (raw bytes; hex with --hex-input) for signing
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input) for verifying
        pkfile: Option<String>,

        #[arg(long)]
        /// The signature value file (raw bytes; hex with --hex-input) for verifying
        sigfile: Option<String>,

        #[arg(long)]
        /// Sign with the deterministic variant (FIPS 205 Algorithm 23 with lines 4-7 skipped, so
        /// that Algorithm 19, line 2 uses PK.seed in place of the random addrnd) rather than the
        /// hedged default.
        deterministic: bool,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// The HashSLH-DSA-SHAKE-192f signature algorithm (FIPS 205 Algorithms 23 and 25), with the hash given
    /// by --hash (SHAKE256 by default). It streams the message.
    HashSLHDSA_SHAKE_192f {
        action: SLHDSAAction,

        #[arg(long, value_enum, default_value_t = PreHashAlg::Shake256)]
        /// The pre-hash. FIPS 205 Section 10.2 requires it to be at least as strong as the
        /// parameter set, and Section 10.2.2 limits sha256 and shake128 to the 128-bit
        /// (category 1) sets, so a weaker one is refused unless --allow-weak-hash.
        // The approved-mode CLI has no --allow-weak-hash to name.
        #[cfg_attr(bc_approved_only, arg(help = HASH_SLHDSA_PRE_HASH_HELP))]
        hash: PreHashAlg,

        // A pre-hash weaker than the parameter set is not an approved service, so in the
        // approved-mode CLI this is no argument, and always false.
        #[cfg_attr(not(bc_approved_only), arg(long))]
        #[cfg_attr(bc_approved_only, arg(skip))]
        /// Accept a --hash weaker than the parameter set, when signing or verifying. This
        /// lowers the signature's strength to the hash's; it is for interoperability and
        /// validation testing.
        allow_weak_hash: bool,

        #[arg(long)]
        /// The file containing the context string (raw bytes; hex with --hex-input) for signing or
        /// verifying; at most 255 bytes, empty without it.
        ctxfile: Option<String>,

        #[arg(long)]
        /// The private key file (raw bytes; hex with --hex-input) for signing
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input) for verifying
        pkfile: Option<String>,

        #[arg(long)]
        /// The signature value file (raw bytes; hex with --hex-input) for verifying
        sigfile: Option<String>,

        #[arg(long)]
        /// Sign with the deterministic variant (FIPS 205 Algorithm 23 with lines 4-7 skipped, so
        /// that Algorithm 19, line 2 uses PK.seed in place of the random addrnd) rather than the
        /// hedged default.
        deterministic: bool,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// The HashSLH-DSA-SHAKE-256s signature algorithm (FIPS 205 Algorithms 23 and 25), with the hash given
    /// by --hash (SHAKE256 by default). It streams the message.
    HashSLHDSA_SHAKE_256s {
        action: SLHDSAAction,

        #[arg(long, value_enum, default_value_t = PreHashAlg::Shake256)]
        /// The pre-hash. FIPS 205 Section 10.2 requires it to be at least as strong as the
        /// parameter set, and Section 10.2.2 limits sha256 and shake128 to the 128-bit
        /// (category 1) sets, so a weaker one is refused unless --allow-weak-hash.
        // The approved-mode CLI has no --allow-weak-hash to name.
        #[cfg_attr(bc_approved_only, arg(help = HASH_SLHDSA_PRE_HASH_HELP))]
        hash: PreHashAlg,

        // A pre-hash weaker than the parameter set is not an approved service, so in the
        // approved-mode CLI this is no argument, and always false.
        #[cfg_attr(not(bc_approved_only), arg(long))]
        #[cfg_attr(bc_approved_only, arg(skip))]
        /// Accept a --hash weaker than the parameter set, when signing or verifying. This
        /// lowers the signature's strength to the hash's; it is for interoperability and
        /// validation testing.
        allow_weak_hash: bool,

        #[arg(long)]
        /// The file containing the context string (raw bytes; hex with --hex-input) for signing or
        /// verifying; at most 255 bytes, empty without it.
        ctxfile: Option<String>,

        #[arg(long)]
        /// The private key file (raw bytes; hex with --hex-input) for signing
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input) for verifying
        pkfile: Option<String>,

        #[arg(long)]
        /// The signature value file (raw bytes; hex with --hex-input) for verifying
        sigfile: Option<String>,

        #[arg(long)]
        /// Sign with the deterministic variant (FIPS 205 Algorithm 23 with lines 4-7 skipped, so
        /// that Algorithm 19, line 2 uses PK.seed in place of the random addrnd) rather than the
        /// hedged default.
        deterministic: bool,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// The HashSLH-DSA-SHAKE-256f signature algorithm (FIPS 205 Algorithms 23 and 25), with the hash given
    /// by --hash (SHAKE256 by default). It streams the message.
    HashSLHDSA_SHAKE_256f {
        action: SLHDSAAction,

        #[arg(long, value_enum, default_value_t = PreHashAlg::Shake256)]
        /// The pre-hash. FIPS 205 Section 10.2 requires it to be at least as strong as the
        /// parameter set, and Section 10.2.2 limits sha256 and shake128 to the 128-bit
        /// (category 1) sets, so a weaker one is refused unless --allow-weak-hash.
        // The approved-mode CLI has no --allow-weak-hash to name.
        #[cfg_attr(bc_approved_only, arg(help = HASH_SLHDSA_PRE_HASH_HELP))]
        hash: PreHashAlg,

        // A pre-hash weaker than the parameter set is not an approved service, so in the
        // approved-mode CLI this is no argument, and always false.
        #[cfg_attr(not(bc_approved_only), arg(long))]
        #[cfg_attr(bc_approved_only, arg(skip))]
        /// Accept a --hash weaker than the parameter set, when signing or verifying. This
        /// lowers the signature's strength to the hash's; it is for interoperability and
        /// validation testing.
        allow_weak_hash: bool,

        #[arg(long)]
        /// The file containing the context string (raw bytes; hex with --hex-input) for signing or
        /// verifying; at most 255 bytes, empty without it.
        ctxfile: Option<String>,

        #[arg(long)]
        /// The private key file (raw bytes; hex with --hex-input) for signing
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input) for verifying
        pkfile: Option<String>,

        #[arg(long)]
        /// The signature value file (raw bytes; hex with --hex-input) for verifying
        sigfile: Option<String>,

        #[arg(long)]
        /// Sign with the deterministic variant (FIPS 205 Algorithm 23 with lines 4-7 skipped, so
        /// that Algorithm 19, line 2 uses PK.seed in place of the random addrnd) rather than the
        /// hedged default.
        deterministic: bool,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// Decode hex data from stdin to binary.
    /// Supports streaming for low memory footprint and continuous processing from stdin to stdout.
    HexDecode,

    #[cfg(not(bc_approved_only))]
    /// Encode binary data from stdin to hex.
    /// Supports streaming for low memory footprint and continuous processing from stdin to stdout.
    HexEncode,

    /// PBKDF2 (RFC 8018 Section 5.2) over HMAC: a derived key of len bytes from a password, a salt
    /// and an iteration count. The password is read from --password-file, or from stdin, as the
    /// bytes it is given: a trailing newline is part of it.
    #[command(name = "pbkdf2")]
    // The approved-mode CLI's minimums; of them the full CLI has the password's, from the
    // library, when it is built with `fips`.
    #[cfg_attr(bc_approved_only, command(about = "PBKDF2 (NIST SP 800-132) over HMAC: a derived key of len bytes from a password, a salt and an iteration count, for storage applications only (FIPS 140-3 IG D.N). The salt is at least 16 bytes and the key at least 14 (SP 800-132 Sections 5.1 and 5), and the password at least 14 bytes. The password is read from --password-file, or from stdin, as the bytes it is given: a trailing newline is part of it.", long_about = None))]
    PBKDF2 {
        /// The HMAC to run PBKDF2 over.
        #[arg(long, value_enum)]
        prf: pbkdf2_cmd::Pbkdf2Prf,

        /// A file containing the password (raw bytes; hex with --hex-input). Stdin when absent.
        #[arg(long)]
        password_file: Option<String>,

        /// The salt in hex.
        #[arg(long)]
        salt: Option<String>,

        /// A file containing the salt in binary.
        /// If both salt and salt_file options are provided, the file will be used.
        #[arg(short, long)]
        salt_file: Option<String>,

        /// The iteration count: at least 1.
        #[arg(short = 'c', long, default_value_t = pbkdf2_cmd::DEFAULT_ITERATIONS)]
        #[cfg_attr(
            bc_approved_only,
            arg(
                help = "The iteration count: at least 1. The default is the minimum SP 800-132 Section 5.2 recommends; the count used is the operator's to justify, in line with the Security Policy (FIPS 140-3 IG D.N)."
            )
        )]
        iterations: std::num::NonZeroU32,

        /// Length of the derived key, in bytes: at most 16320.
        #[arg(short, long)]
        len: usize,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// Argon2id (RFC 9106): a tag of len bytes from a password, a salt and the cost parameters m, t
    /// and p, to store as a password's hash or to use as a key. The password is read from
    /// --password-file, or from stdin, as the bytes it is given: a trailing newline is part of it.
    /// The defaults of m, t and p are RFC 9106 Section 4's second recommended option, which goes
    /// with a salt of 16 bytes and a tag of 32.
    #[cfg(not(bc_approved_only))]
    #[command(name = "argon2id")]
    Argon2id {
        /// The memory size m, in KiB: at least 8 for each lane.
        #[arg(short, long, default_value_t = 65536)]
        memory: u32,

        /// The number of passes t over the memory.
        #[arg(short = 't', long, default_value_t = 3)]
        passes: u32,

        /// The degree of parallelism p, the number of lanes. The tag depends on it.
        #[arg(short = 'p', long, default_value_t = 4)]
        lanes: u32,

        /// The most threads to compute the lanes on. The tag does not depend on it.
        #[arg(long, default_value = "1")]
        threads: std::num::NonZeroUsize,

        /// The most working memory to use, in MiB; parameters that need more are refused.
        #[arg(long, default_value_t = 256)]
        max_memory: usize,

        /// A file containing the password (raw bytes; hex with --hex-input). Stdin when absent.
        #[arg(long)]
        password_file: Option<String>,

        /// The salt in hex.
        #[arg(long)]
        salt: Option<String>,

        /// A file containing the salt in binary.
        /// If both salt and salt_file options are provided, the file will be used.
        #[arg(short, long)]
        salt_file: Option<String>,

        /// A file containing the optional secret value K (raw bytes; hex with --hex-input).
        #[arg(long)]
        secret_file: Option<String>,

        /// The optional associated data X in hex.
        #[arg(long)]
        ad: Option<String>,

        /// A file containing the associated data in binary.
        /// If both ad and ad_file options are provided, the file will be used.
        #[arg(long)]
        ad_file: Option<String>,

        /// Length of the tag, in bytes: from 4 to 16320.
        #[arg(short, long)]
        len: usize,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// scrypt (RFC 7914): a derived key of len bytes from a password, a salt and the cost
    /// parameters N, r and p. The password is read from --password-file, or from stdin, as the
    /// bytes it is given: a trailing newline is part of it. The working memory is
    /// `128 * r * (N + p + 1)` bytes.
    #[command(name = "scrypt")]
    // The approved-mode CLI's minimums; of them the full CLI has the password's, from the
    // library, when it is built with `fips`.
    #[cfg_attr(bc_approved_only, command(about = "scrypt (RFC 7914), approved as an augmentation of PBKDF2 (NIST SP 800-132): a derived key of len bytes from a password, a salt and the cost parameters N, r and p, for storage applications only (FIPS 140-3 IG D.N). The salt is at least 16 bytes and the key at least 14 (SP 800-132 Sections 5.1 and 5), and the password at least 14 bytes. The password is read from --password-file, or from stdin, as the bytes it is given: a trailing newline is part of it. The working memory is `128 * r * (N + p + 1)` bytes.", long_about = None))]
    Scrypt {
        /// log2 of the CPU/memory cost parameter N: 14 is N = 16384.
        #[arg(short = 'n', long)]
        log2_n: u8,

        /// The block size parameter r.
        #[arg(short, long, default_value_t = 8)]
        r: u32,

        /// The parallelization parameter p.
        #[arg(short, long, default_value_t = 1)]
        p: u32,

        /// The most working memory to use, in MiB; parameters that need more are refused.
        #[arg(long, default_value_t = 256)]
        max_memory: usize,

        /// A file containing the password (raw bytes; hex with --hex-input). Stdin when absent.
        #[arg(long)]
        password_file: Option<String>,

        /// The salt in hex.
        #[arg(long)]
        salt: Option<String>,

        /// A file containing the salt in binary.
        /// If both salt and salt_file options are provided, the file will be used.
        #[arg(short, long)]
        salt_file: Option<String>,

        /// Length of the derived key, in bytes: at most 16320.
        #[arg(short, long)]
        len: usize,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// The NIST concatenation KDF over SHA-256 (SP 800-56C Rev. 2 Section 4.1, H(x) = hash(x)):
    /// keying material of len bytes from a shared secret and the optional FixedInfo,
    /// K(i) = H(counter || Z || FixedInfo).
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    #[command(name = "concatkdf-sha256")]
    ConcatKDF_SHA256 {
        /// The shared secret Z in hex.
        /// The `ikm_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        ikm: Option<String>,

        /// A file containing the shared secret Z in binary.
        /// If both ikm and ikm_file options are provided, the file will be used.
        #[arg(short, long)]
        ikm_file: Option<String>,

        /// The FixedInfo input in hex. Optional; defaults to empty.
        #[arg(long)]
        additional_input: Option<String>,

        /// A file containing the FixedInfo input in binary. Optional; defaults to empty.
        /// If both additional_input and additional_input_file options are provided, the file will be used.
        #[arg(short, long)]
        additional_input_file: Option<String>,

        /// Length of keying material to produce, in bytes: at most 16320.
        #[arg(short, long)]
        len: usize,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// The NIST concatenation KDF over SHA-384 (SP 800-56C Rev. 2 Section 4.1, H(x) = hash(x)):
    /// keying material of len bytes from a shared secret and the optional FixedInfo,
    /// K(i) = H(counter || Z || FixedInfo).
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    #[command(name = "concatkdf-sha384")]
    ConcatKDF_SHA384 {
        /// The shared secret Z in hex.
        /// The `ikm_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        ikm: Option<String>,

        /// A file containing the shared secret Z in binary.
        /// If both ikm and ikm_file options are provided, the file will be used.
        #[arg(short, long)]
        ikm_file: Option<String>,

        /// The FixedInfo input in hex. Optional; defaults to empty.
        #[arg(long)]
        additional_input: Option<String>,

        /// A file containing the FixedInfo input in binary. Optional; defaults to empty.
        /// If both additional_input and additional_input_file options are provided, the file will be used.
        #[arg(short, long)]
        additional_input_file: Option<String>,

        /// Length of keying material to produce, in bytes: at most 16320.
        #[arg(short, long)]
        len: usize,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// The NIST concatenation KDF over SHA-512 (SP 800-56C Rev. 2 Section 4.1, H(x) = hash(x)):
    /// keying material of len bytes from a shared secret and the optional FixedInfo,
    /// K(i) = H(counter || Z || FixedInfo).
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    #[command(name = "concatkdf-sha512")]
    ConcatKDF_SHA512 {
        /// The shared secret Z in hex.
        /// The `ikm_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        ikm: Option<String>,

        /// A file containing the shared secret Z in binary.
        /// If both ikm and ikm_file options are provided, the file will be used.
        #[arg(short, long)]
        ikm_file: Option<String>,

        /// The FixedInfo input in hex. Optional; defaults to empty.
        #[arg(long)]
        additional_input: Option<String>,

        /// A file containing the FixedInfo input in binary. Optional; defaults to empty.
        /// If both additional_input and additional_input_file options are provided, the file will be used.
        #[arg(short, long)]
        additional_input_file: Option<String>,

        /// Length of keying material to produce, in bytes: at most 16320.
        #[arg(short, long)]
        len: usize,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// The NIST concatenation KDF over SHA3-256 (SP 800-56C Rev. 2 Section 4.1, H(x) = hash(x)):
    /// keying material of len bytes from a shared secret and the optional FixedInfo,
    /// K(i) = H(counter || Z || FixedInfo).
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    #[command(name = "concatkdf-sha3-256")]
    ConcatKDF_SHA3_256 {
        /// The shared secret Z in hex.
        /// The `ikm_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        ikm: Option<String>,

        /// A file containing the shared secret Z in binary.
        /// If both ikm and ikm_file options are provided, the file will be used.
        #[arg(short, long)]
        ikm_file: Option<String>,

        /// The FixedInfo input in hex. Optional; defaults to empty.
        #[arg(long)]
        additional_input: Option<String>,

        /// A file containing the FixedInfo input in binary. Optional; defaults to empty.
        /// If both additional_input and additional_input_file options are provided, the file will be used.
        #[arg(short, long)]
        additional_input_file: Option<String>,

        /// Length of keying material to produce, in bytes: at most 16320.
        #[arg(short, long)]
        len: usize,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// The NIST concatenation KDF over SHA3-384 (SP 800-56C Rev. 2 Section 4.1, H(x) = hash(x)):
    /// keying material of len bytes from a shared secret and the optional FixedInfo,
    /// K(i) = H(counter || Z || FixedInfo).
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    #[command(name = "concatkdf-sha3-384")]
    ConcatKDF_SHA3_384 {
        /// The shared secret Z in hex.
        /// The `ikm_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        ikm: Option<String>,

        /// A file containing the shared secret Z in binary.
        /// If both ikm and ikm_file options are provided, the file will be used.
        #[arg(short, long)]
        ikm_file: Option<String>,

        /// The FixedInfo input in hex. Optional; defaults to empty.
        #[arg(long)]
        additional_input: Option<String>,

        /// A file containing the FixedInfo input in binary. Optional; defaults to empty.
        /// If both additional_input and additional_input_file options are provided, the file will be used.
        #[arg(short, long)]
        additional_input_file: Option<String>,

        /// Length of keying material to produce, in bytes: at most 16320.
        #[arg(short, long)]
        len: usize,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// The NIST concatenation KDF over SHA3-512 (SP 800-56C Rev. 2 Section 4.1, H(x) = hash(x)):
    /// keying material of len bytes from a shared secret and the optional FixedInfo,
    /// K(i) = H(counter || Z || FixedInfo).
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    #[command(name = "concatkdf-sha3-512")]
    ConcatKDF_SHA3_512 {
        /// The shared secret Z in hex.
        /// The `ikm_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        ikm: Option<String>,

        /// A file containing the shared secret Z in binary.
        /// If both ikm and ikm_file options are provided, the file will be used.
        #[arg(short, long)]
        ikm_file: Option<String>,

        /// The FixedInfo input in hex. Optional; defaults to empty.
        #[arg(long)]
        additional_input: Option<String>,

        /// A file containing the FixedInfo input in binary. Optional; defaults to empty.
        /// If both additional_input and additional_input_file options are provided, the file will be used.
        #[arg(short, long)]
        additional_input_file: Option<String>,

        /// Length of keying material to produce, in bytes: at most 16320.
        #[arg(short, long)]
        len: usize,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// The ANSI X9.63 KDF over SHA-256 (SEC 1 v2 Section 3.6.1): keying data of len bytes from a
    /// shared secret and the optional SharedInfo, K_i = Hash(Z || Counter || SharedInfo).
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    X963KDF_SHA256 {
        /// The shared secret Z in hex.
        /// The `ikm_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        ikm: Option<String>,

        /// A file containing the shared secret Z in binary.
        /// If both ikm and ikm_file options are provided, the file will be used.
        #[arg(short, long)]
        ikm_file: Option<String>,

        /// The SharedInfo input in hex. Optional; defaults to empty.
        #[arg(long)]
        additional_input: Option<String>,

        /// A file containing the SharedInfo input in binary. Optional; defaults to empty.
        /// If both additional_input and additional_input_file options are provided, the file will be used.
        #[arg(short, long)]
        additional_input_file: Option<String>,

        /// Length of keying data to produce, in bytes: at most 16320.
        #[arg(short, long)]
        len: usize,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// The ANSI X9.63 KDF over SHA-384 (SEC 1 v2 Section 3.6.1): keying data of len bytes from a
    /// shared secret and the optional SharedInfo, K_i = Hash(Z || Counter || SharedInfo).
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    X963KDF_SHA384 {
        /// The shared secret Z in hex.
        /// The `ikm_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        ikm: Option<String>,

        /// A file containing the shared secret Z in binary.
        /// If both ikm and ikm_file options are provided, the file will be used.
        #[arg(short, long)]
        ikm_file: Option<String>,

        /// The SharedInfo input in hex. Optional; defaults to empty.
        #[arg(long)]
        additional_input: Option<String>,

        /// A file containing the SharedInfo input in binary. Optional; defaults to empty.
        /// If both additional_input and additional_input_file options are provided, the file will be used.
        #[arg(short, long)]
        additional_input_file: Option<String>,

        /// Length of keying data to produce, in bytes: at most 16320.
        #[arg(short, long)]
        len: usize,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// The ANSI X9.63 KDF over SHA-512 (SEC 1 v2 Section 3.6.1): keying data of len bytes from a
    /// shared secret and the optional SharedInfo, K_i = Hash(Z || Counter || SharedInfo).
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    X963KDF_SHA512 {
        /// The shared secret Z in hex.
        /// The `ikm_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        ikm: Option<String>,

        /// A file containing the shared secret Z in binary.
        /// If both ikm and ikm_file options are provided, the file will be used.
        #[arg(short, long)]
        ikm_file: Option<String>,

        /// The SharedInfo input in hex. Optional; defaults to empty.
        #[arg(long)]
        additional_input: Option<String>,

        /// A file containing the SharedInfo input in binary. Optional; defaults to empty.
        /// If both additional_input and additional_input_file options are provided, the file will be used.
        #[arg(short, long)]
        additional_input_file: Option<String>,

        /// Length of keying data to produce, in bytes: at most 16320.
        #[arg(short, long)]
        len: usize,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// The KDF in Counter Mode (SP 800-108r1 Section 4.1): keying material of len bytes from a
    /// key-derivation key and the fixed input data, `K(i) = PRF(K_IN, [i]2 || fixed input data)`.
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    #[command(name = "kbkdf-counter")]
    KBKDF_Counter {
        /// The PRF.
        #[arg(long, value_enum)]
        prf: KbkdfPrf,

        /// The counter's size in bits: 8, 16, 24 or 32.
        #[arg(long, default_value_t = 32)]
        counter_bits: u32,

        /// Where the counter goes; in-fixed takes --counter-offset.
        #[arg(long, value_enum, default_value_t = CounterPositionArg::Before)]
        counter_position: CounterPositionArg,

        /// With --counter-position in-fixed, the bytes of fixed input data before the counter.
        #[arg(long)]
        counter_offset: Option<usize>,

        /// Apply Section 4.1's guard against key control. Changes the output.
        #[arg(long)]
        key_control_guard: bool,

        /// The key-derivation key K_IN in hex.
        /// The `ikm_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        ikm: Option<String>,

        /// A file containing the key-derivation key K_IN in binary.
        /// If both ikm and ikm_file options are provided, the file will be used.
        #[arg(short, long)]
        ikm_file: Option<String>,

        /// The fixed input data in hex. Optional; defaults to empty.
        #[arg(long)]
        additional_input: Option<String>,

        /// A file containing the fixed input data in binary. Optional; defaults to empty.
        /// If both additional_input and additional_input_file options are provided, the file will be used.
        #[arg(short, long)]
        additional_input_file: Option<String>,

        /// Length of keying material to produce, in bytes: at most 16320.
        #[arg(short, long)]
        len: usize,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// The KDF in Feedback Mode (SP 800-108r1 Section 4.2): keying material of len bytes from a
    /// key-derivation key and the fixed input data,
    /// `K(i) = PRF(K_IN, K(i-1) {|| [i]2} || fixed input data)`, `K(0) = IV`.
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    #[command(name = "kbkdf-feedback")]
    KBKDF_Feedback {
        /// The PRF.
        #[arg(long, value_enum)]
        prf: KbkdfPrf,

        /// The IV in hex. Optional; defaults to empty.
        /// A secret IV should come from `iv_file`, which keeps it out of command history.
        #[arg(long)]
        iv: Option<String>,

        /// A file containing the IV in binary. Optional.
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long)]
        iv_file: Option<String>,

        /// The counter's size in bits: 8, 16, 24 or 32. Optional: absent, no counter is used.
        #[arg(long)]
        counter_bits: Option<u32>,

        /// Where the counter goes; after-iteration if absent. Needs --counter-bits.
        #[arg(long, value_enum)]
        counter_position: Option<IterationCounterPositionArg>,

        /// Apply Section 4.2's guard against key control, which derives the IV: needs
        /// --counter-bits, and not with --iv or --iv-file. Changes the output.
        #[arg(long)]
        key_control_guard: bool,

        /// The key-derivation key K_IN in hex.
        /// The `ikm_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        ikm: Option<String>,

        /// A file containing the key-derivation key K_IN in binary.
        /// If both ikm and ikm_file options are provided, the file will be used.
        #[arg(short, long)]
        ikm_file: Option<String>,

        /// The fixed input data in hex. Optional; defaults to empty.
        #[arg(long)]
        additional_input: Option<String>,

        /// A file containing the fixed input data in binary. Optional; defaults to empty.
        /// If both additional_input and additional_input_file options are provided, the file will be used.
        #[arg(short, long)]
        additional_input_file: Option<String>,

        /// Length of keying material to produce, in bytes: at most 16320.
        #[arg(short, long)]
        len: usize,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// The KDF in Double-Pipeline Mode (SP 800-108r1 Section 4.3): keying material of len bytes
    /// from a key-derivation key and the fixed input data, A(i) = PRF(K_IN, A(i-1)),
    /// `K(i) = PRF(K_IN, A(i) {|| [i]2} || fixed input data)`.
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    #[command(name = "kbkdf-double-pipeline")]
    KBKDF_DoublePipeline {
        /// The PRF.
        #[arg(long, value_enum)]
        prf: KbkdfPrf,

        /// The counter's size in bits: 8, 16, 24 or 32. Optional: absent, no counter is used.
        #[arg(long)]
        counter_bits: Option<u32>,

        /// Where the counter goes; after-iteration if absent. Needs --counter-bits.
        #[arg(long, value_enum)]
        counter_position: Option<IterationCounterPositionArg>,

        /// The key-derivation key K_IN in hex.
        /// The `ikm_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        ikm: Option<String>,

        /// A file containing the key-derivation key K_IN in binary.
        /// If both ikm and ikm_file options are provided, the file will be used.
        #[arg(short, long)]
        ikm_file: Option<String>,

        /// The fixed input data in hex. Optional; defaults to empty.
        #[arg(long)]
        additional_input: Option<String>,

        /// A file containing the fixed input data in binary. Optional; defaults to empty.
        /// If both additional_input and additional_input_file options are provided, the file will be used.
        #[arg(short, long)]
        additional_input_file: Option<String>,

        /// Length of keying material to produce, in bytes: at most 16320.
        #[arg(short, long)]
        len: usize,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// The KDF Using KMAC128 (SP 800-108r1 Section 4.4): keying material of len bytes,
    /// K_OUT = KMAC128(K_IN, Context, L, Label), from a key-derivation key of at most 512 bytes.
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    #[command(name = "kbkdf-kmac128")]
    KBKDF_KMAC128 {
        /// The Label, KMAC's customization string, as text. Optional; defaults to empty.
        #[arg(long)]
        label: Option<String>,

        /// The Label in hex, instead of --label.
        #[arg(long)]
        label_hex: Option<String>,

        /// The key-derivation key K_IN in hex.
        /// The `ikm_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        ikm: Option<String>,

        /// A file containing the key-derivation key K_IN in binary.
        /// If both ikm and ikm_file options are provided, the file will be used.
        #[arg(short, long)]
        ikm_file: Option<String>,

        /// The Context in hex. Optional; defaults to empty.
        #[arg(long)]
        additional_input: Option<String>,

        /// A file containing the Context in binary. Optional; defaults to empty.
        /// If both additional_input and additional_input_file options are provided, the file will be used.
        #[arg(short, long)]
        additional_input_file: Option<String>,

        /// Length of keying material to produce, in bytes: at most 16320.
        #[arg(short, long)]
        len: usize,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// The KDF Using KMAC256 (SP 800-108r1 Section 4.4): keying material of len bytes,
    /// K_OUT = KMAC256(K_IN, Context, L, Label), from a key-derivation key of at most 512 bytes.
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    #[command(name = "kbkdf-kmac256")]
    KBKDF_KMAC256 {
        /// The Label, KMAC's customization string, as text. Optional; defaults to empty.
        #[arg(long)]
        label: Option<String>,

        /// The Label in hex, instead of --label.
        #[arg(long)]
        label_hex: Option<String>,

        /// The key-derivation key K_IN in hex.
        /// The `ikm_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        ikm: Option<String>,

        /// A file containing the key-derivation key K_IN in binary.
        /// If both ikm and ikm_file options are provided, the file will be used.
        #[arg(short, long)]
        ikm_file: Option<String>,

        /// The Context in hex. Optional; defaults to empty.
        #[arg(long)]
        additional_input: Option<String>,

        /// A file containing the Context in binary. Optional; defaults to empty.
        /// If both additional_input and additional_input_file options are provided, the file will be used.
        #[arg(short, long)]
        additional_input_file: Option<String>,

        /// Length of keying material to produce, in bytes: at most 16320.
        #[arg(short, long)]
        len: usize,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// Perform HKDF-SHA256 (RFC 5869 extract-then-expand) of the provided input keying material:
    ///     OKM = HKDF-Expand(HKDF-Extract(salt, ikm), info, len)
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    HKDF_SHA256 {
        /// The salt value in hex (RFC 5869 Section 2.2). Optional: absent, HKDF uses a string of
        /// HashLen zeros. The `salt_file` option is preferred to avoid leaving key material in
        /// command history.
        #[arg(long)]
        salt: Option<String>,

        /// A file containing the salt value in binary.
        /// If both salt and salt_file options are provided, the file will be used.
        #[arg(short, long)]
        salt_file: Option<String>,

        /// Treat the salt as a secret (SP 800-56C Rev. 2 Section 5.1) rather than RFC 5869's
        /// non-secret random value. The output is the same; only its entropy accounting differs.
        #[arg(long)]
        secret_salt: bool,

        /// An Input Keying Material in hex.
        /// The `ikm_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        ikm: Option<String>,

        /// A file containing the input keying material in binary.
        /// If both ikm and ikm_file options are provided, the file will be used.
        #[arg(short, long)]
        ikm_file: Option<String>,

        /// The HKDF `info` input (RFC 5869 Section 2.3) in hex. Optional; defaults to empty.
        #[arg(long)]
        additional_input: Option<String>,

        /// A file containing the HKDF `info` input in binary. Optional; defaults to empty.
        /// If both additional_input and additional_input_file options are provided, the file will be used.
        #[arg(short, long)]
        additional_input_file: Option<String>,

        /// Length of output to produce, in bytes: at most 255 times the hash's output length.
        #[arg(short, long)]
        len: usize,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// Perform HKDF-SHA384 (RFC 5869 extract-then-expand) of the provided input keying material:
    ///     OKM = HKDF-Expand(HKDF-Extract(salt, ikm), info, len)
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    HKDF_SHA384 {
        /// The salt value in hex (RFC 5869 Section 2.2). Optional: absent, HKDF uses a string of
        /// HashLen zeros. The `salt_file` option is preferred to avoid leaving key material in
        /// command history.
        #[arg(long)]
        salt: Option<String>,

        /// A file containing the salt value in binary.
        /// If both salt and salt_file options are provided, the file will be used.
        #[arg(short, long)]
        salt_file: Option<String>,

        /// Treat the salt as a secret (SP 800-56C Rev. 2 Section 5.1) rather than RFC 5869's
        /// non-secret random value. The output is the same; only its entropy accounting differs.
        #[arg(long)]
        secret_salt: bool,

        /// An Input Keying Material in hex.
        /// The `ikm_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        ikm: Option<String>,

        /// A file containing the input keying material in binary.
        /// If both ikm and ikm_file options are provided, the file will be used.
        #[arg(short, long)]
        ikm_file: Option<String>,

        /// The HKDF `info` input (RFC 5869 Section 2.3) in hex. Optional; defaults to empty.
        #[arg(long)]
        additional_input: Option<String>,

        /// A file containing the HKDF `info` input in binary. Optional; defaults to empty.
        /// If both additional_input and additional_input_file options are provided, the file will be used.
        #[arg(short, long)]
        additional_input_file: Option<String>,

        /// Length of output to produce, in bytes: at most 255 times the hash's output length.
        #[arg(short, long)]
        len: usize,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// Perform HKDF-SHA512 (RFC 5869 extract-then-expand) of the provided input keying material:
    ///     OKM = HKDF-Expand(HKDF-Extract(salt, ikm), info, len)
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    HKDF_SHA512 {
        /// The salt value in hex (RFC 5869 Section 2.2). Optional: absent, HKDF uses a string of
        /// HashLen zeros. The `salt_file` option is preferred to avoid leaving key material in
        /// command history.
        #[arg(long)]
        salt: Option<String>,

        /// A file containing the salt value in binary.
        /// If both salt and salt_file options are provided, the file will be used.
        #[arg(short, long)]
        salt_file: Option<String>,

        /// Treat the salt as a secret (SP 800-56C Rev. 2 Section 5.1) rather than RFC 5869's
        /// non-secret random value. The output is the same; only its entropy accounting differs.
        #[arg(long)]
        secret_salt: bool,

        /// An Input Keying Material in hex.
        /// The `ikm_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        ikm: Option<String>,

        /// A file containing the input keying material in binary.
        /// If both ikm and ikm_file options are provided, the file will be used.
        #[arg(short, long)]
        ikm_file: Option<String>,

        /// The HKDF `info` input (RFC 5869 Section 2.3) in hex. Optional; defaults to empty.
        #[arg(long)]
        additional_input: Option<String>,

        /// A file containing the HKDF `info` input in binary. Optional; defaults to empty.
        /// If both additional_input and additional_input_file options are provided, the file will be used.
        #[arg(short, long)]
        additional_input_file: Option<String>,

        /// Length of output to produce, in bytes: at most 255 times the hash's output length.
        #[arg(short, long)]
        len: usize,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// Perform HKDF-SM3 (RFC 5869 extract-then-expand) of the provided input keying material:
    ///     OKM = HKDF-Expand(HKDF-Extract(salt, ikm), info, len)
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    HKDF_SM3 {
        /// The salt value in hex (RFC 5869 Section 2.2). Optional: absent, HKDF uses a string of
        /// HashLen zeros. The `salt_file` option is preferred to avoid leaving key material in
        /// command history.
        #[arg(long)]
        salt: Option<String>,

        /// A file containing the salt value in binary.
        /// If both salt and salt_file options are provided, the file will be used.
        #[arg(short, long)]
        salt_file: Option<String>,

        /// Treat the salt as a secret (SP 800-56C Rev. 2 Section 5.1) rather than RFC 5869's
        /// non-secret random value. The output is the same; only its entropy accounting differs.
        #[arg(long)]
        secret_salt: bool,

        /// An Input Keying Material in hex.
        /// The `ikm_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        ikm: Option<String>,

        /// A file containing the input keying material in binary.
        /// If both ikm and ikm_file options are provided, the file will be used.
        #[arg(short, long)]
        ikm_file: Option<String>,

        /// The HKDF `info` input (RFC 5869 Section 2.3) in hex. Optional; defaults to empty.
        #[arg(long)]
        additional_input: Option<String>,

        /// A file containing the HKDF `info` input in binary. Optional; defaults to empty.
        /// If both additional_input and additional_input_file options are provided, the file will be used.
        #[arg(short, long)]
        additional_input_file: Option<String>,

        /// Length of output to produce, in bytes: at most 255 times the hash's output length.
        #[arg(short, long)]
        len: usize,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// Perform HKDF-RIPEMD160 (RFC 5869 extract-then-expand) of the provided input keying material:
    ///     OKM = HKDF-Expand(HKDF-Extract(salt, ikm), info, len)
    /// A legacy construction, for the protocols that require it.
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    HKDF_RIPEMD160 {
        /// The salt value in hex (RFC 5869 Section 2.2). Optional: absent, HKDF uses a string of
        /// HashLen zeros. The `salt_file` option is preferred to avoid leaving key material in
        /// command history.
        #[arg(long)]
        salt: Option<String>,

        /// A file containing the salt value in binary.
        /// If both salt and salt_file options are provided, the file will be used.
        #[arg(short, long)]
        salt_file: Option<String>,

        /// Treat the salt as a secret (SP 800-56C Rev. 2 Section 5.1) rather than RFC 5869's
        /// non-secret random value. The output is the same; only its entropy accounting differs.
        #[arg(long)]
        secret_salt: bool,

        /// An Input Keying Material in hex.
        /// The `ikm_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        ikm: Option<String>,

        /// A file containing the input keying material in binary.
        /// If both ikm and ikm_file options are provided, the file will be used.
        #[arg(short, long)]
        ikm_file: Option<String>,

        /// The HKDF `info` input (RFC 5869 Section 2.3) in hex. Optional; defaults to empty.
        #[arg(long)]
        additional_input: Option<String>,

        /// A file containing the HKDF `info` input in binary. Optional; defaults to empty.
        /// If both additional_input and additional_input_file options are provided, the file will be used.
        #[arg(short, long)]
        additional_input_file: Option<String>,

        /// Length of output to produce, in bytes: at most 255 times the hash's output length.
        #[arg(short, long)]
        len: usize,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// Perform HMAC-SHA224 of the content provided on stdin.
    /// Supports streaming update for low memory footprint.
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    HMAC_SHA224 {
        /// The MAC key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the MAC key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// A MAC value to be verified.
        /// Exits 0 if the value matches and 255 with an error message if not; nothing is written.
        #[arg(short, long)]
        verify: Option<String>,

        #[arg(short)]
        /// Output the tag in hex format.
        x: bool,
    },

    /// Perform HMAC-SHA256 of the content provided on stdin.
    /// Supports streaming update for low memory footprint.
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    HMAC_SHA256 {
        /// The MAC key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the MAC key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// A MAC value to be verified.
        /// Exits 0 if the value matches and 255 with an error message if not; nothing is written.
        #[arg(short, long)]
        verify: Option<String>,

        #[arg(short)]
        /// Output the hashes in hex format.
        x: bool,
    },

    /// Perform HMAC-SHA384 of the content provided on stdin.
    /// Supports streaming update for low memory footprint.
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    HMAC_SHA384 {
        /// The MAC key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the MAC key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// A MAC value to be verified.
        /// Exits 0 if the value matches and 255 with an error message if not; nothing is written.
        #[arg(short, long)]
        verify: Option<String>,

        #[arg(short)]
        /// Output the tag in hex format.
        x: bool,
    },

    /// Perform HMAC-SHA512 of the content provided on stdin.
    /// Supports streaming update for low memory footprint.
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    HMAC_SHA512 {
        /// The MAC key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the MAC key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// A MAC value to be verified.
        /// Exits 0 if the value matches and 255 with an error message if not; nothing is written.
        #[arg(short, long)]
        verify: Option<String>,

        #[arg(short)]
        /// Output the hashes in hex format.
        x: bool,
    },

    /// Perform HMAC-SHA512/224 of the content provided on stdin.
    /// Supports streaming update for low memory footprint.
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    HMAC_SHA512_224 {
        /// The MAC key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the MAC key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// A MAC value to be verified.
        /// Exits 0 if the value matches and 255 with an error message if not; nothing is written.
        #[arg(short, long)]
        verify: Option<String>,

        #[arg(short)]
        /// Output the hashes in hex format.
        x: bool,
    },

    /// Perform HMAC-SHA512/256 of the content provided on stdin.
    /// Supports streaming update for low memory footprint.
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    HMAC_SHA512_256 {
        /// The MAC key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the MAC key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// A MAC value to be verified.
        /// Exits 0 if the value matches and 255 with an error message if not; nothing is written.
        #[arg(short, long)]
        verify: Option<String>,

        #[arg(short)]
        /// Output the hashes in hex format.
        x: bool,
    },

    /// Perform HMAC-SHA3-224 of the content provided on stdin.
    /// Supports streaming update for low memory footprint.
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    HMAC_SHA3_224 {
        /// The MAC key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the MAC key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// A MAC value to be verified.
        /// Exits 0 if the value matches and 255 with an error message if not; nothing is written.
        #[arg(short, long)]
        verify: Option<String>,

        #[arg(short)]
        /// Output the tag in hex format.
        x: bool,
    },

    /// Perform HMAC-SHA3-256 of the content provided on stdin.
    /// Supports streaming update for low memory footprint.
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    HMAC_SHA3_256 {
        /// The MAC key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the MAC key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// A MAC value to be verified.
        /// Exits 0 if the value matches and 255 with an error message if not; nothing is written.
        #[arg(short, long)]
        verify: Option<String>,

        #[arg(short)]
        /// Output the tag in hex format.
        x: bool,
    },

    /// Perform HMAC-SHA3-384 of the content provided on stdin.
    /// Supports streaming update for low memory footprint.
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    HMAC_SHA3_384 {
        /// The MAC key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the MAC key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// A MAC value to be verified.
        /// Exits 0 if the value matches and 255 with an error message if not; nothing is written.
        #[arg(short, long)]
        verify: Option<String>,

        #[arg(short)]
        /// Output the tag in hex format.
        x: bool,
    },

    /// Perform HMAC-SHA3-512 of the content provided on stdin.
    /// Supports streaming update for low memory footprint.
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    HMAC_SHA3_512 {
        /// The MAC key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the MAC key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// A MAC value to be verified.
        /// Exits 0 if the value matches and 255 with an error message if not; nothing is written.
        #[arg(short, long)]
        verify: Option<String>,

        #[arg(short)]
        /// Output the tag in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// Perform HMAC-SM3 of the content provided on stdin.
    /// Supports streaming update for low memory footprint.
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    HMAC_SM3 {
        /// The MAC key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the MAC key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// A MAC value to be verified.
        /// Exits 0 if the value matches and 255 with an error message if not; nothing is written.
        #[arg(short, long)]
        verify: Option<String>,

        #[arg(short)]
        /// Output the hashes in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// Perform HMAC-RIPEMD160 (RFC 2104) of the content provided on stdin. Legacy construction;
    /// see the `ripemd160` command.
    /// Supports streaming update for low memory footprint.
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    HMAC_RIPEMD160 {
        /// The MAC key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the MAC key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// A MAC value to be verified.
        /// Exits 0 if the value matches and 255 with an error message if not; nothing is written.
        #[arg(short, long)]
        verify: Option<String>,

        #[arg(short)]
        /// Output the hashes in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// Perform HMAC-SHA1 (RFC 2104) of the content provided on stdin. Legacy construction;
    /// see the `sha1` command.
    /// Supports streaming update for low memory footprint.
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    HMAC_SHA1 {
        /// The MAC key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the MAC key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// A MAC value to be verified.
        /// Exits 0 if the value matches and 255 with an error message if not; nothing is written.
        #[arg(short, long)]
        verify: Option<String>,

        #[arg(short)]
        /// Output the hashes in hex format.
        x: bool,
    },

    /// Verification of HSS signatures, hash-based and stateful (RFC 8554, SP 800-208).
    ///
    /// The public key is HSS's encoding, u32str(L) || pub[0] (RFC 8554 Section 6.1): the number
    /// of levels in four bytes and then the LMS public key of the top tree, 52 or 60 bytes in
    /// all. A single tree in this form is HSS with one level; a bare LMS public key, without the
    /// number of levels, is for the lms subcommand. The key names the parameter sets of the top
    /// tree and the signature those of the trees below it, all of them sets of SP 800-208. A
    /// malformed signature is refused before the message is read. There is no key generation and
    /// no signing.
    HSS {
        action: LMSAction,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input) for verifying
        pkfile: Option<String>,

        #[arg(long)]
        /// The signature value file (raw bytes; hex with --hex-input) for verifying
        sigfile: Option<String>,
    },

    /// Compute or verify a KMAC128 (NIST SP 800-185 Sec 4) over the content provided on stdin.
    /// The tag length and customization string are bound into the computation, so the verifier
    /// must use the same values.
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    KMAC128 {
        /// Length of the tag in bytes, at least 4 (SP 800-185 Sec 8.4.2).
        length: usize,

        #[arg(short = 's', long)]
        /// Customization string S, as the characters given, domain-separating this use of KMAC
        /// from another.
        customization: Option<String>,

        #[arg(long)]
        /// Customization string S in hex, for bytes that are not text.
        customization_hex: Option<String>,

        /// The MAC key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the MAC key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        #[arg(short, long)]
        /// Verify against this tag (hex) instead of computing one.
        verify: Option<String>,

        #[arg(short)]
        /// Output the tag in hex format.
        x: bool,
    },

    /// Compute or verify a KMAC256 (NIST SP 800-185 Sec 4) over the content provided on stdin.
    /// See kmac128.
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    KMAC256 {
        /// Length of the tag in bytes, at least 4 (SP 800-185 Sec 8.4.2).
        length: usize,

        #[arg(short = 's', long)]
        /// Customization string S, as the characters given, domain-separating this use of KMAC
        /// from another.
        customization: Option<String>,

        #[arg(long)]
        /// Customization string S in hex, for bytes that are not text.
        customization_hex: Option<String>,

        /// The MAC key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the MAC key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        #[arg(short, long)]
        /// Verify against this tag (hex) instead of computing one.
        verify: Option<String>,

        #[arg(short)]
        /// Output the tag in hex format.
        x: bool,
    },

    /// Compute a KMACXOF128 (NIST SP 800-185 Sec 4.3.1) over the content provided on stdin: KMAC
    /// as a XOF, with the output length not bound in, so any length streams. Requires the
    /// output length in bytes. Nothing is verified; a reader squeezes the same stream.
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    KMACXOF128 {
        /// Length of the output in bytes, at least 4 (SP 800-185 Sec 8.4.2).
        length: usize,

        #[arg(short = 's', long)]
        /// Customization string S, as the characters given.
        customization: Option<String>,

        #[arg(long)]
        /// Customization string S in hex, for bytes that are not text.
        customization_hex: Option<String>,

        /// The key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the key (raw bytes; hex with --hex-input).
        #[arg(short, long)]
        key_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// Compute a KMACXOF256 (NIST SP 800-185 Sec 4.3.1) over the content provided on stdin: KMAC
    /// as a XOF, with the output length not bound in, so any length streams. Requires the
    /// output length in bytes. Nothing is verified; a reader squeezes the same stream.
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    KMACXOF256 {
        /// Length of the output in bytes, at least 4 (SP 800-185 Sec 8.4.2).
        length: usize,

        #[arg(short = 's', long)]
        /// Customization string S, as the characters given.
        customization: Option<String>,

        #[arg(long)]
        /// Customization string S in hex, for bytes that are not text.
        customization_hex: Option<String>,

        /// The key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the key (raw bytes; hex with --hex-input).
        #[arg(short, long)]
        key_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// Verification of bare LMS signatures, hash-based and stateful (RFC 8554, SP 800-208).
    ///
    /// The public key is LMS's encoding, u32str(type) || u32str(otstype) || I || T[1] (RFC 8554
    /// Section 5.3), 48 or 56 bytes. One with the number of levels in four bytes before it is an
    /// HSS public key, for the hss subcommand. The key names its own parameter sets, which are
    /// those of SP 800-208 and no other. A malformed signature is refused before the message is
    /// read. There is no key generation and no signing.
    LMS {
        action: LMSAction,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input) for verifying
        pkfile: Option<String>,

        #[arg(long)]
        /// The signature value file (raw bytes; hex with --hex-input) for verifying
        sigfile: Option<String>,
    },

    /// The ML-DSA-44 signature algorithm.
    MLDSA44 {
        action: MLDSAAction,

        #[arg(long)]
        /// The file containing the context string (raw bytes; hex with --hex-input) for signing or verifying
        ctxfile: Option<String>,

        #[arg(long)]
        /// The private key file (raw bytes; hex with --hex-input) for signing
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input) for verifying
        pkfile: Option<String>,

        #[arg(long)]
        /// The signature value file (raw bytes; hex with --hex-input) for verifying
        sigfile: Option<String>,

        #[arg(long)]
        /// The message representative file (64 bytes; raw bytes; hex with --hex-input) for
        /// sign-mu and verify-mu; stdin without it.
        mufile: Option<String>,

        #[arg(long)]
        /// Sign with the deterministic variant (FIPS 204 Section 3.4: rnd all zero) rather than
        /// the hedged default.
        deterministic: bool,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// The ML-DSA-65 signature algorithm.
    MLDSA65 {
        action: MLDSAAction,

        #[arg(long)]
        /// The file containing the context string (raw bytes; hex with --hex-input) for signing or verifying
        ctxfile: Option<String>,

        #[arg(long)]
        /// The private key file (raw bytes; hex with --hex-input) for signing
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input) for verifying
        pkfile: Option<String>,

        #[arg(long)]
        /// The signature value file (raw bytes; hex with --hex-input) for verifying
        sigfile: Option<String>,

        #[arg(long)]
        /// The message representative file (64 bytes; raw bytes; hex with --hex-input) for
        /// sign-mu and verify-mu; stdin without it.
        mufile: Option<String>,

        #[arg(long)]
        /// Sign with the deterministic variant (FIPS 204 Section 3.4: rnd all zero) rather than
        /// the hedged default.
        deterministic: bool,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// The ML-DSA-87 signature algorithm.
    MLDSA87 {
        action: MLDSAAction,

        #[arg(long)]
        /// The file containing the context string (raw bytes; hex with --hex-input) for signing or verifying
        ctxfile: Option<String>,

        #[arg(long)]
        /// The private key file (raw bytes; hex with --hex-input) for signing
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input) for verifying
        pkfile: Option<String>,

        #[arg(long)]
        /// The signature value file (raw bytes; hex with --hex-input) for verifying
        sigfile: Option<String>,

        #[arg(long)]
        /// The message representative file (64 bytes; raw bytes; hex with --hex-input) for
        /// sign-mu and verify-mu; stdin without it.
        mufile: Option<String>,

        #[arg(long)]
        /// Sign with the deterministic variant (FIPS 204 Section 3.4: rnd all zero) rather than
        /// the hedged default.
        deterministic: bool,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// Composite ML-DSA (RFC 10073): an ML-DSA and a traditional signature over the same
    /// message, both of which must verify. The first argument names one of the 18 algorithms.
    #[command(name = "mldsa-composite")]
    MLDSAComposite {
        alg: CompositeAlg,

        action: CompositeAction,

        #[arg(long)]
        /// The file containing the application context (at most 255 bytes; raw bytes; hex with
        /// --hex-input) for signing or verifying; empty without it, as in CMS (RFC 10082)
        ctxfile: Option<String>,

        #[arg(long)]
        /// The private key file (raw bytes; hex with --hex-input) for signing, or for pk-from-sk
        /// in place of stdin
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input) for verifying
        pkfile: Option<String>,

        #[arg(long)]
        /// The signature value file (raw bytes; hex with --hex-input) for verifying
        sigfile: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// The SLH-DSA-SHA2-128s signature algorithm (FIPS 205). It reads the whole message before it
    /// signs or verifies.
    SLHDSA_SHA2_128s {
        action: SLHDSAAction,

        #[arg(long)]
        /// The file containing the context string (raw bytes; hex with --hex-input) for signing or
        /// verifying; at most 255 bytes, empty without it.
        ctxfile: Option<String>,

        #[arg(long)]
        /// The private key file (raw bytes; hex with --hex-input) for signing
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input) for verifying
        pkfile: Option<String>,

        #[arg(long)]
        /// The signature value file (raw bytes; hex with --hex-input) for verifying
        sigfile: Option<String>,

        #[arg(long)]
        /// Sign with the deterministic variant (FIPS 205 Algorithm 22 with lines 4-7 skipped, so
        /// that Algorithm 19, line 2 uses PK.seed in place of the random addrnd) rather than the
        /// hedged default.
        deterministic: bool,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// The SLH-DSA-SHA2-128f signature algorithm (FIPS 205). It reads the whole message before it
    /// signs or verifies.
    SLHDSA_SHA2_128f {
        action: SLHDSAAction,

        #[arg(long)]
        /// The file containing the context string (raw bytes; hex with --hex-input) for signing or
        /// verifying; at most 255 bytes, empty without it.
        ctxfile: Option<String>,

        #[arg(long)]
        /// The private key file (raw bytes; hex with --hex-input) for signing
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input) for verifying
        pkfile: Option<String>,

        #[arg(long)]
        /// The signature value file (raw bytes; hex with --hex-input) for verifying
        sigfile: Option<String>,

        #[arg(long)]
        /// Sign with the deterministic variant (FIPS 205 Algorithm 22 with lines 4-7 skipped, so
        /// that Algorithm 19, line 2 uses PK.seed in place of the random addrnd) rather than the
        /// hedged default.
        deterministic: bool,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// The SLH-DSA-SHA2-192s signature algorithm (FIPS 205). It reads the whole message before it
    /// signs or verifies.
    SLHDSA_SHA2_192s {
        action: SLHDSAAction,

        #[arg(long)]
        /// The file containing the context string (raw bytes; hex with --hex-input) for signing or
        /// verifying; at most 255 bytes, empty without it.
        ctxfile: Option<String>,

        #[arg(long)]
        /// The private key file (raw bytes; hex with --hex-input) for signing
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input) for verifying
        pkfile: Option<String>,

        #[arg(long)]
        /// The signature value file (raw bytes; hex with --hex-input) for verifying
        sigfile: Option<String>,

        #[arg(long)]
        /// Sign with the deterministic variant (FIPS 205 Algorithm 22 with lines 4-7 skipped, so
        /// that Algorithm 19, line 2 uses PK.seed in place of the random addrnd) rather than the
        /// hedged default.
        deterministic: bool,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// The SLH-DSA-SHA2-192f signature algorithm (FIPS 205). It reads the whole message before it
    /// signs or verifies.
    SLHDSA_SHA2_192f {
        action: SLHDSAAction,

        #[arg(long)]
        /// The file containing the context string (raw bytes; hex with --hex-input) for signing or
        /// verifying; at most 255 bytes, empty without it.
        ctxfile: Option<String>,

        #[arg(long)]
        /// The private key file (raw bytes; hex with --hex-input) for signing
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input) for verifying
        pkfile: Option<String>,

        #[arg(long)]
        /// The signature value file (raw bytes; hex with --hex-input) for verifying
        sigfile: Option<String>,

        #[arg(long)]
        /// Sign with the deterministic variant (FIPS 205 Algorithm 22 with lines 4-7 skipped, so
        /// that Algorithm 19, line 2 uses PK.seed in place of the random addrnd) rather than the
        /// hedged default.
        deterministic: bool,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// The SLH-DSA-SHA2-256s signature algorithm (FIPS 205). It reads the whole message before it
    /// signs or verifies.
    SLHDSA_SHA2_256s {
        action: SLHDSAAction,

        #[arg(long)]
        /// The file containing the context string (raw bytes; hex with --hex-input) for signing or
        /// verifying; at most 255 bytes, empty without it.
        ctxfile: Option<String>,

        #[arg(long)]
        /// The private key file (raw bytes; hex with --hex-input) for signing
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input) for verifying
        pkfile: Option<String>,

        #[arg(long)]
        /// The signature value file (raw bytes; hex with --hex-input) for verifying
        sigfile: Option<String>,

        #[arg(long)]
        /// Sign with the deterministic variant (FIPS 205 Algorithm 22 with lines 4-7 skipped, so
        /// that Algorithm 19, line 2 uses PK.seed in place of the random addrnd) rather than the
        /// hedged default.
        deterministic: bool,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// The SLH-DSA-SHA2-256f signature algorithm (FIPS 205). It reads the whole message before it
    /// signs or verifies.
    SLHDSA_SHA2_256f {
        action: SLHDSAAction,

        #[arg(long)]
        /// The file containing the context string (raw bytes; hex with --hex-input) for signing or
        /// verifying; at most 255 bytes, empty without it.
        ctxfile: Option<String>,

        #[arg(long)]
        /// The private key file (raw bytes; hex with --hex-input) for signing
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input) for verifying
        pkfile: Option<String>,

        #[arg(long)]
        /// The signature value file (raw bytes; hex with --hex-input) for verifying
        sigfile: Option<String>,

        #[arg(long)]
        /// Sign with the deterministic variant (FIPS 205 Algorithm 22 with lines 4-7 skipped, so
        /// that Algorithm 19, line 2 uses PK.seed in place of the random addrnd) rather than the
        /// hedged default.
        deterministic: bool,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// The SLH-DSA-SHAKE-128s signature algorithm (FIPS 205). It reads the whole message before it
    /// signs or verifies.
    SLHDSA_SHAKE_128s {
        action: SLHDSAAction,

        #[arg(long)]
        /// The file containing the context string (raw bytes; hex with --hex-input) for signing or
        /// verifying; at most 255 bytes, empty without it.
        ctxfile: Option<String>,

        #[arg(long)]
        /// The private key file (raw bytes; hex with --hex-input) for signing
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input) for verifying
        pkfile: Option<String>,

        #[arg(long)]
        /// The signature value file (raw bytes; hex with --hex-input) for verifying
        sigfile: Option<String>,

        #[arg(long)]
        /// Sign with the deterministic variant (FIPS 205 Algorithm 22 with lines 4-7 skipped, so
        /// that Algorithm 19, line 2 uses PK.seed in place of the random addrnd) rather than the
        /// hedged default.
        deterministic: bool,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// The SLH-DSA-SHAKE-128f signature algorithm (FIPS 205). It reads the whole message before it
    /// signs or verifies.
    SLHDSA_SHAKE_128f {
        action: SLHDSAAction,

        #[arg(long)]
        /// The file containing the context string (raw bytes; hex with --hex-input) for signing or
        /// verifying; at most 255 bytes, empty without it.
        ctxfile: Option<String>,

        #[arg(long)]
        /// The private key file (raw bytes; hex with --hex-input) for signing
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input) for verifying
        pkfile: Option<String>,

        #[arg(long)]
        /// The signature value file (raw bytes; hex with --hex-input) for verifying
        sigfile: Option<String>,

        #[arg(long)]
        /// Sign with the deterministic variant (FIPS 205 Algorithm 22 with lines 4-7 skipped, so
        /// that Algorithm 19, line 2 uses PK.seed in place of the random addrnd) rather than the
        /// hedged default.
        deterministic: bool,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// The SLH-DSA-SHAKE-192s signature algorithm (FIPS 205). It reads the whole message before it
    /// signs or verifies.
    SLHDSA_SHAKE_192s {
        action: SLHDSAAction,

        #[arg(long)]
        /// The file containing the context string (raw bytes; hex with --hex-input) for signing or
        /// verifying; at most 255 bytes, empty without it.
        ctxfile: Option<String>,

        #[arg(long)]
        /// The private key file (raw bytes; hex with --hex-input) for signing
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input) for verifying
        pkfile: Option<String>,

        #[arg(long)]
        /// The signature value file (raw bytes; hex with --hex-input) for verifying
        sigfile: Option<String>,

        #[arg(long)]
        /// Sign with the deterministic variant (FIPS 205 Algorithm 22 with lines 4-7 skipped, so
        /// that Algorithm 19, line 2 uses PK.seed in place of the random addrnd) rather than the
        /// hedged default.
        deterministic: bool,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// The SLH-DSA-SHAKE-192f signature algorithm (FIPS 205). It reads the whole message before it
    /// signs or verifies.
    SLHDSA_SHAKE_192f {
        action: SLHDSAAction,

        #[arg(long)]
        /// The file containing the context string (raw bytes; hex with --hex-input) for signing or
        /// verifying; at most 255 bytes, empty without it.
        ctxfile: Option<String>,

        #[arg(long)]
        /// The private key file (raw bytes; hex with --hex-input) for signing
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input) for verifying
        pkfile: Option<String>,

        #[arg(long)]
        /// The signature value file (raw bytes; hex with --hex-input) for verifying
        sigfile: Option<String>,

        #[arg(long)]
        /// Sign with the deterministic variant (FIPS 205 Algorithm 22 with lines 4-7 skipped, so
        /// that Algorithm 19, line 2 uses PK.seed in place of the random addrnd) rather than the
        /// hedged default.
        deterministic: bool,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// The SLH-DSA-SHAKE-256s signature algorithm (FIPS 205). It reads the whole message before it
    /// signs or verifies.
    SLHDSA_SHAKE_256s {
        action: SLHDSAAction,

        #[arg(long)]
        /// The file containing the context string (raw bytes; hex with --hex-input) for signing or
        /// verifying; at most 255 bytes, empty without it.
        ctxfile: Option<String>,

        #[arg(long)]
        /// The private key file (raw bytes; hex with --hex-input) for signing
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input) for verifying
        pkfile: Option<String>,

        #[arg(long)]
        /// The signature value file (raw bytes; hex with --hex-input) for verifying
        sigfile: Option<String>,

        #[arg(long)]
        /// Sign with the deterministic variant (FIPS 205 Algorithm 22 with lines 4-7 skipped, so
        /// that Algorithm 19, line 2 uses PK.seed in place of the random addrnd) rather than the
        /// hedged default.
        deterministic: bool,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// The SLH-DSA-SHAKE-256f signature algorithm (FIPS 205). It reads the whole message before it
    /// signs or verifies.
    SLHDSA_SHAKE_256f {
        action: SLHDSAAction,

        #[arg(long)]
        /// The file containing the context string (raw bytes; hex with --hex-input) for signing or
        /// verifying; at most 255 bytes, empty without it.
        ctxfile: Option<String>,

        #[arg(long)]
        /// The private key file (raw bytes; hex with --hex-input) for signing
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input) for verifying
        pkfile: Option<String>,

        #[arg(long)]
        /// The signature value file (raw bytes; hex with --hex-input) for verifying
        sigfile: Option<String>,

        #[arg(long)]
        /// Sign with the deterministic variant (FIPS 205 Algorithm 22 with lines 4-7 skipped, so
        /// that Algorithm 19, line 2 uses PK.seed in place of the random addrnd) rather than the
        /// hedged default.
        deterministic: bool,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// AES-128 Key Wrap (NIST SP 800-38F Sec 6.2, RFC 3394): `-d encrypt` wraps stdin to stdout,
    /// `-d decrypt` unwraps it.
    ///
    /// Wraps a key -- or any data that is a whole number of 8-byte blocks, at least 16 bytes --
    /// under the given key-encryption key (KEK). The output is 8 bytes longer than the input.
    /// There is NO IV: wrapping is deterministic, and nothing is prepended on `encrypt` or
    /// consumed on `decrypt`.
    ///
    /// Unwrapping is authenticated. A ciphertext that was tampered with, wrapped under a different
    /// KEK, or produced by aes*-kwp makes the command exit non-zero with nothing written. Input to
    /// `decrypt` must be a whole number of 8-byte blocks, at least 24 bytes.
    ///
    /// This command is not streaming: all of stdin is read before anything is written, because
    /// the algorithm makes six passes over the whole input. For data that is not a multiple of
    /// 8 bytes, use aes128-kwp.
    ///
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    AES128_KW {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 16-byte AES key-encryption key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 16-byte AES key-encryption key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// AES-192 Key Wrap (NIST SP 800-38F Sec 6.2, RFC 3394): `-d encrypt` wraps stdin to stdout,
    /// `-d decrypt` unwraps it.
    ///
    /// See `aes128-kw` for the input-length rules, the absence of an IV and the non-streaming
    /// note; only the key length differs.
    AES192_KW {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 24-byte AES key-encryption key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 24-byte AES key-encryption key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// AES-256 Key Wrap (NIST SP 800-38F Sec 6.2, RFC 3394): `-d encrypt` wraps stdin to stdout,
    /// `-d decrypt` unwraps it.
    ///
    /// See `aes128-kw` for the input-length rules, the absence of an IV and the non-streaming
    /// note; only the key length differs.
    AES256_KW {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 32-byte AES key-encryption key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 32-byte AES key-encryption key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// AES-128 Key Wrap with Padding (NIST SP 800-38F Sec 6.3, RFC 5649): `-d encrypt` wraps
    /// stdin to stdout, `-d decrypt` unwraps it.
    ///
    /// As aes128-kw, but for data of any length from 1 byte up: the input is padded to a whole
    /// number of 8-byte blocks and the output is that length plus 8. Its ciphertexts are not
    /// interchangeable with aes128-kw's. Input to `decrypt` must be a whole number of 8-byte
    /// blocks, at least 16 bytes.
    ///
    /// See `aes128-kw` for the absence of an IV, the authenticated `decrypt` and the non-streaming
    /// note.
    AES128_KWP {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 16-byte AES key-encryption key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 16-byte AES key-encryption key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// AES-192 Key Wrap with Padding (NIST SP 800-38F Sec 6.3, RFC 5649): `-d encrypt` wraps
    /// stdin to stdout, `-d decrypt` unwraps it.
    ///
    /// See `aes128-kwp`; only the key length differs.
    AES192_KWP {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 24-byte AES key-encryption key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 24-byte AES key-encryption key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// AES-256 Key Wrap with Padding (NIST SP 800-38F Sec 6.3, RFC 5649): `-d encrypt` wraps
    /// stdin to stdout, `-d decrypt` unwraps it.
    ///
    /// See `aes128-kwp`; only the key length differs.
    AES256_KWP {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 32-byte AES key-encryption key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 32-byte AES key-encryption key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// XTS-AES-128 (NIST SP 800-38E; IEEE Std 1619-2007), for storage: streams stdin to stdout one
    /// data unit at a time.
    ///
    /// The input is a sequence of data units of `--data-unit-len` bytes -- any length from 16 (one
    /// block) to 16777216 (2^20 blocks), such as a 512- or 4096-byte sector -- and must be a whole
    /// number of them; the output is exactly as long as the input, with nothing prepended. The
    /// first data unit is processed under `--tweak` and each one after it under the tweak before
    /// it plus one, read as a 128-bit little-endian integer. For sectors numbered from n, `--tweak`
    /// is n in 16 little-endian bytes: sector 1 is 01000000000000000000000000000000. `decrypt`
    /// needs the same `--tweak` and `--data-unit-len`.
    ///
    /// The key is 32 bytes, Key_1 | Key_2: two AES-128 keys, the first for the data and the second
    /// for the tweak, which must differ (FIPS 140-3 IG C.I) and should be generated independently.
    ///
    /// WARNING: XTS provides confidentiality only, and is for data at rest, not in transit. Nothing
    /// detects a modified ciphertext, which decrypts to unpredictable data rather than to an error,
    /// or an old one, which decrypts to the old data, and the same data under the same key and
    /// tweak always encrypts the same way. Give every data unit under a key its own tweak, and the
    /// same length.
    ///
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    AES128_XTS {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 32-byte XTS key, Key_1 | Key_2, in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 32-byte XTS key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 16-byte tweak of the first data unit, in hex. See above.
        #[arg(long)]
        tweak: String,

        /// The length of a data unit in bytes, from 16 to 16777216 (2^20 blocks).
        #[arg(long)]
        data_unit_len: usize,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// XTS-AES-256 (NIST SP 800-38E; IEEE Std 1619-2007), for storage: streams stdin to stdout one
    /// data unit at a time.
    ///
    /// See `aes128-xts` for the data units, the tweak and the warnings; only the key differs: 64
    /// bytes, Key_1 | Key_2, two AES-256 keys.
    AES256_XTS {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 64-byte XTS key, Key_1 | Key_2, in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 64-byte XTS key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 16-byte tweak of the first data unit, in hex. See `aes128-xts`.
        #[arg(long)]
        tweak: String,

        /// The length of a data unit in bytes, from 16 to 16777216 (2^20 blocks).
        #[arg(long)]
        data_unit_len: usize,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// Camellia-128 Key Wrap (RFC 3657 `id-camellia128-wrap`; NIST SP 800-38F Sec 6.2 over the
    /// Camellia permutation): `-d encrypt` wraps stdin to stdout, `-d decrypt` unwraps it.
    ///
    /// The same command as `aes128-kw` over Camellia: see it for the input-length rules, the
    /// absence of an IV, the authenticated `decrypt` and the non-streaming note. RFC 3657 defines
    /// no padded form, so there is no `camellia*-kwp`.
    CAMELLIA128_KW {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 16-byte Camellia key-encryption key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 16-byte Camellia key-encryption key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// Camellia-192 Key Wrap (RFC 3657 `id-camellia192-wrap`). See `camellia128-kw`; only the key
    /// length differs.
    CAMELLIA192_KW {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 24-byte Camellia key-encryption key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 24-byte Camellia key-encryption key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// Camellia-256 Key Wrap (RFC 3657 `id-camellia256-wrap`). See `camellia128-kw`; only the key
    /// length differs.
    CAMELLIA256_KW {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 32-byte Camellia key-encryption key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 32-byte Camellia key-encryption key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// ARIA-128 Key Wrap (RFC 5794 Appendix B `id-aria128-kw`; NIST SP 800-38F
    /// Sec 6.2 over the ARIA permutation): `-d encrypt` wraps stdin to stdout, `-d decrypt`
    /// unwraps it.
    ///
    /// The same command as `aes128-kw` over ARIA: see it for the input-length rules, the
    /// absence of an IV, the authenticated `decrypt` and the non-streaming note.
    ARIA128_KW {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 16-byte ARIA key-encryption key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 16-byte ARIA key-encryption key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// ARIA-192 Key Wrap (RFC 5794 Appendix B `id-aria192-kw`). See `aria128-kw`;
    /// only the key length differs.
    ARIA192_KW {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 24-byte ARIA key-encryption key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 24-byte ARIA key-encryption key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// ARIA-256 Key Wrap (RFC 5794 Appendix B `id-aria256-kw`). See `aria128-kw`;
    /// only the key length differs.
    ARIA256_KW {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 32-byte ARIA key-encryption key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 32-byte ARIA key-encryption key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// ARIA-128 Key Wrap with Padding (RFC 5794 Appendix B `id-aria128-kwp`; NIST SP 800-38F
    /// Sec 6.3 over the ARIA permutation): `-d encrypt` wraps stdin to stdout, `-d decrypt`
    /// unwraps it.
    ///
    /// The same command as `aes128-kwp` over ARIA: see it for the input-length rules, the
    /// absence of an IV, the authenticated `decrypt` and the non-streaming note.
    ARIA128_KWP {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 16-byte ARIA key-encryption key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 16-byte ARIA key-encryption key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// ARIA-192 Key Wrap with Padding (RFC 5794 Appendix B `id-aria192-kwp`). See `aria128-kwp`;
    /// only the key length differs.
    ARIA192_KWP {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 24-byte ARIA key-encryption key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 24-byte ARIA key-encryption key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// ARIA-256 Key Wrap with Padding (RFC 5794 Appendix B `id-aria256-kwp`). See `aria128-kwp`;
    /// only the key length differs.
    ARIA256_KWP {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 32-byte ARIA key-encryption key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 32-byte ARIA key-encryption key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// SM4 Key Wrap (GM/T 0006 `sms4_wrap`; NIST SP 800-38F Sec 6.2 over the SM4 permutation):
    /// `-d encrypt` wraps stdin to stdout, `-d decrypt` unwraps it.
    ///
    /// The same command as `aes128-kw` over SM4: see it for the input-length rules, the absence
    /// of an IV, the authenticated `decrypt` and the non-streaming note.
    SM4_KW {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 16-byte SM4 key-encryption key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 16-byte SM4 key-encryption key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// SM4 Key Wrap with Padding (GM/T 0006 `sms4_wrap_pad`; NIST SP 800-38F Sec 6.3 over the SM4
    /// permutation): `-d encrypt` wraps stdin to stdout, `-d decrypt` unwraps it.
    ///
    /// The same command as `aes128-kwp` over SM4: see it and `sm4-kw`.
    SM4_KWP {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 16-byte SM4 key-encryption key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 16-byte SM4 key-encryption key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// Triple DES Key Wrap, TKW (NIST SP 800-38F Sec 7): `-d encrypt` wraps stdin to stdout,
    /// `-d decrypt` unwraps it. LEGACY ONLY: SP 800-38F approves TKW to support legacy systems
    /// and says it should not be used for new applications.
    ///
    /// The same command as `aes128-kw` over TDEA at half the width: input to `encrypt` is a whole
    /// number of 4-byte blocks, at least 8 bytes, and the output is 4 bytes longer; input to
    /// `decrypt` is a whole number of 4-byte blocks, at least 12 bytes. There is NO IV, and the
    /// whole input is read before anything is written. See `aes128-kw` for the rest.
    ///
    /// `encrypt` refuses input past the SP 800-67 Rev 2 Sec 3.4 bound, counted as the blocks
    /// TDEA processes: TKW makes six calls per 4-byte block of input, so at most 699,048 bytes.
    ///
    /// The key is 24 bytes, KEY1 || KEY2 || KEY3, with three distinct component keys none of which
    /// is a weak DES key (SP 800-67 Rev 2 Sec 3.1 and 3.3.2). Two-key TDEA unwraps through
    /// `tdes2-tkw`.
    ///
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    TDES_TKW {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 24-byte TDES key-encryption key bundle in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 24-byte TDES key-encryption key bundle (raw bytes; hex with
        /// --hex-input). If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// Two-key Triple DES Key Wrap (2TDEA TKW), UNWRAPPING ONLY. See `tdes2-cbc` for why there is
    /// no `encrypt`, and `tdes-tkw` for the input rules.
    TDES2_TKW {
        #[arg(short = 'd', long = "direction")]
        action: DecryptOnlyAction,

        /// The 16-byte two-key TDES bundle in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 16-byte two-key TDES bundle (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// The ML-KEM-512 key encapsulation algorithm.
    MLKEM512 {
        action: mlkem_cmd::MLKEMAction,

        #[arg(long)]
        /// The private key file (raw bytes; hex with --hex-input) for decaps
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input) for encaps
        pkfile: Option<String>,

        #[arg(long)]
        /// The ciphertext value file (raw bytes; hex with --hex-input) either for encaps to output to, or for decaps to read from.
        ctfile: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// The ML-KEM-768 key encapsulation algorithm.
    MLKEM768 {
        action: mlkem_cmd::MLKEMAction,

        #[arg(long)]
        /// The private key file (raw bytes; hex with --hex-input) for decaps
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input) for encaps
        pkfile: Option<String>,

        #[arg(long)]
        /// The ciphertext value file (raw bytes; hex with --hex-input) either for encaps to output to, or for decaps to read from.
        ctfile: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// The ML-KEM-1024 key encapsulation algorithm.
    MLKEM1024 {
        action: mlkem_cmd::MLKEMAction,

        #[arg(long)]
        /// The private key file (raw bytes; hex with --hex-input) for decaps
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input) for encaps
        pkfile: Option<String>,

        #[arg(long)]
        /// The ciphertext value file (raw bytes; hex with --hex-input) either for encaps to output to, or for decaps to read from.
        ctfile: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// ML-KEM-512 with the shared secret derived through HKDF-SHA256 (MLKEM512-HKDF-SHA256):
    /// encaps and decaps with mlkem512 keys, the output being
    /// HKDF-SHA256(salt, K, info) over the ML-KEM secret K, one hash output long. Keys are made
    /// with the mlkem512 subcommand.
    MLKEM512_HKDF_SHA256 {
        action: mlkem_cmd::MLKEMHkdfAction,

        #[arg(long)]
        /// The private key file (raw bytes; hex with --hex-input) for decaps
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input) for encaps
        pkfile: Option<String>,

        #[arg(long)]
        /// The ciphertext value file (raw bytes; hex with --hex-input) either for encaps to output to, or for decaps to read from.
        ctfile: Option<String>,

        /// The HKDF salt (RFC 5869 Section 2.2, a non-secret random value) in hex. Optional:
        /// absent, HKDF uses a string of HashLen zeros.
        #[arg(long)]
        salt: Option<String>,

        /// A file containing the HKDF salt in binary.
        /// If both salt and salt_file options are provided, the file will be used.
        #[arg(short, long)]
        salt_file: Option<String>,

        /// The HKDF `info` input (RFC 5869 Section 2.3) in hex. Optional; defaults to empty.
        #[arg(long)]
        additional_input: Option<String>,

        /// A file containing the HKDF `info` input in binary. Optional; defaults to empty.
        /// If both additional_input and additional_input_file options are provided, the file will be used.
        #[arg(short, long)]
        additional_input_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// ML-KEM-768 with the shared secret derived through HKDF-SHA512 (MLKEM768-HKDF-SHA512):
    /// encaps and decaps with mlkem768 keys, the output being
    /// HKDF-SHA512(salt, K, info) over the ML-KEM secret K, one hash output long. Keys are made
    /// with the mlkem768 subcommand.
    MLKEM768_HKDF_SHA512 {
        action: mlkem_cmd::MLKEMHkdfAction,

        #[arg(long)]
        /// The private key file (raw bytes; hex with --hex-input) for decaps
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input) for encaps
        pkfile: Option<String>,

        #[arg(long)]
        /// The ciphertext value file (raw bytes; hex with --hex-input) either for encaps to output to, or for decaps to read from.
        ctfile: Option<String>,

        /// The HKDF salt (RFC 5869 Section 2.2, a non-secret random value) in hex. Optional:
        /// absent, HKDF uses a string of HashLen zeros.
        #[arg(long)]
        salt: Option<String>,

        /// A file containing the HKDF salt in binary.
        /// If both salt and salt_file options are provided, the file will be used.
        #[arg(short, long)]
        salt_file: Option<String>,

        /// The HKDF `info` input (RFC 5869 Section 2.3) in hex. Optional; defaults to empty.
        #[arg(long)]
        additional_input: Option<String>,

        /// A file containing the HKDF `info` input in binary. Optional; defaults to empty.
        /// If both additional_input and additional_input_file options are provided, the file will be used.
        #[arg(short, long)]
        additional_input_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// ML-KEM-1024 with the shared secret derived through HKDF-SHA512 (MLKEM1024-HKDF-SHA512):
    /// encaps and decaps with mlkem1024 keys, the output being
    /// HKDF-SHA512(salt, K, info) over the ML-KEM secret K, one hash output long. Keys are made
    /// with the mlkem1024 subcommand.
    MLKEM1024_HKDF_SHA512 {
        action: mlkem_cmd::MLKEMHkdfAction,

        #[arg(long)]
        /// The private key file (raw bytes; hex with --hex-input) for decaps
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input) for encaps
        pkfile: Option<String>,

        #[arg(long)]
        /// The ciphertext value file (raw bytes; hex with --hex-input) either for encaps to output to, or for decaps to read from.
        ctfile: Option<String>,

        /// The HKDF salt (RFC 5869 Section 2.2, a non-secret random value) in hex. Optional:
        /// absent, HKDF uses a string of HashLen zeros.
        #[arg(long)]
        salt: Option<String>,

        /// A file containing the HKDF salt in binary.
        /// If both salt and salt_file options are provided, the file will be used.
        #[arg(short, long)]
        salt_file: Option<String>,

        /// The HKDF `info` input (RFC 5869 Section 2.3) in hex. Optional; defaults to empty.
        #[arg(long)]
        additional_input: Option<String>,

        /// A file containing the HKDF `info` input in binary. Optional; defaults to empty.
        /// If both additional_input and additional_input_file options are provided, the file will be used.
        #[arg(short, long)]
        additional_input_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// The FrodoKEM-976-SHAKE key encapsulation algorithm.
    #[command(name = "frodokem976-shake")]
    FrodoKEM976_SHAKE {
        action: frodokem_cmd::FrodoKEMAction,

        #[arg(long)]
        /// The private key file (raw bytes; hex with --hex-input) for decaps
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input) for encaps
        pkfile: Option<String>,

        #[arg(long)]
        /// The ciphertext value file (raw bytes; hex with --hex-input) either for encaps to output to, or for decaps to read from.
        ctfile: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// The FrodoKEM-976-AES key encapsulation algorithm.
    #[command(name = "frodokem976-aes")]
    FrodoKEM976_AES {
        action: frodokem_cmd::FrodoKEMAction,

        #[arg(long)]
        /// The private key file (raw bytes; hex with --hex-input) for decaps
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input) for encaps
        pkfile: Option<String>,

        #[arg(long)]
        /// The ciphertext value file (raw bytes; hex with --hex-input) either for encaps to output to, or for decaps to read from.
        ctfile: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// The FrodoKEM-1344-SHAKE key encapsulation algorithm.
    #[command(name = "frodokem1344-shake")]
    FrodoKEM1344_SHAKE {
        action: frodokem_cmd::FrodoKEMAction,

        #[arg(long)]
        /// The private key file (raw bytes; hex with --hex-input) for decaps
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input) for encaps
        pkfile: Option<String>,

        #[arg(long)]
        /// The ciphertext value file (raw bytes; hex with --hex-input) either for encaps to output to, or for decaps to read from.
        ctfile: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// The FrodoKEM-1344-AES key encapsulation algorithm.
    #[command(name = "frodokem1344-aes")]
    FrodoKEM1344_AES {
        action: frodokem_cmd::FrodoKEMAction,

        #[arg(long)]
        /// The private key file (raw bytes; hex with --hex-input) for decaps
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input) for encaps
        pkfile: Option<String>,

        #[arg(long)]
        /// The ciphertext value file (raw bytes; hex with --hex-input) either for encaps to output to, or for decaps to read from.
        ctfile: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// The eFrodoKEM-976-SHAKE key encapsulation algorithm. For applications that produce only a small number of ciphertexts per public key
    /// (FrodoKEM Section 9.6); use the salted frodokem sets otherwise.
    #[command(name = "efrodokem976-shake")]
    eFrodoKEM976_SHAKE {
        action: frodokem_cmd::FrodoKEMAction,

        #[arg(long)]
        /// The private key file (raw bytes; hex with --hex-input) for decaps
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input) for encaps
        pkfile: Option<String>,

        #[arg(long)]
        /// The ciphertext value file (raw bytes; hex with --hex-input) either for encaps to output to, or for decaps to read from.
        ctfile: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// The eFrodoKEM-976-AES key encapsulation algorithm. For applications that produce only a small number of ciphertexts per public key
    /// (FrodoKEM Section 9.6); use the salted frodokem sets otherwise.
    #[command(name = "efrodokem976-aes")]
    eFrodoKEM976_AES {
        action: frodokem_cmd::FrodoKEMAction,

        #[arg(long)]
        /// The private key file (raw bytes; hex with --hex-input) for decaps
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input) for encaps
        pkfile: Option<String>,

        #[arg(long)]
        /// The ciphertext value file (raw bytes; hex with --hex-input) either for encaps to output to, or for decaps to read from.
        ctfile: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// The eFrodoKEM-1344-SHAKE key encapsulation algorithm. For applications that produce only a small number of ciphertexts per public key
    /// (FrodoKEM Section 9.6); use the salted frodokem sets otherwise.
    #[command(name = "efrodokem1344-shake")]
    eFrodoKEM1344_SHAKE {
        action: frodokem_cmd::FrodoKEMAction,

        #[arg(long)]
        /// The private key file (raw bytes; hex with --hex-input) for decaps
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input) for encaps
        pkfile: Option<String>,

        #[arg(long)]
        /// The ciphertext value file (raw bytes; hex with --hex-input) either for encaps to output to, or for decaps to read from.
        ctfile: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// The eFrodoKEM-1344-AES key encapsulation algorithm. For applications that produce only a small number of ciphertexts per public key
    /// (FrodoKEM Section 9.6); use the salted frodokem sets otherwise.
    #[command(name = "efrodokem1344-aes")]
    eFrodoKEM1344_AES {
        action: frodokem_cmd::FrodoKEMAction,

        #[arg(long)]
        /// The private key file (raw bytes; hex with --hex-input) for decaps
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input) for encaps
        pkfile: Option<String>,

        #[arg(long)]
        /// The ciphertext value file (raw bytes; hex with --hex-input) either for encaps to output to, or for decaps to read from.
        ctfile: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// Perform ParallelHash128 (NIST SP 800-185 Sec 6) of the content provided on stdin.
    /// The block size is part of the function: the same input under a different block size gives
    /// an unrelated hash, so both sides must use the same value.
    /// Supports streaming update for low memory footprint.
    PARALLELHASH128 {
        /// Length of the output in bytes.
        length: usize,

        #[arg(short = 'b', long)]
        /// Block size B in bytes, for the parallel split.
        block_size: usize,

        #[arg(short = 's', long)]
        /// Customization string S, as the characters given.
        customization: Option<String>,

        #[arg(long)]
        /// Customization string S in hex, for bytes that are not text.
        customization_hex: Option<String>,

        #[arg(short)]
        /// Output the hashes in hex format.
        x: bool,
    },

    /// Perform ParallelHash256 (NIST SP 800-185 Sec 6). See parallelhash128.
    PARALLELHASH256 {
        /// Length of the output in bytes.
        length: usize,

        #[arg(short = 'b', long)]
        /// Block size B in bytes, for the parallel split.
        block_size: usize,

        #[arg(short = 's', long)]
        /// Customization string S, as the characters given.
        customization: Option<String>,

        #[arg(long)]
        /// Customization string S in hex, for bytes that are not text.
        customization_hex: Option<String>,

        #[arg(short)]
        /// Output the hashes in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// Compute or verify a Poly1305 tag (RFC 8439 Sec 2.5) over the content provided on stdin.
    ///
    /// WARNING: the key is ONE-TIME. MACing two messages under the same 32-byte key lets an
    /// attacker forge tags. For general-purpose authentication use an HMAC or KMAC command, or
    /// `chacha20-poly1305`, which derives a fresh Poly1305 key for every message.
    POLY1305 {
        /// The 32-byte one-time key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 32-byte one-time key (raw bytes; hex with --hex-input).
        #[arg(short, long)]
        key_file: Option<String>,

        /// A 16-byte tag to be verified.
        /// The command will output either 0 for success or -1 for verification failure.
        #[arg(short, long)]
        verify: Option<String>,

        #[arg(short)]
        /// Output the tag in hex format.
        x: bool,
    },

    /// Perform ParallelHashXOF128 (NIST SP 800-185 Sec 6.3.1): ParallelHash as a XOF, with
    /// the output length not bound in. See parallelhash128 for the block size.
    PARALLELHASHXOF128 {
        /// Length of the output in bytes.
        length: usize,

        #[arg(short = 'b', long)]
        /// Block size B in bytes, for the parallel split.
        block_size: usize,

        #[arg(short = 's', long)]
        /// Customization string S, as the characters given.
        customization: Option<String>,

        #[arg(long)]
        /// Customization string S in hex, for bytes that are not text.
        customization_hex: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// Perform ParallelHashXOF256 (NIST SP 800-185 Sec 6.3.1): ParallelHash as a XOF, with
    /// the output length not bound in. See parallelhash128 for the block size.
    PARALLELHASHXOF256 {
        /// Length of the output in bytes.
        length: usize,

        #[arg(short = 'b', long)]
        /// Block size B in bytes, for the parallel split.
        block_size: usize,

        #[arg(short = 's', long)]
        /// Customization string S, as the characters given.
        customization: Option<String>,

        #[arg(long)]
        /// Customization string S in hex, for bytes that are not text.
        customization_hex: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// Generate cryptographically-secure random bytes from a Hash_DRBG, an HMAC_DRBG or a CTR_DRBG
    /// (SP 800-90A Rev. 1), seeded from the operating system's entropy source (/dev/random or
    /// equivalent) unless --seed-file.
    #[cfg_attr(bc_approved_only, command(about = "Generate cryptographically-secure random bytes from a Hash_DRBG, an HMAC_DRBG or a CTR_DRBG (SP 800-90A Rev. 1), seeded from the operating system's entropy source (/dev/random or equivalent).", long_about = None))]
    RNG {
        /// Number of bytes to generate. If omitted, it will stream continuously until the process is terminated.
        #[arg(short, long)]
        len: Option<u32>,

        /// The DRBG mechanism: hash is Hash_DRBG (SP 800-90A Rev. 1 Section 10.1.1), hmac is
        /// HMAC_DRBG (Section 10.1.2), ctr is CTR_DRBG with its derivation function (Section
        /// 10.2.1).
        #[arg(long, value_enum, default_value_t = DrbgMechanism::Hash)]
        mechanism: DrbgMechanism,

        /// The hash under a Hash_DRBG or an HMAC_DRBG: sha512, the default, is a 256-bit
        /// instance, sha256 a 128-bit one.
        #[arg(long, value_enum)]
        hash: Option<DrbgHash>,

        /// The block cipher under a CTR_DRBG, whose key length is the instance's strength:
        /// aes256 is the default.
        #[arg(long, value_enum)]
        cipher: Option<DrbgCipher>,

        /// HAZARDOUS: instantiate the DRBG from this file's bytes (raw; hex with --hex-input)
        /// as its entropy input instead of the operating system, so the same file gives the
        /// same stream. There is no nonce, so the file must hold 3/2 of the strength: 48 bytes
        /// for sha512 or aes256, 36 for aes192, 24 for sha256 or aes128. For reproducible test
        /// data only; the output is as secret as the file.
        // A DRBG seeded from the caller's file is not an approved RNG service.
        #[cfg(not(bc_approved_only))]
        #[arg(long)]
        seed_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// Perform SHA3-224 of the content provided on stdin.
    /// Supports streaming update for low memory footprint.
    SHA3_224 {
        #[arg(short)]
        /// Output the hashes in hex format.
        x: bool,
    },

    /// Perform SHA3-256 of the content provided on stdin.
    /// Supports streaming update for low memory footprint.
    SHA3_256 {
        #[arg(short)]
        /// Output the hashes in hex format.
        x: bool,
    },

    /// Perform SHA3-384 of the content provided on stdin.
    /// Supports streaming update for low memory footprint.
    SHA3_384 {
        #[arg(short)]
        /// Output the hashes in hex format.
        x: bool,
    },

    /// Perform SHA3-512 of the content provided on stdin.
    /// Supports streaming update for low memory footprint.
    SHA3_512 {
        #[arg(short)]
        /// Output the hashes in hex format.
        x: bool,
    },

    /// Perform SHA224 of the content provided on stdin.
    /// Supports streaming update for low memory footprint.
    SHA224 {
        #[arg(short)]
        /// Output the hashes in hex format.
        x: bool,
    },

    /// Perform SHA256 of the content provided on stdin.
    /// Supports streaming update for low memory footprint.
    SHA256 {
        #[arg(short)]
        /// Output the hashes in hex format.
        x: bool,
    },

    /// Perform SHA384 of the content provided on stdin.
    /// Supports streaming update for low memory footprint.
    SHA384 {
        #[arg(short)]
        /// Output the hashes in hex format.
        x: bool,
    },

    /// Perform SHA512 of the content provided on stdin.
    /// Supports streaming update for low memory footprint.
    SHA512 {
        #[arg(short)]
        /// Output the hashes in hex format.
        x: bool,
    },

    /// Perform SHA512/224 of the content provided on stdin.
    /// Supports streaming update for low memory footprint.
    SHA512_224 {
        #[arg(short)]
        /// Output the hashes in hex format.
        x: bool,
    },

    /// Perform SHA512/256 of the content provided on stdin.
    /// Supports streaming update for low memory footprint.
    SHA512_256 {
        #[arg(short)]
        /// Output the hashes in hex format.
        x: bool,
    },

    /// Perform SHAKE128 of the content provided on stdin. Requires the output length in bytes.
    /// Supports streaming update for low memory footprint.
    SHAKE128 {
        /// Length of the output in bytes.
        length: usize,

        #[arg(short)]
        /// Output the hashes in hex format.
        x: bool,
    },

    /// Perform SHAKE256 of the content provided on stdin. Requires the output length in bytes.
    /// Supports streaming update for low memory footprint.
    SHAKE256 {
        /// Length of the output in bytes.
        length: usize,

        #[arg(short)]
        /// Output the hashes in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// RSASVE over RSA-2048: the RSA KEM of SP 800-56B Rev. 2 Section 7.2.1 (BC FIPS Java's KTS_SVE /
    /// RSA-KAS-KEM, OpenSSL's "RSASVE" kem op). `keygen` (FIPS 186-5 A.1.3, e = 65537) writes the
    /// private key to stdout and the public key to `--pkfile`; key files use the same raw encoding
    /// as rsa-2048's. `encaps` validates the public key first (SP 800-56B Rev. 2 Section 6.4.2.2)
    /// and refuses one that fails. The shared secret is the raw 256-byte secret value Z, to be
    /// passed through a KDF before use.
    RSASVE_2048 {
        action: RSASVEAction,

        #[arg(long)]
        /// The private key file (in hex or binary) for decaps
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (in hex or binary) for encaps, or to write the generated public
        /// key to for keygen
        pkfile: Option<String>,

        #[arg(long)]
        /// The ciphertext value file (in hex or binary) either for encaps to output to, or for
        /// decaps to read from.
        ctfile: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// RSASVE over RSA-3072. See rsasve-2048.
    RSASVE_3072 {
        action: RSASVEAction,

        #[arg(long)]
        /// The private key file (in hex or binary) for decaps
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (in hex or binary) for encaps, or to write the generated public
        /// key to for keygen
        pkfile: Option<String>,

        #[arg(long)]
        /// The ciphertext value file (in hex or binary) either for encaps to output to, or for
        /// decaps to read from.
        ctfile: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// RSASVE over RSA-4096. See rsasve-2048.
    RSASVE_4096 {
        action: RSASVEAction,

        #[arg(long)]
        /// The private key file (in hex or binary) for decaps
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (in hex or binary) for encaps, or to write the generated public
        /// key to for keygen
        pkfile: Option<String>,

        #[arg(long)]
        /// The ciphertext value file (in hex or binary) either for encaps to output to, or for
        /// decaps to read from.
        ctfile: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// RSASVE over RSA-8192. See rsasve-2048.
    RSASVE_8192 {
        action: RSASVEAction,

        #[arg(long)]
        /// The private key file (in hex or binary) for decaps
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (in hex or binary) for encaps, or to write the generated public
        /// key to for keygen
        pkfile: Option<String>,

        #[arg(long)]
        /// The ciphertext value file (in hex or binary) either for encaps to output to, or for
        /// decaps to read from.
        ctfile: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// RSAES-OAEP key transport over RSA-2048 (RFC 8017 Section 7.1, SP 800-56B Rev. 2 Section 7.2.2), on
    /// rsasve-2048's keys and key files. `encaps` / `decaps` draw and recover a 32-byte key
    /// (KTS-OAEP-basic); `transport` / `recover` carry a key supplied on stdin. `encaps` and
    /// `transport` validate the public key first (SP 800-56B Rev. 2 Section 6.4.2.2) and refuse one
    /// that fails. The label hash is `--hash`, MGF1's is `--mgf-hash` (the same unless given), and
    /// both sides give the same `--label`.
    RSA_OAEP_2048 {
        action: RSAOAEPAction,

        #[arg(long, value_enum, default_value = "sha256")]
        /// The hash of the label.
        hash: RSAOAEPHash,

        #[arg(long, value_enum)]
        /// The hash under MGF1; the label's hash if not given.
        mgf_hash: Option<RSAOAEPHash>,

        #[arg(long)]
        /// The label, in hex; empty if not given.
        label: Option<String>,

        #[arg(long)]
        /// The private key file (in hex or binary) for decaps and recover
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (in hex or binary) for encaps and transport, or to write the
        /// generated public key to for keygen
        pkfile: Option<String>,

        #[arg(long)]
        /// The ciphertext file (in hex or binary), for encaps and transport to write and for
        /// decaps and recover to read.
        ctfile: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// RSAES-OAEP key transport over RSA-3072. See rsa-oaep-2048.
    RSA_OAEP_3072 {
        action: RSAOAEPAction,

        #[arg(long, value_enum, default_value = "sha256")]
        /// The hash of the label.
        hash: RSAOAEPHash,

        #[arg(long, value_enum)]
        /// The hash under MGF1; the label's hash if not given.
        mgf_hash: Option<RSAOAEPHash>,

        #[arg(long)]
        /// The label, in hex; empty if not given.
        label: Option<String>,

        #[arg(long)]
        /// The private key file (in hex or binary) for decaps and recover
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (in hex or binary) for encaps and transport, or to write the
        /// generated public key to for keygen
        pkfile: Option<String>,

        #[arg(long)]
        /// The ciphertext file (in hex or binary), for encaps and transport to write and for
        /// decaps and recover to read.
        ctfile: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// RSAES-OAEP key transport over RSA-4096. See rsa-oaep-2048.
    RSA_OAEP_4096 {
        action: RSAOAEPAction,

        #[arg(long, value_enum, default_value = "sha256")]
        /// The hash of the label.
        hash: RSAOAEPHash,

        #[arg(long, value_enum)]
        /// The hash under MGF1; the label's hash if not given.
        mgf_hash: Option<RSAOAEPHash>,

        #[arg(long)]
        /// The label, in hex; empty if not given.
        label: Option<String>,

        #[arg(long)]
        /// The private key file (in hex or binary) for decaps and recover
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (in hex or binary) for encaps and transport, or to write the
        /// generated public key to for keygen
        pkfile: Option<String>,

        #[arg(long)]
        /// The ciphertext file (in hex or binary), for encaps and transport to write and for
        /// decaps and recover to read.
        ctfile: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// RSAES-OAEP key transport over RSA-8192. See rsa-oaep-2048.
    RSA_OAEP_8192 {
        action: RSAOAEPAction,

        #[arg(long, value_enum, default_value = "sha256")]
        /// The hash of the label.
        hash: RSAOAEPHash,

        #[arg(long, value_enum)]
        /// The hash under MGF1; the label's hash if not given.
        mgf_hash: Option<RSAOAEPHash>,

        #[arg(long)]
        /// The label, in hex; empty if not given.
        label: Option<String>,

        #[arg(long)]
        /// The private key file (in hex or binary) for decaps and recover
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (in hex or binary) for encaps and transport, or to write the
        /// generated public key to for keygen
        pkfile: Option<String>,

        #[arg(long)]
        /// The ciphertext file (in hex or binary), for encaps and transport to write and for
        /// decaps and recover to read.
        ctfile: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// RSA-1024 signature verification (RFC 8017 Section 8.2), PKCS#1 v1.5 only. Verification-only: the
    /// library has no RSA-1024 private key type at all. See rsa-2048 for --scheme/--hash.
    RSA_1024 {
        #[arg(long, value_enum)]
        /// The signature scheme: only `pkcs1v15` is available at this modulus size.
        scheme: RSAScheme,

        #[arg(long, value_enum)]
        /// The message digest: `sha256` or `sha384` only at this modulus size.
        hash: RSAHash,

        #[arg(long)]
        /// The public key file (in hex or binary) for verifying
        pkfile: Option<String>,

        #[arg(long)]
        /// The signature value file (in hex or binary) for verifying
        sigfile: Option<String>,
    },

    #[cfg(not(bc_approved_only))]
    /// RSA-1536 signature verification (RFC 8017 Section 8.2), PKCS#1 v1.5 only. Verification-only: the
    /// library has no RSA-1536 private key type at all. See rsa-2048 for --scheme/--hash.
    RSA_1536 {
        #[arg(long, value_enum)]
        /// The signature scheme: only `pkcs1v15` is available at this modulus size.
        scheme: RSAScheme,

        #[arg(long, value_enum)]
        /// The message digest: `sha256`, `sha384`, or `sha512` at this modulus size.
        hash: RSAHash,

        #[arg(long)]
        /// The public key file (in hex or binary) for verifying
        pkfile: Option<String>,

        #[arg(long)]
        /// The signature value file (in hex or binary) for verifying
        sigfile: Option<String>,
    },

    #[cfg(not(bc_approved_only))]
    /// RSA-2048 key generation, signing and verification: RSASSA-PKCS1-v1_5 (RFC 8017 Section 8.2) or
    /// RSASSA-PSS (RFC 8017 Section 8.1, or RFC 8702 Section 3.2.1 with `--hash shake128`), selected by
    /// `--scheme`/`--hash`. PSS draws a fresh salt from the OS RNG each time it signs. `keygen`
    /// (FIPS 186-5 A.1.3, e = 65537) writes the private key to stdout and the public key to
    /// `--pkfile`. Private/public key files use the library's own raw fixed-width encoding (see
    /// `RSAPrivateComponents`/`RSAPublicComponents`'s `# Encoding` docs), not PEM or ASN.1 DER.
    RSA_2048 {
        action: RSAAction,

        #[arg(long, value_enum)]
        /// The signature scheme.
        scheme: RSAScheme,

        #[arg(long, value_enum)]
        /// The message digest: `sha256`, `sha384`, `sha512`, or (PSS only) `shake128`.
        hash: RSAHash,

        #[arg(long)]
        /// The private key file (in hex or binary) for signing
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (in hex or binary) for verifying, or to write the generated public
        /// key to for keygen
        pkfile: Option<String>,

        #[arg(long)]
        /// The signature value file (in hex or binary) for verifying
        sigfile: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// RSA-3072 signing/verification. See rsa-2048.
    RSA_3072 {
        action: RSAAction,

        #[arg(long, value_enum)]
        /// The signature scheme.
        scheme: RSAScheme,

        #[arg(long, value_enum)]
        /// The message digest: `sha256`, `sha384`, `sha512`, or (PSS only) `shake128`.
        hash: RSAHash,

        #[arg(long)]
        /// The private key file (in hex or binary) for signing
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (in hex or binary) for verifying, or to write the generated public
        /// key to for keygen
        pkfile: Option<String>,

        #[arg(long)]
        /// The signature value file (in hex or binary) for verifying
        sigfile: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// RSA-4096 signing/verification. See rsa-2048; note `--hash shake256` (not shake128) is the
    /// SHAKE choice wired up at this modulus size (RFC 8702 Section 5).
    RSA_4096 {
        action: RSAAction,

        #[arg(long, value_enum)]
        /// The signature scheme.
        scheme: RSAScheme,

        #[arg(long, value_enum)]
        /// The message digest: `sha256`, `sha384`, `sha512`, or (PSS only) `shake256`.
        hash: RSAHash,

        #[arg(long)]
        /// The private key file (in hex or binary) for signing
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (in hex or binary) for verifying, or to write the generated public
        /// key to for keygen
        pkfile: Option<String>,

        #[arg(long)]
        /// The signature value file (in hex or binary) for verifying
        sigfile: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// RSA-8192 signing/verification. See rsa-2048; no PSS-SHAKE variant is wired up at this
    /// modulus size (no Wycheproof vectors exist for it, and RFC 8702 Section 5's "4096-bit or larger"
    /// SHAKE256 recommendation is already covered by rsa-4096).
    RSA_8192 {
        action: RSAAction,

        #[arg(long, value_enum)]
        /// The signature scheme.
        scheme: RSAScheme,

        #[arg(long, value_enum)]
        /// The message digest: `sha256`, `sha384`, or `sha512`.
        hash: RSAHash,

        #[arg(long)]
        /// The private key file (in hex or binary) for signing
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (in hex or binary) for verifying, or to write the generated public
        /// key to for keygen
        pkfile: Option<String>,

        #[arg(long)]
        /// The signature value file (in hex or binary) for verifying
        sigfile: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// The SM2 Digital Signature Algorithm (GB/T 32918.2-2016; draft-shen-sm2-ecdsa-02 S5),
    /// randomised only (the standard specifies no deterministic scheme). `--idfile` is mandatory
    /// for signing and verifying: it carries the signer's identity IDA (S5.5), which every SM2
    /// operation needs and which has no default value.
    SM2 {
        action: SM2Action,

        #[arg(long)]
        /// The file containing the signer's identity IDA (raw bytes), mandatory for signing and
        /// verifying
        idfile: Option<String>,

        #[arg(long)]
        /// The private key file (in hex or binary) for signing
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (in hex or binary) for verifying
        pkfile: Option<String>,

        #[arg(long)]
        /// The signature value file (in hex or binary) for verifying
        sigfile: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// SM2 public key encryption with SM3 (GB/T 32918.4-2016), on key files in sm2's formats;
    /// use a key pair other than the signing one. The whole input is read before anything is
    /// written. The ciphertext is `C1 || C3 || C2`, the standard's order, unless `--c1c2c3`.
    /// Stdin is raw bytes for both encrypt and decrypt, whatever --hex-input says; a ciphertext
    /// that does not decrypt is one error, whatever is wrong with it.
    SM2_ENCRYPTION {
        action: SM2EncryptionAction,

        #[arg(long)]
        /// The private key file for decrypt and pk-from-sk (raw bytes; hex with --hex-input)
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file for encrypt (raw bytes; hex with --hex-input)
        pkfile: Option<String>,

        #[arg(long)]
        /// Write and read the ciphertext as `C1 || C2 || C3`, the order of
        /// draft-shen-sm2-ecdsa-02 and the default of Bouncy Castle Java's SM2Engine. A
        /// ciphertext does not say which order it is in.
        c1c2c3: bool,

        #[arg(short)]
        /// Output in hex format, followed by a newline for encrypt and decrypt.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// Perform RIPEMD-128 of the content provided on stdin. Legacy: 64-bit collision resistance.
    /// Supports streaming update for low memory footprint.
    RIPEMD128 {
        #[arg(short)]
        /// Output the hashes in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// Perform RIPEMD-160 of the content provided on stdin. Legacy: 80-bit collision resistance.
    /// Supports streaming update for low memory footprint.
    RIPEMD160 {
        #[arg(short)]
        /// Output the hashes in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// Perform RIPEMD-256 of the content provided on stdin (the 256-bit extension of RIPEMD-128,
    /// with RIPEMD-128's security level). Supports streaming update for low memory footprint.
    RIPEMD256 {
        #[arg(short)]
        /// Output the hashes in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// Perform RIPEMD-320 of the content provided on stdin (the 320-bit extension of RIPEMD-160,
    /// with RIPEMD-160's security level). Supports streaming update for low memory footprint.
    RIPEMD320 {
        #[arg(short)]
        /// Output the hashes in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// Perform SHA-1 (FIPS 180-4) of the content provided on stdin. SHA-1 is not collision
    /// resistant; this is for checking against existing digests.
    /// Supports streaming update for low memory footprint.
    SHA1 {
        #[arg(short)]
        /// Output the hashes in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// Perform SM3 of the content provided on stdin.
    /// Supports streaming update for low memory footprint.
    SM3 {
        #[arg(short)]
        /// Output the hashes in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// Camellia-128 in CBC mode (RFC 3713 block cipher; NIST SP 800-38A Sec 6.2 mode) with PKCS7
    /// padding, streaming stdin to stdout.
    ///
    /// On `encrypt`, a fresh unpredictable IV is generated and written as the FIRST 16 BYTES of
    /// the output; on `decrypt` it is read back from the first 16 bytes of the input, so the two
    /// compose directly in a pipeline. With `--iv` (hex) or `--iv-file` (raw bytes), the IV is
    /// supplied instead: `encrypt` uses it and writes ONLY the ciphertext, and `decrypt` reads
    /// ONLY ciphertext from stdin.
    ///
    /// Input may be any length: it is padded with PKCS7 to a whole number of 16-byte blocks.
    ///
    /// See `aes128-cbc` for the full IV convention, the padding rule and the warnings; the key
    /// and block are both 16 bytes, as for AES-128.
    CAMELLIA128_CBC {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 16-byte Camellia key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 16-byte Camellia key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 16-byte IV in hex. Supplied instead of generated: `encrypt` then writes no IV and
        /// `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 16-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },
    #[cfg(not(bc_approved_only))]
    /// Camellia-192 in CBC mode (RFC 3713 block cipher; NIST SP 800-38A Sec 6.2 mode) with PKCS7
    /// padding, streaming stdin to stdout.
    ///
    /// See `camellia128-cbc` for the IV convention, the padding rule and the warnings; only the
    /// key length differs.
    CAMELLIA192_CBC {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 24-byte Camellia key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 24-byte Camellia key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 16-byte IV in hex. Supplied instead of generated: `encrypt` then writes no IV and
        /// `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 16-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },
    #[cfg(not(bc_approved_only))]
    /// Camellia-256 in CBC mode (RFC 3713 block cipher; NIST SP 800-38A Sec 6.2 mode) with PKCS7
    /// padding, streaming stdin to stdout.
    ///
    /// See `camellia128-cbc` for the IV convention, the padding rule and the warnings; only the
    /// key length differs.
    CAMELLIA256_CBC {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 32-byte Camellia key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 32-byte Camellia key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 16-byte IV in hex. Supplied instead of generated: `encrypt` then writes no IV and
        /// `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 16-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },
    #[cfg(not(bc_approved_only))]
    /// Camellia-128 in CCM mode (NIST SP 800-38C): authenticated encryption of stdin to stdout.
    ///
    /// CCM is an AEAD: it protects both confidentiality and authenticity, and `decrypt` either
    /// writes the plaintext or fails, unlike aes*-cbc/-cfb/-ctr, which cannot detect tampering.
    ///
    /// The output of `encrypt` is `ciphertext || tag` -- SP 800-38C Sec 6.1 step 8's own layout --
    /// so it is `--tag-len` bytes longer than the input, and `decrypt` reads the tag back off the
    /// end. Both directions authenticate `--aad` as well as the payload.
    ///
    /// THE NONCE IS SUPPLIED, NOT GENERATED, and this is the only cipher command here that takes
    /// one. The other modes need an unpredictable IV, so they generate it; CCM needs the nonce to
    /// be UNIQUE but not unpredictable (Sec 5.3: "The nonce is not required to be random"), and a
    /// caller with a message counter can guarantee uniqueness better than a random draw. The nonce
    /// is NOT written to the output, so `decrypt` needs the same `--nonce` as `encrypt`.
    ///
    /// WARNING: never reuse a nonce under one key. For CCM a repeat is worse than for CTR: it
    /// reuses the keystream AND lets an attacker who can replay the nonce flip any chosen bit of
    /// the payload (Appendix B.1). Use a counter, or a random value long enough that a collision is
    /// negligible.
    ///
    /// Nonce length must be 7 to 13 bytes and `--tag-len` one of 4, 6, 8, 10, 12, 14, 16
    /// (Appendix A.1). The two are linked to the payload limit and the forgery bound respectively:
    /// a nonce of n bytes caps the payload at 2^(8*(15-n)) - 1 bytes, so 13 bytes allows only
    /// 64 KiB - 1 while 7 bytes is effectively unlimited; and Sec B.2 says a tag shorter than
    /// 8 bytes "shall not be used without a careful analysis of the risks". A 12-byte nonce with a
    /// 16-byte tag is the usual choice; `--tag-len` defaults to 16, while the nonce must be given.
    ///
    /// UNLIKE EVERY OTHER CIPHER COMMAND HERE, THIS ONE DOES NOT STREAM: it reads all of stdin
    /// before doing any work, so memory use is proportional to the input. That is inherent to CCM,
    /// not a limitation of this implementation -- Sec 3: "CCM is not designed to support partial
    /// processing or stream processing", because Appendix A.2.1 puts the payload length inside the
    /// first block the MAC covers. It does buy one thing: on `decrypt` NO plaintext is written
    /// until the tag has verified, so unlike `ascon-aead128` a non-zero exit leaves nothing to
    /// discard. For large inputs use `ascon-aead128`, which streams. The AAD is read whole as well.
    ///
    /// Input may be any length: CCM pads internally and the payload is not block-aligned.
    ///
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    CAMELLIA128_CCM {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 16-byte Camellia key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 16-byte Camellia key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The nonce in hex, 7 to 13 bytes. MUST be unique per encryption under a given key.
        #[arg(long, visible_alias = "iv")]
        nonce: Option<String>,

        /// A file containing the nonce, (raw bytes; hex with --hex-input).
        #[arg(long, visible_alias = "iv-file")]
        nonce_file: Option<String>,

        /// Associated data in hex: authenticated but not encrypted. Must match on decrypt.
        #[arg(long)]
        aad: Option<String>,

        /// A file containing the associated data (raw bytes; hex with --hex-input). If both aad and
        /// aad_file options are provided, the file will be used.
        #[arg(long)]
        aad_file: Option<String>,

        /// Tag length in bytes: one of 4, 6, 8, 10, 12, 14, 16. Must match on decrypt.
        #[arg(long, default_value_t = 16, value_parser = ccm_cmd::tag_len_parser())]
        tag_len: usize,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// Camellia-128 in CFB128 mode (RFC 3713 block cipher; NIST SP 800-38A Sec 6.3 mode),
    /// streaming stdin to stdout.
    ///
    /// The segment size is the full block, i.e. CFB128. The 8-bit variant is a different,
    /// non-interoperable mode; use `camellia128-cfb8` for that.
    ///
    /// On `encrypt`, a fresh unpredictable IV is generated and written as the FIRST 16 BYTES of
    /// the output; on `decrypt` it is read back from the first 16 bytes of the input. With `--iv`
    /// (hex) or `--iv-file` (raw bytes; hex with --hex-input), the IV is supplied instead and only ciphertext is written
    /// or read. Input may be ANY length: nothing is padded.
    ///
    /// See `aes128-cfb` for the full IV convention, input-length rule and warnings; the key and
    /// block are both 16 bytes, as for AES-128.
    CAMELLIA128_CFB {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 16-byte Camellia key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 16-byte Camellia key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 16-byte IV in hex. Supplied instead of generated: `encrypt` then writes no IV and
        /// `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 16-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// Camellia-128 in OFB mode (RFC 3713 block cipher; NIST SP 800-38A Sec 6.4 mode), streaming
    /// stdin to stdout.
    ///
    /// The IV is the first 16 bytes of `encrypt`'s output and of `decrypt`'s input, unless `--iv`
    /// or `--iv-file` supplies it, in which case only ciphertext is written or read. Input may be
    /// ANY length: nothing is padded.
    ///
    /// See `aes128-ofb` for the full IV convention, input-length rule and warnings; the key and
    /// block are both 16 bytes, as for AES-128.
    CAMELLIA128_OFB {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 16-byte Camellia key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 16-byte Camellia key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 16-byte IV in hex. Supplied instead of generated: `encrypt` then writes no IV and
        /// `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 16-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },
    #[cfg(not(bc_approved_only))]
    /// Camellia-192 in CCM mode (NIST SP 800-38C), authenticated encryption of stdin to stdout.
    ///
    /// See `aes128-ccm` for the nonce convention, the length rules, the non-streaming note and the
    /// warnings; only the key length differs.
    CAMELLIA192_CCM {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 24-byte Camellia key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 24-byte Camellia key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The nonce in hex, 7 to 13 bytes. MUST be unique per encryption under a given key.
        #[arg(long, visible_alias = "iv")]
        nonce: Option<String>,

        /// A file containing the nonce, (raw bytes; hex with --hex-input).
        #[arg(long, visible_alias = "iv-file")]
        nonce_file: Option<String>,

        /// Associated data in hex: authenticated but not encrypted. Must match on decrypt.
        #[arg(long)]
        aad: Option<String>,

        /// A file containing the associated data (raw bytes; hex with --hex-input). If both aad and
        /// aad_file options are provided, the file will be used.
        #[arg(long)]
        aad_file: Option<String>,

        /// Tag length in bytes: one of 4, 6, 8, 10, 12, 14, 16. Must match on decrypt.
        #[arg(long, default_value_t = 16, value_parser = ccm_cmd::tag_len_parser())]
        tag_len: usize,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// Camellia-192 in CFB128 mode (RFC 3713 block cipher; NIST SP 800-38A Sec 6.3 mode),
    /// streaming stdin to stdout.
    ///
    /// See `camellia128-cfb` for the IV convention, input-length rule and warnings; only the key
    /// length differs.
    CAMELLIA192_CFB {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 24-byte Camellia key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 24-byte Camellia key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 16-byte IV in hex. Supplied instead of generated: `encrypt` then writes no IV and
        /// `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 16-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// Camellia-192 in OFB mode (RFC 3713 block cipher; NIST SP 800-38A Sec 6.4 mode), streaming
    /// stdin to stdout.
    ///
    /// See `camellia128-ofb` for the IV convention, input-length rule and warnings; only the key
    /// length differs.
    CAMELLIA192_OFB {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 24-byte Camellia key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 24-byte Camellia key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 16-byte IV in hex. Supplied instead of generated: `encrypt` then writes no IV and
        /// `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 16-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },
    #[cfg(not(bc_approved_only))]
    /// Camellia-256 in CCM mode (NIST SP 800-38C), authenticated encryption of stdin to stdout.
    ///
    /// See `aes128-ccm` for the nonce convention, the length rules, the non-streaming note and the
    /// warnings; only the key length differs.
    CAMELLIA256_CCM {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 32-byte Camellia key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 32-byte Camellia key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The nonce in hex, 7 to 13 bytes. MUST be unique per encryption under a given key.
        #[arg(long, visible_alias = "iv")]
        nonce: Option<String>,

        /// A file containing the nonce, (raw bytes; hex with --hex-input).
        #[arg(long, visible_alias = "iv-file")]
        nonce_file: Option<String>,

        /// Associated data in hex: authenticated but not encrypted. Must match on decrypt.
        #[arg(long)]
        aad: Option<String>,

        /// A file containing the associated data (raw bytes; hex with --hex-input). If both aad and
        /// aad_file options are provided, the file will be used.
        #[arg(long)]
        aad_file: Option<String>,

        /// Tag length in bytes: one of 4, 6, 8, 10, 12, 14, 16. Must match on decrypt.
        #[arg(long, default_value_t = 16, value_parser = ccm_cmd::tag_len_parser())]
        tag_len: usize,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// Camellia-256 in CFB128 mode (RFC 3713 block cipher; NIST SP 800-38A Sec 6.3 mode),
    /// streaming stdin to stdout.
    ///
    /// See `camellia128-cfb` for the IV convention, input-length rule and warnings; only the key
    /// length differs.
    CAMELLIA256_CFB {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 32-byte Camellia key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 32-byte Camellia key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 16-byte IV in hex. Supplied instead of generated: `encrypt` then writes no IV and
        /// `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 16-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// Camellia-256 in OFB mode (RFC 3713 block cipher; NIST SP 800-38A Sec 6.4 mode), streaming
    /// stdin to stdout.
    ///
    /// See `camellia128-ofb` for the IV convention, input-length rule and warnings; only the key
    /// length differs.
    CAMELLIA256_OFB {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 32-byte Camellia key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 32-byte Camellia key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 16-byte IV in hex. Supplied instead of generated: `encrypt` then writes no IV and
        /// `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 16-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },
    #[cfg(not(bc_approved_only))]
    /// Camellia-128 in CFB8 mode (RFC 3713 block cipher; NIST SP 800-38A Sec 6.3 mode, s = 8),
    /// streaming stdin to stdout.
    ///
    /// The segment size is one byte. This is a DIFFERENT, NON-INTEROPERABLE mode from the CFB128 of
    /// `camellia128-cfb`: the two ciphertexts agree only on their first byte. It also costs one
    /// Camellia call per byte, sixteen times the work, so prefer `camellia128-cfb` unless a
    /// byte-granular self-synchronising stream is required or the format demands CFB8.
    ///
    /// On `encrypt`, a fresh unpredictable IV is generated and written as the FIRST 16 BYTES of
    /// the output; on `decrypt` it is read back from the first 16 bytes of the input. With `--iv`
    /// (hex) or `--iv-file` (raw bytes; hex with --hex-input), the IV is supplied instead and only ciphertext is written
    /// or read. Input may be ANY length: nothing is padded.
    ///
    /// See `aes128-cfb8` for the full IV convention, input-length rule and warnings; the key and
    /// block are both 16 bytes, as for AES-128.
    CAMELLIA128_CFB8 {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 16-byte Camellia key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 16-byte Camellia key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 16-byte IV in hex. Supplied instead of generated: `encrypt` then writes no IV and
        /// `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 16-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },
    #[cfg(not(bc_approved_only))]
    /// Camellia-192 in CFB8 mode (RFC 3713 block cipher; NIST SP 800-38A Sec 6.3 mode, s = 8),
    /// streaming stdin to stdout.
    ///
    /// See `camellia128-cfb8` for the IV convention, input-length rule and warnings; only the key
    /// length differs.
    CAMELLIA192_CFB8 {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 24-byte Camellia key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 24-byte Camellia key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 16-byte IV in hex. Supplied instead of generated: `encrypt` then writes no IV and
        /// `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 16-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },
    #[cfg(not(bc_approved_only))]
    /// Camellia-256 in CFB8 mode (RFC 3713 block cipher; NIST SP 800-38A Sec 6.3 mode, s = 8),
    /// streaming stdin to stdout.
    ///
    /// See `camellia128-cfb8` for the IV convention, input-length rule and warnings; only the key
    /// length differs.
    CAMELLIA256_CFB8 {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 32-byte Camellia key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 32-byte Camellia key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 16-byte IV in hex. Supplied instead of generated: `encrypt` then writes no IV and
        /// `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 16-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },
    #[cfg(not(bc_approved_only))]
    /// Camellia-128 in CTR mode (RFC 3713 block cipher; NIST SP 800-38A Sec 6.5 mode), streaming
    /// stdin to stdout.
    ///
    /// The counter block is a 12-byte nonce followed by a 4-byte counter starting at zero, so one
    /// message can be up to 2^32 blocks (64 GiB); past that the command errors rather than
    /// repeating keystream. On `encrypt` the nonce is written as the FIRST 12 BYTES of the output
    /// and on `decrypt` it is read back from there -- 12, not the 16 the other modes write. With
    /// `--iv` (hex) or `--iv-file` (raw bytes), the 12-byte nonce is supplied instead and only
    /// ciphertext is written or read; it MUST then be unique per message under one key. This is
    /// SP 800-38A Appendix B.2's construction, not RFC 5528's, so ciphertexts do not interoperate
    /// with an RFC 5528 implementation.
    ///
    /// See `aes128-ctr` for the full nonce convention, input-length rule and warnings, including
    /// why a repeated nonce is fatal and why CTR is the most malleable mode here.
    CAMELLIA128_CTR {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 16-byte Camellia key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 16-byte Camellia key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 12-byte nonce in hex. Supplied instead of generated: `encrypt` then writes none
        /// and `decrypt` reads none. See the nonce paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 12-byte nonce, as raw bytes exactly as they are (no hex
        /// decoding). If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// Camellia-128 in GCM (NIST SP 800-38D), streaming stdin to stdout.
    ///
    /// AUTHENTICATED, unlike the other Camellia modes here: tampering with the ciphertext, the AAD or
    /// the IV is detected rather than merely producing wrong plaintext.
    ///
    /// On `encrypt`, a fresh 12-byte IV is generated and written as the FIRST 12 BYTES of the
    /// output, the ciphertext follows, and the 16-byte tag is written last. `decrypt` reads the IV
    /// back from the first 12 bytes of input and streams the rest, checking the tag once input is
    /// exhausted. (SP 800-38D calls this value the IV, and defines it as a nonce.)
    ///
    /// With `--iv` (hex) or `--iv-file` (raw bytes; hex with --hex-input), the IV is supplied instead: `encrypt` uses it
    /// and writes ONLY `ciphertext || tag`, and `decrypt` reads ONLY that from stdin. The IV MUST
    /// be unique per message under one key (Sec 8), and a repeat is worse here than merely
    /// unwise: it lets an attacker recover the hash subkey (Appendix A). The default takes care of
    /// that; with `--iv` it is on the caller.
    ///
    /// `--aad` (hex) or `--aad-file` (raw bytes; hex with --hex-input) supply the additional authenticated data,
    /// which is covered by the tag but not encrypted; if neither is given, AAD is empty.
    ///
    /// Input may be ANY length: GCM needs no padding.
    ///
    /// WARNING: on `decrypt`, a tag failure may be reported only after plaintext has already been
    /// written to stdout, because this command streams the inline decryptor. A script MUST check
    /// the exit code before trusting anything already written; on failure this command prints
    /// `Error: authentication failed` and exits non-zero.
    ///
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    CAMELLIA128_GCM {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 16-byte Camellia key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 16-byte Camellia key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 12-byte IV in hex. Supplied instead of generated: `encrypt` then writes none and
        /// `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 12-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        /// The additional authenticated data, in hex. Covered by the tag but not encrypted.
        #[arg(long)]
        aad: Option<String>,

        /// A file containing the additional authenticated data (raw bytes; hex with --hex-input).
        /// If both aad and aad_file options are provided, the file will be used.
        #[arg(long)]
        aad_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },
    #[cfg(not(bc_approved_only))]
    /// Camellia-192 in CTR mode (RFC 3713 block cipher; NIST SP 800-38A Sec 6.5 mode), streaming
    /// stdin to stdout.
    ///
    /// See `camellia128-ctr` for the nonce convention, input-length rule and warnings; only the key
    /// length differs.
    CAMELLIA192_CTR {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 24-byte Camellia key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 24-byte Camellia key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 12-byte nonce in hex. Supplied instead of generated: `encrypt` then writes none
        /// and `decrypt` reads none. See the nonce paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 12-byte nonce, as raw bytes exactly as they are (no hex
        /// decoding). If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// Camellia-192 in GCM (NIST SP 800-38D), streaming stdin to stdout.
    ///
    /// See `aes128-gcm` for the IV/tag framing, the AAD flags and the warnings; only the key
    /// length differs.
    CAMELLIA192_GCM {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 24-byte Camellia key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 24-byte Camellia key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 12-byte IV in hex. Supplied instead of generated: `encrypt` then writes none and
        /// `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 12-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        /// The additional authenticated data, in hex. Covered by the tag but not encrypted.
        #[arg(long)]
        aad: Option<String>,

        /// A file containing the additional authenticated data (raw bytes; hex with --hex-input).
        /// If both aad and aad_file options are provided, the file will be used.
        #[arg(long)]
        aad_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },
    #[cfg(not(bc_approved_only))]
    /// Camellia-256 in CTR mode (RFC 3713 block cipher; NIST SP 800-38A Sec 6.5 mode), streaming
    /// stdin to stdout.
    ///
    /// See `camellia128-ctr` for the nonce convention, input-length rule and warnings; only the key
    /// length differs.
    CAMELLIA256_CTR {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 32-byte Camellia key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 32-byte Camellia key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 12-byte nonce in hex. Supplied instead of generated: `encrypt` then writes none
        /// and `decrypt` reads none. See the nonce paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 12-byte nonce, as raw bytes exactly as they are (no hex
        /// decoding). If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// Camellia-256 in GCM (NIST SP 800-38D), streaming stdin to stdout.
    ///
    /// See `aes128-gcm` for the IV/tag framing, the AAD flags and the warnings; only the key
    /// length differs.
    CAMELLIA256_GCM {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 32-byte Camellia key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 32-byte Camellia key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 12-byte IV in hex. Supplied instead of generated: `encrypt` then writes none and
        /// `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 12-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        /// The additional authenticated data, in hex. Covered by the tag but not encrypted.
        #[arg(long)]
        aad: Option<String>,

        /// A file containing the additional authenticated data (raw bytes; hex with --hex-input).
        /// If both aad and aad_file options are provided, the file will be used.
        #[arg(long)]
        aad_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// ARIA-128 in CBC mode (RFC 5794 block cipher; NIST SP 800-38A Sec 6.2 mode) with PKCS7
    /// padding, streaming stdin to stdout.
    ///
    /// On `encrypt`, a fresh unpredictable IV is generated and written as the FIRST 16 BYTES of
    /// the output; on `decrypt` it is read back from the first 16 bytes of the input, so the two
    /// compose directly in a pipeline. With `--iv` (hex) or `--iv-file` (raw bytes), the IV is
    /// supplied instead: `encrypt` uses it and writes ONLY the ciphertext, and `decrypt` reads
    /// ONLY ciphertext from stdin.
    ///
    /// Input may be any length: it is padded with PKCS7 to a whole number of 16-byte blocks.
    ///
    /// See `aes128-cbc` for the full IV convention, the padding rule and the warnings; the key
    /// and block are both 16 bytes, as for AES-128.
    ARIA128_CBC {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 16-byte ARIA key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 16-byte ARIA key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 16-byte IV in hex. Supplied instead of generated: `encrypt` then writes no IV and
        /// `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 16-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },
    #[cfg(not(bc_approved_only))]
    /// ARIA-192 in CBC mode (RFC 5794 block cipher; NIST SP 800-38A Sec 6.2 mode) with PKCS7
    /// padding, streaming stdin to stdout.
    ///
    /// See `aria128-cbc` for the IV convention, the padding rule and the warnings; only the
    /// key length differs.
    ARIA192_CBC {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 24-byte ARIA key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 24-byte ARIA key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 16-byte IV in hex. Supplied instead of generated: `encrypt` then writes no IV and
        /// `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 16-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },
    #[cfg(not(bc_approved_only))]
    /// ARIA-256 in CBC mode (RFC 5794 block cipher; NIST SP 800-38A Sec 6.2 mode) with PKCS7
    /// padding, streaming stdin to stdout.
    ///
    /// See `aria128-cbc` for the IV convention, the padding rule and the warnings; only the
    /// key length differs.
    ARIA256_CBC {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 32-byte ARIA key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 32-byte ARIA key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 16-byte IV in hex. Supplied instead of generated: `encrypt` then writes no IV and
        /// `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 16-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },
    #[cfg(not(bc_approved_only))]
    /// ARIA-128 in CCM mode (NIST SP 800-38C): authenticated encryption of stdin to stdout.
    ///
    /// CCM is an AEAD: it protects both confidentiality and authenticity, and `decrypt` either
    /// writes the plaintext or fails, unlike aes*-cbc/-cfb/-ctr, which cannot detect tampering.
    ///
    /// The output of `encrypt` is `ciphertext || tag` -- SP 800-38C Sec 6.1 step 8's own layout --
    /// so it is `--tag-len` bytes longer than the input, and `decrypt` reads the tag back off the
    /// end. Both directions authenticate `--aad` as well as the payload.
    ///
    /// THE NONCE IS SUPPLIED, NOT GENERATED, and this is the only cipher command here that takes
    /// one. The other modes need an unpredictable IV, so they generate it; CCM needs the nonce to
    /// be UNIQUE but not unpredictable (Sec 5.3: "The nonce is not required to be random"), and a
    /// caller with a message counter can guarantee uniqueness better than a random draw. The nonce
    /// is NOT written to the output, so `decrypt` needs the same `--nonce` as `encrypt`.
    ///
    /// WARNING: never reuse a nonce under one key. For CCM a repeat is worse than for CTR: it
    /// reuses the keystream AND lets an attacker who can replay the nonce flip any chosen bit of
    /// the payload (Appendix B.1). Use a counter, or a random value long enough that a collision is
    /// negligible.
    ///
    /// Nonce length must be 7 to 13 bytes and `--tag-len` one of 4, 6, 8, 10, 12, 14, 16
    /// (Appendix A.1). The two are linked to the payload limit and the forgery bound respectively:
    /// a nonce of n bytes caps the payload at 2^(8*(15-n)) - 1 bytes, so 13 bytes allows only
    /// 64 KiB - 1 while 7 bytes is effectively unlimited; and Sec B.2 says a tag shorter than
    /// 8 bytes "shall not be used without a careful analysis of the risks". A 12-byte nonce with a
    /// 16-byte tag is the usual choice; `--tag-len` defaults to 16, while the nonce must be given.
    ///
    /// UNLIKE EVERY OTHER CIPHER COMMAND HERE, THIS ONE DOES NOT STREAM: it reads all of stdin
    /// before doing any work, so memory use is proportional to the input. That is inherent to CCM,
    /// not a limitation of this implementation -- Sec 3: "CCM is not designed to support partial
    /// processing or stream processing", because Appendix A.2.1 puts the payload length inside the
    /// first block the MAC covers. It does buy one thing: on `decrypt` NO plaintext is written
    /// until the tag has verified, so unlike `ascon-aead128` a non-zero exit leaves nothing to
    /// discard. For large inputs use `ascon-aead128`, which streams. The AAD is read whole as well.
    ///
    /// Input may be any length: CCM pads internally and the payload is not block-aligned.
    ///
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    ARIA128_CCM {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 16-byte ARIA key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 16-byte ARIA key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The nonce in hex, 7 to 13 bytes. MUST be unique per encryption under a given key.
        #[arg(long, visible_alias = "iv")]
        nonce: Option<String>,

        /// A file containing the nonce, (raw bytes; hex with --hex-input).
        #[arg(long, visible_alias = "iv-file")]
        nonce_file: Option<String>,

        /// Associated data in hex: authenticated but not encrypted. Must match on decrypt.
        #[arg(long)]
        aad: Option<String>,

        /// A file containing the associated data (raw bytes; hex with --hex-input). If both aad and
        /// aad_file options are provided, the file will be used.
        #[arg(long)]
        aad_file: Option<String>,

        /// Tag length in bytes: one of 4, 6, 8, 10, 12, 14, 16. Must match on decrypt.
        #[arg(long, default_value_t = 16, value_parser = ccm_cmd::tag_len_parser())]
        tag_len: usize,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// ARIA-128 in CFB128 mode (RFC 5794 block cipher; NIST SP 800-38A Sec 6.3 mode), streaming
    /// stdin to stdout.
    ///
    /// The segment size is the full block, i.e. CFB128. The 8-bit variant is a different,
    /// non-interoperable mode; use `aria128-cfb8` for that.
    ///
    /// On `encrypt`, a fresh unpredictable IV is generated and written as the FIRST 16 BYTES of
    /// the output; on `decrypt` it is read back from the first 16 bytes of the input. With `--iv`
    /// (hex) or `--iv-file` (raw bytes; hex with --hex-input), the IV is supplied instead and only ciphertext is written
    /// or read. Input may be ANY length: nothing is padded.
    ///
    /// See `aes128-cfb` for the full IV convention, input-length rule and warnings; the key and
    /// block are both 16 bytes, as for AES-128.
    ARIA128_CFB {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 16-byte ARIA key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 16-byte ARIA key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 16-byte IV in hex. Supplied instead of generated: `encrypt` then writes no IV and
        /// `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 16-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// ARIA-128 in OFB mode (RFC 5794 block cipher; NIST SP 800-38A Sec 6.4 mode), streaming stdin
    /// to stdout.
    ///
    /// The IV is the first 16 bytes of `encrypt`'s output and of `decrypt`'s input, unless `--iv`
    /// or `--iv-file` supplies it, in which case only ciphertext is written or read. Input may be
    /// ANY length: nothing is padded.
    ///
    /// See `aes128-ofb` for the full IV convention, input-length rule and warnings; the key and
    /// block are both 16 bytes, as for AES-128.
    ARIA128_OFB {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 16-byte ARIA key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 16-byte ARIA key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 16-byte IV in hex. Supplied instead of generated: `encrypt` then writes no IV and
        /// `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 16-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },
    #[cfg(not(bc_approved_only))]
    /// ARIA-192 in CCM mode (NIST SP 800-38C), authenticated encryption of stdin to stdout.
    ///
    /// See `aes128-ccm` for the nonce convention, the length rules, the non-streaming note and the
    /// warnings; only the key length differs.
    ARIA192_CCM {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 24-byte ARIA key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 24-byte ARIA key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The nonce in hex, 7 to 13 bytes. MUST be unique per encryption under a given key.
        #[arg(long, visible_alias = "iv")]
        nonce: Option<String>,

        /// A file containing the nonce, (raw bytes; hex with --hex-input).
        #[arg(long, visible_alias = "iv-file")]
        nonce_file: Option<String>,

        /// Associated data in hex: authenticated but not encrypted. Must match on decrypt.
        #[arg(long)]
        aad: Option<String>,

        /// A file containing the associated data (raw bytes; hex with --hex-input). If both aad and
        /// aad_file options are provided, the file will be used.
        #[arg(long)]
        aad_file: Option<String>,

        /// Tag length in bytes: one of 4, 6, 8, 10, 12, 14, 16. Must match on decrypt.
        #[arg(long, default_value_t = 16, value_parser = ccm_cmd::tag_len_parser())]
        tag_len: usize,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// ARIA-192 in CFB128 mode (RFC 5794 block cipher; NIST SP 800-38A Sec 6.3 mode), streaming
    /// stdin to stdout.
    ///
    /// See `aria128-cfb` for the IV convention, input-length rule and warnings; only the key length
    /// differs.
    ARIA192_CFB {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 24-byte ARIA key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 24-byte ARIA key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 16-byte IV in hex. Supplied instead of generated: `encrypt` then writes no IV and
        /// `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 16-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// ARIA-192 in OFB mode (RFC 5794 block cipher; NIST SP 800-38A Sec 6.4 mode), streaming stdin
    /// to stdout.
    ///
    /// See `aria128-ofb` for the IV convention, input-length rule and warnings; only the key length
    /// differs.
    ARIA192_OFB {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 24-byte ARIA key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 24-byte ARIA key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 16-byte IV in hex. Supplied instead of generated: `encrypt` then writes no IV and
        /// `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 16-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },
    #[cfg(not(bc_approved_only))]
    /// ARIA-256 in CCM mode (NIST SP 800-38C), authenticated encryption of stdin to stdout.
    ///
    /// See `aes128-ccm` for the nonce convention, the length rules, the non-streaming note and the
    /// warnings; only the key length differs.
    ARIA256_CCM {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 32-byte ARIA key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 32-byte ARIA key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The nonce in hex, 7 to 13 bytes. MUST be unique per encryption under a given key.
        #[arg(long, visible_alias = "iv")]
        nonce: Option<String>,

        /// A file containing the nonce, (raw bytes; hex with --hex-input).
        #[arg(long, visible_alias = "iv-file")]
        nonce_file: Option<String>,

        /// Associated data in hex: authenticated but not encrypted. Must match on decrypt.
        #[arg(long)]
        aad: Option<String>,

        /// A file containing the associated data (raw bytes; hex with --hex-input). If both aad and
        /// aad_file options are provided, the file will be used.
        #[arg(long)]
        aad_file: Option<String>,

        /// Tag length in bytes: one of 4, 6, 8, 10, 12, 14, 16. Must match on decrypt.
        #[arg(long, default_value_t = 16, value_parser = ccm_cmd::tag_len_parser())]
        tag_len: usize,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// ARIA-256 in CFB128 mode (RFC 5794 block cipher; NIST SP 800-38A Sec 6.3 mode), streaming
    /// stdin to stdout.
    ///
    /// See `aria128-cfb` for the IV convention, input-length rule and warnings; only the key length
    /// differs.
    ARIA256_CFB {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 32-byte ARIA key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 32-byte ARIA key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 16-byte IV in hex. Supplied instead of generated: `encrypt` then writes no IV and
        /// `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 16-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// ARIA-256 in OFB mode (RFC 5794 block cipher; NIST SP 800-38A Sec 6.4 mode), streaming stdin
    /// to stdout.
    ///
    /// See `aria128-ofb` for the IV convention, input-length rule and warnings; only the key length
    /// differs.
    ARIA256_OFB {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 32-byte ARIA key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 32-byte ARIA key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 16-byte IV in hex. Supplied instead of generated: `encrypt` then writes no IV and
        /// `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 16-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },
    #[cfg(not(bc_approved_only))]
    /// ARIA-128 in CFB8 mode (RFC 5794 block cipher; NIST SP 800-38A Sec 6.3 mode, s = 8),
    /// streaming stdin to stdout.
    ///
    /// The segment size is one byte. This is a DIFFERENT, NON-INTEROPERABLE mode from the CFB128 of
    /// `aria128-cfb`: the two ciphertexts agree only on their first byte. It also costs one ARIA
    /// call per byte, sixteen times the work, so prefer `aria128-cfb` unless a byte-granular
    /// self-synchronising stream is required or the format demands CFB8.
    ///
    /// On `encrypt`, a fresh unpredictable IV is generated and written as the FIRST 16 BYTES of
    /// the output; on `decrypt` it is read back from the first 16 bytes of the input. With `--iv`
    /// (hex) or `--iv-file` (raw bytes; hex with --hex-input), the IV is supplied instead and only ciphertext is written
    /// or read. Input may be ANY length: nothing is padded.
    ///
    /// See `aes128-cfb8` for the full IV convention, input-length rule and warnings; the key and
    /// block are both 16 bytes, as for AES-128.
    ARIA128_CFB8 {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 16-byte ARIA key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 16-byte ARIA key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 16-byte IV in hex. Supplied instead of generated: `encrypt` then writes no IV and
        /// `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 16-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },
    #[cfg(not(bc_approved_only))]
    /// ARIA-192 in CFB8 mode (RFC 5794 block cipher; NIST SP 800-38A Sec 6.3 mode, s = 8),
    /// streaming stdin to stdout.
    ///
    /// See `aria128-cfb8` for the IV convention, input-length rule and warnings; only the key
    /// length differs.
    ARIA192_CFB8 {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 24-byte ARIA key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 24-byte ARIA key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 16-byte IV in hex. Supplied instead of generated: `encrypt` then writes no IV and
        /// `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 16-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },
    #[cfg(not(bc_approved_only))]
    /// ARIA-256 in CFB8 mode (RFC 5794 block cipher; NIST SP 800-38A Sec 6.3 mode, s = 8),
    /// streaming stdin to stdout.
    ///
    /// See `aria128-cfb8` for the IV convention, input-length rule and warnings; only the key
    /// length differs.
    ARIA256_CFB8 {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 32-byte ARIA key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 32-byte ARIA key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 16-byte IV in hex. Supplied instead of generated: `encrypt` then writes no IV and
        /// `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 16-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },
    #[cfg(not(bc_approved_only))]
    /// ARIA-128 in CTR mode (RFC 5794 block cipher; NIST SP 800-38A Sec 6.5 mode), streaming stdin
    /// to stdout.
    ///
    /// The counter block is a 12-byte nonce followed by a 4-byte counter starting at zero, so one
    /// message can be up to 2^32 blocks (64 GiB); past that the command errors rather than
    /// repeating keystream. On `encrypt` the nonce is written as the FIRST 12 BYTES of the output
    /// and on `decrypt` it is read back from there -- 12, not the 16 the other modes write. With
    /// `--iv` (hex) or `--iv-file` (raw bytes), the nonce is supplied instead and only ciphertext
    /// is written or read; its uniqueness under the key is then the caller's to keep.
    ///
    /// See `aes128-ctr` for the full nonce convention, input-length rule and warnings, including
    /// why a repeated nonce is fatal and why CTR is the most malleable mode here.
    ARIA128_CTR {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 16-byte ARIA key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 16-byte ARIA key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 12-byte nonce in hex. Supplied instead of generated: `encrypt` then writes no nonce
        /// and `decrypt` reads none. See the nonce paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 12-byte nonce, as raw bytes exactly as they are (no hex
        /// decoding). If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// ARIA-128 in GCM (NIST SP 800-38D), streaming stdin to stdout.
    ///
    /// AUTHENTICATED, unlike the other ARIA modes here: tampering with the ciphertext, the AAD or
    /// the IV is detected rather than merely producing wrong plaintext.
    ///
    /// On `encrypt`, a fresh 12-byte IV is generated and written as the FIRST 12 BYTES of the
    /// output, the ciphertext follows, and the 16-byte tag is written last. `decrypt` reads the IV
    /// back from the first 12 bytes of input and streams the rest, checking the tag once input is
    /// exhausted. (SP 800-38D calls this value the IV, and defines it as a nonce.)
    ///
    /// With `--iv` (hex) or `--iv-file` (raw bytes; hex with --hex-input), the IV is supplied instead: `encrypt` uses it
    /// and writes ONLY `ciphertext || tag`, and `decrypt` reads ONLY that from stdin. The IV MUST
    /// be unique per message under one key (Sec 8), and a repeat is worse here than merely
    /// unwise: it lets an attacker recover the hash subkey (Appendix A). The default takes care of
    /// that; with `--iv` it is on the caller.
    ///
    /// `--aad` (hex) or `--aad-file` (raw bytes; hex with --hex-input) supply the additional authenticated data,
    /// which is covered by the tag but not encrypted; if neither is given, AAD is empty.
    ///
    /// Input may be ANY length: GCM needs no padding.
    ///
    /// WARNING: on `decrypt`, a tag failure may be reported only after plaintext has already been
    /// written to stdout, because this command streams the inline decryptor. A script MUST check
    /// the exit code before trusting anything already written; on failure this command prints
    /// `Error: authentication failed` and exits non-zero.
    ///
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    ARIA128_GCM {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 16-byte ARIA key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 16-byte ARIA key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 12-byte IV in hex. Supplied instead of generated: `encrypt` then writes none and
        /// `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 12-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        /// The additional authenticated data, in hex. Covered by the tag but not encrypted.
        #[arg(long)]
        aad: Option<String>,

        /// A file containing the additional authenticated data (raw bytes; hex with --hex-input).
        /// If both aad and aad_file options are provided, the file will be used.
        #[arg(long)]
        aad_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },
    #[cfg(not(bc_approved_only))]
    /// ARIA-192 in CTR mode (RFC 5794 block cipher; NIST SP 800-38A Sec 6.5 mode), streaming stdin
    /// to stdout.
    ///
    /// See `aria128-ctr` for the nonce convention, input-length rule and warnings; only the key
    /// length differs.
    ARIA192_CTR {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 24-byte ARIA key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 24-byte ARIA key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 12-byte nonce in hex. Supplied instead of generated: `encrypt` then writes no nonce
        /// and `decrypt` reads none. See the nonce paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 12-byte nonce, as raw bytes exactly as they are (no hex
        /// decoding). If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// ARIA-192 in GCM (NIST SP 800-38D), streaming stdin to stdout.
    ///
    /// See `aes128-gcm` for the IV/tag framing, the AAD flags and the warnings; only the key
    /// length differs.
    ARIA192_GCM {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 24-byte ARIA key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 24-byte ARIA key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 12-byte IV in hex. Supplied instead of generated: `encrypt` then writes none and
        /// `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 12-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        /// The additional authenticated data, in hex. Covered by the tag but not encrypted.
        #[arg(long)]
        aad: Option<String>,

        /// A file containing the additional authenticated data (raw bytes; hex with --hex-input).
        /// If both aad and aad_file options are provided, the file will be used.
        #[arg(long)]
        aad_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },
    #[cfg(not(bc_approved_only))]
    /// ARIA-256 in CTR mode (RFC 5794 block cipher; NIST SP 800-38A Sec 6.5 mode), streaming stdin
    /// to stdout.
    ///
    /// See `aria128-ctr` for the nonce convention, input-length rule and warnings; only the key
    /// length differs.
    ARIA256_CTR {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 32-byte ARIA key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 32-byte ARIA key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 12-byte nonce in hex. Supplied instead of generated: `encrypt` then writes no nonce
        /// and `decrypt` reads none. See the nonce paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 12-byte nonce, as raw bytes exactly as they are (no hex
        /// decoding). If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// ARIA-256 in GCM (NIST SP 800-38D), streaming stdin to stdout.
    ///
    /// See `aes128-gcm` for the IV/tag framing, the AAD flags and the warnings; only the key
    /// length differs.
    ARIA256_GCM {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 32-byte ARIA key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 32-byte ARIA key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 12-byte IV in hex. Supplied instead of generated: `encrypt` then writes none and
        /// `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 12-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        /// The additional authenticated data, in hex. Covered by the tag but not encrypted.
        #[arg(long)]
        aad: Option<String>,

        /// A file containing the additional authenticated data (raw bytes; hex with --hex-input).
        /// If both aad and aad_file options are provided, the file will be used.
        #[arg(long)]
        aad_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// SM4 in CBC mode (GB/T 32907-2016 block cipher; NIST SP 800-38A Sec 6.2 mode) with PKCS7
    /// padding, streaming stdin to stdout.
    ///
    /// On `encrypt`, a fresh unpredictable IV is generated and written as the FIRST 16 BYTES of
    /// the output; on `decrypt` it is read back from the first 16 bytes of the input, so the two
    /// compose directly in a pipeline. With `--iv` (hex) or `--iv-file` (raw bytes), the IV is
    /// supplied instead: `encrypt` uses it and writes ONLY the ciphertext, and `decrypt` reads
    /// ONLY ciphertext from stdin.
    ///
    /// Input may be any length: it is padded with PKCS7 to a whole number of 16-byte blocks.
    ///
    /// See `aes128-cbc` for the full IV convention, the padding rule and the warnings; the key
    /// and block are both 16 bytes, as for AES-128.
    SM4_CBC {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 16-byte SM4 key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 16-byte SM4 key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 16-byte IV in hex. Supplied instead of generated: `encrypt` then writes no IV and
        /// `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 16-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// SM4 in CCM mode (NIST SP 800-38C): authenticated encryption of stdin to stdout.
    ///
    /// CCM is an AEAD: it protects both confidentiality and authenticity, and `decrypt` either
    /// writes the plaintext or fails, unlike aes*-cbc/-cfb/-ctr, which cannot detect tampering.
    ///
    /// The output of `encrypt` is `ciphertext || tag` -- SP 800-38C Sec 6.1 step 8's own layout --
    /// so it is `--tag-len` bytes longer than the input, and `decrypt` reads the tag back off the
    /// end. Both directions authenticate `--aad` as well as the payload.
    ///
    /// THE NONCE IS SUPPLIED, NOT GENERATED, and this is the only cipher command here that takes
    /// one. The other modes need an unpredictable IV, so they generate it; CCM needs the nonce to
    /// be UNIQUE but not unpredictable (Sec 5.3: "The nonce is not required to be random"), and a
    /// caller with a message counter can guarantee uniqueness better than a random draw. The nonce
    /// is NOT written to the output, so `decrypt` needs the same `--nonce` as `encrypt`.
    ///
    /// WARNING: never reuse a nonce under one key. For CCM a repeat is worse than for CTR: it
    /// reuses the keystream AND lets an attacker who can replay the nonce flip any chosen bit of
    /// the payload (Appendix B.1). Use a counter, or a random value long enough that a collision is
    /// negligible.
    ///
    /// Nonce length must be 7 to 13 bytes and `--tag-len` one of 4, 6, 8, 10, 12, 14, 16
    /// (Appendix A.1). The two are linked to the payload limit and the forgery bound respectively:
    /// a nonce of n bytes caps the payload at 2^(8*(15-n)) - 1 bytes, so 13 bytes allows only
    /// 64 KiB - 1 while 7 bytes is effectively unlimited; and Sec B.2 says a tag shorter than
    /// 8 bytes "shall not be used without a careful analysis of the risks". A 12-byte nonce with a
    /// 16-byte tag is the usual choice; `--tag-len` defaults to 16, while the nonce must be given.
    ///
    /// UNLIKE EVERY OTHER CIPHER COMMAND HERE, THIS ONE DOES NOT STREAM: it reads all of stdin
    /// before doing any work, so memory use is proportional to the input. That is inherent to CCM,
    /// not a limitation of this implementation -- Sec 3: "CCM is not designed to support partial
    /// processing or stream processing", because Appendix A.2.1 puts the payload length inside the
    /// first block the MAC covers. It does buy one thing: on `decrypt` NO plaintext is written
    /// until the tag has verified, so unlike `ascon-aead128` a non-zero exit leaves nothing to
    /// discard. For large inputs use `ascon-aead128`, which streams. The AAD is read whole as well.
    ///
    /// Input may be any length: CCM pads internally and the payload is not block-aligned.
    ///
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    SM4_CCM {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 16-byte SM4 key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 16-byte SM4 key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The nonce in hex, 7 to 13 bytes. MUST be unique per encryption under a given key.
        #[arg(long, visible_alias = "iv")]
        nonce: Option<String>,

        /// A file containing the nonce, (raw bytes; hex with --hex-input).
        #[arg(long, visible_alias = "iv-file")]
        nonce_file: Option<String>,

        /// Associated data in hex: authenticated but not encrypted. Must match on decrypt.
        #[arg(long)]
        aad: Option<String>,

        /// A file containing the associated data (raw bytes; hex with --hex-input). If both aad and
        /// aad_file options are provided, the file will be used.
        #[arg(long)]
        aad_file: Option<String>,

        /// Tag length in bytes: one of 4, 6, 8, 10, 12, 14, 16. Must match on decrypt.
        #[arg(long, default_value_t = 16, value_parser = ccm_cmd::tag_len_parser())]
        tag_len: usize,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// SM4 in CFB128 mode (GB/T 32907-2016 block cipher; NIST SP 800-38A Sec 6.3 mode), streaming
    /// stdin to stdout.
    ///
    /// The segment size is the full block: draft-ribose-cfrg-sm4-10 calls this SM4-CFB-128. Its
    /// 8-bit variant is a different, non-interoperable mode; use `sm4-cfb8` for that.
    ///
    /// On `encrypt`, a fresh unpredictable IV is generated and written as the FIRST 16 BYTES of
    /// the output; on `decrypt` it is read back from the first 16 bytes of the input. With `--iv`
    /// (hex) or `--iv-file` (raw bytes; hex with --hex-input), the IV is supplied instead and only ciphertext is written
    /// or read. Input may be ANY length: nothing is padded.
    ///
    /// See `aes128-cfb` for the full IV convention, input-length rule and warnings; the key and
    /// block are both 16 bytes, as for AES-128.
    SM4_CFB {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 16-byte SM4 key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 16-byte SM4 key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 16-byte IV in hex. Supplied instead of generated: `encrypt` then writes no IV and
        /// `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 16-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// SM4 in OFB mode (GB/T 32907-2016 block cipher; NIST SP 800-38A Sec 6.4 mode, which
    /// draft-ribose-cfrg-sm4-10 calls SM4-OFB), streaming stdin to stdout.
    ///
    /// The IV is the first 16 bytes of `encrypt`'s output and of `decrypt`'s input, unless `--iv`
    /// or `--iv-file` supplies it, in which case only ciphertext is written or read. Input may be
    /// ANY length: nothing is padded.
    ///
    /// See `aes128-ofb` for the full IV convention, input-length rule and warnings; the key and
    /// block are both 16 bytes, as for AES-128.
    SM4_OFB {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 16-byte SM4 key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 16-byte SM4 key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 16-byte IV in hex. Supplied instead of generated: `encrypt` then writes no IV and
        /// `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 16-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// SM4 in CFB8 mode (GB/T 32907-2016 block cipher; NIST SP 800-38A Sec 6.3 mode, s = 8),
    /// streaming stdin to stdout.
    ///
    /// The segment size is one byte. This is a DIFFERENT, NON-INTEROPERABLE mode from the CFB128 of
    /// `sm4-cfb`: the two ciphertexts agree only on their first byte. It also costs one SM4 call
    /// per byte, sixteen times the work of `sm4-cfb`, so prefer that unless a byte-granular
    /// self-synchronising stream is required or the format demands CFB8.
    ///
    /// On `encrypt`, a fresh unpredictable IV is generated and written as the FIRST 16 BYTES of
    /// the output; on `decrypt` it is read back from the first 16 bytes of the input. With `--iv`
    /// (hex) or `--iv-file` (raw bytes; hex with --hex-input), the IV is supplied instead and only ciphertext is written
    /// or read. Input may be ANY length: nothing is padded.
    ///
    /// See `aes128-cfb8` for the full IV convention, input-length rule and warnings; the key and
    /// block are both 16 bytes, as for AES-128.
    SM4_CFB8 {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 16-byte SM4 key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 16-byte SM4 key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 16-byte IV in hex. Supplied instead of generated: `encrypt` then writes no IV and
        /// `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 16-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// SM4 in CTR mode (GB/T 32907-2016 block cipher; NIST SP 800-38A Sec 6.5 mode), streaming
    /// stdin to stdout.
    ///
    /// The counter block is a 12-byte nonce followed by a 4-byte counter starting at zero, so one
    /// message can be up to 2^32 blocks (64 GiB); past that the command errors rather than
    /// repeating keystream. On `encrypt` the nonce is written as the FIRST 12 BYTES of the output
    /// and on `decrypt` it is read back from there -- 12, not the 16 the other modes write. With
    /// `--iv` (hex) or `--iv-file` (raw bytes), the 12-byte nonce is supplied instead and only
    /// ciphertext is written or read; it MUST then be unique per message under one key.
    ///
    /// See `aes128-ctr` for the full nonce convention, input-length rule and warnings, including
    /// why a repeated nonce is fatal and why CTR is the most malleable mode here; the key and
    /// block are both 16 bytes, as for AES-128.
    SM4_CTR {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 16-byte SM4 key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 16-byte SM4 key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 12-byte nonce in hex. Supplied instead of generated: `encrypt` then writes none
        /// and `decrypt` reads none. See the nonce paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 12-byte nonce, as raw bytes exactly as they are (no hex
        /// decoding). If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// SM4 in GCM (GB/T 32907-2016 block cipher; NIST SP 800-38D mode; RFC 8998 Sec 3.5.1's
    /// AEAD_SM4_GCM), streaming stdin to stdout.
    ///
    /// AUTHENTICATED, unlike the other SM4 modes here: tampering with the ciphertext, the AAD or
    /// the IV is detected rather than merely producing wrong plaintext. The framing is
    /// `aes128-gcm`'s: on `encrypt` a fresh 12-byte IV is written first, the ciphertext follows
    /// and the 16-byte tag comes last; `decrypt` reads the same layout back and checks the tag
    /// once input is exhausted. With `--iv` / `--iv-file` the IV is supplied and not written or
    /// read, and MUST then be unique per message under one key. `--aad` (hex) or `--aad-file`
    /// (raw bytes) supply the additional authenticated data; if neither is given, AAD is empty.
    ///
    /// See `aes128-gcm` for the full contract and the warnings, including that on `decrypt` a tag
    /// failure may be reported only after plaintext has already been written to stdout, so a
    /// script MUST check the exit code; the key and block are both 16 bytes, as for AES-128.
    SM4_GCM {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 16-byte SM4 key in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 16-byte SM4 key (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 12-byte IV in hex. Supplied instead of generated: `encrypt` then writes none and
        /// `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 12-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        /// The additional authenticated data, in hex. Covered by the tag but not encrypted.
        #[arg(long)]
        aad: Option<String>,

        /// A file containing the additional authenticated data (raw bytes; hex with --hex-input).
        /// If both aad and aad_file options are provided, the file will be used.
        #[arg(long)]
        aad_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// Triple DES (three-key TDEA, NIST SP 800-67 Rev 2) in CBC mode (SP 800-38A Sec 6.2) with
    /// PKCS7 padding, streaming stdin to stdout. LEGACY: NIST disallows TDEA for encryption after
    /// 2023 (SP 800-131A Rev 2); this exists for data and protocols that still depend on it.
    ///
    /// On `encrypt`, a fresh unpredictable IV is generated and written as the FIRST 8 BYTES of the
    /// output; on `decrypt` it is read back from the first 8 bytes of the input, so the two compose
    /// directly in a pipeline. With `--iv` (hex) or `--iv-file` (raw bytes; hex with --hex-input), the IV is supplied
    /// instead: `encrypt` uses it and writes ONLY the ciphertext, and `decrypt` reads ONLY
    /// ciphertext from stdin, as for `aes128-cbc`.
    ///
    /// Input may be any length: it is padded with PKCS7 to a whole number of 8-byte blocks, so the
    /// ciphertext after the IV is 1 to 8 bytes longer than the plaintext, and `decrypt` rejects a
    /// ciphertext whose padding is malformed.
    ///
    /// The key is 24 bytes, KEY1 || KEY2 || KEY3, with three distinct component keys none of which
    /// is a weak DES key (SP 800-67 Rev 2 Sec 3.1 and 3.3.2). Two-key TDEA decrypts through the
    /// `tdes2-*` commands.
    ///
    /// WARNING: CBC provides confidentiality only. It does not detect tampering, and neither the
    /// ciphertext nor the IV is authenticated. Do not decrypt data you have not authenticated
    /// separately. One key bundle must not encrypt more than 2^20 blocks (8 MiB) in total:
    /// `encrypt` refuses longer input, and counting across invocations is the caller's.
    ///
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    TDES_CBC {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 24-byte TDES key bundle in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 24-byte TDES key bundle (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 8-byte IV in hex. Supplied instead of generated: `encrypt` then writes no IV and
        /// `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 8-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// Triple DES (three-key TDEA) in CFB64 mode (SP 800-38A Sec 6.3, segment = block), streaming
    /// stdin to stdout. LEGACY: see `tdes-cbc`.
    ///
    /// The segment size is the full 8-byte block, i.e. CFB64. SP 800-38A's 8-bit CFB is a
    /// different, non-interoperable mode; use `tdes-cfb8` for that.
    ///
    /// On `encrypt`, a fresh unpredictable IV is generated and written as the FIRST 8 BYTES of the
    /// output; on `decrypt` it is read back from the first 8 bytes of the input. With `--iv` (hex)
    /// or `--iv-file` (raw bytes; hex with --hex-input), the IV is supplied instead and only ciphertext is written or
    /// read.
    ///
    /// Input may be ANY length: CFB is a stream cipher, so nothing is padded and the ciphertext is
    /// exactly as long as the plaintext.
    ///
    /// See `tdes-cbc` for the key format and the warnings, which apply unchanged.
    TDES_CFB {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 24-byte TDES key bundle in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 24-byte TDES key bundle (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 8-byte IV in hex. Supplied instead of generated: `encrypt` then writes no IV and
        /// `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 8-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// Triple DES (three-key TDEA) in OFB mode (SP 800-38A Sec 6.4), streaming stdin to stdout.
    /// LEGACY: see `tdes-cbc`.
    ///
    /// On `encrypt`, a fresh random IV is generated and written as the FIRST 8 BYTES of the output;
    /// on `decrypt` it is read back from the first 8 bytes of the input. With `--iv` (hex) or
    /// `--iv-file` (raw bytes; hex with --hex-input), the IV is supplied instead and only
    /// ciphertext is written or read; it must then never be reused under the key.
    ///
    /// Input may be ANY length: OFB is a stream cipher, so nothing is padded and the ciphertext is
    /// exactly as long as the plaintext.
    ///
    /// See `tdes-cbc` for the key format and the warnings, which apply unchanged.
    TDES_OFB {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 24-byte TDES key bundle in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 24-byte TDES key bundle (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 8-byte IV in hex. Supplied instead of generated: `encrypt` then writes no IV and
        /// `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 8-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// Triple DES (three-key TDEA) in CFB8 mode (SP 800-38A Sec 6.3, s = 8), streaming stdin to
    /// stdout. LEGACY: see `tdes-cbc`.
    ///
    /// CFB8 is a DIFFERENT mode from `tdes-cfb`, not a variant: the two ciphertexts agree only on
    /// their first byte. It also costs one TDES call per byte, eight times the work of `tdes-cfb`,
    /// so prefer that unless a byte-granular mode is specifically required. That is also why
    /// `encrypt` here refuses input past 2^20 bytes (1 MiB): the SP 800-67 Rev 2 Sec 3.4 bound
    /// counts the blocks TDEA processes, one per byte in this mode.
    ///
    /// See `tdes-cfb` for the IV convention and input-length rule, and `tdes-cbc` for the key
    /// format and the warnings, which apply unchanged.
    TDES_CFB8 {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 24-byte TDES key bundle in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 24-byte TDES key bundle (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 8-byte IV in hex. Supplied instead of generated: `encrypt` then writes no IV and
        /// `decrypt` reads none. See the IV paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 8-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// Triple DES (three-key TDEA) in CTR mode (SP 800-38A Sec 6.5, TDEA per its Appendix E),
    /// streaming stdin to stdout. LEGACY: see `tdes-cbc`.
    /// On `encrypt`, a fresh 6-BYTE NONCE is generated and written as the first 6 bytes of the
    /// output; on `decrypt` it is read back from the first 6 bytes of the input. With `--iv` (hex)
    /// or `--iv-file` (raw bytes; hex with --hex-input), the nonce is supplied instead and only
    /// ciphertext is written or read; it MUST then be unique per message under one key bundle. The
    /// remaining 2 bytes of the 8-byte counter block are the counter, so a single message is
    /// limited to 65 536 blocks (512 KiB); longer input fails rather than repeating a counter
    /// block.
    ///
    /// Input may be any length up to that limit: CTR is a stream cipher, so nothing is padded and
    /// the ciphertext is exactly as long as the plaintext.
    ///
    /// WARNING: CTR provides confidentiality only, and is the most malleable of the modes here: a
    /// flipped ciphertext bit flips exactly the corresponding plaintext bit. A repeated nonce under
    /// one key is fatal, and the nonce is only 48 bits, so the number of messages under one key
    /// bundle must stay small. See `tdes-cbc` for the key format and the other warnings.
    TDES_CTR {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 24-byte TDES key bundle in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 24-byte TDES key bundle (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 6-byte nonce in hex. Supplied instead of generated: `encrypt` then writes none
        /// and `decrypt` reads none. See the nonce paragraph above.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 6-byte nonce (raw bytes; hex with --hex-input). If both iv and
        /// iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// Triple DES (three-key TDEA) in ECB mode (SP 800-38A Sec 6.1), streaming stdin to stdout.
    /// LEGACY: see `tdes-cbc`.
    ///
    /// WARNING: ECB is NOT a confidentiality mode for data. Under a given key every plaintext
    /// block maps to the same ciphertext block, so equal blocks stay visibly equal, the same input
    /// always gives the same output, and blocks can be reordered, repeated or removed undetectably.
    /// This command exists for interoperability with systems that require ECB and for test
    /// vectors.
    ///
    /// There is NO IV: nothing is prepended on `encrypt` and nothing is consumed on `decrypt`, so
    /// the output is exactly as long as the input.
    ///
    /// Input must be a whole number of 8-byte blocks: this command is block-aligned and applies no
    /// padding, so unaligned input is rejected rather than padded.
    ///
    /// See `tdes-cbc` for the key format.
    TDES_ECB {
        #[arg(short, long)]
        direction: CipherDirection,

        /// The 24-byte TDES key bundle in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 24-byte TDES key bundle (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// Two-key Triple DES (2TDEA, Key3 = Key1) in CBC mode, DECRYPTION ONLY, streaming stdin to
    /// stdout. NIST SP 800-131A Rev 2 Table 1 disallows two-key TDEA for encryption and allows
    /// decryption for legacy use, so `encrypt` does not exist for this command. That is a guard
    /// against accidental encryption: `tdes2-cfb`, `tdes2-ofb` and `tdes2-ctr` decryption are the
    /// forward cipher, which a determined caller can turn into encryption, so a deployment that must rule
    /// that out should expose only `tdes2-cbc` and `tdes2-ecb`.
    ///
    /// The first 8 bytes of input are the IV, as the `tdes-cbc decrypt` convention, unless `--iv`
    /// or `--iv-file` supplies it; the rest is PKCS7-padded ciphertext, as `tdes-cbc` writes it.
    ///
    /// The key is 16 bytes, KEY1 || KEY2, with two distinct component keys neither of which is a
    /// weak DES key (SP 800-67 Rev 2 Sec 3.1 and 3.3.2).
    ///
    /// Note: in production uses, secrets should not be passed on the command-line because they get
    /// logged in shell history. Use the file-based input instead.
    TDES2_CBC {
        #[arg(short = 'd', long = "direction")]
        action: DecryptOnlyAction,

        /// The 16-byte two-key TDES bundle in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 16-byte two-key TDES bundle (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 8-byte IV in hex. Supplied instead of read from the input, which is then
        /// ciphertext only.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 8-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// Two-key Triple DES (2TDEA) in CFB64 mode, DECRYPTION ONLY. See `tdes2-cbc` for why there is
    /// no `encrypt`, and `tdes-cfb` for the IV convention (first 8 bytes of input, or `--iv`) and
    /// the any-length input rule.
    TDES2_CFB {
        #[arg(short = 'd', long = "direction")]
        action: DecryptOnlyAction,

        /// The 16-byte two-key TDES bundle in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 16-byte two-key TDES bundle (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 8-byte IV in hex. Supplied instead of read from the input, which is then
        /// ciphertext only.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 8-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// Two-key Triple DES (2TDEA) in OFB mode, DECRYPTION ONLY. See `tdes2-cbc` for why there is no
    /// `encrypt`, and `tdes-ofb` for the IV convention (first 8 bytes of input, or `--iv`) and the
    /// any-length input rule.
    TDES2_OFB {
        #[arg(short = 'd', long = "direction")]
        action: DecryptOnlyAction,

        /// The 16-byte two-key TDES bundle in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 16-byte two-key TDES bundle (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 8-byte IV in hex. Supplied instead of read from the input, which is then
        /// ciphertext only.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 8-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// Two-key Triple DES (2TDEA) in CFB8 mode, DECRYPTION ONLY. See `tdes2-cbc` for why there is
    /// no `encrypt`, and `tdes-cfb8` for the IV convention and the difference from CFB64.
    TDES2_CFB8 {
        #[arg(short = 'd', long = "direction")]
        action: DecryptOnlyAction,

        /// The 16-byte two-key TDES bundle in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 16-byte two-key TDES bundle (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 8-byte IV in hex. Supplied instead of read from the input, which is then
        /// ciphertext only.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 8-byte IV, (raw bytes; hex with --hex-input).
        /// If both iv and iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// Two-key Triple DES (2TDEA) in CTR mode, DECRYPTION ONLY. See `tdes2-cbc` for why there is
    /// no `encrypt`, and `tdes-ctr` for the nonce convention (first 6 bytes of input, or `--iv`)
    /// and the 512 KiB per-message limit.
    TDES2_CTR {
        #[arg(short = 'd', long = "direction")]
        action: DecryptOnlyAction,

        /// The 16-byte two-key TDES bundle in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 16-byte two-key TDES bundle (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        /// The 6-byte nonce in hex. Supplied instead of read from the input, which is then
        /// ciphertext only.
        #[arg(long, visible_alias = "nonce")]
        iv: Option<String>,

        /// A file containing the 6-byte nonce (raw bytes; hex with --hex-input). If both iv and
        /// iv_file options are provided, the file will be used.
        #[arg(long, visible_alias = "nonce-file")]
        iv_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// Two-key Triple DES (2TDEA) in ECB mode, DECRYPTION ONLY. See `tdes2-cbc` for why there is
    /// no `encrypt`, and `tdes-ecb` for the ECB warning: no IV, input a whole number of 8-byte
    /// blocks, no unpadding.
    TDES2_ECB {
        #[arg(short = 'd', long = "direction")]
        action: DecryptOnlyAction,

        /// The 16-byte two-key TDES bundle in hex.
        /// The `key_file` option is preferred to avoid leaving key material in command history.
        #[arg(long)]
        key: Option<String>,

        /// A file containing the 16-byte two-key TDES bundle (raw bytes; hex with --hex-input).
        /// If both key and key_file options are provided, the file will be used.
        #[arg(short, long)]
        key_file: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// Perform TupleHash128 (NIST SP 800-185 Sec 5) over a tuple of strings. The tuple is given
    /// by repeated --element flags, each in hex; with none, stdin is hashed as a single element.
    /// The boundaries between elements are part of the hash.
    TUPLEHASH128 {
        /// Length of the output in bytes.
        length: usize,

        #[arg(short = 'e', long = "element")]
        /// A tuple element, in hex. Repeat for each element, in order.
        elements: Vec<String>,

        #[arg(short = 's', long)]
        /// Customization string S, as the characters given.
        customization: Option<String>,

        #[arg(long)]
        /// Customization string S in hex, for bytes that are not text.
        customization_hex: Option<String>,

        #[arg(short)]
        /// Output the hashes in hex format.
        x: bool,
    },

    /// Perform TupleHash256 (NIST SP 800-185 Sec 5). See tuplehash128.
    TUPLEHASH256 {
        /// Length of the output in bytes.
        length: usize,

        #[arg(short = 'e', long = "element")]
        /// A tuple element, in hex. Repeat for each element, in order.
        elements: Vec<String>,

        #[arg(short = 's', long)]
        /// Customization string S, as the characters given.
        customization: Option<String>,

        #[arg(long)]
        /// Customization string S in hex, for bytes that are not text.
        customization_hex: Option<String>,

        #[arg(short)]
        /// Output the hashes in hex format.
        x: bool,
    },

    /// Perform TupleHashXOF128 (NIST SP 800-185 Sec 5.3.1): TupleHash as a XOF, with the
    /// output length not bound in. See tuplehash128 for the tuple.
    TUPLEHASHXOF128 {
        /// Length of the output in bytes.
        length: usize,

        #[arg(short = 'e', long = "element")]
        /// A tuple element, in hex. Repeat for each element, in order.
        elements: Vec<String>,

        #[arg(short = 's', long)]
        /// Customization string S, as the characters given.
        customization: Option<String>,

        #[arg(long)]
        /// Customization string S in hex, for bytes that are not text.
        customization_hex: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    /// Perform TupleHashXOF256 (NIST SP 800-185 Sec 5.3.1): TupleHash as a XOF, with the
    /// output length not bound in. See tuplehash128 for the tuple.
    TUPLEHASHXOF256 {
        /// Length of the output in bytes.
        length: usize,

        #[arg(short = 'e', long = "element")]
        /// A tuple element, in hex. Repeat for each element, in order.
        elements: Vec<String>,

        #[arg(short = 's', long)]
        /// Customization string S, as the characters given.
        customization: Option<String>,

        #[arg(long)]
        /// Customization string S in hex, for bytes that are not text.
        customization_hex: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// Shamir's threshold secret sharing as OASIS SAM Threshold Sharing Schemes v1.0 specifies it
    /// (TSS1), over GF(2^8) modulo x^8 + x^4 + x^3 + x + 1 (its polynomial 011B, AES's).
    ///
    /// `split` reads a secret of up to 65,534 bytes from stdin and writes one share to each FILE,
    /// with the IDs 1, 2, ... in the order the files are named: any THRESHOLD of the shares
    /// recombine to the secret, and fewer reveal nothing of it but its length. The files must not
    /// exist yet; on Unix they are created readable by their owner only. `recombine` reads the
    /// first THRESHOLD of the FILEs, in any order, and writes the secret to stdout.
    ///
    /// A share is its ID byte followed by one byte per byte of the secret, raw, or hex with -x;
    /// share files and a secret in hex are read with --hex-input. A share carries no integrity:
    /// an altered share, or the wrong threshold or polynomial, recombines to the wrong bytes with
    /// no error.
    TSS1_011B {
        action: TSS1Action,

        #[arg(short, long)]
        /// How many of the shares recombine to the secret, from 1 to 255.
        threshold: u8,

        #[arg(required = true)]
        /// The share files: written by split, read by recombine.
        files: Vec<String>,

        #[arg(short)]
        /// Write the shares (split) or the secret (recombine) in hex.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// TSS1 over GF(2^8) modulo x^8 + x^4 + x^3 + x^2 + 1 (polynomial 011D, the RSA BSAFE
    /// SDKs'). See tss1-011b.
    TSS1_011D {
        action: TSS1Action,

        #[arg(short, long)]
        /// How many of the shares recombine to the secret, from 1 to 255.
        threshold: u8,

        #[arg(required = true)]
        /// The share files: written by split, read by recombine.
        files: Vec<String>,

        #[arg(short)]
        /// Write the shares (split) or the secret (recombine) in hex.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// The Ed25519 signature algorithm (RFC 8032 Section 5.1). Signatures are deterministic, and
    /// there is no context. The whole message is read from stdin and held before it is signed or
    /// verified: Ed25519 hashes it twice, so it cannot be streamed. See ed25519ph for a message
    /// too large to hold.
    Ed25519 {
        action: Ed25519Action,

        #[arg(long)]
        /// The private key file (32 bytes; raw bytes; hex with --hex-input) for pk-from-sk, check-consistency and sign; stdin if absent, except for sign
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input) for check-consistency and verify
        pkfile: Option<String>,

        #[arg(long)]
        /// The signature value file (raw bytes; hex with --hex-input) for verifying
        sigfile: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// The Ed25519ph signature algorithm (RFC 8032 Section 5.1), which signs the SHA-512 digest
    /// of the message, streamed from stdin, under an optional context. It uses the keys of
    /// ed25519, whose keygen, pk-from-sk and check-consistency are the same; the signatures of
    /// the two do not verify as each other's. RFC 8032 Section 8.5 advises against the prehashed
    /// variants: use ed25519 where the message can be held.
    Ed25519ph {
        action: Ed25519Action,

        #[arg(long)]
        /// The file containing the context string (at most 255 bytes; raw bytes; hex with --hex-input) for signing or verifying
        ctxfile: Option<String>,

        #[arg(long)]
        /// The private key file (32 bytes; raw bytes; hex with --hex-input) for pk-from-sk, check-consistency and sign; stdin if absent, except for sign
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input) for check-consistency and verify
        pkfile: Option<String>,

        #[arg(long)]
        /// The signature value file (raw bytes; hex with --hex-input) for verifying
        sigfile: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// The X25519 key agreement algorithm (RFC 7748), and the DHKEM(X25519, HKDF-SHA256) key
    /// encapsulation built on it (RFC 9180).
    X25519 {
        action: x25519_cmd::X25519Action,

        #[arg(long)]
        /// The private key file (binary, or hex under --hex-input) for pk-from-sk, check-consistency, agree and decaps; stdin if absent where allowed
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (binary, or hex under --hex-input) for check-consistency, agree and encaps
        pkfile: Option<String>,

        #[arg(long)]
        /// The ciphertext file (binary, or hex under --hex-input): written by encaps, read by decaps.
        ctfile: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// A TLS 1.3 client (RFC 9846): connects, authenticates the server under the trust
    /// anchors given, then sends stdin to it and writes what it sends to stdout. The end
    /// of stdin closes this side; the command ends when the server has closed its own.
    #[command(name = "tls-client")]
    TLSClient(tls_cmd::TLSClientArgs),

    #[cfg(not(bc_approved_only))]
    /// A TLS 1.3 server (RFC 9846) for one connection, or --accept of them in turn: sends
    /// stdin to the client and writes what the client sends to stdout. The end of stdin
    /// closes this side; a connection ends when the client has closed its own.
    #[command(name = "tls-server")]
    TLSServer(tls_cmd::TLSServerArgs),

    #[cfg(not(bc_approved_only))]
    /// The X448 key agreement algorithm (RFC 7748), and the DHKEM(X448, HKDF-SHA512) key
    /// encapsulation built on it (RFC 9180).
    X448 {
        action: x448_cmd::X448Action,

        #[arg(long)]
        /// The private key file (binary, or hex under --hex-input) for pk-from-sk, check-consistency, agree and decaps; stdin if absent where allowed
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (binary, or hex under --hex-input) for check-consistency, agree and encaps
        pkfile: Option<String>,

        #[arg(long)]
        /// The ciphertext file (binary, or hex under --hex-input): written by encaps, read by decaps.
        ctfile: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// The Ed448 signature algorithm (RFC 8032 Section 5.2), under an optional context.
    /// Signatures are deterministic. The whole message is read from stdin and held before it is
    /// signed or verified: Ed448 hashes it twice, so it cannot be streamed. See ed448ph for a
    /// message too large to hold.
    Ed448 {
        action: Ed448Action,

        #[arg(long)]
        /// The file containing the context string (at most 255 bytes; raw bytes; hex with --hex-input) for signing or verifying
        ctxfile: Option<String>,

        #[arg(long)]
        /// The private key file (57 bytes; raw bytes; hex with --hex-input) for pk-from-sk, check-consistency and sign; stdin if absent, except for sign
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input) for check-consistency and verify
        pkfile: Option<String>,

        #[arg(long)]
        /// The signature value file (raw bytes; hex with --hex-input) for verifying
        sigfile: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },

    #[cfg(not(bc_approved_only))]
    /// The Ed448ph signature algorithm (RFC 8032 Section 5.2), which signs the first 64 bytes of
    /// SHAKE256 of the message, streamed from stdin, under an optional context. It uses the keys
    /// of ed448, whose keygen, pk-from-sk and check-consistency are the same; the signatures of
    /// the two do not verify as each other's. RFC 8032 Section 8.5 advises against the prehashed
    /// variants: use ed448 where the message can be held.
    Ed448ph {
        action: Ed448Action,

        #[arg(long)]
        /// The file containing the context string (at most 255 bytes; raw bytes; hex with --hex-input) for signing or verifying
        ctxfile: Option<String>,

        #[arg(long)]
        /// The private key file (57 bytes; raw bytes; hex with --hex-input) for pk-from-sk, check-consistency and sign; stdin if absent, except for sign
        skfile: Option<String>,

        #[arg(long)]
        /// The public key file (raw bytes; hex with --hex-input) for check-consistency and verify
        pkfile: Option<String>,

        #[arg(long)]
        /// The signature value file (raw bytes; hex with --hex-input) for verifying
        sigfile: Option<String>,

        #[arg(short)]
        /// Output in hex format.
        x: bool,
    },
    /// Runs every FIPS 140-3 algorithm self-test (CAST) and prints each self-test's status, one
    /// `<algorithm>: <status>` line each, and `software integrity: not compiled in` in a binary
    /// built without that test; exits with status 3 if any fails. Every invocation runs the
    /// software integrity test at startup, where the binary has it, and each CAST only when a
    /// command first uses its algorithm.
    #[cfg(any(feature = "fips", bc_approved_only))]
    FipsSelfTest,
    /// Prints the FIPS module table (one `<package> <HMAC>` line per crate of the module), the
    /// `module-hmac` line, one `external <package> <version> <checksum>` line per crate from
    /// crates.io in the module, and the toolchain record, for comparison with the Security Policy
    /// and with dev_scripts/fips_module_hmac.py; then one `self-test <algorithm>: <status>` line
    /// per self-test, with its status in this invocation; then `program.approved-mode on` if this
    /// is the approved-mode `bc-rust-fips`, which offers only the approved services, or `off`.
    /// After a failed self-test it still prints the lines that need no service of the module,
    /// with every status `Failed` and no module HMAC, and exits with status 3.
    #[cfg(any(feature = "fips", bc_approved_only))]
    FipsInfo,
}

pub(crate) fn dispatch(subcommands: &Option<Subcommands>) -> Result<(), CliError> {
    match subcommands {
        Some(Subcommands::AES128_CBC { direction, key, key_file, iv, iv_file, x }) => {
            cbc_cmd::cbc_cmd::<AES128Internal, 16>(
                direction, key, key_file, iv, iv_file, *x, "AES-128",
            )?;
        }
        Some(Subcommands::AES128_CBC_CS1 { direction, key, key_file, iv, iv_file, x }) => {
            cbc_cs_cmd::cbc_cs_cmd::<AES128Internal, CS1, 16>(
                direction, key, key_file, iv, iv_file, *x, "AES-128",
            )?;
        }
        Some(Subcommands::AES128_CBC_CS2 { direction, key, key_file, iv, iv_file, x }) => {
            cbc_cs_cmd::cbc_cs_cmd::<AES128Internal, CS2, 16>(
                direction, key, key_file, iv, iv_file, *x, "AES-128",
            )?;
        }
        Some(Subcommands::AES128_CBC_CS3 { direction, key, key_file, iv, iv_file, x }) => {
            cbc_cs_cmd::cbc_cs_cmd::<AES128Internal, CS3, 16>(
                direction, key, key_file, iv, iv_file, *x, "AES-128",
            )?;
        }
        Some(Subcommands::AES128_CCM {
            direction,
            key,
            key_file,
            nonce,
            nonce_file,
            aad,
            aad_file,
            tag_len,
            x,
        }) => {
            ccm_cmd::ccm_cmd::<AES128Internal, 16>(
                direction, key, key_file, nonce, nonce_file, aad, aad_file, *tag_len, *x, "AES-128",
            )?;
        }
        Some(Subcommands::AES128_CFB { direction, key, key_file, iv, iv_file, x }) => {
            cfb_cmd::cfb_cmd::<AES128Internal, 16>(
                direction, key, key_file, iv, iv_file, *x, "AES-128",
            )?;
        }
        Some(Subcommands::AES128_OFB { direction, key, key_file, iv, iv_file, x }) => {
            ofb_cmd::ofb_cmd::<AES128Internal, 16>(
                direction, key, key_file, iv, iv_file, *x, "AES-128",
            )?;
        }
        Some(Subcommands::AES128_CFB8 { direction, key, key_file, iv, iv_file, x }) => {
            cfb8_cmd::cfb8_cmd::<AES128Internal, 16>(
                direction, key, key_file, iv, iv_file, *x, "AES-128",
            )?;
        }
        Some(Subcommands::AES128_CTR { direction, key, key_file, iv, iv_file, x }) => {
            ctr_cmd::ctr_cmd::<AES128Internal, 16>(
                direction, key, key_file, iv, iv_file, *x, "AES-128",
            )?;
        }
        Some(Subcommands::AES128_ECB { direction, key, key_file, x }) => {
            ecb_cmd::ecb_cmd::<AES128Internal, 16>(direction, key, key_file, *x, "AES-128")?;
        }
        Some(Subcommands::AES128_GCM {
            direction,
            key,
            key_file,
            iv,
            iv_file,
            aad,
            aad_file,
            x,
        }) => {
            gcm_cmd::gcm_cmd::<AES128Internal, 16>(
                direction, key, key_file, iv, iv_file, aad, aad_file, *x, "AES-128",
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::AES128_GCM_SIV {
            direction,
            key,
            key_file,
            nonce,
            nonce_file,
            aad,
            aad_file,
            x,
        }) => {
            gcm_siv_cmd::gcm_siv_cmd::<AES_GCM_SIV_128_Key, 16>(
                direction, key, key_file, nonce, nonce_file, aad, aad_file, *x, "AES-128",
            )?;
        }
        Some(Subcommands::AES192_CBC { direction, key, key_file, iv, iv_file, x }) => {
            cbc_cmd::cbc_cmd::<AES192Internal, 24>(
                direction, key, key_file, iv, iv_file, *x, "AES-192",
            )?;
        }
        Some(Subcommands::AES192_CBC_CS1 { direction, key, key_file, iv, iv_file, x }) => {
            cbc_cs_cmd::cbc_cs_cmd::<AES192Internal, CS1, 24>(
                direction, key, key_file, iv, iv_file, *x, "AES-192",
            )?;
        }
        Some(Subcommands::AES192_CBC_CS2 { direction, key, key_file, iv, iv_file, x }) => {
            cbc_cs_cmd::cbc_cs_cmd::<AES192Internal, CS2, 24>(
                direction, key, key_file, iv, iv_file, *x, "AES-192",
            )?;
        }
        Some(Subcommands::AES192_CBC_CS3 { direction, key, key_file, iv, iv_file, x }) => {
            cbc_cs_cmd::cbc_cs_cmd::<AES192Internal, CS3, 24>(
                direction, key, key_file, iv, iv_file, *x, "AES-192",
            )?;
        }
        Some(Subcommands::AES192_CCM {
            direction,
            key,
            key_file,
            nonce,
            nonce_file,
            aad,
            aad_file,
            tag_len,
            x,
        }) => {
            ccm_cmd::ccm_cmd::<AES192Internal, 24>(
                direction, key, key_file, nonce, nonce_file, aad, aad_file, *tag_len, *x, "AES-192",
            )?;
        }
        Some(Subcommands::AES192_CFB { direction, key, key_file, iv, iv_file, x }) => {
            cfb_cmd::cfb_cmd::<AES192Internal, 24>(
                direction, key, key_file, iv, iv_file, *x, "AES-192",
            )?;
        }
        Some(Subcommands::AES192_OFB { direction, key, key_file, iv, iv_file, x }) => {
            ofb_cmd::ofb_cmd::<AES192Internal, 24>(
                direction, key, key_file, iv, iv_file, *x, "AES-192",
            )?;
        }
        Some(Subcommands::AES192_CFB8 { direction, key, key_file, iv, iv_file, x }) => {
            cfb8_cmd::cfb8_cmd::<AES192Internal, 24>(
                direction, key, key_file, iv, iv_file, *x, "AES-192",
            )?;
        }
        Some(Subcommands::AES192_CTR { direction, key, key_file, iv, iv_file, x }) => {
            ctr_cmd::ctr_cmd::<AES192Internal, 24>(
                direction, key, key_file, iv, iv_file, *x, "AES-192",
            )?;
        }
        Some(Subcommands::AES192_ECB { direction, key, key_file, x }) => {
            ecb_cmd::ecb_cmd::<AES192Internal, 24>(direction, key, key_file, *x, "AES-192")?;
        }
        Some(Subcommands::AES192_GCM {
            direction,
            key,
            key_file,
            iv,
            iv_file,
            aad,
            aad_file,
            x,
        }) => {
            gcm_cmd::gcm_cmd::<AES192Internal, 24>(
                direction, key, key_file, iv, iv_file, aad, aad_file, *x, "AES-192",
            )?;
        }
        Some(Subcommands::AES256_CBC { direction, key, key_file, iv, iv_file, x }) => {
            cbc_cmd::cbc_cmd::<AES256Internal, 32>(
                direction, key, key_file, iv, iv_file, *x, "AES-256",
            )?;
        }
        Some(Subcommands::AES256_CBC_CS1 { direction, key, key_file, iv, iv_file, x }) => {
            cbc_cs_cmd::cbc_cs_cmd::<AES256Internal, CS1, 32>(
                direction, key, key_file, iv, iv_file, *x, "AES-256",
            )?;
        }
        Some(Subcommands::AES256_CBC_CS2 { direction, key, key_file, iv, iv_file, x }) => {
            cbc_cs_cmd::cbc_cs_cmd::<AES256Internal, CS2, 32>(
                direction, key, key_file, iv, iv_file, *x, "AES-256",
            )?;
        }
        Some(Subcommands::AES256_CBC_CS3 { direction, key, key_file, iv, iv_file, x }) => {
            cbc_cs_cmd::cbc_cs_cmd::<AES256Internal, CS3, 32>(
                direction, key, key_file, iv, iv_file, *x, "AES-256",
            )?;
        }
        Some(Subcommands::AES256_CCM {
            direction,
            key,
            key_file,
            nonce,
            nonce_file,
            aad,
            aad_file,
            tag_len,
            x,
        }) => {
            ccm_cmd::ccm_cmd::<AES256Internal, 32>(
                direction, key, key_file, nonce, nonce_file, aad, aad_file, *tag_len, *x, "AES-256",
            )?;
        }
        Some(Subcommands::AES256_CFB { direction, key, key_file, iv, iv_file, x }) => {
            cfb_cmd::cfb_cmd::<AES256Internal, 32>(
                direction, key, key_file, iv, iv_file, *x, "AES-256",
            )?;
        }
        Some(Subcommands::AES256_OFB { direction, key, key_file, iv, iv_file, x }) => {
            ofb_cmd::ofb_cmd::<AES256Internal, 32>(
                direction, key, key_file, iv, iv_file, *x, "AES-256",
            )?;
        }
        Some(Subcommands::AES256_CFB8 { direction, key, key_file, iv, iv_file, x }) => {
            cfb8_cmd::cfb8_cmd::<AES256Internal, 32>(
                direction, key, key_file, iv, iv_file, *x, "AES-256",
            )?;
        }
        Some(Subcommands::AES256_CTR { direction, key, key_file, iv, iv_file, x }) => {
            ctr_cmd::ctr_cmd::<AES256Internal, 32>(
                direction, key, key_file, iv, iv_file, *x, "AES-256",
            )?;
        }
        Some(Subcommands::AES256_ECB { direction, key, key_file, x }) => {
            ecb_cmd::ecb_cmd::<AES256Internal, 32>(direction, key, key_file, *x, "AES-256")?;
        }
        Some(Subcommands::AES256_GCM {
            direction,
            key,
            key_file,
            iv,
            iv_file,
            aad,
            aad_file,
            x,
        }) => {
            gcm_cmd::gcm_cmd::<AES256Internal, 32>(
                direction, key, key_file, iv, iv_file, aad, aad_file, *x, "AES-256",
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::AES256_GCM_SIV {
            direction,
            key,
            key_file,
            nonce,
            nonce_file,
            aad,
            aad_file,
            x,
        }) => {
            gcm_siv_cmd::gcm_siv_cmd::<AES_GCM_SIV_256_Key, 32>(
                direction, key, key_file, nonce, nonce_file, aad, aad_file, *x, "AES-256",
            )?;
        }
        Some(Subcommands::AsconAEAD128 {
            key,
            key_file,
            nonce,
            nonce_file,
            aad,
            aad_file,
            direction,
            x,
        }) => {
            let decrypt = matches!(direction, CipherDirection::Decrypt);
            ascon_cmd::aead128_cmd(key, key_file, nonce, nonce_file, aad, aad_file, decrypt, *x)?;
        }
        Some(Subcommands::AsconCXOF128 { length, customization, customization_hex, x }) => {
            let s = sha3_cmd::load_customization(customization, customization_hex)?;
            ascon_cmd::cxof128_cmd(&s, *length, *x)?;
        }
        Some(Subcommands::AsconHash256 { x }) => {
            ascon_cmd::hash256_cmd(*x)?;
        }
        Some(Subcommands::AsconXOF128 { length, x }) => {
            ascon_cmd::xof128_cmd(*length, *x)?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::Base64Decode) => {
            encoders_cmd::base64_decode_cmd()?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::Base64Encode) => {
            encoders_cmd::base64_encode_cmd()?;
        }
        Some(Subcommands::ECDSA_P256 { action, skfile, pkfile, sigfile, x, deterministic }) => {
            ecdsa_cmd::ecdsa_p256_cmd(action, skfile, pkfile, sigfile, *x, *deterministic)?;
        }
        Some(Subcommands::ECDSA_P384 { action, skfile, pkfile, sigfile, x, deterministic }) => {
            ecdsa_cmd::ecdsa_p384_cmd(action, skfile, pkfile, sigfile, *x, *deterministic)?;
        }
        Some(Subcommands::ECDSA_P521 { action, skfile, pkfile, sigfile, x, deterministic }) => {
            ecdsa_cmd::ecdsa_p521_cmd(action, skfile, pkfile, sigfile, *x, *deterministic)?;
        }
        Some(Subcommands::ECDSA_SECP256K1 {
            action,
            skfile,
            pkfile,
            sigfile,
            x,
            deterministic,
        }) => {
            ecdsa_cmd::ecdsa_secp256k1_cmd(action, skfile, pkfile, sigfile, *x, *deterministic)?;
        }
        Some(Subcommands::ECDSA_BP256R1 { action, skfile, pkfile, sigfile, x, deterministic }) => {
            ecdsa_cmd::ecdsa_bp256r1_cmd(action, skfile, pkfile, sigfile, *x, *deterministic)?;
        }
        Some(Subcommands::ECDSA_BP384R1 { action, skfile, pkfile, sigfile, x, deterministic }) => {
            ecdsa_cmd::ecdsa_bp384r1_cmd(action, skfile, pkfile, sigfile, *x, *deterministic)?;
        }
        Some(Subcommands::ECDSA_BP512R1 { action, skfile, pkfile, sigfile, x, deterministic }) => {
            ecdsa_cmd::ecdsa_bp512r1_cmd(action, skfile, pkfile, sigfile, *x, *deterministic)?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::ECCDH_P256 { action, skfile, pkfile, ctfile, x }) => {
            eccdh_cmd::eccdh_p256_cmd(action, skfile, pkfile, ctfile, *x)?;
        }
        #[cfg(bc_approved_only)]
        Some(Subcommands::ECCDH_P256 { action, skfile, pkfile, x }) => {
            eccdh_cmd::eccdh_p256_cmd(action, skfile, pkfile, *x)?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::ECCDH_P384 { action, skfile, pkfile, ctfile, x }) => {
            eccdh_cmd::eccdh_p384_cmd(action, skfile, pkfile, ctfile, *x)?;
        }
        #[cfg(bc_approved_only)]
        Some(Subcommands::ECCDH_P384 { action, skfile, pkfile, x }) => {
            eccdh_cmd::eccdh_p384_cmd(action, skfile, pkfile, *x)?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::ECCDH_P521 { action, skfile, pkfile, ctfile, x }) => {
            eccdh_cmd::eccdh_p521_cmd(action, skfile, pkfile, ctfile, *x)?;
        }
        #[cfg(bc_approved_only)]
        Some(Subcommands::ECCDH_P521 { action, skfile, pkfile, x }) => {
            eccdh_cmd::eccdh_p521_cmd(action, skfile, pkfile, *x)?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::ECCDH_SECP256K1 { action, skfile, pkfile, x }) => {
            eccdh_cmd::eccdh_secp256k1_cmd(action, skfile, pkfile, *x)?;
        }
        Some(Subcommands::ECCDH_BP256R1 { action, skfile, pkfile, x }) => {
            eccdh_cmd::eccdh_bp256r1_cmd(action, skfile, pkfile, *x)?;
        }
        Some(Subcommands::ECCDH_BP384R1 { action, skfile, pkfile, x }) => {
            eccdh_cmd::eccdh_bp384r1_cmd(action, skfile, pkfile, *x)?;
        }
        Some(Subcommands::ECCDH_BP512R1 { action, skfile, pkfile, x }) => {
            eccdh_cmd::eccdh_bp512r1_cmd(action, skfile, pkfile, *x)?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::CHACHA20 { direction, key, key_file, iv, iv_file, x }) => {
            chacha20_cmd::chacha20_cmd(direction, key, key_file, iv, iv_file, *x)?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::CHACHA20_POLY1305 {
            direction,
            key,
            key_file,
            iv,
            iv_file,
            aad,
            aad_file,
            x,
        }) => {
            chacha20_poly1305_cmd::chacha20_poly1305_cmd(
                direction, key, key_file, iv, iv_file, aad, aad_file, *x,
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::BLAKE2b_512 { x }) => {
            blake2_cmd::blake2_cmd(BLAKE2Variant::BLAKE2b_512, *x)?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::BLAKE2s_256 { x }) => {
            blake2_cmd::blake2_cmd(BLAKE2Variant::BLAKE2s_256, *x)?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::BLAKE2b_512_MAC { key, key_file, verify, x }) => {
            blake2_cmd::blake2_mac_cmd(BLAKE2Variant::BLAKE2b_512, key, key_file, verify, *x)?
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::BLAKE2s_256_MAC { key, key_file, verify, x }) => {
            blake2_cmd::blake2_mac_cmd(BLAKE2Variant::BLAKE2s_256, key, key_file, verify, *x)?
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::BLAKE3 { length, x }) => blake3_cmd::blake3_cmd(*length, *x)?,
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::BLAKE3_KeyedHash { key, key_file, verify, length, x }) => {
            blake3_cmd::blake3_keyed_hash_cmd(key, key_file, verify, *length, *x)?
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::BLAKE3_DeriveKey { context, length, x }) => {
            blake3_cmd::blake3_derive_key_cmd(context, *length, *x)?
        }
        Some(Subcommands::HashMLDSA44 {
            action,
            hash,
            allow_weak_hash,
            ctxfile,
            skfile,
            pkfile,
            sigfile,
            mufile,
            deterministic,
            x,
        }) => {
            let files =
                mldsa_cmd::Files { ctx: ctxfile, sk: skfile, pk: pkfile, sig: sigfile, mu: mufile };
            mldsa_cmd::mldsa_cmd(
                &mldsa_cmd::MLDSA44_SET,
                action,
                &files,
                Some(*hash),
                *allow_weak_hash,
                *deterministic,
                *x,
            )?;
        }
        Some(Subcommands::HashMLDSA65 {
            action,
            hash,
            allow_weak_hash,
            ctxfile,
            skfile,
            pkfile,
            sigfile,
            mufile,
            deterministic,
            x,
        }) => {
            let files =
                mldsa_cmd::Files { ctx: ctxfile, sk: skfile, pk: pkfile, sig: sigfile, mu: mufile };
            mldsa_cmd::mldsa_cmd(
                &mldsa_cmd::MLDSA65_SET,
                action,
                &files,
                Some(*hash),
                *allow_weak_hash,
                *deterministic,
                *x,
            )?;
        }
        Some(Subcommands::HashMLDSA87 {
            action,
            hash,
            allow_weak_hash,
            ctxfile,
            skfile,
            pkfile,
            sigfile,
            mufile,
            deterministic,
            x,
        }) => {
            let files =
                mldsa_cmd::Files { ctx: ctxfile, sk: skfile, pk: pkfile, sig: sigfile, mu: mufile };
            mldsa_cmd::mldsa_cmd(
                &mldsa_cmd::MLDSA87_SET,
                action,
                &files,
                Some(*hash),
                *allow_weak_hash,
                *deterministic,
                *x,
            )?;
        }
        Some(Subcommands::HashSLHDSA_SHA2_128s {
            action,
            hash,
            allow_weak_hash,
            ctxfile,
            skfile,
            pkfile,
            sigfile,
            deterministic,
            x,
        }) => {
            let files = slhdsa_cmd::Files { ctx: ctxfile, sk: skfile, pk: pkfile, sig: sigfile };
            slhdsa_cmd::slhdsa_cmd(
                &slhdsa_cmd::SLHDSA_SHA2_128s_SET,
                action,
                &files,
                Some(*hash),
                *allow_weak_hash,
                *deterministic,
                *x,
            )?;
        }
        Some(Subcommands::HashSLHDSA_SHA2_128f {
            action,
            hash,
            allow_weak_hash,
            ctxfile,
            skfile,
            pkfile,
            sigfile,
            deterministic,
            x,
        }) => {
            let files = slhdsa_cmd::Files { ctx: ctxfile, sk: skfile, pk: pkfile, sig: sigfile };
            slhdsa_cmd::slhdsa_cmd(
                &slhdsa_cmd::SLHDSA_SHA2_128f_SET,
                action,
                &files,
                Some(*hash),
                *allow_weak_hash,
                *deterministic,
                *x,
            )?;
        }
        Some(Subcommands::HashSLHDSA_SHA2_192s {
            action,
            hash,
            allow_weak_hash,
            ctxfile,
            skfile,
            pkfile,
            sigfile,
            deterministic,
            x,
        }) => {
            let files = slhdsa_cmd::Files { ctx: ctxfile, sk: skfile, pk: pkfile, sig: sigfile };
            slhdsa_cmd::slhdsa_cmd(
                &slhdsa_cmd::SLHDSA_SHA2_192s_SET,
                action,
                &files,
                Some(*hash),
                *allow_weak_hash,
                *deterministic,
                *x,
            )?;
        }
        Some(Subcommands::HashSLHDSA_SHA2_192f {
            action,
            hash,
            allow_weak_hash,
            ctxfile,
            skfile,
            pkfile,
            sigfile,
            deterministic,
            x,
        }) => {
            let files = slhdsa_cmd::Files { ctx: ctxfile, sk: skfile, pk: pkfile, sig: sigfile };
            slhdsa_cmd::slhdsa_cmd(
                &slhdsa_cmd::SLHDSA_SHA2_192f_SET,
                action,
                &files,
                Some(*hash),
                *allow_weak_hash,
                *deterministic,
                *x,
            )?;
        }
        Some(Subcommands::HashSLHDSA_SHA2_256s {
            action,
            hash,
            allow_weak_hash,
            ctxfile,
            skfile,
            pkfile,
            sigfile,
            deterministic,
            x,
        }) => {
            let files = slhdsa_cmd::Files { ctx: ctxfile, sk: skfile, pk: pkfile, sig: sigfile };
            slhdsa_cmd::slhdsa_cmd(
                &slhdsa_cmd::SLHDSA_SHA2_256s_SET,
                action,
                &files,
                Some(*hash),
                *allow_weak_hash,
                *deterministic,
                *x,
            )?;
        }
        Some(Subcommands::HashSLHDSA_SHA2_256f {
            action,
            hash,
            allow_weak_hash,
            ctxfile,
            skfile,
            pkfile,
            sigfile,
            deterministic,
            x,
        }) => {
            let files = slhdsa_cmd::Files { ctx: ctxfile, sk: skfile, pk: pkfile, sig: sigfile };
            slhdsa_cmd::slhdsa_cmd(
                &slhdsa_cmd::SLHDSA_SHA2_256f_SET,
                action,
                &files,
                Some(*hash),
                *allow_weak_hash,
                *deterministic,
                *x,
            )?;
        }
        Some(Subcommands::HashSLHDSA_SHAKE_128s {
            action,
            hash,
            allow_weak_hash,
            ctxfile,
            skfile,
            pkfile,
            sigfile,
            deterministic,
            x,
        }) => {
            let files = slhdsa_cmd::Files { ctx: ctxfile, sk: skfile, pk: pkfile, sig: sigfile };
            slhdsa_cmd::slhdsa_cmd(
                &slhdsa_cmd::SLHDSA_SHAKE_128s_SET,
                action,
                &files,
                Some(*hash),
                *allow_weak_hash,
                *deterministic,
                *x,
            )?;
        }
        Some(Subcommands::HashSLHDSA_SHAKE_128f {
            action,
            hash,
            allow_weak_hash,
            ctxfile,
            skfile,
            pkfile,
            sigfile,
            deterministic,
            x,
        }) => {
            let files = slhdsa_cmd::Files { ctx: ctxfile, sk: skfile, pk: pkfile, sig: sigfile };
            slhdsa_cmd::slhdsa_cmd(
                &slhdsa_cmd::SLHDSA_SHAKE_128f_SET,
                action,
                &files,
                Some(*hash),
                *allow_weak_hash,
                *deterministic,
                *x,
            )?;
        }
        Some(Subcommands::HashSLHDSA_SHAKE_192s {
            action,
            hash,
            allow_weak_hash,
            ctxfile,
            skfile,
            pkfile,
            sigfile,
            deterministic,
            x,
        }) => {
            let files = slhdsa_cmd::Files { ctx: ctxfile, sk: skfile, pk: pkfile, sig: sigfile };
            slhdsa_cmd::slhdsa_cmd(
                &slhdsa_cmd::SLHDSA_SHAKE_192s_SET,
                action,
                &files,
                Some(*hash),
                *allow_weak_hash,
                *deterministic,
                *x,
            )?;
        }
        Some(Subcommands::HashSLHDSA_SHAKE_192f {
            action,
            hash,
            allow_weak_hash,
            ctxfile,
            skfile,
            pkfile,
            sigfile,
            deterministic,
            x,
        }) => {
            let files = slhdsa_cmd::Files { ctx: ctxfile, sk: skfile, pk: pkfile, sig: sigfile };
            slhdsa_cmd::slhdsa_cmd(
                &slhdsa_cmd::SLHDSA_SHAKE_192f_SET,
                action,
                &files,
                Some(*hash),
                *allow_weak_hash,
                *deterministic,
                *x,
            )?;
        }
        Some(Subcommands::HashSLHDSA_SHAKE_256s {
            action,
            hash,
            allow_weak_hash,
            ctxfile,
            skfile,
            pkfile,
            sigfile,
            deterministic,
            x,
        }) => {
            let files = slhdsa_cmd::Files { ctx: ctxfile, sk: skfile, pk: pkfile, sig: sigfile };
            slhdsa_cmd::slhdsa_cmd(
                &slhdsa_cmd::SLHDSA_SHAKE_256s_SET,
                action,
                &files,
                Some(*hash),
                *allow_weak_hash,
                *deterministic,
                *x,
            )?;
        }
        Some(Subcommands::HashSLHDSA_SHAKE_256f {
            action,
            hash,
            allow_weak_hash,
            ctxfile,
            skfile,
            pkfile,
            sigfile,
            deterministic,
            x,
        }) => {
            let files = slhdsa_cmd::Files { ctx: ctxfile, sk: skfile, pk: pkfile, sig: sigfile };
            slhdsa_cmd::slhdsa_cmd(
                &slhdsa_cmd::SLHDSA_SHAKE_256f_SET,
                action,
                &files,
                Some(*hash),
                *allow_weak_hash,
                *deterministic,
                *x,
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::HexDecode) => {
            encoders_cmd::hex_decode_cmd()?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::HexEncode) => {
            encoders_cmd::hex_encode_cmd()?;
        }
        Some(Subcommands::PBKDF2 { prf, password_file, salt, salt_file, iterations, len, x }) => {
            pbkdf2_cmd::pbkdf2_cmd(*prf, password_file, salt, salt_file, *iterations, *len, *x)?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::Argon2id {
            memory,
            passes,
            lanes,
            threads,
            max_memory,
            password_file,
            salt,
            salt_file,
            secret_file,
            ad,
            ad_file,
            len,
            x,
        }) => {
            argon2id_cmd::argon2id_cmd(
                *memory, *passes, *lanes, *threads, *max_memory, password_file, salt, salt_file,
                secret_file, ad, ad_file, *len, *x,
            )?;
        }
        Some(Subcommands::Scrypt {
            log2_n,
            r,
            p,
            max_memory,
            password_file,
            salt,
            salt_file,
            len,
            x,
        }) => {
            scrypt_cmd::scrypt_cmd(
                *log2_n, *r, *p, *max_memory, password_file, salt, salt_file, *len, *x,
            )?;
        }
        Some(Subcommands::ConcatKDF_SHA256 {
            ikm,
            ikm_file,
            additional_input,
            additional_input_file,
            len,
            x,
        }) => {
            kdf_cmd::kdf_cmd(
                &ConcatKDF_SHA256::default(),
                ikm,
                ikm_file,
                additional_input,
                additional_input_file,
                *len,
                *x,
            )?;
        }
        Some(Subcommands::ConcatKDF_SHA384 {
            ikm,
            ikm_file,
            additional_input,
            additional_input_file,
            len,
            x,
        }) => {
            kdf_cmd::kdf_cmd(
                &ConcatKDF_SHA384::default(),
                ikm,
                ikm_file,
                additional_input,
                additional_input_file,
                *len,
                *x,
            )?;
        }
        Some(Subcommands::ConcatKDF_SHA512 {
            ikm,
            ikm_file,
            additional_input,
            additional_input_file,
            len,
            x,
        }) => {
            kdf_cmd::kdf_cmd(
                &ConcatKDF_SHA512::default(),
                ikm,
                ikm_file,
                additional_input,
                additional_input_file,
                *len,
                *x,
            )?;
        }
        Some(Subcommands::ConcatKDF_SHA3_256 {
            ikm,
            ikm_file,
            additional_input,
            additional_input_file,
            len,
            x,
        }) => {
            kdf_cmd::kdf_cmd(
                &ConcatKDF_SHA3_256::default(),
                ikm,
                ikm_file,
                additional_input,
                additional_input_file,
                *len,
                *x,
            )?;
        }
        Some(Subcommands::ConcatKDF_SHA3_384 {
            ikm,
            ikm_file,
            additional_input,
            additional_input_file,
            len,
            x,
        }) => {
            kdf_cmd::kdf_cmd(
                &ConcatKDF_SHA3_384::default(),
                ikm,
                ikm_file,
                additional_input,
                additional_input_file,
                *len,
                *x,
            )?;
        }
        Some(Subcommands::ConcatKDF_SHA3_512 {
            ikm,
            ikm_file,
            additional_input,
            additional_input_file,
            len,
            x,
        }) => {
            kdf_cmd::kdf_cmd(
                &ConcatKDF_SHA3_512::default(),
                ikm,
                ikm_file,
                additional_input,
                additional_input_file,
                *len,
                *x,
            )?;
        }
        Some(Subcommands::X963KDF_SHA256 {
            ikm,
            ikm_file,
            additional_input,
            additional_input_file,
            len,
            x,
        }) => {
            kdf_cmd::kdf_cmd(
                &X963KDF_SHA256::default(),
                ikm,
                ikm_file,
                additional_input,
                additional_input_file,
                *len,
                *x,
            )?;
        }
        Some(Subcommands::X963KDF_SHA384 {
            ikm,
            ikm_file,
            additional_input,
            additional_input_file,
            len,
            x,
        }) => {
            kdf_cmd::kdf_cmd(
                &X963KDF_SHA384::default(),
                ikm,
                ikm_file,
                additional_input,
                additional_input_file,
                *len,
                *x,
            )?;
        }
        Some(Subcommands::X963KDF_SHA512 {
            ikm,
            ikm_file,
            additional_input,
            additional_input_file,
            len,
            x,
        }) => {
            kdf_cmd::kdf_cmd(
                &X963KDF_SHA512::default(),
                ikm,
                ikm_file,
                additional_input,
                additional_input_file,
                *len,
                *x,
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::KBKDF_Counter {
            prf,
            counter_bits,
            counter_position,
            counter_offset,
            key_control_guard,
            ikm,
            ikm_file,
            additional_input,
            additional_input_file,
            len,
            x,
        }) => kbkdf_cmd::kbkdf_counter_cmd(
            *prf,
            *counter_bits,
            *counter_position,
            *counter_offset,
            *key_control_guard,
            &KdfInputs {
                ikm,
                ikm_file,
                additional_input,
                additional_input_file,
                len: *len,
                output_hex: *x,
            },
        )?,
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::KBKDF_Feedback {
            prf,
            iv,
            iv_file,
            counter_bits,
            counter_position,
            key_control_guard,
            ikm,
            ikm_file,
            additional_input,
            additional_input_file,
            len,
            x,
        }) => kbkdf_cmd::kbkdf_feedback_cmd(
            *prf,
            iv,
            iv_file,
            *counter_bits,
            *counter_position,
            *key_control_guard,
            &KdfInputs {
                ikm,
                ikm_file,
                additional_input,
                additional_input_file,
                len: *len,
                output_hex: *x,
            },
        )?,
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::KBKDF_DoublePipeline {
            prf,
            counter_bits,
            counter_position,
            ikm,
            ikm_file,
            additional_input,
            additional_input_file,
            len,
            x,
        }) => kbkdf_cmd::kbkdf_double_pipeline_cmd(
            *prf,
            *counter_bits,
            *counter_position,
            &KdfInputs {
                ikm,
                ikm_file,
                additional_input,
                additional_input_file,
                len: *len,
                output_hex: *x,
            },
        )?,
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::KBKDF_KMAC128 {
            label,
            label_hex,
            ikm,
            ikm_file,
            additional_input,
            additional_input_file,
            len,
            x,
        }) => kbkdf_cmd::kbkdf_kmac_cmd(
            KbkdfKmac::KMAC128,
            label,
            label_hex,
            &KdfInputs {
                ikm,
                ikm_file,
                additional_input,
                additional_input_file,
                len: *len,
                output_hex: *x,
            },
        )?,
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::KBKDF_KMAC256 {
            label,
            label_hex,
            ikm,
            ikm_file,
            additional_input,
            additional_input_file,
            len,
            x,
        }) => kbkdf_cmd::kbkdf_kmac_cmd(
            KbkdfKmac::KMAC256,
            label,
            label_hex,
            &KdfInputs {
                ikm,
                ikm_file,
                additional_input,
                additional_input_file,
                len: *len,
                output_hex: *x,
            },
        )?,
        Some(Subcommands::HKDF_SHA256 {
            salt,
            salt_file,
            ikm,
            ikm_file,
            additional_input,
            additional_input_file,
            secret_salt,
            len,
            x,
        }) => hkdf_cmd::hkdf_cmd(
            HKDFVariant::SHA256,
            salt,
            salt_file,
            ikm,
            ikm_file,
            additional_input,
            additional_input_file,
            *secret_salt,
            *len,
            *x,
        )?,
        Some(Subcommands::HKDF_SHA384 {
            salt,
            salt_file,
            ikm,
            ikm_file,
            additional_input,
            additional_input_file,
            secret_salt,
            len,
            x,
        }) => hkdf_cmd::hkdf_cmd(
            HKDFVariant::SHA384,
            salt,
            salt_file,
            ikm,
            ikm_file,
            additional_input,
            additional_input_file,
            *secret_salt,
            *len,
            *x,
        )?,
        Some(Subcommands::HKDF_SHA512 {
            salt,
            salt_file,
            ikm,
            ikm_file,
            additional_input,
            additional_input_file,
            secret_salt,
            len,
            x,
        }) => hkdf_cmd::hkdf_cmd(
            HKDFVariant::SHA512,
            salt,
            salt_file,
            ikm,
            ikm_file,
            additional_input,
            additional_input_file,
            *secret_salt,
            *len,
            *x,
        )?,
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::HKDF_SM3 {
            salt,
            salt_file,
            ikm,
            ikm_file,
            additional_input,
            additional_input_file,
            secret_salt,
            len,
            x,
        }) => hkdf_cmd::hkdf_cmd(
            HKDFVariant::SM3,
            salt,
            salt_file,
            ikm,
            ikm_file,
            additional_input,
            additional_input_file,
            *secret_salt,
            *len,
            *x,
        )?,
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::HKDF_RIPEMD160 {
            salt,
            salt_file,
            ikm,
            ikm_file,
            additional_input,
            additional_input_file,
            secret_salt,
            len,
            x,
        }) => hkdf_cmd::hkdf_cmd(
            HKDFVariant::RIPEMD160,
            salt,
            salt_file,
            ikm,
            ikm_file,
            additional_input,
            additional_input_file,
            *secret_salt,
            *len,
            *x,
        )?,
        Some(Subcommands::HMAC_SHA256 { key, key_file, verify, x }) => {
            mac_cmd::mac_cmd(HMACVariant::SHA256, key, key_file, verify, *x)?
        }
        Some(Subcommands::HMAC_SHA512 { key, key_file, verify, x }) => {
            mac_cmd::mac_cmd(HMACVariant::SHA512, key, key_file, verify, *x)?
        }
        Some(Subcommands::HMAC_SHA512_224 { key, key_file, verify, x }) => {
            mac_cmd::mac_cmd(HMACVariant::SHA512_224, key, key_file, verify, *x)?
        }
        Some(Subcommands::HMAC_SHA512_256 { key, key_file, verify, x }) => {
            mac_cmd::mac_cmd(HMACVariant::SHA512_256, key, key_file, verify, *x)?
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::HMAC_SM3 { key, key_file, verify, x }) => {
            mac_cmd::mac_cmd(HMACVariant::SM3, key, key_file, verify, *x)?
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::HMAC_RIPEMD160 { key, key_file, verify, x }) => {
            mac_cmd::mac_cmd(HMACVariant::RIPEMD160, key, key_file, verify, *x)?
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::HMAC_SHA1 { key, key_file, verify, x }) => {
            mac_cmd::mac_cmd(HMACVariant::SHA1, key, key_file, verify, *x)?
        }
        Some(Subcommands::HSS { action, pkfile, sigfile }) => {
            lms_cmd::hss_cmd(action, pkfile, sigfile)?;
        }
        Some(Subcommands::KMAC128 {
            length,
            customization,
            customization_hex,
            key,
            key_file,
            verify,
            x,
        }) => {
            let s = sha3_cmd::load_customization(customization, customization_hex)?;
            mac_cmd::kmac_cmd(Strength::Bits128, *length, &s, key, key_file, verify, *x)?
        }
        Some(Subcommands::KMAC256 {
            length,
            customization,
            customization_hex,
            key,
            key_file,
            verify,
            x,
        }) => {
            let s = sha3_cmd::load_customization(customization, customization_hex)?;
            mac_cmd::kmac_cmd(Strength::Bits256, *length, &s, key, key_file, verify, *x)?
        }
        Some(Subcommands::LMS { action, pkfile, sigfile }) => {
            lms_cmd::lms_cmd(action, pkfile, sigfile)?;
        }
        Some(Subcommands::MLDSA44 {
            action,
            ctxfile,
            skfile,
            pkfile,
            sigfile,
            mufile,
            deterministic,
            x,
        }) => {
            let files =
                mldsa_cmd::Files { ctx: ctxfile, sk: skfile, pk: pkfile, sig: sigfile, mu: mufile };
            mldsa_cmd::mldsa_cmd(
                &mldsa_cmd::MLDSA44_SET,
                action,
                &files,
                None,
                false,
                *deterministic,
                *x,
            )?;
        }
        Some(Subcommands::MLDSA65 {
            action,
            ctxfile,
            skfile,
            pkfile,
            sigfile,
            mufile,
            deterministic,
            x,
        }) => {
            let files =
                mldsa_cmd::Files { ctx: ctxfile, sk: skfile, pk: pkfile, sig: sigfile, mu: mufile };
            mldsa_cmd::mldsa_cmd(
                &mldsa_cmd::MLDSA65_SET,
                action,
                &files,
                None,
                false,
                *deterministic,
                *x,
            )?;
        }
        Some(Subcommands::MLDSA87 {
            action,
            ctxfile,
            skfile,
            pkfile,
            sigfile,
            mufile,
            deterministic,
            x,
        }) => {
            let files =
                mldsa_cmd::Files { ctx: ctxfile, sk: skfile, pk: pkfile, sig: sigfile, mu: mufile };
            mldsa_cmd::mldsa_cmd(
                &mldsa_cmd::MLDSA87_SET,
                action,
                &files,
                None,
                false,
                *deterministic,
                *x,
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::MLDSAComposite { alg, action, ctxfile, skfile, pkfile, sigfile, x }) => {
            let files =
                mldsa_composite_cmd::Files { ctx: ctxfile, sk: skfile, pk: pkfile, sig: sigfile };
            mldsa_composite_cmd::composite_cmd(*alg, action, &files, *x)?;
        }
        Some(Subcommands::SLHDSA_SHA2_128s {
            action,
            ctxfile,
            skfile,
            pkfile,
            sigfile,
            deterministic,
            x,
        }) => {
            let files = slhdsa_cmd::Files { ctx: ctxfile, sk: skfile, pk: pkfile, sig: sigfile };
            slhdsa_cmd::slhdsa_cmd(
                &slhdsa_cmd::SLHDSA_SHA2_128s_SET,
                action,
                &files,
                None,
                false,
                *deterministic,
                *x,
            )?;
        }
        Some(Subcommands::SLHDSA_SHA2_128f {
            action,
            ctxfile,
            skfile,
            pkfile,
            sigfile,
            deterministic,
            x,
        }) => {
            let files = slhdsa_cmd::Files { ctx: ctxfile, sk: skfile, pk: pkfile, sig: sigfile };
            slhdsa_cmd::slhdsa_cmd(
                &slhdsa_cmd::SLHDSA_SHA2_128f_SET,
                action,
                &files,
                None,
                false,
                *deterministic,
                *x,
            )?;
        }
        Some(Subcommands::SLHDSA_SHA2_192s {
            action,
            ctxfile,
            skfile,
            pkfile,
            sigfile,
            deterministic,
            x,
        }) => {
            let files = slhdsa_cmd::Files { ctx: ctxfile, sk: skfile, pk: pkfile, sig: sigfile };
            slhdsa_cmd::slhdsa_cmd(
                &slhdsa_cmd::SLHDSA_SHA2_192s_SET,
                action,
                &files,
                None,
                false,
                *deterministic,
                *x,
            )?;
        }
        Some(Subcommands::SLHDSA_SHA2_192f {
            action,
            ctxfile,
            skfile,
            pkfile,
            sigfile,
            deterministic,
            x,
        }) => {
            let files = slhdsa_cmd::Files { ctx: ctxfile, sk: skfile, pk: pkfile, sig: sigfile };
            slhdsa_cmd::slhdsa_cmd(
                &slhdsa_cmd::SLHDSA_SHA2_192f_SET,
                action,
                &files,
                None,
                false,
                *deterministic,
                *x,
            )?;
        }
        Some(Subcommands::SLHDSA_SHA2_256s {
            action,
            ctxfile,
            skfile,
            pkfile,
            sigfile,
            deterministic,
            x,
        }) => {
            let files = slhdsa_cmd::Files { ctx: ctxfile, sk: skfile, pk: pkfile, sig: sigfile };
            slhdsa_cmd::slhdsa_cmd(
                &slhdsa_cmd::SLHDSA_SHA2_256s_SET,
                action,
                &files,
                None,
                false,
                *deterministic,
                *x,
            )?;
        }
        Some(Subcommands::SLHDSA_SHA2_256f {
            action,
            ctxfile,
            skfile,
            pkfile,
            sigfile,
            deterministic,
            x,
        }) => {
            let files = slhdsa_cmd::Files { ctx: ctxfile, sk: skfile, pk: pkfile, sig: sigfile };
            slhdsa_cmd::slhdsa_cmd(
                &slhdsa_cmd::SLHDSA_SHA2_256f_SET,
                action,
                &files,
                None,
                false,
                *deterministic,
                *x,
            )?;
        }
        Some(Subcommands::SLHDSA_SHAKE_128s {
            action,
            ctxfile,
            skfile,
            pkfile,
            sigfile,
            deterministic,
            x,
        }) => {
            let files = slhdsa_cmd::Files { ctx: ctxfile, sk: skfile, pk: pkfile, sig: sigfile };
            slhdsa_cmd::slhdsa_cmd(
                &slhdsa_cmd::SLHDSA_SHAKE_128s_SET,
                action,
                &files,
                None,
                false,
                *deterministic,
                *x,
            )?;
        }
        Some(Subcommands::SLHDSA_SHAKE_128f {
            action,
            ctxfile,
            skfile,
            pkfile,
            sigfile,
            deterministic,
            x,
        }) => {
            let files = slhdsa_cmd::Files { ctx: ctxfile, sk: skfile, pk: pkfile, sig: sigfile };
            slhdsa_cmd::slhdsa_cmd(
                &slhdsa_cmd::SLHDSA_SHAKE_128f_SET,
                action,
                &files,
                None,
                false,
                *deterministic,
                *x,
            )?;
        }
        Some(Subcommands::SLHDSA_SHAKE_192s {
            action,
            ctxfile,
            skfile,
            pkfile,
            sigfile,
            deterministic,
            x,
        }) => {
            let files = slhdsa_cmd::Files { ctx: ctxfile, sk: skfile, pk: pkfile, sig: sigfile };
            slhdsa_cmd::slhdsa_cmd(
                &slhdsa_cmd::SLHDSA_SHAKE_192s_SET,
                action,
                &files,
                None,
                false,
                *deterministic,
                *x,
            )?;
        }
        Some(Subcommands::SLHDSA_SHAKE_192f {
            action,
            ctxfile,
            skfile,
            pkfile,
            sigfile,
            deterministic,
            x,
        }) => {
            let files = slhdsa_cmd::Files { ctx: ctxfile, sk: skfile, pk: pkfile, sig: sigfile };
            slhdsa_cmd::slhdsa_cmd(
                &slhdsa_cmd::SLHDSA_SHAKE_192f_SET,
                action,
                &files,
                None,
                false,
                *deterministic,
                *x,
            )?;
        }
        Some(Subcommands::SLHDSA_SHAKE_256s {
            action,
            ctxfile,
            skfile,
            pkfile,
            sigfile,
            deterministic,
            x,
        }) => {
            let files = slhdsa_cmd::Files { ctx: ctxfile, sk: skfile, pk: pkfile, sig: sigfile };
            slhdsa_cmd::slhdsa_cmd(
                &slhdsa_cmd::SLHDSA_SHAKE_256s_SET,
                action,
                &files,
                None,
                false,
                *deterministic,
                *x,
            )?;
        }
        Some(Subcommands::SLHDSA_SHAKE_256f {
            action,
            ctxfile,
            skfile,
            pkfile,
            sigfile,
            deterministic,
            x,
        }) => {
            let files = slhdsa_cmd::Files { ctx: ctxfile, sk: skfile, pk: pkfile, sig: sigfile };
            slhdsa_cmd::slhdsa_cmd(
                &slhdsa_cmd::SLHDSA_SHAKE_256f_SET,
                action,
                &files,
                None,
                false,
                *deterministic,
                *x,
            )?;
        }
        Some(Subcommands::AES128_KW { direction, key, key_file, x }) => {
            kw_cmd::kw_cmd::<AES128Internal, 16>(direction, key, key_file, *x, "AES-128")?;
        }
        Some(Subcommands::AES192_KW { direction, key, key_file, x }) => {
            kw_cmd::kw_cmd::<AES192Internal, 24>(direction, key, key_file, *x, "AES-192")?;
        }
        Some(Subcommands::AES256_KW { direction, key, key_file, x }) => {
            kw_cmd::kw_cmd::<AES256Internal, 32>(direction, key, key_file, *x, "AES-256")?;
        }
        Some(Subcommands::AES128_KWP { direction, key, key_file, x }) => {
            kw_cmd::kwp_cmd::<AES128Internal, 16>(direction, key, key_file, *x, "AES-128")?;
        }
        Some(Subcommands::AES192_KWP { direction, key, key_file, x }) => {
            kw_cmd::kwp_cmd::<AES192Internal, 24>(direction, key, key_file, *x, "AES-192")?;
        }
        Some(Subcommands::AES256_KWP { direction, key, key_file, x }) => {
            kw_cmd::kwp_cmd::<AES256Internal, 32>(direction, key, key_file, *x, "AES-256")?;
        }
        Some(Subcommands::AES128_XTS { direction, key, key_file, tweak, data_unit_len, x }) => {
            xts_cmd::xts_cmd::<AES128Internal, 32>(
                direction, key, key_file, tweak, *data_unit_len, *x, "XTS-AES-128",
            )?;
        }
        Some(Subcommands::AES256_XTS { direction, key, key_file, tweak, data_unit_len, x }) => {
            xts_cmd::xts_cmd::<AES256Internal, 64>(
                direction, key, key_file, tweak, *data_unit_len, *x, "XTS-AES-256",
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::CAMELLIA128_KW { direction, key, key_file, x }) => {
            kw_cmd::kw_cmd::<Camellia128Internal, 16>(
                direction, key, key_file, *x, "Camellia-128",
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::CAMELLIA192_KW { direction, key, key_file, x }) => {
            kw_cmd::kw_cmd::<Camellia192Internal, 24>(
                direction, key, key_file, *x, "Camellia-192",
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::CAMELLIA256_KW { direction, key, key_file, x }) => {
            kw_cmd::kw_cmd::<Camellia256Internal, 32>(
                direction, key, key_file, *x, "Camellia-256",
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::ARIA128_KW { direction, key, key_file, x }) => {
            kw_cmd::kw_cmd::<ARIA128Internal, 16>(direction, key, key_file, *x, "ARIA-128")?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::ARIA192_KW { direction, key, key_file, x }) => {
            kw_cmd::kw_cmd::<ARIA192Internal, 24>(direction, key, key_file, *x, "ARIA-192")?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::ARIA256_KW { direction, key, key_file, x }) => {
            kw_cmd::kw_cmd::<ARIA256Internal, 32>(direction, key, key_file, *x, "ARIA-256")?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::ARIA128_KWP { direction, key, key_file, x }) => {
            kw_cmd::kwp_cmd::<ARIA128Internal, 16>(direction, key, key_file, *x, "ARIA-128")?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::ARIA192_KWP { direction, key, key_file, x }) => {
            kw_cmd::kwp_cmd::<ARIA192Internal, 24>(direction, key, key_file, *x, "ARIA-192")?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::ARIA256_KWP { direction, key, key_file, x }) => {
            kw_cmd::kwp_cmd::<ARIA256Internal, 32>(direction, key, key_file, *x, "ARIA-256")?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::SM4_KW { direction, key, key_file, x }) => {
            kw_cmd::kw_cmd::<SM4Internal, 16>(direction, key, key_file, *x, "SM4")?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::SM4_KWP { direction, key, key_file, x }) => {
            kw_cmd::kwp_cmd::<SM4Internal, 16>(direction, key, key_file, *x, "SM4")?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::TDES_TKW { direction, key, key_file, x }) => {
            tdes_tkw_cmd::tdes_tkw_cmd(direction, key, key_file, *x)?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::TDES2_TKW { action, key, key_file, x }) => {
            tdes_tkw_cmd::tdes2_tkw_cmd(action, key, key_file, *x)?;
        }
        Some(Subcommands::MLKEM512 { action, skfile, pkfile, ctfile, x }) => {
            mlkem_cmd::mlkem_cmd(&mlkem_cmd::MLKEM512_SET, action, skfile, pkfile, ctfile, *x)?;
        }
        Some(Subcommands::MLKEM768 { action, skfile, pkfile, ctfile, x }) => {
            mlkem_cmd::mlkem_cmd(&mlkem_cmd::MLKEM768_SET, action, skfile, pkfile, ctfile, *x)?;
        }
        Some(Subcommands::MLKEM1024 { action, skfile, pkfile, ctfile, x }) => {
            mlkem_cmd::mlkem_cmd(&mlkem_cmd::MLKEM1024_SET, action, skfile, pkfile, ctfile, *x)?;
        }
        Some(Subcommands::MLKEM512_HKDF_SHA256 {
            action,
            skfile,
            pkfile,
            ctfile,
            salt,
            salt_file,
            additional_input,
            additional_input_file,
            x,
        }) => {
            mlkem_cmd::mlkem_hkdf_cmd(
                &mlkem_cmd::MLKEM512_SET,
                std::marker::PhantomData::<
                    bouncycastle::pqc::mlkem::KDFParams<
                        bouncycastle::digest::hkdf::HKDFDescription<
                            bouncycastle::digest::sha2::SHA256,
                        >,
                        { bouncycastle::pqc::mlkem::MLKEM512_HKDF_SHA256_SS_LEN },
                    >,
                >,
                action,
                skfile,
                pkfile,
                ctfile,
                salt,
                salt_file,
                additional_input,
                additional_input_file,
                *x,
            )?;
        }
        Some(Subcommands::MLKEM768_HKDF_SHA512 {
            action,
            skfile,
            pkfile,
            ctfile,
            salt,
            salt_file,
            additional_input,
            additional_input_file,
            x,
        }) => {
            mlkem_cmd::mlkem_hkdf_cmd(
                &mlkem_cmd::MLKEM768_SET,
                std::marker::PhantomData::<
                    bouncycastle::pqc::mlkem::KDFParams<
                        bouncycastle::digest::hkdf::HKDFDescription<
                            bouncycastle::digest::sha2::SHA512,
                        >,
                        { bouncycastle::pqc::mlkem::MLKEM768_HKDF_SHA512_SS_LEN },
                    >,
                >,
                action,
                skfile,
                pkfile,
                ctfile,
                salt,
                salt_file,
                additional_input,
                additional_input_file,
                *x,
            )?;
        }
        Some(Subcommands::MLKEM1024_HKDF_SHA512 {
            action,
            skfile,
            pkfile,
            ctfile,
            salt,
            salt_file,
            additional_input,
            additional_input_file,
            x,
        }) => {
            mlkem_cmd::mlkem_hkdf_cmd(
                &mlkem_cmd::MLKEM1024_SET,
                std::marker::PhantomData::<
                    bouncycastle::pqc::mlkem::KDFParams<
                        bouncycastle::digest::hkdf::HKDFDescription<
                            bouncycastle::digest::sha2::SHA512,
                        >,
                        { bouncycastle::pqc::mlkem::MLKEM1024_HKDF_SHA512_SS_LEN },
                    >,
                >,
                action,
                skfile,
                pkfile,
                ctfile,
                salt,
                salt_file,
                additional_input,
                additional_input_file,
                *x,
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::FrodoKEM976_SHAKE { action, skfile, pkfile, ctfile, x }) => {
            frodokem_cmd::frodokem_cmd(
                std::marker::PhantomData::<bouncycastle::pqc::frodokem::FrodoKEM976SHAKEParams>,
                action,
                skfile,
                pkfile,
                ctfile,
                *x,
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::FrodoKEM976_AES { action, skfile, pkfile, ctfile, x }) => {
            frodokem_cmd::frodokem_cmd(
                std::marker::PhantomData::<bouncycastle::pqc::frodokem::FrodoKEM976AESParams>,
                action,
                skfile,
                pkfile,
                ctfile,
                *x,
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::FrodoKEM1344_SHAKE { action, skfile, pkfile, ctfile, x }) => {
            frodokem_cmd::frodokem_cmd(
                std::marker::PhantomData::<bouncycastle::pqc::frodokem::FrodoKEM1344SHAKEParams>,
                action,
                skfile,
                pkfile,
                ctfile,
                *x,
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::FrodoKEM1344_AES { action, skfile, pkfile, ctfile, x }) => {
            frodokem_cmd::frodokem_cmd(
                std::marker::PhantomData::<bouncycastle::pqc::frodokem::FrodoKEM1344AESParams>,
                action,
                skfile,
                pkfile,
                ctfile,
                *x,
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::eFrodoKEM976_SHAKE { action, skfile, pkfile, ctfile, x }) => {
            frodokem_cmd::frodokem_cmd(
                std::marker::PhantomData::<bouncycastle::pqc::frodokem::eFrodoKEM976SHAKEParams>,
                action,
                skfile,
                pkfile,
                ctfile,
                *x,
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::eFrodoKEM976_AES { action, skfile, pkfile, ctfile, x }) => {
            frodokem_cmd::frodokem_cmd(
                std::marker::PhantomData::<bouncycastle::pqc::frodokem::eFrodoKEM976AESParams>,
                action,
                skfile,
                pkfile,
                ctfile,
                *x,
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::eFrodoKEM1344_SHAKE { action, skfile, pkfile, ctfile, x }) => {
            frodokem_cmd::frodokem_cmd(
                std::marker::PhantomData::<bouncycastle::pqc::frodokem::eFrodoKEM1344SHAKEParams>,
                action,
                skfile,
                pkfile,
                ctfile,
                *x,
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::eFrodoKEM1344_AES { action, skfile, pkfile, ctfile, x }) => {
            frodokem_cmd::frodokem_cmd(
                std::marker::PhantomData::<bouncycastle::pqc::frodokem::eFrodoKEM1344AESParams>,
                action,
                skfile,
                pkfile,
                ctfile,
                *x,
            )?;
        }
        Some(Subcommands::PARALLELHASH128 {
            length,
            block_size,
            customization,
            customization_hex,
            x,
        }) => {
            let s = sha3_cmd::load_customization(customization, customization_hex)?;
            sha3_cmd::parallelhash_cmd(Strength::Bits128, *length, *block_size, &s, *x)?;
        }
        Some(Subcommands::PARALLELHASH256 {
            length,
            block_size,
            customization,
            customization_hex,
            x,
        }) => {
            let s = sha3_cmd::load_customization(customization, customization_hex)?;
            sha3_cmd::parallelhash_cmd(Strength::Bits256, *length, *block_size, &s, *x)?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::RNG { len, mechanism, hash, cipher, seed_file, x }) => {
            rng_cmd::rng_cmd(*len, *mechanism, *hash, *cipher, seed_file, *x)?
        }
        #[cfg(bc_approved_only)]
        Some(Subcommands::RNG { len, mechanism, hash, cipher, x }) => {
            rng_cmd::rng_cmd(*len, *mechanism, *hash, *cipher, *x)?
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::POLY1305 { key, key_file, verify, x }) => {
            mac_cmd::poly1305_cmd(key, key_file, verify, *x)?
        }
        Some(Subcommands::SHA3_224 { x }) => {
            sha3_cmd::sha3_cmd(SHA3Variant::SHA3_224, *x)?;
        }
        Some(Subcommands::SHA3_256 { x }) => {
            sha3_cmd::sha3_cmd(SHA3Variant::SHA3_256, *x)?;
        }
        Some(Subcommands::SHA3_384 { x }) => {
            sha3_cmd::sha3_cmd(SHA3Variant::SHA3_384, *x)?;
        }
        Some(Subcommands::SHA3_512 { x }) => {
            sha3_cmd::sha3_cmd(SHA3Variant::SHA3_512, *x)?;
        }
        Some(Subcommands::SHA224 { x }) => {
            sha2_cmd::sha2_cmd(SHA2Variant::SHA224, *x)?;
        }
        Some(Subcommands::SHA256 { x }) => {
            sha2_cmd::sha2_cmd(SHA2Variant::SHA256, *x)?;
        }
        Some(Subcommands::SHA384 { x }) => {
            sha2_cmd::sha2_cmd(SHA2Variant::SHA384, *x)?;
        }
        Some(Subcommands::SHA512 { x }) => {
            sha2_cmd::sha2_cmd(SHA2Variant::SHA512, *x)?;
        }
        Some(Subcommands::SHA512_224 { x }) => {
            sha2_cmd::sha2_cmd(SHA2Variant::SHA512_224, *x)?;
        }
        Some(Subcommands::SHA512_256 { x }) => {
            sha2_cmd::sha2_cmd(SHA2Variant::SHA512_256, *x)?;
        }
        Some(Subcommands::SHAKE128 { length, x }) => {
            sha3_cmd::shake_cmd(Strength::Bits128, *length, *x)?;
        }
        Some(Subcommands::SHAKE256 { length, x }) => {
            sha3_cmd::shake_cmd(Strength::Bits256, *length, *x)?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::RSASVE_2048 { action, skfile, pkfile, ctfile, x }) => {
            rsasve_cmd::rsasve_2048_cmd(action, skfile, pkfile, ctfile, *x)?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::RSASVE_3072 { action, skfile, pkfile, ctfile, x }) => {
            rsasve_cmd::rsasve_3072_cmd(action, skfile, pkfile, ctfile, *x)?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::RSASVE_4096 { action, skfile, pkfile, ctfile, x }) => {
            rsasve_cmd::rsasve_4096_cmd(action, skfile, pkfile, ctfile, *x)?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::RSASVE_8192 { action, skfile, pkfile, ctfile, x }) => {
            rsasve_cmd::rsasve_8192_cmd(action, skfile, pkfile, ctfile, *x)?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::RSA_OAEP_2048 {
            action,
            hash,
            mgf_hash,
            label,
            skfile,
            pkfile,
            ctfile,
            x,
        }) => {
            rsa_oaep_cmd::rsa_oaep_2048_cmd(&OaepArgs {
                action,
                hash: *hash,
                mgf_hash: *mgf_hash,
                label,
                skfile,
                pkfile,
                ctfile,
                output_hex: *x,
            })?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::RSA_OAEP_3072 {
            action,
            hash,
            mgf_hash,
            label,
            skfile,
            pkfile,
            ctfile,
            x,
        }) => {
            rsa_oaep_cmd::rsa_oaep_3072_cmd(&OaepArgs {
                action,
                hash: *hash,
                mgf_hash: *mgf_hash,
                label,
                skfile,
                pkfile,
                ctfile,
                output_hex: *x,
            })?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::RSA_OAEP_4096 {
            action,
            hash,
            mgf_hash,
            label,
            skfile,
            pkfile,
            ctfile,
            x,
        }) => {
            rsa_oaep_cmd::rsa_oaep_4096_cmd(&OaepArgs {
                action,
                hash: *hash,
                mgf_hash: *mgf_hash,
                label,
                skfile,
                pkfile,
                ctfile,
                output_hex: *x,
            })?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::RSA_OAEP_8192 {
            action,
            hash,
            mgf_hash,
            label,
            skfile,
            pkfile,
            ctfile,
            x,
        }) => {
            rsa_oaep_cmd::rsa_oaep_8192_cmd(&OaepArgs {
                action,
                hash: *hash,
                mgf_hash: *mgf_hash,
                label,
                skfile,
                pkfile,
                ctfile,
                output_hex: *x,
            })?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::RSA_1024 { scheme, hash, pkfile, sigfile }) => {
            rsa_cmd::rsa_1024_cmd(scheme, hash, pkfile, sigfile)?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::RSA_1536 { scheme, hash, pkfile, sigfile }) => {
            rsa_cmd::rsa_1536_cmd(scheme, hash, pkfile, sigfile)?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::RSA_2048 { action, scheme, hash, skfile, pkfile, sigfile, x }) => {
            rsa_cmd::rsa_2048_cmd(action, scheme, hash, skfile, pkfile, sigfile, *x)?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::RSA_3072 { action, scheme, hash, skfile, pkfile, sigfile, x }) => {
            rsa_cmd::rsa_3072_cmd(action, scheme, hash, skfile, pkfile, sigfile, *x)?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::RSA_4096 { action, scheme, hash, skfile, pkfile, sigfile, x }) => {
            rsa_cmd::rsa_4096_cmd(action, scheme, hash, skfile, pkfile, sigfile, *x)?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::RSA_8192 { action, scheme, hash, skfile, pkfile, sigfile, x }) => {
            rsa_cmd::rsa_8192_cmd(action, scheme, hash, skfile, pkfile, sigfile, *x)?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::SM2 { action, idfile, skfile, pkfile, sigfile, x }) => {
            sm2_cmd::sm2_cmd(action, idfile, skfile, pkfile, sigfile, *x)?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::SM2_ENCRYPTION { action, skfile, pkfile, c1c2c3, x }) => {
            sm2_encryption_cmd::sm2_encryption_cmd(action, skfile, pkfile, *c1c2c3, *x)?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::RIPEMD128 { x }) => {
            ripemd_cmd::ripemd_cmd(RIPEMDVariant::RIPEMD128, *x)?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::RIPEMD160 { x }) => {
            ripemd_cmd::ripemd_cmd(RIPEMDVariant::RIPEMD160, *x)?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::RIPEMD256 { x }) => {
            ripemd_cmd::ripemd_cmd(RIPEMDVariant::RIPEMD256, *x)?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::RIPEMD320 { x }) => {
            ripemd_cmd::ripemd_cmd(RIPEMDVariant::RIPEMD320, *x)?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::SHA1 { x }) => {
            sha1_cmd::sha1_cmd(*x)?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::SM3 { x }) => {
            sm3_cmd::sm3_cmd(*x)?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::CAMELLIA128_CBC { direction, key, key_file, iv, iv_file, x }) => {
            cbc_cmd::cbc_cmd::<Camellia128Internal, 16>(
                direction, key, key_file, iv, iv_file, *x, "Camellia-128",
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::CAMELLIA192_CBC { direction, key, key_file, iv, iv_file, x }) => {
            cbc_cmd::cbc_cmd::<Camellia192Internal, 24>(
                direction, key, key_file, iv, iv_file, *x, "Camellia-192",
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::CAMELLIA256_CBC { direction, key, key_file, iv, iv_file, x }) => {
            cbc_cmd::cbc_cmd::<Camellia256Internal, 32>(
                direction, key, key_file, iv, iv_file, *x, "Camellia-256",
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::CAMELLIA128_CCM {
            direction,
            key,
            key_file,
            nonce,
            nonce_file,
            aad,
            aad_file,
            tag_len,
            x,
        }) => {
            ccm_cmd::ccm_cmd::<Camellia128Internal, 16>(
                direction, key, key_file, nonce, nonce_file, aad, aad_file, *tag_len, *x,
                "Camellia-128",
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::CAMELLIA128_CFB { direction, key, key_file, iv, iv_file, x }) => {
            cfb_cmd::cfb_cmd::<Camellia128Internal, 16>(
                direction, key, key_file, iv, iv_file, *x, "Camellia-128",
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::CAMELLIA128_OFB { direction, key, key_file, iv, iv_file, x }) => {
            ofb_cmd::ofb_cmd::<Camellia128Internal, 16>(
                direction, key, key_file, iv, iv_file, *x, "Camellia-128",
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::CAMELLIA192_CCM {
            direction,
            key,
            key_file,
            nonce,
            nonce_file,
            aad,
            aad_file,
            tag_len,
            x,
        }) => {
            ccm_cmd::ccm_cmd::<Camellia192Internal, 24>(
                direction, key, key_file, nonce, nonce_file, aad, aad_file, *tag_len, *x,
                "Camellia-192",
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::CAMELLIA192_CFB { direction, key, key_file, iv, iv_file, x }) => {
            cfb_cmd::cfb_cmd::<Camellia192Internal, 24>(
                direction, key, key_file, iv, iv_file, *x, "Camellia-192",
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::CAMELLIA192_OFB { direction, key, key_file, iv, iv_file, x }) => {
            ofb_cmd::ofb_cmd::<Camellia192Internal, 24>(
                direction, key, key_file, iv, iv_file, *x, "Camellia-192",
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::CAMELLIA256_CCM {
            direction,
            key,
            key_file,
            nonce,
            nonce_file,
            aad,
            aad_file,
            tag_len,
            x,
        }) => {
            ccm_cmd::ccm_cmd::<Camellia256Internal, 32>(
                direction, key, key_file, nonce, nonce_file, aad, aad_file, *tag_len, *x,
                "Camellia-256",
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::CAMELLIA256_CFB { direction, key, key_file, iv, iv_file, x }) => {
            cfb_cmd::cfb_cmd::<Camellia256Internal, 32>(
                direction, key, key_file, iv, iv_file, *x, "Camellia-256",
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::CAMELLIA256_OFB { direction, key, key_file, iv, iv_file, x }) => {
            ofb_cmd::ofb_cmd::<Camellia256Internal, 32>(
                direction, key, key_file, iv, iv_file, *x, "Camellia-256",
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::CAMELLIA128_CFB8 { direction, key, key_file, iv, iv_file, x }) => {
            cfb8_cmd::cfb8_cmd::<Camellia128Internal, 16>(
                direction, key, key_file, iv, iv_file, *x, "Camellia-128",
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::CAMELLIA192_CFB8 { direction, key, key_file, iv, iv_file, x }) => {
            cfb8_cmd::cfb8_cmd::<Camellia192Internal, 24>(
                direction, key, key_file, iv, iv_file, *x, "Camellia-192",
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::CAMELLIA256_CFB8 { direction, key, key_file, iv, iv_file, x }) => {
            cfb8_cmd::cfb8_cmd::<Camellia256Internal, 32>(
                direction, key, key_file, iv, iv_file, *x, "Camellia-256",
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::CAMELLIA128_CTR { direction, key, key_file, iv, iv_file, x }) => {
            ctr_cmd::ctr_cmd::<Camellia128Internal, 16>(
                direction, key, key_file, iv, iv_file, *x, "Camellia-128",
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::CAMELLIA128_GCM {
            direction,
            key,
            key_file,
            iv,
            iv_file,
            aad,
            aad_file,
            x,
        }) => {
            gcm_cmd::gcm_cmd::<Camellia128Internal, 16>(
                direction, key, key_file, iv, iv_file, aad, aad_file, *x, "Camellia-128",
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::CAMELLIA192_CTR { direction, key, key_file, iv, iv_file, x }) => {
            ctr_cmd::ctr_cmd::<Camellia192Internal, 24>(
                direction, key, key_file, iv, iv_file, *x, "Camellia-192",
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::CAMELLIA192_GCM {
            direction,
            key,
            key_file,
            iv,
            iv_file,
            aad,
            aad_file,
            x,
        }) => {
            gcm_cmd::gcm_cmd::<Camellia192Internal, 24>(
                direction, key, key_file, iv, iv_file, aad, aad_file, *x, "Camellia-192",
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::CAMELLIA256_CTR { direction, key, key_file, iv, iv_file, x }) => {
            ctr_cmd::ctr_cmd::<Camellia256Internal, 32>(
                direction, key, key_file, iv, iv_file, *x, "Camellia-256",
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::CAMELLIA256_GCM {
            direction,
            key,
            key_file,
            iv,
            iv_file,
            aad,
            aad_file,
            x,
        }) => {
            gcm_cmd::gcm_cmd::<Camellia256Internal, 32>(
                direction, key, key_file, iv, iv_file, aad, aad_file, *x, "Camellia-256",
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::ARIA128_CBC { direction, key, key_file, iv, iv_file, x }) => {
            cbc_cmd::cbc_cmd::<ARIA128Internal, 16>(
                direction, key, key_file, iv, iv_file, *x, "ARIA-128",
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::ARIA192_CBC { direction, key, key_file, iv, iv_file, x }) => {
            cbc_cmd::cbc_cmd::<ARIA192Internal, 24>(
                direction, key, key_file, iv, iv_file, *x, "ARIA-192",
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::ARIA256_CBC { direction, key, key_file, iv, iv_file, x }) => {
            cbc_cmd::cbc_cmd::<ARIA256Internal, 32>(
                direction, key, key_file, iv, iv_file, *x, "ARIA-256",
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::ARIA128_CCM {
            direction,
            key,
            key_file,
            nonce,
            nonce_file,
            aad,
            aad_file,
            tag_len,
            x,
        }) => {
            ccm_cmd::ccm_cmd::<ARIA128Internal, 16>(
                direction, key, key_file, nonce, nonce_file, aad, aad_file, *tag_len, *x,
                "ARIA-128",
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::ARIA128_CFB { direction, key, key_file, iv, iv_file, x }) => {
            cfb_cmd::cfb_cmd::<ARIA128Internal, 16>(
                direction, key, key_file, iv, iv_file, *x, "ARIA-128",
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::ARIA128_OFB { direction, key, key_file, iv, iv_file, x }) => {
            ofb_cmd::ofb_cmd::<ARIA128Internal, 16>(
                direction, key, key_file, iv, iv_file, *x, "ARIA-128",
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::ARIA192_CCM {
            direction,
            key,
            key_file,
            nonce,
            nonce_file,
            aad,
            aad_file,
            tag_len,
            x,
        }) => {
            ccm_cmd::ccm_cmd::<ARIA192Internal, 24>(
                direction, key, key_file, nonce, nonce_file, aad, aad_file, *tag_len, *x,
                "ARIA-192",
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::ARIA192_CFB { direction, key, key_file, iv, iv_file, x }) => {
            cfb_cmd::cfb_cmd::<ARIA192Internal, 24>(
                direction, key, key_file, iv, iv_file, *x, "ARIA-192",
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::ARIA192_OFB { direction, key, key_file, iv, iv_file, x }) => {
            ofb_cmd::ofb_cmd::<ARIA192Internal, 24>(
                direction, key, key_file, iv, iv_file, *x, "ARIA-192",
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::ARIA256_CCM {
            direction,
            key,
            key_file,
            nonce,
            nonce_file,
            aad,
            aad_file,
            tag_len,
            x,
        }) => {
            ccm_cmd::ccm_cmd::<ARIA256Internal, 32>(
                direction, key, key_file, nonce, nonce_file, aad, aad_file, *tag_len, *x,
                "ARIA-256",
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::ARIA256_CFB { direction, key, key_file, iv, iv_file, x }) => {
            cfb_cmd::cfb_cmd::<ARIA256Internal, 32>(
                direction, key, key_file, iv, iv_file, *x, "ARIA-256",
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::ARIA256_OFB { direction, key, key_file, iv, iv_file, x }) => {
            ofb_cmd::ofb_cmd::<ARIA256Internal, 32>(
                direction, key, key_file, iv, iv_file, *x, "ARIA-256",
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::ARIA128_CFB8 { direction, key, key_file, iv, iv_file, x }) => {
            cfb8_cmd::cfb8_cmd::<ARIA128Internal, 16>(
                direction, key, key_file, iv, iv_file, *x, "ARIA-128",
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::ARIA192_CFB8 { direction, key, key_file, iv, iv_file, x }) => {
            cfb8_cmd::cfb8_cmd::<ARIA192Internal, 24>(
                direction, key, key_file, iv, iv_file, *x, "ARIA-192",
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::ARIA256_CFB8 { direction, key, key_file, iv, iv_file, x }) => {
            cfb8_cmd::cfb8_cmd::<ARIA256Internal, 32>(
                direction, key, key_file, iv, iv_file, *x, "ARIA-256",
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::ARIA128_CTR { direction, key, key_file, iv, iv_file, x }) => {
            ctr_cmd::ctr_cmd::<ARIA128Internal, 16>(
                direction, key, key_file, iv, iv_file, *x, "ARIA-128",
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::ARIA128_GCM {
            direction,
            key,
            key_file,
            iv,
            iv_file,
            aad,
            aad_file,
            x,
        }) => {
            gcm_cmd::gcm_cmd::<ARIA128Internal, 16>(
                direction, key, key_file, iv, iv_file, aad, aad_file, *x, "ARIA-128",
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::ARIA192_CTR { direction, key, key_file, iv, iv_file, x }) => {
            ctr_cmd::ctr_cmd::<ARIA192Internal, 24>(
                direction, key, key_file, iv, iv_file, *x, "ARIA-192",
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::ARIA192_GCM {
            direction,
            key,
            key_file,
            iv,
            iv_file,
            aad,
            aad_file,
            x,
        }) => {
            gcm_cmd::gcm_cmd::<ARIA192Internal, 24>(
                direction, key, key_file, iv, iv_file, aad, aad_file, *x, "ARIA-192",
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::ARIA256_CTR { direction, key, key_file, iv, iv_file, x }) => {
            ctr_cmd::ctr_cmd::<ARIA256Internal, 32>(
                direction, key, key_file, iv, iv_file, *x, "ARIA-256",
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::ARIA256_GCM {
            direction,
            key,
            key_file,
            iv,
            iv_file,
            aad,
            aad_file,
            x,
        }) => {
            gcm_cmd::gcm_cmd::<ARIA256Internal, 32>(
                direction, key, key_file, iv, iv_file, aad, aad_file, *x, "ARIA-256",
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::SM4_CBC { direction, key, key_file, iv, iv_file, x }) => {
            cbc_cmd::cbc_cmd::<SM4Internal, 16>(direction, key, key_file, iv, iv_file, *x, "SM4")?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::SM4_CCM {
            direction,
            key,
            key_file,
            nonce,
            nonce_file,
            aad,
            aad_file,
            tag_len,
            x,
        }) => {
            ccm_cmd::ccm_cmd::<SM4Internal, 16>(
                direction, key, key_file, nonce, nonce_file, aad, aad_file, *tag_len, *x, "SM4",
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::SM4_CFB { direction, key, key_file, iv, iv_file, x }) => {
            cfb_cmd::cfb_cmd::<SM4Internal, 16>(direction, key, key_file, iv, iv_file, *x, "SM4")?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::SM4_OFB { direction, key, key_file, iv, iv_file, x }) => {
            ofb_cmd::ofb_cmd::<SM4Internal, 16>(direction, key, key_file, iv, iv_file, *x, "SM4")?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::SM4_CFB8 { direction, key, key_file, iv, iv_file, x }) => {
            cfb8_cmd::cfb8_cmd::<SM4Internal, 16>(
                direction, key, key_file, iv, iv_file, *x, "SM4",
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::SM4_CTR { direction, key, key_file, iv, iv_file, x }) => {
            ctr_cmd::ctr_cmd::<SM4Internal, 16>(direction, key, key_file, iv, iv_file, *x, "SM4")?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::SM4_GCM { direction, key, key_file, iv, iv_file, aad, aad_file, x }) => {
            gcm_cmd::gcm_cmd::<SM4Internal, 16>(
                direction, key, key_file, iv, iv_file, aad, aad_file, *x, "SM4",
            )?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::TDES_CBC { direction, key, key_file, iv, iv_file, x }) => {
            tdes_cbc_cmd::tdes_cbc_cmd(direction, key, key_file, iv, iv_file, *x)?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::TDES_CFB { direction, key, key_file, iv, iv_file, x }) => {
            tdes_cfb_cmd::tdes_cfb_cmd(direction, key, key_file, iv, iv_file, *x)?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::TDES_OFB { direction, key, key_file, iv, iv_file, x }) => {
            tdes_ofb_cmd::tdes_ofb_cmd(direction, key, key_file, iv, iv_file, *x)?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::TDES_CFB8 { direction, key, key_file, iv, iv_file, x }) => {
            tdes_cfb8_cmd::tdes_cfb8_cmd(direction, key, key_file, iv, iv_file, *x)?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::TDES_CTR { direction, key, key_file, iv, iv_file, x }) => {
            tdes_ctr_cmd::tdes_ctr_cmd(direction, key, key_file, iv, iv_file, *x)?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::TDES_ECB { direction, key, key_file, x }) => {
            tdes_ecb_cmd::tdes_ecb_cmd(direction, key, key_file, *x)?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::TDES2_CBC { action, key, key_file, iv, iv_file, x }) => {
            tdes2_cbc_cmd::tdes2_cbc_cmd(action, key, key_file, iv, iv_file, *x)?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::TDES2_CFB { action, key, key_file, iv, iv_file, x }) => {
            tdes2_cfb_cmd::tdes2_cfb_cmd(action, key, key_file, iv, iv_file, *x)?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::TDES2_OFB { action, key, key_file, iv, iv_file, x }) => {
            tdes2_ofb_cmd::tdes2_ofb_cmd(action, key, key_file, iv, iv_file, *x)?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::TDES2_CFB8 { action, key, key_file, iv, iv_file, x }) => {
            tdes2_cfb8_cmd::tdes2_cfb8_cmd(action, key, key_file, iv, iv_file, *x)?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::TDES2_CTR { action, key, key_file, iv, iv_file, x }) => {
            tdes2_ctr_cmd::tdes2_ctr_cmd(action, key, key_file, iv, iv_file, *x)?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::TDES2_ECB { action, key, key_file, x }) => {
            tdes2_ecb_cmd::tdes2_ecb_cmd(action, key, key_file, *x)?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::TSS1_011B { action, threshold, files, x }) => {
            tss1_cmd::tss1_cmd::<Poly011B>(action, *threshold, files, *x)?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::TSS1_011D { action, threshold, files, x }) => {
            tss1_cmd::tss1_cmd::<Poly011D>(action, *threshold, files, *x)?;
        }
        Some(Subcommands::TUPLEHASH128 {
            length,
            elements,
            customization,
            customization_hex,
            x,
        }) => {
            let s = sha3_cmd::load_customization(customization, customization_hex)?;
            sha3_cmd::tuplehash_cmd(Strength::Bits128, *length, elements, &s, *x)?;
        }
        Some(Subcommands::TUPLEHASH256 {
            length,
            elements,
            customization,
            customization_hex,
            x,
        }) => {
            let s = sha3_cmd::load_customization(customization, customization_hex)?;
            sha3_cmd::tuplehash_cmd(Strength::Bits256, *length, elements, &s, *x)?;
        }
        Some(Subcommands::AES128_CMAC { key, key_file, verify, x }) => {
            mac_cmd::aes128_cmac_cmd(key, key_file, verify, *x)?
        }
        Some(Subcommands::AES128_GMAC { key, key_file, iv, iv_file, verify, x }) => {
            mac_cmd::aes128_gmac_cmd(key, key_file, iv, iv_file, verify, *x)?
        }
        Some(Subcommands::AES192_CMAC { key, key_file, verify, x }) => {
            mac_cmd::aes192_cmac_cmd(key, key_file, verify, *x)?
        }
        Some(Subcommands::AES192_GMAC { key, key_file, iv, iv_file, verify, x }) => {
            mac_cmd::aes192_gmac_cmd(key, key_file, iv, iv_file, verify, *x)?
        }
        Some(Subcommands::AES256_CMAC { key, key_file, verify, x }) => {
            mac_cmd::aes256_cmac_cmd(key, key_file, verify, *x)?
        }
        Some(Subcommands::AES256_GMAC { key, key_file, iv, iv_file, verify, x }) => {
            mac_cmd::aes256_gmac_cmd(key, key_file, iv, iv_file, verify, *x)?
        }
        Some(Subcommands::CSHAKE128 {
            length,
            function_name,
            customization,
            customization_hex,
            x,
        }) => {
            let n = function_name.as_deref().unwrap_or("").as_bytes();
            let s = sha3_cmd::load_customization(customization, customization_hex)?;
            sha3_cmd::cshake_cmd(Strength::Bits128, *length, n, &s, *x)?;
        }
        Some(Subcommands::KMACXOF128 {
            length,
            customization,
            customization_hex,
            key,
            key_file,
            x,
        }) => {
            let s = sha3_cmd::load_customization(customization, customization_hex)?;
            mac_cmd::kmacxof_cmd(Strength::Bits128, *length, &s, key, key_file, *x)?
        }
        Some(Subcommands::TUPLEHASHXOF128 {
            length,
            elements,
            customization,
            customization_hex,
            x,
        }) => {
            let s = sha3_cmd::load_customization(customization, customization_hex)?;
            sha3_cmd::tuplehashxof_cmd(Strength::Bits128, *length, elements, &s, *x)?;
        }
        Some(Subcommands::PARALLELHASHXOF128 {
            length,
            block_size,
            customization,
            customization_hex,
            x,
        }) => {
            let s = sha3_cmd::load_customization(customization, customization_hex)?;
            sha3_cmd::parallelhashxof_cmd(Strength::Bits128, *length, *block_size, &s, *x)?;
        }
        Some(Subcommands::CSHAKE256 {
            length,
            function_name,
            customization,
            customization_hex,
            x,
        }) => {
            let n = function_name.as_deref().unwrap_or("").as_bytes();
            let s = sha3_cmd::load_customization(customization, customization_hex)?;
            sha3_cmd::cshake_cmd(Strength::Bits256, *length, n, &s, *x)?;
        }
        Some(Subcommands::KMACXOF256 {
            length,
            customization,
            customization_hex,
            key,
            key_file,
            x,
        }) => {
            let s = sha3_cmd::load_customization(customization, customization_hex)?;
            mac_cmd::kmacxof_cmd(Strength::Bits256, *length, &s, key, key_file, *x)?
        }
        Some(Subcommands::TUPLEHASHXOF256 {
            length,
            elements,
            customization,
            customization_hex,
            x,
        }) => {
            let s = sha3_cmd::load_customization(customization, customization_hex)?;
            sha3_cmd::tuplehashxof_cmd(Strength::Bits256, *length, elements, &s, *x)?;
        }
        Some(Subcommands::PARALLELHASHXOF256 {
            length,
            block_size,
            customization,
            customization_hex,
            x,
        }) => {
            let s = sha3_cmd::load_customization(customization, customization_hex)?;
            sha3_cmd::parallelhashxof_cmd(Strength::Bits256, *length, *block_size, &s, *x)?;
        }
        Some(Subcommands::HMAC_SHA224 { key, key_file, verify, x }) => {
            mac_cmd::mac_cmd(HMACVariant::SHA224, key, key_file, verify, *x)?
        }
        Some(Subcommands::HMAC_SHA384 { key, key_file, verify, x }) => {
            mac_cmd::mac_cmd(HMACVariant::SHA384, key, key_file, verify, *x)?
        }
        Some(Subcommands::HMAC_SHA3_224 { key, key_file, verify, x }) => {
            mac_cmd::mac_cmd(HMACVariant::SHA3_224, key, key_file, verify, *x)?
        }
        Some(Subcommands::HMAC_SHA3_256 { key, key_file, verify, x }) => {
            mac_cmd::mac_cmd(HMACVariant::SHA3_256, key, key_file, verify, *x)?
        }
        Some(Subcommands::HMAC_SHA3_384 { key, key_file, verify, x }) => {
            mac_cmd::mac_cmd(HMACVariant::SHA3_384, key, key_file, verify, *x)?
        }
        Some(Subcommands::HMAC_SHA3_512 { key, key_file, verify, x }) => {
            mac_cmd::mac_cmd(HMACVariant::SHA3_512, key, key_file, verify, *x)?
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::Ed25519 { action, skfile, pkfile, sigfile, x }) => {
            ed25519_cmd::ed25519_cmd(&Ed25519Variant::Pure, action, skfile, pkfile, sigfile, *x)?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::Ed25519ph { action, ctxfile, skfile, pkfile, sigfile, x }) => {
            let variant = Ed25519Variant::Prehash { ctxfile };
            ed25519_cmd::ed25519_cmd(&variant, action, skfile, pkfile, sigfile, *x)?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::Ed448 { action, ctxfile, skfile, pkfile, sigfile, x }) => {
            let variant = Ed448Variant::Pure;
            ed448_cmd::ed448_cmd(&variant, action, ctxfile, skfile, pkfile, sigfile, *x)?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::Ed448ph { action, ctxfile, skfile, pkfile, sigfile, x }) => {
            let variant = Ed448Variant::Prehash;
            ed448_cmd::ed448_cmd(&variant, action, ctxfile, skfile, pkfile, sigfile, *x)?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::X25519 { action, skfile, pkfile, ctfile, x }) => {
            x25519_cmd::x25519_cmd(action, skfile, pkfile, ctfile, *x)?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::X448 { action, skfile, pkfile, ctfile, x }) => {
            x448_cmd::x448_cmd(action, skfile, pkfile, ctfile, *x)?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::TLSClient(args)) => {
            tls_cmd::tls_client_cmd(args)?;
        }
        #[cfg(not(bc_approved_only))]
        Some(Subcommands::TLSServer(args)) => {
            tls_cmd::tls_server_cmd(args)?;
        }
        #[cfg(any(feature = "fips", bc_approved_only))]
        Some(Subcommands::FipsSelfTest) => fips_cmd::fips_self_test_cmd()?,
        #[cfg(any(feature = "fips", bc_approved_only))]
        Some(Subcommands::FipsInfo) => fips_cmd::fips_info_cmd()?,
        None => {
            eprintln!("No command provided. See -h")
        }
    }
    Ok(())
}
