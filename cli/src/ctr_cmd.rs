//! CTR encryption and decryption over any 128-bit block permutation, streaming stdin to
//! stdout: the `aes*-ctr`, `aria*-ctr`, `camellia*-ctr` and `sm4-ctr` commands, one generic
//! function that `main` instantiates per cipher and key length.
//!
//! Only the mode wiring lives here: the nonce convention, key loading and stdin framing are in
//! [`crate::helpers::stream_mode_helpers`] (and [`crate::helpers::block_mode_helpers`] for the key loader), shared with the
//! `aes*-cfb` and `aes*-cfb8` commands. See those modules for the command-line contract.
//!
//! # The nonce is 12 bytes and the counter is 4
//!
//! NIST SP 800-38A Sec 6.5 builds CTR on a sequence of counter blocks, and Appendix B.2's second
//! approach makes each one a message nonce followed by a counter. These commands use the
//! `AES_CTR_*` aliases, so the nonce is **12 bytes** and the counter is the remaining 4, giving
//! 2^32 blocks -- 64 GiB -- in a single message.
//!
//! `encrypt` writes that 12-byte nonce as the first bytes of its output and `decrypt` reads it back,
//! exactly as the other modes do with their IVs; note that it is 12 bytes here, not 16.
//!
//! # Any length
//!
//! CTR is a stream cipher: input of any length is accepted, nothing is padded, and the output is
//! exactly as long as the input.
//!
//! # Warning
//!
//! CTR provides confidentiality only. It does not detect tampering, and neither the ciphertext nor
//! the nonce is authenticated. It is the most malleable of the modes here: flipping any ciphertext
//! bit flips exactly the corresponding plaintext bit and affects nothing else (SP 800-38A
//! Appendix D, Table D.2, "SBE in the decryption of Cj"), so an attacker can edit the plaintext at
//! will, wherever they like, without any garbling to give it away. Do not decrypt data you have not
//! authenticated separately.
//!
//! A repeated nonce is fatal here rather than merely unwise: the same nonce under the same key
//! gives the same keystream, and two messages XORed with the same keystream leak their XOR. The
//! nonce is drawn from the OS-backed DRBG for exactly that reason. `--iv` / `--iv-file` exist for
//! reproducing published vectors and for formats that carry the nonce themselves; with them, its
//! uniqueness under the key is the caller's to keep.

use crate::helpers::block_mode_helpers::{CipherDirection, load_iv, load_key_object};
use crate::helpers::stream_mode_helpers::{AsNonce, run_stream_mode};
use bouncycastle::core::hazmat::ElectronicCodeBook;
use bouncycastle::core::symmetric_key::{SymmetricDecryptionKey, SymmetricNonceEncryptionKey};
use bouncycastle::core::traits::{StreamCipherDecryptor, StreamCipherEncryptor};
use bouncycastle::symmetric::BlockCipherKey;
use bouncycastle::symmetric::aes::CTR_NONCE_LEN;
use bouncycastle::symmetric::modes::CTR;
use bouncycastle::symmetric::modes::ModeNames;

/// The 128-bit block of the ciphers these commands serve; TDES has its own commands.
const BLOCK_LEN: usize = 16;

// Every block cipher crate fixes the same CTR nonce length, so one command serves them all.
const _: () = assert!(
    CTR_NONCE_LEN == bouncycastle::symmetric::aria::CTR_NONCE_LEN
        && CTR_NONCE_LEN == bouncycastle::symmetric::camellia::CTR_NONCE_LEN
        && CTR_NONCE_LEN == bouncycastle::symmetric::sm4::CTR_NONCE_LEN
);

/// CTR under a `KEY_LEN`-byte key for the permutation `P`; `alg` names the cipher and key
/// length in messages.
pub(crate) fn ctr_cmd<P, const KEY_LEN: usize>(
    action: &CipherDirection,
    key: &Option<String>,
    key_file: &Option<String>,
    iv: &Option<String>,
    iv_file: &Option<String>,
    output_hex: bool,
    alg: &str,
) where
    P: ElectronicCodeBook<KEY_LEN, BLOCK_LEN> + ModeNames + Clone,
{
    run::<_, KEY_LEN>(
        action,
        &load_key_object::<BlockCipherKey<P, CTR<CTR_NONCE_LEN>>, KEY_LEN>(key, key_file, alg),
        load_iv::<CTR_NONCE_LEN>(iv, iv_file),
        output_hex,
    );
}

/// Dispatches to the shared streaming loops with `CTRWorker` filled in as the mode.
fn run<'k, K, const KEY_LEN: usize>(
    action: &CipherDirection,
    key: &'k K,
    iv: Option<[u8; CTR_NONCE_LEN]>,
    output_hex: bool,
) where
    K: SymmetricNonceEncryptionKey<KEY_LEN, CTR_NONCE_LEN, 0>
        + SymmetricDecryptionKey<KEY_LEN, CTR_NONCE_LEN, 0>,
    K::Encryptor<'k>: StreamCipherEncryptor<CTR_NONCE_LEN>,
    K::Decryptor<'k>: StreamCipherDecryptor<CTR_NONCE_LEN>,
{
    run_stream_mode::<AsNonce, K, KEY_LEN, CTR_NONCE_LEN>(action, key, iv, output_hex)
}
