//! TDES-CFB64 encryption and decryption, streaming stdin to stdout.
//!
//! Only the mode wiring lives here: the IV convention, key loading and stdin framing are in
//! [`crate::helpers::stream_mode_helpers`] (and [`crate::helpers::block_mode_helpers`] for the
//! key and IV loaders), shared with the
//! AES stream commands and `tdes-cfb8` / `tdes-ctr`. See those modules for the command-line
//! contract. The block, and so the IV, is 8 bytes; the segment is the full block, so this is CFB64
//! -- the TCFB mode of SP 800-38A Appendix E with `s = 64`.
//!
//! # Any length
//!
//! CFB is a stream cipher: input of any length is accepted, nothing is padded, and the output is
//! exactly as long as the input.
//!
//! # Warning
//!
//! CFB provides confidentiality only. It does not detect tampering, and neither the ciphertext nor
//! the IV is authenticated. Do not decrypt data you have not authenticated separately.
//!
//! TDEA is a legacy algorithm, disallowed for encryption by NIST SP 800-131A Rev 2 after 2023; see
//! the `bouncycastle_symmetric::tdes` module docs.

use crate::error::CliError;
use crate::helpers::block_mode_helpers::TDEA_LIMIT;
use crate::helpers::block_mode_helpers::{CipherDirection, load_iv, load_key_object};
use crate::helpers::stream_mode_helpers::{AsIV, run_stream_mode_bounded};
use bouncycastle::symmetric::modes::CFB;
use bouncycastle::symmetric::tdes::{BLOCK_LEN, KEY_LEN, TDES3Key};

pub(crate) fn tdes_cfb_cmd(
    action: &CipherDirection,
    key: &Option<String>,
    key_file: &Option<String>,
    iv: &Option<String>,
    iv_file: &Option<String>,
    output_hex: bool,
) -> Result<(), CliError> {
    let key = load_key_object::<TDES3Key<CFB>, KEY_LEN>(key, key_file, "TDES")?;
    run_stream_mode_bounded::<AsIV, _, KEY_LEN, BLOCK_LEN>(
        action,
        &key,
        load_iv(iv, iv_file)?,
        output_hex,
        Some(&TDEA_LIMIT),
    )
}
