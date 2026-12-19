//! TDES-CFB8 encryption and decryption, streaming stdin to stdout.
//!
//! Only the mode wiring lives here: the IV convention, key loading and stdin framing are in
//! [`crate::helpers::stream_mode_helpers`] (and [`crate::helpers::block_mode_helpers`] for the
//! key and IV loaders), shared with the
//! AES stream commands and `tdes-cfb` / `tdes-ctr`. See those modules for the command-line
//! contract. The block, and so the IV, is 8 bytes.
//!
//! CFB8 (SP 800-38A Sec 6.3 with `s = 8`; TCFB with `s = 8` in Appendix E) is a **different,
//! non-interoperable mode** from `tdes-cfb`: the two ciphertexts agree only on their first byte. It
//! also costs one TDES call per byte, eight times the work of `tdes-cfb`, so prefer that unless a
//! byte-granular mode is specifically required. The SP 800-67 Rev 2 Sec 3.4 bound counts the
//! blocks TDEA processes, so `encrypt` here refuses input past 2^20 bytes, 1 MiB, where the modes
//! that process one block per 8 bytes allow 8 MiB.
//!
//! # Warning
//!
//! CFB8 provides confidentiality only. It does not detect tampering, and neither the ciphertext nor
//! the IV is authenticated. Do not decrypt data you have not authenticated separately.
//!
//! TDEA is a legacy algorithm, disallowed for encryption by NIST SP 800-131A Rev 2 after 2023; see
//! the `bouncycastle_symmetric::tdes` module docs.

use crate::error::CliError;
use crate::helpers::block_mode_helpers::TDEA_LIMIT_CFB8;
use crate::helpers::block_mode_helpers::{CipherDirection, load_iv, load_key_object};
use crate::helpers::stream_mode_helpers::{AsIV, run_stream_mode_bounded};
use bouncycastle::symmetric::modes::CFB8;
use bouncycastle::symmetric::tdes::{BLOCK_LEN, KEY_LEN, TDES3Key};

pub(crate) fn tdes_cfb8_cmd(
    action: &CipherDirection,
    key: &Option<String>,
    key_file: &Option<String>,
    iv: &Option<String>,
    iv_file: &Option<String>,
    output_hex: bool,
) -> Result<(), CliError> {
    let key = load_key_object::<TDES3Key<CFB8>, KEY_LEN>(key, key_file, "TDES")?;
    run_stream_mode_bounded::<AsIV, _, KEY_LEN, BLOCK_LEN>(
        action,
        &key,
        load_iv(iv, iv_file)?,
        output_hex,
        Some(&TDEA_LIMIT_CFB8),
    )
}
