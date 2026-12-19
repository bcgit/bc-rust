//! Two-key TDES-CFB8 decryption, streaming stdin to stdout.
//!
//! Decryption only: NIST SP 800-131A Rev 2 Table 1 disallows two-key TDEA for encryption,
//! `TDES2Key::create_encryptor` does not compile, and
//! [`DecryptOnlyAction`] has no `encrypt`. Everything else is `tdes-cfb8 decrypt` -- the first 8
//! bytes of input are the IV unless `--iv` supplies it, the rest any length -- see
//! [`crate::tdes_cfb8_cmd`] for how CFB8 differs from CFB64, and
//! [`crate::helpers::stream_mode_helpers`]. The key is the 16-byte `KEY1 || KEY2`.

use crate::error::CliError;
use crate::helpers::block_mode_helpers::{DecryptOnlyAction, load_iv, load_key_object};
use crate::helpers::stream_mode_helpers::decrypt_stream;
use bouncycastle::symmetric::modes::CFB8;
use bouncycastle::symmetric::tdes::{BLOCK_LEN, KEY_LEN_2KEY, TDES2Key};

pub(crate) fn tdes2_cfb8_cmd(
    action: &DecryptOnlyAction,
    key: &Option<String>,
    key_file: &Option<String>,
    iv: &Option<String>,
    iv_file: &Option<String>,
    output_hex: bool,
) -> Result<(), CliError> {
    let DecryptOnlyAction::Decrypt = action;
    let key = load_key_object::<TDES2Key<CFB8>, KEY_LEN_2KEY>(key, key_file, "two-key TDES")?;
    decrypt_stream::<_, KEY_LEN_2KEY, BLOCK_LEN>(&key, load_iv(iv, iv_file)?, output_hex)
}
