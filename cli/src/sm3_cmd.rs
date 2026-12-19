use crate::error::CliError;
use crate::helpers::stream_hash;
use bouncycastle::digest::sm3::SM3;

pub(crate) fn sm3_cmd(output_hex: bool) -> Result<(), CliError> {
    stream_hash(SM3::new(), output_hex)
}
