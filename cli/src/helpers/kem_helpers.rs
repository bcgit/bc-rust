//! `encaps` and `decaps` for a KEM whose keys take no parameters: the two actions of the DHKEM
//! commands (`x25519`, `eccdh-p256` and its siblings), written once over the key roles.

use crate::error::CliError;
use crate::helpers::{
    flush_stdout, read_input_file_or_stdin, read_secret_file, required_file, write_bytes_or_hex,
    write_bytes_or_hex_to_file, write_secret_bytes_or_hex, write_stdout,
};
use bouncycastle::core::kem_key::{DecapsulatingKey, EncapsulatingKey};
use bouncycastle::core::key_material::KeyMaterialTrait;
use bouncycastle::core::traits::{PrivateKey, PublicKey};
use bouncycastle::rng::HashDRBG_SHA512;

/// Encapsulation against the public key in `--pkfile` or on stdin. With `--ctfile` the
/// ciphertext goes to the file and the shared secret to stdout; without it both go to stdout in
/// hex, the ciphertext first, separated by a newline.
pub(crate) fn encaps_cmd<PK, const PK_LEN: usize, const CT_LEN: usize, const SS_LEN: usize>(
    pkfile: &Option<String>,
    ctfile: &Option<String>,
    output_hex: bool,
    alg_name: &str,
) -> Result<(), CliError>
where
    PK: PublicKey<PK_LEN> + EncapsulatingKey<(), CT_LEN, SS_LEN>,
{
    let pk = PK::from_bytes(&read_input_file_or_stdin(pkfile)?).map_err(|_| {
        CliError::Error(format!("couldn't parse the input as a valid {alg_name} public key."))
    })?;
    let (ct, ss) = pk
        .encaps(&mut HashDRBG_SHA512::new_from_os(), ())
        .map_err(|e| CliError::Error(format!("encapsulation failed: {e:?}")))?;
    if let Some(ctfile) = ctfile {
        write_bytes_or_hex_to_file(&ct, ctfile, output_hex)?;
        write_secret_bytes_or_hex(ss.ref_to_bytes(), output_hex)?;
    } else {
        write_bytes_or_hex(&ct, true)?;
        write_stdout(b"\n")?;
        write_secret_bytes_or_hex(ss.ref_to_bytes(), true)?;
    }
    drop(ss);
    flush_stdout()
}

/// Decapsulation of the ciphertext in `--ctfile` or on stdin with the private key in
/// `--skfile`; the shared secret goes to stdout.
pub(crate) fn decaps_cmd<SK, const SK_LEN: usize, const CT_LEN: usize, const SS_LEN: usize>(
    skfile: &Option<String>,
    ctfile: &Option<String>,
    output_hex: bool,
    alg_name: &str,
) -> Result<(), CliError>
where
    SK: PrivateKey<SK_LEN> + DecapsulatingKey<(), CT_LEN, SS_LEN>,
{
    let skfile = required_file(skfile, "skfile")?;
    // The ciphertext is checked before the private key is read.
    let ct = read_input_file_or_stdin(ctfile)?;
    let Ok(ct) = <[u8; CT_LEN]>::try_from(ct.as_slice()) else {
        return Err(CliError::Error("ciphertext is not the correct length.".to_string()));
    };
    // The key file's bytes are dropped, and so wiped, as soon as the key is parsed from them.
    let sk = {
        let bytes = read_secret_file(skfile)?;
        SK::from_bytes(bytes.ref_to_bytes())
    }
    .map_err(|_| {
        CliError::Error(format!("couldn't parse the input as a valid {alg_name} private key."))
    })?;
    let ss =
        sk.decaps(&ct, ()).map_err(|e| CliError::Error(format!("decapsulation failed: {e:?}")))?;
    drop(sk);
    write_secret_bytes_or_hex(ss.ref_to_bytes(), output_hex)?;
    drop(ss);
    flush_stdout()
}
