//! Signs a file as CMS signed-data and verifies it again, a piece at a time through the
//! `std::io` traits: `StreamOutput` sends on what the writer produces and `StreamInput`
//! reads the message for the reader. Memory use does not depend on the file's size. The
//! signer is an ECDSA P-256 key with SHA-256, its certificate carried in the message.
//!
//! The content is digested as it passes, on both sides: the signer signs the digest once
//! the content has been written, and the verifier checks the signer against the digest of
//! what it read. What was read is the signer's only if that check passes.
//!
//! ```text
//! cargo run --release -p bouncycastle-pkix --example cms_signed_data_stream
//! ```

mod common;

use std::error::Error;
use std::fs::File;
use std::io::{self, BufWriter, Read, Write};
use std::path::Path;

use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
use bouncycastle_pkix::asn1::Int;
use bouncycastle_pkix::cms::{
    SignedDataStreamBuilder, SignedDataStreamReader, SignerIdentifier, StreamInput, StreamOutput,
};
use bouncycastle_pkix::operator::{AnyKeyVerifierProvider, KeySigner};
use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
use bouncycastle_pkix::x509::{Certificate, CertificateBuilder, NameBuilder, Time, Validity};
use bouncycastle_rng::DefaultRNG;

/// The content is read, and written, this much at a time.
const PIECE: usize = 64 * 1024;

/// Signs what `content` yields with `sk`, whose certificate is `certificate`.
fn sign(
    mut content: impl Read,
    message: impl Write,
    certificate: &Certificate<'_>,
    sk: &ECDSAPrivateKey<P256, SHA256>,
) -> Result<(), Box<dyn Error>> {
    let mut rng = DefaultRNG::default();
    // The signer is named before the content, since its digest algorithm is written
    // there, and signs after it.
    let sid = SignerIdentifier::from_certificate(certificate);
    let signer = KeySigner::new(sk, &mut rng)?;
    let certificates = [certificate.clone()];
    let mut builder = SignedDataStreamBuilder::new().with_certificates(&certificates);
    builder.add_signer(&sid, &signer)?;

    // The writer does no I/O: the output sends on what each of its steps produces.
    let mut output = StreamOutput::new(message);
    let mut writer = builder.start_stream(&mut output)?;

    // The content, each piece one segment of the message, digested as it passes.
    let mut piece = vec![0u8; PIECE];
    loop {
        let read = content.read(&mut piece)?;
        if read == 0 {
            break;
        }
        output.write_signed_content(&mut writer, &piece[..read])?;
    }

    // The certificate and the signer, over the digest the writer kept, then the end of
    // the message.
    output.write_signer(&mut writer, &sid, signer)?;
    Ok(output.finish_signed(writer)?)
}

/// Reads what `message` yields into `content` and verifies its signer with the key of
/// the certificate it carries. The content is the signer's only if this returns `Ok`.
fn verify(message: impl Read, mut content: impl Write) -> Result<(), Box<dyn Error>> {
    // The reader does no I/O: the input reads the message for it, a piece at a time.
    // The scratch holds what is around the content: the certificates are most of it.
    let mut scratch = Vec::new();
    let mut reader = SignedDataStreamReader::new_vec_backed(&mut scratch);
    let mut input = StreamInput::new(message, PIECE);

    // Up to the content: the header names the digest algorithms, and the reader digests
    // the content under each as it passes.
    input.read_header(&mut reader)?;
    while let Some(piece) = input.read_content(&mut reader)? {
        content.write_all(piece)?;
    }

    // After the content: the certificates and the signers. Taking the key from the
    // message's own certificate proves only that the message is consistent with itself; a
    // real relying party trusts the certificate first (RFC 5652 Section 5.6).
    let trailer = reader.trailer()?;
    for signer in trailer.signers() {
        let signer = signer?;
        let certificate =
            trailer.find_certificate(&signer.sid)?.ok_or("no certificate for the signer")?;
        let provider = AnyKeyVerifierProvider::from_certificate(&certificate)?;
        reader.verify_signer(&signer, &provider)?;
    }
    Ok(content.flush()?)
}

fn main() -> Result<(), Box<dyn Error>> {
    common::in_temp_dir("bc-pkix-signed-stream", run)
}

fn run(dir: &Path) -> Result<(), Box<dyn Error>> {
    let (plain, message, read) = (dir.join("plain"), dir.join("message"), dir.join("read"));

    // 64 MiB of content.
    common::write_content(&plain)?;

    // The signer's key and a self-signed certificate for it.
    let mut rng = DefaultRNG::default();
    let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng)?;
    let mut spki_scratch = Vec::new();
    let mut name_scratch = Vec::new();
    let name = NameBuilder::new_vec_backed(&mut name_scratch)
        .with_common_name("Example Signer")
        .finish()?;
    let der = CertificateBuilder::self_signed(
        Int::new(&[0x30, 0x01])?,
        name,
        Validity::new(Time::new(2026, 12, 1, 0, 0, 0)?, Time::new(2027, 12, 1, 0, 0, 0)?),
        pk.to_spki_vec_backed(&mut spki_scratch)?,
    )
    .sign(KeySigner::new(&sk, &mut rng)?)?;
    let certificate = Certificate::from_der(&der)?;

    sign(File::open(&plain)?, BufWriter::new(File::create(&message)?), &certificate, &sk)?;
    println!("{} octets of content", std::fs::metadata(&plain)?.len());
    println!("{} octets of message", std::fs::metadata(&message)?.len());

    verify(File::open(&message)?, BufWriter::new(File::create(&read)?))?;
    assert_eq!(std::fs::read(&read)?, std::fs::read(&plain)?);
    println!("read and verified");

    // One changed octet in the middle of the message: the signer does not verify.
    let mut changed = std::fs::read(&message)?;
    let middle = changed.len() / 2;
    changed[middle] ^= 1;
    let refused = verify(&changed[..], io::sink());
    println!("a changed message: {}", refused.expect_err("the digest is another"));
    Ok(())
}
