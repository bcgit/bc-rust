//! A time-stamp exchange (RFC 3161), both sides in one program: a
//! requester asks for a time-stamp over a SHA-256 digest, a TSA with an ECDSA P-256 key and a
//! self-signed certificate answers, and the requester validates the response against its
//! request and verifies the token. The request and the response are written beside the path
//! given as the first argument (default `stamp`), as `stamp.tsq` and `stamp.tsr`.
//!
//! ```text
//! cargo run -p bouncycastle-pkix --example tsp_round_trip -- stamp
//! openssl ts -query -in stamp.tsq -text
//! openssl ts -reply -in stamp.tsr -text
//! ```
//!
//! Verifying against the certificate the TSA here hands over proves only that the exchange
//! is consistent with itself; a real requester trusts the TSA's certificate first (RFC 3161
//! Section 2.2).

use bouncycastle_core::traits::{HashOneShot, KeyPairGenerator};
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
use bouncycastle_pkix::asn1::{GeneralizedTime, Int, oid};
use bouncycastle_pkix::operator::KeySigner;
use bouncycastle_pkix::operator::oid::ID_SHA256;
use bouncycastle_pkix::tsp::{MessageImprint, TimeStampReq, TimeStampResp, TimeStampTokenBuilder};
use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
use bouncycastle_pkix::x509::{
    CertificateBuilder, ExtensionsBuilder, NameBuilder, Time, Validity, oid as x509_oid,
};
use bouncycastle_rng::DefaultRNG;

const DOCUMENT: &[u8] = b"The quick brown fox jumps over the lazy dog.";

type TsaKey = ECDSAPrivateKey<P256, SHA256>;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = &std::env::args().nth(1).unwrap_or_else(|| "stamp".to_owned());
    let mut rng = DefaultRNG::default();
    let (tsa_key, tsa_certificate) = tsa(&mut rng)?;

    // --- The requester asks -----------------------------------------------------------

    // The document's digest, a 64-bit random nonce (RFC 3161 Section 2.4.1), and a
    // request for the TSA's certificate.
    let digest = SHA256::hash(DOCUMENT);
    let mut nonce = [0u8; 8];
    let request = TimeStampReq::new(MessageImprint::new(ID_SHA256, &digest))
        .with_random_nonce(&mut rng, &mut nonce)?
        .with_cert_req(true);
    let request_der = request.encode()?;
    write(&format!("{path}.tsq"), &request_der)?;

    // --- The TSA answers --------------------------------------------------------------

    // The time and the serial number are the TSA's own: a trusted clock, and a number it
    // never repeats.
    let received = TimeStampReq::from_der(&request_der)?;
    let policy = oid!("1.3.6.1.4.1.22554.5.1");
    let serial_number = Int::new(&[0x01])?;
    let time = GeneralizedTime::new(2026, 12, 11, 9, 30, 0, 0)?;
    let signer = KeySigner::new(&tsa_key, &mut rng)?;
    let response_der = TimeStampTokenBuilder::for_request(
        &tsa_certificate, &received, policy, serial_number, time,
    )?
    .sign_response(signer)?;
    write(&format!("{path}.tsr"), &response_der)?;

    // --- The requester checks ---------------------------------------------------------

    // The response against the request, then the token against the TSA's certificate and
    // the key in it.
    let response = TimeStampResp::from_ber(&response_der, &mut [])?;
    let token = response.validate(&request)?;
    token.verify_by_certificate(&tsa_certificate)?;
    token.tst_info().check_imprint(&ID_SHA256, &digest)?;
    println!(
        "time-stamped at {:?}, serial number {:?}",
        token.tst_info().gen_time,
        token.tst_info().serial_number
    );
    Ok(())
}

/// A TSA's key and self-signed certificate: the extended key usage is critical and names
/// time-stamping alone (RFC 3161 Section 2.3).
fn tsa(rng: &mut DefaultRNG) -> Result<(TsaKey, Vec<u8>), Box<dyn std::error::Error>> {
    let (pk, sk) = TsaKey::generate(rng)?;
    let mut spki_scratch = Vec::new();
    let mut name_scratch = Vec::new();
    let name =
        NameBuilder::new_vec_backed(&mut name_scratch).with_common_name("Example TSA").finish()?;
    let mut extensions_scratch = Vec::new();
    let extensions = ExtensionsBuilder::new_vec_backed(&mut extensions_scratch)
        .with_extended_key_usage(true, &[x509_oid::ID_KP_TIME_STAMPING])
        .finish()?;
    let certificate = CertificateBuilder::self_signed(
        Int::new(&[0x01])?,
        name,
        Validity::new(Time::new(2026, 1, 1, 0, 0, 0)?, Time::new(2036, 1, 1, 0, 0, 0)?),
        pk.to_spki_vec_backed(&mut spki_scratch)?,
    )
    .with_extensions(extensions)
    .sign(KeySigner::new(&sk, rng)?)?;
    Ok((sk, certificate))
}

fn write(path: &str, bytes: &[u8]) -> std::io::Result<()> {
    std::fs::write(path, bytes)?;
    println!("wrote {path} ({} bytes)", bytes.len());
    Ok(())
}
