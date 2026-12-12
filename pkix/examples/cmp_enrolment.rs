//! A first enrolment under the Lightweight CMP Profile with MAC-based protection (RFC 9483
//! Sections 4.1.1 and 4.1.5), both parties in one program: an end entity that shares a
//! one-time secret with a CA asks for a certificate in an `ir` protected by PBMAC1, with a
//! signature proof of possession; the CA verifies the protection and the proof, issues the
//! certificate and answers with an `ip` under the same secret; the end entity verifies
//! that and takes its certificate. Implicit confirmation is asked for and granted, so
//! there is no `certConf`. With a directory as the first argument, the two messages are
//! written there.
//!
//! ```text
//! cargo run -p bouncycastle-pkix --example cmp_enrolment -- /tmp
//! openssl asn1parse -inform DER -in /tmp/ir.der
//! ```

use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::traits::{KeyPairGenerator, RNG};
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
use bouncycastle_pkix::asn1::{Int, SequenceOf};
use bouncycastle_pkix::cmp::lightweight::{
    EnrolmentRequest, Transaction, implicit_confirm, issued_certificate, single_request,
};
use bouncycastle_pkix::cmp::{
    CertOrEncCert, CertRepMessage, CertResponse, CertifiedKeyPair, PKIBody, PKIMessage,
    PKIMessageBuilder, PKIStatusInfo, Pvno,
};
use bouncycastle_pkix::crmf::{CertReqMessages, CertReqMsg, CertReqMsgBuilder, CertTemplate};
use bouncycastle_pkix::operator::mac::{PBMAC1Calculator, PasswordMacVerifierProvider};
use bouncycastle_pkix::operator::{AnyKeyVerifierProvider, KeySigner};
use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
use bouncycastle_pkix::x509::{
    Certificate, CertificateBuilder, GeneralName, NameBuilder, Time, Validity,
};
use bouncycastle_rng::DefaultRNG;

type Fallible<T> = Result<T, Box<dyn std::error::Error>>;
type Key = ECDSAPrivateKey<P256, SHA256>;

fn main() -> Fallible<()> {
    let directory = std::env::args().nth(1);
    let mut rng = DefaultRNG::default();
    let validity = Validity::new(Time::new(2026, 1, 1, 0, 0, 0)?, Time::new(2036, 1, 1, 0, 0, 0)?);

    // The CA: a key and a self-signed certificate, which the end entity is given out of
    // band, with the secret and the reference that names it.
    let (ca_pk, ca_key) = Key::generate(&mut rng)?;
    let (mut ca_name, mut ca_spki) = (Vec::new(), Vec::new());
    let ca_name =
        NameBuilder::new_vec_backed(&mut ca_name).with_common_name("Example CA").finish()?;
    let ca_certificate = CertificateBuilder::self_signed(
        Int::new(&[0x01])?,
        ca_name.clone(),
        validity.clone(),
        ca_pk.to_spki_vec_backed(&mut ca_spki)?,
    )
    .sign(KeySigner::new(&ca_key, &mut rng)?)?;
    let secret = KeyMaterial::<32>::from_bytes_as_type(b"one-time secret", KeyType::Unknown)?;
    const REFERENCE: &str = "reference 17";

    // The end entity: a key, a request for it, and the ir.
    let (ee_pk, ee_key) = Key::generate(&mut rng)?;
    let (mut subject, mut ee_spki, mut reference) = (Vec::new(), Vec::new(), Vec::new());
    let subject =
        NameBuilder::new_vec_backed(&mut subject).with_common_name("example.org").finish()?;
    let template = CertTemplate::new()
        .with_subject(subject)
        .with_public_key(ee_pk.to_spki_vec_backed(&mut ee_spki)?);
    let request = CertReqMsgBuilder::new(Int::new(&[0])?, template)
        .sign(KeySigner::new(&ee_key, &mut rng)?)?;
    let requests = [CertReqMsg::from_der(&request)?];

    let mut ee = Transaction::start(&mut rng)?;
    let sender = GeneralName::DirectoryName(
        NameBuilder::new_vec_backed(&mut reference).with_common_name(REFERENCE).finish()?,
    );
    let info = [implicit_confirm()];
    let header = ee
        .header(Pvno::cmp2000, sender.clone(), GeneralName::DirectoryName(ca_name.clone()))
        .with_sender_kid(REFERENCE.as_bytes())
        .with_general_info(&info);
    let mut salt = [0u8; 16];
    rng.next_bytes_out(&mut salt)?;
    let mut mac_scratch = [0u8; 128];
    let mac =
        PBMAC1Calculator::<SHA256>::new(&secret, &salt, 100_000.try_into()?, &mut mac_scratch)?;
    let ir = PKIMessageBuilder::new(header, PKIBody::ir(CertReqMessages::from_slice(&requests)))
        .protect_mac(mac)?;
    if let Some(directory) = &directory {
        std::fs::write(format!("{directory}/ir.der"), &ir)?;
    }

    // The CA: finds the secret by senderKID, verifies the protection, then the request and
    // its proof of possession, and issues.
    let received = PKIMessage::from_der(&ir)?;
    assert_eq!(
        received.header().sender_kid.as_ref().map(|kid| kid.as_bytes()),
        Some(REFERENCE.as_bytes())
    );
    received.verify_mac(&PasswordMacVerifierProvider::new(&secret))?;
    let ca = Transaction::accept_request(&received, &mut rng)?;
    let request = single_request(&received)?;
    let template = request.cert_template();
    let public_key = template.public_key.clone().ok_or("no public key in the template")?;
    request.verify_pop_signature(&AnyKeyVerifierProvider::from_spki(&public_key)?)?;
    let issued = CertificateBuilder::new(
        Int::new(&[0x02])?,
        ca_name.clone(),
        validity,
        template.subject.clone().ok_or("no subject in the template")?,
        public_key,
    )
    .sign(KeySigner::new(&ca_key, &mut rng)?)?;

    let responses = [CertResponse {
        cert_req_id: Int::new(&[0])?,
        status: PKIStatusInfo::accepted(),
        certified_key_pair: Some(CertifiedKeyPair {
            cert_or_enc_cert: CertOrEncCert::Certificate(Certificate::from_der(&issued)?),
            private_key: None,
            publication_info: None,
        }),
        rsp_info: None,
    }];
    let chain = [Certificate::from_der(&ca_certificate)?];
    let body =
        PKIBody::ip(CertRepMessage { ca_pubs: None, response: SequenceOf::from_slice(&responses) });
    let header = ca
        .header(Pvno::cmp2000, GeneralName::DirectoryName(ca_name), sender)
        .with_general_info(&info);
    // "The protection of all messages MUST be MAC-based" (Section 4.1.5); extraCerts
    // carries the chain of the new certificate.
    let mut salt = [0u8; 16];
    rng.next_bytes_out(&mut salt)?;
    let mut mac_scratch = [0u8; 128];
    let mac =
        PBMAC1Calculator::<SHA256>::new(&secret, &salt, 100_000.try_into()?, &mut mac_scratch)?;
    let ip = PKIMessageBuilder::new(header, body).with_extra_certs(&chain).protect_mac(mac)?;
    if let Some(directory) = &directory {
        std::fs::write(format!("{directory}/ip.der"), &ip)?;
    }

    // The end entity: verifies the ip under the secret, then the profile's rules, and
    // takes the certificate.
    let received = PKIMessage::from_der(&ip)?;
    received.verify_mac(&PasswordMacVerifierProvider::new(&secret))?;
    ee.accept(&received)?;
    let issued = issued_certificate(&received, EnrolmentRequest::ir)?;
    assert!(issued.implicit_confirm, "no certConf is owed");
    let mut spki = Vec::new();
    assert_eq!(
        issued.certificate.tbs().subject_public_key_info,
        ee_pk.to_spki_vec_backed(&mut spki)?,
        "the certificate is for the key asked about"
    );
    println!("enrolled: an ip of {} octets carries the certificate", ip.len());
    Ok(())
}
