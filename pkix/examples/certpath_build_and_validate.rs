//! Makes a root, an intermediate CA and an end-entity certificate with ML-DSA-65, and a CRL
//! from each issuer, then builds the certification path for the end entity out of the
//! certificates in no particular order and validates it (RFC 5280 Section 6), first with
//! the CRLs as issued and then with one that revokes the end entity.
//!
//! ```text
//! cargo run --release -p bouncycastle-pkix --example certpath_build_and_validate
//! ```

use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_pkix::asn1::{Int, SequenceOf};
use bouncycastle_pkix::certpath::{
    CertPath, CertPathBuilder, CertPathValidator, PKIXBuilderParameters, PKIXParameters,
    TrustAnchor, X509CertSelector,
};
use bouncycastle_pkix::operator::KeySigner;
use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
use bouncycastle_pkix::x509::{
    BasicConstraints, CRLBuilder, Certificate, CertificateBuilder, CertificateList,
    ExtensionsBuilder, KeyUsage, Name, NameBuilder, RevokedCertificate, Time, Validity,
};
use bouncycastle_pqc::mldsa::{MLDSA65PrivateKey, MLDSA65PublicKey};
use bouncycastle_rng::DefaultRNG;

type Error = Box<dyn std::error::Error>;

fn name<'s>(common_name: &str, scratch: &'s mut Vec<u8>) -> Result<Name<'s>, Error> {
    Ok(NameBuilder::new_vec_backed(scratch)
        .with_organization("Example Pty Ltd")
        .with_common_name(common_name)
        .finish()?)
}

/// A certificate for `subject`'s key under `issuer`'s, a CA's if `is_ca`.
fn certificate(
    serial: u8,
    issuer: (&str, &MLDSA65PrivateKey),
    subject: (&str, &MLDSA65PublicKey),
    is_ca: bool,
) -> Result<Vec<u8>, Error> {
    let (mut issuer_scratch, mut subject_scratch) = (Vec::new(), Vec::new());
    let (mut spki_scratch, mut extensions_scratch) = (Vec::new(), Vec::new());
    let extensions = ExtensionsBuilder::new_vec_backed(&mut extensions_scratch);
    let extensions = if is_ca {
        extensions
            .with_basic_constraints(true, BasicConstraints::ca())
            .with_key_usage(true, KeyUsage::keyCertSign | KeyUsage::cRLSign)
    } else {
        extensions.with_key_usage(true, KeyUsage::digitalSignature)
    };
    let serial = [serial];
    Ok(CertificateBuilder::new(
        Int::new(&serial)?,
        name(issuer.0, &mut issuer_scratch)?,
        Validity::new(Time::new(2026, 1, 1, 0, 0, 0)?, Time::new(2036, 1, 1, 0, 0, 0)?),
        name(subject.0, &mut subject_scratch)?,
        subject.1.to_spki_vec_backed(&mut spki_scratch)?,
    )
    .with_extensions(extensions.finish()?)
    .sign(KeySigner::new(issuer.1, &mut DefaultRNG::default())?)?)
}

/// A CRL of `issuer`'s that lists the serial numbers in `revoked`.
fn crl(issuer: (&str, &MLDSA65PrivateKey), revoked: &[[u8; 1]]) -> Result<Vec<u8>, Error> {
    let mut scratch = Vec::new();
    let this_update = Time::new(2026, 12, 1, 0, 0, 0)?;
    let mut entries = Vec::new();
    for serial in revoked {
        entries.push(RevokedCertificate::new(Int::new(serial)?, this_update.clone()));
    }
    Ok(CRLBuilder::new(name(issuer.0, &mut scratch)?, this_update)
        .with_next_update(Time::new(2027, 1, 1, 0, 0, 0)?)
        .with_revoked_certificates(SequenceOf::from_slice(&entries))
        .sign(KeySigner::new(issuer.1, &mut DefaultRNG::default())?)?)
}

fn main() -> Result<(), Error> {
    let mut rng = DefaultRNG::default();
    let (root_pk, root_sk) = MLDSA65PrivateKey::generate(&mut rng)?;
    let (ca_pk, ca_sk) = MLDSA65PrivateKey::generate(&mut rng)?;
    let (ee_pk, _ee_sk) = MLDSA65PrivateKey::generate(&mut rng)?;
    let (root, ca, ee) = ("Example Root CA", "Example Issuing CA", "Example Signer");

    let root_der = certificate(1, (root, &root_sk), (root, &root_pk), true)?;
    let ca_der = certificate(2, (root, &root_sk), (ca, &ca_pk), true)?;
    let ee_der = certificate(3, (ca, &ca_sk), (ee, &ee_pk), false)?;
    let crl_ders = [crl((root, &root_sk), &[])?, crl((ca, &ca_sk), &[])?];

    // The relying party trusts the root, and has the other two certificates and the CRLs
    // from wherever it got them, in no order.
    let trusted = Certificate::from_der(&root_der)?;
    let anchors = [TrustAnchor::from_certificate(&trusted)];
    let pool = [Certificate::from_der(&ca_der)?, Certificate::from_der(&ee_der)?];
    let crls = [CertificateList::from_der(&crl_ders[1])?, CertificateList::from_der(&crl_ders[0])?];
    let date = Time::new(2026, 12, 11, 0, 0, 0)?;
    let params =
        PKIXParameters::new(&anchors, date.clone()).with_certificates(&pool).with_crls(&crls);

    // Building: the target is the certificate with the signer's name that may sign.
    let mut subject_scratch = Vec::new();
    let selector = X509CertSelector::new()
        .with_subject(name(ee, &mut subject_scratch)?)
        .with_key_usage(KeyUsage::digitalSignature);
    let builder_params = PKIXBuilderParameters::new(params.clone(), selector);
    let mut storage = [const { None }; 4];
    let result = CertPathBuilder::new().build(&builder_params, &mut storage)?;
    let cert_path = result.cert_path();
    println!(
        "built a path of {} certificates, validated: {}",
        cert_path.len(),
        cert_path.is_validated()
    );
    for (index, certificate) in cert_path.certificates().enumerate() {
        println!("  {index}: serial {:02X?}", certificate.tbs().serial_number.as_bytes());
    }
    let key: MLDSA65PublicKey = result.public_key().public_key()?;
    assert!(key == ee_pk);

    // Validating a path that came in order, as in a protocol message. One made by the
    // caller is not validated until the validator says so.
    let presented = [pool[1].clone(), pool[0].clone()];
    let presented = CertPath::new(&presented);
    println!("presented path validated: {}", presented.is_validated());
    let result = CertPathValidator::new().validate(&presented, &params)?;
    println!("after validation:         {}", result.cert_path().is_validated());

    // The CA revokes the end entity's certificate.
    let revoking = crl((ca, &ca_sk), &[[3]])?;
    let crls = [CertificateList::from_der(&revoking)?, CertificateList::from_der(&crl_ders[0])?];
    let params = PKIXParameters::new(&anchors, date).with_crls(&crls);
    match CertPathValidator::new().validate(&presented, &params) {
        Ok(_) => return Err("a revoked certificate was accepted".into()),
        Err(e) => println!("with the later CRL:       refused, {e}"),
    }
    Ok(())
}
