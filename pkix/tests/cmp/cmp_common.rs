//! Keys, certificates and messages for the tests of `cmp::lightweight`'s conveniences.

use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::{ECDSAPrivateKey, ECDSAPublicKey};
use bouncycastle_pkix::asn1::{Config, Int, OID};
use bouncycastle_pkix::certpath::{PKIXParameters, TrustAnchor};
use bouncycastle_pkix::cmp::{CMPError, PKIMessage};
use bouncycastle_pkix::operator::{ContentSigner, DeterministicKeySigner};
use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
use bouncycastle_pkix::x509::{
    BasicConstraints, Certificate, CertificateBuilder, ExtensionsBuilder, GeneralName, Name,
    NameBuilder, SubjectPublicKeyInfo, Time, Validity,
};
use bouncycastle_rng::DefaultRNG;

pub type Signer = ECDSAPrivateKey<P256, SHA256>;
pub type SignerPublic = ECDSAPublicKey<P256, SHA256>;

pub fn rng() -> DefaultRNG {
    DefaultRNG::default()
}

pub fn key_pair() -> (SignerPublic, Signer) {
    Signer::generate(&mut rng()).unwrap()
}

/// What a certificate made here has in it.
#[derive(Clone)]
pub struct Contents<'c> {
    pub subject: &'c str,
    pub issuer: &'c str,
    pub serial: u8,
    pub key_usage: Option<u16>,
    pub purposes: &'c [OID<'c>],
    pub key_identifier: Option<&'c [u8]>,
    pub ca: bool,
    pub years: (u16, u16),
}

impl<'c> Contents<'c> {
    pub fn new(subject: &'c str, issuer: &'c str) -> Self {
        Contents {
            subject,
            issuer,
            serial: 1,
            key_usage: None,
            purposes: &[],
            key_identifier: None,
            ca: false,
            years: (2026, 2036),
        }
    }

    /// A certificate for `spki`, signed by `issuer`.
    pub fn sign(&self, spki: &SubjectPublicKeyInfo<'_>, issuer: &Signer) -> Vec<u8> {
        let (mut a, mut b, mut c) = (Vec::new(), Vec::new(), Vec::new());
        let name = |scratch, text: &str| {
            let builder = NameBuilder::new_vec_backed(scratch);
            if text.is_empty() { builder } else { builder.with_common_name(text) }.finish().unwrap()
        };
        let mut extensions = ExtensionsBuilder::new_vec_backed(&mut c);
        let mut any = false;
        if let Some(bits) = self.key_usage {
            (extensions, any) = (extensions.with_key_usage(true, bits), true);
        }
        if !self.purposes.is_empty() {
            (extensions, any) = (extensions.with_extended_key_usage(false, self.purposes), true);
        }
        if let Some(identifier) = self.key_identifier {
            (extensions, any) = (extensions.with_subject_key_identifier(identifier), true);
        }
        if self.ca {
            let constraints = BasicConstraints::ca();
            (extensions, any) = (extensions.with_basic_constraints(true, constraints), true);
        }
        let serial = [self.serial];
        let mut builder = CertificateBuilder::new(
            Int::new(&serial).unwrap(),
            name(&mut a, self.issuer),
            Validity::new(
                Time::from_date(self.years.0, 1, 1).unwrap(),
                Time::from_date(self.years.1, 1, 1).unwrap(),
            ),
            name(&mut b, self.subject),
            spki.clone(),
        );
        if any {
            builder = builder.with_extensions(extensions.finish().unwrap());
        }
        builder.sign(DeterministicKeySigner::new(issuer).unwrap()).unwrap()
    }

    pub fn sign_key(&self, key: &impl SubjectPublicKey, issuer: &Signer) -> Vec<u8> {
        self.sign(&key.to_spki_vec_backed(&mut Vec::new()).unwrap(), issuer)
    }
}

/// A key and its certificate.
pub struct Identity {
    pub key: Signer,
    pub certificate: Vec<u8>,
}

impl Identity {
    /// Of a new key, with its certificate by `issuer`, or by itself.
    pub fn new(contents: &Contents<'_>, issuer: Option<&Identity>) -> Self {
        let (public_key, key) = key_pair();
        let certificate = contents.sign_key(&public_key, issuer.map_or(&key, |issuer| &issuer.key));
        Identity { key, certificate }
    }

    pub fn ca(name: &str) -> Self {
        Self::new(&Contents { ca: true, ..Contents::new(name, name) }, None)
    }

    pub fn certificate(&self) -> Certificate<'_> {
        Certificate::from_der(&self.certificate).unwrap()
    }

    pub fn signer(&self) -> impl ContentSigner + '_ {
        DeterministicKeySigner::new(&self.key).unwrap()
    }
}

pub fn name<'s>(scratch: &'s mut Vec<u8>, common_name: &str) -> Name<'s> {
    NameBuilder::new_vec_backed(scratch).with_common_name(common_name).finish().unwrap()
}

pub fn general_name<'s>(scratch: &'s mut Vec<u8>, common_name: &str) -> GeneralName<'s> {
    GeneralName::DirectoryName(name(scratch, common_name))
}

pub fn null_dn() -> GeneralName<'static> {
    bouncycastle_pkix::asn1::decode_from_slice(&[0xA4, 2, 0x30, 0], &Config::DER).unwrap()
}

/// Runs `with` over the parameters that trust `ca`, in 2027, with no CRL asked for.
pub fn trusting<T>(ca: &Identity, with: impl FnOnce(PKIXParameters<'_, '_>) -> T) -> T {
    let ca = ca.certificate();
    let anchors = [TrustAnchor::from_certificate(&ca)];
    let date = Time::from_date(2027, 1, 1).unwrap();
    with(PKIXParameters::new(&anchors, date).with_revocation_enabled(false))
}

pub fn fail_info<T: core::fmt::Debug>(result: Result<T, CMPError>) -> u32 {
    match result {
        Err(CMPError::Validation { fail_info, .. }) => fail_info,
        other => panic!("{other:?}"),
    }
}

/// `der` decoded, and as BER with every length in another form.
pub fn in_der_and_ber(der: &[u8], check: impl Fn(&PKIMessage<'_>)) {
    with_both(der, &super::ber_common::ber_of(der), check);
}

/// As [`in_der_and_ber`], less the algorithm identifiers, whose parameters the operators read as
/// DER, and a KEM recipient (RFC 9629), which is decoded as DER.
#[allow(dead_code)]
pub fn in_der_and_ber_less_algorithms(der: &[u8], check: impl Fn(&PKIMessage<'_>)) {
    let algorithm = |tlv: &[u8]| tlv[0] == 0xA4 || tlv[0] == 0x30 && tlv[2..].starts_with(&[6]);
    with_both(der, &super::ber_common::ber_around(der, &algorithm), check);
}

fn with_both(der: &[u8], ber: &[u8], check: impl Fn(&PKIMessage<'_>)) {
    check(&PKIMessage::from_der(der).unwrap());
    assert_ne!(ber, der);
    check(&PKIMessage::from_ber_with(ber, &Config::BER).unwrap());
}
