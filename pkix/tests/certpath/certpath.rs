//! Path validation and building over chains made here with ML-DSA-44: what the PKITS
//! vectors, which are RSA throughout, do not reach.
#![cfg(all(feature = "mldsa", feature = "std"))]

use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{Any, IA5String, Int, OID, OctetString, SequenceOf, UTF8String};
use bouncycastle_pkix::certpath::{
    CertPath, CertPathBuilder, CertPathError, CertPathReason, CertPathValidator, MAX_COMPARISONS,
    PKIXBuilderParameters, PKIXParameters, PolicyTree, TrustAnchor, X509CertSelector,
};
use bouncycastle_pkix::operator::{ContentSigner, KeySigner, VerifierPolicy};
use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
use bouncycastle_pkix::x509::{
    AttributeTypeAndValue, BasicConstraints, CRLBuilder, CRLNumber, CRLReason, Certificate,
    CertificateBuilder, CertificateList, CertificatePolicies, Extension, ExtensionsBuilder,
    GeneralName, GeneralNames, GeneralSubtree, GeneralSubtrees, KeyUsage, MAX_RDN_ATTRIBUTES,
    NameBuilder, NameConstraints, PolicyInformation, PolicyMapping, PolicyMappings,
    PolicyQualifierInfo, RevokedCertificate, SubjectPublicKeyInfo, Time, Validity, oid,
};
use bouncycastle_pqc::mldsa::{
    MLDSA44PrivateKey, MLDSA44PublicKey, MLDSA65PrivateKey, MLDSA87PrivateKey,
};
use bouncycastle_rng::DefaultRNG;
use std::slice::from_ref;
use std::time::Duration;

/// A name's key pair.
struct Entity {
    name: &'static str,
    /// An `emailAddress` for the subject of its certificates.
    email: Option<&'static str>,
    /// How many `organizationalUnitName` attributes a second relative distinguished name
    /// of the subject has; none has no such name.
    units: usize,
    pk: MLDSA44PublicKey,
    sk: MLDSA44PrivateKey,
}

impl Entity {
    fn new(name: &'static str) -> Self {
        let (pk, sk) = MLDSA44PrivateKey::generate(&mut DefaultRNG::default()).unwrap();
        Entity { name, email: None, units: 0, pk, sk }
    }

    /// A certificate this entity issues to `subject`, valid for 2026 to 2036 unless
    /// `validity` says otherwise, with the extensions `extend` adds.
    fn issue(
        &self,
        subject: &Entity,
        serial: u8,
        extend: impl FnOnce(ExtensionsBuilder<'_>) -> ExtensionsBuilder<'_>,
    ) -> Vec<u8> {
        self.issue_for(subject, serial, (2026, 2036), extend)
    }

    fn issue_for(
        &self,
        subject: &Entity,
        serial: u8,
        years: (u16, u16),
        extend: impl FnOnce(ExtensionsBuilder<'_>) -> ExtensionsBuilder<'_>,
    ) -> Vec<u8> {
        let mut rng = DefaultRNG::default();
        let (mut issuer_scratch, mut subject_scratch) = (Vec::new(), Vec::new());
        let (mut spki_scratch, mut extensions_scratch) = (Vec::new(), Vec::new());
        let issuer =
            NameBuilder::new_vec_backed(&mut issuer_scratch).with_common_name(self.name).finish();
        let name = NameBuilder::new_vec_backed(&mut subject_scratch).with_common_name(subject.name);
        let name = match subject.email {
            Some(address) => name.with_email_address(address),
            None => name,
        };
        let units: Vec<String> = (0..subject.units).map(|i| format!("unit {i:04}")).collect();
        let name = with_units(name, &units).finish();
        // An empty list is not an extensions field: the certificate then has none.
        let extensions =
            extend(ExtensionsBuilder::new_vec_backed(&mut extensions_scratch)).finish().ok();
        let serial = [serial];
        let mut builder = CertificateBuilder::new(
            Int::new(&serial).unwrap(),
            issuer.unwrap(),
            Validity::new(year(years.0), year(years.1)),
            name.unwrap(),
            subject.pk.to_spki_vec_backed(&mut spki_scratch).unwrap(),
        );
        if let Some(extensions) = extensions {
            builder = builder.with_extensions(extensions);
        }
        builder.sign(KeySigner::new(&self.sk, &mut rng).unwrap()).unwrap()
    }

    /// A certificate this entity issues for `key` with the key usage `bits`, valid for
    /// 2026 to 2036.
    fn issue_to_key(&self, key: &impl SubjectPublicKey, bits: u16) -> Vec<u8> {
        let mut rng = DefaultRNG::default();
        let (mut issuer_scratch, mut subject_scratch) = (Vec::new(), Vec::new());
        let (mut spki_scratch, mut extensions_scratch) = (Vec::new(), Vec::new());
        let issuer =
            NameBuilder::new_vec_backed(&mut issuer_scratch).with_common_name(self.name).finish();
        let name = NameBuilder::new_vec_backed(&mut subject_scratch).with_common_name("Key");
        let extensions = ExtensionsBuilder::new_vec_backed(&mut extensions_scratch)
            .with_key_usage(true, bits)
            .finish();
        CertificateBuilder::new(
            Int::new(&[9]).unwrap(),
            issuer.unwrap(),
            Validity::new(year(2026), year(2036)),
            name.finish().unwrap(),
            key.to_spki_vec_backed(&mut spki_scratch).unwrap(),
        )
        .with_extensions(extensions.unwrap())
        .sign(KeySigner::new(&self.sk, &mut rng).unwrap())
        .unwrap()
    }

    /// A CRL of this entity's, current from 2026 to 2036, listing `revoked`.
    fn crl(&self, revoked: &[u8]) -> Vec<u8> {
        self.crl_dated(revoked, 2026, Some(2036), 2026)
    }

    /// A CRL of this entity's from `this_update` to 2036, listing the serial number and
    /// revocation date of `revoked`, if any, as superseded.
    fn crl_from(&self, this_update: Time, revoked: Option<(u8, Time)>) -> Vec<u8> {
        let (mut scratch, mut entry_scratch) = (Vec::new(), Vec::new());
        let superseded = ExtensionsBuilder::new_vec_backed(&mut entry_scratch)
            .with_reason_code(CRLReason::Superseded)
            .finish()
            .unwrap();
        let issuer = NameBuilder::new_vec_backed(&mut scratch).with_common_name(self.name).finish();
        let serial = revoked.as_ref().map(|(serial, _)| [*serial]);
        let entries: Vec<_> = revoked
            .iter()
            .zip(&serial)
            .map(|((_, date), serial)| {
                RevokedCertificate::new(Int::new(serial).unwrap(), date.clone())
                    .with_extensions(superseded.clone())
            })
            .collect();
        CRLBuilder::new(issuer.unwrap(), this_update)
            .with_next_update(year(2036))
            .with_revoked_certificates(SequenceOf::from_slice(&entries))
            .sign(KeySigner::new(&self.sk, &mut DefaultRNG::default()).unwrap())
            .unwrap()
    }

    /// A CRL of this entity's numbered `number`, from `dates.0` to `dates.1`: a delta CRL
    /// to the one numbered `base`, if any, and otherwise complete. It lists the serial
    /// number and revocation date of each of `listed`, with what the entry carries, and
    /// has an extension nobody processes if `odd` says whether that is critical.
    fn crl_numbered(
        &self,
        number: u8,
        base: Option<u8>,
        dates: (Time, Time),
        listed: &[(u8, Time, Listed)],
        odd: Option<bool>,
    ) -> Vec<u8> {
        let (mut scratch, mut extensions_scratch) = (Vec::new(), Vec::new());
        let issuer = NameBuilder::new_vec_backed(&mut scratch).with_common_name(self.name).finish();
        let (number, base) = ([number], base.map(|base| [base]));
        let extensions = ExtensionsBuilder::new_vec_backed(&mut extensions_scratch)
            .with_crl_number(&CRLNumber(Int::new(&number).unwrap()));
        let extensions = match &base {
            Some(base) => extensions.with_delta_crl_indicator(&CRLNumber(Int::new(base).unwrap())),
            None => extensions,
        };
        let extensions = match odd {
            Some(critical) => extensions.with_extension(&odd_extension(critical)),
            None => extensions,
        };
        let serials: Vec<[u8; 1]> = listed.iter().map(|(serial, ..)| [*serial]).collect();
        let mut scratches = vec![Vec::new(); listed.len()];
        let entries: Vec<_> = listed
            .iter()
            .zip(serials.iter().zip(&mut scratches))
            .map(|((_, date, carried), (serial, scratch))| {
                let extensions = ExtensionsBuilder::new_vec_backed(scratch);
                let extensions = match carried {
                    Listed::Plain => extensions,
                    Listed::For(reason) => extensions.with_reason_code(*reason),
                    Listed::Odd(critical) => extensions.with_extension(&odd_extension(*critical)),
                    Listed::Encoded(tag, code) => {
                        let value = [*tag, 0x01, *code];
                        extensions.with_extension(&Extension::new(
                            oid::ID_CE_CRL_REASONS,
                            false,
                            &value,
                        ))
                    }
                    Listed::Raw(value) => extensions.with_extension(&Extension::new(
                        oid::ID_CE_CRL_REASONS,
                        false,
                        value,
                    )),
                };
                let entry = RevokedCertificate::new(Int::new(serial).unwrap(), date.clone());
                // An empty list is not an extensions field: the entry then has none.
                match extensions.finish() {
                    Ok(extensions) => entry.with_extensions(extensions),
                    Err(_) => entry,
                }
            })
            .collect();
        CRLBuilder::new(issuer.unwrap(), dates.0)
            .with_next_update(dates.1)
            .with_revoked_certificates(SequenceOf::from_slice(&entries))
            .with_extensions(extensions.finish().unwrap())
            .sign(KeySigner::new(&self.sk, &mut DefaultRNG::default()).unwrap())
            .unwrap()
    }

    /// A CRL of this entity's from `this_update` to `next_update`, listing `revoked` as
    /// revoked in `revocation`.
    fn crl_dated(
        &self,
        revoked: &[u8],
        this_update: u16,
        next_update: Option<u16>,
        revocation: u16,
    ) -> Vec<u8> {
        let mut rng = DefaultRNG::default();
        let mut scratch = Vec::new();
        let issuer = NameBuilder::new_vec_backed(&mut scratch).with_common_name(self.name).finish();
        let serials: Vec<[u8; 1]> = revoked.iter().map(|serial| [*serial]).collect();
        let entries: Vec<_> = serials
            .iter()
            .map(|serial| RevokedCertificate::new(Int::new(serial).unwrap(), year(revocation)))
            .collect();
        let builder = CRLBuilder::new(issuer.unwrap(), year(this_update));
        let builder = match next_update {
            Some(next_update) => builder.with_next_update(year(next_update)),
            None => builder,
        };
        builder
            .with_revoked_certificates(SequenceOf::from_slice(&entries))
            .sign(KeySigner::new(&self.sk, &mut rng).unwrap())
            .unwrap()
    }
}

/// What an entry of a CRL made by [`Entity::crl_numbered`] carries.
#[derive(Clone, Copy)]
enum Listed {
    /// Nothing.
    Plain,
    /// The reason code.
    For(CRLReason),
    /// A reason code that is this tag and this octet.
    Encoded(u8, u8),
    /// A reason code extension with this value.
    Raw(&'static [u8]),
    /// An extension nobody processes, critical or not.
    Odd(bool),
}

/// An extension nobody processes.
fn odd_extension(critical: bool) -> Extension<'static> {
    let private = OID::new(&[0x2B, 0x06, 0x01, 0x04, 0x01, 0x83, 0x08, 0x01]).unwrap();
    Extension::new(private, critical, &[0x05, 0x00])
}

/// `name` with an `organizationalUnitName` for each of `units`, sixteen to a relative
/// distinguished name.
fn with_units<'s>(name: NameBuilder<'s>, units: &[String]) -> NameBuilder<'s> {
    let attributes: Vec<_> = units
        .iter()
        .map(|unit| {
            let value = UTF8String::new(unit);
            AttributeTypeAndValue::new(oid::ID_AT_ORGANIZATIONAL_UNIT_NAME, value)
        })
        .collect();
    attributes.chunks(MAX_RDN_ATTRIBUTES).fold(name, |name, rdn| name.with_rdns(rdn))
}

fn dns(name: &str) -> GeneralName<'_> {
    GeneralName::DNSName(IA5String::new(name).unwrap())
}

fn year(year: u16) -> Time {
    Time::new(year, 1, 1, 0, 0, 0).unwrap()
}

fn ca(extensions: ExtensionsBuilder<'_>) -> ExtensionsBuilder<'_> {
    extensions
        .with_basic_constraints(true, BasicConstraints::ca())
        .with_key_usage(true, KeyUsage::keyCertSign | KeyUsage::cRLSign)
}

/// Gives a closure the signature `issue` takes.
fn extend<F: for<'e> FnOnce(ExtensionsBuilder<'e>) -> ExtensionsBuilder<'e>>(f: F) -> F {
    f
}

fn none(extensions: ExtensionsBuilder<'_>) -> ExtensionsBuilder<'_> {
    extensions
}

/// A root, a CA under it and an end entity under that, with a CRL from each issuer.
struct Chain {
    root: Entity,
    ca: Entity,
    ee: Entity,
    root_der: Vec<u8>,
    ca_der: Vec<u8>,
    ee_der: Vec<u8>,
    crl_ders: [Vec<u8>; 2],
}

impl Chain {
    fn new() -> Self {
        let (root, intermediate, ee) = (Entity::new("Root"), Entity::new("CA"), Entity::new("EE"));
        let root_der = root.issue(&root, 1, ca);
        let ca_der = root.issue(&intermediate, 2, ca);
        let ee_der = intermediate.issue(&ee, 3, none);
        let crl_ders = [root.crl(&[]), intermediate.crl(&[])];
        Chain { root, ca: intermediate, ee, root_der, ca_der, ee_der, crl_ders }
    }
}

/// The reason and the index of a refusal.
fn refusal<T: core::fmt::Debug>(result: Result<T, CertPathError>) -> (CertPathReason, usize) {
    let e = result.unwrap_err();
    let index = e.index().unwrap_or(usize::MAX);
    assert_eq!(e.to_string().starts_with("certificate "), index != usize::MAX, "{e}");
    // The reasons these tests meet carry nothing but, for one, a `Copy` value.
    let reason = match e.reason() {
        CertPathReason::Revoked(reason) => CertPathReason::Revoked(*reason),
        other => REASONS.into_iter().find(|r| r == other).unwrap_or_else(|| panic!("{other:?}")),
    };
    (reason, index)
}

const REASONS: [CertPathReason; 15] = [
    CertPathReason::TooManyComparisons,
    CertPathReason::NoPath,
    CertPathReason::DuplicateCertificate,
    CertPathReason::TargetConstraints,
    CertPathReason::NoTrustAnchor,
    CertPathReason::InvalidSignature,
    CertPathReason::AlgorithmConstrained,
    CertPathReason::NotYetValid,
    CertPathReason::Expired,
    CertPathReason::UndeterminedRevocationStatus,
    CertPathReason::NameChaining,
    CertPathReason::InvalidName,
    CertPathReason::NotCACert,
    CertPathReason::PathTooLong,
    CertPathReason::KeyUsageNotForKey,
];

#[test]
fn a_chain_validates_and_is_built() {
    let chain = Chain::new();
    let root = Certificate::from_der(&chain.root_der).unwrap();
    let certificates = [
        Certificate::from_der(&chain.ee_der).unwrap(),
        Certificate::from_der(&chain.ca_der).unwrap(),
    ];
    let crls: Vec<_> =
        chain.crl_ders.iter().map(|der| CertificateList::from_der(der).unwrap()).collect();
    let anchors = [TrustAnchor::from_certificate(&root)];
    let params = PKIXParameters::new(&anchors, year(2027)).with_crls(&crls);
    assert!(params.is_revocation_enabled());
    assert_eq!(params.date(), &year(2027));
    assert_eq!(params.trust_anchors().len(), 1);

    let cert_path = CertPath::new(&certificates);
    assert!(!cert_path.is_validated() && !cert_path.is_empty());
    assert_eq!(cert_path.certificates().count(), 2);
    let result = CertPathValidator::new().validate(&cert_path, &params).unwrap();
    assert!(result.cert_path().is_validated());
    assert!(!cert_path.is_validated(), "the path given is not changed");
    assert_eq!(result.cert_path().target(), Some(&certificates[0]));
    assert_eq!(result.cert_path().get(1), Some(&certificates[1]));
    assert_eq!(result.cert_path().get(2), None);
    assert_eq!(result.trust_anchor().ca_name(), &root.tbs().subject);
    assert_eq!(result.trust_anchor().ca_public_key(), &root.tbs().subject_public_key_info);
    assert!(result.trust_anchor().name_constraints().is_none());
    let key: MLDSA44PublicKey = result.public_key().public_key().unwrap();
    assert_eq!(key, chain.ee.pk);
    // No certificate has policies, and none was required.
    assert!(result.policy_tree().is_none());
    assert!(!result.cert_path().clone().is_empty());

    // The same path owned, and under an anchor given as a name and a key.
    let anchors =
        [TrustAnchor::new(root.tbs().subject.clone(), root.tbs().subject_public_key_info.clone())];
    assert!(anchors[0].trusted_cert().is_none());
    let params = PKIXParameters::new(&anchors, year(2027)).with_crls(&crls);
    let owned = CertPath::from_vec(certificates.to_vec());
    assert!(!owned.is_validated());
    assert!(CertPathValidator::new().validate(&owned, &params).unwrap().cert_path().is_validated());

    // Of one certificate, which an anchor issued or did not.
    let one = CertPath::from_certificate(&certificates[1]);
    assert!(!one.is_validated());
    assert!(one.certificates().eq(&certificates[1..]));
    assert!(CertPathValidator::new().validate(&one, &params).unwrap().cert_path().is_validated());
    let one = CertPath::from_certificate(&certificates[0]);
    assert!(CertPathValidator::new().validate(&one, &params).is_err());
    let ders = [&chain.ee_der, &chain.ca_der];
    assert_eq!(Certificate::from_ders(&ders).unwrap(), certificates);
    assert_eq!(Certificate::from_ders::<&[u8]>(&[]).unwrap(), []);
    assert!(Certificate::from_ders(&[&chain.ee_der[..], &chain.ca_der[1..]]).is_err());

    // And read from the certificates as DER, in the order given.
    let read = CertPath::from_ders(&[&chain.ee_der, &chain.ca_der]).unwrap();
    assert!(!read.is_validated());
    assert_eq!(read.len(), 2);
    assert_eq!(read.target(), Some(&certificates[0]));
    assert_eq!(read.get(1), Some(&certificates[1]));
    assert!(CertPathValidator::new().validate(&read, &params).unwrap().cert_path().is_validated());
    assert!(CertPath::from_ders(&[]).unwrap().is_empty());
    // One that does not decode is the error, wherever it is in the list.
    let short = &chain.ca_der[..chain.ca_der.len() - 1];
    assert!(CertPath::from_ders(&[&chain.ee_der, short]).is_err());

    // Built from the certificates in any order, the root among them.
    let pool = [certificates[1].clone(), root.clone(), certificates[0].clone()];
    let selector = X509CertSelector::new().with_subject(certificates[0].tbs().subject.clone());
    let builder_params = PKIXBuilderParameters::new(params.with_certificates(&pool), selector);
    assert!(builder_params.parameters().is_revocation_enabled());
    let mut storage = [const { None }; 4];
    let built = CertPathBuilder::new().build(&builder_params, &mut storage).unwrap();
    assert!(built.cert_path().is_validated());
    assert_eq!(built.cert_path().certificates().collect::<Vec<_>>(), [&pool[2], &pool[0]]);
    let on_heap = CertPathBuilder::new().build_vec_backed(&builder_params).unwrap();
    assert_eq!(on_heap.cert_path().len(), 2);
    assert!(on_heap.cert_path().is_validated());
}

#[test]
fn refusals() {
    let chain = Chain::new();
    let root = Certificate::from_der(&chain.root_der).unwrap();
    let (ee, intermediate) = (
        Certificate::from_der(&chain.ee_der).unwrap(),
        Certificate::from_der(&chain.ca_der).unwrap(),
    );
    let crls: Vec<_> =
        chain.crl_ders.iter().map(|der| CertificateList::from_der(der).unwrap()).collect();
    let anchors = [TrustAnchor::from_certificate(&root)];
    let params = PKIXParameters::new(&anchors, year(2027)).with_crls(&crls);
    let validator = CertPathValidator::new();
    let path = [ee.clone(), intermediate.clone()];

    let e = validator.validate(&CertPath::new(&[]), &params).unwrap_err();
    assert_eq!((e.reason(), e.index()), (&CertPathReason::EmptyPath, None));
    assert_eq!(e.to_string(), "the path is empty");

    let twice = [ee.clone(), intermediate.clone(), intermediate.clone()];
    assert_eq!(
        refusal(validator.validate(&CertPath::new(&twice), &params)),
        (CertPathReason::DuplicateCertificate, 2)
    );

    // The end entity's issuer is not the root.
    assert_eq!(
        refusal(validator.validate(&CertPath::new(&path[..1]), &params)),
        (CertPathReason::NoTrustAnchor, 0)
    );
    let none = PKIXParameters::new(&[], year(2027));
    assert_eq!(
        refusal(validator.validate(&CertPath::new(&path), &none)),
        (CertPathReason::NoTrustAnchor, 1)
    );

    // Dates: the certificates are valid from 2026 to 2036, to the second.
    for (date, expected) in [
        (Time::new(2025, 12, 31, 23, 59, 59).unwrap(), Some(CertPathReason::NotYetValid)),
        (year(2026), None),
        (year(2036), None),
        (Time::new(2036, 1, 1, 0, 0, 1).unwrap(), Some(CertPathReason::Expired)),
    ] {
        let params = PKIXParameters::new(&anchors, date).with_revocation_enabled(false);
        let cert_path = CertPath::new(&path);
        let result = validator.validate(&cert_path, &params);
        match expected {
            Some(expected) => assert_eq!(refusal(result), (expected, 1)),
            None => assert!(result.is_ok()),
        }
    }

    // Revocation is on unless turned off, and wants a CRL for every certificate.
    let without = PKIXParameters::new(&anchors, year(2027));
    assert_eq!(
        refusal(validator.validate(&CertPath::new(&path), &without)),
        (CertPathReason::UndeterminedRevocationStatus, 1)
    );
    let only_root = without.clone().with_crls(&crls[..1]);
    assert_eq!(
        refusal(validator.validate(&CertPath::new(&path), &only_root)),
        (CertPathReason::UndeterminedRevocationStatus, 0)
    );
    assert!(
        validator.validate(&CertPath::new(&path), &without.with_revocation_enabled(false)).is_ok()
    );

    // A CRL past its next update, one from another key under the issuer's name, and one
    // that lists the certificate.
    let stale = PKIXParameters::new(&anchors, year(2036)).with_crls(&crls);
    assert!(validator.validate(&CertPath::new(&path), &stale).is_ok());
    let impostor = Entity::new("CA").crl(&[]);
    let revoking = chain.ca.crl(&[9, 3]);
    for (der, expected) in [
        (&impostor, CertPathReason::UndeterminedRevocationStatus),
        (&revoking, CertPathReason::Revoked(CRLReason::Unspecified)),
    ] {
        let crls = [crls[0].clone(), CertificateList::from_der(der).unwrap()];
        let params = PKIXParameters::new(&anchors, year(2027)).with_crls(&crls);
        assert_eq!(refusal(validator.validate(&CertPath::new(&path), &params)), (expected, 0));
    }

    // The signature: an algorithm the policy does not list, and a bit changed.
    let ecdsa_only = [oid::ECDSA_WITH_SHA256];
    let narrow =
        params.clone().with_verifier_policy(VerifierPolicy::new().with_signatures(&ecdsa_only));
    assert_eq!(
        refusal(validator.validate(&CertPath::new(&path), &narrow)),
        (CertPathReason::AlgorithmConstrained, 1)
    );
    let mut bad = chain.ee_der.clone();
    *bad.last_mut().unwrap() ^= 1;
    let bad = [Certificate::from_der(&bad).unwrap(), intermediate.clone()];
    assert_eq!(
        refusal(validator.validate(&CertPath::new(&bad), &params)),
        (CertPathReason::InvalidSignature, 0)
    );

    // The same key under another name signs the end entity's certificate, and is not its
    // issuer.
    let renamed = Entity {
        name: "Another CA",
        email: None,
        units: 0,
        pk: chain.ca.pk.clone(),
        sk: chain.ca.sk.clone(),
    };
    let renamed_der = chain.root.issue(&renamed, 4, ca);
    let wrong = [ee.clone(), Certificate::from_der(&renamed_der).unwrap()];
    assert_eq!(
        refusal(validator.validate(&CertPath::new(&wrong), &params)),
        (CertPathReason::NameChaining, 0)
    );

    // Target constraints.
    for (selector, matches) in [
        (X509CertSelector::new(), true),
        (X509CertSelector::new().with_certificate(&ee), true),
        (X509CertSelector::new().with_certificate(&intermediate), false),
        (X509CertSelector::new().with_subject(ee.tbs().subject.clone()), true),
        (X509CertSelector::new().with_subject(ee.tbs().issuer.clone()), false),
        (X509CertSelector::new().with_issuer(ee.tbs().issuer.clone()), true),
        (X509CertSelector::new().with_issuer(ee.tbs().subject.clone()), false),
        (X509CertSelector::new().with_serial_number(Int::new(&[3]).unwrap()), true),
        (X509CertSelector::new().with_serial_number(Int::new(&[2]).unwrap()), false),
        // The end entity's certificate has no extensions: any key usage, no key identifier.
        (X509CertSelector::new().with_key_usage(KeyUsage::digitalSignature), true),
        (X509CertSelector::new().with_subject_key_identifier(&[1]), false),
    ] {
        assert_eq!(selector.matches(&ee), matches, "{selector:?}");
        assert!(selector.certificate().is_none_or(|c| c == &ee || c == &intermediate));
        let params = params.clone().with_target_constraints(selector);
        let cert_path = CertPath::new(&path);
        let result = validator.validate(&cert_path, &params);
        if matches {
            assert!(result.is_ok());
        } else {
            assert_eq!(refusal(result), (CertPathReason::TargetConstraints, 0));
        }
    }
    let ca_usage = X509CertSelector::new().with_key_usage(KeyUsage::keyCertSign);
    assert!(ca_usage.matches(&intermediate));
    assert!(
        !X509CertSelector::new().with_key_usage(KeyUsage::digitalSignature).matches(&intermediate)
    );
}

/// The extended key usage a target has to have: every purpose asked for, by its own identifier, in
/// the extension.
#[test]
fn the_target_is_to_have_the_extended_key_usage() {
    let (root, ee) = (Entity::new("Root"), Entity::new("EE"));
    let root_der = root.issue(&root, 1, ca);
    let root_cert = Certificate::from_der(&root_der).unwrap();
    let anchors = [TrustAnchor::from_certificate(&root_cert)];
    let params = PKIXParameters::new(&anchors, year(2027)).with_revocation_enabled(false);
    let (ra, client) = (bouncycastle_pkix::cmc::oid::ID_KP_CMC_RA, oid::ID_KP_CLIENT_AUTH);
    let any = oid::ANY_EXTENDED_KEY_USAGE;
    let with = |purposes: &[OID<'_>]| {
        root.issue(&ee, 2, |e| match purposes {
            [] => e,
            purposes => e.with_extended_key_usage(false, purposes),
        })
    };
    let malformed =
        root.issue(&ee, 2, |e| e.with_value(oid::ID_CE_EXT_KEY_USAGE, false, &Int::small(5)));
    // The purpose that is asked for, and then what is no identifier.
    let mut purpose = [0; 16];
    let purpose = bouncycastle_pkix::asn1::encode_to_slice(&ra, &mut purpose).unwrap();
    let list = [Any::from_der(purpose).unwrap(), Any::from_der(&[0x02, 1, 5]).unwrap()];
    let list = SequenceOf::from_slice(&list);
    let not_an_oid = root.issue(&ee, 2, |e| e.with_value(oid::ID_CE_EXT_KEY_USAGE, false, &list));
    for (der, none, one, both) in [
        (with(&[]), true, false, false),
        (with(from_ref(&client)), true, false, false),
        (with(&[any]), true, false, false),
        (with(from_ref(&ra)), true, true, false),
        (with(&[client.clone(), ra.clone()]), true, true, true),
        (malformed, true, false, false),
        (not_an_oid, true, false, false),
    ] {
        let path = [Certificate::from_der(&der).unwrap()];
        for (purposes, matches) in
            [(&[][..], none), (from_ref(&ra), one), (&[ra.clone(), client.clone()], both)]
        {
            let selector = X509CertSelector::new().with_extended_key_usage(purposes);
            assert_eq!(selector.matches(&path[0]), matches, "{purposes:?}");
            let params = params.clone().with_target_constraints(selector);
            let cert_path = CertPath::new(&path);
            let result = CertPathValidator::new().validate(&cert_path, &params);
            if matches {
                assert!(result.is_ok());
            } else {
                assert_eq!(refusal(result), (CertPathReason::TargetConstraints, 0));
            }
        }
    }
}

/// RFC 9881 Section 5: "ML-DSA subject public keys cannot be used to establish keys or
/// encrypt data, so the keyUsage extension MUST NOT have any of the following bits set":
/// keyEncipherment, dataEncipherment, keyAgreement, encipherOnly, decipherOnly. Every key
/// here is an ML-DSA one, and a certificate anywhere in the path with such a bit is
/// refused, whatever else its key usage has.
#[test]
fn an_mldsa_key_with_a_key_usage_of_encryption_is_refused() {
    let (root, intermediate, ee) = (Entity::new("Root"), Entity::new("CA"), Entity::new("EE"));
    let root_der = root.issue(&root, 1, ca);
    let root_cert = Certificate::from_der(&root_der).unwrap();
    let anchors = [TrustAnchor::from_certificate(&root_cert)];
    let params = PKIXParameters::new(&anchors, year(2027)).with_revocation_enabled(false);
    let validate = |ee_bits: u16, ca_bits: u16| {
        let ders = [
            intermediate.issue(&ee, 3, |e| e.with_key_usage(true, ee_bits)),
            root.issue(&intermediate, 2, |e| {
                e.with_basic_constraints(true, BasicConstraints::ca()).with_key_usage(true, ca_bits)
            }),
        ];
        let path = ders.each_ref().map(|der| Certificate::from_der(der).unwrap());
        CertPathValidator::new().validate(&CertPath::new(&path), &params).map(|_| ())
    };
    let (signs, issues) = (KeyUsage::digitalSignature, KeyUsage::keyCertSign | KeyUsage::cRLSign);
    assert!(validate(signs, issues).is_ok());
    assert!(validate(signs | KeyUsage::nonRepudiation, issues | signs).is_ok());
    for bits in [
        KeyUsage::keyEncipherment,
        KeyUsage::dataEncipherment,
        KeyUsage::keyAgreement,
        KeyUsage::encipherOnly,
        KeyUsage::decipherOnly,
    ] {
        let refused = |index| (CertPathReason::KeyUsageNotForKey, index);
        assert_eq!(refusal(validate(signs | bits, issues)), refused(0), "{bits:#x}");
        assert_eq!(refusal(validate(bits, issues)), refused(0), "{bits:#x}");
        assert_eq!(refusal(validate(signs, issues | bits)), refused(1), "{bits:#x}");
    }

    // The rule is the same for each parameter set's key.
    let validate = |der: &[u8]| {
        let path = [Certificate::from_der(der).unwrap()];
        CertPathValidator::new().validate(&CertPath::new(&path), &params).map(|_| ())
    };
    let wraps = signs | KeyUsage::keyEncipherment;
    let refused = (CertPathReason::KeyUsageNotForKey, 0);
    let (pk, _) = MLDSA65PrivateKey::generate(&mut DefaultRNG::default()).unwrap();
    assert!(validate(&root.issue_to_key(&pk, signs)).is_ok());
    assert_eq!(refusal(validate(&root.issue_to_key(&pk, wraps))), refused);
    let (pk, _) = MLDSA87PrivateKey::generate(&mut DefaultRNG::default()).unwrap();
    assert!(validate(&root.issue_to_key(&pk, signs)).is_ok());
    assert_eq!(refusal(validate(&root.issue_to_key(&pk, wraps))), refused);
    // RFC 10073 Section 5.2 has it of a Composite ML-DSA key in the same words.
    #[cfg(feature = "mldsa_composite")]
    {
        use bouncycastle_hybrid::mldsa_composite::{
            CompositeMLDSAPrivateKey, MLDSA44_Ed25519_SHA512, MLDSA65_ECDSA_P256_SHA512,
        };
        let (pk, _) = CompositeMLDSAPrivateKey::<MLDSA44_Ed25519_SHA512>::generate(
            &mut DefaultRNG::default(),
        )
        .unwrap();
        assert!(validate(&root.issue_to_key(&pk, signs)).is_ok());
        assert_eq!(refusal(validate(&root.issue_to_key(&pk, wraps))), refused);
        let (pk, _) = CompositeMLDSAPrivateKey::<MLDSA65_ECDSA_P256_SHA512>::generate(
            &mut DefaultRNG::default(),
        )
        .unwrap();
        assert!(validate(&root.issue_to_key(&pk, signs)).is_ok());
        assert_eq!(refusal(validate(&root.issue_to_key(&pk, KeyUsage::keyAgreement))), refused);
    }
    // And is ML-DSA's: a key of another algorithm has the bits its own use needs.
    #[cfg(feature = "ecdsa")]
    {
        use bouncycastle_digest::sha2::SHA256;
        use bouncycastle_ec::P256;
        use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
        let (pk, _) =
            ECDSAPrivateKey::<P256, SHA256>::generate(&mut DefaultRNG::default()).unwrap();
        for bits in [wraps, KeyUsage::keyAgreement, KeyUsage::keyAgreement | KeyUsage::encipherOnly]
        {
            assert!(validate(&root.issue_to_key(&pk, bits)).is_ok(), "{bits:#x}");
        }
    }
}

/// A key of the algorithm with the identifier 2.16.840.1.101.3.4.3.`.0`, which path validation does
/// not read where it is the target's.
struct SigAlgsKey(u8);

impl SubjectPublicKey for SigAlgsKey {
    const SPKI_SCRATCH_LEN: usize = 64;

    fn from_spki(_: &SubjectPublicKeyInfo<'_>) -> Result<Self, PKIXError> {
        Err(PKIXError::AlgorithmMismatch)
    }

    fn to_spki<'s>(&self, scratch: &'s mut [u8]) -> Result<SubjectPublicKeyInfo<'s>, PKIXError> {
        let der = [
            &[0x30, 17, 0x30, 11, 0x06, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, self.0][..],
            &[0x03, 2, 0, 0x5A],
        ]
        .concat();
        let out = scratch.get_mut(..der.len()).unwrap();
        out.copy_from_slice(&der);
        SubjectPublicKeyInfo::from_der(out)
    }
}

/// RFC 9909 Section 6, for the 24 identifiers of its Section 3: an SLH-DSA key, pure or HashSLH-DSA,
/// has at least one of four key usages and none of the other five. The identifiers about them are
/// other algorithms', those of ML-DSA (17 to 19) and HashML-DSA (32 to 34) next to them, of which
/// the second are refused whatever the key usage (RFC 9881 Section 8.3).
#[test]
fn an_slh_dsa_key_with_a_key_usage_of_encryption_is_refused() {
    let root = Entity::new("Root");
    let root_der = root.issue(&root, 1, ca);
    let root_cert = Certificate::from_der(&root_der).unwrap();
    let anchors = [TrustAnchor::from_certificate(&root_cert)];
    let params = PKIXParameters::new(&anchors, year(2027)).with_revocation_enabled(false);
    let validate = |arc: u8, bits: u16| {
        let der = root.issue_to_key(&SigAlgsKey(arc), bits);
        let path = [Certificate::from_der(&der).unwrap()];
        CertPathValidator::new().validate(&CertPath::new(&path), &params).map(|_| ())
    };
    let allowed = [
        KeyUsage::digitalSignature,
        KeyUsage::nonRepudiation,
        KeyUsage::keyCertSign,
        KeyUsage::cRLSign,
    ];
    let prohibited = [
        KeyUsage::keyEncipherment,
        KeyUsage::dataEncipherment,
        KeyUsage::keyAgreement,
        KeyUsage::encipherOnly,
        KeyUsage::decipherOnly,
    ];
    let refused = (CertPathReason::KeyUsageNotForKey, 0);
    for arc in (20..=31).chain(35..=46) {
        for bits in allowed {
            assert!(validate(arc, bits).is_ok(), "{arc} {bits:#x}");
        }
        for bits in prohibited {
            assert_eq!(refusal(validate(arc, bits)), refused, "{arc} {bits:#x}");
            assert_eq!(refusal(validate(arc, bits | allowed[0])), refused, "{arc} {bits:#x}");
        }
    }
    for arc in [1, 16, 47, 52] {
        assert!(validate(arc, KeyUsage::keyAgreement).is_ok(), "{arc}");
    }
    let refused = (CertPathReason::AlgorithmConstrained, 0);
    for arc in 32..=34 {
        for bits in [KeyUsage::digitalSignature, KeyUsage::keyAgreement] {
            assert_eq!(refusal(validate(arc, bits)), refused, "{arc} {bits:#x}");
        }
    }
}

/// `Certificate::key_usage_allows` asks whether every bit is there and
/// `key_usage_within` whether none is there but those; a certificate without the
/// extension restricts nothing and passes both.
#[test]
fn a_certificates_key_usage_allows_and_is_within() {
    let (root, ee) = (Entity::new("Root"), Entity::new("EE"));
    let (signs, wraps) = (KeyUsage::digitalSignature, KeyUsage::keyEncipherment);
    let der = root.issue(&ee, 2, |e| e.with_key_usage(true, signs | wraps));
    let certificate = Certificate::from_der(&der).unwrap();
    let usage = certificate.extensions().unwrap().key_usage().unwrap().unwrap();
    for (bits, allows, within) in [
        (signs, true, false),
        (wraps, true, false),
        (signs | wraps, true, true),
        (signs | wraps | KeyUsage::cRLSign, false, true),
        (signs | KeyUsage::cRLSign, false, false),
        (KeyUsage::cRLSign, false, false),
        (KeyUsage::ALL, false, true),
        (KeyUsage::ALL & !KeyUsage::decipherOnly, false, true),
        (signs | wraps | KeyUsage::decipherOnly, false, true),
        (KeyUsage::decipherOnly, false, false),
    ] {
        assert_eq!(certificate.key_usage_allows(bits), Ok(allows), "{bits:#x}");
        assert_eq!(certificate.key_usage_within(bits), Ok(within), "{bits:#x}");
        assert_eq!((usage.has(bits), usage.has_only(bits)), (allows, within), "{bits:#x}");
    }
    let der = root.issue(&ee, 3, none);
    let certificate = Certificate::from_der(&der).unwrap();
    for bits in [signs, KeyUsage::ALL, 0] {
        assert_eq!(certificate.key_usage_allows(bits), Ok(true));
        assert_eq!(certificate.key_usage_within(bits), Ok(true));
    }
}

#[test]
fn what_an_issuer_must_be() {
    let (root, ee) = (Entity::new("Root"), Entity::new("EE"));
    let root_der = root.issue(&root, 1, ca);
    let root_cert = Certificate::from_der(&root_der).unwrap();
    let anchors = [TrustAnchor::from_certificate(&root_cert)];
    let params = PKIXParameters::new(&anchors, year(2027)).with_revocation_enabled(false);
    let validator = CertPathValidator::new();

    // An intermediate with these extensions, an end entity under it, and what is expected.
    type Extend = fn(ExtensionsBuilder<'_>) -> ExtensionsBuilder<'_>;
    let cases: [(Extend, Option<CertPathReason>); 5] = [
        (ca, None),
        (none, Some(CertPathReason::NotCACert)),
        (
            |e| e.with_basic_constraints(true, BasicConstraints::end_entity()),
            Some(CertPathReason::NotCACert),
        ),
        (|e| e.with_basic_constraints(true, BasicConstraints::ca()), None),
        (
            |e| {
                e.with_basic_constraints(true, BasicConstraints::ca())
                    .with_key_usage(true, KeyUsage::digitalSignature | KeyUsage::cRLSign)
            },
            None,
        ),
    ];
    for (i, (extend, expected)) in cases.into_iter().enumerate() {
        let intermediate = Entity::new("CA");
        let ders = [intermediate.issue(&ee, 3, none), root.issue(&intermediate, 2, extend)];
        let path = ders.each_ref().map(|der| Certificate::from_der(der).unwrap());
        let cert_path = CertPath::new(&path);
        let result = validator.validate(&cert_path, &params);
        match (i, expected) {
            (4, _) => {
                let e = result.unwrap_err();
                assert_eq!((e.reason(), e.index()), (&CertPathReason::InvalidKeyUsage, Some(1)));
            }
            (_, Some(expected)) => assert_eq!(refusal(result), (expected, 1)),
            (_, None) => assert!(result.is_ok(), "{i}"),
        }
    }

    // A path length constraint of zero allows an end entity and not another CA.
    let (first, second) = (Entity::new("CA 1"), Entity::new("CA 2"));
    let zero: Extend = |e| e.with_basic_constraints(true, BasicConstraints::ca_with_path_len(0));
    let ders =
        [second.issue(&ee, 4, none), first.issue(&second, 3, ca), root.issue(&first, 2, zero)];
    let path = ders.each_ref().map(|der| Certificate::from_der(der).unwrap());
    assert_eq!(
        refusal(validator.validate(&CertPath::new(&path), &params)),
        (CertPathReason::PathTooLong, 1)
    );
    assert!(validator.validate(&CertPath::new(&path[1..]), &params).is_ok());

    // A critical extension nobody processes, until the caller says it does.
    let private = OID::new(&[0x2B, 0x06, 0x01, 0x04, 0x01, 0x83, 0x08, 0x01]).unwrap();
    let odd = extend(|e| {
        e.with_extension(&Extension::new(
            OID::new(&[0x2B, 0x06, 0x01, 0x04, 0x01, 0x83, 0x08, 0x01]).unwrap(),
            true,
            &[0x05, 0x00],
        ))
    });
    let der = root.issue(&ee, 5, odd);
    let path = [Certificate::from_der(&der).unwrap()];
    let e = validator.validate(&CertPath::new(&path), &params).unwrap_err();
    assert_eq!((e.reason(), e.index()), (&CertPathReason::UnrecognizedCriticalExtension, Some(0)));
    let recognized = [private];
    let params = params.with_recognized_critical_extensions(&recognized);
    assert!(validator.validate(&CertPath::new(&path), &params).is_ok());
}

/// The name forms PKITS has no vectors for, and each form's rules: constraints given with
/// the trust anchor, on an end entity whose subject alternative name is one name.
#[test]
fn name_constraint_forms() {
    let (root, ee) = (Entity::new("Root"), Entity::new("EE"));
    let root_der = root.issue(&root, 1, ca);
    let root_cert = Certificate::from_der(&root_der).unwrap();
    let dns = |s: &'static str| GeneralName::DNSName(IA5String::new(s).unwrap());
    let mail = |s: &'static str| GeneralName::RFC822Name(IA5String::new(s).unwrap());
    let uri = |s: &'static str| GeneralName::UniformResourceIdentifier(IA5String::new(s).unwrap());
    let ip = |b: &'static [u8]| GeneralName::IPAddress(OctetString::new(b));

    // (the subtree's base, a name, whether the name is within it); `None` for a name the
    // constraint cannot be applied to.
    let cases = [
        (dns("example.com"), dns("example.com"), Some(true)),
        (dns("example.com"), dns("WWW.Example.COM"), Some(true)),
        (dns("example.com"), dns("badexample.com"), Some(false)),
        (dns("example.com"), dns("example.org"), Some(false)),
        (dns(".example.com"), dns("www.example.com"), Some(true)),
        (dns(".example.com"), dns("example.com"), Some(false)),
        (dns(""), dns("anything.test"), Some(true)),
        (mail("root@example.com"), mail("root@EXAMPLE.com"), Some(true)),
        (mail("root@example.com"), mail("Root@example.com"), Some(false)),
        (mail("example.com"), mail("a@example.com"), Some(true)),
        (mail("example.com"), mail("a@mail.example.com"), Some(false)),
        (mail(".example.com"), mail("a@mail.example.com"), Some(true)),
        (mail(".example.com"), mail("a@example.com"), Some(false)),
        (mail("example.com"), mail("not an address"), None),
        (uri("host.example.com"), uri("https://host.example.com/a?b#c"), Some(true)),
        (uri("host.example.com"), uri("https://user@HOST.example.com:8443/"), Some(true)),
        (uri("host.example.com"), uri("https://other.example.com/"), Some(false)),
        (uri(".example.com"), uri("ldap://my.host.example.com"), Some(true)),
        (uri(".example.com"), uri("https://example.com/"), Some(false)),
        (uri(".example.com"), uri("https://192.0.2.1/"), None),
        (uri(".example.com"), uri("https://[2001:db8::1]/"), None),
        (uri(".example.com"), uri("urn:example:a"), None),
        (ip(&[192, 0, 2, 0, 255, 255, 255, 0]), ip(&[192, 0, 2, 77]), Some(true)),
        (ip(&[192, 0, 2, 0, 255, 255, 255, 0]), ip(&[192, 0, 3, 77]), Some(false)),
        (
            ip(&[192, 0, 2, 0, 255, 255, 255, 0]),
            ip(&[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            Some(false),
        ),
        (ip(&[192, 0, 2, 0, 255, 255, 255]), ip(&[192, 0, 2, 77]), None),
        (ip(&[192, 0, 2, 0, 255, 255, 255, 0]), ip(&[192, 0, 2]), None),
        // A form with no rules here cannot be constrained.
        (GeneralName::RegisteredID(oid::ID_CE), GeneralName::RegisteredID(oid::ID_CE), None),
    ];
    for (i, (base, name, within)) in cases.into_iter().enumerate() {
        let names = [name];
        let alt =
            extend(move |e| e.with_subject_alt_name(false, &GeneralNames::from_slice(&names)));
        let der = root.issue(&ee, 2, alt);
        let path = [Certificate::from_der(&der).unwrap()];
        let subtrees = [GeneralSubtree::new(base)];
        let subtrees = GeneralSubtrees::from_slice(&subtrees);
        // Of another form: says nothing of the name.
        let other = [GeneralSubtree::new(GeneralName::RegisteredID(oid::ID_CE_KEY_USAGE))];
        let other = GeneralSubtrees::from_slice(&other);
        let is_other = i == 27;
        for (constraints, valid) in [
            (
                NameConstraints {
                    permitted_subtrees: Some(subtrees.clone()),
                    excluded_subtrees: None,
                },
                within,
            ),
            (
                NameConstraints { permitted_subtrees: None, excluded_subtrees: Some(subtrees) },
                within.map(|within| !within),
            ),
            (
                NameConstraints {
                    permitted_subtrees: Some(other.clone()),
                    excluded_subtrees: Some(other),
                },
                if is_other { None } else { Some(true) },
            ),
        ] {
            let excludes = constraints.excluded_subtrees.is_some();
            let anchors =
                [TrustAnchor::from_certificate(&root_cert).with_name_constraints(constraints)];
            assert!(anchors[0].name_constraints().is_some());
            let params = PKIXParameters::new(&anchors, year(2027)).with_revocation_enabled(false);
            let cert_path = CertPath::new(&path);
            let result = CertPathValidator::new().validate(&cert_path, &params);
            if valid == Some(true) {
                assert!(result.is_ok(), "case {i}, excluded {excludes}: {result:?}");
            } else {
                assert_eq!(refusal(result), (CertPathReason::InvalidName, 0), "case {i}");
            }
        }
    }
}

#[test]
fn what_the_builder_will_not_build() {
    let chain = Chain::new();
    let root = Certificate::from_der(&chain.root_der).unwrap();
    let (ee, intermediate) = (
        Certificate::from_der(&chain.ee_der).unwrap(),
        Certificate::from_der(&chain.ca_der).unwrap(),
    );
    let anchors = [TrustAnchor::from_certificate(&root)];
    let pool = [intermediate.clone(), ee.clone()];
    let params = PKIXParameters::new(&anchors, year(2027))
        .with_certificates(&pool)
        .with_revocation_enabled(false);
    let builder = CertPathBuilder::new();
    let target = || X509CertSelector::new().with_certificate(&ee);
    let build = |params: &PKIXBuilderParameters<'_, '_>, room: usize| {
        let mut storage = [const { None }; 4];
        let e = builder.build(params, &mut storage[..room]).map(|r| r.cert_path().len());
        e.map_err(|e| (e.to_string(), e.index()))
    };
    let no_path = Err(("no path to a trust anchor".to_string(), None));

    assert_eq!(build(&PKIXBuilderParameters::new(params.clone(), target()), 4), Ok(2));
    assert_eq!(build(&PKIXBuilderParameters::new(params.clone(), target()), 2), Ok(2));
    // No room for the intermediate, and none allowed.
    assert_eq!(build(&PKIXBuilderParameters::new(params.clone(), target()), 1), no_path);
    assert_eq!(build(&PKIXBuilderParameters::new(params.clone(), target()), 0), no_path);
    let direct = PKIXBuilderParameters::new(params.clone(), target()).with_max_path_length(Some(0));
    assert_eq!(build(&direct, 4), no_path);
    let one = PKIXBuilderParameters::new(params.clone(), target()).with_max_path_length(Some(1));
    assert_eq!(build(&one, 4), Ok(2));
    let unbounded = PKIXBuilderParameters::new(params.clone(), target()).with_max_path_length(None);
    assert_eq!(build(&unbounded, 4), Ok(2));

    // No certificate to be the target, and no issuer for it.
    let nobody = X509CertSelector::new().with_serial_number(Int::new(&[99]).unwrap());
    assert_eq!(
        build(&PKIXBuilderParameters::new(params.clone(), nobody), 4),
        Err(("no target certificate".to_string(), None))
    );
    let alone = params.clone().with_certificates(&pool[1..]);
    assert_eq!(build(&PKIXBuilderParameters::new(alone, target()), 4), no_path);

    // A path that is found and refused reports the validator's reason.
    let late = PKIXParameters::new(&anchors, year(2040))
        .with_certificates(&pool)
        .with_revocation_enabled(false);
    assert_eq!(
        build(&PKIXBuilderParameters::new(late, target()), 4),
        Err(("certificate 1: expired".to_string(), Some(1)))
    );

    // Two certificates for the CA's name, the first to be tried under a key that did not
    // sign: the builder goes on to the second.
    let other = Entity::new("CA");
    let other_der = chain.root.issue(&other, 7, ca);
    let pool = [Certificate::from_der(&other_der).unwrap(), intermediate, ee.clone()];
    let params = params.with_certificates(&pool);
    let mut storage = [const { None }; 4];
    let built = builder.build(&PKIXBuilderParameters::new(params, target()), &mut storage).unwrap();
    assert_eq!(built.cert_path().get(1), Some(&pool[1]));
}

/// The valid policy tree the builder returns is that of the path it returns, whatever the
/// candidates refused before it came to: here one that was refused with a policy valid
/// down to the CA, and one refused before any certificate's policies were read.
#[test]
fn a_built_paths_policy_tree_is_its_own() {
    // NIST-test-policy-1 and NIST-test-policy-2, as two policies to tell apart.
    let p1 = OID::new(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x02, 0x01, 0x30, 0x01]).unwrap();
    let p2 = OID::new(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x02, 0x01, 0x30, 0x02]).unwrap();
    let (first, second) = ([PolicyInformation::new(p1)], [PolicyInformation::new(p2.clone())]);
    let (first, second) =
        (CertificatePolicies::from_slice(&first), CertificatePolicies::from_slice(&second));
    let (root, intermediate, ee) = (Entity::new("Root"), Entity::new("CA"), Entity::new("EE"));
    let root_der = root.issue(&root, 1, ca);
    let under_first =
        root.issue(&intermediate, 2, extend(|e| ca(e).with_certificate_policies(false, &first)));
    let under_second =
        root.issue(&intermediate, 3, extend(|e| ca(e).with_certificate_policies(false, &second)));
    let expired = root.issue_for(
        &intermediate,
        4,
        (2020, 2021),
        extend(|e| ca(e).with_certificate_policies(false, &second)),
    );
    let ee_der =
        intermediate.issue(&ee, 5, extend(|e| e.with_certificate_policies(false, &second)));
    let root = Certificate::from_der(&root_der).unwrap();
    let ee = Certificate::from_der(&ee_der).unwrap();
    let [under_first, under_second, expired] =
        [&under_first, &under_second, &expired].map(|der| Certificate::from_der(der).unwrap());
    let anchors = [TrustAnchor::from_certificate(&root)];
    let params = PKIXParameters::new(&anchors, year(2027)).with_revocation_enabled(false);
    let target = || X509CertSelector::new().with_certificate(&ee);
    let builder = CertPathBuilder::new();

    // With a policy required, the path through the CA's first certificate is refused at
    // the end entity, whose policy that certificate does not have, and the tree is the
    // second's: the one policy, at each depth under the root.
    let pool = [under_first.clone(), under_second, ee.clone()];
    let required = params.clone().with_certificates(&pool).with_explicit_policy_required(true);
    let refused = [ee.clone(), under_first.clone()];
    let e = CertPathValidator::new().validate(&CertPath::new(&refused), &required).unwrap_err();
    assert_eq!((e.reason(), e.index()), (&CertPathReason::InvalidPolicy, Some(0)));
    let required = PKIXBuilderParameters::new(required, target());
    let mut storage = [const { None }; 4];
    let built = builder.build(&required, &mut storage).unwrap();
    assert_eq!(built.cert_path().get(1), Some(&pool[1]));
    let check = |tree: Option<&PolicyTree<'_>>| {
        let tree = tree.unwrap();
        assert_eq!(tree.nodes().count(), 3);
        for depth in [1, 2] {
            assert_eq!(tree.policies_at(depth).collect::<Vec<_>>(), [&p2]);
        }
    };
    check(built.policy_tree());
    check(builder.build_vec_backed(&required).unwrap().policy_tree());

    // With none required, the path through the first certificate is valid for no policy,
    // and has no tree, the expired certificate's path having been tried before it.
    let pool = [expired, under_first, ee.clone()];
    let params = PKIXBuilderParameters::new(params.with_certificates(&pool), target());
    let mut storage = [const { None }; 4];
    let built = builder.build(&params, &mut storage).unwrap();
    assert_eq!(built.cert_path().get(1), Some(&pool[1]));
    assert!(built.policy_tree().is_none());
    assert!(builder.build_vec_backed(&params).unwrap().policy_tree().is_none());
}

/// What a CRL's dates and its order among the others do.
#[test]
fn crl_dates_and_order() {
    let chain = Chain::new();
    let root = Certificate::from_der(&chain.root_der).unwrap();
    let path = [
        Certificate::from_der(&chain.ee_der).unwrap(),
        Certificate::from_der(&chain.ca_der).unwrap(),
    ];
    let anchors = [TrustAnchor::from_certificate(&root)];
    let validate_within = |ca_crls: &[Vec<u8>], max_crl_age: Option<Duration>| {
        let mut crls = vec![CertificateList::from_der(&chain.crl_ders[0]).unwrap()];
        crls.extend(ca_crls.iter().map(|der| CertificateList::from_der(der).unwrap()));
        let params = PKIXParameters::new(&anchors, year(2027))
            .with_crls(&crls)
            .with_max_crl_age(max_crl_age);
        let cert_path = CertPath::new(&path);
        CertPathValidator::new().validate(&cert_path, &params).map(|_| ())
    };
    let validate = |ca_crls: &[Vec<u8>]| validate_within(ca_crls, None);
    let undetermined = (CertPathReason::UndeterminedRevocationStatus, 0);
    let revoked = (CertPathReason::Revoked(CRLReason::Unspecified), 0);
    let clean = chain.ca.crl(&[]);
    assert!(validate(std::slice::from_ref(&clean)).is_ok());

    // Without a next update a CRL is used only under a greatest age, 2026 being 365 days
    // long, and not when it was issued after the date.
    let year_long = Duration::from_secs(365 * 24 * 60 * 60);
    let within = |crl: Vec<u8>, age| refusal(validate_within(&[crl], Some(age)));
    assert_eq!(refusal(validate(&[chain.ca.crl_dated(&[], 2026, None, 2026)])), undetermined);
    assert!(validate_within(&[chain.ca.crl_dated(&[], 2026, None, 2026)], Some(year_long)).is_ok());
    assert_eq!(within(chain.ca.crl_dated(&[3], 2026, None, 2026), year_long), revoked);
    assert_eq!(within(chain.ca.crl_dated(&[], 2028, None, 2026), year_long), undetermined);
    // Older than that a CRL is out of date, whatever its next update: the CA's from 2025,
    // and, with a second less allowed, the root's from 2026.
    assert_eq!(within(chain.ca.crl_dated(&[], 2025, None, 2025), year_long), undetermined);
    assert_eq!(within(chain.ca.crl_dated(&[], 2025, Some(2036), 2025), year_long), undetermined);
    assert_eq!(within(chain.ca.crl_dated(&[], 2026, Some(2026), 2026), year_long), undetermined);
    let unbounded = Some(Duration::MAX);
    assert!(validate_within(&[chain.ca.crl_dated(&[], 2026, None, 2026)], unbounded).is_ok());
    let short = year_long - Duration::from_secs(1);
    let root_crl_too_old = (CertPathReason::UndeterminedRevocationStatus, 1);
    assert_eq!(within(chain.ca.crl_dated(&[], 2026, Some(2036), 2026), short), root_crl_too_old);
    assert_eq!(refusal(validate(&[chain.ca.crl_dated(&[], 2028, Some(2036), 2026)])), undetermined);
    // An entry with no reason code revokes whatever its date.
    assert_eq!(refusal(validate(&[chain.ca.crl_dated(&[3], 2026, Some(2036), 2028)])), revoked);
    assert_eq!(refusal(validate(&[chain.ca.crl_dated(&[3], 2026, Some(2036), 2027)])), revoked);
    // A CRL that lists the certificate is found on either side of one that does not.
    let listing = chain.ca.crl(&[3]);
    assert_eq!(refusal(validate(&[clean.clone(), listing.clone()])), revoked);
    assert_eq!(refusal(validate(&[listing, clean])), revoked);
}

/// A CRL dated up to 15 minutes after the date is used, its issuer's clock being allowed to
/// run that far ahead of the caller's, and one dated a second later is not: across the end
/// of a year, of February in a leap year and in another, and within an hour.
#[test]
fn a_crl_is_used_from_fifteen_minutes_before_its_this_update() {
    let chain = Chain::new();
    let root = Certificate::from_der(&chain.root_der).unwrap();
    let path = [
        Certificate::from_der(&chain.ee_der).unwrap(),
        Certificate::from_der(&chain.ca_der).unwrap(),
    ];
    let anchors = [TrustAnchor::from_certificate(&root)];
    let validate_listing = |date: Time, this_update: Time, revoked: Option<(u8, Time)>| {
        let ca_crl = chain.ca.crl_from(this_update, revoked);
        let crls = [
            CertificateList::from_der(&chain.crl_ders[0]).unwrap(),
            CertificateList::from_der(&ca_crl).unwrap(),
        ];
        let params = PKIXParameters::new(&anchors, date).with_crls(&crls);
        CertPathValidator::new().validate(&CertPath::new(&path), &params).map(|_| ())
    };
    let validate = |date: Time, this_update: Time| validate_listing(date, this_update, None);
    let time = |(y, mo, d, h, mi, s): (u16, u8, u8, u8, u8, u8)| Time::new(y, mo, d, h, mi, s);
    let undetermined = (CertPathReason::UndeterminedRevocationStatus, 0);
    // (thisUpdate, the earliest date it is used at, a second before that)
    for (this_update, earliest, before) in [
        ((2028, 1, 1, 0, 0, 0), (2027, 12, 31, 23, 45, 0), (2027, 12, 31, 23, 44, 59)),
        ((2028, 3, 1, 0, 10, 0), (2028, 2, 29, 23, 55, 0), (2028, 2, 29, 23, 54, 59)),
        ((2027, 3, 1, 0, 10, 0), (2027, 2, 28, 23, 55, 0), (2027, 2, 28, 23, 54, 59)),
        ((2027, 6, 15, 12, 20, 30), (2027, 6, 15, 12, 5, 30), (2027, 6, 15, 12, 5, 29)),
    ] {
        let (this_update, earliest, before) =
            (time(this_update).unwrap(), time(earliest).unwrap(), time(before).unwrap());
        assert!(validate(this_update.clone(), this_update.clone()).is_ok());
        assert!(validate(earliest, this_update.clone()).is_ok(), "{this_update:?}");
        assert_eq!(refusal(validate(before, this_update.clone())), undetermined, "{this_update:?}");
    }

    // A CRL used ahead of its date does not clear what it lists: the end entity, revoked a
    // minute before the CRL was made, is revoked at every date the CRL is used at, and an
    // entry dated more than 15 minutes after the date, for a reason that revokes from the
    // entry's date, does not revoke yet.
    let at = |hour, minute, second| Time::new(2027, 6, 15, hour, minute, second).unwrap();
    let revoked = (CertPathReason::Revoked(CRLReason::Superseded), 0);
    let listing =
        |date: Time, revocation: Time| validate_listing(date, at(12, 5, 0), Some((3, revocation)));
    assert_eq!(refusal(listing(at(11, 49, 59), at(12, 4, 0))), undetermined);
    for date in [at(11, 50, 0), at(12, 0, 0), at(12, 3, 59), at(12, 4, 0), at(13, 0, 0)] {
        assert_eq!(refusal(listing(date.clone(), at(12, 4, 0))), revoked, "{date:?}");
    }
    assert_eq!(refusal(listing(at(11, 50, 0), at(12, 5, 0))), revoked);
    assert!(listing(at(11, 50, 0), at(12, 5, 1)).is_ok());
}

/// A delta CRL's entry that removes a certificate from the complete CRL, where it is on
/// hold, does so from the entry's date and not before it; an entry that revokes from its
/// date does from 15 minutes before it, as on a complete CRL. A delta CRL that is not current is
/// not applied, and the complete CRL then stands alone: with what it holds, and without
/// what only the delta CRL lists.
#[test]
fn a_delta_crl_lifts_a_hold_from_the_removals_date() {
    let chain = Chain::new();
    let root = Certificate::from_der(&chain.root_der).unwrap();
    let path = [
        Certificate::from_der(&chain.ee_der).unwrap(),
        Certificate::from_der(&chain.ca_der).unwrap(),
    ];
    let anchors = [TrustAnchor::from_certificate(&root)];
    let at = |hour, minute, second| Time::new(2027, 6, 15, hour, minute, second).unwrap();
    let root_crl = chain.root.crl_from(at(11, 40, 0), None);
    let validate_with = |ca_crls: &[&Vec<u8>], use_deltas: bool, max_crl_age: Option<Duration>| {
        let mut crls = vec![CertificateList::from_der(&root_crl).unwrap()];
        crls.extend(ca_crls.iter().map(|der| CertificateList::from_der(der).unwrap()));
        let params = PKIXParameters::new(&anchors, at(12, 0, 0))
            .with_crls(&crls)
            .with_use_deltas(use_deltas)
            .with_max_crl_age(max_crl_age);
        CertPathValidator::new().validate(&CertPath::new(&path), &params).map(|_| ())
    };
    let validate =
        |complete: &Vec<u8>, delta: &Vec<u8>| validate_with(&[complete, delta], true, None);
    let on_hold = (CertPathReason::Revoked(CRLReason::CertificateHold), 0);
    let superseded = (CertPathReason::Revoked(CRLReason::Superseded), 0);
    let hold = (3, at(10, 0, 0), Listed::For(CRLReason::CertificateHold));
    let holding = chain.ca.crl_numbered(1, None, (at(11, 40, 0), year(2036)), &[hold], None);
    let clean = chain.ca.crl_numbered(1, None, (at(11, 40, 0), year(2036)), &[], None);
    let delta = |dates: (Time, Time), date: Time, reason: CRLReason| {
        chain.ca.crl_numbered(2, Some(1), dates, &[(3, date, Listed::For(reason))], None)
    };
    let current = || (at(11, 50, 0), year(2036));
    let removing = |date: Time| delta(current(), date, CRLReason::RemoveFromCRL);
    let revoking = |date: Time| delta(current(), date, CRLReason::Superseded);

    assert_eq!(refusal(validate_with(&[&holding], true, None)), on_hold);
    assert!(validate_with(&[&clean], true, None).is_ok());
    // The removal lifts the hold at its date and after, not a second before.
    for date in [at(11, 55, 0), at(12, 0, 0)] {
        assert!(validate(&holding, &removing(date.clone())).is_ok(), "{date:?}");
        // The delta CRL on either side of the complete one, and not applied when deltas
        // are not used.
        assert!(validate_with(&[&removing(date.clone()), &holding], true, None).is_ok());
        assert_eq!(refusal(validate_with(&[&holding, &removing(date)], false, None)), on_hold);
    }
    for date in [at(12, 0, 1), at(12, 15, 0), at(12, 15, 1)] {
        assert_eq!(refusal(validate(&holding, &removing(date.clone()))), on_hold, "{date:?}");
    }
    // A revocation on the delta CRL is in force from 15 minutes before its date.
    for date in [at(11, 55, 0), at(12, 0, 1), at(12, 15, 0)] {
        assert_eq!(refusal(validate(&clean, &revoking(date.clone()))), superseded, "{date:?}");
        assert_eq!(refusal(validate(&holding, &revoking(date))), superseded);
    }
    assert!(validate(&clean, &revoking(at(12, 15, 1))).is_ok());
    assert_eq!(refusal(validate(&holding, &revoking(at(12, 15, 1)))), on_hold);
    assert!(validate_with(&[&clean, &revoking(at(11, 55, 0))], false, None).is_ok());

    // A delta CRL is applied until its next update, from 15 minutes before its
    // thisUpdate, and while no older than the greatest CRL age.
    let (removal, revocation) = (CRLReason::RemoveFromCRL, CRLReason::Superseded);
    let minutes = |minutes: u64, seconds: u64| Some(Duration::from_secs(minutes * 60 + seconds));
    let applied = [
        ((at(11, 50, 0), at(12, 0, 0)), None),
        ((at(12, 15, 0), year(2036)), None),
        // Issued before the complete CRL, so that it is the older of the two.
        ((at(11, 30, 0), year(2036)), minutes(30, 0)),
    ];
    for (dates, max_crl_age) in applied {
        let lifts = delta(dates.clone(), at(11, 55, 0), removal);
        assert!(validate_with(&[&holding, &lifts], true, max_crl_age).is_ok(), "{dates:?}");
        let revokes = delta(dates.clone(), at(11, 55, 0), revocation);
        let validated = validate_with(&[&clean, &revokes], true, max_crl_age);
        assert_eq!(refusal(validated), superseded, "{dates:?}");
    }
    let not_applied = [
        ((at(11, 50, 0), at(11, 59, 59)), None),
        ((at(12, 15, 1), year(2036)), None),
        ((at(11, 30, 0), year(2036)), minutes(29, 59)),
    ];
    for (dates, max_crl_age) in not_applied {
        let lifts = delta(dates.clone(), at(11, 55, 0), removal);
        let validated = validate_with(&[&holding, &lifts], true, max_crl_age);
        assert_eq!(refusal(validated), on_hold, "{dates:?}");
        let revokes = delta(dates.clone(), at(11, 55, 0), revocation);
        assert!(validate_with(&[&clean, &revokes], true, max_crl_age).is_ok(), "{dates:?}");
    }
}

/// Of a CRL's entries for a certificate, the first that is in force is its status; one
/// that is not yet does not end the search. The reason of an entry is read when the
/// entry is the certificate's: a code that is no reason, or a value that cannot be read,
/// is unspecified.
#[test]
fn the_first_entry_in_force_is_the_certificates_status() {
    let chain = Chain::new();
    let root = Certificate::from_der(&chain.root_der).unwrap();
    let path = [
        Certificate::from_der(&chain.ee_der).unwrap(),
        Certificate::from_der(&chain.ca_der).unwrap(),
    ];
    let anchors = [TrustAnchor::from_certificate(&root)];
    let at = |hour, minute, second| Time::new(2027, 6, 15, hour, minute, second).unwrap();
    let root_crl = chain.root.crl_from(at(11, 40, 0), None);
    let validate = |ca_crls: &[&Vec<u8>]| {
        let mut crls = vec![CertificateList::from_der(&root_crl).unwrap()];
        crls.extend(ca_crls.iter().map(|der| CertificateList::from_der(der).unwrap()));
        let params = PKIXParameters::new(&anchors, at(12, 0, 0)).with_crls(&crls);
        CertPathValidator::new().validate(&CertPath::new(&path), &params).map(|_| ())
    };
    let complete = |listed: &[(u8, Time, Listed)]| {
        chain.ca.crl_numbered(1, None, (at(11, 40, 0), year(2036)), listed, None)
    };
    let delta = |listed: &[(u8, Time, Listed)]| {
        chain.ca.crl_numbered(2, Some(1), (at(11, 50, 0), year(2036)), listed, None)
    };
    let on_hold = (CertPathReason::Revoked(CRLReason::CertificateHold), 0);
    let superseded = (CertPathReason::Revoked(CRLReason::Superseded), 0);
    let unspecified = (CertPathReason::Revoked(CRLReason::Unspecified), 0);
    let hold = (3, at(10, 0, 0), Listed::For(CRLReason::CertificateHold));
    let (removal, revocation) =
        (Listed::For(CRLReason::RemoveFromCRL), Listed::For(CRLReason::Superseded));

    let holding = complete(std::slice::from_ref(&hold));

    // The certificate twice on the delta CRL: the entry dated ahead is passed over for
    // the one in force, whichever of the two removes it.
    let listed = [(3, at(12, 0, 1), removal), (3, at(11, 55, 0), revocation)];
    assert_eq!(refusal(validate(&[&holding, &delta(&listed)])), superseded);
    let listed = [(3, at(12, 15, 1), revocation), (3, at(11, 55, 0), removal)];
    assert!(validate(&[&holding, &delta(&listed)]).is_ok());
    // And of two in force, the first.
    let listed = [(3, at(11, 55, 0), removal), (3, at(11, 56, 0), revocation)];
    assert!(validate(&[&holding, &delta(&listed)]).is_ok());

    // Another certificate's entry is not read for its reason: here an INTEGER.
    let malformed = Listed::Encoded(0x02, 1);
    let other = (9, at(10, 0, 0), malformed);
    assert!(validate(&[&complete(std::slice::from_ref(&other))]).is_ok());
    assert_eq!(refusal(validate(&[&complete(&[other.clone(), hold.clone()])])), on_hold);
    assert_eq!(refusal(validate(&[&complete(&[hold.clone(), other])])), on_hold);
    // The certificate's is, and one that is no reason or cannot be read (an INTEGER, a
    // value cut short, one with an octet after it, none, and the same of a removal)
    // revokes as unspecified, whatever the entry's date: over a hold that a removal on
    // the delta CRL would lift, and not passed over for an older CRL the certificate is
    // not on.
    let clean = complete(&[]);
    let unreadable = [
        malformed,
        Listed::Raw(&[0x0A, 0x02, 0x01]),
        Listed::Raw(&[0x0A, 0x01, 0x01, 0x00]),
        Listed::Raw(&[]),
        Listed::Encoded(0x02, 8),
        Listed::Raw(&[0x0A, 0x01, 0x08, 0x00]),
    ];
    let codes = [7, 11, 0x7F, 0xFF].map(|code| Listed::Encoded(0x0A, code));
    for date in [at(10, 0, 0), at(13, 0, 0)] {
        // Not after an entry that has settled the status.
        let settled = [hold.clone(), (3, date.clone(), malformed)];
        assert_eq!(refusal(validate(&[&complete(&settled)])), on_hold);

        for (i, carried) in unreadable.into_iter().chain(codes).enumerate() {
            let unknown = [(3, date.clone(), carried)];
            assert_eq!(refusal(validate(&[&holding, &delta(&unknown)])), unspecified, "{i}");
            let newer = chain.ca.crl_numbered(2, None, (at(11, 50, 0), year(2036)), &unknown, None);
            assert_eq!(refusal(validate(&[&complete(&unknown)])), unspecified, "{i}");
            assert_eq!(refusal(validate(&[&clean, &delta(&unknown)])), unspecified, "{i}");
            assert_eq!(refusal(validate(&[&newer, &clean])), unspecified, "{i}");
            assert_eq!(refusal(validate(&[&clean, &newer])), unspecified, "{i}");
        }
    }
}

/// An entry for unspecified, keyCompromise, cACompromise or aACompromise revokes whatever
/// its date, as one with no reason code does, on a complete CRL and on a delta CRL; one
/// for another reason revokes from 15 minutes before its date.
#[test]
fn a_compromise_revokes_whatever_the_entrys_date() {
    let chain = Chain::new();
    let root = Certificate::from_der(&chain.root_der).unwrap();
    let path = [
        Certificate::from_der(&chain.ee_der).unwrap(),
        Certificate::from_der(&chain.ca_der).unwrap(),
    ];
    let anchors = [TrustAnchor::from_certificate(&root)];
    let at = |hour, minute, second| Time::new(2027, 6, 15, hour, minute, second).unwrap();
    let root_crl = chain.root.crl_from(at(11, 40, 0), None);
    let validate = |ca_crls: &[&Vec<u8>]| {
        let mut crls = vec![CertificateList::from_der(&root_crl).unwrap()];
        crls.extend(ca_crls.iter().map(|der| CertificateList::from_der(der).unwrap()));
        let params = PKIXParameters::new(&anchors, at(12, 0, 0)).with_crls(&crls);
        CertPathValidator::new().validate(&CertPath::new(&path), &params).map(|_| ())
    };
    let complete = |listed: &[(u8, Time, Listed)]| {
        chain.ca.crl_numbered(1, None, (at(11, 40, 0), year(2036)), listed, None)
    };
    let delta = |listed: &[(u8, Time, Listed)]| {
        chain.ca.crl_numbered(2, Some(1), (at(11, 50, 0), year(2036)), listed, None)
    };
    // What each lists the certificate with, on the complete CRL and then on the delta CRL.
    let status = |date: Time, carried: Listed| {
        let listed = [(3, date, carried)];
        [validate(&[&complete(&listed)]), validate(&[&complete(&[]), &delta(&listed)])]
    };
    let whatever_the_date = [
        CRLReason::Unspecified,
        CRLReason::KeyCompromise,
        CRLReason::CACompromise,
        CRLReason::AACompromise,
    ];
    let later = [at(11, 55, 0), at(12, 0, 1), at(12, 15, 1), at(12, 16, 0), year(2028)];
    for date in later {
        for reason in whatever_the_date {
            for validated in status(date.clone(), Listed::For(reason)) {
                let revoked = (CertPathReason::Revoked(reason), 0);
                assert_eq!(refusal(validated), revoked, "{reason:?} {date:?}");
            }
        }
        for validated in status(date.clone(), Listed::Plain) {
            let revoked = (CertPathReason::Revoked(CRLReason::Unspecified), 0);
            assert_eq!(refusal(validated), revoked, "{date:?}");
        }
    }
    let from_its_date = [
        CRLReason::AffiliationChanged,
        CRLReason::Superseded,
        CRLReason::CessationOfOperation,
        CRLReason::CertificateHold,
        CRLReason::PrivilegeWithdrawn,
    ];
    for reason in from_its_date {
        for date in [at(11, 55, 0), at(12, 0, 1), at(12, 15, 0)] {
            for validated in status(date.clone(), Listed::For(reason)) {
                let revoked = (CertPathReason::Revoked(reason), 0);
                assert_eq!(refusal(validated), revoked, "{reason:?} {date:?}");
            }
        }
        for date in [at(12, 15, 1), at(12, 16, 0), year(2028)] {
            for validated in status(date.clone(), Listed::For(reason)) {
                assert!(validated.is_ok(), "{reason:?} {date:?}");
            }
        }
    }
}

/// A delta CRL that would be applied and has a critical extension that is not processed,
/// its own or an entry's, may list the certificate and cannot be read: its complete CRL
/// is then not used either. One that is not applied, being out of date or deltas not
/// being used, changes nothing, and another complete CRL of the issuer still answers.
#[test]
fn a_delta_crl_that_cannot_be_processed_keeps_its_complete_crl_from_use() {
    let chain = Chain::new();
    let root = Certificate::from_der(&chain.root_der).unwrap();
    let path = [
        Certificate::from_der(&chain.ee_der).unwrap(),
        Certificate::from_der(&chain.ca_der).unwrap(),
    ];
    let anchors = [TrustAnchor::from_certificate(&root)];
    let at = |hour, minute, second| Time::new(2027, 6, 15, hour, minute, second).unwrap();
    let root_crl = chain.root.crl_from(at(11, 40, 0), None);
    let validate_with = |ca_crls: &[&Vec<u8>], use_deltas: bool| {
        let mut crls = vec![CertificateList::from_der(&root_crl).unwrap()];
        crls.extend(ca_crls.iter().map(|der| CertificateList::from_der(der).unwrap()));
        let params = PKIXParameters::new(&anchors, at(12, 0, 0))
            .with_crls(&crls)
            .with_use_deltas(use_deltas);
        CertPathValidator::new().validate(&CertPath::new(&path), &params).map(|_| ())
    };
    let validate = |ca_crls: &[&Vec<u8>]| validate_with(ca_crls, true);
    let complete = |listed: &[(u8, Time, Listed)]| {
        chain.ca.crl_numbered(1, None, (at(11, 40, 0), year(2036)), listed, None)
    };
    let current = || (at(11, 50, 0), year(2036));
    let stale = || (at(11, 50, 0), at(11, 59, 59));
    let delta = |dates: (Time, Time), listed: &[(u8, Time, Listed)], odd: Option<bool>| {
        chain.ca.crl_numbered(2, Some(1), dates, listed, odd)
    };
    let superseded = (CertPathReason::Revoked(CRLReason::Superseded), 0);
    let undetermined = (CertPathReason::UndeterminedRevocationStatus, 0);
    let clean = complete(&[]);
    let revocation = (3, at(11, 55, 0), Listed::For(CRLReason::Superseded));
    let other = |critical: bool| (9, at(11, 55, 0), Listed::Odd(critical));

    // The delta CRL revokes the certificate, with nothing odd or nothing critical.
    let revoking = [
        delta(current(), std::slice::from_ref(&revocation), None),
        delta(current(), std::slice::from_ref(&revocation), Some(false)),
        delta(current(), &[revocation.clone(), other(false)], None),
        delta(current(), &[other(false), revocation.clone()], None),
    ];
    for delta in &revoking {
        assert_eq!(refusal(validate(&[&clean, delta])), superseded);
        assert_eq!(refusal(validate(&[delta, &clean])), superseded);
    }
    // With a critical extension of the CRL's, or of an entry's, the certificate's or
    // another's and before the certificate's or after it, neither CRL is used.
    let unprocessed = [
        delta(current(), std::slice::from_ref(&revocation), Some(true)),
        delta(current(), &[], Some(true)),
        delta(current(), &[revocation.clone(), other(true)], None),
        delta(current(), &[other(true), revocation.clone()], None),
        delta(current(), &[(3, at(11, 55, 0), Listed::Odd(true))], None),
        delta(current(), &[other(true)], None),
    ];
    for (i, delta) in unprocessed.iter().enumerate() {
        assert_eq!(refusal(validate(&[&clean, delta])), undetermined, "{i}");
        assert_eq!(refusal(validate(&[delta, &clean])), undetermined, "{i}");
        // Not applied, it is not read; and a complete CRL it is not a delta CRL to, having
        // no number, answers alone.
        assert!(validate_with(&[&clean, delta], false).is_ok(), "{i}");
        let unnumbered = chain.ca.crl_from(at(11, 40, 0), None);
        assert!(validate(&[&clean, delta, &unnumbered]).is_ok(), "{i}");
    }
    // Out of date, a delta CRL is not applied, whatever it holds.
    let out_of_date = [
        delta(stale(), std::slice::from_ref(&revocation), Some(true)),
        delta(stale(), &[revocation, other(true)], None),
    ];
    for delta in &out_of_date {
        assert!(validate(&[&clean, delta]).is_ok());
    }
}

/// The delta CRL applied is the highest numbered that the complete CRL's key signed. One
/// in the issuer's name under another key is passed over, whatever it holds and whatever
/// its number; of two the issuer signed the later is the one read, so that it is the one
/// that must be processable.
#[test]
fn the_delta_crl_applied_is_the_latest_the_issuer_signed() {
    let chain = Chain::new();
    let root = Certificate::from_der(&chain.root_der).unwrap();
    let path = [
        Certificate::from_der(&chain.ee_der).unwrap(),
        Certificate::from_der(&chain.ca_der).unwrap(),
    ];
    let anchors = [TrustAnchor::from_certificate(&root)];
    let at = |hour, minute, second| Time::new(2027, 6, 15, hour, minute, second).unwrap();
    let root_crl = chain.root.crl_from(at(11, 40, 0), None);
    let validate = |ca_crls: &[&Vec<u8>]| {
        let mut crls = vec![CertificateList::from_der(&root_crl).unwrap()];
        crls.extend(ca_crls.iter().map(|der| CertificateList::from_der(der).unwrap()));
        let params = PKIXParameters::new(&anchors, at(12, 0, 0)).with_crls(&crls);
        CertPathValidator::new().validate(&CertPath::new(&path), &params).map(|_| ())
    };
    let either_order =
        |a: &Vec<u8>, b: &Vec<u8>, c: &Vec<u8>| [validate(&[a, b, c]), validate(&[a, c, b])];
    let complete = |listed: &[(u8, Time, Listed)]| {
        chain.ca.crl_numbered(1, None, (at(11, 40, 0), year(2036)), listed, None)
    };
    let delta_of = |issuer: &Entity, number, listed: &[(u8, Time, Listed)], odd| {
        issuer.crl_numbered(number, Some(1), (at(11, 50, 0), year(2036)), listed, odd)
    };
    let delta =
        |number, listed: &[(u8, Time, Listed)], odd| delta_of(&chain.ca, number, listed, odd);
    let on_hold = (CertPathReason::Revoked(CRLReason::CertificateHold), 0);
    let superseded = (CertPathReason::Revoked(CRLReason::Superseded), 0);
    let undetermined = (CertPathReason::UndeterminedRevocationStatus, 0);
    let clean = complete(&[]);
    let holding = complete(&[(3, at(10, 0, 0), Listed::For(CRLReason::CertificateHold))]);
    let revocation = [(3, at(11, 55, 0), Listed::For(CRLReason::Superseded))];
    let removal = [(3, at(11, 55, 0), Listed::For(CRLReason::RemoveFromCRL))];

    // Another key's delta CRL in the CA's name does not make the pair unusable, revoke,
    // lift a hold, or displace the CA's own by a higher number.
    let other = Entity::new(chain.ca.name);
    assert!(validate(&[&clean, &delta_of(&other, 2, &[], Some(true))]).is_ok());
    assert!(validate(&[&clean, &delta_of(&other, 2, &revocation, None)]).is_ok());
    assert_eq!(refusal(validate(&[&holding, &delta_of(&other, 2, &removal, None)])), on_hold);
    assert!(validate(&[&holding, &delta(2, &removal, None)]).is_ok());
    let revoking = delta(2, &revocation, None);
    for forged in [delta_of(&other, 3, &[], None), delta_of(&other, 3, &[], Some(true))] {
        for validated in either_order(&clean, &revoking, &forged) {
            assert_eq!(refusal(validated), superseded);
        }
    }

    // Of the CA's own, the later: unprocessable, neither CRL is used, and the earlier is
    // not read in its place; processable, an unprocessable earlier one does not matter.
    for validated in either_order(&clean, &revoking, &delta(3, &[], Some(true))) {
        assert_eq!(refusal(validated), undetermined);
    }
    let unprocessed = delta(2, &[], Some(true));
    for validated in either_order(&clean, &unprocessed, &delta(3, &revocation, None)) {
        assert_eq!(refusal(validated), superseded);
    }
    for validated in either_order(&clean, &unprocessed, &delta(3, &[], None)) {
        assert!(validated.is_ok());
    }
}

/// The greatest CRL age holds for the path of a CRL's signer too: a CRL of the CA's signed
/// by a key that another CA certifies under the CA's name, whose own CRL is from 2025.
#[test]
fn a_crl_signers_path_is_held_to_the_greatest_crl_age() {
    let (root, x, ee) = (Entity::new("Root"), Entity::new("X"), Entity::new("EE"));
    let (ca_entity, signer) = (Entity::new("CA"), Entity::new("CA"));
    let root_der = root.issue(&root, 1, ca);
    let root_cert = Certificate::from_der(&root_der).unwrap();
    let ders = [ca_entity.issue(&ee, 3, none), root.issue(&ca_entity, 2, ca)];
    let path = ders.each_ref().map(|der| Certificate::from_der(der).unwrap());
    let pool_ders = [x.issue(&signer, 5, ca), root.issue(&x, 4, ca)];
    let pool = pool_ders.each_ref().map(|der| Certificate::from_der(der).unwrap());
    let crl_ders = [root.crl(&[]), signer.crl(&[]), x.crl_dated(&[], 2025, Some(2036), 2025)];
    let crls = crl_ders.each_ref().map(|der| CertificateList::from_der(der).unwrap());
    let anchors = [TrustAnchor::from_certificate(&root_cert)];
    let validate = |max_crl_age| {
        let params = PKIXParameters::new(&anchors, year(2027))
            .with_certificates(&pool)
            .with_crls(&crls)
            .with_max_crl_age(max_crl_age);
        CertPathValidator::new().validate(&CertPath::new(&path), &params).map(|_| ())
    };
    assert!(validate(None).is_ok());
    let year_long = Duration::from_secs(365 * 24 * 60 * 60);
    let undetermined = (CertPathReason::UndeterminedRevocationStatus, 0);
    assert_eq!(refusal(validate(Some(year_long))), undetermined);
    assert!(validate(Some(2 * year_long)).is_ok());
}

/// A CA rolls its key over with a self-issued certificate, and revokes that certificate.
/// A CRL signed with the revoked certificate's key does not clear it.
#[test]
fn a_certificate_does_not_sign_the_crl_that_clears_it() {
    let (root, ee) = (Entity::new("Root"), Entity::new("EE"));
    let (old, new) = (Entity::new("CA"), Entity::new("CA"));
    let root_der = root.issue(&root, 1, ca);
    let ders = [new.issue(&ee, 4, none), old.issue(&new, 3, ca), root.issue(&old, 2, ca)];
    let root_cert = Certificate::from_der(&root_der).unwrap();
    let path = ders.each_ref().map(|der| Certificate::from_der(der).unwrap());
    let anchors = [TrustAnchor::from_certificate(&root_cert)];
    let root_crl = root.crl(&[]);
    let validate = |ca_crls: &[&Vec<u8>]| {
        let mut crls = vec![CertificateList::from_der(&root_crl).unwrap()];
        crls.extend(ca_crls.iter().map(|der| CertificateList::from_der(der).unwrap()));
        let params = PKIXParameters::new(&anchors, year(2027)).with_crls(&crls);
        let cert_path = CertPath::new(&path);
        CertPathValidator::new().validate(&cert_path, &params).map(|_| ())
    };
    let (legitimate, forged) = (old.crl(&[3]), new.crl(&[]));
    let revoked = (CertPathReason::Revoked(CRLReason::Unspecified), 1);
    assert_eq!(refusal(validate(&[&forged, &legitimate])), revoked);
    assert_eq!(refusal(validate(&[&legitimate, &forged])), revoked);
    assert_eq!(refusal(validate(&[&forged])), (CertPathReason::UndeterminedRevocationStatus, 1));
    // Not revoked, the old key's CRL serves the new certificate and the new key's the
    // end entity's: a key above a certificate in its path signs for it.
    assert!(validate(&[&old.crl(&[])]).is_ok());
    assert!(validate(&[&new.crl(&[]), &old.crl(&[9])]).is_ok());
}

/// Certificates that lead nowhere do not keep the builder: twelve self-issued certificates
/// of the target's issuer, which make more paths than can be walked, and no trust anchor
/// of that name.
#[test]
fn the_search_is_bounded() {
    let (root, x, ee) = (Entity::new("Root"), Entity::new("X"), Entity::new("EE"));
    let root_der = root.issue(&root, 1, ca);
    let root_cert = Certificate::from_der(&root_der).unwrap();
    let ee_der = x.issue(&ee, 100, none);
    let ders: Vec<_> = (1..=12).map(|serial| x.issue(&x, serial, ca)).collect();
    let mut pool: Vec<_> = ders.iter().map(|der| Certificate::from_der(der).unwrap()).collect();
    pool.push(Certificate::from_der(&ee_der).unwrap());
    let anchors = [TrustAnchor::from_certificate(&root_cert)];
    let params = PKIXParameters::new(&anchors, year(2027))
        .with_certificates(&pool)
        .with_revocation_enabled(false);
    let selector = X509CertSelector::new().with_certificate(&pool[12]);
    let params = PKIXBuilderParameters::new(params, selector).with_max_path_length(None);
    let mut storage = [const { None }; 16];
    let built = CertPathBuilder::new().build(&params, &mut storage).map(|_| ());
    assert_eq!(refusal(built), (CertPathReason::NoPath, usize::MAX));
    let built = CertPathBuilder::new().build_vec_backed(&params).map(|_| ());
    assert_eq!(refusal(built), (CertPathReason::NoPath, usize::MAX));
}

/// Names that a comparison of their text would pass wrongly: other spellings of a host,
/// the wildcard label, and a mail address in the subject beside other alternative names.
#[test]
fn name_constraints_are_not_stepped_around() {
    let (root, ee) = (Entity::new("Root"), Entity::new("EE"));
    let root_der = root.issue(&root, 1, ca);
    let root_cert = Certificate::from_der(&root_der).unwrap();
    let dns = |s: &'static str| GeneralName::DNSName(IA5String::new(s).unwrap());
    let mail = |s: &'static str| GeneralName::RFC822Name(IA5String::new(s).unwrap());
    let uri = |s: &'static str| GeneralName::UniformResourceIdentifier(IA5String::new(s).unwrap());
    let validate = |subject: &Entity, name: GeneralName<'_>, base: GeneralName<'_>, excluded| {
        let names = [name];
        let alt =
            extend(move |e| e.with_subject_alt_name(false, &GeneralNames::from_slice(&names)));
        let der = root.issue(subject, 2, alt);
        let path = [Certificate::from_der(&der).unwrap()];
        let subtrees = [GeneralSubtree::new(base)];
        let subtrees = Some(GeneralSubtrees::from_slice(&subtrees));
        let constraints = if excluded {
            NameConstraints { permitted_subtrees: None, excluded_subtrees: subtrees }
        } else {
            NameConstraints { permitted_subtrees: subtrees, excluded_subtrees: None }
        };
        let anchors =
            [TrustAnchor::from_certificate(&root_cert).with_name_constraints(constraints)];
        let params = PKIXParameters::new(&anchors, year(2027)).with_revocation_enabled(false);
        let cert_path = CertPath::new(&path);
        CertPathValidator::new().validate(&cert_path, &params).is_ok()
    };

    // (the name, the subtree's base, accepted with it excluded, accepted with it permitted)
    let cases = [
        // A trailing period, an empty label and a character no host has: refused.
        (dns("www.example.com."), dns("example.com"), false, false),
        (dns("example.com."), dns("example.com"), false, false),
        (dns("www..example.com"), dns("example.com"), false, false),
        (dns("www.example.com"), dns("example.com."), false, false),
        (mail("a@example.com."), mail("example.com"), false, false),
        (uri("https://www.example.com./"), uri(".example.com"), false, false),
        (uri("https://www.example.com\\@other.test/"), uri("www.example.com"), false, false),
        (uri("https://www.exa mple.com/"), uri("www.example.com"), false, false),
        // No authority (RFC 3986 Section 3: it follows the scheme's colon as "//"), whatever
        // comes later in the path or the query: refused.
        (uri("https:/evil.test/path://www.example.com/"), uri(".example.com"), false, false),
        (uri("urn:evil://www.example.com"), uri(".example.com"), false, false),
        (uri("mailto:a@evil.test?x=://www.example.com/"), uri(".example.com"), false, false),
        (uri("://www.example.com/"), uri(".example.com"), false, false),
        (uri("1https://www.example.com/"), uri(".example.com"), false, false),
        (uri("ht tps://www.example.com/"), uri(".example.com"), false, false),
        (uri("//www.example.com/"), uri(".example.com"), false, false),
        // The host is the authority's, not one named after it.
        (uri("https://evil.test/?u=://www.example.com/"), uri(".example.com"), true, false),
        (uri("a+b-c.1://www.example.com//x://evil.test/"), uri(".example.com"), false, true),
        // The wildcard: every name it stands for is in the subtree, some are, none is.
        (dns("*.example.com"), dns("example.com"), false, true),
        (dns("*.example.com"), dns("www.example.com"), false, false),
        (dns("*.example.com"), dns("a.www.example.com"), false, false),
        (dns("*.example.com"), dns("example.org"), true, false),
        (dns("*.example.com"), dns("ample.com"), true, false),
        (dns("*.www.example.com"), dns(".example.com"), false, true),
        (dns("*"), dns("example.com"), false, false),
        (dns("w*.example.com"), dns("example.com"), false, false),
    ];
    for (i, (name, base, with_excluded, with_permitted)) in cases.into_iter().enumerate() {
        assert_eq!(validate(&ee, name.clone(), base.clone(), true), with_excluded, "{i} excluded");
        assert_eq!(validate(&ee, name, base, false), with_permitted, "{i} permitted");
    }

    // An address in the subject is held to a mail constraint when the alternative names
    // have no address, and not when they have one.
    let with_address = Entity { email: Some("a@evil.test"), ..Entity::new("EE") };
    assert!(!validate(&with_address, dns("host.test"), mail("evil.test"), true));
    assert!(validate(&with_address, dns("host.test"), mail("other.test"), true));
    assert!(!validate(&with_address, dns("host.test"), mail("other.test"), false));
    assert!(validate(&with_address, mail("b@good.test"), mail("evil.test"), true));
    assert!(validate(&with_address, dns("host.test"), dns("evil.test"), true));
}

/// A certificate that is not DER is validated over its DER form, and one whose issuer
/// signed the encoding it wrote only under a policy that accepts that.
#[test]
fn a_certificate_that_is_not_der() {
    let chain = Chain::new();
    let root = Certificate::from_der(&chain.root_der).unwrap();
    let intermediate = Certificate::from_der(&chain.ca_der).unwrap();
    let anchors = [TrustAnchor::from_certificate(&root)];
    let crls: Vec<_> =
        chain.crl_ders.iter().map(|der| CertificateList::from_der(der).unwrap()).collect();
    let params = PKIXParameters::new(&anchors, year(2027)).with_crls(&crls);
    let validator = CertPathValidator::new();

    // The end entity's TBSCertificate under an indefinite length, in a certificate under
    // one: the DER has both lengths in four octets.
    let der = &chain.ee_der;
    assert_eq!((der[1], der[5]), (0x82, 0x82));
    let tbs_len = 4 + (usize::from(der[6]) << 8 | usize::from(der[7]));
    let (tbs, rest) = der[4..].split_at(tbs_len);
    let tbs = [&[0x30, 0x80][..], &tbs[4..], &[0, 0]].concat();
    let over_der = [&[0x30, 0x80][..], &tbs, rest, &[0, 0]].concat();
    assert!(Certificate::from_der(&over_der).is_err());
    let path = [Certificate::from_ber(&over_der, &mut []).unwrap(), intermediate.clone()];
    validator.validate(&CertPath::new(&path), &params).unwrap();

    // The same signed as it is encoded: the algorithm identifier is 13 octets.
    let (algorithm, _) = rest.split_at(13);
    let mut signer = KeySigner::new(&chain.ca.sk, &mut DefaultRNG::default()).unwrap();
    signer.do_update(&tbs);
    let mut value = vec![0u8; signer.max_signature_value_len()];
    let len = signer.do_final_out(&mut value).unwrap();
    let bits = u16::try_from(len + 1).unwrap().to_be_bytes();
    let value = [&[0x03, 0x82, bits[0], bits[1], 0x00][..], &value[..len]].concat();
    let as_encoded = [&[0x30, 0x80][..], &tbs, algorithm, &value, &[0, 0]].concat();
    let path = [Certificate::from_ber(&as_encoded, &mut []).unwrap(), intermediate];
    let (_, index) = refusal(validator.validate(&CertPath::new(&path), &params));
    assert_eq!(index, 0);
    let accepting =
        params.clone().with_verifier_policy(VerifierPolicy::new().accept_signed_as_read());
    validator.validate(&CertPath::new(&path), &accepting).unwrap();
}

/// A critical certificatePolicies is one whose qualifiers are read as well (RFC 5280
/// Section 4.2.1.4): a qualifier that is neither a CPS pointer nor a user notice refuses
/// the certificate, as an unrecognized critical extension does, and one that is not
/// critical does not.
#[test]
fn a_critical_policies_extension_has_qualifiers_that_are_read() {
    let (root, ee) = (Entity::new("Root"), Entity::new("EE"));
    let root_der = root.issue(&root, 1, ca);
    let root_cert = Certificate::from_der(&root_der).unwrap();
    let validate = |critical: bool, qualifier: PolicyQualifierInfo<'_>| {
        let qualifiers = [qualifier];
        let held = [PolicyInformation::new(oid::ANY_POLICY).with_qualifiers(&qualifiers)];
        let policies = CertificatePolicies::from_slice(&held);
        let der = root.issue(&ee, 2, extend(|e| e.with_certificate_policies(critical, &policies)));
        let path = [Certificate::from_der(&der).unwrap()];
        let anchors = [TrustAnchor::from_certificate(&root_cert)];
        let params = PKIXParameters::new(&anchors, year(2027)).with_revocation_enabled(false);
        CertPathValidator::new().validate(&CertPath::new(&path), &params).map(|_| ())
    };
    let other = |id: OID<'static>, octets: &'static [u8]| PolicyQualifierInfo {
        policy_qualifier_id: id,
        qualifier: Any::from_der(octets).unwrap(),
    };
    let cps = || other(oid::ID_QT_CPS, b"\x16\x17https://example.com/cps");
    let unknown = || other(oid::ID_AT_COMMON_NAME, &[0x05, 0x00]);
    // A CPS pointer that is no IA5String.
    let malformed = || other(oid::ID_QT_CPS, &[0x05, 0x00]);

    for critical in [true, false] {
        assert_eq!(validate(critical, cps()), Ok(()));
    }
    assert_eq!(validate(false, unknown()), Ok(()));
    let refused = validate(true, unknown()).unwrap_err();
    assert_eq!(refused.reason(), &CertPathReason::UnrecognizedCriticalExtension);
    assert_eq!(refused.index(), Some(0));
    assert_eq!(validate(false, malformed()), Ok(()));
    let refused = validate(true, malformed()).unwrap_err();
    assert!(matches!(refused.reason(), CertPathReason::Malformed(_)), "{refused}");
}

/// The names of a certificate are compared with the subtrees of every name constraints
/// extension above it, and its policies with the policy mappings of the certificate before
/// it, which two certificates can make the product of their lengths: a validation makes
/// `MAX_COMPARISONS` of them and then refuses the path.
#[test]
fn the_comparisons_of_a_validation_are_bounded() {
    assert_eq!(MAX_COMPARISONS, 1 << 18);
    let (root, mut ee) = (Entity::new("Root"), Entity::new("EE"));
    let root_der = root.issue(&root, 1, ca);
    let root_cert = Certificate::from_der(&root_der).unwrap();
    let validate = |der: &[u8], constraints: NameConstraints<'_>| {
        let path = [Certificate::from_der(der).unwrap()];
        let anchors =
            [TrustAnchor::from_certificate(&root_cert).with_name_constraints(constraints)];
        let params = PKIXParameters::new(&anchors, year(2027)).with_revocation_enabled(false);
        CertPathValidator::new().validate(&CertPath::new(&path), &params).map(|_| ())
    };

    // DNS names against excluded subtrees none of them is in, and against permitted
    // subtrees: 512 by 512 is the whole of the comparisons, and one name more is too many.
    for (count, excluded, expected) in [
        (512usize, true, None),
        (513, true, Some(CertPathReason::TooManyComparisons)),
        (512, false, None),
        (513, false, Some(CertPathReason::TooManyComparisons)),
    ] {
        let hosts: Vec<String> = (0..count).map(|i| format!("h{i}.example.com")).collect();
        // The last permitted subtree is the one the names are in.
        let mut bases: Vec<String> = (0..512).map(|i| format!("x{i}.example.org")).collect();
        if !excluded {
            bases[511] = "example.com".into();
        }
        // The subject is of another form than the subtrees, and so is one comparison for
        // each of them: the alternative names have the rest.
        let names: Vec<_> = hosts.iter().skip(1).map(|host| dns(host)).collect();
        let alt = extend(|e| e.with_subject_alt_name(false, &GeneralNames::from_slice(&names)));
        let der = root.issue(&ee, 2, alt);
        let subtrees: Vec<_> = bases.iter().map(|base| GeneralSubtree::new(dns(base))).collect();
        let subtrees = Some(GeneralSubtrees::from_slice(&subtrees));
        let constraints = if excluded {
            NameConstraints { permitted_subtrees: None, excluded_subtrees: subtrees }
        } else {
            NameConstraints { permitted_subtrees: subtrees, excluded_subtrees: None }
        };
        let result = validate(&der, constraints);
        match expected {
            None => assert_eq!(result, Ok(()), "{count}"),
            Some(reason) => assert_eq!(refusal(result), (reason, 0), "{count}, {excluded}"),
        }
    }

    // A long name counts for its length each time it is read: one of 6399 octets and a
    // subtree of 17 are 101 comparisons, and the subject is one more for each subtree.
    for (subtrees, expected) in
        [(2570usize, None), (2571, Some(CertPathReason::TooManyComparisons))]
    {
        let host = format!("{}example.com", "a.".repeat(3194));
        let bases: Vec<String> = (0..subtrees).map(|i| format!("x{i:04}.example.org")).collect();
        let names = [dns(&host)];
        let alt = extend(|e| e.with_subject_alt_name(false, &GeneralNames::from_slice(&names)));
        let der = root.issue(&ee, 2, alt);
        let subtrees: Vec<_> = bases.iter().map(|base| GeneralSubtree::new(dns(base))).collect();
        let constraints = NameConstraints {
            permitted_subtrees: None,
            excluded_subtrees: Some(GeneralSubtrees::from_slice(&subtrees)),
        };
        let result = validate(&der, constraints);
        match expected {
            None => assert_eq!(result, Ok(()), "{}", bases.len()),
            Some(reason) => assert_eq!(refusal(result), (reason, 0), "{}", bases.len()),
        }
    }

    // The subtrees of a certificate are read for each name under it, whatever their
    // form: one long subtree and many short names of another form.
    let constrained = Entity::new("CA");
    let texts: Vec<String> = (0..496).map(|i| format!("unit {i:04}")).collect();
    let mut scratch = Vec::new();
    let base = NameBuilder::new_vec_backed(&mut scratch).with_common_name("EE");
    let base = [GeneralSubtree::new(GeneralName::DirectoryName(
        with_units(base, &texts).finish().unwrap(),
    ))];
    let ca_der = root.issue(
        &constrained,
        2,
        extend(|e| {
            ca(e).with_name_constraints(&NameConstraints {
                permitted_subtrees: None,
                excluded_subtrees: Some(GeneralSubtrees::from_slice(&base)),
            })
        }),
    );
    for (count, expected) in [(1844usize, None), (1845, Some(CertPathReason::TooManyComparisons))] {
        let hosts: Vec<String> = (0..count).map(|i| format!("h{i}.example.com")).collect();
        let names: Vec<_> = hosts.iter().map(|host| dns(host)).collect();
        let alt = extend(|e| e.with_subject_alt_name(false, &GeneralNames::from_slice(&names)));
        let ee_der = constrained.issue(&ee, 3, alt);
        let path =
            [Certificate::from_der(&ee_der).unwrap(), Certificate::from_der(&ca_der).unwrap()];
        let anchors = [TrustAnchor::from_certificate(&root_cert)];
        let params = PKIXParameters::new(&anchors, year(2027)).with_revocation_enabled(false);
        let result = CertPathValidator::new().validate(&CertPath::new(&path), &params).map(|_| ());
        match expected {
            None => assert_eq!(result, Ok(()), "{count}"),
            Some(reason) => assert_eq!(refusal(result), (reason, 0), "{count}"),
        }
    }

    // A directory name is the comparisons of its attributes: the longest, of a common
    // name and 31 relative distinguished names of 16 attributes, against a subtree of the
    // same shape is 31 times 16 by 16, 283 for the octets sixteen times over and two more:
    // 12,466, so 21 such subtrees are within the bound and 22 are not.
    ee.units = 496;
    let der = root.issue(&ee, 2, none);
    ee.units = 0;
    let texts: Vec<String> = (0..496).map(|i| format!("unit {i:04}")).collect();
    for (count, expected) in [(21usize, None), (22, Some(CertPathReason::TooManyComparisons))] {
        let mut scratches: Vec<Vec<u8>> = (0..count).map(|_| Vec::new()).collect();
        let subtrees: Vec<_> = scratches
            .iter_mut()
            .map(|scratch| {
                let base = NameBuilder::new_vec_backed(scratch).with_common_name("XX");
                GeneralSubtree::new(GeneralName::DirectoryName(
                    with_units(base, &texts).finish().unwrap(),
                ))
            })
            .collect();
        let constraints = NameConstraints {
            permitted_subtrees: None,
            excluded_subtrees: Some(GeneralSubtrees::from_slice(&subtrees)),
        };
        let result = validate(&der, constraints);
        match expected {
            None => assert_eq!(result, Ok(()), "{count}"),
            Some(reason) => assert_eq!(refusal(result), (reason, 0), "{count}"),
        }
    }

    // A directory name counts for its octets too: one value of 16 KiB against a subtree
    // is 258 comparisons, so 1,016 subtrees are within the bound and 1,017 are not.
    let long: &'static str = Box::leak(format!("{}y", " ".repeat(1 << 14)).into_boxed_str());
    let der = root.issue(&Entity::new(long), 2, none);
    for (count, expected) in [(1016usize, None), (1017, Some(CertPathReason::TooManyComparisons))] {
        let mut scratches: Vec<Vec<u8>> = (0..count).map(|_| Vec::new()).collect();
        let subtrees: Vec<_> = scratches
            .iter_mut()
            .enumerate()
            .map(|(i, scratch)| {
                let name =
                    NameBuilder::new_vec_backed(scratch).with_common_name(&format!("x{i:05}"));
                GeneralSubtree::new(GeneralName::DirectoryName(name.finish().unwrap()))
            })
            .collect();
        let constraints = NameConstraints {
            permitted_subtrees: None,
            excluded_subtrees: Some(GeneralSubtrees::from_slice(&subtrees)),
        };
        let result = validate(&der, constraints);
        match expected {
            None => assert_eq!(result, Ok(()), "{count}"),
            Some(reason) => assert_eq!(refusal(result), (reason, 0), "{count}"),
        }
    }

    // Sixty policies of a CA, each mapped, among mappings of policies it does not have:
    // each policy of the certificate under it is looked for in all of the mappings, once
    // for each of the sixty.
    let ids: Vec<[u8; 4]> = (0..400usize)
        .map(|n| {
            [0x2A, 0x03, 0x80 | u8::try_from((n + 128) >> 7).unwrap(), ((n + 128) & 0x7F) as u8]
        })
        .collect();
    let id = |n: usize| OID::new(&ids[n]).unwrap();
    let intermediate = Entity::new("CA");
    for (mappings, expected) in [(72usize, None), (73, Some(CertPathReason::TooManyComparisons))] {
        let held: Vec<_> = (0..60).map(|n| PolicyInformation::new(id(n))).collect();
        let mapped: Vec<_> = (0..mappings)
            .map(|n| PolicyMapping {
                issuer_domain_policy: id(n),
                subject_domain_policy: id(200 + n),
            })
            .collect();
        let ca_der = root.issue(
            &intermediate,
            2,
            extend(|e| {
                ca(e)
                    .with_certificate_policies(false, &CertificatePolicies::from_slice(&held))
                    .with_policy_mappings(false, &PolicyMappings::from_slice(&mapped))
            }),
        );
        // Sixty policies the mappings do not lead to: 60 by 60 by the mappings.
        let asked: Vec<_> = (0..60).map(|n| PolicyInformation::new(id(300 + n))).collect();
        let ee_der = intermediate.issue(
            &ee,
            3,
            extend(|e| {
                e.with_certificate_policies(false, &CertificatePolicies::from_slice(&asked))
            }),
        );
        let path =
            [Certificate::from_der(&ee_der).unwrap(), Certificate::from_der(&ca_der).unwrap()];
        let anchors = [TrustAnchor::from_certificate(&root_cert)];
        let params = PKIXParameters::new(&anchors, year(2027)).with_revocation_enabled(false);
        let result = CertPathValidator::new().validate(&CertPath::new(&path), &params).map(|_| ());
        match expected {
            None => assert_eq!(result, Ok(()), "{mappings}"),
            Some(reason) => assert_eq!(refusal(result), (reason, 0), "{mappings}"),
        }
    }
}
