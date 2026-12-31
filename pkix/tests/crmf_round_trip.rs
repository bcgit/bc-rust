//! Certificate request messages made and read here: each form of the signature proof of
//! possession, the controls, and what is refused.
#![cfg(all(feature = "ecdsa", feature = "mac", feature = "alloc"))]

#[path = "ber_common/mod.rs"]
mod ber_common;
mod pbmac1_common;

use core::num::NonZeroU32;

use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::{ECDSAPrivateKey, ECDSAPublicKey};
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{BitString, Config, Int, Null, OctetString, SequenceOf, UTF8String};
use bouncycastle_pkix::crmf::{
    AuthInfo, CRMFError, CertId, CertReqMessages, CertReqMsg, CertReqMsgBuilder, CertRequest,
    CertTemplate, ControlsBuilder, OptionalValidity, PKIArchiveOptions, PKIPublicationInfo,
    PKMACValue, POPOPrivKey, ProofOfPossession, PublicationAction, PublicationMethod,
    RegInfoBuilder, SinglePubInfo, SubsequentMessage, oid,
};
use bouncycastle_pkix::operator::mac::{
    MACCalculator, PBMAC1Calculator, PasswordBasedMACCalculator, PasswordMACVerifierProvider,
};
use bouncycastle_pkix::operator::{
    ContentVerifier, ContentVerifierProvider, DeterministicKeySigner, KeyVerifierProvider, Password,
};
use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
use bouncycastle_pkix::x509::{AlgorithmIdentifier, GeneralName, Name, NameBuilder, Time};
use bouncycastle_rng::DefaultRNG;

type Sk = ECDSAPrivateKey<P256, SHA256>;
type Pk = ECDSAPublicKey<P256, SHA256>;

fn key_pair() -> (Pk, Sk) {
    Sk::generate(&mut DefaultRNG::default()).unwrap()
}

fn name<'s>(scratch: &'s mut [u8], common_name: &str) -> Name<'s> {
    NameBuilder::new(scratch).with_common_name(common_name).finish().unwrap()
}

fn secret(bytes: &[u8]) -> Password {
    Password::from_bytes(bytes).unwrap()
}

fn id(n: u8) -> Int<'static> {
    const IDS: [[u8; 1]; 3] = [[0], [1], [2]];
    Int::new(&IDS[usize::from(n)]).unwrap()
}

/// A request with the subject and the public key: the signature is over `certReq`.
#[test]
fn a_full_template_is_signed_over_cert_req() {
    let (pk, sk) = key_pair();
    let (mut spki, mut subject) = ([0u8; 128], [0u8; 64]);
    let template = CertTemplate::new()
        .with_subject(name(&mut subject, "example.org"))
        .with_public_key(pk.to_spki(&mut spki).unwrap());
    let builder = CertReqMsgBuilder::new(id(1), template);
    let der = builder.sign(DeterministicKeySigner::new(&sk).unwrap()).unwrap();

    let request = CertReqMsg::from_der(&der).unwrap();
    assert_eq!(request.cert_request().cert_req_id, id(1));
    assert!(request.cert_request().controls.is_none());
    assert!(request.reg_info.is_none());
    let pop = request.pop_signature().unwrap();
    assert!(pop.poposk_input.is_none());
    request.verify_pop_signature(&KeyVerifierProvider::new(&pk)).unwrap();
    // The form that checks a MAC refuses a request without one: nothing shows that the
    // requester held the secret.
    let unused = secret(b"unused");
    assert_eq!(
        request.verify_pop_signature_with_mac(
            &KeyVerifierProvider::new(&pk),
            &PasswordMACVerifierProvider::new(&unused),
        ),
        Err(CRMFError::NoPublicKeyMAC)
    );

    // Another key's verifier, and a request changed after signing.
    let (other, _) = key_pair();
    assert_eq!(
        request.verify_pop_signature(&KeyVerifierProvider::new(&other)),
        Err(CRMFError::Signature(SignatureError::SignatureVerificationFailed))
    );
    let mut changed = der.clone();
    let at = changed.windows(11).position(|w| w == b"example.org").unwrap();
    changed[at] = b'E';
    let request = CertReqMsg::from_der(&changed).unwrap();
    assert_eq!(
        request.verify_pop_signature(&KeyVerifierProvider::new(&pk)),
        Err(CRMFError::Signature(SignatureError::SignatureVerificationFailed))
    );

    // `sign_out` writes the same message, and reports a buffer that is too small zeroized.
    let mut out = [0xFFu8; 512];
    let len = builder.sign_out(DeterministicKeySigner::new(&sk).unwrap(), &mut out).unwrap();
    assert_eq!(&out[..len], &der[..]);
    let mut small = [0xFFu8; 100];
    let refused = builder.sign_out(DeterministicKeySigner::new(&sk).unwrap(), &mut small);
    assert!(matches!(refused, Err(CRMFError::ASN1(_))));
    assert_eq!(small, [0u8; 100]);
}

/// Without a subject the signature is over a `poposkInput` naming the sender.
#[test]
fn a_template_without_a_subject_is_signed_as_a_sender() {
    let (pk, sk) = key_pair();
    let (mut spki, mut sender) = ([0u8; 128], [0u8; 64]);
    let template = CertTemplate::new().with_public_key(pk.to_spki(&mut spki).unwrap());
    let sender = GeneralName::DirectoryName(name(&mut sender, "known requester"));
    let builder = CertReqMsgBuilder::new(id(0), template);
    let mut der = [0u8; 512];
    let signer = DeterministicKeySigner::new(&sk).unwrap();
    let len = builder.sign_as_sender_out(sender.clone(), signer, &mut der).unwrap();
    let signer = DeterministicKeySigner::new(&sk).unwrap();
    assert_eq!(builder.sign_as_sender(sender.clone(), signer).unwrap(), der[..len]);

    let request = CertReqMsg::from_der(&der[..len]).unwrap();
    let input = request.pop_signature().unwrap().poposk_input.as_ref().unwrap();
    assert!(matches!(&input.value.0.auth_info, AuthInfo::Sender(s) if *s == sender));
    assert_eq!(Some(&input.value.0.public_key), request.cert_template().public_key.as_ref());
    // The bytes signed are the input's with the SEQUENCE tag, and the message has `[0]`.
    assert_eq!(input.raw[0], 0xA0);
    request.verify_pop_signature(&KeyVerifierProvider::new(&pk)).unwrap();
    // That is the whole encoding, as bc-java signs it, and not its contents alone.
    let pop = request.pop_signature().unwrap();
    let verify = |signed: &[u8]| {
        let provider = KeyVerifierProvider::new(&pk);
        let mut verifier =
            provider.verifier(&pop.algorithm_identifier, pop.signature.data()).unwrap();
        verifier.do_update(signed);
        verifier.do_verify_final()
    };
    assert!(input.raw[1] < 0x80);
    verify(&[&[0x30][..], &input.raw[1..]].concat()).unwrap();
    assert!(verify(&input.raw[2..]).is_err());
    assert!(verify(input.raw).is_err());

    // The signature is not one over certReq: with the input taken out it does not verify,
    // and the rule about the input refuses it first.
    let mut stripped = request.clone();
    let Some(ProofOfPossession::Signature(pop)) = &mut stripped.popo else { unreachable!() };
    pop.poposk_input = None;
    assert_eq!(
        stripped.verify_pop_signature(&KeyVerifierProvider::new(&pk)),
        Err(CRMFError::PoposkInput)
    );
}

/// Without a subject, and with a shared secret, the input carries a MAC over the public key.
#[test]
fn a_template_without_a_subject_is_signed_with_a_public_key_mac() {
    let (pk, sk) = key_pair();
    let password = secret(b"shared out of band");
    let mut spki = [0u8; 128];
    let template = CertTemplate::new().with_public_key(pk.to_spki(&mut spki).unwrap());
    let builder = CertReqMsgBuilder::new(id(2), template);
    let provider = KeyVerifierProvider::new(&pk);

    let mut scratch = [0u8; 128];
    let pbm =
        PasswordBasedMACCalculator::<SHA256>::new(&password, &[7; 16], 1000, &mut scratch).unwrap();
    let mut der = [0u8; 1024];
    let signer = DeterministicKeySigner::new(&sk).unwrap();
    let len = builder.sign_with_public_key_mac_out(pbm, signer, &mut der).unwrap();
    let with_pbm = der[..len].to_vec();
    let mut grown = Vec::new();
    let pbm =
        PasswordBasedMACCalculator::<SHA256>::new_vec_backed(&password, &[7; 16], 1000, &mut grown)
            .unwrap();
    let signer = DeterministicKeySigner::new(&sk).unwrap();
    assert_eq!(builder.sign_with_public_key_mac(pbm, signer).unwrap(), with_pbm);

    let mut scratch = [0u8; 128];
    let iterations = 1000;
    let pbmac1 =
        PBMAC1Calculator::<SHA256>::new(&password, &[7; 16], iterations, &mut scratch).unwrap();
    let signer = DeterministicKeySigner::new(&sk).unwrap();
    let len = builder.sign_with_public_key_mac_out(pbmac1, signer, &mut der).unwrap();
    let with_pbmac1 = der[..len].to_vec();

    for der in [&with_pbm, &with_pbmac1] {
        let request = CertReqMsg::from_der(der).unwrap();
        let input = request.pop_signature().unwrap().poposk_input.as_ref().unwrap();
        assert!(matches!(input.value.0.auth_info, AuthInfo::PublicKeyMAC(_)));
        // The signature alone is not enough for this form.
        assert_eq!(request.verify_pop_signature(&provider), Err(CRMFError::PublicKeyMAC));
        request
            .verify_pop_signature_with_mac(&provider, &PasswordMACVerifierProvider::new(&password))
            .unwrap();
        let other = secret(b"another secret");
        assert_eq!(
            request.verify_pop_signature_with_mac(
                &provider,
                &PasswordMACVerifierProvider::new(&other)
            ),
            Err(CRMFError::MAC(bouncycastle_core::errors::MACError::VerificationFailed))
        );
        // A good MAC does not stand in for the signature.
        let (other_pk, _) = key_pair();
        assert_eq!(
            request.verify_pop_signature_with_mac(
                &KeyVerifierProvider::new(&other_pk),
                &PasswordMACVerifierProvider::new(&password)
            ),
            Err(CRMFError::Signature(SignatureError::SignatureVerificationFailed))
        );
    }
}

/// PBMAC1's key is of the length the sender chose, from 20 to 64 octets, and the
/// parameters that name it are in the input the proof of possession signs (RFC 4211 Section
/// 4.1): a changed `keyLength` is a signature that does not verify, also where the key of
/// the changed length is the same HMAC key.
#[test]
fn a_public_key_mac_under_a_pbmac1_key_of_the_length_the_sender_chose_verifies() {
    use pbmac1_common::{ChosenKeyLength, pbkdf2, salt_with_a_zero_33rd_octet, with_key_length};

    const SECRET: &[u8] = b"shared out of band";
    let (pk, sk) = key_pair();
    let password = secret(SECRET);
    let mut spki = [0u8; 128];
    let template = CertTemplate::new().with_public_key(pk.to_spki(&mut spki).unwrap());
    let builder = CertReqMsgBuilder::new(id(2), template);
    let provider = KeyVerifierProvider::new(&pk);
    let verify = |der: &[u8], password: &Password| {
        let request = CertReqMsg::from_der(der).unwrap();
        request
            .verify_pop_signature_with_mac(&provider, &PasswordMACVerifierProvider::new(password))
    };
    let request = |salt: &[u8], key_len| {
        let mut parameters = Vec::new();
        let mac = ChosenKeyLength::new(SECRET, salt, key_len, &mut parameters);
        let signer = DeterministicKeySigner::new(&sk).unwrap();
        builder.sign_with_public_key_mac(mac, signer).unwrap()
    };

    // 32 is the output length of HMAC with SHA-256.
    for key_len in [20, 32, 48, 64] {
        let der = request(&[7; 16], key_len);
        assert_eq!(verify(&der, &password), Ok(()), "{key_len}");
        assert_eq!(
            verify(&der, &secret(b"another secret")),
            Err(CRMFError::MAC(bouncycastle_core::errors::MACError::VerificationFailed)),
            "{key_len}"
        );
    }
    for key_len in [19, 65] {
        let der = request(&[7; 16], key_len);
        let refused = Err(CRMFError::PKIX(PKIXError::NotAcceptedByPolicy));
        assert_eq!(verify(&der, &password), refused, "{key_len}");
    }

    // 32 made 33 under a salt whose 33rd octet is zero: the MAC is the same, and the
    // signature is over the parameters.
    let salt = salt_with_a_zero_33rd_octet(SECRET);
    let (longer, key) = (pbkdf2(SECRET, &salt, 33), pbkdf2(SECRET, &salt, 32));
    assert_eq!((&longer[..32], longer[32]), (&key[..], 0));
    let der = request(&salt, 32);
    assert_eq!(verify(&der, &password), Ok(()));
    assert_eq!(
        verify(&with_key_length(&der, 32, 33), &password),
        Err(CRMFError::Signature(SignatureError::SignatureVerificationFailed))
    );
}

/// The MAC is over the DER of the public key, and nothing else (RFC 4211 Section 4.1).
#[test]
fn the_public_key_mac_is_over_the_public_key() {
    let (pk, sk) = key_pair();
    let password = secret(b"shared out of band");
    let mut spki = [0u8; 128];
    let public_key = pk.to_spki(&mut spki).unwrap();
    let template = CertTemplate::new().with_public_key(public_key.clone());
    let mut scratch = [0u8; 128];
    let calculator =
        PasswordBasedMACCalculator::<SHA256>::new(&password, &[7; 16], 1000, &mut scratch).unwrap();
    let mut der = [0u8; 1024];
    let signer = DeterministicKeySigner::new(&sk).unwrap();
    let len = CertReqMsgBuilder::new(id(0), template)
        .sign_with_public_key_mac_out(calculator, signer, &mut der)
        .unwrap();
    let request = CertReqMsg::from_der(&der[..len]).unwrap();
    let input = request.pop_signature().unwrap().poposk_input.as_ref().unwrap();
    let AuthInfo::PublicKeyMAC(PKMACValue { value, .. }) = &input.value.0.auth_info else {
        unreachable!()
    };

    let mut scratch = [0u8; 128];
    let mut again =
        PasswordBasedMACCalculator::<SHA256>::new(&password, &[7; 16], 1000, &mut scratch).unwrap();
    let mut encoded = [0u8; 128];
    again.do_update(bouncycastle_pkix::asn1::encode_to_slice(&public_key, &mut encoded).unwrap());
    let mut mac = [0u8; 32];
    again.do_final_out(&mut mac).unwrap();
    assert_eq!(value.data(), mac);
}

#[test]
fn what_the_template_lacks_decides_the_form() {
    let (pk, sk) = key_pair();
    let (mut spki, mut subject, mut sender) = ([0u8; 128], [0u8; 64], [0u8; 64]);
    let public_key = pk.to_spki(&mut spki).unwrap();
    let subject = name(&mut subject, "example.org");
    let sender = GeneralName::DirectoryName(name(&mut sender, "known requester"));
    let signer = || DeterministicKeySigner::new(&sk).unwrap();
    let mut out = [0xFFu8; 512];
    let refused = |r: Result<usize, CRMFError>| matches!(r, Err(CRMFError::InvalidForCreation(_)));
    let zeroized = |out: &mut [u8; 512]| core::mem::replace(out, [0xFF; 512]) == [0u8; 512];

    // No public key: nothing to prove possession of.
    let no_key = CertReqMsgBuilder::new(id(0), CertTemplate::new().with_subject(subject.clone()));
    assert!(refused(no_key.sign_out(signer(), &mut out)));
    assert!(zeroized(&mut out));
    assert!(refused(no_key.sign_as_sender_out(sender.clone(), signer(), &mut out)));
    assert!(zeroized(&mut out));
    // No subject: the signature over certReq is not allowed.
    let no_subject =
        CertReqMsgBuilder::new(id(0), CertTemplate::new().with_public_key(public_key.clone()));
    assert!(refused(no_subject.sign_out(signer(), &mut out)));
    assert!(zeroized(&mut out));
    // Both: poposkInput "MUST be omitted".
    let full = CertReqMsgBuilder::new(
        id(0),
        CertTemplate::new().with_subject(subject).with_public_key(public_key),
    );
    assert!(refused(full.sign_as_sender_out(sender, signer(), &mut out)));
    assert!(zeroized(&mut out));
    let password = secret(b"a shared secret");
    let mut scratch = [0u8; 128];
    let mac =
        PasswordBasedMACCalculator::<SHA256>::new(&password, &[7; 16], 1000, &mut scratch).unwrap();
    assert!(refused(full.sign_with_public_key_mac_out(mac, signer(), &mut out)));
    assert!(zeroized(&mut out));
}

/// A decoded request whose input does not fit its template is refused before any signature
/// is checked.
#[test]
fn an_input_that_does_not_fit_the_template_is_refused() {
    let (pk, sk) = key_pair();
    let (other_pk, _) = key_pair();
    let (mut spki, mut other_spki, mut sender) = ([0u8; 128], [0u8; 128], [0u8; 64]);
    let template = CertTemplate::new().with_public_key(pk.to_spki(&mut spki).unwrap());
    let sender = GeneralName::DirectoryName(name(&mut sender, "known requester"));
    let mut der = [0u8; 512];
    let signer = DeterministicKeySigner::new(&sk).unwrap();
    let len = CertReqMsgBuilder::new(id(0), template)
        .sign_as_sender_out(sender, signer, &mut der)
        .unwrap();
    let request = CertReqMsg::from_der(&der[..len]).unwrap();
    let provider = KeyVerifierProvider::new(&pk);

    // The template's key is another.
    let mut other = request.clone();
    other.cert_req.value.cert_template.public_key =
        Some(other_pk.to_spki(&mut other_spki).unwrap());
    assert_eq!(other.verify_pop_signature(&provider), Err(CRMFError::PublicKeyMismatch));
    // The template gains a subject, so the input should not be there.
    let mut subject = [0u8; 64];
    let mut full = request.clone();
    full.cert_req.value.cert_template.subject = Some(name(&mut subject, "example.org"));
    assert_eq!(full.verify_pop_signature(&provider), Err(CRMFError::PoposkInput));

    // No proof, and a proof of another kind.
    let mut none = request.clone();
    none.popo = None;
    assert_eq!(none.verify_pop_signature(&provider), Err(CRMFError::NoProofOfPossession));
    let mut ra = request.clone();
    ra.popo = Some(ProofOfPossession::RAVerified(Null));
    assert_eq!(ra.verify_pop_signature(&provider), Err(CRMFError::ProofOfPossessionKind));

    // A signature with unused bits.
    let mut odd = request.clone();
    let Some(ProofOfPossession::Signature(pop)) = &mut odd.popo else { unreachable!() };
    let bytes = pop.signature.data().to_vec();
    pop.signature = BitString::new(1, &bytes[..bytes.len() - 1]).unwrap_or(pop.signature.clone());
    let mut padded = bytes.clone();
    *padded.last_mut().unwrap() &= 0xFE;
    pop.signature = BitString::new(1, &padded).unwrap();
    assert_eq!(
        odd.verify_pop_signature(&provider),
        Err(CRMFError::PKIX(PKIXError::UnusedBitsInSignature))
    );

    // A request built and not decoded has no signed bytes to verify over.
    let mut built = request.clone();
    let Some(ProofOfPossession::Signature(pop)) = &mut built.popo else { unreachable!() };
    pop.poposk_input.as_mut().unwrap().raw = &[];
    assert_eq!(
        built.verify_pop_signature(&provider),
        Err(CRMFError::PKIX(PKIXError::NoSignedBytes))
    );
}

#[test]
fn the_other_proofs_are_carried() {
    let (pk, _) = key_pair();
    let mut spki = [0u8; 128];
    let template = CertTemplate::new().with_public_key(pk.to_spki(&mut spki).unwrap());
    let builder = CertReqMsgBuilder::new(id(0), template);
    let mut der = [0u8; 512];

    let len = builder.ra_verified_out(&mut der).unwrap();
    assert_eq!(builder.ra_verified().unwrap(), der[..len]);
    let request = CertReqMsg::from_der(&der[..len]).unwrap();
    assert!(matches!(request.popo, Some(ProofOfPossession::RAVerified(Null))));
    // `[0] NULL`, implicit: A0 would be explicit.
    assert_eq!(&der[len - 2..len], [0x80, 0x00]);

    let len = builder.encode_out(None, &mut der).unwrap();
    assert!(CertReqMsg::from_der(&der[..len]).unwrap().popo.is_none());
    assert_eq!(builder.encode(None).unwrap(), der[..len]);

    let later = POPOPrivKey::SubsequentMessage(SubsequentMessage::encrCert);
    let len =
        builder.encode_out(Some(ProofOfPossession::KeyEncipherment(later)), &mut der).unwrap();
    // `[2]` explicit around `[1]` implicit INTEGER 0.
    assert_eq!(&der[len - 5..len], [0xA2, 0x03, 0x81, 0x01, 0x00]);
    let request = CertReqMsg::from_der(&der[..len]).unwrap();
    assert!(matches!(
        request.popo,
        Some(ProofOfPossession::KeyEncipherment(POPOPrivKey::SubsequentMessage(
            SubsequentMessage::encrCert
        )))
    ));

    let later = POPOPrivKey::SubsequentMessage(SubsequentMessage::challengeResp);
    let len = builder.encode_out(Some(ProofOfPossession::KeyAgreement(later)), &mut der).unwrap();
    assert_eq!(&der[len - 5..len], [0xA3, 0x03, 0x81, 0x01, 0x01]);
    // Another SubsequentMessage value does not decode.
    der[len - 1] = 2;
    assert!(matches!(CertReqMsg::from_der(&der[..len]), Err(CRMFError::ASN1(_))));
}

#[test]
fn controls_and_registration_information() {
    let (pk, sk) = key_pair();
    let (mut spki, mut subject, mut issuer) = ([0u8; 128], [0u8; 64], [0u8; 64]);
    let public_key = pk.to_spki(&mut spki).unwrap();
    let old = CertId {
        issuer: GeneralName::DirectoryName(name(&mut issuer, "the CA")),
        serial_number: Int::new(&[0x12, 0x34]).unwrap(),
    };
    let locations = [SinglePubInfo { pub_method: PublicationMethod::ldap, pub_location: None }];
    let publication = PKIPublicationInfo {
        action: PublicationAction::pleasePublish,
        pub_infos: Some(SequenceOf::from_slice(&locations)),
    };
    let archive = PKIArchiveOptions::KeyGenParameters(OctetString::new(b"seed"));
    let ec = AlgorithmIdentifier::new(bouncycastle_pkix::operator::oid::ID_SHA256);

    let mut scratch = [0u8; 512];
    let controls = ControlsBuilder::new(&mut scratch)
        .with_reg_token("one-time")
        .with_authenticator("mother's maiden name")
        .with_pki_publication_info(&publication)
        .with_pki_archive_options(&archive)
        .with_old_cert_id(&old)
        .with_protocol_encr_key(&public_key)
        .with_alg_id(&ec)
        .with_rsa_key_len(NonZeroU32::new(3072).unwrap())
        .finish()
        .unwrap();
    let mut info_scratch = Vec::new();
    let reg_info = RegInfoBuilder::new_vec_backed(&mut info_scratch)
        .with_utf8_pairs("version?1%")
        .finish()
        .unwrap();

    let template = CertTemplate::new()
        .with_subject(name(&mut subject, "example.org"))
        .with_public_key(public_key.clone());
    let der = CertReqMsgBuilder::new(id(0), template)
        .with_controls(controls)
        .with_reg_info(reg_info)
        .sign(DeterministicKeySigner::new(&sk).unwrap())
        .unwrap();

    let request = CertReqMsg::from_der(&der).unwrap();
    request.verify_pop_signature(&KeyVerifierProvider::new(&pk)).unwrap();
    let controls = request.cert_request().controls.as_ref().unwrap();
    assert_eq!(controls.iter().count(), 8);
    assert_eq!(controls.reg_token().unwrap().unwrap().as_str(), "one-time");
    assert_eq!(controls.authenticator().unwrap().unwrap().as_str(), "mother's maiden name");
    let read = controls.pki_publication_info().unwrap().unwrap();
    assert_eq!(read.action, PublicationAction::pleasePublish);
    let read: Vec<_> = read.pub_infos.unwrap().iter().map(Result::unwrap).collect();
    assert_eq!(read, locations);
    assert!(matches!(
        controls.pki_archive_options().unwrap().unwrap(),
        PKIArchiveOptions::KeyGenParameters(p) if p.as_bytes() == b"seed"
    ));
    assert_eq!(controls.old_cert_id().unwrap().unwrap(), old);
    assert_eq!(controls.protocol_encr_key().unwrap().unwrap(), public_key);
    assert_eq!(controls.alg_id().unwrap().unwrap(), ec);
    assert_eq!(controls.rsa_key_len().unwrap().unwrap().get(), 3072);
    // A control by its identifier, and one that is not there.
    let token: UTF8String<'_> = controls.get(&oid::ID_REG_CTRL_REG_TOKEN).unwrap().unwrap();
    assert_eq!(token.as_str(), "one-time");
    assert!(controls.get::<UTF8String<'_>>(&oid::ID_REG_INFO_UTF8_PAIRS).unwrap().is_none());
    // A value of another type than asked for.
    assert!(matches!(
        controls.get::<Int<'_>>(&oid::ID_REG_CTRL_REG_TOKEN),
        Err(CRMFError::ASN1(_))
    ));

    let reg_info = request.reg_info.as_ref().unwrap();
    let pairs: UTF8String<'_> = reg_info.get(&oid::ID_REG_INFO_UTF8_PAIRS).unwrap().unwrap();
    assert_eq!(pairs.as_str(), "version?1%");
}

/// What `ra_verified_out` wrote for this request when the registration information was made
/// by a `ControlsBuilder` and held as a bare sequence.
const WITH_REG_INFO: &str = concat!(
    "30818d3038020100301aa51830163114301206035504030c0b6578616d706c652e6f72673017301506092b06",
    "010505070501010c086f6e652d74696d658000304f301706092b06010505070502010c0a76657273696f6e3f",
    "3125303406092b06010505070502010c276465706172746d656e743f46696e616e636525656d706c6f796565",
    "4e756d6265723f3130323425",
);

#[test]
fn registration_information_is_built_and_read() {
    let hex = |text: &str| -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    };
    let mut subject = [0u8; 64];
    let template = CertTemplate::new().with_subject(name(&mut subject, "example.org"));
    let (mut controls, mut info) = ([0u8; 64], [0u8; 128]);
    let controls = ControlsBuilder::new(&mut controls).with_reg_token("one-time").finish().unwrap();
    // utf8Pairs "can appear multiple times in the regInfo structure" (Section 7.1).
    let reg_info = RegInfoBuilder::new(&mut info)
        .with_utf8_pairs("version?1%")
        .with_utf8_pairs("department?Finance%employeeNumber?1024%")
        .finish()
        .unwrap();
    let mut out = [0u8; 512];
    let len = CertReqMsgBuilder::new(id(0), template.clone())
        .with_controls(controls)
        .with_reg_info(reg_info)
        .ra_verified_out(&mut out)
        .unwrap();
    assert_eq!(out[..len], hex(WITH_REG_INFO));

    let request = CertReqMsg::from_der(&out[..len]).unwrap();
    let read = request.reg_info.as_ref().unwrap();
    assert_eq!(read.iter().count(), 2);
    let pairs: Vec<_> = read.utf8_pairs().map(|pairs| pairs.unwrap()).collect();
    assert_eq!(pairs[0].as_str(), "version?1%");
    assert_eq!(pairs[1].as_str(), "department?Finance%employeeNumber?1024%");
    assert_eq!(pairs.len(), 2);
    assert!(read.cert_req().unwrap().is_none());
    assert!(read.get::<Null>(&PRIVATE).unwrap().is_none());
    // `get` is for a type that is there once.
    assert_eq!(
        read.get::<UTF8String<'_>>(&oid::ID_REG_INFO_UTF8_PAIRS),
        Err(CRMFError::RepeatedControl)
    );

    // An RA's replacement request, a private type, and one set of pairs among them.
    const PRIVATE: bouncycastle_pkix::asn1::OID<'static> =
        bouncycastle_pkix::asn1::oid!("1.3.6.1.4.1.22554.99.1");
    let replacement =
        CertRequest { cert_req_id: id(2), cert_template: template.clone(), controls: None };
    let mut info = Vec::new();
    let reg_info = RegInfoBuilder::new_vec_backed(&mut info)
        .with_cert_req(&replacement)
        .with_value(PRIVATE, &Int::new(&[5]).unwrap())
        .with_utf8_pairs("version?1%")
        .finish()
        .unwrap();
    let len = CertReqMsgBuilder::new(id(0), template.clone())
        .with_reg_info(reg_info)
        .ra_verified_out(&mut out)
        .unwrap();
    let request = CertReqMsg::from_der(&out[..len]).unwrap();
    let read = request.reg_info.as_ref().unwrap();
    let cert_req = read.cert_req().unwrap().unwrap();
    assert_eq!(cert_req.cert_req_id, id(2));
    assert_eq!(cert_req.cert_template.subject, template.subject);
    assert_eq!(read.get::<Int<'_>>(&PRIVATE).unwrap(), Some(Int::new(&[5]).unwrap()));
    assert_eq!(read.utf8_pairs().count(), 1);
    // A value of another type than its identifier's.
    assert!(matches!(read.get::<UTF8String<'_>>(&PRIVATE), Err(CRMFError::ASN1(_))));

    // "There can only be one instance" of certReq (Section 7.2).
    let mut info = [0u8; 256];
    let twice = RegInfoBuilder::new(&mut info)
        .with_cert_req(&replacement)
        .with_cert_req(&replacement)
        .finish()
        .unwrap();
    assert_eq!(twice.cert_req().map(|_| ()), Err(CRMFError::RepeatedControl));
    // Pairs that are not a UTF8String are an error where they lie.
    let mut info = [0u8; 64];
    let wrong = RegInfoBuilder::new(&mut info)
        .with_utf8_pairs("a?b%")
        .with_value(oid::ID_REG_INFO_UTF8_PAIRS, &Null)
        .finish()
        .unwrap();
    let pairs: Vec<_> = wrong.utf8_pairs().collect();
    assert!(matches!(pairs[..], [Ok(_), Err(CRMFError::ASN1(_))]));

    // No values: `SIZE (1..MAX)`, from the builder and in a message read.
    let empty = hex("3009300502010030003000");
    assert!(matches!(CertReqMsg::from_der(&empty), Err(CRMFError::ASN1(_))));
    let mut info = [0u8; 64];
    assert!(matches!(RegInfoBuilder::new(&mut info).finish(), Err(CRMFError::ASN1(_))));
    let absent = hex("300730050201003000");
    assert!(CertReqMsg::from_der(&absent).unwrap().reg_info.is_none());
    // A scratch too small, and the steps after a failure.
    let mut info = [0u8; 16];
    let built =
        RegInfoBuilder::new(&mut info).with_utf8_pairs("version?1%").with_cert_req(&replacement);
    assert!(matches!(built.finish(), Err(CRMFError::ASN1(_))));
}

#[test]
fn the_controls_builder_reports_its_first_failure() {
    // No controls: `SIZE (1..MAX)`.
    let mut scratch = [0u8; 64];
    assert!(matches!(ControlsBuilder::new(&mut scratch).finish(), Err(CRMFError::ASN1(_))));
    // A scratch too small for the second control, and for the header.
    let mut scratch = [0u8; 24];
    let built =
        ControlsBuilder::new(&mut scratch).with_reg_token("token").with_reg_token("b").finish();
    assert!(matches!(built, Err(CRMFError::ASN1(_))));
    let mut scratch = [0u8; 21];
    let built = ControlsBuilder::new(&mut scratch).with_reg_token("token").finish();
    assert!(matches!(built, Err(CRMFError::ASN1(_))));
    let mut scratch = [0u8; 22];
    let built = ControlsBuilder::new(&mut scratch).with_reg_token("token").finish().unwrap();
    assert_eq!(built.reg_token().unwrap().unwrap().as_str(), "token");

    // A control there twice is not read as either.
    let mut scratch = [0u8; 64];
    let twice = ControlsBuilder::new(&mut scratch)
        .with_reg_token("a")
        .with_reg_token("b")
        .finish()
        .unwrap();
    assert_eq!(twice.reg_token(), Err(CRMFError::RepeatedControl));
    // An RSA key length of zero.
    let mut scratch = [0u8; 64];
    let zero =
        ControlsBuilder::new(&mut scratch).with_value(oid::ID_REG_CTRL_RSA_KEY_LEN, &0u32).finish();
    assert!(matches!(zero.unwrap().rsa_key_len(), Err(CRMFError::ASN1(_))));
}

#[test]
fn the_template_carries_what_is_asked_for() {
    let (pk, _) = key_pair();
    let (mut spki, mut subject, mut issuer) = ([0u8; 128], [0u8; 64], [0u8; 64]);
    let not_after = Time::new(2030, 1, 1, 0, 0, 0).unwrap();
    let validity = OptionalValidity { not_before: None, not_after: Some(not_after) };
    let template = CertTemplate::new()
        .with_issuer(name(&mut issuer, "the CA"))
        .with_subject(name(&mut subject, "example.org"))
        .with_validity(validity.clone())
        .with_serial_number(Int::new(&[9]).unwrap())
        .with_public_key(pk.to_spki(&mut spki).unwrap());
    let mut der = [0u8; 512];
    let len = CertReqMsgBuilder::new(id(0), template.clone()).encode_out(None, &mut der).unwrap();
    let request = CertReqMsg::from_der(&der[..len]).unwrap();
    let read = request.cert_template();
    assert_eq!(read.issuer, template.issuer);
    assert_eq!(read.subject, template.subject);
    assert_eq!(read.validity, Some(validity));
    assert_eq!(read.serial_number, template.serial_number);
    assert_eq!(read.public_key, template.public_key);
    assert!(read.version.is_none() && read.signing_alg.is_none() && read.extensions.is_none());

    // "At least one MUST be present": a validity with neither time does not encode.
    let neither = OptionalValidity { not_before: None, not_after: None };
    let empty = CertReqMsgBuilder::new(id(0), CertTemplate::new().with_validity(neither));
    assert!(matches!(empty.encode_out(None, &mut der), Err(CRMFError::ASN1(_))));

    // An empty template is `SEQUENCE {}`, and the messages are a sequence of at least one.
    let len =
        CertReqMsgBuilder::new(id(0), CertTemplate::new()).encode_out(None, &mut der).unwrap();
    assert_eq!(&der[..len], [0x30, 0x07, 0x30, 0x05, 0x02, 0x01, 0x00, 0x30, 0x00]);
    let one = [CertReqMsg::from_der(&der[..len]).unwrap()];
    let mut messages = [0u8; 64];
    let len = CertReqMessages::from_slice(&one).encode_out(&mut messages).unwrap();
    assert_eq!(CertReqMessages::from_slice(&one).encode().unwrap(), messages[..len]);
    assert!(matches!(CertReqMessages::from_slice(&[]).encode(), Err(CRMFError::ASN1(_))));
    assert_eq!(CertReqMessages::from_der(&messages[..len]).unwrap().iter().count(), 1);
    assert!(matches!(CertReqMessages::from_der(&[0x30, 0x00]), Err(CRMFError::ASN1(_))));
    assert!(matches!(
        CertReqMessages::from_slice(&[]).encode_out(&mut messages),
        Err(CRMFError::ASN1(_))
    ));
}

/// Each proof is over "the DER-encoded value" (RFC 4211 Section 4.1), whatever encoding
/// the request arrives in: `certReq`, `poposkInput`, and the public key under its MAC.
#[test]
fn a_request_in_ber_is_verified_over_its_der_form() {
    let (pk, sk) = key_pair();
    let password = secret(b"shared out of band");
    let provider = KeyVerifierProvider::new(&pk);
    let (mut spki, mut subject, mut sender) = ([0u8; 128], [0u8; 64], [0u8; 64]);
    let key = pk.to_spki(&mut spki).unwrap();

    let full = CertTemplate::new().with_subject(name(&mut subject, "example.org"));
    let full = CertReqMsgBuilder::new(id(1), full.with_public_key(key.clone()))
        .sign(DeterministicKeySigner::new(&sk).unwrap())
        .unwrap();
    let builder = CertReqMsgBuilder::new(id(2), CertTemplate::new().with_public_key(key));
    let mut out = [0u8; 1024];
    let named = GeneralName::DirectoryName(name(&mut sender, "known requester"));
    let signer = DeterministicKeySigner::new(&sk).unwrap();
    let len = builder.sign_as_sender_out(named, signer, &mut out).unwrap();
    let as_sender = out[..len].to_vec();
    let mut scratch = [0u8; 128];
    let pbm =
        PasswordBasedMACCalculator::<SHA256>::new(&password, &[7; 16], 1000, &mut scratch).unwrap();
    let signer = DeterministicKeySigner::new(&sk).unwrap();
    let len = builder.sign_with_public_key_mac_out(pbm, signer, &mut out).unwrap();
    let with_mac = out[..len].to_vec();

    let verify = |request: &CertReqMsg<'_>, mac: bool| match mac {
        true => request
            .verify_pop_signature_with_mac(&provider, &PasswordMACVerifierProvider::new(&password)),
        false => request.verify_pop_signature(&provider),
    };
    for (der, mac) in [(&full, false), (&as_sender, false), (&with_mac, true)] {
        let ber = ber_common::ber_of(der);
        assert!(CertReqMsg::from_der(&ber).is_err());
        let request = CertReqMsg::from_ber_with(&ber, &Config::BER).unwrap();
        verify(&request, mac).unwrap();

        // The key's algorithm is in what each proof covers: id-ecPublicKey's last arc.
        let mut changed = ber.clone();
        let at = changed.windows(7).position(|w| w == [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]);
        changed[at.unwrap() + 6] = 0x02;
        match CertReqMsg::from_ber_with(&changed, &Config::BER) {
            Ok(request) => assert!(verify(&request, mac).is_err()),
            Err(error) => assert!(matches!(error, CRMFError::ASN1(_))),
        }
    }
}

/// What is decoded of regInfo when a message is read is each entry's outline, so an entry
/// that is not an `AttributeTypeAndValue` is met when the entries are read.
#[test]
fn registration_information_reports_an_entry_or_a_value_that_does_not_decode() {
    use bouncycastle_pkix::asn1::{ErrorKind, Tag};
    let hex = |text: &str| -> Vec<u8> {
        let digits: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        digits
            .chunks(2)
            .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    };
    let unexpected = |result: Result<(), CRMFError>, expected: Tag, found: Tag| {
        let Err(CRMFError::ASN1(e)) = &result else { panic!("{result:?}") };
        assert_eq!(*e.kind(), ErrorKind::UnexpectedTag { expected: Some(expected), found });
    };
    const PAIRS_A: &str = "3011 06092b0601050507050201 0c04 613f6225";
    const PAIRS_C: &str = "3011 06092b0601050507050201 0c04 633f6425";

    // regInfo { utf8Pairs "a?b%", SEQUENCE { INTEGER 0 }, utf8Pairs "c?d%" }: the second
    // entry has no type. It is an error from the iterator, which ends there, and from
    // `cert_req`, which reads every entry.
    let der = hex(&format!("3034 3005020100 3000 302b {PAIRS_A} 3003020100 {PAIRS_C}"));
    let request = CertReqMsg::from_der(&der).unwrap();
    let read = request.reg_info.as_ref().unwrap();
    let mut pairs = read.utf8_pairs();
    assert_eq!(pairs.next().unwrap().unwrap().as_str(), "a?b%");
    unexpected(pairs.next().unwrap().map(|_| ()), Tag::OBJECT_IDENTIFIER, Tag::INTEGER);
    assert!(pairs.next().is_none());
    unexpected(read.cert_req().map(|_| ()), Tag::OBJECT_IDENTIFIER, Tag::INTEGER);
    // The same with nothing after it.
    let der = hex(&format!("3021 3005020100 3000 3018 {PAIRS_A} 3003020100"));
    let request = CertReqMsg::from_der(&der).unwrap();
    let read = request.reg_info.as_ref().unwrap();
    let mut pairs = read.utf8_pairs();
    assert_eq!(pairs.next().unwrap().unwrap().as_str(), "a?b%");
    unexpected(pairs.next().unwrap().map(|_| ()), Tag::OBJECT_IDENTIFIER, Tag::INTEGER);
    assert!(pairs.next().is_none());
    unexpected(read.cert_req().map(|_| ()), Tag::OBJECT_IDENTIFIER, Tag::INTEGER);

    // regInfo { utf8Pairs "a?b%", utf8Pairs NULL, utf8Pairs "c?d%" }: the second entry's
    // value is not a UTF8String. The iterator reports it and goes on to the third.
    let der = hex(&format!(
        "303e 3005020100 3000 3035 {PAIRS_A} 300d 06092b0601050507050201 0500 {PAIRS_C}"
    ));
    let request = CertReqMsg::from_der(&der).unwrap();
    let read = request.reg_info.as_ref().unwrap();
    let mut pairs = read.utf8_pairs();
    assert_eq!(pairs.next().unwrap().unwrap().as_str(), "a?b%");
    unexpected(pairs.next().unwrap().map(|_| ()), Tag::UTF8_STRING, Tag::NULL);
    assert_eq!(pairs.next().unwrap().unwrap().as_str(), "c?d%");
    assert!(pairs.next().is_none());
    assert!(read.cert_req().unwrap().is_none());
}
