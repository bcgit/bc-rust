//! KEM-based protection (RFC 9810 Section 5.1.3.4): the flows of its Appendix E, over ML-KEM keys
//! and a stand-in for a device; `kem_mac_vectors.txt`, computed by another program; bc-java on the
//! other side; and what each side refuses.
#![cfg(all(feature = "ecdsa", feature = "mac", feature = "mlkem", feature = "alloc"))]

use super::ber_common::ber_of;

use std::cell::RefCell;
use std::process::Command;
use std::slice::from_ref;

use bouncycastle_core::errors::{KDFError, KeyMaterialError, MACError};
use bouncycastle_core::hazmat::do_hazardous_operations;
use bouncycastle_core::hex;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{KeyPairFromSeed, KeyPairGenerator, RNG};
use bouncycastle_core_test_framework::FailingRNG;
use bouncycastle_digest::sha2::{SHA224, SHA256, SHA384, SHA512};
use bouncycastle_digest::sha3::SHA3_512;
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::{ECDSAPrivateKey, ECDSAPublicKey};
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{
    Config, ErrorKind, Int, NO_IMPLICIT_STRINGS, NO_VALUES_AS_READ, Null, OID, OctetString,
    SequenceOf, decode_from_slice, definite_len, definite_out, encode_to_vec, oid as new_oid,
};
use bouncycastle_pkix::certpath::{
    CertPath, CertPathError, CertPathReason, CertPathValidator, PKIXParameters, TrustAnchor,
};
use bouncycastle_pkix::cmp::lightweight::{Transaction, error_body};
use bouncycastle_pkix::cmp::{
    CMPError, InfoTypeAndValue, KemBMParameter, KemBasedMacAlgorithms, KemBasedMacKey,
    KemBasedMacVerifier, KemCiphertextInfo, MAX_KEM_CONTEXT_LEN, MAX_KEM_MAC_KEY_LEN, PKIBody,
    PKIFailureInfo, PKIHeader, PKIMessage, PKIMessageBuilder, Pvno, kem_ciphertext_request,
    kem_ciphertext_scratch_len, oid,
};
use bouncycastle_pkix::operator::kem::{KEMKDF, KEMKDFHash, KEMPrivateKey, KEMPublicKey};
use bouncycastle_pkix::operator::mac::{
    ID_HMAC_WITH_SHA256, ID_HMAC_WITH_SHA384, ID_HMAC_WITH_SHA512, MACCalculator,
    PasswordBasedMACCalculator, PasswordMACVerifierProvider,
};
use bouncycastle_pkix::operator::{KeySigner, KeyVerifierProvider, Password, oid as operator_oid};
use bouncycastle_pkix::pkcs::algorithms::ExportablePrivateKey;
use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
use bouncycastle_pkix::x509::{
    AlgorithmIdentifier, AlgorithmParameters, Certificate, CertificateBuilder, ExtensionsBuilder,
    GeneralName, KeyUsage, NameBuilder, Time, Validity,
};
use bouncycastle_pqc::mlkem::{
    MLKEM512PrivateKey, MLKEM512PublicKey, MLKEM768PrivateKey, MLKEM768PublicKey,
    MLKEM1024PrivateKey, MLKEM1024PublicKey,
};
use bouncycastle_rng::DefaultRNG;

type Signer = ECDSAPrivateKey<P256, SHA256>;
type SignerPublic = ECDSAPublicKey<P256, SHA256>;

const TOY_KEM: OID<'static> = new_oid!("1.3.6.1.4.1.22554.999.7");
const TXID: [u8; 16] = [0x11; 16];

fn rng() -> DefaultRNG {
    DefaultRNG::default()
}

fn algorithms() -> KemBasedMacAlgorithms<'static> {
    KemBasedMacAlgorithms::new::<SHA256, SHA256>()
}

fn null_dn() -> GeneralName<'static> {
    decode_from_slice(&[0xA4, 2, 0x30, 0], &Config::DER).unwrap()
}

fn header(transaction_id: &[u8]) -> PKIHeader<'_> {
    PKIHeader::new(Pvno::cmp2021, null_dn(), null_dn())
        .with_transaction_id(transaction_id)
        .with_sender_nonce(&[0x22; 16])
}

fn fail_info<T: core::fmt::Debug>(result: Result<T, CMPError>) -> u32 {
    match result {
        Err(CMPError::Validation { fail_info, .. }) => fail_info,
        other => panic!("{other:?}"),
    }
}

/// A KEM whose shared secret is whatever it was made with, and a stand-in for the device that
/// decapsulates: it gives back derived keys alone, and can be made to fail.
struct Toy<const SS_LEN: usize> {
    ss: [u8; SS_LEN],
    ct: Vec<u8>,
    kem: AlgorithmIdentifier<'static>,
    fault: Fault,
    asked: RefCell<Vec<(Vec<u8>, KEMKDFHash, Vec<u8>, usize)>>,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Fault {
    None,
    /// Ok, and nothing written.
    Nothing,
    /// Ok, and zeros.
    Zeros,
    /// Ok, a key shorter than asked for.
    Short,
    /// Ok, a key whose label says there is none.
    Unlabelled,
    Error,
}

impl<const SS_LEN: usize> Toy<SS_LEN> {
    fn new(ss: [u8; SS_LEN]) -> Self {
        Toy {
            ss,
            ct: vec![0xC7; 40],
            kem: AlgorithmIdentifier::new(TOY_KEM),
            fault: Fault::None,
            asked: RefCell::new(Vec::new()),
        }
    }

    fn secret(&self) -> KeyMaterial<SS_LEN> {
        let mut ss = KeyMaterial::<SS_LEN>::new();
        if SS_LEN == 0 {
            return ss;
        }
        do_hazardous_operations(&mut ss, |ss| {
            ss.set_bytes_as_type(&self.ss, KeyType::CryptographicRandom)
        })
        .unwrap();
        ss
    }
}

impl<const SS_LEN: usize> KEMPublicKey for Toy<SS_LEN> {
    type SharedSecret = KeyMaterial<SS_LEN>;

    fn kem_algorithm(&self) -> AlgorithmIdentifier<'static> {
        self.kem.clone()
    }

    fn ciphertext_len(&self) -> usize {
        self.ct.len()
    }

    fn encaps_out(
        &self,
        _rng: &mut dyn RNG,
        ct: &mut [u8],
    ) -> Result<Self::SharedSecret, PKIXError> {
        ct[..self.ct.len()].copy_from_slice(&self.ct);
        Ok(self.secret())
    }
}

impl<const SS_LEN: usize> KEMPrivateKey for Toy<SS_LEN> {
    fn kem_algorithm(&self) -> AlgorithmIdentifier<'static> {
        self.kem.clone()
    }

    fn derive_kek_out(
        &self,
        ct: &[u8],
        kdf: &KEMKDF<'_>,
        kek: &mut dyn KeyMaterialTrait,
    ) -> Result<(), PKIXError> {
        let KEMKDF::HKDF { hash, info } = *kdf;
        self.asked.borrow_mut().push((ct.to_vec(), hash, info.to_vec(), kek.capacity()));
        let len = kek.capacity();
        let (octets, kind) = match self.fault {
            Fault::None => return kdf.derive_out(&self.secret(), kek),
            Fault::Nothing => return Ok(()),
            Fault::Error => return Err(PKIXError::AlgorithmMismatch),
            Fault::Zeros => (vec![0; len], KeyType::MACKey),
            Fault::Short => (vec![1; len - 1], KeyType::MACKey),
            Fault::Unlabelled => (vec![1; len], KeyType::Zeroized),
        };
        do_hazardous_operations(kek, |kek| {
            kek.set_bytes_as_type(&octets, KeyType::MACKey)?;
            kek.set_key_type(kind)
        })
        .map_err(KDFError::from)?;
        Ok(())
    }
}

fn certificate(
    subject: (&str, &impl SubjectPublicKey),
    issuer: (&str, &Signer),
    key_usage: Option<u16>,
) -> Vec<u8> {
    let (mut a, mut b, mut c, mut d) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let builder = CertificateBuilder::new(
        Int::new(&[1]).unwrap(),
        NameBuilder::new_vec_backed(&mut a).with_common_name(issuer.0).finish().unwrap(),
        Validity::new(
            Time::new(2026, 1, 1, 0, 0, 0).unwrap(),
            Time::new(2036, 1, 1, 0, 0, 0).unwrap(),
        ),
        NameBuilder::new_vec_backed(&mut b).with_common_name(subject.0).finish().unwrap(),
        subject.1.to_spki_vec_backed(&mut c).unwrap(),
    );
    let builder = match key_usage {
        Some(bits) => builder.with_extensions(
            ExtensionsBuilder::new_vec_backed(&mut d).with_key_usage(true, bits).finish().unwrap(),
        ),
        None => builder,
    };
    builder.sign(KeySigner::new(issuer.1, &mut rng()).unwrap()).unwrap()
}

/// Runs `with` over the validated path of the first certificate in `message`'s `extraCerts`, as a
/// recipient that trusts `ca` has it.
fn with_path<T>(
    message: &PKIMessage<'_>,
    ca: &[u8],
    with: impl FnOnce(&CertPath<'_, '_>) -> T,
) -> T {
    let end = message.extra_certs.as_ref().unwrap().iter().next().unwrap().unwrap();
    with_validated(&end, ca, with)
}

fn with_validated<T>(
    end: &Certificate<'_>,
    ca: &[u8],
    with: impl FnOnce(&CertPath<'_, '_>) -> T,
) -> T {
    validate(end, ca, with).unwrap()
}

fn validate<T>(
    end: &Certificate<'_>,
    ca: &[u8],
    with: impl FnOnce(&CertPath<'_, '_>) -> T,
) -> Result<T, CertPathError> {
    let ca = Certificate::from_der(ca).unwrap();
    let anchors = [TrustAnchor::from_certificate(&ca)];
    let params = PKIXParameters::new(&anchors, Time::new(2027, 1, 1, 0, 0, 0).unwrap())
        .with_revocation_enabled(false);
    let path = CertPath::from_certificate(end);
    let result = CertPathValidator::new().validate(&path, &params)?;
    Ok(with(result.cert_path()))
}

fn ca() -> (SignerPublic, Signer, Vec<u8>) {
    let (pk, sk) = Signer::generate(&mut rng()).unwrap();
    let der = certificate(("CA", &pk), ("CA", &sk), None);
    (pk, sk, der)
}

/// RFC 9810 Appendix E, Figure 3.
fn client_has_the_kem_key<S, P>()
where
    S: KEMPrivateKey + KeyPairGenerator<PublicKey = P, Error: core::fmt::Debug>,
    P: KEMPublicKey + SubjectPublicKey,
{
    let mut rng = rng();
    let (ca_pk, ca_sk, ca_der) = ca();
    let (pk, sk) = S::generate(&mut rng).unwrap();
    let der = certificate(("client", &pk), ("CA", &ca_sk), Some(KeyUsage::keyEncipherment));
    let certs = [Certificate::from_der(&der).unwrap()];

    let mut client = Transaction::start(&mut rng).unwrap();
    let ask = [kem_ciphertext_request()];
    let genm = PKIMessageBuilder::new(
        client.header(Pvno::cmp2021, null_dn(), null_dn()),
        PKIBody::genm(SequenceOf::from_slice(&ask)),
    )
    .with_extra_certs(&certs)
    .encode()
    .unwrap();

    let genm = PKIMessage::from_der(&genm).unwrap();
    assert!(KemCiphertextInfo::is_requested_by(&genm).unwrap());
    assert!(KemCiphertextInfo::from_message(&genm).unwrap().is_none());
    // It is not a request that is otherwise acted on.
    assert_eq!(
        fail_info(Transaction::accept_request(&genm, &mut rng)),
        PKIFailureInfo::badMessageCheck
    );
    let mut server = Transaction::accept_kem_request(&genm, &mut rng).unwrap();
    with_path(&genm, &ca_der, |path| {
        let mut scratch = Vec::new();
        let (verifier, info) = KemBasedMacVerifier::for_certificate_vec_backed::<P>(
            &mut rng,
            path,
            server.transaction_id(),
            &mut scratch,
        )
        .unwrap();
        let info = [info];
        let genp = PKIMessageBuilder::new(
            server.header(Pvno::cmp2021, null_dn(), null_dn()),
            PKIBody::genp(SequenceOf::from_slice(&info)),
        )
        .encode()
        .unwrap();

        let genp = PKIMessage::from_der(&genp).unwrap();
        assert!(!KemCiphertextInfo::is_requested_by(&genp).unwrap());
        assert!(client.clone().accept(&genp).is_err());
        client.accept_kem_ciphertext(&genp).unwrap();
        client.renew_nonce(&mut rng).unwrap();
        let key = KemBasedMacKey::from_message(&sk, &genp, &algorithms()).unwrap();
        // One key for every message of the operation.
        for _ in 0..2 {
            let request = PKIMessageBuilder::new(
                client.header(Pvno::cmp2021, null_dn(), null_dn()),
                PKIBody::pkiconf(Null),
            );
            let request = key.protect(&request).unwrap();

            let request = PKIMessage::from_der(&request).unwrap();
            let verified = verifier.verify(&request).unwrap();
            assert_eq!(verified.holder().tbs_raw(), certs[0].tbs_raw());
            assert_eq!(verifier.holder().tbs_raw(), certs[0].tbs_raw());
            server.accept(verified.message()).unwrap();
            server.renew_nonce(&mut rng).unwrap();

            let response = PKIMessageBuilder::new(
                server.header(Pvno::cmp2021, null_dn(), null_dn()),
                PKIBody::pkiconf(Null),
            )
            .sign(KeySigner::new(&ca_sk, &mut rng).unwrap())
            .unwrap();
            let response = PKIMessage::from_der(&response).unwrap();
            response.verify_signature(&KeyVerifierProvider::new(&ca_pk)).unwrap();
            client.accept(&response).unwrap();
            client.renew_nonce(&mut rng).unwrap();
        }
    });
}

#[test]
fn a_client_with_a_kem_key() {
    client_has_the_kem_key::<MLKEM512PrivateKey, MLKEM512PublicKey>();
    client_has_the_kem_key::<MLKEM768PrivateKey, MLKEM768PublicKey>();
    client_has_the_kem_key::<MLKEM1024PrivateKey, MLKEM1024PublicKey>();
}

/// RFC 9810 Appendix E, Figure 5 and then Figure 4, and a client that has a KEM key as well: a key
/// for each direction.
#[test]
fn a_server_with_a_kem_key_and_both() {
    let mut rng = rng();
    let (_, ca_sk, ca_der) = ca();
    let (server_pk, server_sk) = MLKEM768PrivateKey::generate(&mut rng).unwrap();
    let (client_pk, client_sk) = MLKEM512PrivateKey::generate(&mut rng).unwrap();
    let server_der = certificate(("server", &server_pk), ("CA", &ca_sk), None);
    let client_der = certificate(("client", &client_pk), ("CA", &ca_sk), None);
    let server_certs = [Certificate::from_der(&server_der).unwrap()];
    let client_certs = [Certificate::from_der(&client_der).unwrap()];

    // Figure 5: no ciphertext in the request.
    let mut client = Transaction::start(&mut rng).unwrap();
    let ask = [kem_ciphertext_request()];
    let request = |client: &Transaction, info: &[InfoTypeAndValue<'_>]| {
        PKIMessageBuilder::new(
            client.header(Pvno::cmp2021, null_dn(), null_dn()),
            PKIBody::genm(SequenceOf::from_slice(info)),
        )
        .with_extra_certs(&client_certs)
        .encode()
        .unwrap()
    };
    let first = request(&client, &ask);
    let first = PKIMessage::from_der(&first).unwrap();
    let server = Transaction::accept_kem_request(&first, &mut rng).unwrap();
    let missing = KemBasedMacKey::from_message(&server_sk, &first, &algorithms()).unwrap_err();
    let mut bits = [0; 8];
    let error = PKIMessageBuilder::new(
        server.header(Pvno::cmp2021, null_dn(), null_dn()),
        error_body(&missing, &mut bits).unwrap(),
    )
    .with_extra_certs(&server_certs)
    .encode()
    .unwrap();
    let error = PKIMessage::from_der(&error).unwrap();
    client.accept(&error).unwrap();
    let PKIBody::error(content) = error.body() else { panic!() };
    let info = content.pki_status_info.fail_info.as_ref().unwrap();
    assert!(info.has(PKIFailureInfo::wrongIntegrity));

    // Figure 4, in a new operation, with the client's own request for a ciphertext beside it.
    let mut client = Transaction::start(&mut rng).unwrap();
    with_path(&error, &ca_der, |server_path| {
        let mut scratch = [0; kem_ciphertext_scratch_len(1088)];
        let (from_server, info) = KemBasedMacVerifier::for_certificate::<MLKEM768PublicKey>(
            &mut rng,
            server_path,
            client.transaction_id(),
            &mut scratch,
        )
        .unwrap();
        let with_ct = [info];
        let first = PKIMessageBuilder::new(
            client.header(Pvno::cmp2021, null_dn(), null_dn()).with_general_info(&with_ct),
            PKIBody::genm(SequenceOf::from_slice(&ask)),
        )
        .with_extra_certs(&client_certs)
        .encode()
        .unwrap();

        let first = PKIMessage::from_der(&first).unwrap();
        assert!(KemCiphertextInfo::is_requested_by(&first).unwrap());
        let mut server = Transaction::accept_kem_request(&first, &mut rng).unwrap();
        let server_key = KemBasedMacKey::from_message(&server_sk, &first, &algorithms()).unwrap();
        with_path(&first, &ca_der, |client_path| {
            let mut scratch = Vec::new();
            let (from_client, info) =
                KemBasedMacVerifier::for_certificate_vec_backed::<MLKEM512PublicKey>(
                    &mut rng,
                    client_path,
                    server.transaction_id(),
                    &mut scratch,
                )
                .unwrap();
            let info = [info];
            let genp = server_key
                .protect(&PKIMessageBuilder::new(
                    server.header(Pvno::cmp2021, null_dn(), null_dn()),
                    PKIBody::genp(SequenceOf::from_slice(&info)),
                ))
                .unwrap();

            let genp = PKIMessage::from_der(&genp).unwrap();
            // A protected genp is verified, and is not for the method for an unprotected one.
            assert_eq!(
                fail_info(client.clone().accept_kem_ciphertext(&genp)),
                PKIFailureInfo::badRequest
            );
            let verified = from_server.verify(&genp).unwrap();
            assert_eq!(verified.holder().tbs_raw(), server_certs[0].tbs_raw());
            client.accept(verified.message()).unwrap();
            client.renew_nonce(&mut rng).unwrap();
            let client_key =
                KemBasedMacKey::from_message(&client_sk, &genp, &algorithms()).unwrap();
            let request = PKIMessageBuilder::new(
                client.header(Pvno::cmp2021, null_dn(), null_dn()),
                PKIBody::pkiconf(Null),
            );
            let request = client_key.protect(&request).unwrap();
            let request = PKIMessage::from_der(&request).unwrap();
            from_client.verify(&request).unwrap();
            server.accept(&request).unwrap();

            // Neither side's messages are the other's: one sent back verifies nowhere.
            assert_mac_refused(from_server.verify(&request));
            assert_mac_refused(from_client.verify(&genp));
        });
    });
}

fn assert_mac_refused<T: core::fmt::Debug>(result: Result<T, CMPError>) {
    assert!(matches!(result, Err(CMPError::MAC(MACError::VerificationFailed))), "{result:?}");
}

/// The ciphertext of a verifier over `toy`, in the general information of a message in `TXID`.
fn exchange<const N: usize>(
    toy: &Toy<N>,
) -> (KemBasedMacVerifier<KeyMaterial<N>, &'static str>, Vec<u8>) {
    let mut scratch = Vec::new();
    let (verifier, info) =
        KemBasedMacVerifier::new_vec_backed(&mut rng(), toy, "toy", &TXID, &mut scratch).unwrap();
    let message = message_with(&[info], &TXID);
    (verifier, message)
}

fn message_with(info: &[InfoTypeAndValue<'_>], transaction_id: &[u8]) -> Vec<u8> {
    PKIMessageBuilder::new(header(transaction_id).with_general_info(info), PKIBody::pkiconf(Null))
        .encode()
        .unwrap()
}

fn pkiconf(transaction_id: &[u8]) -> PKIMessageBuilder<'_> {
    PKIMessageBuilder::new(header(transaction_id), PKIBody::pkiconf(Null))
}

struct Vector {
    kem: u16,
    hkdf: String,
    hmac: String,
    context: Option<Vec<u8>>,
    seed: Vec<u8>,
    ss: Vec<u8>,
    genp: Vec<u8>,
    message: Vec<u8>,
}

fn vectors() -> Vec<Vector> {
    let lines = include_str!("kem_mac_vectors.txt").lines().filter(|line| !line.starts_with('#'));
    let vectors: Vec<_> = lines
        .map(|line| {
            let f: Vec<_> = line.split('|').collect();
            let octets = |i: usize| hex::decode(f[i]).unwrap();
            Vector {
                kem: f[0].parse().unwrap(),
                hkdf: f[1].into(),
                hmac: f[2].into(),
                context: (f[3] != "-").then(|| octets(3)),
                seed: octets(4),
                ss: octets(5),
                genp: octets(6),
                message: octets(7),
            }
        })
        .collect();
    assert_eq!(vectors.len(), 6);
    assert_eq!(vectors.iter().filter(|v| v.context.as_deref() == Some(&[])).count(), 1);
    vectors
}

/// Another program's keys, context strings and MACs, with OpenSSL's ciphertexts: the message made
/// here is that program's to the octet, and that program's verifies.
#[test]
fn another_programs_vectors() {
    for v in vectors() {
        let key: Box<dyn KEMPrivateKey> = {
            let mut seed = KeyMaterial::<64>::new();
            do_hazardous_operations(&mut seed, |seed| {
                seed.set_bytes_as_type(&v.seed, KeyType::Seed)?;
                seed.set_security_strength(SecurityStrength::_256bit)
            })
            .unwrap();
            match v.kem {
                512 => Box::new(MLKEM512PrivateKey::from_seed(&seed).unwrap().1),
                768 => Box::new(MLKEM768PrivateKey::from_seed(&seed).unwrap().1),
                _ => Box::new(MLKEM1024PrivateKey::from_seed(&seed).unwrap().1),
            }
        };
        let algorithms = match (v.hkdf.as_str(), v.hmac.as_str()) {
            ("sha256", "sha256") => KemBasedMacAlgorithms::new::<SHA256, SHA256>(),
            ("sha384", "sha384") => KemBasedMacAlgorithms::new::<SHA384, SHA384>(),
            ("sha512", "sha512") => KemBasedMacAlgorithms::new::<SHA512, SHA512>(),
            ("sha512", "sha3_512") => KemBasedMacAlgorithms::new::<SHA512, SHA3_512>(),
            ("sha256", "sha224") => KemBasedMacAlgorithms::new::<SHA256, SHA224>(),
            other => panic!("{other:?}"),
        };
        let algorithms = match &v.context {
            Some(context) => algorithms.with_kem_context(context),
            None => algorithms,
        };
        let genp = PKIMessage::from_der(&v.genp).unwrap();
        let mac_key = KemBasedMacKey::from_message(&*key, &genp, &algorithms).unwrap();
        let id: Vec<u8> = (0..16).collect();
        let message = PKIMessageBuilder::new(
            header(&id).with_recip_nonce(&[0x33; 16]),
            PKIBody::pkiconf(Null),
        );
        assert_eq!(mac_key.protect(&message).unwrap(), v.message);

        let ciphertext = KemCiphertextInfo::from_message(&genp).unwrap().unwrap();
        let toy = Toy::<32>::new(v.ss.try_into().unwrap());
        assert_eq!(ciphertext.kem, key.kem_algorithm());
        let (verifier, _) =
            KemBasedMacVerifier::new_vec_backed(&mut rng(), &toy, (), &id, &mut Vec::new())
                .unwrap();
        let message = PKIMessage::from_der(&v.message).unwrap();
        verifier.verify(&message).unwrap();
    }
}

/// The device is handed the ciphertext, the hash, the whole context and a key of the length that
/// the message names, and gives no more than that key.
#[test]
fn a_device_is_asked_for_the_derived_key() {
    let toy = Toy::<32>::new([5; 32]);
    let (verifier, message) = exchange(&toy);
    let message = PKIMessage::from_der(&message).unwrap();
    let device: &dyn KEMPrivateKey = &toy;
    let algorithms = KemBasedMacAlgorithms::new::<SHA384, SHA224>().with_kem_context(b"ctx");
    let key = KemBasedMacKey::from_message(device, &message, &algorithms).unwrap();
    // SEQUENCE { SEQUENCE { "CMP-KEM" }, OCTET STRING transactionID, [0] OCTET STRING "ctx" }
    let info = [
        &hex::decode("302430090c07434d502d4b454d0410").unwrap()[..],
        &TXID,
        &hex::decode("a0050403637478").unwrap(),
    ]
    .concat();
    assert_eq!(*toy.asked.borrow(), [(toy.ct.clone(), KEMKDFHash::SHA384, info, 28)]);
    let der = key.protect(&pkiconf(&TXID)).unwrap();
    verifier.verify(&PKIMessage::from_der(&der).unwrap()).unwrap();
}

/// A device that says it derived a key and has not is no key: each is refused, as is its error,
/// and the answer is `badMessageCheck`.
#[test]
fn a_device_that_fails_gives_no_key() {
    for fault in [Fault::Nothing, Fault::Zeros, Fault::Short, Fault::Unlabelled, Fault::Error] {
        let mut toy = Toy::<32>::new([5; 32]);
        let (_, message) = exchange(&toy);
        let message = PKIMessage::from_der(&message).unwrap();
        toy.fault = fault;
        let error = KemBasedMacKey::from_message(&toy, &message, &algorithms()).unwrap_err();
        let expected = match fault {
            Fault::Short => KDFError::from(KeyMaterialError::InvalidLength).into(),
            Fault::Error => PKIXError::AlgorithmMismatch,
            _ => KDFError::from(KeyMaterialError::ActingOnZeroizedKey).into(),
        };
        assert!(matches!(&error, CMPError::Decapsulation(e) if *e == expected), "{error:?}");
        let source = core::error::Error::source(&error).unwrap();
        assert_eq!(source.downcast_ref::<PKIXError>(), Some(&expected));
        let mut bits = [0; 8];
        let PKIBody::error(content) = error_body(&error, &mut bits).unwrap() else { panic!() };
        let info = content.pki_status_info.fail_info.unwrap();
        assert!(info.has(PKIFailureInfo::badMessageCheck));
        assert!(!info.has(PKIFailureInfo::badAlg));
    }
}

/// An encapsulation that gives no shared secret makes no verifier, and a decapsulation none no key.
#[test]
fn an_empty_or_zero_shared_secret_is_none() {
    let refused = |result: Result<(), CMPError>| match result {
        Err(CMPError::PKIX(e)) => {
            assert_eq!(e, KDFError::from(KeyMaterialError::ActingOnZeroizedKey).into())
        }
        other => panic!("{other:?}"),
    };
    let mut scratch = Vec::new();
    let mut rng = rng();
    let zero = Toy::<32>::new([0; 32]);
    let made = KemBasedMacVerifier::new_vec_backed(&mut rng, &zero, (), &TXID, &mut scratch);
    refused(made.map(|_| ()));
    let empty = Toy::<0>::new([]);
    let made = KemBasedMacVerifier::new_vec_backed(&mut rng, &empty, (), &TXID, &mut scratch);
    refused(made.map(|_| ()));

    let (_, message) = exchange(&Toy::<32>::new([5; 32]));
    let message = PKIMessage::from_der(&message).unwrap();
    assert!(matches!(
        KemBasedMacKey::from_message(&zero, &message, &algorithms()),
        Err(CMPError::Decapsulation(_))
    ));
}

/// The key is for the operation the ciphertext came in, and protects no message of another.
#[test]
fn a_key_is_for_one_operation() {
    let toy = Toy::<32>::new([5; 32]);
    let (verifier, message) = exchange(&toy);
    let message = PKIMessage::from_der(&message).unwrap();
    let key = KemBasedMacKey::from_message(&toy, &message, &algorithms()).unwrap();
    let without = PKIMessageBuilder::new(
        PKIHeader::new(Pvno::cmp2021, null_dn(), null_dn()),
        PKIBody::pkiconf(Null),
    );
    for other in
        [pkiconf(&[0x12; 16]), pkiconf(&TXID[..15]), pkiconf(&[0x11; 17]), pkiconf(&[]), without]
    {
        let mut out = [0xA5; 512];
        let refused = key.protect_out(&other, &mut out);
        assert!(matches!(refused, Err(CMPError::InvalidForCreation(_))), "{refused:?}");
        assert_eq!(out, [0; 512]);
        assert!(matches!(key.protect(&other), Err(CMPError::InvalidForCreation(_))));
    }
    let mut short = [0xA5; 100];
    assert!(matches!(key.protect_out(&pkiconf(&TXID), &mut short), Err(CMPError::ASN1(_))));
    assert_eq!(short, [0; 100]);

    // The same secret, in another operation, whose identifier may begin as ours does.
    let ours = key.protect(&pkiconf(&TXID)).unwrap();
    let ours = PKIMessage::from_der(&ours).unwrap();
    verifier.verify(&ours).unwrap();
    for id in [&[0x12; 16][..], &[0x11; 17], &[0x11; 15]] {
        let (mut rng, mut scratch) = (rng(), Vec::new());
        let (other, info) =
            KemBasedMacVerifier::new_vec_backed(&mut rng, &toy, "toy", id, &mut scratch).unwrap();
        let message = message_with(&[info], id);
        let message = PKIMessage::from_der(&message).unwrap();
        let other_key = KemBasedMacKey::from_message(&toy, &message, &algorithms()).unwrap();
        let theirs = other_key.protect(&pkiconf(id)).unwrap();
        let theirs = PKIMessage::from_der(&theirs).unwrap();
        other.verify(&theirs).unwrap();
        assert_eq!(fail_info(verifier.verify(&theirs)), PKIFailureInfo::badRequest);
        assert_eq!(fail_info(other.verify(&ours)), PKIFailureInfo::badRequest);
    }
}

/// Any octet of the message changed, and the message does not verify.
#[test]
fn a_changed_message_does_not_verify() {
    let toy = Toy::<32>::new([5; 32]);
    let (verifier, message) = exchange(&toy);
    let message = PKIMessage::from_der(&message).unwrap();
    let key = KemBasedMacKey::from_message(&toy, &message, &algorithms()).unwrap();
    let der = key.protect(&pkiconf(&TXID)).unwrap();
    for at in 0..der.len() {
        for bit in [0x01, 0x80] {
            let mut changed = der.clone();
            changed[at] ^= bit;
            if let Ok(message) = PKIMessage::from_der(&changed) {
                assert!(verifier.verify(&message).is_err(), "octet {at}");
            }
        }
    }
    // The front of the MAC, down to none of it, and the MAC with an octet after it.
    let mac = der.len() - 32;
    assert_eq!(der[..2], [0x30, 0x81]);
    assert_eq!(der[mac - 5..mac], [0xA0, 35, 3, 33, 0]);
    for len in [0, 1, 16, 31, 32, 33] {
        let mut value = der[mac..].to_vec();
        value.resize(len, 0);
        let len = len as u8;
        let parts = [&der[3..mac - 5], &[0xA0, len + 3, 3, len + 1, 0], &value].concat();
        let header = match parts.len() as u8 {
            short @ 0..=127 => vec![0x30, short],
            long => vec![0x30, 0x81, long],
        };
        let changed = [header, parts].concat();
        let verified = verifier.verify(&PKIMessage::from_der(&changed).unwrap()).map(|_| ());
        if len == 32 { verified.unwrap() } else { assert_mac_refused(verified) }
    }
    // Another secret, and a key made with another KDF, MAC or context, which the message names and
    // the verifier follows.
    let (other, _) = exchange(&Toy::<32>::new([6; 32]));
    assert_mac_refused(other.verify(&PKIMessage::from_der(&der).unwrap()));
    for algorithms in [
        KemBasedMacAlgorithms::new::<SHA512, SHA3_512>(),
        KemBasedMacAlgorithms::new::<SHA256, SHA256>().with_kem_context(b""),
        KemBasedMacAlgorithms::new::<SHA384, SHA512>().with_kem_context(&[7; MAX_KEM_CONTEXT_LEN]),
    ] {
        let key = KemBasedMacKey::from_message(&toy, &message, &algorithms).unwrap();
        let der = key.protect(&pkiconf(&TXID)).unwrap();
        verifier.verify(&PKIMessage::from_der(&der).unwrap()).unwrap();
    }
}

/// `ber`, with the OCTET STRING of `contents` that `ber_of` wrote in two pieces.
fn in_pieces(ber: &[u8], contents: &[u8]) -> Vec<u8> {
    let len = contents.len() as u8;
    let whole = [&[4, 0x82, 0, len], contents].concat();
    let at = ber.windows(whole.len()).position(|w| w == whole).unwrap();
    let (a, b) = contents.split_at(1);
    let pieces = [&[0x24, 0x80, 4, 1], a, &[4, len - 1], b, &[0, 0]].concat();
    [&ber[..at], &pieces, &ber[at + whole.len()..]].concat()
}

/// A message in BER gives the key, and verifies, as its DER does: the MAC is over the DER form, and
/// what goes into the derivation is the contents of its strings. One with a string in pieces does
/// not read, no more than any other message here, and does once `definite_out` has joined it.
#[test]
fn a_message_in_ber_is_as_its_der() {
    let joined = |ber: &[u8]| {
        let mut out = vec![0; definite_len(ber.len())];
        let len = definite_out(ber, &mut out, &Config::BER, NO_IMPLICIT_STRINGS, NO_VALUES_AS_READ);
        out.truncate(len.unwrap());
        out
    };
    for context in [None, Some(&b"a context"[..]), Some(b"")] {
        let toy = Toy::<32>::new([5; 32]);
        let (verifier, in_header) = exchange(&toy);
        let algorithms = match context {
            Some(context) => algorithms().with_kem_context(context),
            None => algorithms(),
        };
        let info = KemCiphertextInfo {
            kem: AlgorithmIdentifier::new(TOY_KEM),
            ct: OctetString::new(&toy.ct),
        };
        let mut scratch = [0; 128];
        let info = [info_of(&info, &mut scratch)];
        let in_body = encode(header(&TXID), PKIBody::genp(SequenceOf::from_slice(&info)));
        let key = |message: &PKIMessage<'_>| {
            let key = KemBasedMacKey::from_message(&toy, message, &algorithms)?;
            key.protect(&pkiconf(&TXID))
        };
        let protected = key(&PKIMessage::from_der(&in_header).unwrap()).unwrap();
        let asked = toy.asked.borrow()[0].clone();

        for der in [&in_header, &in_body] {
            let ber = ber_of(der);
            assert!(PKIMessage::from_der(&ber).is_err());
            let message = PKIMessage::from_ber_with(&ber, &Config::BER).unwrap();
            assert_eq!(key(&message).unwrap(), protected);
            for string in [&TXID[..], &toy.ct] {
                let pieces = in_pieces(&ber, string);
                let read = PKIMessage::from_ber_with(&pieces, &Config::BER);
                assert!(matches!(read.and_then(|m| key(&m)), Err(CMPError::ASN1(_))));
                let whole = joined(&pieces);
                let message = PKIMessage::from_ber_with(&whole, &Config::BER).unwrap();
                assert_eq!(key(&message).unwrap(), protected);
            }
        }
        assert!(toy.asked.borrow().iter().all(|a| *a == asked));

        let ber = ber_of(&protected);
        let message = PKIMessage::from_ber_with(&ber, &Config::BER).unwrap();
        assert_ne!(message.header.raw, PKIMessage::from_der(&protected).unwrap().header.raw);
        verifier.verify(&message).unwrap();
        let mut changed = ber.clone();
        let nonce = changed.windows(16).position(|w| w == [0x22; 16]).unwrap();
        changed[nonce] ^= 1;
        assert_mac_refused(
            verifier.verify(&PKIMessage::from_ber_with(&changed, &Config::BER).unwrap()),
        );
        let strings = [Some(&TXID[..]), context.filter(|c| !c.is_empty())];
        for string in strings.into_iter().flatten() {
            let pieces = in_pieces(&ber, string);
            let read = PKIMessage::from_ber_with(&pieces, &Config::BER);
            let refused = read.and_then(|m| verifier.verify(&m).map(|_| ()));
            assert!(
                matches!(refused, Err(CMPError::ASN1(_) | CMPError::PKIX(PKIXError::ASN1(_)))),
                "{refused:?}"
            );
            let whole = joined(&pieces);
            let message = PKIMessage::from_ber_with(&whole, &Config::BER).unwrap();
            verifier.verify(&message).unwrap();
        }
    }
}

/// A message under `parameters` with the MAC that they ask for under the secret [5; 32], as the
/// key's holder could make it with other software.
fn protected_with(
    algorithm: OID<'static>,
    kdf: AlgorithmIdentifier<'_>,
    kem_context: Option<&[u8]>,
    len: u32,
    mac: AlgorithmIdentifier<'_>,
) -> Vec<u8> {
    use bouncycastle_core::key_material::KeyMaterial0;
    use bouncycastle_core::symmetric_key::{FromAnyKeyMaterial, MACGenerationKey};
    use bouncycastle_digest::hkdf::HKDF;
    use bouncycastle_digest::hmac::HMACKey;
    use bouncycastle_pkix::asn1::{Any, UTF8String};
    use bouncycastle_pkix::cmp::{KemOtherInfo, PKIFreeText};

    type Hmac<'k> = &'k dyn Fn(&[u8]) -> Vec<u8>;
    struct Given<'a, 'k>(AlgorithmIdentifier<'a>, Vec<u8>, Hmac<'k>);
    impl<'a> MACCalculator<'a> for Given<'a, '_> {
        fn algorithm_identifier(&self) -> AlgorithmIdentifier<'a> {
            self.0.clone()
        }
        fn max_mac_len(&self) -> usize {
            64
        }
        fn do_update(&mut self, data: &[u8]) {
            self.1.extend_from_slice(data);
        }
        fn do_final_out(self, out: &mut [u8]) -> Result<usize, PKIXError> {
            let value = (self.2)(&self.1);
            out[..value.len()].copy_from_slice(&value);
            Ok(value.len())
        }
    }

    let kem_context = kem_context.map(OctetString::new);
    let text = [UTF8String::new("CMP-KEM")];
    let info = encode_to_vec(&KemOtherInfo {
        static_string: PKIFreeText::from_slice(&text),
        transaction_id: OctetString::new(&TXID),
        kem_context: kem_context.clone(),
    })
    .unwrap();
    let ss = Toy::<32>::new([5; 32]).secret();
    let mut ssk = KeyMaterial::<256>::new();
    HKDF::<SHA256>::extract_and_expand_out(
        &KeyMaterial0::new(),
        &ss,
        &info,
        len as usize,
        &mut ssk,
    )
    .unwrap();
    do_hazardous_operations(&mut ssk, |ssk| ssk.set_key_type(KeyType::MACKey)).unwrap();
    let id = mac.algorithm.clone();
    let hmac = |data: &[u8]| {
        if id == ID_HMAC_WITH_SHA384 {
            HMACKey::<SHA384>::from_key_material_allow_weak(&ssk).unwrap().mac(data).to_vec()
        } else if id == ID_HMAC_WITH_SHA512 {
            HMACKey::<SHA512>::from_key_material_allow_weak(&ssk).unwrap().mac(data).to_vec()
        } else {
            HMACKey::<SHA256>::from_key_material_allow_weak(&ssk).unwrap().mac(data).to_vec()
        }
    };
    let parameters = encode_to_vec(&KemBMParameter { kdf, kem_context, len, mac }).unwrap();
    let parameters = AlgorithmParameters::Unknown(Any::from_der(&parameters).unwrap());
    let algorithm = AlgorithmIdentifier { algorithm, parameters: Some(parameters) };
    pkiconf(&TXID).protect_mac(Given(algorithm, Vec::new(), &hmac)).unwrap()
}

/// What the parameters may be: each message here has the right MAC for them.
#[test]
fn parameters_out_of_bounds_are_refused() {
    let (verifier, _) = exchange(&Toy::<32>::new([5; 32]));
    let hkdf = || AlgorithmIdentifier::new(operator_oid::ID_ALG_HKDF_WITH_SHA256);
    let hmac = || AlgorithmIdentifier::new(ID_HMAC_WITH_SHA256);
    let null = |algorithm| AlgorithmIdentifier {
        algorithm,
        parameters: Some(AlgorithmParameters::Null(Null)),
    };
    let verify = |context: Option<&[u8]>, kdf, len, mac| {
        let der = protected_with(oid::ID_KEM_BASED_MAC, kdf, context, len, mac);
        verifier.verify(&PKIMessage::from_der(&der).unwrap()).map(|_| ())
    };
    // Absent and NULL parameters of the HMAC, every length from its output to the limit.
    for len in [32, 33, 64, 128] {
        verify(None, hkdf(), len, hmac()).unwrap();
        verify(Some(b"c"), hkdf(), len, null(ID_HMAC_WITH_SHA256)).unwrap();
    }
    assert_eq!(MAX_KEM_MAC_KEY_LEN, 128);
    // 32 octets will do for an HMAC with a longer output.
    for id in [ID_HMAC_WITH_SHA384, ID_HMAC_WITH_SHA512] {
        verify(None, hkdf(), 32, null(id.clone())).unwrap();
        let refused = verify(None, hkdf(), 31, null(id));
        assert!(matches!(refused, Err(CMPError::PKIX(PKIXError::NotAcceptedByPolicy))));
    }
    for len in [1, 16, 31, 129, 256] {
        let refused = verify(None, hkdf(), len, hmac());
        assert!(matches!(refused, Err(CMPError::PKIX(PKIXError::NotAcceptedByPolicy))), "{len}");
    }
    verify(Some(&[1; MAX_KEM_CONTEXT_LEN]), hkdf(), 32, hmac()).unwrap();
    let refused = verify(Some(&[1; MAX_KEM_CONTEXT_LEN + 1]), hkdf(), 32, hmac());
    assert!(matches!(refused, Err(CMPError::PKIX(PKIXError::NotAcceptedByPolicy))));
    // HKDF's parameters "SHALL be absent"; PBKDF2, KMAC and a MAC as a KDF are not served.
    let kmac256 = new_oid!("2.16.840.1.101.3.4.2.20");
    for (kdf, mac) in [
        (null(operator_oid::ID_ALG_HKDF_WITH_SHA256), hmac()),
        (null(new_oid!("1.2.840.113549.1.5.12")), hmac()),
        (hmac(), hmac()),
        (hkdf(), AlgorithmIdentifier::new(kmac256)),
        (hkdf(), hkdf()),
    ] {
        let refused = verify(None, kdf, 32, mac);
        assert!(matches!(refused, Err(CMPError::PKIX(PKIXError::AlgorithmMismatch))));
    }
}

/// HMAC-SHA-224 takes a key of its 28 octets and no fewer.
#[test]
fn hmac_sha224_takes_28_octets() {
    let toy = Toy::<32>::new([5; 32]);
    let (verifier, message) = exchange(&toy);
    let message = PKIMessage::from_der(&message).unwrap();
    let algorithms = KemBasedMacAlgorithms::new::<SHA256, SHA224>();
    let key = KemBasedMacKey::from_message(&toy, &message, &algorithms).unwrap();
    let der = key.protect(&pkiconf(&TXID)).unwrap();
    verifier.verify(&PKIMessage::from_der(&der).unwrap()).unwrap();
    // 28 becomes 27 in the parameters: refused before any MAC.
    let at = der.windows(3).position(|w| w == [2, 1, 28]).unwrap();
    let mut changed = der;
    changed[at + 2] = 27;
    let refused = verifier.verify(&PKIMessage::from_der(&changed).unwrap()).map(|_| ());
    assert!(matches!(refused, Err(CMPError::PKIX(PKIXError::NotAcceptedByPolicy))));
}

/// Another kind of protection, or none, is not taken for this one, nor this one for another.
#[test]
fn kinds_of_protection_are_kept_apart() {
    let toy = Toy::<32>::new([5; 32]);
    let (verifier, message) = exchange(&toy);
    assert!(matches!(
        verifier.verify(&PKIMessage::from_der(&message).unwrap()),
        Err(CMPError::NotProtected)
    ));
    // Without protection it is that first, whatever else it is.
    let other = PKIHeader {
        protection_alg: Some(AlgorithmIdentifier::new(ID_HMAC_WITH_SHA256)),
        ..header(&[1])
    };
    let other = encode(other, PKIBody::pkiconf(Null));
    let other = PKIMessage::from_der(&other).unwrap();
    assert!(matches!(verifier.verify(&other), Err(CMPError::NotProtected)));
    let (pk, sk) = Signer::generate(&mut rng()).unwrap();
    let password = Password::from_bytes(b"a shared secret").unwrap();
    let mut scratch = [0; 128];
    let pbm = PasswordBasedMACCalculator::<SHA256>::new(&password, &[9; 16], 1000, &mut scratch);
    let signed = pkiconf(&TXID).sign(KeySigner::new(&sk, &mut rng()).unwrap()).unwrap();
    let with_pbm = pkiconf(&TXID).protect_mac(pbm.unwrap()).unwrap();
    for der in [&signed, &with_pbm] {
        let refused = verifier.verify(&PKIMessage::from_der(der).unwrap()).map(|_| ());
        assert_eq!(fail_info(refused), PKIFailureInfo::wrongIntegrity);
    }
    // The parameters and the MAC of this kind, under another name.
    let der = protected_with(
        new_oid!("1.3.6.1.4.1.22554.999.8"),
        AlgorithmIdentifier::new(operator_oid::ID_ALG_HKDF_WITH_SHA256),
        None,
        32,
        AlgorithmIdentifier::new(ID_HMAC_WITH_SHA256),
    );
    let refused = verifier.verify(&PKIMessage::from_der(&der).unwrap()).map(|_| ());
    assert_eq!(fail_info(refused), PKIFailureInfo::wrongIntegrity);

    let message = PKIMessage::from_der(&message).unwrap();
    let key = KemBasedMacKey::from_message(&toy, &message, &algorithms()).unwrap();
    let der = key.protect(&pkiconf(&TXID)).unwrap();
    let ours = PKIMessage::from_der(&der).unwrap();
    assert!(ours.verify_signature(&KeyVerifierProvider::new(&pk)).is_err());
    assert!(ours.verify_mac(&PasswordMACVerifierProvider::new(&password)).is_err());
}

fn info_of<'s>(info: &KemCiphertextInfo<'_>, scratch: &'s mut [u8]) -> InfoTypeAndValue<'s> {
    InfoTypeAndValue::with_value(oid::ID_IT_KEM_CIPHERTEXT_INFO, info, scratch).unwrap()
}

fn encode(header: PKIHeader<'_>, body: PKIBody<'_>) -> Vec<u8> {
    PKIMessageBuilder::new(header, body).encode().unwrap()
}

/// The ciphertext is one, of the key's KEM, in a message with a transactionID.
#[test]
fn a_ciphertext_that_is_not_one() {
    let toy = Toy::<32>::new([5; 32]);
    let info =
        KemCiphertextInfo { kem: AlgorithmIdentifier::new(TOY_KEM), ct: OctetString::new(&toy.ct) };
    let (mut a, mut b) = ([0; 128], [0; 128]);
    let id = oid::ID_IT_KEM_CIPHERTEXT_INFO;
    let one = info_of(&info, &mut a);
    let key = |der: &[u8]| {
        KemBasedMacKey::from_message(&toy, &PKIMessage::from_der(der).unwrap(), &algorithms())
            .map(|_| ())
    };
    key(&message_with(from_ref(&one), &TXID)).unwrap();
    key(&message_with(&[kem_ciphertext_request(), one.clone()], &TXID)).unwrap();
    for both in [[kem_ciphertext_request(), one.clone()], [one.clone(), kem_ciphertext_request()]] {
        let der = message_with(&both, &TXID);
        let message = PKIMessage::from_der(&der).unwrap();
        assert!(KemCiphertextInfo::is_requested_by(&message).unwrap());
        assert!(KemCiphertextInfo::from_message(&message).unwrap().is_some());
    }
    let none = [InfoTypeAndValue::new(oid::ID_IT_CA_CERTS)];
    for missing in [&none[..], &[kem_ciphertext_request()]] {
        assert_eq!(fail_info(key(&message_with(missing, &TXID))), PKIFailureInfo::wrongIntegrity);
    }
    // Two: in one place, and one in each.
    let two = [one.clone(), one.clone()];
    assert_eq!(fail_info(key(&message_with(&two, &TXID))), PKIFailureInfo::badDataFormat);
    let both = PKIMessageBuilder::new(
        header(&TXID).with_general_info(&two[..1]),
        PKIBody::genp(SequenceOf::from_slice(&two[..1])),
    );
    assert_eq!(fail_info(key(&both.encode().unwrap())), PKIFailureInfo::badDataFormat);
    // Another type with the syntax, and the type with another.
    let other = InfoTypeAndValue { info_type: oid::ID_IT_CA_CERTS, ..one.clone() };
    assert_eq!(fail_info(key(&message_with(&[other], &TXID))), PKIFailureInfo::wrongIntegrity);
    let garbage = InfoTypeAndValue::with_value(id.clone(), &Null, &mut b).unwrap();
    assert!(matches!(key(&message_with(&[garbage], &TXID)), Err(CMPError::ASN1(_))));

    // Another KEM, and the KEM with parameters: the device is not asked.
    let asked = toy.asked.borrow().len();
    for kem in [
        AlgorithmIdentifier::new(new_oid!("1.3.6.1.4.1.22554.999.9")),
        AlgorithmIdentifier {
            algorithm: TOY_KEM,
            parameters: Some(AlgorithmParameters::Null(Null)),
        },
    ] {
        let mut scratch = [0; 128];
        let info = KemCiphertextInfo { kem, ct: info.ct.clone() };
        let info = info_of(&info, &mut scratch);
        let refused = key(&message_with(&[info], &TXID));
        assert!(matches!(refused, Err(CMPError::PKIX(PKIXError::AlgorithmMismatch))));
    }
    // The transactionID: absent, empty, and too long.
    let absent = PKIMessageBuilder::new(
        PKIHeader::new(Pvno::cmp2021, null_dn(), null_dn()).with_general_info(&two[..1]),
        PKIBody::pkiconf(Null),
    );
    for der in
        [absent.encode().unwrap(), message_with(&two[..1], &[]), message_with(&two[..1], &[1; 65])]
    {
        assert_eq!(fail_info(key(&der)), PKIFailureInfo::badDataFormat);
    }
    assert_eq!(toy.asked.borrow().len(), asked);
    key(&message_with(&two[..1], &[1; 64])).unwrap();

    let message = message_with(&two[..1], &TXID);
    let message = PKIMessage::from_der(&message).unwrap();
    let long = [0; MAX_KEM_CONTEXT_LEN + 1];
    let long = algorithms().with_kem_context(&long);
    assert!(matches!(
        KemBasedMacKey::from_message(&toy, &message, &long),
        Err(CMPError::InvalidForCreation(_))
    ));
}

/// ML-KEM refuses a ciphertext of another length, and rejects any other implicitly: the key it
/// gives verifies nowhere.
#[test]
fn a_ciphertext_an_attacker_chose() {
    let mut rng = rng();
    let (pk, sk) = MLKEM768PrivateKey::generate(&mut rng).unwrap();
    let mut scratch = Vec::new();
    let (verifier, info) =
        KemBasedMacVerifier::new_vec_backed(&mut rng, &pk, (), &TXID, &mut scratch).unwrap();
    let good: KemCiphertextInfo<'_> = info.value_as().unwrap().unwrap();
    let with = |ct: &[u8]| {
        let mut scratch = vec![0; 2048];
        let info = KemCiphertextInfo { kem: good.kem.clone(), ct: OctetString::new(ct) };
        let info =
            InfoTypeAndValue::with_value(oid::ID_IT_KEM_CIPHERTEXT_INFO, &info, &mut scratch)
                .unwrap();
        let der = message_with(&[info], &TXID);
        KemBasedMacKey::from_message(&sk, &PKIMessage::from_der(&der).unwrap(), &algorithms())
    };
    let ct = good.ct.as_bytes();
    let verify = |key: KemBasedMacKey| {
        let der = key.protect(&pkiconf(&TXID)).unwrap();
        verifier.verify(&PKIMessage::from_der(&der).unwrap()).map(|_| ())
    };
    verify(with(ct).unwrap()).unwrap();
    let mut changed = ct.to_vec();
    changed[700] ^= 1;
    assert_mac_refused(verify(with(&changed).unwrap()));
    for ct in [&[][..], &ct[..1087], &[ct, &[0]].concat()] {
        assert!(matches!(with(ct), Err(CMPError::Decapsulation(_))));
    }
}

/// A server keeps the verifier it made for a validated path until the client's next message, when
/// the message that the certificate came in, and the path, are gone.
#[test]
fn a_verifier_is_kept_with_a_copy_of_the_certificate() {
    let mut rng = rng();
    let (_, ca_sk, ca_der) = ca();
    let (pk, sk) = MLKEM768PrivateKey::generate(&mut rng).unwrap();
    let mut scratch = Vec::new();
    let mut ciphertext = None;
    let verifier: KemBasedMacVerifier<_, Vec<u8>> = {
        let usage = Some(KeyUsage::keyEncipherment);
        let der = certificate(("client", &pk), ("CA", &ca_sk), usage);
        let end = Certificate::from_der(&der).unwrap();
        let mut kept = None;
        with_validated(&end, &ca_der, |path| {
            let (verifier, info) = KemBasedMacVerifier::for_certificate_vec_backed::<
                MLKEM768PublicKey,
            >(&mut rng, path, &TXID, &mut scratch)
            .unwrap();
            let info = [info];
            ciphertext = Some(message_with(&info, &TXID));
            let copy = verifier.holder().encode().unwrap();
            kept = Some(verifier.with_holder(copy));
        });
        kept.unwrap()
    };
    let genp = ciphertext.unwrap();
    let genp = PKIMessage::from_der(&genp).unwrap();
    let key = KemBasedMacKey::from_message(&sk, &genp, &algorithms()).unwrap();

    let holder = Certificate::from_der(verifier.holder()).unwrap();
    let header = |id| {
        PKIHeader::new(
            Pvno::cmp2021,
            GeneralName::DirectoryName(holder.subject().clone()),
            null_dn(),
        )
        .with_transaction_id(id)
    };
    let next = key.protect(&PKIMessageBuilder::new(header(&TXID), PKIBody::pkiconf(Null))).unwrap();
    let next = PKIMessage::from_der(&next).unwrap();
    let verified = verifier.verify(&next).unwrap();
    assert_eq!(verified.holder(), verifier.holder());
    verified.message().check_header_names(&holder).unwrap();
    // One who is not the holder, in the same operation and with the key.
    let unnamed = key.protect(&pkiconf(&TXID)).unwrap();
    let unnamed = PKIMessage::from_der(&unnamed).unwrap();
    assert!(verifier.verify(&unnamed).unwrap().message().check_header_names(&holder).is_err());

    // Another operation's message, whose sender has a key for that one.
    let id = [0x77; 16];
    let (other, info) =
        KemBasedMacVerifier::new_vec_backed(&mut rng, &pk, "other", &id, &mut scratch).unwrap();
    let info = [info];
    let genp = message_with(&info, &id);
    let key =
        KemBasedMacKey::from_message(&sk, &PKIMessage::from_der(&genp).unwrap(), &algorithms())
            .unwrap();
    let theirs = key.protect(&pkiconf(&id)).unwrap();
    let theirs = PKIMessage::from_der(&theirs).unwrap();
    assert_eq!(fail_info(verifier.verify(&theirs)), PKIFailureInfo::badRequest);

    // The operation and the secret stay, and only the holder is another.
    let renamed = other.with_holder("renamed");
    assert_eq!(*renamed.verify(&theirs).unwrap().holder(), "renamed");
    let shown = format!("{renamed:?}");
    assert!(shown.contains("renamed") && !shown.contains("other"), "{shown}");
    assert!(!shown.contains("secret") && shown.ends_with(".. }"), "{shown}");
}

/// What makes a verifier, and what does not.
#[test]
fn a_verifier_is_for_an_authentic_key() {
    let mut rng = rng();
    let (_, ca_sk, ca_der) = ca();
    let (pk, _) = MLKEM768PrivateKey::generate(&mut rng).unwrap();
    let mut scratch = Vec::new();
    for usage in [None, Some(KeyUsage::keyEncipherment)] {
        let der = certificate(("server", &pk), ("CA", &ca_sk), usage);
        let end = Certificate::from_der(&der).unwrap();
        with_validated(&end, &ca_der, |path| {
            let made = KemBasedMacVerifier::for_certificate_vec_backed::<MLKEM768PublicKey>(
                &mut rng, path, &TXID, &mut scratch,
            )
            .unwrap();
            let copy = made.0.holder().encode().unwrap();
            assert_eq!(*made.0.with_holder(copy).holder(), der);
            // A certificate for a key of another KEM.
            let mut short = [0; 8];
            assert!(
                KemBasedMacVerifier::for_certificate::<MLKEM512PublicKey>(
                    &mut rng, path, &TXID, &mut short,
                )
                .is_err()
            );
        });
        // A path that nothing validated.
        let claimed = CertPath::from_certificate(&end);
        let made = KemBasedMacVerifier::for_certificate_vec_backed::<MLKEM768PublicKey>(
            &mut rng, &claimed, &TXID, &mut scratch,
        );
        assert!(matches!(made, Err(CMPError::PKIX(PKIXError::NotAcceptedByPolicy))));
    }
    // An ML-KEM key's certificate with any other key usage has no validated path (RFC 9935
    // Section 5), with keyEncipherment beside it or without.
    for usage in [KeyUsage::digitalSignature, KeyUsage::keyEncipherment | KeyUsage::keyAgreement] {
        let der = certificate(("server", &pk), ("CA", &ca_sk), Some(usage));
        let end = Certificate::from_der(&der).unwrap();
        let error = validate(&end, &ca_der, |_| ()).unwrap_err();
        assert_eq!(*error.reason(), CertPathReason::KeyUsageNotForKey);
    }
    // One whose path validates and whose key usage has no keyEncipherment is refused for that.
    let (signs, _) = Signer::generate(&mut rng).unwrap();
    let der = certificate(("server", &signs), ("CA", &ca_sk), Some(KeyUsage::digitalSignature));
    with_validated(&Certificate::from_der(&der).unwrap(), &ca_der, |path| {
        let made = KemBasedMacVerifier::for_certificate_vec_backed::<MLKEM768PublicKey>(
            &mut rng, path, &TXID, &mut scratch,
        );
        assert!(matches!(made, Err(CMPError::PKIX(PKIXError::NotAcceptedByPolicy))));
    });

    for id in [&[][..], &[1; 65]] {
        let made = KemBasedMacVerifier::new_vec_backed(&mut rng, &pk, (), id, &mut scratch);
        assert_eq!(fail_info(made.map(|_| ())), PKIFailureInfo::badDataFormat);
    }
    for len in [0, 1087, 1088, 2 * 1088] {
        let mut short = vec![0; len];
        let made = KemBasedMacVerifier::new(&mut rng, &pk, (), &TXID, &mut short);
        assert!(
            matches!(&made, Err(CMPError::ASN1(e))
                if matches!(e.kind(), ErrorKind::InsufficientSize { .. })),
            "{len}"
        );
    }
    let mut exact = [0; kem_ciphertext_scratch_len(1088)];
    KemBasedMacVerifier::new(&mut rng, &pk, (), &TXID, &mut exact).unwrap();
    assert!(KemBasedMacVerifier::new(&mut FailingRNG, &pk, (), &TXID, &mut exact).is_err());
}

/// The unprotected messages that a transaction takes: a genm that asks for a ciphertext, and the
/// genp that answers it, and nothing beside either.
#[test]
fn what_a_transaction_takes_unprotected() {
    let mut rng = rng();
    let toy = Toy::<32>::new([5; 32]);
    let client = Transaction::start(&mut rng).unwrap();
    let mut scratch = Vec::new();
    let (_, ciphertext) = KemBasedMacVerifier::new_vec_backed(
        &mut rng,
        &toy,
        (),
        client.transaction_id(),
        &mut scratch,
    )
    .unwrap();
    let ask = kem_ciphertext_request();
    let other = InfoTypeAndValue::new(oid::ID_IT_CA_CERTS);
    let client_header = || client.header(Pvno::cmp2021, null_dn(), null_dn());
    let genm = |info: &[InfoTypeAndValue<'_>]| {
        encode(client_header(), PKIBody::genm(SequenceOf::from_slice(info)))
    };
    let mut accept_rng = self::rng();
    let mut accept = |der: &[u8]| {
        Transaction::accept_kem_request(&PKIMessage::from_der(der).unwrap(), &mut accept_rng)
    };

    let server = accept(&genm(from_ref(&ask))).unwrap();
    assert_eq!(server.transaction_id(), client.transaction_id());
    for refused in [
        genm(&[]),
        genm(from_ref(&other)),
        genm(&[ask.clone(), other.clone()]),
        genm(&[other.clone(), ask.clone()]),
        genm(&[ask.clone(), ask.clone()]),
        encode(client_header(), PKIBody::genp(SequenceOf::from_slice(from_ref(&ask)))),
        encode(client_header().with_general_info(from_ref(&ask)), PKIBody::pkiconf(Null)),
    ] {
        assert_eq!(fail_info(accept(&refused)), PKIFailureInfo::badMessageCheck);
    }
    assert_eq!(fail_info(accept(&genm(from_ref(&ciphertext)))), PKIFailureInfo::badRequest);
    let no_nonce = PKIHeader::new(Pvno::cmp2021, null_dn(), null_dn()).with_transaction_id(&TXID);
    let no_nonce = encode(no_nonce, PKIBody::genm(SequenceOf::from_slice(from_ref(&ask))));
    assert_eq!(fail_info(accept(&no_nonce)), PKIFailureInfo::badSenderNonce);
    let old = PKIHeader { pvno: Pvno::cmp1999, ..client_header() };
    let old = encode(old, PKIBody::genm(SequenceOf::from_slice(from_ref(&ask))));
    assert_eq!(fail_info(accept(&old)), PKIFailureInfo::unsupportedVersion);
    // Protected, and so to be verified.
    let (_, sk) = Signer::generate(&mut rng).unwrap();
    let asked = [ask.clone()];
    let signed =
        PKIMessageBuilder::new(client_header(), PKIBody::genm(SequenceOf::from_slice(&asked)))
            .sign(KeySigner::new(&sk, &mut rng).unwrap())
            .unwrap();
    assert_eq!(fail_info(accept(&signed)), PKIFailureInfo::badRequest);

    let server_header = || server.header(Pvno::cmp2021, null_dn(), null_dn());
    let genp = |header: PKIHeader<'_>, info: &[InfoTypeAndValue<'_>]| {
        encode(header, PKIBody::genp(SequenceOf::from_slice(info)))
    };
    let take = |der: &[u8]| {
        let mut client = client.clone();
        client.accept_kem_ciphertext(&PKIMessage::from_der(der).unwrap()).map(|()| client)
    };
    let good = genp(server_header(), from_ref(&ciphertext));
    let mut taken = take(&good).unwrap();
    // The next header answers the server's nonce, and the genp is not taken again.
    assert_eq!(
        taken.header(Pvno::cmp2021, null_dn(), null_dn()).recip_nonce,
        server_header().sender_nonce
    );
    let again = taken.accept_kem_ciphertext(&PKIMessage::from_der(&good).unwrap());
    assert_eq!(fail_info(again), PKIFailureInfo::badRequest);

    for refused in [
        genp(server_header(), &[]),
        genp(server_header(), from_ref(&other)),
        genp(server_header(), &[ciphertext.clone(), other.clone()]),
        encode(server_header(), PKIBody::genm(SequenceOf::from_slice(from_ref(&ciphertext)))),
        encode(server_header().with_general_info(from_ref(&ciphertext)), PKIBody::pkiconf(Null)),
    ] {
        assert_eq!(fail_info(take(&refused)), PKIFailureInfo::badMessageCheck);
    }
    let info = from_ref(&ciphertext);
    assert_eq!(fail_info(take(&genp(server_header(), &[ask]))), PKIFailureInfo::badDataFormat);
    for (header, bit) in [
        (server_header().with_transaction_id(&TXID), PKIFailureInfo::badRequest),
        (server_header().with_recip_nonce(&[1; 16]), PKIFailureInfo::badRecipientNonce),
        (PKIHeader { pvno: Pvno::cmp1999, ..server_header() }, PKIFailureInfo::unsupportedVersion),
    ] {
        assert_eq!(fail_info(take(&genp(header, info))), bit);
    }
}

/// The work on a message is in proportion to it: the secret is used once however many entries
/// come before the ciphertext, and a message with a thousand ciphertexts is refused at the second.
#[test]
fn hostile_sizes() {
    let toy = Toy::<32>::new([5; 32]);
    let info =
        KemCiphertextInfo { kem: AlgorithmIdentifier::new(TOY_KEM), ct: OctetString::new(&toy.ct) };
    let mut scratch = [0; 128];
    let one =
        InfoTypeAndValue::with_value(oid::ID_IT_KEM_CIPHERTEXT_INFO, &info, &mut scratch).unwrap();
    let mut many = vec![InfoTypeAndValue::new(oid::ID_IT_CA_CERTS); 20_000];
    many.push(one.clone());
    let der = message_with(&many, &TXID);
    let message = PKIMessage::from_der(&der).unwrap();
    KemBasedMacKey::from_message(&toy, &message, &algorithms()).unwrap();
    assert_eq!(toy.asked.borrow().len(), 1);
    let der = message_with(&vec![one; 1000], &TXID);
    let message = PKIMessage::from_der(&der).unwrap();
    let refused = KemBasedMacKey::from_message(&toy, &message, &algorithms());
    assert_eq!(fail_info(refused), PKIFailureInfo::badDataFormat);
    assert_eq!(toy.asked.borrow().len(), 1);
}

/// Nothing secret is printed.
#[test]
fn debug_has_no_secret() {
    let toy = Toy::<32>::new([5; 32]);
    let (verifier, message) = exchange(&toy);
    let message = PKIMessage::from_der(&message).unwrap();
    let key = KemBasedMacKey::from_message(&toy, &message, &algorithms()).unwrap();
    let id = format!("{TXID:?}");
    assert_eq!(format!("{key:?}"), format!("KemBasedMacKey {{ transaction_id: {id}, .. }}"));
    assert_eq!(
        format!("{verifier:?}"),
        format!("KemBasedMacVerifier {{ transaction_id: {id}, holder: \"toy\", .. }}")
    );
}

/// The lines `CmpKemInterop.java` prints, or `None` without `BC_JAVA_CLASSPATH`, which names
/// bc-java's provider, util and pkix jars.
fn bc_java(args: &[&str]) -> Option<Vec<String>> {
    let Ok(classpath) = std::env::var("BC_JAVA_CLASSPATH") else {
        eprintln!("BC_JAVA_CLASSPATH not set; skipping the bc-java cross-check");
        return None;
    };
    let source = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/bc_java/CmpKemInterop.java");
    let output =
        Command::new("java").args(["-cp", &classpath, source]).args(args).output().expect("java");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    Some(String::from_utf8(output.stdout).unwrap().lines().map(str::to_string).collect())
}

/// bc-java's ML-KEM, HKDF, HMAC and CMP messages on the other side, each way: it encapsulates and
/// verifies a message protected here, and it decapsulates and protects one that verifies here.
fn with_bc_java<S, P>()
where
    S: KEMPrivateKey
        + ExportablePrivateKey
        + KeyPairGenerator<PublicKey = P, Error: core::fmt::Debug>,
    P: KEMPublicKey + SubjectPublicKey,
{
    let (pk, sk) = S::generate(&mut rng()).unwrap();
    let mut scratch = Vec::new();
    let spki = encode_to_vec(&pk.to_spki_vec_backed(&mut scratch).unwrap()).unwrap();
    let id = hex::encode(TXID);
    let Some(made) = bc_java(&["encapsulate", &hex::encode(&spki), &id]) else { return };
    let genp = hex::decode(&made[0]).unwrap();
    let genp = PKIMessage::from_der(&genp).unwrap();
    for algorithms in [algorithms(), KemBasedMacAlgorithms::new::<SHA256, SHA512>()] {
        let key = KemBasedMacKey::from_message(&sk, &genp, &algorithms).unwrap();
        let mut der = key.protect(&pkiconf(&TXID)).unwrap();
        assert_eq!(bc_java(&["verify", &made[1], &hex::encode(&der)]).unwrap(), ["valid"]);
        *der.last_mut().unwrap() ^= 1;
        assert_eq!(bc_java(&["verify", &made[1], &hex::encode(&der)]).unwrap(), ["invalid"]);
    }

    let mut scratch = Vec::new();
    let (verifier, info) =
        KemBasedMacVerifier::new_vec_backed(&mut rng(), &pk, (), &TXID, &mut scratch).unwrap();
    let request = hex::encode(message_with(&[info], &TXID));
    let mut scratch = vec![0; S::PRIVATE_KEY_INFO_SCRATCH_LEN];
    let info = encode_to_vec(&sk.to_private_key_info(&mut scratch).unwrap()).unwrap();
    for (hash, mac) in [("SHA-256", "SHA-256"), ("SHA-512", "SHA-512")] {
        let made = bc_java(&["protect", &hex::encode(&info), &request, hash, mac]).unwrap();
        let der = hex::decode(&made[0]).unwrap();
        verifier.verify(&PKIMessage::from_der(&der).unwrap()).unwrap();
        let (other, _) =
            KemBasedMacVerifier::new_vec_backed(&mut rng(), &pk, (), &TXID, &mut Vec::new())
                .unwrap();
        assert_mac_refused(other.verify(&PKIMessage::from_der(&der).unwrap()));
    }
}

#[test]
fn bc_java_on_the_other_side() {
    with_bc_java::<MLKEM512PrivateKey, MLKEM512PublicKey>();
    with_bc_java::<MLKEM768PrivateKey, MLKEM768PublicKey>();
}
