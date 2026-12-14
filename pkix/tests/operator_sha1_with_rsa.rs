//! RSASSA-PKCS1-v1_5 over SHA-1, which an [`AnyKeyVerifierProvider`] verifies only under
//! [`VerifierPolicy::allow_sha1_with_rsa`]: certificates and CMS signers made here with a
//! hand-written signer over modexp's hazmat hash wrapper, since nothing in `pkix` signs
//! with SHA-1.
#![cfg(all(feature = "rsa", feature = "ecdsa"))]

use core::marker::PhantomData;

use bouncycastle_core::hazmat::WithoutCollisionResistance;
use bouncycastle_core::signature_key::DeterministicOneShotSigningKey;
use bouncycastle_core::traits::{AlgorithmOID, HashAlgParams, HashOneShot, KeyPairGenerator};
use bouncycastle_digest::sha1::SHA1;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
use bouncycastle_modexp::rsa::rsa_2048::{RSA2048_PKCS1_v1_5_SHA256, SIG_LEN};
use bouncycastle_modexp::rsa::{RSA2048, RSAPrivateKey, RSASSA_PKCS1_v1_5};
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{Int, Null, OctetString, UTF8String};
use bouncycastle_pkix::cms::{CMSError, ContentInfo, SignedDataBuilder, SignerIdentifier};
use bouncycastle_pkix::operator::oid::{ID_SHA1, ID_SHA256};
use bouncycastle_pkix::operator::{
    AnyKeyVerifierProvider, ContentSigner, ContentVerifierProvider, VerifierPolicy,
};
use bouncycastle_pkix::x509::algorithms::{
    SubjectPublicKey, rsa_public_key_out, rsa_subject_public_key_info,
};
use bouncycastle_pkix::x509::{
    AlgorithmIdentifier, AlgorithmParameters, AttributeTypeAndValue, AttributeValue, Certificate,
    Name, SubjectPublicKeyInfo, TBSCertificate, Time, Validity, oid, sign_tbs_certificate_out,
};
use bouncycastle_rng::DefaultRNG;

type Sha256Rsa = RSA2048_PKCS1_v1_5_SHA256;
type Sha1Rsa = RSASSA_PKCS1_v1_5<RSA2048, WithoutCollisionResistance<SHA1>>;

/// A signer that names `algorithm`, digests content with `H` and signs with `sign`.
struct Handmade<'a, H> {
    algorithm: AlgorithmIdentifier<'static>,
    sign: &'a dyn Fn(&[u8]) -> [u8; SIG_LEN],
    data: Vec<u8>,
    _digest: PhantomData<H>,
}

impl<'a, H> Handmade<'a, H> {
    fn new(
        algorithm: AlgorithmIdentifier<'static>,
        sign: &'a dyn Fn(&[u8]) -> [u8; SIG_LEN],
    ) -> Self {
        Handmade { algorithm, sign, data: Vec::new(), _digest: PhantomData }
    }
}

impl<H: HashOneShot + HashAlgParams + AlgorithmOID> ContentSigner for Handmade<'_, H> {
    fn digest_algorithm_identifier(&self) -> Result<AlgorithmIdentifier<'static>, PKIXError> {
        bouncycastle_pkix::operator::digest_identifier::<H>()
    }

    fn content_digest_out(
        &self,
        content: &[u8],
        out: &mut [u8; bouncycastle_pkix::operator::MAX_DIGEST_LEN],
    ) -> Result<usize, PKIXError> {
        Ok(bouncycastle_pkix::operator::digest_out::<H>(content, out))
    }

    fn algorithm_identifier(&self) -> AlgorithmIdentifier<'static> {
        self.algorithm.clone()
    }

    fn max_signature_value_len(&self) -> usize {
        SIG_LEN
    }

    fn do_update(&mut self, data: &[u8]) {
        self.data.extend_from_slice(data);
    }

    fn do_final_out(self, out: &mut [u8]) -> Result<usize, PKIXError> {
        out[..SIG_LEN].copy_from_slice(&(self.sign)(&self.data));
        Ok(SIG_LEN)
    }
}

fn with_null(algorithm: bouncycastle_pkix::asn1::OID<'static>) -> AlgorithmIdentifier<'static> {
    AlgorithmIdentifier { algorithm, parameters: Some(AlgorithmParameters::Null(Null)) }
}

/// An RSA-2048 key as its SHA-256 and SHA-1 signing forms, and its public key's DER.
struct Keys {
    sha256: RSAPrivateKey<Sha256Rsa>,
    sha1: RSAPrivateKey<Sha1Rsa>,
    public_key: Vec<u8>,
}

fn keys() -> Keys {
    let (pk, sha256) = RSAPrivateKey::<Sha256Rsa>::generate(&mut DefaultRNG::default()).unwrap();
    let sha1 = sha256.components().key::<Sha1Rsa>();
    let mut public_key = vec![0u8; SIG_LEN + 20];
    let len = rsa_public_key_out(pk.components(), &mut public_key).unwrap();
    public_key.truncate(len);
    Keys { sha256, sha1, public_key }
}

impl Keys {
    fn spki(&self) -> SubjectPublicKeyInfo<'_> {
        rsa_subject_public_key_info(&self.public_key).unwrap()
    }

    fn sign_sha1(&self) -> impl Fn(&[u8]) -> [u8; SIG_LEN] + '_ {
        |message| self.sha1.sign_deterministic(message, ()).unwrap()
    }

    fn sign_sha256(&self) -> impl Fn(&[u8]) -> [u8; SIG_LEN] + '_ {
        |message| self.sha256.sign_deterministic(message, ()).unwrap()
    }

    /// A self-signed certificate under `algorithm`, signed over SHA-1.
    fn certificate(&self, algorithm: AlgorithmIdentifier<'static>) -> Vec<u8> {
        let cn = [AttributeTypeAndValue {
            r#type: oid::ID_AT_COMMON_NAME,
            value: AttributeValue::UTF8String(UTF8String::new("An old CA")),
        }];
        let mut name_scratch = [0u8; 64];
        let name = Name::from_rdns(&[&cn], &mut name_scratch).unwrap();
        let tbs = TBSCertificate::new(
            Int::new(&[0x01]).unwrap(),
            algorithm.clone(),
            name.clone(),
            Validity {
                not_before: Time::new(2006, 1, 1, 0, 0, 0).unwrap(),
                not_after: Time::new(2016, 1, 1, 0, 0, 0).unwrap(),
            },
            name,
            self.spki(),
        );
        let sign = self.sign_sha1();
        let mut der = vec![0u8; 2048];
        let signer = Handmade::<SHA1>::new(algorithm, &sign);
        let len = sign_tbs_certificate_out(&tbs, signer, &mut der).unwrap();
        der.truncate(len);
        der
    }
}

const SHA1_WITH_RSA: [bouncycastle_pkix::asn1::OID<'static>; 1] = [oid::SHA1_WITH_RSA_ENCRYPTION];
const SHA256_WITH_RSA: [bouncycastle_pkix::asn1::OID<'static>; 1] =
    [oid::SHA256_WITH_RSA_ENCRYPTION];

/// A `sha-1WithRSAEncryption` certificate, its parameters NULL or absent, verifies only
/// under a policy that allows the algorithm, and that lists it if it lists any; a changed
/// signature fails under that policy too.
#[test]
fn a_sha1_certificate_verifies_only_under_the_policy() {
    let keys = keys();
    let spki = keys.spki();
    let provider = |policy: VerifierPolicy<'static>| {
        AnyKeyVerifierProvider::from_spki(&spki).unwrap().with_policy(policy).unwrap()
    };
    for algorithm in [
        with_null(oid::SHA1_WITH_RSA_ENCRYPTION),
        AlgorithmIdentifier::new(oid::SHA1_WITH_RSA_ENCRYPTION),
    ] {
        let der = keys.certificate(algorithm);
        let certificate = Certificate::from_der(&der).unwrap();
        let verify = |policy| certificate.verify_signature(&provider(policy));
        let refused = Err(PKIXError::NotAcceptedByPolicy);

        assert_eq!(
            certificate.verify_signature(&AnyKeyVerifierProvider::from_spki(&spki).unwrap()),
            refused
        );
        assert_eq!(verify(VerifierPolicy::new()), refused);
        assert_eq!(verify(VerifierPolicy::new().with_signatures(&SHA1_WITH_RSA)), refused);
        assert_eq!(
            verify(VerifierPolicy::new().allow_sha1_with_rsa().with_signatures(&SHA256_WITH_RSA)),
            refused
        );
        assert_eq!(verify(VerifierPolicy::new().allow_sha1_with_rsa()), Ok(()));
        assert_eq!(
            verify(VerifierPolicy::new().allow_sha1_with_rsa().with_signatures(&SHA1_WITH_RSA)),
            Ok(())
        );

        let mut changed = der.clone();
        *changed.last_mut().unwrap() ^= 1;
        let changed = Certificate::from_der(&changed).unwrap();
        assert!(matches!(
            changed.verify_signature(&provider(VerifierPolicy::new().allow_sha1_with_rsa())),
            Err(PKIXError::Signature(_))
        ));
    }
    // Other parameters do not name the algorithm.
    let allowing = provider(VerifierPolicy::new().allow_sha1_with_rsa());
    let odd = AlgorithmIdentifier {
        algorithm: oid::SHA1_WITH_RSA_ENCRYPTION,
        parameters: Some(AlgorithmParameters::OID(ID_SHA1)),
    };
    assert!(matches!(allowing.verifier(&odd, &[]), Err(PKIXError::AlgorithmMismatch)));
}

/// The one signer of a message over "content" made with `signer`, verified with the
/// provider's own digest.
fn cms<S: ContentSigner>(signer: S, provider: &AnyKeyVerifierProvider<'_>) -> Result<(), CMSError> {
    let sid = SignerIdentifier::SubjectKeyIdentifier(OctetString::new(&[0x5A; 20]));
    let mut scratch = vec![0u8; 2048];
    let mut builder = SignedDataBuilder::<1>::new_bounded(b"content", &mut scratch);
    builder.add_signer(&sid, signer).unwrap();
    let mut message = vec![0u8; 2048];
    let len = builder.finish_out(&mut message).unwrap();
    let info = ContentInfo::from_ber(&message[..len], &mut []).unwrap();
    let signed = info.signed_data().unwrap();
    let signer = signed.signers().next().unwrap().unwrap();
    signed.verify_signer(&signer, provider)
}

/// A CMS signer over SHA-1, named `sha-1WithRSAEncryption` or `rsaEncryption`, verifies
/// only under the policy; a SHA-256 signature does not take a SHA-1 content digest under
/// either.
#[test]
fn a_sha1_cms_signer_verifies_only_under_the_policy() {
    let keys = keys();
    let spki = keys.spki();
    let default = AnyKeyVerifierProvider::from_spki(&spki).unwrap();
    let allowing = AnyKeyVerifierProvider::from_spki(&spki)
        .unwrap()
        .with_policy(VerifierPolicy::new().allow_sha1_with_rsa())
        .unwrap();
    let narrowed = AnyKeyVerifierProvider::from_spki(&spki)
        .unwrap()
        .with_policy(VerifierPolicy::new().allow_sha1_with_rsa().with_signatures(&SHA256_WITH_RSA))
        .unwrap();
    let sha1 = keys.sign_sha1();
    let sha256 = keys.sign_sha256();
    let refused = Err(CMSError::PKIX(PKIXError::NotAcceptedByPolicy));

    for algorithm in [oid::SHA1_WITH_RSA_ENCRYPTION, oid::RSA_ENCRYPTION] {
        let signer = || Handmade::<SHA1>::new(with_null(algorithm.clone()), &sha1);
        assert_eq!(cms(signer(), &default), refused);
        assert_eq!(cms(signer(), &narrowed), refused);
        assert_eq!(cms(signer(), &allowing), Ok(()));
    }
    // The SHA-1 signature over a SHA-256 content digest is the policy's too.
    let signer = || Handmade::<SHA256>::new(with_null(oid::SHA1_WITH_RSA_ENCRYPTION), &sha1);
    assert_eq!(cms(signer(), &default), refused);
    assert_eq!(cms(signer(), &allowing), Ok(()));

    // sha256WithRSAEncryption with SHA-1 as the content's digest.
    let signer = || Handmade::<SHA1>::new(with_null(oid::SHA256_WITH_RSA_ENCRYPTION), &sha256);
    assert_eq!(cms(signer(), &default), Err(CMSError::DigestAlgorithmMismatch));
    assert_eq!(cms(signer(), &allowing), Err(CMSError::DigestAlgorithmMismatch));
    // And with its own digest, as ever.
    let signer = || Handmade::<SHA256>::new(with_null(oid::SHA256_WITH_RSA_ENCRYPTION), &sha256);
    assert_eq!(cms(signer(), &default), Ok(()));
    assert_eq!(cms(signer(), &allowing), Ok(()));
}

/// The policy changes nothing for a key that is not an `rsaEncryption` key: an EC key and
/// an `id-RSASSA-PSS` key serve neither the signature nor, the EC key, the digest.
#[test]
fn the_policy_is_for_rsa_encryption_keys() {
    let mut rng = DefaultRNG::default();
    let allow = VerifierPolicy::new().allow_sha1_with_rsa();
    let sha1 = AlgorithmIdentifier::new(ID_SHA1);
    let sha1_with_rsa = with_null(oid::SHA1_WITH_RSA_ENCRYPTION);
    let mut out = [0u8; bouncycastle_pkix::operator::MAX_DIGEST_LEN];

    let (ec, _) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
    let mut scratch = Vec::new();
    let spki = ec.to_spki_vec_backed(&mut scratch).unwrap();
    let provider = AnyKeyVerifierProvider::from_spki(&spki).unwrap().with_policy(allow).unwrap();
    assert!(matches!(provider.verifier(&sha1_with_rsa, &[]), Err(PKIXError::AlgorithmMismatch)));
    assert_eq!(
        provider.content_digest_out(&sha1, b"content", &mut out),
        Err(PKIXError::AlgorithmMismatch)
    );
    let sha256 = AlgorithmIdentifier::new(ID_SHA256);
    assert_eq!(provider.content_digest_out(&sha256, b"content", &mut out), Ok(32));

    // An rsaEncryption key computes a SHA-1 digest only under the policy.
    let keys = keys();
    let spki = keys.spki();

    // The same key under id-RSASSA-PSS, parameters absent (RFC 4055 Section 3.1).
    let mut pss = keys.spki();
    pss.algorithm = AlgorithmIdentifier::new(oid::ID_RSASSA_PSS);
    let provider = AnyKeyVerifierProvider::from_spki(&pss).unwrap().with_policy(allow).unwrap();
    assert!(matches!(provider.verifier(&sha1_with_rsa, &[]), Err(PKIXError::AlgorithmMismatch)));

    let default = AnyKeyVerifierProvider::from_spki(&spki).unwrap();
    assert_eq!(
        default.content_digest_out(&sha1, b"content", &mut out),
        Err(PKIXError::AlgorithmMismatch)
    );
    let allowing = AnyKeyVerifierProvider::from_spki(&spki).unwrap().with_policy(allow).unwrap();
    assert_eq!(allowing.content_digest_out(&sha1, b"content", &mut out), Ok(20));
}
