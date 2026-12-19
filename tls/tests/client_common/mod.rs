//! A scripted TLS 1.3 server for the client's tests, built from the crate's own encoders
//! and key schedule, with certificates made here; and what drives a client against it.
#![allow(dead_code)]

use bouncycastle_tls::connection::Endpoint;

use bouncycastle_core::key_material::KeyMaterial;
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::signature_key::{DeterministicOneShotSigningKey, SigningKey};
use bouncycastle_core::symmetric_key::{
    AEADInPlaceDecryptionKey, AEADInPlaceEncryptionKey, FromKeyMaterial,
};
use bouncycastle_core::traits::{Hash, KeyPairGenerator, PrivateKey};
use bouncycastle_digest::hkdf::HKDFParams;
use bouncycastle_digest::hmac::HMACParams;
use bouncycastle_digest::sha2::{SHA256, SHA384, SHA512};
use bouncycastle_digest::sm3::SM3;
use bouncycastle_ec::ecdsa::{ECDSA, ECDSAPrivateKey};
use bouncycastle_ec::ed25519::{Ed25519, Ed25519PrivateKey};
use bouncycastle_ec::sm2::{SM2PrivateKey, SM2SignerId};
use bouncycastle_ec::{P256, P384};
use bouncycastle_modexp::rsa::{RSA2048, RSAPrivateKey, RSASSA_PSS};
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{IA5String, Int, SequenceOf};
use bouncycastle_pkix::operator::sm2::{DEFAULT_SIGNER_ID, SM2PrivateKeyHandle};
use bouncycastle_pkix::operator::{
    ContentSigner, KeySigner, PKIXSignatureAlgorithm, PrivateKeyHandle,
};
use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
use bouncycastle_pkix::x509::{
    AlgorithmIdentifier, BasicConstraints, CRLBuilder, CertificateBuilder, ExtensionsBuilder,
    GeneralName, GeneralNames, KeyUsage, NameBuilder, RevokedCertificate, Time, Validity, oid,
};
use bouncycastle_rng::DefaultRNG;
use bouncycastle_symmetric::aes::{AES128Key, AES256Key};
use bouncycastle_symmetric::chacha20_poly1305_aead::ChaCha20Poly1305Key;
use bouncycastle_symmetric::modes::{CCM, GCM};
use bouncycastle_symmetric::sm4::SM4Key;
use bouncycastle_tls::TLSError;
use bouncycastle_tls::alert::{Alert, AlertDescription};
use bouncycastle_tls::client::ClientConnection;
use bouncycastle_tls::codec::Writer;
use bouncycastle_tls::codepoint::{
    CipherSuite, ExtensionType, HandshakeType, NamedGroup, ProtocolVersion, SignatureScheme,
};
use bouncycastle_tls::connection::Status;
use bouncycastle_tls::group::{SharedSecret, SupportedGroup, any_server_share_out};
use bouncycastle_tls::handshake::extensions::{ExtensionsWriter, KeyShareEntry};
use bouncycastle_tls::handshake::messages::{
    Certificate, CertificateRequest, CertificateVerify, ClientHello, EncryptedExtensions, Finished,
    HELLO_RETRY_REQUEST_RANDOM, KeyUpdate, NewSessionTicket, ServerHello,
};
use bouncycastle_tls::handshake::{self, Next};
use bouncycastle_tls::hazmat::key_schedule::{
    EarlySecret, ExporterSecret, HandshakeSecret, MainSecret, PreSharedKey, TrafficSecret,
};
use bouncycastle_tls::hazmat::record::{RecordOpener, RecordSealer};
use bouncycastle_tls::record::{self, ContentType, HEADER_LEN};
use bouncycastle_tls::verify::{PKIXServerVerifier, ServerCertificateVerifier};
use std::sync::OnceLock;
use std::time::Duration;

/// The name the test certificates are for.
pub const HOST: &str = "server.test";

/// An RNG for a call that is to be given one.
pub fn rng() -> DefaultRNG {
    DefaultRNG::default()
}

/// When the tests take place.
pub fn now() -> Time {
    Time::new(2030, 6, 1, 0, 0, 0).unwrap()
}

/// The age at [`now`] of the CRLs of [`Pki::crls`], issued at the start of 2030: the 151
/// days of January to May.
pub const CRL_AGE: Duration = Duration::from_secs(151 * 24 * 60 * 60);

type CaKey = ECDSAPrivateKey<P256, SHA256>;

fn sign_with<A, K, const N: usize>(key: &K, content: &[u8]) -> Vec<u8>
where
    A: PKIXSignatureAlgorithm<N>,
    K: SigningKey<A, N>,
{
    let mut rng = DefaultRNG::default();
    let mut signer = KeySigner::<A, K, N>::new(key, &mut rng).unwrap();
    signer.do_update(content);
    let mut out = vec![0u8; signer.max_signature_value_len()];
    let n = signer.do_final_out(&mut out).unwrap();
    out.truncate(n);
    out
}

/// A server's private key.
// The sizes differ by an RSA key's; a test has no use for a box around it.
#[allow(clippy::large_enum_variant)]
pub enum LeafKey {
    P256(ECDSAPrivateKey<P256, SHA256>),
    P384(ECDSAPrivateKey<P384, SHA384>),
    Ed25519(Ed25519PrivateKey),
    RSA2048(RSAPrivateKey<RSASSA_PSS<RSA2048, SHA256>>),
    /// An SM2 key, and the identifier it signs a CertificateVerify under.
    SM2(SM2PrivateKey, &'static [u8]),
}

impl LeafKey {
    /// The key's signature over `content`; `scheme` chooses the hash of an RSA one.
    pub fn sign(&self, scheme: SignatureScheme, content: &[u8]) -> Vec<u8> {
        match self {
            LeafKey::P256(key) => sign_with::<ECDSA<P256, SHA256>, _, 64>(key, content),
            LeafKey::P384(key) => sign_with::<ECDSA<P384, SHA384>, _, 96>(key, content),
            LeafKey::Ed25519(key) => {
                DeterministicOneShotSigningKey::<Ed25519, 64>::sign_deterministic(key, content, ())
                    .unwrap()
                    .to_vec()
            }
            LeafKey::RSA2048(key) => match scheme {
                SignatureScheme::RSA_PSS_RSAE_SHA384 => {
                    let key = RSAPrivateKey::<RSASSA_PSS<RSA2048, SHA384>>::from_components(
                        key.components().clone(),
                    );
                    sign_with::<RSASSA_PSS<RSA2048, SHA384>, _, 256>(&key, content)
                }
                SignatureScheme::RSA_PSS_RSAE_SHA512 => {
                    let key = RSAPrivateKey::<RSASSA_PSS<RSA2048, SHA512>>::from_components(
                        key.components().clone(),
                    );
                    sign_with::<RSASSA_PSS<RSA2048, SHA512>, _, 256>(&key, content)
                }
                _ => sign_with::<RSASSA_PSS<RSA2048, SHA256>, _, 256>(key, content),
            },
            LeafKey::SM2(key, id) => {
                let handle = SM2PrivateKeyHandle::new(key).with_signer_id(SM2SignerId(id)).unwrap();
                let algorithm = AlgorithmIdentifier::new(oid::SM2_WITH_SM3);
                let mut out = vec![0u8; handle.max_signature_len()];
                let n = handle.sign_out(content, &algorithm, &mut rng(), &mut out).unwrap();
                out.truncate(n);
                out
            }
        }
    }
}

/// What a server authenticates with: its certificates, its own first, and its key.
pub struct Credential {
    pub chain: Vec<Vec<u8>>,
    pub key: LeafKey,
}

/// What a certificate is to say.
#[derive(Clone, Copy)]
pub struct Profile {
    pub name: &'static str,
    pub years: (u16, u16),
    pub ca: bool,
    /// The key usage bits; none for no extension.
    pub key_usage: u16,
    /// A key usage extension that is an INTEGER, in place of `key_usage`.
    pub key_usage_undecodable: bool,
    /// An extended key usage extension whose one purpose is an INTEGER.
    pub extended_key_usage_undecodable: bool,
    pub client_auth_only: bool,
    pub server_auth_only: bool,
}

pub const LEAF: Profile = Profile {
    name: HOST,
    years: (2026, 2036),
    ca: false,
    key_usage: KeyUsage::digitalSignature,
    key_usage_undecodable: false,
    extended_key_usage_undecodable: false,
    client_auth_only: false,
    server_auth_only: false,
};

pub const CA: Profile = Profile {
    name: "ca",
    years: (2026, 2036),
    ca: true,
    key_usage: KeyUsage::keyCertSign | KeyUsage::cRLSign,
    key_usage_undecodable: false,
    extended_key_usage_undecodable: false,
    client_auth_only: false,
    server_auth_only: false,
};

fn year(year: u16) -> Time {
    Time::new(year, 1, 1, 0, 0, 0).unwrap()
}

/// A signer that names `algorithm` and signs nothing: for a certificate whose signature
/// is never reached.
pub struct NamedSigner(pub AlgorithmIdentifier<'static>);

impl ContentSigner for NamedSigner {
    fn algorithm_identifier(&self) -> AlgorithmIdentifier<'static> {
        self.0.clone()
    }

    fn max_signature_value_len(&self) -> usize {
        64
    }

    fn do_update(&mut self, _: &[u8]) {}

    fn do_final_out(self, out: &mut [u8]) -> Result<usize, PKIXError> {
        out[..64].fill(1);
        Ok(64)
    }

    fn digest_algorithm_identifier(&self) -> Result<AlgorithmIdentifier<'static>, PKIXError> {
        Err(PKIXError::InvalidForCreation("no digest"))
    }

    fn content_digest_out(&self, _: &[u8], _: &mut [u8; 64]) -> Result<usize, PKIXError> {
        Err(PKIXError::InvalidForCreation("no digest"))
    }
}

/// A certificate for `key` that `issuer` signs.
pub fn issue(
    issuer_name: &str,
    issuer: &CaKey,
    subject_name: &str,
    key: &impl SubjectPublicKey,
    profile: Profile,
) -> Vec<u8> {
    let mut rng = DefaultRNG::default();
    let signer = KeySigner::<ECDSA<P256, SHA256>, _, 64>::new(issuer, &mut rng).unwrap();
    issue_signed(issuer_name, signer, subject_name, key, profile)
}

/// A certificate for `key` under `signer`'s signature.
pub fn issue_signed(
    issuer_name: &str,
    signer: impl ContentSigner,
    subject_name: &str,
    key: &impl SubjectPublicKey,
    profile: Profile,
) -> Vec<u8> {
    let (mut issuer_scratch, mut subject_scratch) = (Vec::new(), Vec::new());
    let (mut spki_scratch, mut extensions_scratch) = (Vec::new(), Vec::new());
    let issuer_name =
        NameBuilder::new_vec_backed(&mut issuer_scratch).with_common_name(issuer_name).finish();
    let subject =
        NameBuilder::new_vec_backed(&mut subject_scratch).with_common_name(subject_name).finish();
    let mut extensions = ExtensionsBuilder::new_vec_backed(&mut extensions_scratch);
    if profile.ca {
        extensions = extensions.with_basic_constraints(true, BasicConstraints::ca());
    } else {
        let names = [GeneralName::DNSName(IA5String::new(profile.name).unwrap())];
        extensions = extensions.with_subject_alt_name(false, &GeneralNames::from_slice(&names));
    }
    if profile.key_usage_undecodable {
        let value = Int::new(&[7]).unwrap();
        extensions =
            extensions.with_value(bouncycastle_pkix::x509::oid::ID_CE_KEY_USAGE, true, &value);
    } else if profile.key_usage != 0 {
        extensions = extensions.with_key_usage(true, profile.key_usage);
    }
    if profile.extended_key_usage_undecodable {
        let purposes = [Int::new(&[7]).unwrap()];
        let value = SequenceOf::from_slice(&purposes);
        extensions =
            extensions.with_value(bouncycastle_pkix::x509::oid::ID_CE_EXT_KEY_USAGE, false, &value);
    }
    if profile.client_auth_only {
        extensions = extensions
            .with_extended_key_usage(false, &[bouncycastle_pkix::x509::oid::ID_KP_CLIENT_AUTH]);
    }
    if profile.server_auth_only {
        extensions = extensions
            .with_extended_key_usage(false, &[bouncycastle_pkix::x509::oid::ID_KP_SERVER_AUTH]);
    }
    let serial = [7u8];
    CertificateBuilder::new(
        Int::new(&serial).unwrap(),
        issuer_name.unwrap(),
        Validity::new(year(profile.years.0), year(profile.years.1)),
        subject.unwrap(),
        key.to_spki_vec_backed(&mut spki_scratch).unwrap(),
    )
    .with_extensions(extensions.finish().unwrap())
    .sign(signer)
    .unwrap()
}

/// The certificates and keys every test shares: a root, a CA under it, and a server's
/// credential for each kind of key, issued by the CA.
pub struct Pki {
    pub root: Vec<u8>,
    pub root_key: CaKey,
    pub ca: Vec<u8>,
    pub ca_key: CaKey,
    pub p256: Credential,
    pub p384: Credential,
    pub ed25519: Credential,
    pub rsa: Credential,
    /// A root that is no trust anchor, and a credential under it.
    pub other_root: Vec<u8>,
    pub stranger: Credential,
}

impl Pki {
    /// A P-256 credential for the tests' host whose certificate names `algorithm` as the
    /// CA's signature over it.
    pub fn leaf_signed_under(&self, algorithm: AlgorithmIdentifier<'static>) -> Credential {
        let mut rng = DefaultRNG::default();
        let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
        let leaf = issue_signed("ca", NamedSigner(algorithm), "leaf", &pk, LEAF);
        Credential { chain: vec![leaf, self.ca.clone()], key: LeafKey::P256(sk) }
    }

    /// A P-256 credential issued by the CA to `profile`.
    pub fn leaf(&self, profile: Profile) -> Credential {
        let mut rng = DefaultRNG::default();
        let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
        let leaf = issue("ca", &self.ca_key, "leaf", &pk, profile);
        Credential { chain: vec![leaf, self.ca.clone()], key: LeafKey::P256(sk) }
    }

    /// The root's CRL and the CA's, current at the tests' time. Every certificate here has
    /// the one serial number, which `root_revokes` puts on the root's CRL, revoking the
    /// CA, and `ca_revokes` on the CA's, revoking every credential under it.
    pub fn crls(&self, root_revokes: bool, ca_revokes: bool) -> [Vec<u8>; 2] {
        self.crls_until(Some(year(2031)), root_revokes, ca_revokes)
    }

    /// [`crls`](Self::crls) with no `nextUpdate`: issued at the start of 2030, which is
    /// [`CRL_AGE`] before the tests' time.
    pub fn crls_without_next_update(&self, root_revokes: bool, ca_revokes: bool) -> [Vec<u8>; 2] {
        self.crls_until(None, root_revokes, ca_revokes)
    }

    fn crls_until(
        &self,
        next_update: Option<Time>,
        root_revokes: bool,
        ca_revokes: bool,
    ) -> [Vec<u8>; 2] {
        let crl = |issuer: &str, key: &CaKey, revokes: bool| {
            let mut rng = DefaultRNG::default();
            let mut scratch = Vec::new();
            let issuer = NameBuilder::new_vec_backed(&mut scratch).with_common_name(issuer);
            let revoked = [RevokedCertificate::new(Int::new(&[7]).unwrap(), year(2029))];
            let mut builder = CRLBuilder::new(issuer.finish().unwrap(), year(2030));
            if let Some(next_update) = next_update.clone() {
                builder = builder.with_next_update(next_update);
            }
            if revokes {
                builder = builder.with_revoked_certificates(SequenceOf::from_slice(&revoked));
            }
            let signer = KeySigner::<ECDSA<P256, SHA256>, _, 64>::new(key, &mut rng).unwrap();
            builder.sign(signer).unwrap()
        };
        [crl("root", &self.root_key, root_revokes), crl("ca", &self.ca_key, ca_revokes)]
    }
}

pub fn pki() -> &'static Pki {
    static PKI: OnceLock<Pki> = OnceLock::new();
    PKI.get_or_init(|| {
        let mut rng = DefaultRNG::default();
        let (root_pk, root_key) = CaKey::generate(&mut rng).unwrap();
        let (ca_pk, ca_key) = CaKey::generate(&mut rng).unwrap();
        let root = issue("root", &root_key, "root", &root_pk, CA);
        let ca = issue("root", &root_key, "ca", &ca_pk, CA);
        let chain = |leaf: Vec<u8>| vec![leaf, ca.clone()];

        let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
        let p256 = Credential {
            chain: chain(issue("ca", &ca_key, "leaf", &pk, LEAF)),
            key: LeafKey::P256(sk),
        };
        let (pk, sk) = ECDSAPrivateKey::<P384, SHA384>::generate(&mut rng).unwrap();
        let p384 = Credential {
            chain: chain(issue("ca", &ca_key, "leaf", &pk, LEAF)),
            key: LeafKey::P384(sk),
        };
        let (pk, sk) = Ed25519PrivateKey::generate(&mut rng).unwrap();
        let ed25519 = Credential {
            chain: chain(issue("ca", &ca_key, "leaf", &pk, LEAF)),
            key: LeafKey::Ed25519(sk),
        };
        let (pk, sk) = RSAPrivateKey::<RSASSA_PSS<RSA2048, SHA256>>::generate(&mut rng).unwrap();
        let rsa = Credential {
            chain: chain(issue("ca", &ca_key, "leaf", &pk, LEAF)),
            key: LeafKey::RSA2048(sk),
        };

        let (other_pk, other_key) = CaKey::generate(&mut rng).unwrap();
        let other_root = issue("other", &other_key, "other", &other_pk, CA);
        let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
        let stranger = Credential {
            chain: vec![issue("other", &other_key, "leaf", &pk, LEAF)],
            key: LeafKey::P256(sk),
        };
        Pki { root, root_key, ca, ca_key, p256, p384, ed25519, rsa, other_root, stranger }
    })
}

/// The identifier RFC 8998 Section 3.2.1 gives a CertificateVerify's signature.
pub const TLS_SIGNER_ID: &[u8] = b"TLSv1.3+GM+Cipher+Suite";

/// An SM2 root, a CA under it and credentials for the tests' host under the CA, every
/// certificate signed with SM2 under one identifier.
pub struct SM2Pki {
    /// The identifier the certificates are signed under.
    pub id: &'static [u8],
    pub root: Vec<u8>,
    pub ca: Vec<u8>,
    pub ca_key: SM2PrivateKey,
    /// An SM2 key that signs under [`TLS_SIGNER_ID`].
    pub leaf: Credential,
    /// The same certificates, the key signing under the certificates' default identifier.
    pub leaf_signing_as_certificates_are: Credential,
    /// A P-256 key the SM2 CA certified.
    pub p256: Credential,
    /// An SM2 key the tests' P-256 CA certified, under the P-256 root.
    pub under_p256: Credential,
}

impl SM2Pki {
    /// A certificate for `key` that the CA signs.
    pub fn issue(&self, key: &impl SubjectPublicKey, profile: Profile) -> Vec<u8> {
        sm2_issue("sm2-ca", &self.ca_key, self.id, "leaf", key, profile)
    }
}

fn sm2_issue(
    issuer_name: &str,
    issuer: &SM2PrivateKey,
    id: &[u8],
    subject_name: &str,
    key: &impl SubjectPublicKey,
    profile: Profile,
) -> Vec<u8> {
    let mut rng = DefaultRNG::default();
    let handle = SM2PrivateKeyHandle::new(issuer).with_signer_id(SM2SignerId(id)).unwrap();
    let signer = handle.key_signer(&mut rng).unwrap();
    issue_signed(issuer_name, signer, subject_name, key, profile)
}

fn sm2_pki_under(id: &'static [u8]) -> SM2Pki {
    let mut rng = DefaultRNG::default();
    let (root_pk, root_key) = SM2PrivateKey::generate(&mut rng).unwrap();
    let (ca_pk, ca_key) = SM2PrivateKey::generate(&mut rng).unwrap();
    let root = sm2_issue("sm2-root", &root_key, id, "sm2-root", &root_pk, CA);
    let ca = sm2_issue("sm2-root", &root_key, id, "sm2-ca", &ca_pk, CA);
    let (pk, sk) = SM2PrivateKey::generate(&mut rng).unwrap();
    let chain = vec![sm2_issue("sm2-ca", &ca_key, id, "leaf", &pk, LEAF), ca.clone()];
    let again = SM2PrivateKey::from_bytes(&sk.encode());
    let leaf_signing_as_certificates_are =
        Credential { chain: chain.clone(), key: LeafKey::SM2(again.unwrap(), DEFAULT_SIGNER_ID.0) };
    let leaf = Credential { chain, key: LeafKey::SM2(sk, TLS_SIGNER_ID) };

    let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
    let p256 = Credential {
        chain: vec![sm2_issue("sm2-ca", &ca_key, id, "leaf", &pk, LEAF), ca.clone()],
        key: LeafKey::P256(sk),
    };
    let (pk, sk) = SM2PrivateKey::generate(&mut rng).unwrap();
    let under_p256 = Credential {
        chain: vec![issue("ca", &pki().ca_key, "leaf", &pk, LEAF), pki().ca.clone()],
        key: LeafKey::SM2(sk, TLS_SIGNER_ID),
    };
    SM2Pki { id, root, ca, ca_key, leaf, leaf_signing_as_certificates_are, p256, under_p256 }
}

/// The SM2 certificates every test shares, signed under the identifier RFC 8998 Section
/// 3.2.1 has for a peer's SM2 certificate, `1234567812345678`.
pub fn sm2_pki() -> &'static SM2Pki {
    static PKI: OnceLock<SM2Pki> = OnceLock::new();
    PKI.get_or_init(|| sm2_pki_under(DEFAULT_SIGNER_ID.0))
}

/// As [`sm2_pki`], of a CA that signs under an identifier of its own.
pub fn sm2_pki_of_another_id() -> &'static SM2Pki {
    static PKI: OnceLock<SM2Pki> = OnceLock::new();
    PKI.get_or_init(|| sm2_pki_under(b"ca@example.test"))
}

/// As [`sm2_pki`], of a CA that signs under a CertificateVerify's identifier.
pub fn sm2_pki_of_the_tls_id() -> &'static SM2Pki {
    static PKI: OnceLock<SM2Pki> = OnceLock::new();
    PKI.get_or_init(|| sm2_pki_under(TLS_SIGNER_ID))
}

/// The hash of a suite, over `data`.
pub fn suite_hash(suite: CipherSuite, data: &[u8]) -> Vec<u8> {
    if suite == CipherSuite::TLS_AES_256_GCM_SHA384 {
        let mut hash = SHA384::default();
        hash.do_update(data);
        hash.do_final()
    } else if matches!(suite, CipherSuite::TLS_SM4_GCM_SM3 | CipherSuite::TLS_SM4_CCM_SM3) {
        let mut hash = SM3::default();
        hash.do_update(data);
        hash.do_final()
    } else {
        let mut hash = SHA256::default();
        hash.do_update(data);
        hash.do_final()
    }
}

/// A scripted peer's keys, whatever the suite: the server's, or the client's.
pub trait Schedule {
    /// With `psk`, a resumption pre-shared key of the suite's hash and its strength, the
    /// secrets come of it and the key exchange.
    fn start_handshake(
        &mut self,
        psk: Option<(&[u8], SecurityStrength)>,
        shared: &SharedSecret,
        transcript_hash: &[u8],
    );
    fn server_finished(&self, transcript_hash: &[u8]) -> Vec<u8>;
    fn client_finished(&self, transcript_hash: &[u8]) -> Vec<u8>;
    /// Puts the server's direction under its application secret; the client's is kept.
    fn start_application(&mut self, transcript_hash: &[u8]);
    /// Puts the client's direction under its application secret.
    fn read_application(&mut self);
    fn update_write(&mut self);
    fn update_read(&mut self);
    fn seal(&mut self, content_type: ContentType, content: &[u8], padding: usize) -> Vec<u8>;
    fn open(&mut self, record: &[u8]) -> Result<(ContentType, Vec<u8>), TLSError>;
    /// `TLS-Exporter(label, context, len)`, as bytes.
    fn export(&self, label: &[u8], context: &[u8], len: usize) -> Vec<u8>;
    /// The pre-shared key of the ticket with `nonce` and its strength, on a connection
    /// whose transcript through the client's Finished has `transcript_hash`.
    fn ticket_psk(&self, transcript_hash: &[u8], nonce: &[u8]) -> (Vec<u8>, SecurityStrength);
}

struct Keys<H: HKDFParams, K, const KEY_LEN: usize, const HASH_LEN: usize> {
    handshake: Option<HandshakeSecret<H>>,
    write: Option<TrafficSecret<H>>,
    sealer: Option<RecordSealer<K>>,
    read: Option<TrafficSecret<H>>,
    opener: Option<RecordOpener<K>>,
    client_application: Option<TrafficSecret<H>>,
    exporter: Option<ExporterSecret<H>>,
    main: Option<MainSecret<H>>,
    /// The keys are a client's: it writes what a server reads.
    client: bool,
}

impl<H, K, const KEY_LEN: usize, const HASH_LEN: usize> Keys<H, K, KEY_LEN, HASH_LEN>
where
    H: HKDFParams + HMACParams<MACKey = KeyMaterial<HASH_LEN>>,
    K: FromKeyMaterial<KEY_LEN>
        + AEADInPlaceEncryptionKey<KEY_LEN, 12, 16>
        + AEADInPlaceDecryptionKey<KEY_LEN, 12, 16>,
{
    fn new(client: bool) -> Self {
        Keys {
            handshake: None,
            write: None,
            sealer: None,
            read: None,
            opener: None,
            client_application: None,
            exporter: None,
            main: None,
            client,
        }
    }

    /// Puts the server's direction under `secret`.
    fn set_servers(&mut self, secret: TrafficSecret<H>) {
        if self.client { self.set_read(secret) } else { self.set_write(secret) }
    }

    /// Puts the client's direction under `secret`.
    fn set_clients(&mut self, secret: TrafficSecret<H>) {
        if self.client { self.set_write(secret) } else { self.set_read(secret) }
    }

    fn key(secret: &TrafficSecret<H>) -> K {
        K::from_key_material_allow_weak(&secret.key::<KEY_LEN>().unwrap()).unwrap()
    }

    fn set_write(&mut self, secret: TrafficSecret<H>) {
        self.sealer = Some(RecordSealer::new(Self::key(&secret), &secret.iv().unwrap()));
        self.write = Some(secret);
    }

    fn set_read(&mut self, secret: TrafficSecret<H>) {
        self.opener = Some(RecordOpener::new(Self::key(&secret), &secret.iv().unwrap()));
        self.read = Some(secret);
    }
}

impl<H, K, const KEY_LEN: usize, const HASH_LEN: usize> Schedule for Keys<H, K, KEY_LEN, HASH_LEN>
where
    H: HKDFParams + HMACParams<MACKey = KeyMaterial<HASH_LEN>>,
    K: FromKeyMaterial<KEY_LEN>
        + AEADInPlaceEncryptionKey<KEY_LEN, 12, 16>
        + AEADInPlaceDecryptionKey<KEY_LEN, 12, 16>,
{
    fn start_handshake(
        &mut self,
        psk: Option<(&[u8], SecurityStrength)>,
        shared: &SharedSecret,
        transcript_hash: &[u8],
    ) {
        let early = match psk {
            None => EarlySecret::<H>::without_psk().unwrap(),
            Some((psk, strength)) => {
                EarlySecret::with_psk(&PreSharedKey::from_bytes(psk, strength).unwrap()).unwrap()
            }
        };
        let handshake = early.into_handshake_secret(shared).unwrap();
        self.set_servers(handshake.server_traffic_secret(transcript_hash).unwrap());
        self.set_clients(handshake.client_traffic_secret(transcript_hash).unwrap());
        self.handshake = Some(handshake);
    }

    fn server_finished(&self, transcript_hash: &[u8]) -> Vec<u8> {
        let secret = if self.client { &self.read } else { &self.write }.as_ref().unwrap();
        secret.finished_verify_data::<HASH_LEN>(transcript_hash).unwrap().to_vec()
    }

    fn client_finished(&self, transcript_hash: &[u8]) -> Vec<u8> {
        let secret = if self.client { &self.write } else { &self.read }.as_ref().unwrap();
        secret.finished_verify_data::<HASH_LEN>(transcript_hash).unwrap().to_vec()
    }

    fn start_application(&mut self, transcript_hash: &[u8]) {
        let main = self.handshake.take().unwrap().into_main_secret().unwrap();
        self.set_servers(main.server_traffic_secret(transcript_hash).unwrap());
        self.client_application = Some(main.client_traffic_secret(transcript_hash).unwrap());
        self.exporter = Some(main.exporter_secret(transcript_hash).unwrap());
        self.main = Some(main);
    }

    fn ticket_psk(&self, transcript_hash: &[u8], nonce: &[u8]) -> (Vec<u8>, SecurityStrength) {
        let secret = self.main.as_ref().unwrap().resumption_secret(transcript_hash).unwrap();
        let psk = secret.ticket_psk(nonce).unwrap();
        (psk.bytes().to_vec(), psk.security_strength())
    }

    fn export(&self, label: &[u8], context: &[u8], len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        self.exporter.as_ref().unwrap().export_out(label, context, &mut out).unwrap();
        out
    }

    fn read_application(&mut self) {
        let secret = self.client_application.take().unwrap();
        self.set_clients(secret);
    }

    fn update_write(&mut self) {
        let next = self.write.take().unwrap().into_next_generation().unwrap();
        self.set_write(next);
    }

    fn update_read(&mut self) {
        let next = self.read.take().unwrap().into_next_generation().unwrap();
        self.set_read(next);
    }

    fn seal(&mut self, content_type: ContentType, content: &[u8], padding: usize) -> Vec<u8> {
        let mut out = vec![0u8; HEADER_LEN + content.len() + padding + 17];
        let n = self.sealer.as_mut().unwrap().seal_out(content_type, content, padding, &mut out);
        out.truncate(n.unwrap());
        out
    }

    fn open(&mut self, record: &[u8]) -> Result<(ContentType, Vec<u8>), TLSError> {
        let mut record = record.to_vec();
        let (content_type, len) = self.opener.as_mut().unwrap().open_inplace(&mut record)?;
        Ok((content_type, record[HEADER_LEN..][..len].to_vec()))
    }
}

/// The keys of a scripted peer under `suite`: a client's, or a server's.
pub fn schedule(suite: CipherSuite, client: bool) -> Box<dyn Schedule> {
    match suite {
        CipherSuite::TLS_AES_128_GCM_SHA256 => {
            Box::new(Keys::<SHA256, AES128Key<GCM>, 16, 32>::new(client))
        }
        CipherSuite::TLS_AES_256_GCM_SHA384 => {
            Box::new(Keys::<SHA384, AES256Key<GCM>, 32, 48>::new(client))
        }
        CipherSuite::TLS_SM4_GCM_SM3 => Box::new(Keys::<SM3, SM4Key<GCM>, 16, 32>::new(client)),
        CipherSuite::TLS_SM4_CCM_SM3 => {
            Box::new(Keys::<SM3, SM4Key<CCM<12, 16>>, 16, 32>::new(client))
        }
        _ => Box::new(Keys::<SHA256, ChaCha20Poly1305Key, 32, 32>::new(client)),
    }
}

/// One departure of the server's from the protocol, or none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tweak {
    None,
    // The ServerHello.
    /// A `legacy_version` of this value.
    LegacyVersion(u16),
    SessionIdEcho,
    /// The ServerHello echoes no session id, whatever was sent.
    NoSessionIdEcho,
    Compression,
    SelectsTls12,
    NoSupportedVersions,
    Downgrade,
    NoKeyShare,
    ShareForAnotherGroup,
    ShareOfWrongLength,
    /// The share with its first bit turned.
    ShareDamaged,
    UnaskedServerHelloExtension,
    ServerHelloSharesRecord,
    // The EncryptedExtensions.
    UnaskedProtocol,
    /// An `early_data`, as if early data had been offered and were taken.
    EarlyData,
    RecordSizeLimit(u16),
    // The Certificate.
    CertificateContext,
    NoCertificates,
    CertificateEntryExtension,
    // The CertificateVerify.
    SchemeLabel(SignatureScheme),
    SignsAnotherTranscript,
    SignsAsClient,
    // The Finished.
    FinishedWrong,
    FinishedShort,
    FinishedSharesRecord,
    // The order of messages.
    NoEncryptedExtensions,
    TwoEncryptedExtensions,
    /// A NewSessionTicket after the EncryptedExtensions.
    TicketInFlight,
    NoAuthentication,
    TwoRequests,
    TwoCertificates,
    NoCertificateVerify,
    RequestAfterCertificate,
    RequestWithContext,
}

/// What the server's flight carries beside its authentication.
#[derive(Clone, Copy)]
pub struct Flight<'a> {
    pub scheme: SignatureScheme,
    pub protocol: Option<&'a [u8]>,
    pub record_size_limit: Option<u16>,
    pub acknowledge_name: bool,
    pub request_certificate: bool,
    /// The `signature_algorithms` of the CertificateRequest.
    pub request_schemes: &'a [SignatureScheme],
    /// Its `certificate_authorities`, if it has any.
    pub request_authorities: Option<&'a [&'a [u8]]>,
    /// Extensions of it as they are, after the others.
    pub request_extra: &'a [(ExtensionType, &'a [u8])],
}

impl Flight<'_> {
    pub const fn new(scheme: SignatureScheme) -> Self {
        Flight {
            scheme,
            protocol: None,
            record_size_limit: None,
            acknowledge_name: false,
            request_certificate: false,
            request_schemes: &[SignatureScheme::ECDSA_SECP256R1_SHA256],
            request_authorities: None,
            request_extra: &[],
        }
    }
}

/// How the flight's messages are put into records.
#[derive(Clone, Copy, Debug)]
pub enum Layout {
    /// All in one record.
    One,
    /// One record each.
    Each,
    /// In fragments of so many octets, whatever the messages' boundaries.
    Fragments(usize),
}

/// A CertificateRequest message with `context` that lists `schemes`.
pub fn certificate_request(context: &[u8], schemes: &[SignatureScheme]) -> Vec<u8> {
    message(|out| {
        CertificateRequest::write(out, context, |e| e.signature_algorithms(schemes.iter().copied()))
    })
}

/// A NewSessionTicket message, with `extensions` as they are.
pub fn new_session_ticket(
    lifetime: u32,
    age_add: u32,
    nonce: &[u8],
    ticket: &[u8],
    extensions: &[(ExtensionType, &[u8])],
) -> Vec<u8> {
    message(|out| {
        NewSessionTicket::write(out, lifetime, age_add, nonce, ticket, |e| {
            extensions.iter().try_for_each(|(kind, data)| e.raw(*kind, data))
        })
    })
}

fn message(write: impl FnOnce(&mut Writer<'_>) -> Result<(), TLSError>) -> Vec<u8> {
    let mut out = vec![0u8; 1 << 16];
    let mut writer = Writer::new(&mut out);
    write(&mut writer).unwrap();
    let len = writer.len();
    out.truncate(len);
    out
}

/// The scripted server of one connection.
pub struct Server {
    pub suite: CipherSuite,
    pub group: SupportedGroup,
    keys: Box<dyn Schedule>,
    pub transcript: Vec<u8>,
    session_id: Vec<u8>,
    shared: SharedSecret,
    share: Vec<u8>,
    pub requested: bool,
    /// What the client authenticated with: its certificates and the scheme it signed
    /// under.
    pub client: Option<(Vec<Vec<u8>>, SignatureScheme)>,
    /// A HelloRetryRequest was sent, and with a session id the client's
    /// `change_cipher_spec` came before its second ClientHello.
    pub retried: bool,
    /// The `selected_identity` the ServerHello carries, if it is to carry one.
    pub selected: Option<u16>,
    /// The pre-shared key the server's keys come of, and its strength, if they are to
    /// come of one.
    pub psk: Option<(Vec<u8>, SecurityStrength)>,
    /// The flight is a resumed handshake's: no Certificate and no CertificateVerify.
    pub resumed: bool,
}

/// The record of a HelloRetryRequest under `suite` that echoes the session id of the
/// ClientHello in `first` and carries what `extensions` writes, and the transcript that
/// stands for the two: `message_hash` over the ClientHello, then the HelloRetryRequest
/// (RFC 9846 Section 4.1), put together here from the hash itself.
pub fn hello_retry_request(
    first: &[u8],
    suite: CipherSuite,
    extensions: impl FnOnce(&mut ExtensionsWriter<'_, '_>) -> Result<(), TLSError>,
) -> (Vec<u8>, Vec<u8>) {
    let (_, hello) = record::read_plaintext(first).unwrap();
    let client_hello = ClientHello::decode(&hello[handshake::HEADER_LEN..]).unwrap();
    let request = message(|out| {
        ServerHello::write(
            out,
            &HELLO_RETRY_REQUEST_RANDOM,
            client_hello.legacy_session_id,
            suite,
            extensions,
        )
    });
    let hash = suite_hash(suite, hello);
    let mut transcript = vec![254, 0, 0, hash.len() as u8];
    transcript.extend_from_slice(&hash);
    transcript.extend_from_slice(&request);
    (plaintext(ContentType::Handshake, &request), transcript)
}

impl Server {
    /// As [`accept`](Self::accept), of the second ClientHello: `transcript` is what
    /// [`hello_retry_request`] returned.
    pub fn accept_second(
        transcript: Vec<u8>,
        second: &[u8],
        suite: CipherSuite,
        group: SupportedGroup,
    ) -> Server {
        let mut server = Server::accept(second, suite, group);
        let hello = std::mem::replace(&mut server.transcript, transcript);
        server.transcript.extend_from_slice(&hello);
        server.retried = true;
        server
    }

    /// Reads the client's first record and does the key exchange in `group`, which the
    /// client has to have sent a share for.
    pub fn accept(first: &[u8], suite: CipherSuite, group: SupportedGroup) -> Server {
        let (content_type, hello) = record::read_plaintext(first).unwrap();
        assert_eq!(content_type, ContentType::Handshake);
        let client_hello = ClientHello::decode(&hello[handshake::HEADER_LEN..]).unwrap();
        let mut share = vec![0u8; group.server_share_len()];
        let mut shared = SharedSecret::default();
        let mut rng = DefaultRNG::default();
        if let Some(entry) = client_hello.extensions.key_shares().unwrap().find(group.named_group())
        {
            any_server_share_out(group, &mut rng, entry.key_exchange, &mut share, &mut shared)
                .unwrap();
        }
        let keys = schedule(suite, false);
        Server {
            suite,
            group,
            keys,
            transcript: hello.to_vec(),
            session_id: client_hello.legacy_session_id.to_vec(),
            shared,
            share,
            requested: false,
            client: None,
            retried: false,
            selected: None,
            psk: None,
            resumed: false,
        }
    }

    fn hash(&self) -> Vec<u8> {
        suite_hash(self.suite, &self.transcript)
    }

    /// The ServerHello's record, in the clear; the handshake keys follow it.
    pub fn server_hello(&mut self, tweak: Tweak) -> Vec<u8> {
        let mut random = [0x5au8; 32];
        if tweak == Tweak::Downgrade {
            random[24..].copy_from_slice(b"DOWNGRD\x01");
        }
        let session_id = match tweak {
            Tweak::SessionIdEcho => vec![1, 2, 3],
            Tweak::NoSessionIdEcho => Vec::new(),
            _ => self.session_id.clone(),
        };
        let group = self.group.named_group();
        let mut hello = message(|out| {
            ServerHello::write(out, &random, &session_id, self.suite, |e| {
                if let Some(selected) = self.selected {
                    e.selected_identity(selected)?;
                }
                match tweak {
                    Tweak::NoSupportedVersions | Tweak::Downgrade => {}
                    Tweak::SelectsTls12 => e.selected_version(ProtocolVersion::TLS_1_2)?,
                    _ => e.selected_version(ProtocolVersion::TLS_1_3)?,
                }
                match tweak {
                    Tweak::NoKeyShare => {}
                    Tweak::ShareForAnotherGroup => e.key_share(KeyShareEntry {
                        group: NamedGroup::SECP384R1,
                        key_exchange: &[4u8; 97],
                    })?,
                    Tweak::ShareOfWrongLength => {
                        e.key_share(KeyShareEntry { group, key_exchange: &self.share[1..] })?
                    }
                    Tweak::ShareDamaged => {
                        let mut damaged = self.share.clone();
                        damaged[0] ^= 1;
                        e.key_share(KeyShareEntry { group, key_exchange: &damaged })?
                    }
                    _ => e.key_share(KeyShareEntry { group, key_exchange: &self.share })?,
                }
                if tweak == Tweak::UnaskedServerHelloExtension {
                    e.raw(ExtensionType(0xFFF0), &[])?;
                }
                Ok(())
            })
        });
        if let Tweak::LegacyVersion(version) = tweak {
            hello[4..6].copy_from_slice(&version.to_be_bytes());
        }
        if tweak == Tweak::Compression {
            hello[4 + 2 + 32 + 1 + session_id.len() + 2] = 1;
        }
        self.transcript.extend_from_slice(&hello);
        let hash = self.hash();
        let psk = self.psk.as_ref().map(|(psk, strength)| (&psk[..], *strength));
        self.keys.start_handshake(psk, &self.shared, &hash);
        if tweak == Tweak::ServerHelloSharesRecord {
            hello.extend_from_slice(&[HandshakeType::ENCRYPTED_EXTENSIONS.0, 0, 0]);
        }
        plaintext(ContentType::Handshake, &hello)
    }

    fn add(&mut self, messages: &mut Vec<Vec<u8>>, message: Vec<u8>) {
        self.transcript.extend_from_slice(&message);
        messages.push(message);
    }

    /// The messages from EncryptedExtensions to Finished.
    pub fn flight_messages(
        &mut self,
        credential: &Credential,
        flight: Flight<'_>,
        tweak: Tweak,
    ) -> Vec<Vec<u8>> {
        let mut messages = Vec::new();
        if tweak != Tweak::NoEncryptedExtensions {
            let extensions = message(|out| {
                EncryptedExtensions::write(out, |e| {
                    if flight.acknowledge_name {
                        e.raw(ExtensionType::SERVER_NAME, &[])?;
                    }
                    if let Some(protocol) = flight.protocol {
                        e.alpn_protocols([protocol])?;
                    }
                    if tweak == Tweak::UnaskedProtocol {
                        e.alpn_protocols([&b"h2"[..]])?;
                    }
                    if let Some(limit) = flight.record_size_limit {
                        e.record_size_limit(limit)?;
                    }
                    if tweak == Tweak::EarlyData {
                        e.raw(ExtensionType::EARLY_DATA, &[])?;
                    }
                    if let Tweak::RecordSizeLimit(limit) = tweak {
                        e.raw(ExtensionType::RECORD_SIZE_LIMIT, &limit.to_be_bytes())?;
                    }
                    Ok(())
                })
            });
            if tweak == Tweak::TwoEncryptedExtensions {
                self.add(&mut messages, extensions.clone());
            }
            self.add(&mut messages, extensions);
        }
        if tweak == Tweak::TicketInFlight {
            let ticket = self.ticket();
            self.add(&mut messages, ticket);
        }
        let request = |context: &[u8]| {
            message(|out| {
                CertificateRequest::write(out, context, |e| {
                    e.signature_algorithms(flight.request_schemes.iter().copied())?;
                    if let Some(names) = flight.request_authorities {
                        e.certificate_authorities(names.iter().copied())?;
                    }
                    flight.request_extra.iter().try_for_each(|(kind, data)| e.raw(*kind, data))
                })
            })
        };
        if flight.request_certificate {
            self.requested = true;
            self.add(&mut messages, request(&[]));
        }
        if tweak == Tweak::RequestWithContext {
            self.add(&mut messages, request(&[1]));
        }
        if tweak == Tweak::TwoRequests {
            self.add(&mut messages, request(&[]));
            self.add(&mut messages, request(&[]));
        }
        let context: &[u8] = if tweak == Tweak::CertificateContext { &[1] } else { &[] };
        let certificate = message(|out| {
            Certificate::write(out, context, |list| {
                if tweak == Tweak::NoCertificates {
                    return Ok(());
                }
                for (i, certificate) in credential.chain.iter().enumerate() {
                    list.entry(certificate, |e| {
                        if tweak == Tweak::CertificateEntryExtension && i == 0 {
                            e.raw(ExtensionType::STATUS_REQUEST, &[1, 0, 0, 1, 0])?;
                        }
                        Ok(())
                    })?;
                }
                Ok(())
            })
        });
        let authenticates = tweak != Tweak::NoAuthentication && !self.resumed;
        if authenticates {
            if tweak == Tweak::TwoCertificates {
                self.add(&mut messages, certificate.clone());
            }
            self.add(&mut messages, certificate);
        }
        if tweak == Tweak::RequestAfterCertificate {
            self.add(&mut messages, request(&[]));
        }

        if tweak != Tweak::NoCertificateVerify && authenticates {
            let mut content = vec![0x20u8; 64];
            content.extend_from_slice(if tweak == Tweak::SignsAsClient {
                b"TLS 1.3, client CertificateVerify"
            } else {
                b"TLS 1.3, server CertificateVerify"
            });
            content.push(0);
            let mut hash = self.hash();
            if tweak == Tweak::SignsAnotherTranscript {
                hash[0] ^= 1;
            }
            content.extend_from_slice(&hash);
            let signature = credential.key.sign(flight.scheme, &content);
            let label = match tweak {
                Tweak::SchemeLabel(label) => label,
                _ => flight.scheme,
            };
            let verify = message(|out| CertificateVerify::write(out, label, &signature));
            self.add(&mut messages, verify);
        }

        let mut verify_data = self.keys.server_finished(&self.hash());
        if tweak == Tweak::FinishedWrong {
            verify_data[0] ^= 1;
        }
        if tweak == Tweak::FinishedShort {
            verify_data.pop();
        }
        let finished = message(|out| Finished::write(out, &verify_data));
        self.add(&mut messages, finished);
        messages
    }

    /// Protects handshake messages under the current write key, in the layout.
    pub fn handshake_records(&mut self, messages: &[Vec<u8>], layout: Layout) -> Vec<u8> {
        let mut out = Vec::new();
        match layout {
            Layout::One => out.extend(self.seal(ContentType::Handshake, &messages.concat())),
            Layout::Each => {
                for message in messages {
                    out.extend(self.seal(ContentType::Handshake, message));
                }
            }
            Layout::Fragments(n) => {
                for fragment in messages.concat().chunks(n) {
                    out.extend(self.seal(ContentType::Handshake, fragment));
                }
            }
        }
        out
    }

    /// The records of the whole flight, and the move to the application write key.
    pub fn flight(
        &mut self,
        credential: &Credential,
        flight: Flight<'_>,
        tweak: Tweak,
        layout: Layout,
    ) -> Vec<u8> {
        let mut messages = self.flight_messages(credential, flight, tweak);
        if tweak == Tweak::FinishedSharesRecord {
            let ticket = self.ticket();
            messages.last_mut().unwrap().extend_from_slice(&ticket);
        }
        let records = self.handshake_records(&messages, layout);
        self.start_application();
        records
    }

    pub fn start_application(&mut self) {
        let hash = self.hash();
        self.keys.start_application(&hash);
    }

    pub fn seal(&mut self, content_type: ContentType, content: &[u8]) -> Vec<u8> {
        self.keys.seal(content_type, content, 0)
    }

    pub fn seal_padded(
        &mut self,
        content_type: ContentType,
        content: &[u8],
        padding: usize,
    ) -> Vec<u8> {
        self.keys.seal(content_type, content, padding)
    }

    pub fn open(&mut self, record: &[u8]) -> Result<(ContentType, Vec<u8>), TLSError> {
        self.keys.open(record)
    }

    /// Reads the client's last flight, checks its Finished, and moves to reading under the
    /// client's application key.
    pub fn read_client_finished(&mut self, records: &[u8]) {
        // Appendix E.4: a client that sent a session id sends a change_cipher_spec
        // "immediately before its second flight", and one that sent none sends none.
        let records = match records.strip_prefix(&[0x14, 3, 3, 0, 1, 1]) {
            Some(rest) => {
                assert!(!self.session_id.is_empty(), "a change_cipher_spec out of the mode");
                assert!(!self.retried, "a second change_cipher_spec");
                rest
            }
            None => {
                assert!(self.session_id.is_empty() || self.retried, "no change_cipher_spec");
                records
            }
        };
        let (mut rest, mut content) = (records, Vec::new());
        while !rest.is_empty() {
            let (record, after) = split_record(rest);
            let (content_type, part) = self.open(record).unwrap();
            assert_eq!(content_type, ContentType::Handshake);
            content.extend(part);
            rest = after;
        }
        let mut take = |server: &mut Server, expected: HandshakeType| {
            let Next::Message { message, rest } =
                handshake::next_message(&content, handshake::MAX_BODY_LEN).unwrap()
            else {
                panic!("the client's flight ends within a message");
            };
            assert_eq!(message.msg_type, expected);
            let (body, len) = (message.body.to_vec(), message.encoded.len());
            let _ = rest;
            let encoded: Vec<u8> = content.drain(..len).collect();
            let hash = server.hash();
            server.transcript.extend_from_slice(&encoded);
            (body, hash)
        };
        if self.requested {
            // A Certificate with no context, and with certificates a CertificateVerify
            // by the key of the first over the transcript through the Certificate.
            let (body, _) = take(self, HandshakeType::CERTIFICATE);
            let certificate = Certificate::decode(&body).unwrap();
            assert!(certificate.certificate_request_context.is_empty());
            assert!(certificate.entries().all(|entry| entry.extensions.is_empty()));
            let chain: Vec<Vec<u8>> =
                certificate.entries().map(|entry| entry.cert_data.to_vec()).collect();
            if !chain.is_empty() {
                let (body, _) = take(self, HandshakeType::CERTIFICATE_VERIFY);
                let verify = CertificateVerify::decode(&body).unwrap();
                let mut signed = vec![0x20u8; 64];
                signed.extend_from_slice(b"TLS 1.3, client CertificateVerify");
                signed.push(0);
                let through = self.transcript.len() - 4 - body.len();
                signed.extend(suite_hash(self.suite, &self.transcript[..through]));
                // The path is not what is checked here.
                PKIXServerVerifier::new(&[], &now)
                    .verify_signature(&chain[0], verify.algorithm, &signed, verify.signature)
                    .expect("the CertificateVerify is not the key's over the transcript");
                self.client = Some((chain, verify.algorithm));
            }
        }
        let (body, hash) = take(self, HandshakeType::FINISHED);
        assert!(content.is_empty(), "something follows the client's Finished");
        assert_eq!(body, self.keys.client_finished(&hash));
        self.keys.read_application();
    }

    /// Reads the client's answers to `requests`, CertificateRequest messages sent after
    /// the handshake, in their order: for each a Certificate under the request's context,
    /// with certificates a CertificateVerify by the key of the first, and a Finished
    /// under the secret the client writes under, all over the handshake's transcript and
    /// the request alone (RFC 9846 Sections 4.1 and 4.5), with nothing else between or
    /// after them. What the client authenticated with each time, if it did.
    pub fn read_authentications(
        &mut self,
        requests: &[&[u8]],
        records: &[u8],
    ) -> Vec<Option<(Vec<Vec<u8>>, SignatureScheme)>> {
        let (mut rest, mut content) = (records, Vec::new());
        while !rest.is_empty() {
            let (record, after) = split_record(rest);
            let (content_type, part) = self.open(record).unwrap();
            assert_eq!(content_type, ContentType::Handshake);
            content.extend(part);
            rest = after;
        }
        let answers =
            requests.iter().map(|request| self.take_authentication(request, &mut content));
        let answers = answers.collect();
        assert!(content.is_empty(), "something follows the client's Finished");
        answers
    }

    /// As [`read_authentications`](Self::read_authentications), of one request.
    pub fn read_authentication(
        &mut self,
        request: &[u8],
        records: &[u8],
    ) -> Option<(Vec<Vec<u8>>, SignatureScheme)> {
        self.read_authentications(&[request], records).pop().unwrap()
    }

    /// The first answer in `content`, which is what the client's records held, to
    /// `request`: see [`read_authentications`](Self::read_authentications).
    pub fn take_authentication(
        &self,
        request: &[u8],
        content: &mut Vec<u8>,
    ) -> Option<(Vec<Vec<u8>>, SignatureScheme)> {
        let context =
            CertificateRequest::decode(&request[4..]).unwrap().certificate_request_context;
        let mut transcript = [&self.transcript[..], request].concat();
        let mut take = |transcript: &mut Vec<u8>, expected: HandshakeType| {
            let Next::Message { message, .. } =
                handshake::next_message(content, handshake::MAX_BODY_LEN).unwrap()
            else {
                panic!("the client's answer ends within a message");
            };
            assert_eq!(message.msg_type, expected);
            let (body, len) = (message.body.to_vec(), message.encoded.len());
            let before = transcript.clone();
            transcript.extend(content.drain(..len));
            (body, before)
        };
        let (body, _) = take(&mut transcript, HandshakeType::CERTIFICATE);
        let certificate = Certificate::decode(&body).unwrap();
        assert_eq!(certificate.certificate_request_context, context);
        assert!(certificate.entries().all(|entry| entry.extensions.is_empty()));
        let chain: Vec<Vec<u8>> =
            certificate.entries().map(|entry| entry.cert_data.to_vec()).collect();
        let mut client = None;
        if !chain.is_empty() {
            let (body, before) = take(&mut transcript, HandshakeType::CERTIFICATE_VERIFY);
            let verify = CertificateVerify::decode(&body).unwrap();
            let mut signed = vec![0x20u8; 64];
            signed.extend_from_slice(b"TLS 1.3, client CertificateVerify");
            signed.push(0);
            signed.extend(suite_hash(self.suite, &before));
            PKIXServerVerifier::new(&[], &now)
                .verify_signature(&chain[0], verify.algorithm, &signed, verify.signature)
                .expect("the CertificateVerify is not the key's over the transcript");
            client = Some((chain, verify.algorithm));
        }
        let (body, before) = take(&mut transcript, HandshakeType::FINISHED);
        assert_eq!(body, self.keys.client_finished(&suite_hash(self.suite, &before)));
        client
    }

    pub fn ticket(&self) -> Vec<u8> {
        message(|out| NewSessionTicket::write(out, 3600, 1, &[0], &[9; 32], |_| Ok(())))
    }

    /// The pre-shared key of the ticket with `nonce` and its strength, once the client's
    /// Finished has been read.
    pub fn ticket_psk(&self, nonce: &[u8]) -> (Vec<u8>, SecurityStrength) {
        self.keys.ticket_psk(&self.hash(), nonce)
    }

    pub fn export(&self, label: &[u8], context: &[u8], len: usize) -> Vec<u8> {
        self.keys.export(label, context, len)
    }

    pub fn key_update(&mut self, request: KeyUpdate) -> Vec<u8> {
        let update = message(|out| request.write(out));
        let record = self.seal(ContentType::Handshake, &update);
        self.keys.update_write();
        record
    }

    pub fn update_read(&mut self) {
        self.keys.update_read();
    }

    pub fn update_write(&mut self) {
        self.keys.update_write();
    }

    pub fn alert(&mut self, description: AlertDescription) -> Vec<u8> {
        self.seal(ContentType::Alert, &Alert::new(description).encode())
    }
}

/// A record in the clear.
pub fn plaintext(content_type: ContentType, content: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; HEADER_LEN + content.len()];
    record::write_plaintext_out(content_type, content, &mut out).unwrap();
    out
}

/// The first record of `records`, and what follows it.
pub fn split_record(records: &[u8]) -> (&[u8], &[u8]) {
    let len = HEADER_LEN + usize::from(u16::from_be_bytes([records[3], records[4]]));
    records.split_at(len)
}

/// Everything the client has to send.
pub fn written(client: &mut ClientConnection<'_, '_>) -> Vec<u8> {
    let mut out = Vec::new();
    let mut piece = [0u8; 97];
    while client.wants_write() {
        let n = client.write_tls_out(&mut piece);
        out.extend_from_slice(&piece[..n]);
    }
    out
}

/// What a client made of octets it was given.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Seen {
    pub statuses: Vec<Status>,
    pub data: Vec<u8>,
    pub written: Vec<u8>,
}

/// Gives the client `input`, `step` octets at a time, and processes until it wants more
/// after each; application data is taken as it comes, and so is what the client writes.
pub fn give_by(
    client: &mut ClientConnection<'_, '_>,
    input: &[u8],
    step: usize,
) -> Result<Seen, TLSError> {
    let mut seen = Seen::default();
    let mut rng = rng();
    for piece in input.chunks(step) {
        let mut piece = piece;
        loop {
            let n = client.read_tls(piece);
            piece = &piece[n..];
            loop {
                match client.process(&mut rng)? {
                    Status::WantsRead => break,
                    Status::WantsWrite => seen.written.extend(written(client)),
                    Status::Data => {
                        let mut out = [0u8; 61];
                        let n = client.recv_out(&mut out);
                        seen.data.extend_from_slice(&out[..n]);
                    }
                    Status::PeerClosed => {
                        seen.statuses.push(Status::PeerClosed);
                        return Ok(seen);
                    }
                    status => seen.statuses.push(status),
                }
            }
            if piece.is_empty() {
                break;
            }
        }
    }
    seen.written.extend(written(client));
    Ok(seen)
}

pub fn give(client: &mut ClientConnection<'_, '_>, input: &[u8]) -> Result<Seen, TLSError> {
    give_by(client, input, usize::MAX)
}

/// The buffers of a connection.
pub struct Buffers {
    pub incoming: Vec<u8>,
    pub outgoing: Vec<u8>,
    pub handshake: Vec<u8>,
}

impl Buffers {
    pub fn new() -> Self {
        Buffers { incoming: vec![0; 17000], outgoing: vec![0; 17000], handshake: vec![0; 8192] }
    }

    pub fn lend(&mut self) -> bouncycastle_tls::connection::ConnectionBuffers<'_> {
        bouncycastle_tls::connection::ConnectionBuffers {
            incoming: &mut self.incoming,
            outgoing: &mut self.outgoing,
            handshake: &mut self.handshake,
        }
    }
}
