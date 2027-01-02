//! What the server's tests are run with: the tests' credentials as the server takes them,
//! a client and a server joined in memory, and a scripted TLS 1.3 client built from the
//! crate's encoders and key schedule, which keeps its own transcript.
#![allow(dead_code)]

use crate::client_common::{
    Credential as TestCredential, HOST, LeafKey, Schedule, now, pki, plaintext, rng, schedule,
    split_record, suite_hash,
};
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{Hash, RNG};
use bouncycastle_digest::sha2::{SHA256, SHA384, SHA512};
use bouncycastle_digest::sm3::SM3;
use bouncycastle_modexp::rsa::{RSA2048, RSASSA_PSS};
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::certpath::TrustAnchor;
use bouncycastle_pkix::operator::{Credential, PKIXSignatureAlgorithm, PrivateKeyHandle};
use bouncycastle_pkix::x509::oid;
use bouncycastle_pkix::x509::{AlgorithmIdentifier, Certificate as X509Certificate};
use bouncycastle_rng::DefaultRNG;
use bouncycastle_tls::TLSError;
use bouncycastle_tls::alert::{Alert, AlertDescription};
use bouncycastle_tls::client::ClientConnection;
use bouncycastle_tls::clock::Clock as TicketClock;
use bouncycastle_tls::codec::Writer;
use bouncycastle_tls::codepoint::{
    CipherSuite, ExtensionType, HandshakeType, NamedGroup, ProtocolVersion, SignatureScheme,
};
use bouncycastle_tls::connection::Status;
use bouncycastle_tls::group::{AnyClientKeyShare, SharedSecret, SupportedGroup};
use bouncycastle_tls::handshake::extensions::KeyShareEntry;
use bouncycastle_tls::handshake::messages::{
    Certificate, CertificateRequest, CertificateVerify, ClientHello, EncryptedExtensions, Finished,
    KeyUpdate, NewSessionTicket, ServerHello,
};
use bouncycastle_tls::handshake::{self, Next};
use bouncycastle_tls::hazmat::key_schedule::{EarlySecret, PSKKind, PreSharedKey};
use bouncycastle_tls::record::{self, ContentType};
use bouncycastle_tls::resumption::{AESGCMTicketProtector, TicketProtector};
use bouncycastle_tls::server::ServerConnection;
use bouncycastle_tls::verify::{PKIXClientVerifier, PKIXServerVerifier, ServerCertificateVerifier};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

/// A value that a key handle, which is `Sync`, may change.
pub struct Shared<T>(Mutex<T>);

impl<T: Copy> Shared<T> {
    pub fn new(value: T) -> Self {
        Shared(Mutex::new(value))
    }

    pub fn get(&self) -> T {
        *self.0.lock().unwrap()
    }

    pub fn set(&self, value: T) {
        *self.0.lock().unwrap() = value;
    }
}

/// A private key as a token would hand it out: it signs what it is asked to under the
/// algorithm it is asked for, and nothing of the key is reached any other way.
pub struct TokenKey {
    key: &'static LeafKey,
    algorithm: AlgorithmIdentifier<'static>,
    /// The signatures made.
    pub signed: Shared<usize>,
    /// The key refuses to sign.
    pub broken: Shared<bool>,
    /// What the key says its longest signature is.
    pub max_signature_len: Shared<usize>,
}

impl PrivateKeyHandle for TokenKey {
    fn algorithm(&self) -> AlgorithmIdentifier<'static> {
        self.algorithm.clone()
    }

    fn max_signature_len(&self) -> usize {
        self.max_signature_len.get()
    }

    fn sign_out(
        &self,
        message: &[u8],
        algorithm: &AlgorithmIdentifier<'_>,
        _rng: &mut dyn RNG,
        signature: &mut [u8],
    ) -> Result<usize, PKIXError> {
        if self.broken.get() {
            return Err(PKIXError::AlgorithmMismatch);
        }
        let pss = |scheme, identifier: AlgorithmIdentifier<'static>| {
            (matches!(self.key, LeafKey::RSA2048(_)) && *algorithm == identifier).then_some(scheme)
        };
        let scheme = match self.key {
            LeafKey::P256(_) if algorithm.algorithm == oid::ECDSA_WITH_SHA256 => {
                SignatureScheme::ECDSA_SECP256R1_SHA256
            }
            LeafKey::P384(_) if algorithm.algorithm == oid::ECDSA_WITH_SHA384 => {
                SignatureScheme::ECDSA_SECP384R1_SHA384
            }
            LeafKey::Ed25519(_) if algorithm.algorithm == oid::ID_ED25519 => {
                SignatureScheme::ED25519
            }
            LeafKey::SM2(..) if algorithm.algorithm == oid::SM2_WITH_SM3 => {
                SignatureScheme::SM2SIG_SM3
            }
            _ => pss(
                SignatureScheme::RSA_PSS_RSAE_SHA256,
                <RSASSA_PSS<RSA2048, SHA256> as PKIXSignatureAlgorithm<256>>::algorithm_identifier(),
            )
            .or_else(|| {
                pss(
                    SignatureScheme::RSA_PSS_RSAE_SHA384,
                    <RSASSA_PSS<RSA2048, SHA384> as PKIXSignatureAlgorithm<256>>::algorithm_identifier(),
                )
            })
            .or_else(|| {
                pss(
                    SignatureScheme::RSA_PSS_RSAE_SHA512,
                    <RSASSA_PSS<RSA2048, SHA512> as PKIXSignatureAlgorithm<256>>::algorithm_identifier(),
                )
            })
            .ok_or(PKIXError::AlgorithmMismatch)?,
        };
        let value = self.key.sign(scheme, message);
        signature[..value.len()].copy_from_slice(&value);
        *self.signed.0.lock().unwrap() += 1;
        Ok(value.len())
    }
}

/// One of the tests' credentials as a server is given it: the key behind a handle, and
/// the chain as one run of DER.
pub struct Held {
    pub key: TokenKey,
    pub chain: Vec<u8>,
}

impl Held {
    pub fn new(credential: &'static TestCredential) -> Self {
        let leaf: &'static [u8] = &credential.chain[0];
        let certificate = X509Certificate::from_der(leaf).unwrap();
        let algorithm = certificate.tbs().subject_public_key_info.algorithm.clone();
        Held {
            key: TokenKey {
                key: &credential.key,
                algorithm,
                signed: Shared::new(0),
                broken: Shared::new(false),
                max_signature_len: Shared::new(256),
            },
            chain: credential.chain.concat(),
        }
    }

    pub fn credential(&self) -> Credential<'_> {
        Credential::new(&self.key, &self.chain)
    }
}

/// Runs `test` with a verifier that trusts the tests' root at the tests' time.
pub fn trusting<T>(test: impl FnOnce(&PKIXServerVerifier<'_>) -> T) -> T {
    let root = X509Certificate::from_der(&pki().root).unwrap();
    let anchors = [TrustAnchor::from_certificate(&root)];
    test(&PKIXServerVerifier::new(&anchors, &now))
}

/// Runs `test` with a verifier of clients that trusts the tests' root at the tests' time.
pub fn trusting_clients<T>(test: impl FnOnce(&PKIXClientVerifier<'_>) -> T) -> T {
    let root = X509Certificate::from_der(&pki().root).unwrap();
    let anchors = [TrustAnchor::from_certificate(&root)];
    test(&PKIXClientVerifier::new(&anchors, &now))
}

/// Either end of a connection.
pub use bouncycastle_tls::connection::Endpoint as End;

/// What one end made of a run, and what it wrote.
#[derive(Debug, Default)]
pub struct Seen {
    pub statuses: Vec<Status>,
    pub data: Vec<u8>,
    pub error: Option<TLSError>,
    /// Every octet the end wrote.
    pub wire: Vec<u8>,
}

impl Seen {
    pub fn established(&self) -> bool {
        self.statuses.contains(&Status::Established)
    }

    pub fn closed(&self) -> bool {
        self.statuses.contains(&Status::PeerClosed)
    }

    /// The records written: the type each has on the wire, and its length after the
    /// header.
    pub fn records(&self) -> Vec<(u8, usize)> {
        let mut rest = &self.wire[..];
        let mut records = Vec::new();
        while !rest.is_empty() {
            let (record, after) = split_record(rest);
            records.push((record[0], record.len() - record::HEADER_LEN));
            rest = after;
        }
        records
    }
}

/// Moves octets between the two ends, at most `chunk` at a time, until neither has more
/// to do, each end with its own RNG. An end that fails goes on being asked, so that its
/// alert reaches the other.
pub fn shuttle_with(
    ends: [&mut dyn End; 2],
    rngs: [&mut dyn RNG; 2],
    chunk: usize,
    seen: &mut [Seen; 2],
) {
    let [first, second] = ends;
    let [first_rng, second_rng] = rngs;
    let mut queues = [Vec::new(), Vec::new()];
    loop {
        let mut progress = false;
        for from in 0..2 {
            let to = 1 - from;
            let (writer, reader, rng): (&mut dyn End, &mut dyn End, &mut dyn RNG) = if from == 0 {
                (&mut *first, &mut *second, &mut *second_rng)
            } else {
                (&mut *second, &mut *first, &mut *first_rng)
            };
            let mut piece = vec![0u8; chunk.min(4096)];
            while writer.wants_write() {
                let n = writer.write_tls_out(&mut piece);
                seen[from].wire.extend_from_slice(&piece[..n]);
                queues[from].extend_from_slice(&piece[..n]);
                progress = true;
            }
            let n = queues[from].len().min(chunk);
            let taken = reader.read_tls(&queues[from][..n]);
            queues[from].drain(..taken);
            progress |= taken > 0;
            loop {
                match reader.process(rng) {
                    Err(error) => {
                        seen[to].error.get_or_insert(error);
                        break;
                    }
                    Ok(Status::WantsRead) => break,
                    Ok(Status::WantsWrite) => {
                        progress = true;
                        break;
                    }
                    Ok(Status::Data) => {
                        let mut out = [0u8; 61];
                        let n = reader.recv_out(&mut out);
                        seen[to].data.extend_from_slice(&out[..n]);
                        progress = true;
                    }
                    Ok(Status::PeerClosed) => {
                        if !seen[to].closed() {
                            seen[to].statuses.push(Status::PeerClosed);
                        }
                        break;
                    }
                    Ok(status) => {
                        seen[to].statuses.push(status);
                        progress = true;
                    }
                }
            }
        }
        if !progress {
            break;
        }
    }
}

/// [`shuttle_with`] between a client and a server, in that order, under the tests' RNG.
pub fn shuttle(
    client: &mut ClientConnection<'_, '_>,
    server: &mut ServerConnection<'_, '_>,
    chunk: usize,
    seen: &mut [Seen; 2],
) {
    let (mut one, mut two) = (rng(), rng());
    shuttle_with([client, server], [&mut one, &mut two], chunk, seen);
}

/// What a scripted client does about a pre-shared key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Psk {
    None,
    /// `pre_shared_key`, last, with `psk_key_exchange_modes`.
    Offered,
    /// `pre_shared_key` without `psk_key_exchange_modes`.
    WithoutModes,
    /// `pre_shared_key` with an extension after it.
    NotLast,
}

/// A ClientHello to send: what a client of this crate would, until a test changes it.
#[derive(Clone, Debug)]
pub struct Hello {
    pub versions: Option<Vec<ProtocolVersion>>,
    pub suites: Vec<CipherSuite>,
    pub session_id: Vec<u8>,
    pub compression: u8,
    pub groups: Option<Vec<NamedGroup>>,
    /// The groups key shares are sent for; one this crate does not have gets octets.
    pub shares: Option<Vec<NamedGroup>>,
    /// The key share to send in place of the first one made.
    pub first_share: Option<Vec<u8>>,
    pub schemes: Option<Vec<SignatureScheme>>,
    pub host: Option<Vec<u8>>,
    pub alpn: Vec<&'static [u8]>,
    pub limit: Option<u16>,
    pub early_data: bool,
    /// Extensions as they are, after the others and before a pre-shared key.
    pub extra: Vec<(ExtensionType, Vec<u8>)>,
    pub psk: Psk,
    /// A session to resume, offered as the last extension, where `psk` is `None`.
    pub session: Option<Offer>,
}

/// A session a scripted client offers: its ticket with an age, and a binder under its
/// key over the ClientHello as it is sent.
#[derive(Clone, Debug)]
pub struct Offer {
    pub ticket: Vec<u8>,
    pub obfuscated_age: u32,
    /// The pre-shared key, of the length of its hash: 32 octets for SHA-256 and SM3 and
    /// 48 for SHA-384.
    pub psk: Vec<u8>,
    /// The key's hash is SM3, not SHA-256.
    pub sm3: bool,
    pub strength: SecurityStrength,
    /// The `ke_modes`; none is no `psk_key_exchange_modes` at all.
    pub modes: Vec<u8>,
    pub binder: Binder,
    /// Identities with their binders, as they are, before the session's and after it.
    pub before: Vec<(Vec<u8>, Vec<u8>)>,
    pub after: Vec<(Vec<u8>, Vec<u8>)>,
}

/// The binder a scripted client sends for its session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Binder {
    /// The key's, over the transcript and the ClientHello up to its binders.
    Right,
    /// That with one bit turned.
    Flipped,
    /// The key's over the ClientHello alone, whatever came before it.
    OverTheHelloAlone,
    /// The key's over the ClientHello with its binders in it, as zeros.
    OverTheBinders,
    /// The key's under the label of an external pre-shared key.
    External,
    /// So many octets of zero.
    Zeros(usize),
}

impl Offer {
    /// An offer of `ticket`, whose key is `psk`, as a client of this crate makes it.
    pub fn new(ticket: &[u8], psk: &[u8]) -> Self {
        Offer {
            ticket: ticket.to_vec(),
            obfuscated_age: 0x1234_5678,
            psk: psk.to_vec(),
            sm3: false,
            strength: SecurityStrength::_128bit,
            modes: vec![1],
            binder: Binder::Right,
            before: Vec::new(),
            after: Vec::new(),
        }
    }

    fn binder_len(&self) -> usize {
        match self.binder {
            Binder::Zeros(len) => len,
            _ => self.psk.len(),
        }
    }

    /// `OfferedPsks`, with the session's binder as zeros.
    fn offered_psks(&self) -> Vec<u8> {
        let own = (self.ticket.clone(), vec![0u8; self.binder_len()]);
        let all: Vec<_> = self.before.iter().chain([&own]).chain(&self.after).collect();
        let mut identities = Vec::new();
        let mut binders = Vec::new();
        for (ticket, binder) in all {
            identities.extend((ticket.len() as u16).to_be_bytes());
            identities.extend(ticket);
            identities.extend(self.obfuscated_age.to_be_bytes());
            binders.push(binder.len() as u8);
            binders.extend(binder);
        }
        let mut psks = (identities.len() as u16).to_be_bytes().to_vec();
        psks.extend(identities);
        psks.extend((binders.len() as u16).to_be_bytes());
        psks.extend(binders);
        psks
    }

    /// Puts the session's binder into `hello`, a ClientHello that ends in
    /// [`offered_psks`](Self::offered_psks), after `transcript`.
    fn bind(&self, transcript: &[u8], hello: &mut [u8]) {
        let after: usize = self.after.iter().map(|(_, binder)| 1 + binder.len()).sum();
        let before: usize = self.before.iter().map(|(_, binder)| 1 + binder.len()).sum();
        let end = hello.len() - after;
        let start = end - self.binder_len();
        let truncated = start - 1 - before - 2;
        let over = match self.binder {
            Binder::Zeros(_) => return,
            Binder::OverTheHelloAlone => hello[..truncated].to_vec(),
            Binder::OverTheBinders => [transcript, hello].concat(),
            _ => [transcript, &hello[..truncated]].concat(),
        };
        let kind = match self.binder {
            Binder::External => PSKKind::External,
            _ => PSKKind::Resumption,
        };
        let mut binder = if self.psk.len() == 48 {
            let psk = PreSharedKey::<SHA384>::from_bytes(&self.psk, self.strength).unwrap();
            let key = EarlySecret::with_psk(&psk).unwrap().binder_key(kind).unwrap();
            let mut hash = SHA384::default();
            hash.do_update(&over);
            key.binder::<48>(&hash.do_final()).unwrap().to_vec()
        } else if self.sm3 {
            let psk = PreSharedKey::<SM3>::from_bytes(&self.psk, self.strength).unwrap();
            let key = EarlySecret::with_psk(&psk).unwrap().binder_key(kind).unwrap();
            let mut hash = SM3::default();
            hash.do_update(&over);
            key.binder::<32>(&hash.do_final()).unwrap().to_vec()
        } else {
            let psk = PreSharedKey::<SHA256>::from_bytes(&self.psk, self.strength).unwrap();
            let key = EarlySecret::with_psk(&psk).unwrap().binder_key(kind).unwrap();
            let mut hash = SHA256::default();
            hash.do_update(&over);
            key.binder::<32>(&hash.do_final()).unwrap().to_vec()
        };
        if self.binder == Binder::Flipped {
            binder[7] ^= 0x10;
        }
        hello[start..end].copy_from_slice(&binder);
    }
}

impl Default for Hello {
    fn default() -> Self {
        Hello {
            versions: Some(vec![ProtocolVersion::TLS_1_3]),
            suites: vec![
                CipherSuite::TLS_AES_128_GCM_SHA256,
                CipherSuite::TLS_AES_256_GCM_SHA384,
                CipherSuite::TLS_CHACHA20_POLY1305_SHA256,
            ],
            session_id: Vec::new(),
            compression: 0,
            groups: Some(vec![NamedGroup::X25519, NamedGroup::SECP256R1]),
            shares: Some(vec![NamedGroup::X25519]),
            first_share: None,
            schemes: Some(vec![
                SignatureScheme::ECDSA_SECP256R1_SHA256,
                SignatureScheme::ECDSA_SECP384R1_SHA384,
                SignatureScheme::ED25519,
                SignatureScheme::RSA_PSS_RSAE_SHA256,
            ]),
            host: Some(HOST.as_bytes().to_vec()),
            alpn: Vec::new(),
            limit: None,
            early_data: false,
            extra: Vec::new(),
            psk: Psk::None,
            session: None,
        }
    }
}

/// `OfferedPsks` with one identity and one binder (RFC 9846 Section 4.3.11).
const OFFERED_PSKS: [u8; 45] = {
    let mut psks = [0x5au8; 45];
    // identities<7..2^16-1>: one of `opaque identity<1..2^16-1>; uint32 age`.
    psks[0] = 0;
    psks[1] = 8;
    psks[2] = 0;
    psks[3] = 2;
    // binders<33..2^16-1>: one of `opaque PskBinderEntry<32..255>`.
    psks[10] = 0;
    psks[11] = 33;
    psks[12] = 32;
    psks
};

/// The type a `pre_shared_key` that is not to be last is written under.
const NOT_YET_PRE_SHARED_KEY: ExtensionType = ExtensionType(0xFF29);

fn message(write: impl FnOnce(&mut Writer<'_>) -> Result<(), TLSError>) -> Vec<u8> {
    let mut out = vec![0u8; 1 << 15];
    let mut writer = Writer::new(&mut out);
    write(&mut writer).unwrap();
    let len = writer.len();
    out.truncate(len);
    out
}

/// What the server's flight held.
#[derive(Debug)]
pub struct Flight {
    /// The extensions of the EncryptedExtensions, in order.
    pub extensions: Vec<(ExtensionType, Vec<u8>)>,
    /// The CertificateRequest, if there was one.
    pub request: Option<Request>,
    pub chain: Vec<Vec<u8>>,
    pub scheme: SignatureScheme,
    /// The lengths of the protected records it came in, after their headers.
    pub record_lens: Vec<usize>,
}

/// What a CertificateRequest held.
#[derive(Debug, PartialEq, Eq)]
pub struct Request {
    /// The types of its extensions, in order.
    pub extensions: Vec<ExtensionType>,
    pub schemes: Vec<SignatureScheme>,
    pub authorities: Option<Vec<Vec<u8>>>,
}

/// A Certificate message of `chain` under `context`, each entry with an extension or
/// without.
pub fn certificate_message(chain: &[Vec<u8>], context: &[u8], extension: bool) -> Vec<u8> {
    message(|out| {
        Certificate::write(out, context, |list| {
            chain.iter().try_for_each(|der| {
                list.entry(der, |e| {
                    if extension { e.raw(ExtensionType::STATUS_REQUEST, &[]) } else { Ok(()) }
                })
            })
        })
    })
}

/// What the ServerHello said, and whether a `change_cipher_spec` followed it.
#[derive(Debug)]
pub struct Answer {
    pub random: [u8; 32],
    pub session_id_echo: Vec<u8>,
    pub suite: CipherSuite,
    pub group: NamedGroup,
    pub extensions: Vec<ExtensionType>,
    pub change_cipher_spec: bool,
}

/// A scripted client.
pub struct Client {
    /// The ClientHello, as a handshake message.
    pub hello: Vec<u8>,
    random: [u8; 32],
    shares: Vec<AnyClientKeyShare>,
    transcript: Vec<u8>,
    suite: CipherSuite,
    keys: Option<Box<dyn Schedule>>,
    /// The session the ClientHello last made offers.
    session: Option<Offer>,
    /// The ServerHello selected the session, and the keys come of its key.
    pub resumed: bool,
}

impl Client {
    pub fn new(hello: &Hello) -> Client {
        let mut random = [0u8; 32];
        DefaultRNG::default().next_bytes_out(&mut random).unwrap();
        Client::with_random(hello, random, &[])
    }

    /// The client of `hello`, which follows `before` in the transcript.
    fn with_random(hello: &Hello, random: [u8; 32], before: &[u8]) -> Client {
        let mut rng = DefaultRNG::default();
        let mut shares = Vec::new();
        let mut entries = Vec::new();
        for (i, group) in hello.shares.iter().flatten().enumerate() {
            let mut encoded = match SupportedGroup::from_named_group(*group) {
                Some(group) => {
                    let share = AnyClientKeyShare::generate(group, &mut rng).unwrap();
                    let mut encoded = vec![0u8; group.client_share_len()];
                    share.share_out(&mut encoded).unwrap();
                    shares.push(share);
                    encoded
                }
                None => vec![9u8; 32],
            };
            if let Some(first) = hello.first_share.clone().filter(|_| i == 0) {
                encoded = first;
            }
            entries.push((*group, encoded));
        }
        let mut encoded = message(|out| {
            ClientHello::write(out, &random, &hello.session_id, hello.suites.iter().copied(), |e| {
                if let Some(host) = &hello.host {
                    e.server_name(host)?;
                }
                if let Some(versions) = &hello.versions {
                    e.supported_versions(versions.iter().copied())?;
                }
                if let Some(groups) = &hello.groups {
                    e.supported_groups(groups.iter().copied())?;
                }
                if hello.shares.is_some() {
                    e.key_shares(entries.iter().map(|(group, key_exchange)| KeyShareEntry {
                        group: *group,
                        key_exchange,
                    }))?;
                }
                if let Some(schemes) = &hello.schemes {
                    e.signature_algorithms(schemes.iter().copied())?;
                }
                if !hello.alpn.is_empty() {
                    e.alpn_protocols(hello.alpn.iter().copied())?;
                }
                if let Some(limit) = hello.limit {
                    e.raw(ExtensionType::RECORD_SIZE_LIMIT, &limit.to_be_bytes())?;
                }
                if hello.early_data {
                    e.raw(ExtensionType::EARLY_DATA, &[])?;
                }
                for (extension_type, data) in &hello.extra {
                    e.raw(*extension_type, data)?;
                }
                if matches!(hello.psk, Psk::Offered | Psk::NotLast) {
                    // psk_dhe_ke.
                    e.raw(ExtensionType::PSK_KEY_EXCHANGE_MODES, &[1, 1])?;
                }
                if let Some(session) = hello.session.as_ref().filter(|_| hello.psk == Psk::None) {
                    if !session.modes.is_empty() {
                        let modes = [&[session.modes.len() as u8][..], &session.modes].concat();
                        e.raw(ExtensionType::PSK_KEY_EXCHANGE_MODES, &modes)?;
                    }
                    e.raw(ExtensionType::PRE_SHARED_KEY, &session.offered_psks())?;
                }
                match hello.psk {
                    Psk::None => {}
                    Psk::NotLast => {
                        // The writer puts nothing after a pre_shared_key: it goes in
                        // under another type, which is changed below, before `padding`.
                        e.raw(NOT_YET_PRE_SHARED_KEY, &OFFERED_PSKS)?;
                        e.raw(ExtensionType(21), &[0; 4])?;
                    }
                    _ => e.raw(ExtensionType::PRE_SHARED_KEY, &OFFERED_PSKS)?,
                }
                Ok(())
            })
        });
        if hello.psk == Psk::NotLast {
            let placeholder = NOT_YET_PRE_SHARED_KEY.0.to_be_bytes();
            let at = encoded.windows(2).rposition(|pair| pair == placeholder).unwrap();
            encoded[at..at + 2].copy_from_slice(&ExtensionType::PRE_SHARED_KEY.0.to_be_bytes());
        }
        // The one compression method, after the header, the version, the random, the
        // session id and the suites.
        let at = 4 + 2 + 32 + 1 + hello.session_id.len() + 2 + 2 * hello.suites.len() + 1;
        encoded[at] = hello.compression;
        let session = hello.session.clone().filter(|_| hello.psk == Psk::None);
        if let Some(session) = &session {
            session.bind(before, &mut encoded);
        }
        Client {
            transcript: encoded.clone(),
            hello: encoded,
            random,
            shares,
            suite: CipherSuite::TLS_AES_128_GCM_SHA256,
            keys: None,
            session,
            resumed: false,
        }
    }

    /// The ClientHello's record.
    pub fn hello_record(&self) -> Vec<u8> {
        plaintext(ContentType::Handshake, &self.hello)
    }

    fn hash(&self) -> Vec<u8> {
        suite_hash(self.suite, &self.transcript)
    }

    /// Takes a HelloRetryRequest's record and a `change_cipher_spec` after it, all of
    /// `records`. The transcript is from here `message_hash` over the ClientHello, then
    /// the HelloRetryRequest (RFC 9846 Section 4.1), put together from the hash itself.
    pub fn read_retry(&mut self, records: &[u8]) -> Answer {
        let (first, rest) = split_record(records);
        let (content_type, encoded) = record::read_plaintext(first).unwrap();
        assert_eq!(content_type, ContentType::Handshake);
        assert_eq!(encoded[0], HandshakeType::SERVER_HELLO.0);
        let hello = ServerHello::decode(&encoded[handshake::HEADER_LEN..]).unwrap();
        assert!(hello.is_hello_retry_request());
        assert_eq!(hello.selected_version(), Some(ProtocolVersion::TLS_1_3));
        assert_eq!(hello.legacy_version, ProtocolVersion::TLS_1_2);
        assert_eq!(hello.legacy_compression_method, 0);
        self.suite = hello.cipher_suite;
        let hash = self.hash();
        self.transcript = vec![254, 0, 0, hash.len() as u8];
        self.transcript.extend(hash);
        self.transcript.extend_from_slice(encoded);
        let change_cipher_spec = rest == [0x14, 3, 3, 0, 1, 1];
        assert!(change_cipher_spec || rest.is_empty(), "something else follows");
        Answer {
            random: hello.random,
            session_id_echo: hello.legacy_session_id_echo.to_vec(),
            suite: hello.cipher_suite,
            group: hello.extensions.selected_group().unwrap(),
            extensions: hello.extensions.types().collect(),
            change_cipher_spec,
        }
    }

    /// The record of a second ClientHello, `hello` with the random of the first, and the
    /// key shares of it in place of those made before.
    pub fn second_hello(&mut self, hello: &Hello) -> Vec<u8> {
        let second = Client::with_random(hello, self.random, &self.transcript);
        self.shares = second.shares;
        self.session = second.session;
        self.transcript.extend_from_slice(&second.hello);
        self.hello = second.hello;
        self.hello_record()
    }

    /// Takes the ServerHello's record and a `change_cipher_spec` after it from the front
    /// of `records`, and derives the handshake keys. What follows is returned.
    pub fn read_server_hello<'r>(&mut self, records: &'r [u8]) -> (Answer, &'r [u8]) {
        let (first, mut rest) = split_record(records);
        let (content_type, encoded) = record::read_plaintext(first).unwrap();
        assert_eq!(content_type, ContentType::Handshake);
        assert_eq!(encoded[0], HandshakeType::SERVER_HELLO.0);
        let hello = ServerHello::decode(&encoded[handshake::HEADER_LEN..]).unwrap();
        assert!(!hello.is_hello_retry_request());
        assert_eq!(hello.selected_version(), Some(ProtocolVersion::TLS_1_3));
        assert_eq!(hello.legacy_version, ProtocolVersion::TLS_1_2);
        assert_eq!(hello.legacy_compression_method, 0);
        let share = hello.extensions.key_share().unwrap();
        let at = self
            .shares
            .iter()
            .position(|mine| mine.group().named_group() == share.group)
            .expect("a share for a group none was sent for");
        let mut shared = SharedSecret::default();
        self.shares
            .swap_remove(at)
            .shared_secret_out(share.group, share.key_exchange, &mut shared)
            .unwrap();
        self.suite = hello.cipher_suite;
        self.transcript.extend_from_slice(encoded);
        let mut keys = schedule(self.suite, true);
        // "the server sends a "pre_shared_key" extension indicating the selected
        // identity" (RFC 9846 Section 4.3.11): the session's, by its place.
        let psk = hello.extensions.selected_identity().map(|selected| {
            let session = self.session.as_ref().expect("a pre-shared key that was not offered");
            assert_eq!(usize::from(selected), session.before.len(), "the identity selected");
            (&session.psk[..], session.strength)
        });
        self.resumed = psk.is_some();
        keys.start_handshake(psk, &shared, &self.hash());
        self.keys = Some(keys);
        let change_cipher_spec = rest.starts_with(&[0x14, 3, 3, 0, 1, 1]);
        if change_cipher_spec {
            rest = &rest[6..];
        }
        let answer = Answer {
            random: hello.random,
            session_id_echo: hello.legacy_session_id_echo.to_vec(),
            suite: hello.cipher_suite,
            group: share.group,
            extensions: hello.extensions.types().collect(),
            change_cipher_spec,
        };
        (answer, rest)
    }

    /// Takes the server's flight, all of `records`: the messages are in order, the
    /// CertificateVerify is the first certificate's key's over the transcript as it is
    /// kept here, and the Finished is the keys'. The server's application key follows.
    pub fn read_flight(&mut self, records: &[u8]) -> Flight {
        let mut rest = records;
        let mut content = Vec::new();
        let mut record_lens = Vec::new();
        while !rest.is_empty() {
            let (record, after) = split_record(rest);
            let (content_type, part) = self.open(record).unwrap();
            assert_eq!(content_type, ContentType::Handshake);
            record_lens.push(record.len() - record::HEADER_LEN);
            content.extend(part);
            rest = after;
        }
        let mut rest = &content[..];
        fn next(rest: &mut &[u8], expected: HandshakeType) -> (Vec<u8>, Vec<u8>) {
            let Next::Message { message, rest: after } =
                handshake::next_message(rest, handshake::MAX_BODY_LEN).unwrap()
            else {
                panic!("the flight ends within a message");
            };
            assert_eq!(message.msg_type, expected);
            *rest = after;
            (message.body.to_vec(), message.encoded.to_vec())
        }
        let (body, encoded) = next(&mut rest, HandshakeType::ENCRYPTED_EXTENSIONS);
        let extensions = EncryptedExtensions::decode(&body).unwrap().extensions;
        let extensions =
            extensions.iter().map(|e| (e.extension_type, e.data.to_vec())).collect::<Vec<_>>();
        self.transcript.extend(encoded);

        if self.resumed {
            // "As the server is authenticating via a PSK, it does not send a Certificate
            // or a CertificateVerify message" (RFC 9846 Section 2.2), nor asks for one.
            let (body, encoded) = next(&mut rest, HandshakeType::FINISHED);
            assert_eq!(body, self.keys.as_ref().unwrap().server_finished(&self.hash()));
            self.transcript.extend(encoded);
            assert!(rest.is_empty(), "something follows the server's Finished");
            let hash = self.hash();
            self.keys.as_mut().unwrap().start_application(&hash);
            let scheme = SignatureScheme(0);
            return Flight { extensions, request: None, chain: Vec::new(), scheme, record_lens };
        }
        let request = (rest[0] == HandshakeType::CERTIFICATE_REQUEST.0).then(|| {
            let (body, encoded) = next(&mut rest, HandshakeType::CERTIFICATE_REQUEST);
            let request = CertificateRequest::decode(&body).unwrap();
            assert!(request.certificate_request_context.is_empty());
            self.transcript.extend(encoded);
            Request {
                extensions: request.extensions.iter().map(|e| e.extension_type).collect(),
                schemes: request.extensions.signature_algorithms().unwrap().iter().collect(),
                authorities: request
                    .extensions
                    .certificate_authorities()
                    .map(|names| names.iter().map(<[u8]>::to_vec).collect()),
            }
        });

        let (body, encoded) = next(&mut rest, HandshakeType::CERTIFICATE);
        let certificate = Certificate::decode(&body).unwrap();
        assert!(certificate.certificate_request_context.is_empty());
        assert!(certificate.entries().all(|entry| entry.extensions.is_empty()));
        let chain: Vec<Vec<u8>> =
            certificate.entries().map(|entry| entry.cert_data.to_vec()).collect();
        self.transcript.extend(encoded);

        let (body, encoded) = next(&mut rest, HandshakeType::CERTIFICATE_VERIFY);
        let verify = CertificateVerify::decode(&body).unwrap();
        let mut signed = vec![0x20u8; 64];
        signed.extend_from_slice(b"TLS 1.3, server CertificateVerify");
        signed.push(0);
        signed.extend(self.hash());
        // The path is not what is checked here.
        PKIXServerVerifier::new(&[], &now)
            .verify_signature(&chain[0], verify.algorithm, &signed, verify.signature)
            .expect("the CertificateVerify is not the key's over the transcript");
        let scheme = verify.algorithm;
        self.transcript.extend(encoded);

        let (body, encoded) = next(&mut rest, HandshakeType::FINISHED);
        assert_eq!(body, self.keys.as_ref().unwrap().server_finished(&self.hash()));
        self.transcript.extend(encoded);
        assert!(rest.is_empty(), "something follows the server's Finished");
        let hash = self.hash();
        self.keys.as_mut().unwrap().start_application(&hash);
        Flight { extensions, request, chain, scheme, record_lens }
    }

    /// A handshake message of the client's own in its record, and in the transcript.
    pub fn handshake(&mut self, message: &[u8]) -> Vec<u8> {
        self.transcript.extend_from_slice(message);
        self.seal(ContentType::Handshake, message)
    }

    /// A CertificateVerify under `scheme` by `key`, over the transcript as it is after
    /// `context`.
    pub fn certificate_verify(
        &self,
        key: &LeafKey,
        scheme: SignatureScheme,
        context: &str,
    ) -> Vec<u8> {
        let mut signed = vec![0x20u8; 64];
        signed.extend_from_slice(context.as_bytes());
        signed.push(0);
        signed.extend(self.hash());
        let signature = key.sign(scheme, &signed);
        message(|out| CertificateVerify::write(out, scheme, &signature))
    }

    /// The Finished message, with its `verify_data` as it should be or not.
    pub fn finished_message(&self, right: bool) -> Vec<u8> {
        let mut verify_data = self.keys.as_ref().unwrap().client_finished(&self.hash());
        if !right {
            verify_data[0] ^= 1;
        }
        message(|out| Finished::write(out, &verify_data))
    }

    /// The client's Finished in its record, and the move to the application write key.
    pub fn finished(&mut self) -> Vec<u8> {
        let finished = self.finished_message(true);
        let record = self.seal(ContentType::Handshake, &finished);
        self.transcript.extend_from_slice(&finished);
        self.keys.as_mut().unwrap().read_application();
        record
    }

    /// What an authentication after the handshake is over, before its own messages: the
    /// handshake through the client's Finished, and `request` (RFC 9846 Section 4.5).
    pub fn transcript_with(&self, request: &[u8]) -> Vec<u8> {
        [&self.transcript[..], request].concat()
    }

    /// A CertificateVerify under `scheme` by `key` over `transcript`, after `context`.
    pub fn certificate_verify_over(
        &self,
        key: &LeafKey,
        scheme: SignatureScheme,
        context: &str,
        transcript: &[u8],
    ) -> Vec<u8> {
        let mut signed = vec![0x20u8; 64];
        signed.extend_from_slice(context.as_bytes());
        signed.push(0);
        signed.extend(suite_hash(self.suite, transcript));
        let signature = key.sign(scheme, &signed);
        message(|out| CertificateVerify::write(out, scheme, &signature))
    }

    /// A Finished over `transcript` under the secret the client writes under now.
    pub fn finished_over(&self, transcript: &[u8]) -> Vec<u8> {
        let hash = suite_hash(self.suite, transcript);
        let verify_data = self.keys.as_ref().unwrap().client_finished(&hash);
        message(|out| Finished::write(out, &verify_data))
    }

    /// The answer to `request`, a CertificateRequest message that came after the
    /// handshake, as it should be: a Certificate under the request's context, of
    /// `credential`'s chain with a CertificateVerify under its scheme, or of none, and a
    /// Finished.
    pub fn authentication(
        &self,
        request: &[u8],
        credential: Option<(&TestCredential, SignatureScheme)>,
    ) -> Vec<Vec<u8>> {
        let context =
            CertificateRequest::decode(&request[4..]).unwrap().certificate_request_context;
        let chain = credential.map_or(&[][..], |(credential, _)| &credential.chain[..]);
        let mut messages = vec![certificate_message(chain, context, false)];
        let mut transcript = [&self.transcript_with(request)[..], &messages[0]].concat();
        if let Some((credential, scheme)) = credential {
            const CONTEXT: &str = "TLS 1.3, client CertificateVerify";
            let verify =
                self.certificate_verify_over(&credential.key, scheme, CONTEXT, &transcript);
            transcript.extend_from_slice(&verify);
            messages.push(verify);
        }
        messages.push(self.finished_over(&transcript));
        messages
    }

    /// The handshake content of `records`, which are handshake records and nothing else.
    pub fn read_handshake(&mut self, records: &[u8]) -> Vec<u8> {
        let (mut rest, mut content) = (records, Vec::new());
        while !rest.is_empty() {
            let (record, after) = split_record(rest);
            let (content_type, part) = self.open(record).unwrap();
            assert_eq!(content_type, ContentType::Handshake);
            content.extend(part);
            rest = after;
        }
        content
    }

    pub fn seal(&mut self, content_type: ContentType, content: &[u8]) -> Vec<u8> {
        self.keys.as_mut().unwrap().seal(content_type, content, 0)
    }

    pub fn open(&mut self, record: &[u8]) -> Result<(ContentType, Vec<u8>), TLSError> {
        self.keys.as_mut().unwrap().open(record)
    }

    pub fn export(&self, label: &[u8], context: &[u8], len: usize) -> Vec<u8> {
        self.keys.as_ref().unwrap().export(label, context, len)
    }

    pub fn key_update(&mut self, request: KeyUpdate) -> Vec<u8> {
        let update = message(|out| request.write(out));
        let record = self.seal(ContentType::Handshake, &update);
        self.keys.as_mut().unwrap().update_write();
        record
    }

    pub fn update_read(&mut self) {
        self.keys.as_mut().unwrap().update_read();
    }

    pub fn alert(&mut self, description: AlertDescription) -> Vec<u8> {
        self.seal(ContentType::Alert, &Alert::new(description).encode())
    }

    /// The NewSessionTickets of `records`, which are handshake records and nothing else,
    /// each with the key the client's schedule gives its nonce, after the client's
    /// Finished.
    pub fn read_tickets(&mut self, records: &[u8]) -> Vec<Ticket> {
        let mut rest = records;
        let mut content = Vec::new();
        while !rest.is_empty() {
            let (record, after) = split_record(rest);
            let (content_type, part) = self.open(record).unwrap();
            assert_eq!(content_type, ContentType::Handshake);
            content.extend(part);
            rest = after;
        }
        let mut rest = &content[..];
        let mut tickets = Vec::new();
        while !rest.is_empty() {
            let Next::Message { message, rest: after } =
                handshake::next_message(rest, handshake::MAX_BODY_LEN).unwrap()
            else {
                panic!("the tickets end within a message");
            };
            assert_eq!(message.msg_type, HandshakeType::NEW_SESSION_TICKET);
            let ticket = NewSessionTicket::decode(message.body).unwrap();
            // "the server ... never puts `early_data` in a ticket": no extension at all.
            assert_eq!(ticket.extensions.iter().count(), 0);
            let (psk, strength) =
                self.keys.as_ref().unwrap().ticket_psk(&self.hash(), ticket.ticket_nonce);
            tickets.push(Ticket {
                lifetime: ticket.ticket_lifetime,
                age_add: ticket.ticket_age_add,
                nonce: ticket.ticket_nonce.to_vec(),
                ticket: ticket.ticket.to_vec(),
                psk,
                strength,
            });
            rest = after;
        }
        tickets
    }

    pub fn ticket(&self) -> Vec<u8> {
        message(|out| NewSessionTicket::write(out, 3600, 1, &[0], &[9; 32], |_| Ok(())))
    }
}

/// A NewSessionTicket a scripted client was sent, and the key its own schedule gives it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ticket {
    pub lifetime: u32,
    pub age_add: u32,
    pub nonce: Vec<u8>,
    pub ticket: Vec<u8>,
    pub psk: Vec<u8>,
    pub strength: SecurityStrength,
}

/// Everything the server has to send.
pub fn written(server: &mut ServerConnection<'_, '_>) -> Vec<u8> {
    let mut out = Vec::new();
    let mut piece = [0u8; 97];
    while server.wants_write() {
        let n = server.write_tls_out(&mut piece);
        out.extend_from_slice(&piece[..n]);
    }
    out
}

/// What a server made of octets it was given.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Taken {
    pub statuses: Vec<Status>,
    pub data: Vec<u8>,
    pub written: Vec<u8>,
}

/// Gives the server `input`, `step` octets at a time, and processes until it wants more
/// after each; application data is taken as it comes, and so is what the server writes.
pub fn give_by(
    server: &mut ServerConnection<'_, '_>,
    input: &[u8],
    step: usize,
) -> Result<Taken, TLSError> {
    let mut taken = Taken::default();
    let mut rng = rng();
    let pieces: Vec<&[u8]> =
        if input.is_empty() { vec![input] } else { input.chunks(step).collect() };
    for piece in pieces {
        let mut piece = piece;
        loop {
            let n = server.read_tls(piece);
            piece = &piece[n..];
            loop {
                match server.process(&mut rng)? {
                    Status::WantsRead => break,
                    Status::WantsWrite => taken.written.extend(written(server)),
                    Status::Data => {
                        let mut out = [0u8; 61];
                        let n = server.recv_out(&mut out);
                        taken.data.extend_from_slice(&out[..n]);
                    }
                    Status::PeerClosed => {
                        taken.statuses.push(Status::PeerClosed);
                        return Ok(taken);
                    }
                    status => taken.statuses.push(status),
                }
            }
            if piece.is_empty() {
                break;
            }
        }
    }
    taken.written.extend(written(server));
    Ok(taken)
}

pub fn give(server: &mut ServerConnection<'_, '_>, input: &[u8]) -> Result<Taken, TLSError> {
    give_by(server, input, usize::MAX)
}

/// A clock that is set.
pub struct Clock(pub AtomicU64);

impl Clock {
    pub fn at(millis: u64) -> Self {
        Clock(AtomicU64::new(millis))
    }

    pub fn advance(&self, millis: u64) {
        self.0.fetch_add(millis, Ordering::Relaxed);
    }
}

impl TicketClock for Clock {
    fn unix_millis(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

/// The crate's protector, under the tests' key.
pub fn ticket_protector() -> AESGCMTicketProtector {
    let key: [u8; 32] = core::array::from_fn(|i| 0xC3 ^ i as u8);
    let key = KeyMaterial::<32>::from_bytes_as_type(&key, KeyType::SymmetricCipherKey).unwrap();
    AESGCMTicketProtector::new(*b"test key", &key).unwrap()
}

/// A ticket protector for the tests, and for nothing else: a ticket is the protector's
/// tag and the state in the clear. It counts what it is asked to open.
pub struct TestProtector {
    pub tag: [u8; 8],
    pub opened: AtomicUsize,
    /// Opening fails, as a protector whose key store is gone might.
    pub broken: AtomicBool,
    /// Sealing fails likewise.
    pub seals_broken: AtomicBool,
    /// Octets of zero after the state in a ticket sealed for a connection.
    pub padding: AtomicUsize,
    pub sealed: AtomicUsize,
    /// The tickets it seals before it has no more to give.
    pub seals_left: AtomicUsize,
}

impl TestProtector {
    pub fn new(tag: u8) -> Self {
        TestProtector {
            tag: [tag; 8],
            opened: AtomicUsize::new(0),
            broken: AtomicBool::new(false),
            seals_broken: AtomicBool::new(false),
            padding: AtomicUsize::new(0),
            sealed: AtomicUsize::new(0),
            seals_left: AtomicUsize::new(usize::MAX),
        }
    }

    pub fn seal(&self, state: &[u8]) -> Vec<u8> {
        [&self.tag[..], state].concat()
    }

    pub fn opened(&self) -> usize {
        self.opened.load(Ordering::Relaxed)
    }
}

pub const PROTECTOR_FAILED: TLSError = TLSError::KeySchedule("the test protector is broken");

impl TicketProtector for TestProtector {
    fn seal_out(
        &self,
        _rng: &mut dyn RNG,
        state: &[u8],
        out: &mut [u8],
    ) -> Result<Option<usize>, TLSError> {
        self.sealed.fetch_add(1, Ordering::Relaxed);
        if self.seals_broken.load(Ordering::Relaxed) {
            return Err(PROTECTOR_FAILED);
        }
        if self.seals_left.load(Ordering::Relaxed) == 0 {
            return Ok(None);
        }
        self.seals_left.fetch_sub(1, Ordering::Relaxed);
        let mut ticket = self.seal(state);
        ticket.resize(ticket.len() + self.padding.load(Ordering::Relaxed), 0);
        let room = TLSError::OutputTooShort { required: ticket.len() };
        out.get_mut(..ticket.len()).ok_or(room)?.copy_from_slice(&ticket);
        Ok(Some(ticket.len()))
    }

    fn open_out(&self, ticket: &[u8], out: &mut [u8]) -> Result<Option<usize>, TLSError> {
        self.opened.fetch_add(1, Ordering::Relaxed);
        if self.broken.load(Ordering::Relaxed) {
            return Err(PROTECTOR_FAILED);
        }
        let Some(state) = ticket.strip_prefix(&self.tag) else {
            return Ok(None);
        };
        // What does not fit is not one of this protector's.
        let Some(room) = out.get_mut(..state.len()) else {
            return Ok(None);
        };
        room.copy_from_slice(state);
        Ok(Some(state.len()))
    }
}

/// What a ticket's state is made of.
#[derive(Clone, Debug)]
pub struct TicketContents {
    pub version: u8,
    pub suite: CipherSuite,
    pub strength: u8,
    pub issued_at: u64,
    pub authenticated_at: u64,
    pub lifetime: u32,
    pub age_add: u32,
    /// The name the session was made under, if it was under one.
    pub name: Option<Vec<u8>>,
    pub psk: Vec<u8>,
}

impl TicketContents {
    /// A ticket issued at `issued_at` to a client of the tests' server under `suite`: 128
    /// bits, for an hour.
    pub fn new(suite: CipherSuite, issued_at: u64) -> Self {
        let hash_len = if suite == CipherSuite::TLS_AES_256_GCM_SHA384 { 48 } else { 32 };
        TicketContents {
            version: 1,
            suite,
            strength: SecurityStrength::_128bit as u8,
            issued_at,
            authenticated_at: issued_at,
            lifetime: 3600,
            age_add: 0x0A0B_0C0D,
            name: Some(HOST.as_bytes().to_vec()),
            psk: (0..hash_len).map(|i| 0x70 + i as u8).collect(),
        }
    }

    /// The state: the version, the suite, the strength, when the ticket was issued and
    /// when its client's server was authenticated, the lifetime, `ticket_age_add`,
    /// SHA-256 over the name in lower case, and the key with its length.
    pub fn state(&self) -> Vec<u8> {
        let mut state = vec![self.version];
        state.extend(self.suite.0.to_be_bytes());
        state.push(self.strength);
        state.extend(self.issued_at.to_be_bytes());
        state.extend(self.authenticated_at.to_be_bytes());
        state.extend(self.lifetime.to_be_bytes());
        state.extend(self.age_add.to_be_bytes());
        let mut name = SHA256::default();
        name.do_update(&self.name.clone().unwrap_or_default().to_ascii_lowercase());
        state.extend(name.do_final());
        state.push(self.psk.len() as u8);
        state.extend(&self.psk);
        state
    }

    /// An offer of the ticket `protector` seals the state into, with its key.
    pub fn offer(&self, protector: &TestProtector) -> Offer {
        let mut offer = Offer::new(&protector.seal(&self.state()), &self.psk);
        // A key that is none has no binder: zeros stand for it.
        if ![32, 48].contains(&self.psk.len()) || self.psk.iter().all(|octet| *octet == 0) {
            offer.psk = vec![1; 32];
            offer.binder = Binder::Zeros(32);
        }
        // A strength a key cannot have leaves the offer's own.
        if let Some(strength) = SecurityStrength::try_from(self.strength)
            .ok()
            .filter(|strength| *strength != SecurityStrength::None)
        {
            offer.strength = strength;
        }
        offer
    }
}
