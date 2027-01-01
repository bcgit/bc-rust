//! Whole connections, a client's and a server's of this crate against each other, each call
//! that handles a key run over a painted stack: the making of the client, by `new` and by
//! `new_resuming`, every `process` of either end, `update_keys`, `session_out`,
//! `export_keying_material_out`, `tls_exporter_channel_binding_out`,
//! `request_client_authentication`, `send`, `recv_out` and `close`. The octets go between the
//! two a record at a time, so that one call is one step of the handshake.
//!
//! What is searched for is computed here, by a key schedule of this program's own (HMAC over
//! the suite's hash, RFC 9846 Section 7.1) from the client's draws and what went over the
//! wire, and it is checked on the way: the records open under its keys, the binders and the
//! exported keys are its own, and a session's record holds its ticket's key. Every stack is
//! searched for every secret of its run, whichever step derived it.
//!
//! The connection itself is searched as well ([`Scan::holds`]), as it lies in memory when it
//! is made, after each call from the end of its handshake on, after it has failed or been
//! closed, and after it is dropped: for every secret of its run but those it then holds, and
//! for a second copy of those. A secret moved out of a connection and not cleared, or carried
//! into what a connection never writes of itself by the stack it was built over, is found
//! there. Both ends are built where they stay, over a painted stack, so that what is found
//! is the library's and not this program's.
//!
//! The phases of one run, under each suite: a full handshake with its tickets; a handshake
//! that resumes the first ticket's session; one that resumes the second's after a
//! HelloRetryRequest, whose second ClientHello has a binder of its own; a full handshake whose
//! two ends have a device ([`bouncycastle_tls::device::HandshakeDevice`]) derive the traffic
//! secrets; and one that fails, the record of the client's Finished changed on its way. Each of the first
//! four goes on to a key update by each end, an export, a request for the client's
//! certificate, which it has none of, application data each way and each end's closure.

use super::*;
use bouncycastle_core::key_material::KeyType;
use bouncycastle_core::symmetric_key::AEADInPlaceDecryptionKey;
use bouncycastle_core::traits::RNG;
use bouncycastle_ec::ecdsa::{ECDSA, ECDSAPrivateKey};
use bouncycastle_ec::sm2::SM2PrivateKey;
use bouncycastle_pkix::asn1::{IA5String, Int};
use bouncycastle_pkix::operator::sm2::{DEFAULT_SIGNER_ID, SM2PrivateKeyHandle};
use bouncycastle_pkix::operator::{AnyPrivateKey, ContentSigner, Credential, KeySigner};
use bouncycastle_pkix::pkcs::PrivateKeyInfo;
use bouncycastle_pkix::pkcs::algorithms::ExportablePrivateKey;
use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
use bouncycastle_pkix::x509::{
    CertificateBuilder, ExtensionsBuilder, GeneralName, GeneralNames, KeyUsage, NameBuilder, Time,
    Validity,
};
use bouncycastle_tls::clock::Clock;
use bouncycastle_tls::codepoint::{ExtensionType, HandshakeType, NamedGroup};
use bouncycastle_tls::connection::Status;
use bouncycastle_tls::device::{DeviceHandle, HandshakeDevice, SuiteHash};
use bouncycastle_tls::handshake::messages::{KeyUpdate, NewSessionTicket};
use bouncycastle_tls::hazmat::record::RecordOpener;
use bouncycastle_tls::resumption::{AESGCMTicketProtector, ClientSession, MAX_SESSION_LEN};
use bouncycastle_tls::server::{
    ClientAuthentication, ClientCertificate, ServerConfig, ServerConnection,
};
use bouncycastle_tls::shangmi;
use bouncycastle_tls::verify::ClientCertificateVerifier;
use std::collections::HashMap;
use std::sync::Mutex;

/// The name the certificates are for.
const HOST: &str = "server.test";

/// The suite's hash, as this program's own key schedule uses it.
#[derive(Clone, Copy)]
struct Kdf {
    hash_len: usize,
    block_len: usize,
    hash: fn(&[&[u8]]) -> Vec<u8>,
    /// The hash as it lies in memory with the octets given taken in.
    state: fn(&[u8]) -> Vec<u8>,
}

fn state_of<H: Hash + Default>(data: &[u8]) -> Vec<u8> {
    let mut hash = H::default();
    hash.do_update(data);
    memory_image(&hash)
}

fn hash_of<H: Hash + Default>(parts: &[&[u8]]) -> Vec<u8> {
    let mut hash = H::default();
    for part in parts {
        hash.do_update(part);
    }
    let mut out = vec![0u8; hash.output_len()];
    hash.do_final_out(&mut out);
    out
}

impl Kdf {
    fn of(hash: SuiteHash) -> Self {
        match hash {
            SuiteHash::SHA256 => Kdf {
                hash_len: 32,
                block_len: 64,
                hash: hash_of::<SHA256>,
                state: state_of::<SHA256>,
            },
            SuiteHash::SHA384 => Kdf {
                hash_len: 48,
                block_len: 128,
                hash: hash_of::<SHA384>,
                state: state_of::<SHA384>,
            },
            SuiteHash::SM3 => {
                Kdf { hash_len: 32, block_len: 64, hash: hash_of::<SM3>, state: state_of::<SM3> }
            }
        }
    }

    fn hash(&self, data: &[u8]) -> Vec<u8> {
        (self.hash)(&[data])
    }

    /// HMAC (RFC 2104) under a key no longer than the hash's block.
    fn hmac(&self, key: &[u8], data: &[&[u8]]) -> Vec<u8> {
        let mut block = vec![0u8; self.block_len];
        block[..key.len()].copy_from_slice(key);
        let inner_pad: Vec<u8> = block.iter().map(|b| b ^ 0x36).collect();
        let outer_pad: Vec<u8> = block.iter().map(|b| b ^ 0x5C).collect();
        let inner = (self.hash)(&[&[&inner_pad[..]], data].concat());
        (self.hash)(&[&outer_pad, &inner])
    }

    /// The schedule's "0".
    fn zeros(&self) -> Vec<u8> {
        vec![0u8; self.hash_len]
    }

    /// `HKDF-Extract(salt, ikm)` (RFC 5869 Section 2.2).
    fn extract(&self, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
        self.hmac(salt, &[ikm])
    }

    /// `HKDF-Expand-Label(secret, label, context, len)` (RFC 9846 Section 7.1), for a `len`
    /// of one block of HKDF-Expand at most.
    fn expand_label(&self, secret: &[u8], label: &[u8], context: &[u8], len: usize) -> Vec<u8> {
        assert!(len <= self.hash_len);
        let info = [
            &(len as u16).to_be_bytes()[..],
            &[(6 + label.len()) as u8],
            b"tls13 ",
            label,
            &[context.len() as u8],
            context,
        ]
        .concat();
        let mut out = self.hmac(secret, &[&info, &[1]]);
        out.truncate(len);
        out
    }

    /// `Derive-Secret(secret, label, "")`.
    fn derive_over_nothing(&self, secret: &[u8], label: &[u8]) -> Vec<u8> {
        self.expand_label(secret, label, &self.hash(&[]), self.hash_len)
    }

    fn secret(&self, secret: &[u8], label: &[u8], context: &[u8]) -> Vec<u8> {
        self.expand_label(secret, label, context, self.hash_len)
    }
}

/// A server's digest of what a second ClientHello has to repeat of the first, whose `body`
/// this is: SHA-256 over what comes before its extensions and, of each extension but
/// `key_share`, `early_data`, `pre_shared_key` and `padding`, its type, its length as 64
/// bits and its data.
fn repeated_digest(body: &[u8]) -> Vec<u8> {
    let varies = [
        ExtensionType::KEY_SHARE,
        ExtensionType::EARLY_DATA,
        ExtensionType::PRE_SHARED_KEY,
        ExtensionType::PADDING,
    ];
    let hello = ClientHello::decode(body).unwrap();
    let block: usize = hello.extensions.iter().map(|extension| 4 + extension.data.len()).sum();
    let mut parts = vec![body[..body.len() - block - 2].to_vec()];
    for extension in hello.extensions.iter() {
        if !varies.contains(&extension.extension_type) {
            parts.push(extension.extension_type.0.to_be_bytes().to_vec());
            parts.push((extension.data.len() as u64).to_be_bytes().to_vec());
            parts.push(extension.data.to_vec());
        }
    }
    hash_of::<SHA256>(&parts.iter().map(Vec::as_slice).collect::<Vec<_>>())
}

/// Drops what `slot` holds where it lies and returns the slot's memory as that left it,
/// before the slot is written as empty: an assignment of `None` may copy a frame of this
/// program's over the payload (rustc 1.88 does on arm64), which is not the connection's drop.
fn dropped<T>(slot: &mut Option<T>) -> Vec<u8> {
    if let Some(value) = slot.as_mut() {
        // SAFETY: a live value, dropped once: the slot is overwritten below without a drop.
        unsafe { core::ptr::drop_in_place(value) };
    }
    let image = memory_image(&*slot);
    // SAFETY: a valid place to write, whose value was dropped above.
    unsafe { core::ptr::write(slot, None) };
    image
}

/// A call that was run over a painted stack.
#[derive(Clone, Copy, PartialEq)]
enum Call {
    New,
    Session,
    NewResuming,
    Process,
    UpdateKeys,
    SessionOut,
    Export,
    ChannelBinding,
    RequestAuthentication,
    Send,
    Recv,
    Close,
}

/// One such call: whose it was, the record it was given, what the end then had to send,
/// what it gave its caller (a session's record, an exported key), the stack it left, the
/// connection as it then lay in memory, if it had been made, and whether the call ended it.
struct Event {
    client: bool,
    call: Call,
    fed: Option<Vec<u8>>,
    wrote: Vec<u8>,
    gave: Vec<u8>,
    stack: Vec<u8>,
    image: Vec<u8>,
    failed: bool,
}

/// A connection as it lay in memory after a call, by the call's name, and the secrets it may
/// then hold.
type Image = (String, Vec<u8>, Vec<Vec<u8>>);

/// One run's steps, its secrets, what of it is public and its connections' images.
type Run = (Vec<Step>, Values, Vec<Vec<u8>>, Vec<Image>);

/// One direction of a connection, as this program follows it.
struct Direction<K> {
    secret: Vec<u8>,
    /// What the AEAD is given or holds for a record of the key the direction is under, by
    /// name: the IV, and the words of the key's state as limbs and bit-reversed.
    record_values: Values,
    opener: Option<RecordOpener<K>>,
    /// The secret, its key and IV, and the key as the AEAD holds it, in each form.
    held: Vec<Vec<u8>>,
    /// Handshake octets that are not yet a whole message.
    pending: Vec<u8>,
    generation: usize,
}

impl<K> Direction<K> {
    fn new() -> Self {
        Direction {
            secret: Vec::new(),
            record_values: Values::new(),
            opener: None,
            held: Vec::new(),
            pending: Vec::new(),
            generation: 0,
        }
    }
}

/// The shared secret of the exchange a ServerHello's key share completes, and the private
/// half of the client's share: of the group, the server's share and whether the share
/// answers a HelloRetryRequest.
type SecretFor<'a> = &'a dyn Fn(NamedGroup, &[u8], bool) -> (Vec<u8>, Values);

/// One connection as this program follows it from the wire: its transcript, its secrets and
/// the keys its records are under.
struct Shadow<'a, K, const KEY_LEN: usize> {
    kdf: Kdf,
    name: String,
    psk: Option<Vec<u8>>,
    secret_for: SecretFor<'a>,
    transcript: Vec<u8>,
    retried: bool,
    handshake: Vec<u8>,
    main: Vec<u8>,
    resumption: Vec<u8>,
    exporter: Vec<u8>,
    client: Direction<K>,
    server: Direction<K>,
    /// The application traffic secrets, the client's until its Finished has gone.
    client_application: Vec<u8>,
    ticket_psks: Vec<Vec<u8>>,
    /// How many of the tickets' sessions the client has given out.
    sessions_given: usize,
    /// Every secret of the connection.
    values: Values,
    /// What an observer of the connection, or its peer, has: the records, the handshake
    /// messages and the transcript hashes.
    public: Vec<Vec<u8>>,
    /// What each record held, and the [`Direction::record_values`] of the key it is under if
    /// it is protected.
    records: HashMap<Vec<u8>, (String, Values)>,
    /// Those of the keys the call being followed sealed or opened a record under.
    record_values: Values,
}

/// A call as it is reported.
struct Step {
    name: String,
    stack: Vec<u8>,
    /// The [`Direction::record_values`] of the keys it sealed or opened a record under: the
    /// AEAD is given each IV as a record's nonce, but for the sequence number in its last
    /// octets.
    record_values: Values,
}

impl<'a, K, const KEY_LEN: usize> Shadow<'a, K, KEY_LEN>
where
    K: FromKeyMaterial<KEY_LEN> + AEADInPlaceDecryptionKey<KEY_LEN, 12, 16>,
{
    fn new(kdf: Kdf, name: &str, psk: Option<Vec<u8>>, secret_for: SecretFor<'a>) -> Self {
        Shadow {
            kdf,
            name: name.into(),
            psk,
            secret_for,
            transcript: Vec::new(),
            retried: false,
            handshake: Vec::new(),
            main: Vec::new(),
            resumption: Vec::new(),
            exporter: Vec::new(),
            client: Direction::new(),
            server: Direction::new(),
            client_application: Vec::new(),
            ticket_psks: Vec::new(),
            sessions_given: 0,
            values: Values::new(),
            public: Vec::new(),
            records: HashMap::new(),
            record_values: Values::new(),
        }
    }

    fn value(&mut self, what: &str, value: &[u8]) {
        if !self.values.iter().any(|(_, known)| known == value) {
            self.values.push((format!("{}: {what}", self.name), value.to_vec()));
        }
    }

    /// Puts a direction under a traffic secret: its key and IV (Section 7.3), named, and
    /// what opens the records under them.
    fn protect(&mut self, from_client: bool, what: &str, secret: Vec<u8>) {
        let key = self.kdf.expand_label(&secret, b"key", &[], KEY_LEN);
        let iv = self.kdf.expand_label(&secret, b"iv", &[], 12);
        self.value(&format!("{what} traffic secret"), &secret);
        self.value(&format!("{what} key"), &key);
        self.value(&format!("{what} IV"), &iv);
        let material =
            KeyMaterial::<KEY_LEN>::from_bytes_as_type(&key, KeyType::SymmetricCipherKey).unwrap();
        // The key as the AEAD holds it, which is what a sealer or an opener moved by value
        // would leave: its words of six different octets or more, so that a length or a
        // flag in it is not searched for.
        let held = K::from_key_material_allow_weak(&material).unwrap();
        // The whole of it is held as well, which only marks, for the comparison of two runs, the
        // words the filter leaves out.
        let image = memory_image(&held);
        let words: Vec<u8> = image
            .chunks_exact(8)
            .filter(|word| word.iter().collect::<HashSet<_>>().len() >= 6)
            .flatten()
            .copied()
            .collect();
        self.value(&format!("{what} key, as the AEAD holds it"), &words);
        // GHASH reads its subkey out of that state as big-endian limbs, and multiplies by
        // their bit reversals as well (`reverse_bits` of the limb: each octet reversed, in
        // the order the state has them).
        let limbs: Vec<u8> = words.chunks_exact(8).flat_map(|w| w.iter().rev().copied()).collect();
        let reversed: Vec<u8> = words.iter().map(|octet| octet.reverse_bits()).collect();
        let name = |form: &str| format!("{}: {what} {form}", self.name);
        let record_values = vec![
            (name("IV"), iv.clone()),
            (name("key, as the AEAD holds it, as limbs"), limbs),
            (name("key, as the AEAD holds it, bit-reversed"), reversed),
        ];
        for (_, value) in &record_values[1..] {
            if !self.values.iter().any(|(_, known)| known == value) {
                self.values.extend(record_values[1..].iter().cloned());
                break;
            }
        }
        let direction = if from_client { &mut self.client } else { &mut self.server };
        direction.opener = Some(RecordOpener::new(held, &iv.try_into().unwrap()));
        direction.held = record_values.iter().map(|(_, value)| value.clone()).collect();
        direction.held.extend([secret.clone(), key, words, image]);
        direction.record_values = record_values;
        direction.secret = secret;
    }

    fn transcript_hash(&mut self) -> Vec<u8> {
        let hash = self.kdf.hash(&self.transcript);
        self.public.push(hash.clone());
        // What a connection's own hash of the transcript holds is of the messages alone.
        self.public.push((self.kdf.state)(&self.transcript));
        hash
    }

    /// The Early Secret: `HKDF-Extract(0, PSK)`, or `HKDF-Extract(0, 0)`.
    fn early(&self) -> Vec<u8> {
        let zeros = self.kdf.zeros();
        self.kdf.extract(&zeros, self.psk.as_ref().unwrap_or(&zeros))
    }

    /// The octets one end had to send after a call: its records, each opened and read.
    fn wrote(&mut self, from_client: bool, mut octets: &[u8]) {
        while !octets.is_empty() {
            let len = record::HEADER_LEN + u16::from_be_bytes([octets[3], octets[4]]) as usize;
            let (record, rest) = octets.split_at(len);
            octets = rest;
            self.public.push(record.to_vec());
            let mut under = Values::new();
            let held = match record[0] {
                20 => "a change_cipher_spec".into(),
                21 => "an alert".into(),
                22 => self.handshake_octets(from_client, &record[record::HEADER_LEN..]),
                _ => {
                    let direction = if from_client { &mut self.client } else { &mut self.server };
                    under = direction.record_values.clone();
                    self.record_values.extend(under.clone());
                    let mut opened = record.to_vec();
                    let (content_type, n) = direction
                        .opener
                        .as_mut()
                        .expect("a protected record before the keys")
                        .open_inplace(&mut opened)
                        .expect("a record that this program's keys do not open");
                    let content = &opened[record::HEADER_LEN..record::HEADER_LEN + n];
                    match content_type {
                        ContentType::Handshake => self.handshake_octets(from_client, content),
                        ContentType::Alert => "an alert".into(),
                        _ => "application data".into(),
                    }
                }
            };
            self.records.insert(record.to_vec(), (held, under));
        }
    }

    /// The handshake octets of one record: the names of the messages they complete.
    fn handshake_octets(&mut self, from_client: bool, content: &[u8]) -> String {
        let direction = if from_client { &mut self.client } else { &mut self.server };
        direction.pending.extend_from_slice(content);
        let mut names = Vec::new();
        loop {
            let direction = if from_client { &self.client } else { &self.server };
            let Ok(handshake::Next::Message { message, .. }) =
                handshake::next_message(&direction.pending, handshake::MAX_BODY_LEN)
            else {
                break;
            };
            let (msg_type, encoded) = (message.msg_type, message.encoded.to_vec());
            let direction = if from_client { &mut self.client } else { &mut self.server };
            direction.pending.drain(..encoded.len());
            names.push(self.message(from_client, msg_type, &encoded));
        }
        if names.is_empty() { "part of a handshake message".into() } else { names.join(", ") }
    }

    /// One handshake message: what it does to the transcript and the keys. Returns its name.
    fn message(&mut self, from_client: bool, msg_type: HandshakeType, encoded: &[u8]) -> String {
        self.public.push(encoded.to_vec());
        let kdf = self.kdf;
        let body = &encoded[handshake::HEADER_LEN..];
        match (from_client, msg_type) {
            (true, HandshakeType::CLIENT_HELLO) => {
                if let Some(psk) = self.psk.clone() {
                    // The binder is the ClientHello's last octets, over the transcript up
                    // to its list of binders (Section 4.3.11.2).
                    let (truncated, binder) = encoded.split_at(encoded.len() - kdf.hash_len);
                    let truncated = &truncated[..truncated.len() - 3];
                    let early = self.early();
                    let binder_key = kdf.derive_over_nothing(&early, b"res binder");
                    let finished_key = kdf.secret(&binder_key, b"finished", &[]);
                    let hash = kdf.hash(&[&self.transcript[..], truncated].concat());
                    assert_eq!(kdf.hmac(&finished_key, &[&hash]), binder, "not the binder");
                    self.public.push(hash);
                    self.value("pre-shared key", &psk);
                    self.value("Early Secret", &early);
                    self.value("binder key", &binder_key);
                    self.value("binder's finished key", &finished_key);
                }
                self.transcript.extend_from_slice(encoded);
                // What an end's hashes of the transcript hold while it waits for the answer:
                // a client that has no suite yet runs each hash of its profile.
                self.public.push((kdf.state)(&self.transcript));
                self.public.push(state_of::<SHA256>(&self.transcript));
                self.public.push(state_of::<SHA384>(&self.transcript));
                "ClientHello".into()
            }
            (false, HandshakeType::SERVER_HELLO) => {
                let hello = ServerHello::decode(body).unwrap();
                if hello.is_hello_retry_request() {
                    // "the first ClientHello is replaced with a special synthetic handshake
                    // message of handshake type "message_hash"" (Section 4.4.1).
                    let hash = kdf.hash(&self.transcript);
                    // What the server keeps of the first ClientHello, in its place.
                    self.public.push(repeated_digest(&self.transcript[handshake::HEADER_LEN..]));
                    self.transcript =
                        [&[254, 0, 0, kdf.hash_len as u8], &hash[..], encoded].concat();
                    self.public.push(hash);
                    self.public.push((kdf.state)(&self.transcript));
                    self.retried = true;
                    return "HelloRetryRequest".into();
                }
                assert_eq!(hello.extensions.selected_identity().is_some(), self.psk.is_some());
                self.transcript.extend_from_slice(encoded);
                let entry = hello.extensions.key_share().unwrap();
                let (shared, private) =
                    (self.secret_for)(entry.group, entry.key_exchange, self.retried);
                for (what, value) in private {
                    self.value(&what, &value);
                }
                let early = self.early();
                let salt = kdf.derive_over_nothing(&early, b"derived");
                self.handshake = kdf.extract(&salt, &shared);
                let hash = self.transcript_hash();
                self.value("shared secret", &shared);
                if self.psk.is_some() {
                    self.value("Early Secret's derived salt", &salt);
                }
                self.value("Handshake Secret", &self.handshake.clone());
                for (who, label) in [("client", b"c hs traffic"), ("server", b"s hs traffic")] {
                    let secret = kdf.secret(&self.handshake, label, &hash);
                    let finished = kdf.secret(&secret, b"finished", &[]);
                    self.value(&format!("{who} handshake finished key"), &finished);
                    self.protect(who == "client", &format!("{who} handshake"), secret);
                }
                "ServerHello".into()
            }
            (false, HandshakeType::FINISHED) if self.main.is_empty() => {
                self.transcript.extend_from_slice(encoded);
                let hash = self.transcript_hash();
                let salt = kdf.derive_over_nothing(&self.handshake, b"derived");
                self.main = kdf.extract(&salt, &kdf.zeros());
                self.exporter = kdf.secret(&self.main, b"exp master", &hash);
                self.client_application = kdf.secret(&self.main, b"c ap traffic", &hash);
                let server = kdf.secret(&self.main, b"s ap traffic", &hash);
                self.value("Handshake Secret's derived salt", &salt);
                self.value("Main Secret", &self.main.clone());
                self.value("exporter secret", &self.exporter.clone());
                self.protect(false, "server application", server);
                "Finished".into()
            }
            (true, HandshakeType::FINISHED) if self.resumption.is_empty() => {
                self.transcript.extend_from_slice(encoded);
                let hash = self.transcript_hash();
                self.resumption = kdf.secret(&self.main, b"res master", &hash);
                self.value("resumption secret", &self.resumption.clone());
                self.protect(true, "client application", self.client_application.clone());
                "Finished".into()
            }
            (false, HandshakeType::NEW_SESSION_TICKET) => {
                let ticket = NewSessionTicket::decode(body).unwrap();
                let psk = kdf.secret(&self.resumption, b"resumption", ticket.ticket_nonce);
                self.value(&format!("ticket {}'s pre-shared key", self.ticket_psks.len()), &psk);
                // What a client adds to its ticket's age, as it is kept.
                self.public.push(ticket.ticket_age_add.to_ne_bytes().to_vec());
                self.ticket_psks.push(psk);
                "NewSessionTicket".into()
            }
            (_, HandshakeType::KEY_UPDATE) => {
                // "Both sender and receiver MUST encrypt their KeyUpdate messages with the
                // old keys" (Section 4.7.3): the next record is under the new.
                let who = if from_client { "client" } else { "server" };
                let direction = if from_client { &mut self.client } else { &mut self.server };
                direction.generation += 1;
                let generation = direction.generation;
                let secret = kdf.secret(&direction.secret, b"traffic upd", &[]);
                self.protect(
                    from_client,
                    &format!("{who} application (update {generation})"),
                    secret,
                );
                "KeyUpdate".into()
            }
            _ => {
                self.transcript.extend_from_slice(encoded);
                self.transcript_hash();
                // A request after the handshake is answered with a Finished under the key
                // of the client's traffic secret as it then is (Section 4.5).
                if msg_type == HandshakeType::CERTIFICATE_REQUEST {
                    let finished = kdf.secret(&self.client.secret, b"finished", &[]);
                    self.value("client finished key after the handshake", &finished);
                }
                match msg_type {
                    HandshakeType::ENCRYPTED_EXTENSIONS => "EncryptedExtensions".into(),
                    HandshakeType::CERTIFICATE => "Certificate".into(),
                    HandshakeType::CERTIFICATE_VERIFY => "CertificateVerify".into(),
                    HandshakeType::CERTIFICATE_REQUEST => "CertificateRequest".into(),
                    HandshakeType::FINISHED => "Finished".into(),
                    other => format!("a handshake message of type {}", other.0),
                }
            }
        }
    }

    /// What an end holds once the handshake is done: what its records are under in each
    /// direction, the exporter secret until it closes, and the resumption secret if it is a
    /// client that takes tickets (a server's has gone with its tickets, in the call that
    /// read the client's Finished).
    fn held(&self, resumption: bool, exporter: bool) -> Vec<Vec<u8>> {
        let mut held = [&self.client.held[..], &self.server.held[..]].concat();
        held.extend(resumption.then(|| self.resumption.clone()));
        held.extend(exporter.then(|| self.exporter.clone()));
        held
    }

    /// `TLS-Exporter(label, context, len)` (Section 7.5), with the secret it comes of.
    fn export(&mut self, label: &[u8], context: &[u8], len: usize) -> Vec<u8> {
        let secret = self.kdf.derive_over_nothing(&self.exporter, label);
        let exported = self.kdf.expand_label(&secret, b"exporter", &self.kdf.hash(context), len);
        self.value("exporter's secret of the label", &secret);
        self.value("exported key", &exported);
        exported
    }

    /// What a call is reported as, with the [`Direction::record_values`] of the keys it
    /// sealed or opened a record under, and what it did to this record of the connection.
    fn follow(&mut self, event: &Event) -> (String, Values) {
        self.record_values.clear();
        let who = if event.client { "client" } else { "server" };
        let what = match event.call {
            Call::New => "ClientConnection::new".into(),
            Call::Session => "ClientSession::from_bytes".into(),
            Call::NewResuming => "ClientConnection::new_resuming".into(),
            Call::UpdateKeys => format!("{who}, update_keys"),
            Call::RequestAuthentication => "server, request_client_authentication".into(),
            Call::Send => format!("{who}, send"),
            Call::Recv => format!("{who}, recv_out"),
            Call::Close => format!("{who}, close"),
            Call::SessionOut => {
                let psk = &self.ticket_psks[self.sessions_given];
                assert!(event.gave.windows(psk.len()).any(|at| at == &psk[..]), "not its key");
                self.sessions_given += 1;
                "client, session_out".into()
            }
            Call::Export => {
                assert_eq!(self.export(EXPORT_LABEL, &[], EXPORT_LEN), event.gave, "not its key");
                format!("{who}, export_keying_material_out")
            }
            Call::ChannelBinding => {
                let binding = self.export(CHANNEL_BINDING_LABEL, &[], EXPORT_LEN);
                assert_eq!(binding, event.gave, "not its channel binding");
                format!("{who}, tls_exporter_channel_binding_out")
            }
            Call::Process => match &event.fed {
                Some(record) => match self.records.get(record).cloned() {
                    Some((held, under)) => {
                        self.record_values.extend(under);
                        format!("{who}, process, of {held}")
                    }
                    // One that was changed on its way.
                    None => {
                        self.public.push(record.clone());
                        format!("{who}, process, of a record that does not open")
                    }
                },
                None => format!("{who}, process, again"),
            },
        };
        self.wrote(event.client, &event.wrote);
        (what, self.record_values.clone())
    }
}

const EXPORT_LABEL: &[u8] = b"EXPORTER-stack-harness";
const EXPORT_LEN: usize = 32;
/// The label of the `tls-exporter` channel binding (RFC 9266 Section 2).
const CHANNEL_BINDING_LABEL: &[u8] = b"EXPORTER-Channel-Binding";

/// The length of the application data each end sends.
const DATA_LEN: usize = 48;

const X25519_ALONE: &[SupportedGroup] = &[SupportedGroup::X25519];
const P256_ALONE: &[SupportedGroup] = &[SupportedGroup::Secp256r1];
const BOTH_GROUPS: &[SupportedGroup] = &[SupportedGroup::X25519, SupportedGroup::Secp256r1];

/// What a device's frames are overwritten to, in 64-bit words: more than a key exchange
/// over X25519 or curveSM2 and this program's key schedule use.
const DEVICE_WIPED_WORDS: usize = 8192;

#[derive(Default)]
struct DeviceState {
    next: u64,
    keys: HashMap<u64, (SupportedGroup, Box<Option<AnyClientKeyShare>>)>,
    secrets: HashMap<u64, Vec<u8>>,
    /// The last shared secret.
    shared: Vec<u8>,
    seed: Vec<u8>,
    drawn: usize,
}

impl DeviceState {
    fn hold(&mut self, secret: Vec<u8>) -> DeviceHandle {
        self.next += 1;
        self.secrets.insert(self.next, secret);
        DeviceHandle(self.next)
    }

    /// An RNG of its own for each key, from the seed.
    fn rng(&mut self) -> Rng {
        self.drawn += 1;
        rng_of(&bytes_of(&format!("{:02x?} {}", self.seed, self.drawn), SEED_LEN))
    }
}

/// A device in software, which keeps what it derives on the heap and overwrites the stack
/// it used, so that what a connection's stack is found to hold is the connection's.
#[derive(Default)]
struct Device(Mutex<DeviceState>);

impl Device {
    /// Forgets everything, and draws from `seed` from here on.
    fn reset(&self, seed: &[u8]) {
        *self.0.lock().unwrap() = DeviceState { seed: seed.to_vec(), ..Default::default() };
    }

    fn shared(&self) -> Vec<u8> {
        self.0.lock().unwrap().shared.clone()
    }
}

impl HandshakeDevice for Device {
    fn serves(&self, _: SupportedGroup) -> bool {
        true
    }

    fn exports(&self) -> bool {
        true
    }

    fn generate_key(&self, group: SupportedGroup) -> Result<DeviceHandle, TLSError> {
        in_wiped_frame::<DEVICE_WIPED_WORDS, _>(|| {
            let mut state = self.0.lock().unwrap();
            let mut key = Box::new(None);
            let mut rng = state.rng();
            AnyClientKeyShare::generate_out(group, &mut rng, &mut key)?;
            state.next += 1;
            let handle = state.next;
            state.keys.insert(handle, (group, key));
            Ok(DeviceHandle(handle))
        })
    }

    fn client_share_out(
        &self,
        _: SupportedGroup,
        key: DeviceHandle,
        share: &mut [u8],
    ) -> Result<(), TLSError> {
        in_wiped_frame::<DEVICE_WIPED_WORDS, _>(|| {
            let state = self.0.lock().unwrap();
            state.keys[&key.0].1.as_ref().as_ref().unwrap().share_out(share).map(drop)
        })
    }

    fn client_agree(
        &self,
        group: SupportedGroup,
        key: DeviceHandle,
        server_share: &[u8],
    ) -> Result<DeviceHandle, TLSError> {
        in_wiped_frame::<DEVICE_WIPED_WORDS, _>(|| {
            let mut state = self.0.lock().unwrap();
            let mut shared = Box::new(SharedSecret::default());
            let key = state.keys.get_mut(&key.0).unwrap().1.take().unwrap();
            key.shared_secret_out(group.named_group(), server_share, &mut shared)?;
            state.shared = shared.ref_to_bytes().to_vec();
            Ok(state.hold(shared.ref_to_bytes().to_vec()))
        })
    }

    fn server_agree_out(
        &self,
        group: SupportedGroup,
        client_share: &[u8],
        server_share: &mut [u8],
    ) -> Result<DeviceHandle, TLSError> {
        in_wiped_frame::<DEVICE_WIPED_WORDS, _>(|| {
            let mut state = self.0.lock().unwrap();
            let mut shared = Box::new(SharedSecret::default());
            let mut rng = state.rng();
            any_server_share_out(group, &mut rng, client_share, server_share, &mut shared)?;
            state.shared = shared.ref_to_bytes().to_vec();
            Ok(state.hold(shared.ref_to_bytes().to_vec()))
        })
    }

    fn handshake_secrets_out(
        &self,
        hash: SuiteHash,
        shared_secret: DeviceHandle,
        transcript_hash: &[u8],
        client: &mut [u8],
        server: &mut [u8],
    ) -> Result<DeviceHandle, TLSError> {
        in_wiped_frame::<DEVICE_WIPED_WORDS, _>(|| {
            let kdf = Kdf::of(hash);
            let mut state = self.0.lock().unwrap();
            let early = kdf.extract(&kdf.zeros(), &kdf.zeros());
            let salt = kdf.derive_over_nothing(&early, b"derived");
            let handshake = kdf.extract(&salt, &state.secrets[&shared_secret.0]);
            client.copy_from_slice(&kdf.secret(&handshake, b"c hs traffic", transcript_hash));
            server.copy_from_slice(&kdf.secret(&handshake, b"s hs traffic", transcript_hash));
            Ok(state.hold(handshake))
        })
    }

    fn application_secrets_out(
        &self,
        hash: SuiteHash,
        handshake_secret: DeviceHandle,
        transcript_hash: &[u8],
        client: &mut [u8],
        server: &mut [u8],
        exporter: Option<&mut [u8]>,
    ) -> Result<(), TLSError> {
        in_wiped_frame::<DEVICE_WIPED_WORDS, _>(|| {
            let kdf = Kdf::of(hash);
            let state = self.0.lock().unwrap();
            let salt = kdf.derive_over_nothing(&state.secrets[&handshake_secret.0], b"derived");
            let main = kdf.extract(&salt, &kdf.zeros());
            client.copy_from_slice(&kdf.secret(&main, b"c ap traffic", transcript_hash));
            server.copy_from_slice(&kdf.secret(&main, b"s ap traffic", transcript_hash));
            if let Some(exporter) = exporter {
                exporter.copy_from_slice(&kdf.secret(&main, b"exp master", transcript_hash));
            }
            Ok(())
        })
    }

    fn release(&self, handle: DeviceHandle) {
        in_wiped_frame::<DEVICE_WIPED_WORDS, _>(|| {
            let mut state = self.0.lock().unwrap();
            state.keys.remove(&handle.0);
            state.secrets.remove(&handle.0);
        })
    }
}

/// A verifier that takes every certificate and every signature: what is looked at here is
/// the keys of the connection, and the two ends are this program's.
struct Accepting(&'static [SignatureScheme]);

impl ClientCertificateVerifier for Accepting {
    fn supported_schemes(&self) -> &[SignatureScheme] {
        self.0
    }

    fn verify_certificates(&self, _: &Certificate<'_>) -> Result<(), TLSError> {
        Ok(())
    }

    fn verify_signature(
        &self,
        _: &[u8],
        _: SignatureScheme,
        _: &[u8],
        _: &[u8],
    ) -> Result<(), TLSError> {
        Ok(())
    }
}

impl ServerCertificateVerifier for Accepting {
    fn supported_schemes(&self) -> &[SignatureScheme] {
        self.0
    }

    fn verify_certificates(&self, _: &Certificate<'_>, _: &ServerName<'_>) -> Result<(), TLSError> {
        Ok(())
    }

    fn verify_signature(
        &self,
        _: &[u8],
        _: SignatureScheme,
        _: &[u8],
        _: &[u8],
    ) -> Result<(), TLSError> {
        Ok(())
    }
}

/// The time of every connection: a ticket is offered at the age of zero.
struct At(u64);

impl Clock for At {
    fn unix_millis(&self) -> u64 {
        self.0
    }
}

/// A certificate for `key` and [`HOST`], which `signer` signs.
fn certificate(key: &impl SubjectPublicKey, signer: impl ContentSigner) -> Vec<u8> {
    let (mut issuer_scratch, mut subject_scratch) = (Vec::new(), Vec::new());
    let (mut spki_scratch, mut extensions_scratch) = (Vec::new(), Vec::new());
    let issuer = NameBuilder::new_vec_backed(&mut issuer_scratch).with_common_name("leaf").finish();
    let subject =
        NameBuilder::new_vec_backed(&mut subject_scratch).with_common_name("leaf").finish();
    let names = [GeneralName::DNSName(IA5String::new(HOST).unwrap())];
    let extensions = ExtensionsBuilder::new_vec_backed(&mut extensions_scratch)
        .with_subject_alt_name(false, &GeneralNames::from_slice(&names))
        .with_key_usage(true, KeyUsage::digitalSignature);
    let year = |year| Time::new(year, 1, 1, 0, 0, 0).unwrap();
    CertificateBuilder::new(
        Int::new(&[7]).unwrap(),
        issuer.unwrap(),
        Validity::new(year(2026), year(2036)),
        subject.unwrap(),
        key.to_spki_vec_backed(&mut spki_scratch).unwrap(),
    )
    .with_extensions(extensions.finish().unwrap())
    .sign(signer)
    .unwrap()
}

/// The servers' credentials, each a key and a certificate it signed itself: a P-256 one, and
/// an SM2 one for RFC 8998's profile.
pub(crate) struct Credentials {
    p256: Box<AnyPrivateKey>,
    p256_certificate: Vec<u8>,
    sm2: Box<SM2PrivateKey>,
    sm2_certificate: Vec<u8>,
    /// The two private keys.
    values: Values,
}

impl Credentials {
    pub(crate) fn generate() -> Self {
        let mut rng = FixedSeedRNG::new(bytes_of("credentials", 4096));
        let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
        let signer = KeySigner::<ECDSA<P256, SHA256>, _, 64>::new(&sk, &mut rng).unwrap();
        let p256_certificate = certificate(&pk, signer);
        let mut values = Values::new();
        push_integer(&mut values, "the P-256 credential's private key", &sk.encode());
        let mut scratch = vec![0u8; 1024];
        let info = sk.to_private_key_info(&mut scratch).unwrap();
        let mut key_info = vec![0u8; info.encoded_len().unwrap()];
        info.encode_out(&mut key_info).unwrap();
        let info = PrivateKeyInfo::from_der(&key_info).unwrap();
        let p256 = Box::new(AnyPrivateKey::from_private_key_info(&info).unwrap());

        let (pk, sk) = SM2PrivateKey::generate(&mut rng).unwrap();
        let sm2 = Box::new(sk);
        push_integer(&mut values, "the SM2 credential's private key", &sm2.encode());
        let handle = SM2PrivateKeyHandle::new(&sm2).with_signer_id(DEFAULT_SIGNER_ID).unwrap();
        let sm2_certificate = certificate(&pk, handle.key_signer(&mut rng).unwrap());
        Credentials { p256, p256_certificate, sm2, sm2_certificate, values }
    }
}

/// What every `process` of `end` does with `input`, a record at a time, each call over a
/// painted stack, and every `recv_out` of what a record held: returns what the end had to
/// send. `on_session` is called when a ticket has come. A `process` fails if `fails`, which
/// is the end of it, and only then.
#[allow(clippy::too_many_arguments)]
fn take<E: Endpoint>(
    scan: &mut Scan,
    events: &mut Vec<Event>,
    client: bool,
    end: &mut E,
    rng: &mut dyn RNG,
    mut input: &[u8],
    fails: bool,
    mut on_session: impl FnMut(&mut Scan, &mut Vec<Event>, &mut E),
) -> Vec<u8> {
    let mut out = Vec::new();
    let mut data = [0u8; 256];
    while !input.is_empty() {
        let len = record::HEADER_LEN + u16::from_be_bytes([input[3], input[4]]) as usize;
        let (record, rest) = input.split_at(len);
        input = rest;
        assert_eq!(end.read_tls(record), len);
        let mut fed = Some(record.to_vec());
        loop {
            let result = scan.run(|| end.process(&mut *rng));
            let wrote = flush(end);
            out.extend_from_slice(&wrote);
            if result != Ok(Status::WantsRead) || !wrote.is_empty() {
                events.push(Event {
                    client,
                    call: Call::Process,
                    fed: fed.take(),
                    wrote,
                    gave: Vec::new(),
                    stack: scan.buf.clone(),
                    image: memory_image(&*end),
                    failed: result.is_err(),
                });
            }
            let Ok(status) = result else {
                assert!(fails && input.is_empty(), "a connection that fails");
                return out;
            };
            match status {
                Status::WantsRead | Status::PeerClosed => break,
                Status::SessionReceived => on_session(scan, events, end),
                Status::Data => {
                    // The last of them gives nothing, and is a call as the others are.
                    loop {
                        let taken = scan.run(|| end.recv_out(&mut data));
                        events.push(Event {
                            client,
                            call: Call::Recv,
                            fed: None,
                            wrote: Vec::new(),
                            gave: Vec::new(),
                            stack: scan.buf.clone(),
                            image: memory_image(&*end),
                            failed: false,
                        });
                        if taken == 0 {
                            break;
                        }
                    }
                }
                _ => {}
            }
        }
    }
    assert!(!fails, "a connection that does not fail");
    out
}

/// What `end` has to send.
fn flush(end: &mut impl Endpoint) -> Vec<u8> {
    let mut out = Vec::new();
    let mut piece = [0u8; 4096];
    while end.wants_write() {
        let n = end.write_tls_out(&mut piece);
        out.extend_from_slice(&piece[..n]);
    }
    out
}

/// One connection of a run.
struct Phase<'c> {
    name: &'static str,
    client: &'c ClientConfig<'c>,
    server: &'c ServerConfig<'c>,
    /// Which of the run's sessions the client offers.
    resumes: Option<usize>,
    /// The client's key shares, and the one it sends after a HelloRetryRequest.
    shares: &'c [Share],
    retry_share: Option<&'c Share>,
    /// Whether the two ends have a device derive their secrets. The client then takes no
    /// tickets, and keeps no resumption secret.
    device: bool,
    /// Whether the client's Finished is changed on its way, which ends the connection.
    fails: bool,
}

/// The shared secret a client whose share is of `draw` has with `server_share`.
fn agreed(group: SupportedGroup, draw: &[u8], server_share: &[u8]) -> Vec<u8> {
    let share = AnyClientKeyShare::generate(group, &mut rng_of(draw)).unwrap();
    let mut secret = SharedSecret::default();
    share.shared_secret_out(group.named_group(), server_share, &mut secret).unwrap();
    secret.ref_to_bytes().to_vec()
}

/// The connections of [this module](self) under `suite`, whose AEAD key is `K`: two runs
/// over different secrets, each stack searched for the run's secrets and the two runs'
/// stacks compared.
pub(crate) fn connections<K, const KEY_LEN: usize>(
    scan: &mut Scan,
    credentials: &Credentials,
    suite: CipherSuite,
    hash: SuiteHash,
) where
    K: FromKeyMaterial<KEY_LEN> + AEADInPlaceDecryptionKey<KEY_LEN, 12, 16>,
{
    let suite_name = format!("{suite:?}");
    let is_shangmi = hash == SuiteHash::SM3;
    let suites = [suite];
    let clock = At(1_900_000_000_000);
    let ticket_key = bytes_of("ticket key", 32);
    let protector = AESGCMTicketProtector::new(
        *b"harness.",
        &KeyMaterial::<32>::from_bytes_as_type(&ticket_key, KeyType::SymmetricCipherKey).unwrap(),
    )
    .unwrap();
    let (client_device, server_device) = (Device::default(), Device::default());

    let sm2_handle = shangmi::private_key_handle(&credentials.sm2);
    let own = if is_shangmi {
        [Credential::new(&sm2_handle, &credentials.sm2_certificate)]
    } else {
        [Credential::new(&*credentials.p256, &credentials.p256_certificate)]
    };
    let verifier = Accepting(if is_shangmi {
        &shangmi::SIGNATURE_SCHEMES
    } else {
        &DEFAULT_SIGNATURE_SCHEMES
    });
    let client = || {
        let config = if is_shangmi {
            ClientConfig::shangmi(HOST, &verifier).unwrap()
        } else {
            let config = ClientConfig::new(HOST, &verifier).unwrap();
            config.with_groups(X25519_ALONE, X25519_ALONE).unwrap()
        };
        config.with_cipher_suites(&suites).unwrap().with_post_handshake_auth(true)
    };
    let server = || {
        let config = if is_shangmi {
            ServerConfig::shangmi(&own).unwrap()
        } else {
            ServerConfig::new(&own).unwrap().with_groups(X25519_ALONE).unwrap()
        };
        let config = config.with_cipher_suites(&suites).unwrap();
        config.with_client_certificate_on_request(&verifier).unwrap()
    };
    let (resuming_client, resuming_server) =
        (client().with_resumption(&clock), server().with_tickets(&protector, &clock));
    let (device_client, device_server) = (
        client().with_handshake_device(&client_device).unwrap(),
        server().with_handshake_device(&server_device).unwrap(),
    );
    let shares =
        if is_shangmi { [Share::of::<ECCDH<CurveSM2>>()] } else { [Share::of::<X25519>()] };
    let retry_share = Share::of::<ECCDH<P256>>();
    // RFC 8998's profile has one group, and so no HelloRetryRequest.
    let (retried_client, retried_server);
    let mut phases = vec![
        Phase {
            name: "a full handshake",
            client: &resuming_client,
            server: &resuming_server,
            resumes: None,
            shares: &shares,
            retry_share: None,
            device: false,
            fails: false,
        },
        Phase {
            name: "a resumed handshake",
            client: &resuming_client,
            server: &resuming_server,
            resumes: Some(0),
            shares: &shares,
            retry_share: None,
            device: false,
            fails: false,
        },
    ];
    if !is_shangmi {
        retried_client =
            client().with_groups(BOTH_GROUPS, X25519_ALONE).unwrap().with_resumption(&clock);
        retried_server = server().with_groups(P256_ALONE).unwrap().with_tickets(&protector, &clock);
        phases.push(Phase {
            name: "a resumed handshake after a HelloRetryRequest",
            client: &retried_client,
            server: &retried_server,
            resumes: Some(1),
            shares: &shares,
            retry_share: Some(&retry_share),
            device: false,
            fails: false,
        });
    }
    phases.push(Phase {
        name: "a full handshake by a device",
        client: &device_client,
        server: &device_server,
        resumes: None,
        shares: &shares,
        retry_share: None,
        device: true,
        fails: false,
    });
    phases.push(Phase {
        name: "a full handshake that fails",
        client: &resuming_client,
        server: &resuming_server,
        resumes: None,
        shares: &shares,
        retry_share: None,
        device: false,
        fails: true,
    });

    // Everything a measured call is given is at one address in both runs.
    let client_buffers = [buffer(17000), buffer(17000), buffer(32768)];
    let server_buffers = [buffer(17000), buffer(17000), buffer(32768)];
    let (session_in, session_out) = (buffer(MAX_SESSION_LEN), buffer(MAX_SESSION_LEN));
    let sent = buffer(DATA_LEN);
    let mut client_rng = Box::new(FixedSeedRNG::new([0u8; CONNECTION_SEED_LEN]));
    let mut server_rng = Box::new(FixedSeedRNG::new([0u8; CONNECTION_SEED_LEN]));
    let mut request_rng = Box::new(FixedSeedRNG::new([0u8; CONNECTION_SEED_LEN]));
    let mut client_slot = zeroed_slot::<ClientConnection<'_, '_>>();
    let mut server_slot = zeroed_slot::<ServerConnection<'_, '_>>();
    let mut exported = Box::new(KeyMaterial::<EXPORT_LEN>::new());
    let mut binding = Box::new([0u8; EXPORT_LEN]);

    // Of each run: its phases' events, what each is reported as, its secrets and what is
    // public of it.
    let mut runs: Vec<Run> = Vec::new();
    // A signature's encoding is of one length or another by its value, and a run whose
    // messages are not of the lengths the first's were is made again over other secrets:
    // the two stacks are compared, and a length is no secret.
    let mut attempt = 0;
    while runs.len() < 2 {
        attempt += 1;
        // The sessions the client was given, and the key of each.
        let mut sessions: Vec<Vec<u8>> = Vec::new();
        let mut session_keys: Vec<Vec<u8>> = Vec::new();
        let mut values = credentials.values.clone();
        values.push(("ticket key".into(), ticket_key.clone()));
        let (mut public, mut steps) = (Vec::new(), Vec::new());
        let mut images: Vec<Image> = Vec::new();
        for phase in &phases {
            let seed_of = |who: &str| -> [u8; CONNECTION_SEED_LEN] {
                let label = format!("{suite_name} {} {who} {attempt}", phase.name);
                bytes_of(&label, CONNECTION_SEED_LEN).try_into().unwrap()
            };
            let seed = seed_of("client");
            let mut made_by = Vec::new();
            *client_slot = None;
            *server_slot = None;
            client_device.reset(&seed_of("client's device"));
            server_device.reset(&seed_of("server's device"));
            *client_rng = FixedSeedRNG::new(seed);
            *server_rng = FixedSeedRNG::new(seed_of("server"));
            *request_rng = FixedSeedRNG::new(seed_of("server's request"));
            // SAFETY: the buffers are live allocations, and the connections that borrowed
            // them in the phase before have been dropped.
            let lend = |buffers: &[*mut [u8]; 3]| unsafe {
                ConnectionBuffers {
                    incoming: &mut *buffers[0],
                    outgoing: &mut *buffers[1],
                    handshake: &mut *buffers[2],
                }
            };
            scrub();

            // The client, made: once for the stack it leaves, and once more from the same
            // draws for the connection that is used, built where it stays over a painted
            // stack. What a connection never writes of itself is then the paint or what its
            // own making left there, and not what this program had where it was built.
            let session = phase.resumes.map(|session| {
                let record = &sessions[session];
                // SAFETY: a live allocation that nothing else borrows, and that outlives
                // the connection.
                let kept = unsafe { &mut (&mut *session_in)[..record.len()] };
                kept.copy_from_slice(record);
                let kept = &*kept;
                let session = scan.run(|| ClientSession::from_bytes(kept)).unwrap();
                made_by.push((Call::Session, scan.buf.clone()));
                session
            });
            let make = |rng: &mut FixedSeedRNG<[u8; CONNECTION_SEED_LEN]>| match &session {
                None => ClientConnection::new(phase.client, lend(&client_buffers), rng),
                Some(session) => ClientConnection::new_resuming(
                    phase.client,
                    lend(&client_buffers),
                    rng,
                    session,
                ),
            };
            let made = scan.run(|| make(&mut client_rng));
            let call = if session.is_some() { Call::NewResuming } else { Call::New };
            made_by.push((call, scan.buf.clone()));
            drop(made.unwrap());
            client_device.reset(&seed_of("client's device"));
            *client_rng = FixedSeedRNG::new(seed);
            scan.placed(|| *client_slot = Some(make(&mut client_rng).unwrap()));
            scan.placed(|| {
                let made = ServerConnection::new(phase.server, lend(&server_buffers));
                *server_slot = Some(made.unwrap());
            });
            let client = (*client_slot).as_mut().unwrap();
            let server = (*server_slot).as_mut().unwrap();
            let made_images = [memory_image(&*client), memory_image(&*server)];
            let mut to_server = flush(client);
            let mut events: Vec<Event> = made_by
                .into_iter()
                .map(|(call, stack)| Event {
                    client: true,
                    call,
                    fed: None,
                    wrote: Vec::new(),
                    gave: Vec::new(),
                    stack,
                    image: Vec::new(),
                    failed: false,
                })
                .collect();
            events.last_mut().unwrap().wrote = to_server.clone();
            let called =
                |scan: &Scan, image: Vec<u8>, client: bool, call: Call, wrote: &[u8]| Event {
                    client,
                    call,
                    fed: None,
                    wrote: wrote.to_vec(),
                    gave: Vec::new(),
                    stack: scan.buf.clone(),
                    image,
                    failed: false,
                };

            if phase.fails {
                // The server's `process` of a Finished whose record does not open, and the
                // client's of the alert that ends the connection with.
                let (server_rng, client_rng) = (&mut *server_rng, &mut *client_rng);
                let flight = take(
                    scan,
                    &mut events,
                    false,
                    server,
                    server_rng,
                    &to_server,
                    false,
                    |_, _, _| {},
                );
                let mut answer =
                    take(scan, &mut events, true, client, client_rng, &flight, false, |_, _, _| {});
                *answer.last_mut().unwrap() ^= 1;
                let alert =
                    take(scan, &mut events, false, server, server_rng, &answer, true, |_, _, _| {});
                let none =
                    take(scan, &mut events, true, client, client_rng, &alert, true, |_, _, _| {});
                assert!(none.is_empty() && !alert.is_empty(), "no alert");
            } else {
                // The octets go between the two until neither has any to send.
                let mut exchange = |scan: &mut Scan,
                                    events: &mut Vec<Event>,
                                    client: &mut ClientConnection<'_, '_>,
                                    server: &mut ServerConnection<'_, '_>,
                                    mut to_server: Vec<u8>| {
                    while !to_server.is_empty() {
                        let to_client = take(
                            scan,
                            events,
                            false,
                            server,
                            &mut *server_rng,
                            &to_server,
                            false,
                            |_, _, _| {},
                        );
                        to_server = take(
                            scan,
                            events,
                            true,
                            client,
                            &mut *client_rng,
                            &to_client,
                            false,
                            |scan, events, client: &mut ClientConnection<'_, '_>| loop {
                                // SAFETY: a live allocation that nothing else borrows.
                                let out = unsafe { &mut *session_out };
                                let n = scan.run(|| client.session_out(out)).unwrap();
                                if n == 0 {
                                    break;
                                }
                                sessions.push(out[..n].to_vec());
                                events.push(Event {
                                    client: true,
                                    call: Call::SessionOut,
                                    fed: None,
                                    wrote: Vec::new(),
                                    gave: out[..n].to_vec(),
                                    stack: scan.buf.clone(),
                                    image: memory_image(&*client),
                                    failed: false,
                                });
                            },
                        );
                    }
                };
                exchange(scan, &mut events, client, server, std::mem::take(&mut to_server));
                assert!(!client.is_handshaking() && !server.is_handshaking(), "no connection");
                assert_eq!(client.is_resumed(), phase.resumes.is_some(), "not as it was to be");
                assert_eq!(server.is_resumed(), phase.resumes.is_some(), "not as it was to be");

                // A key update that asks for the server's: both keys of both ends.
                scan.run(|| client.update_keys(KeyUpdate::Requested)).unwrap();
                let wrote = flush(client);
                events.push(called(scan, memory_image(&*client), true, Call::UpdateKeys, &wrote));
                exchange(scan, &mut events, client, server, wrote);

                // An exported key of each end.
                for is_client in [true, false] {
                    let n = if is_client {
                        scan.run(|| {
                            client.export_keying_material_out(
                                EXPORT_LABEL,
                                &[],
                                EXPORT_LEN,
                                &mut *exported,
                            )
                        })
                    } else {
                        scan.run(|| {
                            server.export_keying_material_out(
                                EXPORT_LABEL,
                                &[],
                                EXPORT_LEN,
                                &mut *exported,
                            )
                        })
                    };
                    assert_eq!(n, Ok(EXPORT_LEN));
                    events.push(Event {
                        client: is_client,
                        call: Call::Export,
                        fed: None,
                        wrote: Vec::new(),
                        gave: exported.ref_to_bytes().to_vec(),
                        stack: scan.buf.clone(),
                        image: if is_client {
                            memory_image(&*client)
                        } else {
                            memory_image(&*server)
                        },
                        failed: false,
                    });
                }

                // The channel binding of each end.
                for is_client in [true, false] {
                    let n = if is_client {
                        scan.run(|| client.tls_exporter_channel_binding_out(&mut binding))
                    } else {
                        scan.run(|| server.tls_exporter_channel_binding_out(&mut binding))
                    };
                    assert_eq!(n, Ok(EXPORT_LEN));
                    events.push(Event {
                        client: is_client,
                        call: Call::ChannelBinding,
                        fed: None,
                        wrote: Vec::new(),
                        gave: binding.to_vec(),
                        stack: scan.buf.clone(),
                        image: if is_client {
                            memory_image(&*client)
                        } else {
                            memory_image(&*server)
                        },
                        failed: false,
                    });
                }

                // What one end sent, given to the other: a client's answer goes back to
                // the server.
                let (server_rng, client_rng) = (&mut *server_rng, &mut *client_rng);
                let mut deliver = |scan: &mut Scan,
                                   events: &mut Vec<Event>,
                                   client: &mut ClientConnection<'_, '_>,
                                   server: &mut ServerConnection<'_, '_>,
                                   from_client: bool,
                                   wrote: &[u8]| {
                    let mut to_server = wrote.to_vec();
                    if !from_client {
                        to_server = take(
                            scan,
                            events,
                            true,
                            client,
                            client_rng,
                            wrote,
                            false,
                            |_, _, _| {},
                        );
                    }
                    let none = take(
                        scan,
                        events,
                        false,
                        server,
                        server_rng,
                        &to_server,
                        false,
                        |_, _, _| {},
                    );
                    assert!(none.is_empty(), "an answer to an answer");
                };

                // A key update of the server's, which asks for none.
                scan.run(|| server.update_keys(KeyUpdate::NotRequested)).unwrap();
                let wrote = flush(server);
                events.push(called(scan, memory_image(&*server), false, Call::UpdateKeys, &wrote));
                deliver(scan, &mut events, client, server, false, &wrote);

                // A request for the client's certificate, which it has none of.
                scan.run(|| {
                    server.request_client_authentication(
                        ClientCertificate::Requested,
                        &mut *request_rng,
                    )
                })
                .unwrap();
                let wrote = flush(server);
                events.push(called(
                    scan,
                    memory_image(&*server),
                    false,
                    Call::RequestAuthentication,
                    &wrote,
                ));
                deliver(scan, &mut events, client, server, false, &wrote);
                assert_eq!(server.client_authentication(), Some(ClientAuthentication::Declined));

                // Application data each way, and then each end's closure.
                for call in [Call::Send, Call::Close] {
                    for from_client in [true, false] {
                        let who = if from_client { "client" } else { "server" };
                        let label = format!("{suite_name} {} data {who} {attempt}", phase.name);
                        // SAFETY: a live allocation that nothing else borrows.
                        let data = unsafe { &mut *sent };
                        data.copy_from_slice(&bytes_of(&label, DATA_LEN));
                        let data = &*data;
                        let wrote = match (call == Call::Send, from_client) {
                            (true, true) => {
                                assert_eq!(scan.run(|| client.send(data)), Ok(DATA_LEN));
                                flush(client)
                            }
                            (true, false) => {
                                assert_eq!(scan.run(|| server.send(data)), Ok(DATA_LEN));
                                flush(server)
                            }
                            (false, true) => {
                                scan.run(|| client.close()).unwrap();
                                flush(client)
                            }
                            (false, false) => {
                                scan.run(|| server.close()).unwrap();
                                flush(server)
                            }
                        };
                        if call == Call::Send {
                            values.push((
                                format!("{}: the {who}'s application data", phase.name),
                                data.to_vec(),
                            ));
                        }
                        let image = if from_client {
                            memory_image(&*client)
                        } else {
                            memory_image(&*server)
                        };
                        events.push(called(scan, image, from_client, call, &wrote));
                        deliver(scan, &mut events, client, server, from_client, &wrote);
                    }
                }
            }
            let dropped_images = [dropped(&mut *client_slot), dropped(&mut *server_slot)];

            // What the connection's secrets were, from what went over the wire.
            let secret_for = |group: NamedGroup, server_share: &[u8], retried: bool| {
                if phase.device {
                    return (client_device.shared(), Values::new());
                }
                let mut at = SHARES_AT;
                let mut share = None;
                for offered in phase.shares {
                    if !retried && offered.group.named_group() == group {
                        share = Some(offered);
                        break;
                    }
                    at += offered.draw_len;
                }
                let share = share.or(phase.retry_share).expect("a share that was not sent");
                assert_eq!(share.group.named_group(), group);
                let draw = &seed[at..at + share.draw_len];
                (agreed(share.group, draw, server_share), (share.private)(draw))
            };
            let psk = phase.resumes.map(|session| session_keys[session].clone());
            let psk_of_phase = psk.clone();
            let mut shadow = Shadow::<K, KEY_LEN>::new(Kdf::of(hash), phase.name, psk, &secret_for);
            let mut names: Vec<(String, String, Values)> = Vec::new();
            // A client as it is made holds its key shares and the key of the session it
            // offers, and a server nothing.
            let mut offered = psk_of_phase.clone().into_iter().collect::<Vec<_>>();
            let mut at = SHARES_AT;
            for share in phase.shares.iter().filter(|_| !phase.device) {
                offered.extend(
                    (share.private)(&seed[at..at + share.draw_len]).into_iter().map(|v| v.1),
                );
                at += share.draw_len;
            }
            let in_phase = |what: &str| format!("{suite_name}, {}: {what}", phase.name);
            let [client_made, server_made] = made_images;
            images.push((in_phase("the client as it is made"), client_made, offered));
            images.push((in_phase("the server as it is made"), server_made, Vec::new()));
            let (mut ended, mut closed, mut server_connected) = ([false; 2], [false; 2], false);
            for event in &events {
                let (kind, record_values) = shadow.follow(event);
                let before = names.iter().filter(|(k, _, _)| *k == kind).count();
                let name =
                    if before > 0 { format!("{kind} ({})", before + 1) } else { kind.clone() };
                // Once the client's Finished has gone, or come, an end holds the secrets its
                // records are under and those of [`Shadow::held`], and nothing once it has
                // failed.
                let end = usize::from(!event.client);
                ended[end] |= event.failed;
                closed[end] |= event.call == Call::Close;
                server_connected |= !event.client && kind == "server, process, of Finished";
                let connected =
                    if event.client { !shadow.resumption.is_empty() } else { server_connected };
                if !event.image.is_empty() && (connected || ended[end]) {
                    let held = if ended[end] {
                        Vec::new()
                    } else {
                        shadow.held(event.client && !phase.device, !closed[end])
                    };
                    images.push((
                        in_phase(&format!("{name}, the connection")),
                        event.image.clone(),
                        held,
                    ));
                }
                names.push((kind, name, record_values));
            }
            let [client_dropped, server_dropped] = dropped_images;
            images.push((in_phase("the client, dropped"), client_dropped, Vec::new()));
            images.push((in_phase("the server, dropped"), server_dropped, Vec::new()));
            assert!(!shadow.resumption.is_empty(), "no client Finished was read");
            session_keys.extend(shadow.ticket_psks);
            values.extend(shadow.values);
            public.extend(shadow.public);
            for (event, (_, name, record_values)) in events.into_iter().zip(names) {
                let name = format!("{suite_name}, {}: {name}", phase.name);
                steps.push(Step { name, stack: event.stack, record_values });
            }
        }
        let lens = |public: &[Vec<u8>]| public.iter().map(Vec::len).collect::<Vec<_>>();
        if runs.first().is_none_or(|first| lens(&first.2) == lens(&public)) {
            runs.push((steps, values, public, images));
        }
    }

    let [public_before, public] = [0, 1].map(|run| runs[run].2.concat());
    assert_eq!(runs[0].0.len(), runs[1].0.len(), "the two runs are not the same steps");
    for step in 0..runs[0].0.len() {
        let name = &runs[0].0[step].name;
        assert_eq!(*name, runs[1].0[step].name, "the two runs are not the same steps");
        for (steps, values, _, _) in &runs {
            let step = &steps[step];
            let of_record =
                |value: &Vec<u8>| step.record_values.iter().any(|(_, held)| held == value);
            let (of_records, rest): (Values, Values) =
                values.iter().cloned().partition(|(_, value)| of_record(value));
            scan.buf.copy_from_slice(&step.stack);
            scan.clean(name, &rest);
            // What a record's AEAD was given and holds, on a line of its own.
            if !of_records.is_empty() {
                scan.clean(
                    &format!("{name}, the nonces and key limbs of its records"),
                    &of_records,
                );
            }
        }
        scan.before.copy_from_slice(&runs[0].0[step].stack);
        scan.same(name, &public_before, &public);
    }
    for (_, values, _, images) in &runs {
        for (name, image, held) in images {
            scan.holds(name, image, values, held);
        }
    }
    assert_eq!(runs[0].3.len(), runs[1].3.len(), "the two runs are not the same images");
    for ((name, before, held_before), (_, image, held)) in runs[0].3.iter().zip(&runs[1].3) {
        let values = [&runs[0].1, &runs[1].1];
        scan.same_memory(name, before, image, held_before, held, values, &public_before, &public);
    }
}
