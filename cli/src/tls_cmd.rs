//! The `tls-client` and `tls-server` subcommands: one TLS 1.3 connection (RFC 9846) over
//! TCP, with stdin sent to the peer and what the peer sends written to stdout.
//!
//! Each direction ends on its own: the end of stdin closes this side with a `close_notify`
//! and the peer's is the end of stdout, and the command ends when both have. A transport
//! that ends without the peer's `close_notify` is an error, the data having been cut short.
//! A peer that has closed is still sent what stdin has, to its end: whether the peer has
//! gone altogether is not something its `close_notify` says.
//!
//! The socket does not wait, so that neither direction waits for the other: what the peer
//! does not take stays where it is, a chunk of stdin and the connection's buffer at most,
//! while what the peer sends is read.

use bouncycastle::core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType, SecretVec};
use bouncycastle::core::traits::RNG;
use bouncycastle::ec::sm2::SM2PrivateKey;
use bouncycastle::rng::HashDRBG_SHA512;
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::certpath::TrustAnchor;
use bouncycastle_pkix::operator::sm2::SM2PrivateKeyHandle;
use bouncycastle_pkix::operator::{AnyPrivateKey, Credential};
use bouncycastle_pkix::pem::PEMParser;
use bouncycastle_pkix::pkcs::PrivateKeyInfo;
use bouncycastle_pkix::x509::{AlgorithmParameters, Certificate, CertificateList, oid};
use bouncycastle_tls::TLSError;
use bouncycastle_tls::client::{ClientConfig, ClientConnection};
use bouncycastle_tls::clock::SystemClock;
use bouncycastle_tls::codepoint::{CipherSuite, SignatureScheme};
use bouncycastle_tls::connection::{ConnectionBuffers, KeyUpdate, RECOMMENDED_HANDSHAKE_LEN};
use bouncycastle_tls::group::SupportedGroup;
use bouncycastle_tls::resumption::{
    AESGCMTicketProtector, ClientSession, MAX_SESSION_LEN, TICKET_KEY_ID_LEN,
};
use bouncycastle_tls::server::{ServerConfig, ServerConnection};
use bouncycastle_tls::shangmi;
use bouncycastle_tls::stream::{Endpoint, Stream};
use bouncycastle_tls::verify::{PKIXClientVerifier, PKIXServerVerifier, check_credential_key};
use std::fmt::Display;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::mpsc::{Receiver, RecvTimeoutError, TryRecvError, channel, sync_channel};
use std::time::{Duration, Instant};

use crate::error::CliError;
use crate::helpers::{CHUNK_LEN, flush_stdout, read_secret_file, write_stdout};

/// The longest record there is, with room to spare, for each direction.
const RECORD_BUFFER_LEN: usize = 17000;

/// The most keying material `--export` writes.
const MAX_EXPORT_LEN: usize = 1024;

/// The most a file of certificates or of CRLs may be.
const MAX_CERTIFICATES_FILE_LEN: u64 = 1 << 20;

/// How long the socket is waited on for the peer before stdin is looked at again, and how
/// long when the socket has not taken what this side has for it.
const WAIT: Duration = Duration::from_millis(20);
const WAIT_BLOCKED: Duration = Duration::from_millis(1);

/// The chunks moved in one direction before the other has its turn.
const BURST: usize = 16;

const SUITES: [(&str, CipherSuite); 3] = [
    ("TLS_AES_128_GCM_SHA256", CipherSuite::TLS_AES_128_GCM_SHA256),
    ("TLS_AES_256_GCM_SHA384", CipherSuite::TLS_AES_256_GCM_SHA384),
    ("TLS_CHACHA20_POLY1305_SHA256", CipherSuite::TLS_CHACHA20_POLY1305_SHA256),
];

const GROUPS: [(&str, SupportedGroup); 7] = [
    ("X25519MLKEM768", SupportedGroup::X25519MLKEM768),
    ("x25519", SupportedGroup::X25519),
    ("secp256r1", SupportedGroup::Secp256r1),
    ("secp384r1", SupportedGroup::Secp384r1),
    ("mlkem512", SupportedGroup::MLKEM512),
    ("mlkem768", SupportedGroup::MLKEM768),
    ("mlkem1024", SupportedGroup::MLKEM1024),
];

const SCHEMES: [(&str, SignatureScheme); 17] = [
    ("mldsa44", SignatureScheme::MLDSA44),
    ("mldsa65", SignatureScheme::MLDSA65),
    ("mldsa87", SignatureScheme::MLDSA87),
    ("ecdsa_secp256r1_sha256", SignatureScheme::ECDSA_SECP256R1_SHA256),
    ("ecdsa_secp384r1_sha384", SignatureScheme::ECDSA_SECP384R1_SHA384),
    ("ed25519", SignatureScheme::ED25519),
    ("rsa_pss_rsae_sha256", SignatureScheme::RSA_PSS_RSAE_SHA256),
    ("rsa_pss_rsae_sha384", SignatureScheme::RSA_PSS_RSAE_SHA384),
    ("rsa_pss_rsae_sha512", SignatureScheme::RSA_PSS_RSAE_SHA512),
    ("rsa_pss_pss_sha256", SignatureScheme::RSA_PSS_PSS_SHA256),
    ("rsa_pss_pss_sha384", SignatureScheme::RSA_PSS_PSS_SHA384),
    ("rsa_pss_pss_sha512", SignatureScheme::RSA_PSS_PSS_SHA512),
    ("rsa_pkcs1_sha256", SignatureScheme::RSA_PKCS1_SHA256),
    ("rsa_pkcs1_sha384", SignatureScheme::RSA_PKCS1_SHA384),
    ("rsa_pkcs1_sha512", SignatureScheme::RSA_PKCS1_SHA512),
    ("ecdsa_secp521r1_sha512", SignatureScheme::ECDSA_SECP521R1_SHA512),
    ("sm2sig_sm3", SignatureScheme::SM2SIG_SM3),
];

/// What both commands take.
#[derive(clap::Args)]
pub(crate) struct TLSOptions {
    /// The cipher suites, most preferred first, separated by commas:
    /// TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256.
    /// Default: all three, in the library's order.
    #[arg(long)]
    suites: Option<String>,

    /// The key exchange groups, most preferred first, separated by commas: X25519MLKEM768,
    /// x25519, secp256r1, secp384r1, mlkem512, mlkem768, mlkem1024. Default: the first
    /// four.
    #[arg(long)]
    groups: Option<String>,

    /// The signature schemes, most preferred first, separated by commas, by their RFC 9846
    /// names (ecdsa_secp256r1_sha256, ed25519, rsa_pss_rsae_sha256, ...) or mldsa44,
    /// mldsa65, mldsa87, sm2sig_sm3. A client's are what it accepts from the server; a server's are
    /// what it signs with and accepts from a client. Default: the library's, ML-DSA first.
    #[arg(long)]
    signature_schemes: Option<String>,

    /// The application protocols (ALPN), most preferred first, separated by commas.
    #[arg(long)]
    alpn: Option<String>,

    /// Write keying material exported from the connection (RFC 9846 Section 7.5) to stderr
    /// in hex, as `Keying material: ..`: LABEL:LEN, or LABEL:LEN:CONTEXT with the context
    /// in hex. Both ends of a connection export the same.
    #[arg(long, value_name = "LABEL:LEN[:CONTEXT]")]
    export: Option<String>,

    /// Write the connection's tls-exporter channel binding (RFC 9266) to stderr in hex, as
    /// `Channel binding: ..`. Both ends of a connection have the same.
    #[arg(long)]
    channel_binding: bool,

    /// Update this side's keys once the handshake is done, and ask the peer to update its
    /// own, before any data is sent.
    #[arg(long)]
    key_update: bool,

    /// How long a handshake may take, in seconds, before the connection is given up, and
    /// then how long a --key-update waits for a socket that will not take it; 0 is for
    /// ever.
    #[arg(long, value_name = "SECONDS", default_value_t = 30)]
    handshake_timeout: u64,

    /// Write what was negotiated to stderr.
    #[arg(short, long)]
    verbose: bool,
}

/// `tls-client`.
#[derive(clap::Args)]
pub(crate) struct TLSClientArgs {
    /// The server, as HOST:PORT, an IPv6 address in square brackets.
    #[arg(long)]
    connect: String,

    /// The name the server's certificate must be for, and the name sent to it. Default:
    /// the host of --connect. An address is not sent, and the certificate must then be
    /// for that address: a server reached by address whose certificate has only a name
    /// is refused unless this gives the name.
    #[arg(long)]
    server_name: Option<String>,

    /// A file of the certificates to trust as issuers of the server's: PEM, any number of
    /// them, or one in DER. May be given more than once.
    #[arg(long, required = true)]
    trust_anchors: Vec<String>,

    /// A file of CRLs to check the server's certificates against: PEM, any number of
    /// them, or one in DER. May be given more than once. A certificate one of them lists
    /// is refused, and so is one whose status none of them that is current settles;
    /// nothing is fetched. Default: revocation is not checked.
    #[arg(long)]
    crls: Vec<String>,

    /// This client's certificates for a server that asks: its own first, then its
    /// issuers', in PEM (or one in DER). Needs --key.
    #[arg(long, requires = "key")]
    cert: Option<String>,

    /// This client's private key: a PKCS #8 PrivateKeyInfo, in PEM or DER, not encrypted.
    #[arg(long, requires = "cert")]
    key: Option<String>,

    /// The groups to send a key share for, of those of --groups. Default: the first of
    /// --groups if that is given, and otherwise the library's (X25519MLKEM768 and x25519).
    /// A server that wants another asks for it with a HelloRetryRequest.
    #[arg(long)]
    key_shares: Option<String>,

    /// Leave out the session id and the change_cipher_spec record of the middlebox
    /// compatibility mode (RFC 9846 Appendix E.4).
    #[arg(long)]
    no_compatibility_mode: bool,

    /// Resume the session of this file, which --session-out wrote on an earlier
    /// connection to the same server. A server that does not take it is authenticated
    /// by its certificate as on any connection, and a session that has expired is not
    /// offered.
    #[arg(long, value_name = "FILE")]
    session_in: Option<String>,

    /// Write the session of each ticket the server sends to this file, the last one
    /// staying, for --session-in. The file holds the session's key: it is to be kept as
    /// secret as a private key, and used once.
    #[arg(long, value_name = "FILE")]
    session_out: Option<String>,

    #[command(flatten)]
    options: TLSOptions,
}

/// `tls-server`.
#[derive(clap::Args)]
pub(crate) struct TLSServerArgs {
    /// The address to listen at, as ADDRESS:PORT. Port 0 is any free port; the address
    /// bound is written to stderr as `Listening on ..`.
    #[arg(long)]
    listen: String,

    /// A credential's certificates: the server's own first, then its issuers', in PEM (or
    /// one in DER). Given once for each --key, in the same order; the first credential
    /// that a client's offer allows is used.
    #[arg(long, required = true)]
    cert: Vec<String>,

    /// A credential's private key: a PKCS #8 PrivateKeyInfo, in PEM or DER, not encrypted.
    #[arg(long, required = true)]
    key: Vec<String>,

    /// Ask each client for a certificate, issued under one of these: a file of
    /// certificates in PEM, or one in DER. May be given more than once. A client that
    /// sends none is still served unless --require-client-cert.
    #[arg(long)]
    client_trust_anchors: Vec<String>,

    /// A file of CRLs to check each client's certificates against: PEM, any number of
    /// them, or one in DER. May be given more than once. A certificate one of them lists
    /// is refused, and so is one whose status none of them that is current settles;
    /// nothing is fetched. Default: revocation is not checked.
    #[arg(long, requires = "client_trust_anchors")]
    client_crls: Vec<String>,

    /// Refuse a client that sends no certificate.
    #[arg(long, requires = "client_trust_anchors")]
    require_client_cert: bool,

    /// Choose the group by this server's order of --groups, not the client's, at the cost
    /// of a HelloRetryRequest where the client sent no key share for it.
    #[arg(long)]
    enforce_group_order: bool,

    /// How many connections to serve, one after another, before exiting. stdin goes to
    /// the first, as far as it takes it. A connection that fails is reported and the
    /// next is served; the exit status says whether any did.
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..))]
    accept: u32,

    /// How many session tickets to send a client that takes them, for it to resume the
    /// session with (tls-client --session-out); 0 sends none and resumes none. The
    /// tickets are sealed under a key drawn when the command starts, so they are good
    /// for the connections of this run and no other.
    #[arg(long, default_value_t = 2)]
    tickets: u8,

    #[command(flatten)]
    options: TLSOptions,
}

/// What ends the command as the others end on an error.
fn fail(what: impl Display) -> CliError {
    CliError::Error(what.to_string())
}

fn tls_or_fail<T>(result: Result<T, TLSError>, what: &str) -> Result<T, CliError> {
    result.map_err(|error| fail(format_args!("{what}: {error}")))
}

/// The values a comma-separated option names, each looked up in `table`.
fn named<T: Copy>(
    option: &Option<String>,
    flag: &str,
    table: &[(&str, T)],
) -> Result<Option<Vec<T>>, CliError> {
    let Some(list) = option.as_ref() else { return Ok(None) };
    let value = |name: &str| {
        let name = name.trim();
        let found = table.iter().find(|(known, _)| known.eq_ignore_ascii_case(name));
        found.map(|(_, value)| *value).ok_or_else(|| {
            let known: Vec<&str> = table.iter().map(|(known, _)| *known).collect();
            fail(format_args!("{flag}: '{name}' is not one of {}", known.join(", ")))
        })
    };
    list.split(',').map(value).collect::<Result<Vec<T>, CliError>>().map(Some)
}

/// What the selection options of either command come to.
struct Selection {
    suites: Option<Vec<CipherSuite>>,
    groups: Option<Vec<SupportedGroup>>,
    schemes: Option<Vec<SignatureScheme>>,
    alpn: Vec<Vec<u8>>,
    export: Option<Export>,
}

impl Selection {
    fn new(options: &TLSOptions) -> Result<Self, CliError> {
        let alpn = options.alpn.as_ref();
        Ok(Selection {
            suites: named(&options.suites, "--suites", &SUITES)?,
            groups: named(&options.groups, "--groups", &GROUPS)?,
            schemes: named(&options.signature_schemes, "--signature-schemes", &SCHEMES)?,
            alpn: alpn.map_or(Vec::new(), |list| {
                list.split(',').map(|protocol| protocol.trim().as_bytes().to_vec()).collect()
            }),
            export: options.export.as_deref().map(Export::new).transpose()?,
        })
    }
}

/// A file of certificates or of CRLs, which is no longer than
/// [`MAX_CERTIFICATES_FILE_LEN`].
fn read_certificates_file(file: &str) -> Result<Vec<u8>, CliError> {
    let mut content = Vec::new();
    let read = std::fs::File::open(file)
        .and_then(|opened| opened.take(MAX_CERTIFICATES_FILE_LEN + 1).read_to_end(&mut content));
    match read {
        Ok(n) if n as u64 <= MAX_CERTIFICATES_FILE_LEN => Ok(content),
        Ok(_) => Err(fail(format_args!(
            "{file}: longer than the {MAX_CERTIFICATES_FILE_LEN} octets a file of certificates or CRLs may be"
        ))),
        Err(error) => Err(fail(format_args!("couldn't read file '{file}': {error}"))),
    }
}

/// The DER of each `what` in the files: every block labelled `label` of a PEM file, or a
/// file that is not PEM whole.
fn blocks(files: &[String], label: &str, what: &str) -> Result<Vec<Vec<u8>>, CliError> {
    let mut found = Vec::new();
    for file in files {
        let content = read_certificates_file(file)?;
        if !content.windows(10).any(|window| window == b"-----BEGIN") {
            found.push(content);
            continue;
        }
        let before = found.len();
        for block in PEMParser::new(&content) {
            let block = block.map_err(|error| fail(format_args!("{file}: {error}")))?;
            if block.label() == label {
                let der = block.decode();
                found.push(der.map_err(|error| fail(format_args!("{file}: {error}")))?);
            }
        }
        if found.len() == before {
            return Err(fail(format_args!("{file}: no {what}")));
        }
    }
    Ok(found)
}

fn certificates(files: &[String]) -> Result<Vec<Vec<u8>>, CliError> {
    blocks(files, "CERTIFICATE", "certificate")
}

fn crls(files: &[String]) -> Result<Vec<Vec<u8>>, CliError> {
    blocks(files, "X509 CRL", "CRL")
}

fn parsed_crls(ders: &[Vec<u8>]) -> Result<Vec<CertificateList<'_>>, CliError> {
    fn parse(der: &[u8]) -> Result<CertificateList<'_>, CliError> {
        CertificateList::from_der(der)
            .map_err(|error| fail(format_args!("a CRL does not decode: {error}")))
    }
    ders.iter().map(|der| parse(der)).collect()
}

fn parsed(ders: &[Vec<u8>]) -> Result<Vec<Certificate<'_>>, CliError> {
    fn parse(der: &[u8]) -> Result<Certificate<'_>, CliError> {
        Certificate::from_der(der)
            .map_err(|error| fail(format_args!("a certificate does not decode: {error}")))
    }
    ders.iter().map(|der| parse(der)).collect()
}

/// A private key and its certificates, as a credential borrows them.
struct Held {
    key: HeldKey,
    chain: Vec<u8>,
}

/// A credential's key: an SM2 key as itself, since it signs a CertificateVerify under
/// RFC 8998's identifier and an [`AnyPrivateKey`] signs under the one of certificates.
enum HeldKey {
    Any(Box<AnyPrivateKey>),
    SM2(Box<SM2PrivateKey>),
}

impl Held {
    /// The credential of the two files, whose key has signed what its certificate's key
    /// verifies: a key of the certificate's kind that is not its own would be found out
    /// by the peer alone.
    fn load(cert: &str, key: &str, rng: &mut dyn RNG) -> Result<Self, CliError> {
        let chain = certificates(&[cert.to_string()])?.concat();
        // The copies of the key made on the way are wiped before anything is said of it.
        let decoded = {
            let content = read_secret_file(key)?;
            Self::decode_key(content.ref_to_bytes())
        };
        let key_of = decoded.map_err(|error| fail(format_args!("{key}: {error}")))?;
        let held = Held { key: key_of, chain };
        if let Err(error) = check_credential_key(&held.credential(&held.signing()), rng) {
            return Err(fail(format_args!("{cert} and {key}: {error}")));
        }
        Ok(held)
    }

    /// The key of a key file's content.
    fn decode_key(content: &[u8]) -> Result<HeldKey, String> {
        let decode = |der: &[u8]| -> Result<HeldKey, PKIXError> {
            let info = PrivateKeyInfo::from_der(der)?;
            let sm2 = Some(AlgorithmParameters::OID(oid::SM2P256V1));
            Ok(if info.private_key_algorithm.parameters == sm2 {
                HeldKey::SM2(Box::new(info.key()?))
            } else {
                HeldKey::Any(Box::new(AnyPrivateKey::from_private_key_info(&info)?))
            })
        };
        let decode = |der: &[u8]| decode(der).map_err(|error| error.to_string());
        if !content.windows(10).any(|window| window == b"-----BEGIN") {
            return decode(content);
        }
        let block = PEMParser::new(content)
            .filter_map(Result::ok)
            .find(|block| block.label() == "PRIVATE KEY")
            .ok_or("no PRIVATE KEY block (PKCS #8)")?;
        let mut der = SecretVec::new(block.decoded_max_len());
        let n = block.decode_out(&mut der).map_err(|error| error.to_string())?;
        decode(&der[..n])
    }

    /// What signs for the credential: an SM2 key through a handle that signs under
    /// RFC 8998's identifier, which is not the one certificates are signed under.
    fn signing(&self) -> Signing<'_> {
        match &self.key {
            HeldKey::Any(key) => Signing::Any(key),
            HeldKey::SM2(key) => Signing::SM2(shangmi::private_key_handle(key)),
        }
    }

    /// The credential, signed for by `signing`, which is this key's.
    fn credential<'h>(&'h self, signing: &'h Signing<'h>) -> Credential<'h> {
        match signing {
            Signing::Any(key) => Credential::new(*key, &self.chain),
            Signing::SM2(handle) => Credential::new(handle, &self.chain),
        }
    }
}

/// What a credential borrows as its key.
enum Signing<'h> {
    Any(&'h AnyPrivateKey),
    SM2(SM2PrivateKeyHandle<'h>),
}

/// What the commands ask of a connection beyond what a stream does.
trait Session: Endpoint {
    fn report(&self);
    /// The next session that is waiting to be taken, as a client's `session_out` gives
    /// it: a server has none.
    fn session_out(&mut self, _out: &mut [u8]) -> Result<usize, TLSError> {
        Ok(0)
    }
}

/// Writes a session's record to `file`: to a new file beside it, made for its owner
/// alone, which then takes its name. What was there under the name, a link or a file
/// others may read, is replaced and not written through, and the name never has a part
/// of a record.
fn write_session_file(file: &str, record: &[u8]) -> std::io::Result<()> {
    let path = std::path::Path::new(file);
    let name = path.file_name().ok_or(ErrorKind::InvalidInput)?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    // A name of this process's, and the next one if a file was left under it.
    for attempt in 0..16 {
        let mut beside = std::ffi::OsString::from(".");
        beside.push(name);
        beside.push(format!(".{}.{attempt}.tmp", std::process::id()));
        let beside = path.with_file_name(beside);
        let mut made = match options.open(&beside) {
            Ok(made) => made,
            Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        };
        let written = made.write_all(record).and_then(|()| std::fs::rename(&beside, path));
        if written.is_err() {
            // The record is not left where it was being written.
            let _ = std::fs::remove_file(&beside);
        }
        return written;
    }
    Err(ErrorKind::AlreadyExists.into())
}

/// The session's record in `file`, and its length.
fn read_session_file(file: &str) -> Result<(SecretVec, usize), CliError> {
    // One octet more than a record has, so that a longer file is not read as one.
    let mut record = SecretVec::new(MAX_SESSION_LEN + 1);
    let mut len = 0;
    let mut opened = std::fs::File::open(file)
        .map_err(|error| fail(format_args!("couldn't read file '{file}': {error}")))?;
    while len < record.len() {
        match opened.read(&mut record[len..]) {
            Ok(0) => break,
            Ok(n) => len += n,
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) => return Err(fail(format_args!("couldn't read file '{file}': {error}"))),
        }
    }
    Ok((record, len))
}

/// Writes the sessions that are waiting in the connection to `file`, each over the last.
fn save_sessions<C: Session>(connection: &mut C, file: &str) -> Result<(), String> {
    let mut record = SecretVec::new(MAX_SESSION_LEN);
    loop {
        let len = connection.session_out(&mut record);
        let len = len.map_err(|error| format!("--session-out: {error}"))?;
        if len == 0 {
            return Ok(());
        }
        write_session_file(file, &record[..len])
            .map_err(|error| format!("--session-out: couldn't write '{file}': {error}"))?;
    }
}

fn report_common(suite: Option<CipherSuite>, group: Option<SupportedGroup>, alpn: Option<&[u8]>) {
    eprintln!("Cipher suite: {}", suite.and_then(CipherSuite::name).unwrap_or("none"));
    let group = group.and_then(|group| group.named_group().name());
    eprintln!("Group: {}", group.unwrap_or("none"));
    if let Some(protocol) = alpn {
        eprintln!("ALPN: {}", String::from_utf8_lossy(protocol));
    }
}

impl Session for ClientConnection<'_, '_> {
    fn report(&self) {
        report_common(self.cipher_suite(), self.group(), self.alpn_protocol());
        eprintln!("Resumed: {}", if self.is_resumed() { "yes" } else { "no" });
        if let Some(scheme) = self.own_signature_scheme() {
            eprintln!("Client signature scheme: {}", scheme.name().unwrap_or("none"));
        }
    }

    fn session_out(&mut self, out: &mut [u8]) -> Result<usize, TLSError> {
        ClientConnection::session_out(self, out)
    }
}

impl Session for ServerConnection<'_, '_> {
    fn report(&self) {
        report_common(self.cipher_suite(), self.group(), self.alpn_protocol());
        eprintln!("Resumed: {}", if self.is_resumed() { "yes" } else { "no" });
        if let Some(name) = self.server_name() {
            eprintln!("Server name: {name}");
        }
        match self.peer_end_entity() {
            Some(certificate) => eprintln!("Client certificate: {} octets", certificate.len()),
            None => eprintln!("Client certificate: none"),
        }
    }
}

/// The label, length and context of `--export`.
struct Export {
    label: String,
    len: usize,
    context: Vec<u8>,
}

impl Export {
    fn new(request: &str) -> Result<Self, CliError> {
        let mut parts = request.splitn(3, ':');
        let label = parts.next().unwrap_or_default().to_string();
        let len = parts.next().and_then(|len| len.parse::<usize>().ok());
        let len = len.filter(|len| (1..=MAX_EXPORT_LEN).contains(len)).ok_or_else(|| {
            fail(format_args!("--export takes LABEL:LEN[:CONTEXT], LEN from 1 to {MAX_EXPORT_LEN}"))
        })?;
        let context = match parts.next() {
            Some(hex) => bouncycastle::core::hex::decode(hex)
                .map_err(|_| fail("--export: the context is not hex"))?,
            None => Vec::new(),
        };
        Ok(Export { label, len, context })
    }
}

/// stdin, read on a thread of its own.
struct Input {
    /// A chunk at a time; the channel ends with stdin, and this is `None` once it has.
    chunks: Option<Receiver<Vec<u8>>>,
    /// What reading stdin failed with, which ended it. It is not among the chunks, so
    /// that it is seen while none is being taken: in a handshake, and between a server's
    /// connections.
    failed: Receiver<std::io::Error>,
}

impl Input {
    /// # Errors
    /// What ends the command, if stdin could not be read.
    fn check(&self) -> Result<(), Stopped> {
        self.failed.try_recv().map_or(Ok(()), |error| Err(stdin_failed(error)))
    }
}

fn stdin_chunks() -> Input {
    let (to, from) = sync_channel(4);
    let (failing, failed) = channel();
    std::thread::spawn(move || {
        let mut stdin = std::io::stdin().lock();
        let mut chunk = [0u8; CHUNK_LEN];
        loop {
            match stdin.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if to.send(chunk[..n].to_vec()).is_err() {
                        break;
                    }
                }
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                // The thread that runs the command is the one that ends it.
                Err(error) => {
                    let _ = failing.send(error);
                    break;
                }
            }
        }
    });
    Input { chunks: Some(from), failed }
}

/// Whether an error is the socket's having nothing to give or no room to take.
fn would_wait(error: &std::io::Error) -> bool {
    matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)
}

/// Waits until the peer has sent something or closed the socket, `wait` at most, and
/// returns whether it has. The socket is left one that does not wait.
fn wait_for_peer(socket: &TcpStream, wait: Duration) -> std::io::Result<bool> {
    socket.set_nonblocking(false)?;
    socket.set_read_timeout(Some(wait))?;
    let waited = socket.peek(&mut [0u8; 1]);
    socket.set_nonblocking(true)?;
    // What a failed socket fails with is the next read's to say.
    Ok(!waited.is_err_and(|error| would_wait(&error)))
}

/// Why a connection stopped short of both directions' closing.
enum Stopped {
    /// The connection failed, with what is reported of it: a server goes on to its next.
    Connection(String),
    /// The command ends, with what `main` is to report of it.
    Command(CliError),
}

impl From<String> for Stopped {
    fn from(what: String) -> Self {
        Stopped::Connection(what)
    }
}

impl From<CliError> for Stopped {
    fn from(error: CliError) -> Self {
        Stopped::Command(error)
    }
}

fn stdin_failed(error: std::io::Error) -> Stopped {
    Stopped::Command(reading_stdin(error))
}

fn reading_stdin(error: std::io::Error) -> CliError {
    fail(format_args!("reading stdin: {error}"))
}

/// One connection over `socket`: the handshake, what `options` and `export` ask for after
/// it, then stdin to the peer and the peer's data to stdout until both directions have
/// closed.
///
/// # Errors
/// What the connection failed with, as it is reported, or what ends the command.
fn run<C: Session>(
    connection: &mut C,
    socket: &TcpStream,
    rng: &mut dyn RNG,
    options: &TLSOptions,
    export: Option<&Export>,
    input: &mut Input,
    session_file: Option<&str>,
) -> Result<(), Stopped> {
    let failed =
        |error: std::io::Error| Stopped::Connection(format!("the connection failed: {error}"));
    socket.set_nonblocking(true).map_err(failed)?;
    let mut stream = Stream::new(connection, socket, rng);

    let seconds = options.handshake_timeout;
    let limit = (seconds > 0).then(|| Instant::now() + Duration::from_secs(seconds));
    // Whether the last wait ended with something to read: a turn that then moves nothing
    // has the peer's octets and no room for them, and is not made again at once.
    let mut ready = false;
    loop {
        input.check()?;
        match stream.handshake() {
            Ok(()) => break,
            Err(error) if would_wait(&error) => {}
            Err(error) => return Err(failed(error)),
        }
        if limit.is_some_and(|limit| Instant::now() >= limit) {
            let waited = format!("no handshake within {seconds} seconds (--handshake-timeout)");
            return Err(waited.into());
        }
        if ready {
            std::thread::sleep(WAIT_BLOCKED);
        }
        ready = wait_for_peer(socket, WAIT).map_err(failed)?;
    }
    if options.verbose {
        stream.connection().report();
    }
    if let Some(export) = export {
        let mut exported = KeyMaterial::<MAX_EXPORT_LEN>::default();
        let (label, context) = (export.label.as_bytes(), &export.context[..]);
        let made = stream
            .connection()
            .export_keying_material_out(label, context, export.len, &mut exported);
        made.map_err(|error| format!("--export: {error}"))?;
        eprintln!("Keying material: {}", bouncycastle::core::hex::encode(exported.ref_to_bytes()));
    }
    if options.channel_binding {
        let mut binding = [0u8; 32];
        let made = stream.connection().tls_exporter_channel_binding_out(&mut binding);
        made.map_err(|error| format!("--channel-binding: {error}"))?;
        eprintln!("Channel binding: {}", bouncycastle::core::hex::encode(binding));
    }
    if options.key_update {
        // A socket that would block is one that has not taken what was waiting, before
        // the KeyUpdate is made: the call is made again, for as long as the handshake had.
        let limit = (seconds > 0).then(|| Instant::now() + Duration::from_secs(seconds));
        loop {
            input.check()?;
            match stream.update_keys(KeyUpdate::Requested) {
                Ok(()) => break,
                Err(error) if would_wait(&error) => std::thread::sleep(WAIT_BLOCKED),
                Err(error) => return Err(format!("--key-update: {error}").into()),
            }
            if limit.is_some_and(|limit| Instant::now() >= limit) {
                return Err(format!(
                    "--key-update: the peer took nothing within {seconds} seconds \
                     (--handshake-timeout)"
                )
                .into());
            }
        }
    }

    // The chunk of stdin the connection has not taken the whole of, and how much it has.
    let mut pending: Option<(Vec<u8>, usize)> = None;
    let mut peer_closed = false;
    let mut data = [0u8; CHUNK_LEN];
    ready = false;
    loop {
        input.check()?;
        let mut moved = false;
        for _ in 0..BURST {
            if pending.is_none() {
                match input.chunks.as_ref().map(Receiver::try_recv) {
                    Some(Ok(chunk)) => pending = Some((chunk, 0)),
                    // The channel ends after the error, where there was one.
                    Some(Err(TryRecvError::Disconnected)) => {
                        input.check()?;
                        input.chunks = None;
                    }
                    Some(Err(TryRecvError::Empty)) | None => {}
                }
            }
            let Some((chunk, sent)) = pending.as_mut() else { break };
            match stream.write(&chunk[*sent..]) {
                Ok(n) => {
                    *sent += n;
                    moved = true;
                    if *sent == chunk.len() {
                        pending = None;
                    }
                }
                Err(error) if would_wait(&error) => break,
                Err(error) => return Err(failed(error)),
            }
        }
        // The end of stdin closes this side, once and however often it is asked.
        let ended = input.chunks.is_none() && pending.is_none();
        let unsent = match if ended { stream.close() } else { stream.flush() } {
            Ok(()) => false,
            Err(error) if would_wait(&error) => true,
            Err(error) => return Err(failed(error)),
        };
        if ended && !unsent && peer_closed {
            return Ok(());
        }
        for _ in 0..BURST {
            if peer_closed {
                break;
            }
            match stream.read(&mut data) {
                Ok(0) => peer_closed = true,
                // A reader of stdout that has gone away ends the command, as it does the others.
                Ok(n) => write_stdout(&data[..n])?,
                Err(error) if would_wait(&error) => break,
                Err(error) => return Err(failed(error)),
            }
            moved = true;
            flush_stdout()?;
        }
        // A server's tickets come with what it sends, after the handshake.
        if let Some(file) = session_file {
            save_sessions(stream.connection_mut(), file)?;
        }
        if moved {
            ready = false;
            continue;
        }
        let blocked = unsent || pending.is_some();
        match input.chunks.as_ref() {
            // All that is left is stdin's: it is waited for, and not the peer.
            Some(chunks) if peer_closed && !blocked => match chunks.recv() {
                Ok(chunk) => pending = Some((chunk, 0)),
                Err(_) => {
                    input.check()?;
                    input.chunks = None;
                }
            },
            _ if peer_closed || ready => {
                std::thread::sleep(WAIT_BLOCKED);
                ready = false;
            }
            _ => {
                let wait = if blocked { WAIT_BLOCKED } else { WAIT };
                ready = wait_for_peer(socket, wait).map_err(failed)?;
            }
        }
    }
}

/// The three buffers of a connection, on the heap.
struct Buffers([Vec<u8>; 3]);

impl Buffers {
    fn new() -> Self {
        let record = vec![0u8; RECORD_BUFFER_LEN];
        Buffers([record.clone(), record, vec![0u8; RECOMMENDED_HANDSHAKE_LEN]])
    }

    fn lend(&mut self) -> ConnectionBuffers<'_> {
        let [incoming, outgoing, handshake] = &mut self.0;
        ConnectionBuffers { incoming, outgoing, handshake }
    }
}

/// The host of `--connect`, which has a port after it.
fn host_of(connect: &str) -> Result<&str, CliError> {
    let Some((host, port)) = connect.rsplit_once(':') else {
        return Err(fail(format_args!("--connect takes HOST:PORT, and '{connect}' has no port")));
    };
    if port.parse::<u16>().is_err() {
        return Err(fail(format_args!("--connect takes HOST:PORT, and '{port}' is not a port")));
    }
    match host.strip_prefix('[').and_then(|address| address.strip_suffix(']')) {
        Some(address) => Ok(address),
        None if host.contains(':') => Err(fail(format_args!(
            "--connect takes an IPv6 address as [ADDRESS]:PORT: '{connect}'"
        ))),
        None if host.is_empty() => Err(fail(format_args!("--connect takes HOST:PORT: no host"))),
        None => Ok(host),
    }
}

pub(crate) fn tls_client_cmd(args: &TLSClientArgs) -> Result<(), CliError> {
    let selection = Selection::new(&args.options)?;
    let key_shares = named(&args.key_shares, "--key-shares", &GROUPS)?;
    let host = host_of(&args.connect)?;
    let server_name = args.server_name.as_deref().unwrap_or(host);
    let mut rng = HashDRBG_SHA512::new_from_os();

    let anchor_ders = certificates(&args.trust_anchors)?;
    let anchor_certificates = parsed(&anchor_ders)?;
    let anchors: Vec<TrustAnchor<'_>> =
        anchor_certificates.iter().map(TrustAnchor::from_certificate).collect();
    let crl_ders = crls(&args.crls)?;
    let crls = parsed_crls(&crl_ders)?;
    let mut verifier = PKIXServerVerifier::new(&anchors, &SystemClock);
    if !crls.is_empty() {
        verifier = verifier.with_crls(&crls);
    }
    let files = args.cert.as_ref().zip(args.key.as_ref());
    let held = files.map(|(cert, key)| Held::load(cert, key, &mut rng)).transpose()?;
    let alpn: Vec<&[u8]> = selection.alpn.iter().map(Vec::as_slice).collect();

    let mut config = tls_or_fail(ClientConfig::new(server_name, &verifier), "--server-name")?
        .with_compatibility_mode(!args.no_compatibility_mode);
    if let Some(suites) = &selection.suites {
        config = tls_or_fail(config.with_cipher_suites(suites), "--suites")?;
    }
    if let Some(groups) = &selection.groups {
        let shares = key_shares.as_deref().unwrap_or(&groups[..1]);
        config = tls_or_fail(config.with_groups(groups, shares), "--groups and --key-shares")?;
    } else if key_shares.is_some() {
        return Err(fail("--key-shares needs --groups"));
    }
    if let Some(schemes) = &selection.schemes {
        config = tls_or_fail(config.with_signature_schemes(schemes), "--signature-schemes")?;
    }
    if !alpn.is_empty() {
        config = tls_or_fail(config.with_alpn_protocols(&alpn), "--alpn")?;
    }
    let signing = held.as_ref().map(Held::signing);
    if let Some((held, signing)) = held.as_ref().zip(signing.as_ref()) {
        let credential = held.credential(signing);
        config = tls_or_fail(config.with_credential(credential), "--cert and --key")?;
    }

    if args.session_in.is_some() || args.session_out.is_some() {
        config = config.with_resumption(&SystemClock);
    }
    let record = args.session_in.as_deref().map(read_session_file).transpose()?;
    let session = match &record {
        Some((record, len)) => {
            Some(tls_or_fail(ClientSession::from_bytes(&record[..*len]), "--session-in")?)
        }
        None => None,
    };

    let mut buffers = Buffers::new();
    let connection = match &session {
        Some(session) => ClientConnection::new_resuming(&config, buffers.lend(), &mut rng, session),
        None => ClientConnection::new(&config, buffers.lend(), &mut rng),
    };
    let mut connection = Box::new(tls_or_fail(connection, "the connection")?);
    let socket = TcpStream::connect(&args.connect)
        .map_err(|error| fail(format_args!("connecting to {}: {error}", args.connect)))?;
    let mut input = stdin_chunks();
    let export = selection.export.as_ref();
    let session_file = args.session_out.as_deref();
    run(&mut *connection, &socket, &mut rng, &args.options, export, &mut input, session_file)
        .map_err(|stopped| match stopped {
            Stopped::Connection(what) => fail(what),
            Stopped::Command(error) => error,
        })
}

/// The next connection to `listener`, which does not wait, or what ends the command: a
/// stdin that could not be read is waited for between the looks at the listener, until
/// stdin has ended and only a client is left to wait for.
fn accept(listener: &TcpListener, input: &Input) -> Result<(TcpStream, SocketAddr), CliError> {
    let accepting = |error: std::io::Error| fail(format_args!("accepting: {error}"));
    loop {
        match listener.accept() {
            Ok(accepted) => return Ok(accepted),
            Err(error) if would_wait(&error) => {}
            Err(error) => return Err(accepting(error)),
        }
        match input.failed.recv_timeout(WAIT) {
            Ok(error) => return Err(reading_stdin(error)),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                listener.set_nonblocking(false).map_err(accepting)?
            }
        }
    }
}

/// A protector of tickets under a key and an identifier of the RNG's, for this run.
fn ticket_protector(rng: &mut HashDRBG_SHA512) -> Result<AESGCMTicketProtector, CliError> {
    let key = KeyMaterial::<32>::from_rng_as_type(rng, 32, KeyType::SymmetricCipherKey)
        .map_err(|error| fail(format_args!("the ticket key: {error:?}")))?;
    let mut id = [0u8; TICKET_KEY_ID_LEN];
    if rng.next_bytes_out(&mut id).ok() != Some(id.len()) {
        return Err(fail("the ticket key: the RNG failed"));
    }
    tls_or_fail(AESGCMTicketProtector::new(id, &key), "the ticket key")
}

pub(crate) fn tls_server_cmd(args: &TLSServerArgs) -> Result<(), CliError> {
    let selection = Selection::new(&args.options)?;
    if args.cert.len() != args.key.len() {
        return Err(fail("--cert and --key are given in pairs"));
    }
    let mut rng = HashDRBG_SHA512::new_from_os();
    let files = args.cert.iter().zip(&args.key);
    let held = files.map(|(cert, key)| Held::load(cert, key, &mut rng));
    let held = held.collect::<Result<Vec<Held>, CliError>>()?;
    let signing: Vec<_> = held.iter().map(Held::signing).collect();
    let credentials: Vec<Credential<'_>> =
        held.iter().zip(&signing).map(|(held, signing)| held.credential(signing)).collect();
    let anchor_ders = certificates(&args.client_trust_anchors)?;
    let anchor_certificates = parsed(&anchor_ders)?;
    let anchors: Vec<TrustAnchor<'_>> =
        anchor_certificates.iter().map(TrustAnchor::from_certificate).collect();
    let crl_ders = crls(&args.client_crls)?;
    let crls = parsed_crls(&crl_ders)?;
    let mut verifier = PKIXClientVerifier::new(&anchors, &SystemClock);
    if !crls.is_empty() {
        verifier = verifier.with_crls(&crls);
    }
    let alpn: Vec<&[u8]> = selection.alpn.iter().map(Vec::as_slice).collect();

    let mut config = tls_or_fail(ServerConfig::new(&credentials), "--cert and --key")?
        .with_group_order_enforced(args.enforce_group_order);
    if let Some(suites) = &selection.suites {
        config = tls_or_fail(config.with_cipher_suites(suites), "--suites")?;
    }
    if let Some(groups) = &selection.groups {
        config = tls_or_fail(config.with_groups(groups), "--groups")?;
    }
    if let Some(schemes) = &selection.schemes {
        config = tls_or_fail(config.with_signature_schemes(schemes), "--signature-schemes")?;
    }
    if !alpn.is_empty() {
        config = tls_or_fail(config.with_alpn_protocols(&alpn), "--alpn")?;
    }
    if args.require_client_cert {
        let asked = config.with_client_certificate_required(&verifier);
        config = tls_or_fail(asked, "--client-trust-anchors")?;
    } else if !anchors.is_empty() {
        let asked = config.with_client_certificate_requested(&verifier);
        config = tls_or_fail(asked, "--client-trust-anchors")?;
    }

    let protector = (args.tickets > 0).then(|| ticket_protector(&mut rng)).transpose()?;
    if let Some(protector) = &protector {
        config = config.with_tickets(protector, &SystemClock).with_ticket_count(args.tickets);
    }

    let listener = TcpListener::bind(&args.listen)
        .map_err(|error| fail(format_args!("listening at {}: {error}", args.listen)))?;
    match listener.local_addr() {
        Ok(address) => eprintln!("Listening on {address}"),
        Err(error) => return Err(fail(format_args!("listening at {}: {error}", args.listen))),
    }
    listener
        .set_nonblocking(true)
        .map_err(|error| fail(format_args!("listening at {}: {error}", args.listen)))?;
    let mut buffers = Buffers::new();
    let mut input = stdin_chunks();
    let export = selection.export.as_ref();
    let mut failures = 0;
    for _ in 0..args.accept {
        let (socket, peer) = accept(&listener, &input)?;
        let connection = ServerConnection::new(&config, buffers.lend());
        let mut connection = Box::new(tls_or_fail(connection, "the connection")?);
        let served =
            run(&mut *connection, &socket, &mut rng, &args.options, export, &mut input, None);
        match served {
            Ok(()) => {}
            Err(Stopped::Connection(error)) => {
                eprintln!("Error: {peer}: {error}");
                failures += 1;
            }
            Err(Stopped::Command(error)) => return Err(error),
        }
    }
    if failures > 0 {
        // Each has been reported as it failed.
        return Err(CliError::Reported);
    }
    Ok(())
}
