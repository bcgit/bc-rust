//! The purpose of this binary is to perform a single run of the primitive under test so that
//! its peak memory usage can be measured with:
//!
//! ```text
//! valgrind --tool=massif --heap=no --stacks=yes --peak-inaccuracy=0.0 -- target/release/bench_tls_mem_usage > /dev/null
//!
//! ms_print massif.out.*
//! ```
//!
//! Make sure you build in release mode! `--peak-inaccuracy=0.0` matters: massif otherwise keeps a
//! peak only to within 1% of the stack, which is 3 kB under the padding frame described below.
//!
//! The connection's buffers are static, so each figure is the stack alone. What is measured:
//! - the making of a TLS client connection (`bench_tls_client_new_*`): the key shares of its
//!   ClientHello are generated in it and the ClientHello is written, with the connection
//!   itself on the stack. The figure is the peak less that of `bench_do_nothing`;
//! - a whole handshake of a client or of a server (`bench_tls_*_handshake*`), from the making
//!   of the connection, which is on the stack, to the end, the peer's certificates validated
//!   on the way;
//! - after a handshake, one full record of application data sent and one received
//!   (`bench_tls_records_*`).
//!
//! The peer of the last two is this binary again, as a child process over a pair of pipes,
//! which valgrind does not follow. It makes the certificates (a P-256 root, a CA and an end
//! entity) and sends them, so that the measured process generates no key and signs no
//! certificate. That process still uses more stack outside what is measured than in it, in
//! decoding the credential's key, so what is measured runs below a frame deeper than any of
//! that, and the figure is the peak of a run less the peak of a run with the argument
//! `baseline`, which runs the measured part above that frame:
//!
//! ```text
//! valgrind --tool=massif --heap=no --stacks=yes --peak-inaccuracy=0.0 -- target/release/bench_tls_mem_usage baseline > /dev/null
//! ```
//!
//! Note: print!() forces the compiler not to optimize away the actual code. The name of the bench
//! goes to stderr so that the junk on stdout can be piped to /dev/null.
//!
//! Main is at the bottom, controls which bench is actually run.

#![allow(dead_code)]
#![allow(unused_imports)]

use bouncycastle::core::traits::{KeyPairGenerator, RNG};
use bouncycastle::digest::sha2::SHA256;
use bouncycastle::ec::P256;
use bouncycastle::ec::ecdsa::{ECDSA, ECDSAPrivateKey};
use bouncycastle::rng::HashDRBG_SHA512;
use bouncycastle_pkix::asn1::{IA5String, Int};
use bouncycastle_pkix::certpath::TrustAnchor;
use bouncycastle_pkix::operator::{AnyPrivateKey, Credential, KeySigner};
use bouncycastle_pkix::pkcs::PrivateKeyInfo;
use bouncycastle_pkix::pkcs::algorithms::ExportablePrivateKey;
use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
use bouncycastle_pkix::x509::{
    BasicConstraints, Certificate as X509Certificate, CertificateBuilder, ExtensionsBuilder,
    GeneralName, GeneralNames, KeyUsage, NameBuilder, ServerName, Time, Validity,
};
use bouncycastle_tls::TLSError;
use bouncycastle_tls::client::{ClientConfig, ClientConnection};
use bouncycastle_tls::codepoint::{CipherSuite, SignatureScheme};
use bouncycastle_tls::connection::{ConnectionBuffers, Endpoint, Status};
use bouncycastle_tls::group::SupportedGroup;
use bouncycastle_tls::handshake::messages::Certificate;
use bouncycastle_tls::record::MAX_FRAGMENT_LEN;
use bouncycastle_tls::server::{ServerConfig, ServerConnection};
use bouncycastle_tls::verify::{
    DEFAULT_SIGNATURE_SCHEMES, PKIXClientVerifier, PKIXServerVerifier, ServerCertificateVerifier,
};
use std::hint::black_box;
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::sync::Mutex;

/// A verifier that is never asked: no handshake gets as far as a certificate here.
struct Unasked(&'static [SignatureScheme]);

impl ServerCertificateVerifier for Unasked {
    fn supported_schemes(&self) -> &[SignatureScheme] {
        self.0
    }

    fn verify_certificates(
        &self,
        _certificates: &Certificate<'_>,
        _server_name: &ServerName<'_>,
    ) -> Result<(), TLSError> {
        Err(TLSError::BadCertificate("no certificate is verified here"))
    }

    fn verify_signature(
        &self,
        _end_entity: &[u8],
        _scheme: SignatureScheme,
        _content: &[u8],
        _signature: &[u8],
    ) -> Result<(), TLSError> {
        Err(TLSError::SignatureMismatch)
    }
}

/// The connection's three buffers, off the stack.
static BUFFERS: Mutex<([u8; 17000], [u8; 17000], [u8; 32768])> =
    Mutex::new(([0; 17000], [0; 17000], [0; 32768]));

/// Runs the operation under measurement out of line, and returns nothing of it.
#[inline(never)]
fn measure(f: impl FnOnce()) {
    f()
}

/// This exists so that /usr/bin/time can measure the base memory footprint of the harness.
fn bench_do_nothing() {
    eprintln!("DoNothing");

    print!("{}", 1 + 1);
}

/// Makes a client connection that sends a key share for each of `groups`.
fn client_new(name: &str, groups: &[SupportedGroup]) {
    eprintln!("TLS/ClientConnection::new/{name}");

    let verifier = Unasked(&DEFAULT_SIGNATURE_SCHEMES);
    let config =
        ClientConfig::new("example.com", &verifier).unwrap().with_groups(groups, groups).unwrap();
    connection_new(&config);
}

/// Makes a client connection of `config`.
fn connection_new(config: &ClientConfig<'_>) {
    let mut rng = HashDRBG_SHA512::new_from_os();
    let mut buffers = BUFFERS.lock().unwrap();
    let (incoming, outgoing, handshake) = &mut *buffers;
    measure(|| {
        let buffers = ConnectionBuffers { incoming, outgoing, handshake };
        let client = ClientConnection::new(config, buffers, &mut rng);
        print!("{}", client.as_ref().unwrap().wants_write());
    });
}

fn bench_tls_client_new_x25519() {
    client_new("x25519", &[SupportedGroup::X25519]);
}

fn bench_tls_client_new_default() {
    client_new("X25519MLKEM768+x25519", &[SupportedGroup::X25519MLKEM768, SupportedGroup::X25519]);
}

fn bench_tls_client_new_four_shares() {
    client_new(
        "MLKEM1024+MLKEM768+MLKEM512+X25519MLKEM768",
        &[
            SupportedGroup::MLKEM1024,
            SupportedGroup::MLKEM768,
            SupportedGroup::MLKEM512,
            SupportedGroup::X25519MLKEM768,
        ],
    );
}

/// A connection of RFC 8998's profile: a key share for curveSM2.
fn bench_tls_client_new_shangmi() {
    eprintln!("TLS/ClientConnection::new/curveSM2");
    let verifier = Unasked(&bouncycastle_tls::shangmi::SIGNATURE_SCHEMES);
    connection_new(&ClientConfig::shangmi("example.com", &verifier).unwrap());
}

/// The name the peer's certificates are for.
const HOST: &str = "server.test";

/// The argument a handshake bench runs this binary again with, as its peer.
const PEER: &str = "peer";

/// The argument that leaves what is measured out of the frame it is measured in.
const BASELINE: &str = "baseline";

fn has_argument(argument: &str) -> bool {
    std::env::args().nth(1).as_deref() == Some(argument)
}

/// When the handshakes take place, for the certificates' validity.
fn now() -> Time {
    Time::new(2030, 6, 1, 0, 0, 0).unwrap()
}

/// A frame deeper than anything a handshake bench does outside what it measures: the
/// decoding of the credential's key, which is some 150 kB of
/// `AnyPrivateKey::from_private_key_info`, and a handshake.
const PAD: usize = 1 << 18;

#[inline(never)]
fn below_pad(f: impl FnOnce()) {
    let mut pad = [0u8; PAD];
    black_box(&mut pad);
    f();
    black_box(&mut pad);
}

/// Runs `f` under [`measure`] below a frame of [`PAD`] octets, so that the peak of the run
/// is `f`'s; with the [`BASELINE`] argument `f` is run above that frame instead, and the
/// difference between the peaks of the two runs is what `f` used.
fn padded(f: impl FnOnce()) {
    if has_argument(BASELINE) {
        below_pad(|| ());
        f()
    } else {
        below_pad(|| measure(f))
    }
}

/// What is read from the peer and written to it, a piece at a time, and the application
/// data that comes, off the stack.
static PIECES: Mutex<([u8; 4096], [u8; 4096])> = Mutex::new(([0; 4096], [0; 4096]));

/// The application data of one full record.
static CONTENT: [u8; MAX_FRAGMENT_LEN] = [0x5A; MAX_FRAGMENT_LEN];

fn flush(end: &mut dyn Endpoint, to: &mut dyn Write, piece: &mut [u8]) {
    while end.wants_write() {
        let n = end.write_tls_out(piece);
        to.write_all(&piece[..n]).unwrap();
    }
    to.flush().unwrap();
}

/// Runs a connection over the two pipes until its handshake is complete and `expected`
/// octets of application data have come.
fn run(
    end: &mut dyn Endpoint,
    rng: &mut dyn RNG,
    from: &mut dyn Read,
    to: &mut dyn Write,
    expected: usize,
) {
    let mut pieces = PIECES.lock().unwrap();
    let (wire, data) = &mut *pieces;
    let mut received = 0;
    flush(end, to, wire);
    while end.is_handshaking() || received < expected {
        let n = from.read(wire).unwrap();
        assert!(n != 0, "the peer has gone");
        let mut read = 0;
        while read < n {
            read += end.read_tls(&wire[read..n]);
            loop {
                match end.process(rng).unwrap() {
                    Status::WantsRead => break,
                    Status::Data => received += end.recv_out(data),
                    _ => flush(end, to, data),
                }
            }
        }
        flush(end, to, wire);
    }
}

/// Sends [`CONTENT`].
fn send(end: &mut dyn Endpoint, to: &mut dyn Write) {
    let mut pieces = PIECES.lock().unwrap();
    let mut sent = 0;
    while sent < CONTENT.len() {
        sent += end.send(&CONTENT[sent..]).unwrap();
        flush(end, to, &mut pieces.0);
    }
}

/// A certificate for `key` under the P-256 key `issuer`: a CA's, or one for [`HOST`].
fn issue(
    issuer_name: &str,
    issuer: &ECDSAPrivateKey<P256, SHA256>,
    subject_name: &str,
    key: &impl SubjectPublicKey,
    ca: bool,
) -> Vec<u8> {
    let mut rng = HashDRBG_SHA512::new_from_os();
    let (mut issuer_scratch, mut subject_scratch) = (Vec::new(), Vec::new());
    let (mut spki_scratch, mut extensions_scratch) = (Vec::new(), Vec::new());
    let issuer_name =
        NameBuilder::new_vec_backed(&mut issuer_scratch).with_common_name(issuer_name).finish();
    let subject =
        NameBuilder::new_vec_backed(&mut subject_scratch).with_common_name(subject_name).finish();
    let names = [GeneralName::DNSName(IA5String::new(HOST).unwrap())];
    let extensions = ExtensionsBuilder::new_vec_backed(&mut extensions_scratch);
    let extensions = if ca {
        extensions
            .with_basic_constraints(true, BasicConstraints::ca())
            .with_key_usage(true, KeyUsage::keyCertSign)
    } else {
        extensions
            .with_subject_alt_name(false, &GeneralNames::from_slice(&names))
            .with_key_usage(true, KeyUsage::digitalSignature)
    };
    let year = |year| Time::new(year, 1, 1, 0, 0, 0).unwrap();
    CertificateBuilder::new(
        Int::new(&[7]).unwrap(),
        issuer_name.unwrap(),
        Validity::new(year(2026), year(2036)),
        subject.unwrap(),
        key.to_spki_vec_backed(&mut spki_scratch).unwrap(),
    )
    .with_extensions(extensions.finish().unwrap())
    .sign(KeySigner::<ECDSA<P256, SHA256>, _, 64>::new(issuer, &mut rng).unwrap())
    .unwrap()
}

/// What the peer sends before the handshake: the root's certificate, then a credential
/// under it, its two certificates and its key's `PrivateKeyInfo`, each after its length.
struct Pki {
    root: Vec<u8>,
    chain: Vec<u8>,
    key_info: Vec<u8>,
}

impl Pki {
    fn generate() -> Self {
        let mut rng = HashDRBG_SHA512::new_from_os();
        let (root_pk, root_key) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
        let (ca_pk, ca_key) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
        let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
        let root = issue("root", &root_key, "root", &root_pk, true);
        let ca = issue("root", &root_key, "ca", &ca_pk, true);
        let leaf = issue("ca", &ca_key, "leaf", &pk, false);
        let mut scratch = vec![0u8; 1024];
        let info = sk.to_private_key_info(&mut scratch).unwrap();
        let mut key_info = vec![0u8; info.encoded_len().unwrap()];
        info.encode_out(&mut key_info).unwrap();
        Pki { root, chain: [leaf, ca].concat(), key_info }
    }

    fn write(&self, to: &mut dyn Write) {
        for part in [&self.root, &self.chain, &self.key_info] {
            to.write_all(&(part.len() as u32).to_be_bytes()).unwrap();
            to.write_all(part).unwrap();
        }
        to.flush().unwrap();
    }

    fn read(from: &mut dyn Read) -> Self {
        let mut part = || {
            let mut len = [0u8; 4];
            from.read_exact(&mut len).unwrap();
            let mut part = vec![0u8; u32::from_be_bytes(len) as usize];
            from.read_exact(&mut part).unwrap();
            part
        };
        Pki { root: part(), chain: part(), key_info: part() }
    }

    /// The credential's key, decoded out of line and kept on the heap.
    #[inline(never)]
    fn key(&self) -> Box<AnyPrivateKey> {
        let info = PrivateKeyInfo::from_der(&self.key_info).unwrap();
        Box::new(AnyPrivateKey::from_private_key_info(&info).unwrap())
    }
}

/// What is measured of a connection.
#[derive(Clone, Copy, PartialEq)]
enum Measured {
    /// The handshake, from the making of the connection.
    Handshake,
    /// After the handshake, one full record of application data sent by the client and
    /// one sent back by the server.
    Records,
}

/// The connection `make` gives, over the pipes: what is measured of it is under
/// [`padded`], and with [`Measured::Records`] that is the client's end alone.
fn run_end<E: Endpoint>(
    measured: Measured,
    client: bool,
    make: impl FnOnce(&mut dyn RNG) -> E,
    from: &mut dyn Read,
    to: &mut dyn Write,
) {
    let mut rng = HashDRBG_SHA512::new_from_os();
    // The peer's output is the pipe: only the measured end prints.
    let show = |end: &E| {
        if !has_argument(PEER) {
            print!("{:?}", end.cipher_suite());
        }
    };
    match (measured, client) {
        (Measured::Handshake, _) => padded(|| {
            let mut end = make(&mut rng);
            run(&mut end, &mut rng, from, to, 0);
            show(&end);
        }),
        (Measured::Records, true) => {
            let mut end = make(&mut rng);
            run(&mut end, &mut rng, from, to, 0);
            padded(|| {
                send(&mut end, to);
                run(&mut end, &mut rng, from, to, CONTENT.len());
                show(&end);
            });
        }
        (Measured::Records, false) => {
            let mut end = make(&mut rng);
            run(&mut end, &mut rng, from, to, CONTENT.len());
            send(&mut end, to);
        }
    }
}

/// One end over the pipes, the connection in `buffers`: a client that offers `suites`, or
/// a server. With `mutual` the server requires a certificate of the client, which the
/// client sends.
#[allow(clippy::too_many_arguments)] // one call site each for the measured end and the peer
fn end(
    measured: Measured,
    client: bool,
    mutual: bool,
    suites: &[CipherSuite],
    pki: &Pki,
    buffers: ConnectionBuffers<'_>,
    from: &mut dyn Read,
    to: &mut dyn Write,
) {
    let root = X509Certificate::from_der(&pki.root).unwrap();
    let anchors = [TrustAnchor::from_certificate(&root)];
    let key = pki.key();
    let credentials = [Credential::new(&*key, &pki.chain)];
    if client {
        let verifier = PKIXServerVerifier::new(&anchors, &now);
        let mut config =
            ClientConfig::new(HOST, &verifier).unwrap().with_cipher_suites(suites).unwrap();
        if mutual {
            config = config.with_credential(credentials[0]).unwrap();
        }
        let make = |rng: &mut dyn RNG| ClientConnection::new(&config, buffers, rng).unwrap();
        run_end(measured, client, make, from, to);
    } else {
        let verifier = PKIXClientVerifier::new(&anchors, &now);
        let mut config = ServerConfig::new(&credentials).unwrap();
        if mutual {
            config = config.with_client_certificate_required(&verifier).unwrap();
        }
        let make = |_: &mut dyn RNG| ServerConnection::new(&config, buffers).unwrap();
        run_end(measured, client, make, from, to);
    }
}

/// One end of a connection in this process, measured, against a child process that is the
/// other: this binary again, which comes here as the peer, makes the certificates and
/// sends them first.
fn against_peer(
    name: &str,
    measured: Measured,
    client: bool,
    mutual: bool,
    suites: &[CipherSuite],
) {
    if has_argument(PEER) {
        let (mut from, mut to) = (std::io::stdin().lock(), std::io::stdout().lock());
        let pki = Pki::generate();
        pki.write(&mut to);
        let mut buffers = (vec![0u8; 17000], vec![0u8; 17000], vec![0u8; 32768]);
        let (incoming, outgoing, handshake) = (&mut buffers.0, &mut buffers.1, &mut buffers.2);
        let buffers = ConnectionBuffers { incoming, outgoing, handshake };
        return end(measured, !client, mutual, suites, &pki, buffers, &mut from, &mut to);
    }
    eprintln!("TLS/{name}");

    let mut child = Command::new(std::env::current_exe().unwrap())
        .arg(PEER)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let (mut to, mut from) = (child.stdin.take().unwrap(), child.stdout.take().unwrap());
    let pki = Pki::read(&mut from);
    let mut buffers = BUFFERS.lock().unwrap();
    let (incoming, outgoing, handshake) = &mut *buffers;
    let buffers = ConnectionBuffers { incoming, outgoing, handshake };
    end(measured, client, mutual, suites, &pki, buffers, &mut from, &mut to);
    drop((from, to));
    assert!(child.wait().unwrap().success());
}

const AES128: CipherSuite = CipherSuite::TLS_AES_128_GCM_SHA256;
const AES256: CipherSuite = CipherSuite::TLS_AES_256_GCM_SHA384;
const CHACHA: CipherSuite = CipherSuite::TLS_CHACHA20_POLY1305_SHA256;

fn bench_tls_client_handshake() {
    against_peer("handshake/client", Measured::Handshake, true, false, &[AES128]);
}

fn bench_tls_server_handshake() {
    against_peer("handshake/server", Measured::Handshake, false, false, &[AES128]);
}

fn bench_tls_client_handshake_mutual() {
    against_peer("handshake/client, authenticating", Measured::Handshake, true, true, &[AES128]);
}

fn bench_tls_server_handshake_mutual() {
    against_peer("handshake/server, authenticating", Measured::Handshake, false, true, &[AES128]);
}

fn bench_tls_records_aes128gcm() {
    against_peer("records/TLS_AES_128_GCM_SHA256", Measured::Records, true, false, &[AES128]);
}

fn bench_tls_records_aes256gcm() {
    against_peer("records/TLS_AES_256_GCM_SHA384", Measured::Records, true, false, &[AES256]);
}

fn bench_tls_records_chacha20poly1305() {
    against_peer("records/TLS_CHACHA20_POLY1305_SHA256", Measured::Records, true, false, &[CHACHA]);
}

fn main() {
    bench_tls_client_new_default()
    // bench_do_nothing()
    // bench_tls_client_new_x25519()
    // bench_tls_client_new_four_shares()
    // bench_tls_client_new_shangmi()
    // bench_tls_client_handshake()
    // bench_tls_server_handshake()
    // bench_tls_client_handshake_mutual()
    // bench_tls_server_handshake_mutual()
    // bench_tls_records_aes128gcm()
    // bench_tls_records_aes256gcm()
    // bench_tls_records_chacha20poly1305()
}
