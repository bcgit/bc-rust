//! Interoperation with OpenSSL's CMP mock server (`openssl cmp -port`), which verifies the
//! proof of possession of the requests made here. It needs an `openssl` program with the
//! `cmp` command (3.0 or later): the test runs it when there is one and is skipped, with a
//! note, when there is not.
#![cfg(all(feature = "ecdsa", feature = "mac", feature = "alloc"))]

use super::scratch_common;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::Int;
use bouncycastle_pkix::cmp::{
    CMPError, PKIBody, PKIFailureInfo, PKIHeader, PKIMessage, PKIMessageBuilder, PKIStatus, Pvno,
};
use bouncycastle_pkix::crmf::{CertReqMessages, CertReqMsg, CertReqMsgBuilder, CertTemplate};
use bouncycastle_pkix::operator::mac::{PasswordBasedMACCalculator, PasswordMACVerifierProvider};
use bouncycastle_pkix::operator::{KeySigner, Password};
use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
use bouncycastle_pkix::x509::{GeneralName, NameBuilder};
use bouncycastle_rng::DefaultRNG;

const PASSWORD: &str = "a shared secret";

/// The requests the test sends.
const REQUESTS: usize = 3;

/// An OpenSSL CMP mock server on a port of this machine, sharing `PASSWORD` with its
/// clients, and the scratch directory of the certificate it answers with; stopped and
/// removed on drop.
pub(super) struct MockServer {
    server: Child,
    port: u16,
    dir: scratch_common::ScratchDir,
}

/// The `openssl` program: the one `BC_OPENSSL` names, or the one on the path. `None`, with a note,
/// if it has no `cmp` command.
pub(super) fn openssl(test: &str) -> Option<String> {
    let program = std::env::var("BC_OPENSSL").unwrap_or_else(|_| "openssl".into());
    let output = Command::new(&program).args(["cmp", "-help"]).output();
    if output.is_ok_and(|output| output.status.success()) {
        return Some(program);
    }
    eprintln!("warning: no openssl program with the cmp command; skipping {test}");
    None
}

impl MockServer {
    /// A server with `arguments`, in which `@name` is the path of the file `name` in `files`. It
    /// stops by itself after `messages`.
    pub(super) fn start_with(
        test: &str,
        files: &[(&str, &[u8])],
        arguments: &[&str],
        messages: usize,
    ) -> Option<Self> {
        let program = openssl(test)?;
        let dir = scratch_common::ScratchDir::new(&format!("bc-pkix-{test}"));
        for (name, contents) in files {
            std::fs::write(dir.join(name), contents).unwrap();
        }
        let arguments: Vec<_> = arguments
            .iter()
            .map(|argument| match argument.strip_prefix('@') {
                Some(name) => dir.join(name).to_str().unwrap().to_string(),
                None => argument.to_string(),
            })
            .collect();
        Some(Self::spawn(&program, dir, &arguments, messages))
    }

    fn spawn(
        program: &str,
        dir: scratch_common::ScratchDir,
        arguments: &[impl AsRef<std::ffi::OsStr>],
        messages: usize,
    ) -> Self {
        // A port nothing is listening on, found by listening on it.
        let port = TcpListener::bind(("127.0.0.1", 0)).unwrap().local_addr().unwrap().port();
        // What it reports is kept for a failure to show.
        let log = std::fs::File::create(dir.join("server.log")).unwrap();
        let server = Command::new(program)
            .args(["cmp", "-port", &port.to_string(), "-max_msgs", &messages.to_string()])
            .args(arguments)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .unwrap();
        MockServer { server, port, dir }
    }

    /// `None`, with a note, when there is no `openssl` with a `cmp` command to run.
    fn start(test: &str) -> Option<Self> {
        let program = openssl(test)?;
        let dir = scratch_common::ScratchDir::new(&format!("bc-pkix-{test}"));
        let (key, certificate) = (dir.join("ca.key"), dir.join("ca.pem"));
        let (key, certificate) = (key.to_str().unwrap(), certificate.to_str().unwrap());
        #[rustfmt::skip]
        let made = Command::new(&program).args([
            "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-keyout", key, "-out", certificate, "-subj", "/CN=openssl", "-days", "2",
        ]).output();
        if !made.is_ok_and(|output| output.status.success()) {
            panic!("openssl req made no certificate for the mock server");
        }
        let certificate = certificate.to_string();
        let secret = format!("pass:{PASSWORD}");
        let arguments = ["-srv_secret", &secret, "-srv_ref", "mock", "-rsp_cert", &certificate];
        Some(Self::spawn(&program, dir, &arguments, REQUESTS))
    }

    /// What the server has reported.
    pub(super) fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("server.log")).unwrap_or_default()
    }

    /// The server's answer to `request`, sent as RFC 9811 Section 3 has a PKIMessage sent.
    pub(super) fn answer(&mut self, request: &[u8]) -> Vec<u8> {
        let started = Instant::now();
        let mut stream = loop {
            // A server that has stopped, the port taken or an option refused, says why.
            if let Some(status) = self.server.try_wait().unwrap() {
                panic!("the mock server stopped ({status}): {}", self.log());
            }
            match TcpStream::connect(("127.0.0.1", self.port)) {
                Ok(stream) => break stream,
                // The server is not listening yet.
                Err(_) if started.elapsed() < Duration::from_secs(10) => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(e) => panic!("the mock server is not listening: {e}"),
            }
        };
        stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let head = format!(
            "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/pkixcmp\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n",
            request.len()
        );
        stream.write_all(head.as_bytes()).unwrap();
        stream.write_all(request).unwrap();
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).unwrap();
        assert!(reply.starts_with(b"HTTP/1.") && reply[8..].starts_with(b" 200"), "{reply:?}");
        let body = reply.windows(4).position(|w| w == b"\r\n\r\n").expect("an HTTP reply") + 4;
        reply.split_off(body)
    }
}

impl Drop for MockServer {
    fn drop(&mut self) {
        let _ = self.server.kill();
        let _ = self.server.wait();
    }
}

fn general_name<'s>(scratch: &'s mut [u8], common_name: &str) -> GeneralName<'s> {
    GeneralName::DirectoryName(
        NameBuilder::new(scratch).with_common_name(common_name).finish().unwrap(),
    )
}

/// OpenSSL grants an initialization request made here whose proof of possession is a
/// signature over `certReq`, and one over a `poposkInput` naming the sender, which it
/// reads as the input's whole encoding under the SEQUENCE tag as it is signed here, and
/// rejects the second with a bit of its signature changed. Each is protected by
/// PasswordBasedMac, which OpenSSL verifies before it looks at the request; its answers
/// are under the same with HMAC-SHA1, which is not served here, and are read unverified.
#[test]
fn openssl_checks_the_proof_of_possession_of_requests_made_here() {
    let Some(mut server) = MockServer::start("cmp-openssl") else { return };
    let mut rng = DefaultRNG::default();
    let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
    let (mut spki, mut subject, mut named) = ([0u8; 128], [0u8; 64], [0u8; 64]);
    let public_key = pk.to_spki(&mut spki).unwrap();
    let subject = NameBuilder::new(&mut subject).with_common_name("example.org").finish().unwrap();
    let id = Int::new(&[0]).unwrap();

    let full = CertTemplate::new().with_subject(subject).with_public_key(public_key.clone());
    let with_subject = CertReqMsgBuilder::new(id.clone(), full)
        .sign(KeySigner::new(&sk, &mut rng).unwrap())
        .unwrap();
    let no_subject = CertReqMsgBuilder::new(id, CertTemplate::new().with_public_key(public_key));
    let signer = KeySigner::new(&sk, &mut rng).unwrap();
    let with_sender =
        no_subject.sign_as_sender(general_name(&mut named, "known requester"), signer).unwrap();
    // The last octet is the signature's.
    let mut changed = with_sender.clone();
    *changed.last_mut().unwrap() ^= 1;

    let password = Password::from_bytes(PASSWORD.as_bytes()).unwrap();
    let mac_provider = PasswordMACVerifierProvider::new(&password);
    let requests: [_; REQUESTS] = [(&with_subject, true), (&with_sender, true), (&changed, false)];
    for (transaction, (request, granted)) in (1u8..).zip(requests) {
        let requests = [CertReqMsg::from_der(request).unwrap()];
        let (mut sender, mut recipient) = ([0u8; 64], [0u8; 64]);
        let (transaction_id, nonce) = ([transaction; 16], [0x20 + transaction; 16]);
        let header = PKIHeader::new(
            Pvno::cmp2000,
            general_name(&mut sender, "bc-rust"),
            general_name(&mut recipient, "openssl"),
        )
        .with_transaction_id(&transaction_id)
        .with_sender_nonce(&nonce);
        let builder =
            PKIMessageBuilder::new(header, PKIBody::ir(CertReqMessages::from_slice(&requests)));
        let mut scratch = [0u8; 128];
        let pbm =
            PasswordBasedMACCalculator::<SHA256>::new(&password, &[9; 16], 1000, &mut scratch)
                .unwrap();
        let answer = server.answer(&builder.protect_mac(pbm).unwrap());

        let message = PKIMessage::from_der(&answer).unwrap();
        assert!(matches!(
            message.verify_mac(&mac_provider),
            Ok(()) | Err(CMPError::PKIX(PKIXError::AlgorithmMismatch))
        ));
        let PKIBody::ip(responses) = message.body() else { panic!("{:?}", message.body()) };
        let response = responses.response.iter().next().unwrap().unwrap();
        if granted {
            assert_eq!(response.status.status, PKIStatus::accepted);
            assert!(response.certified_key_pair.is_some());
        } else {
            assert_eq!(response.status.status, PKIStatus::rejection);
            assert!(response.certified_key_pair.is_none());
            let fail_info = response.status.fail_info.as_ref().unwrap();
            assert!(fail_info.has(PKIFailureInfo::badPOP), "{:#x}", fail_info.bits());
        }
    }
}
