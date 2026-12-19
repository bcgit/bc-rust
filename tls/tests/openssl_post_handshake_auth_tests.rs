//! Post-handshake client authentication (RFC 9846 Section 4.7.2) with OpenSSL over TCP on
//! the loopback interface, each way: `openssl s_client -enable_pha` answers a server of
//! this crate, and a client of this crate answers `openssl s_server` when it is told to
//! ask (`c` on its standard input).
//!
//! The OpenSSL program is `BC_OPENSSL` if set, else `openssl` on the path. A test here
//! fails when it does not run or is older than 3.0.

mod client_common;
mod server_common;

use bouncycastle_pkix::pkcs::algorithms::ExportablePrivateKey;
use bouncycastle_tls::TLSError;
use bouncycastle_tls::client::{ClientConfig, ClientConnection};
use bouncycastle_tls::server::ClientCertificate;
use bouncycastle_tls::server::{ClientAuthentication, ServerConfig, ServerConnection};
use bouncycastle_tls::stream::Stream;
use client_common::{Buffers, Credential, HOST, LeafKey, pki, rng};
use server_common::{Held, trusting, trusting_clients};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::Duration;

/// The OpenSSL program: `BC_OPENSSL` if set and not empty, else `openssl` on the path.
fn program() -> String {
    let named = std::env::var("BC_OPENSSL").ok().filter(|program| !program.is_empty());
    named.unwrap_or_else(|| "openssl".to_string())
}

fn openssl(args: &[&str]) -> Option<String> {
    let output = Command::new(program()).args(args).stdin(Stdio::null()).output().ok()?;
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Panics unless the OpenSSL program is 3.0 or later: an interoperation test that did not
/// run has not passed.
fn require_openssl() {
    let needed = "these tests need OpenSSL 3.0 or later, on the path or named by BC_OPENSSL";
    let version = openssl(&["version"]).unwrap_or_else(|| panic!("{needed}"));
    let major = version.strip_prefix("OpenSSL ").and_then(|rest| rest.split('.').next());
    let major = major.and_then(|major| major.parse::<u32>().ok());
    assert!(
        major.is_some_and(|major| major >= 3),
        "{needed}: {:?} reports '{}'",
        program(),
        version.trim()
    );
}

fn path(file: &str) -> String {
    std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(file).to_str().unwrap().to_string()
}

/// `certificates` as one PEM file, and its path.
fn pem(file: &str, certificates: &[Vec<u8>]) -> String {
    let mut all = String::new();
    for der in certificates {
        let one = path(&format!("{file}.der"));
        std::fs::write(&one, der).unwrap();
        all.push_str(&openssl(&["x509", "-inform", "DER", "-in", &one]).unwrap());
    }
    let out = path(&format!("{file}.pem"));
    std::fs::write(&out, all).unwrap();
    out
}

/// The credential's own certificate, the rest of its chain and its key, each as a file
/// `openssl` reads: PEM, PEM and a DER `PrivateKeyInfo`.
fn files(name: &str, credential: &Credential) -> [String; 3] {
    let mut scratch = vec![0u8; 4096];
    let info = match &credential.key {
        LeafKey::P256(key) => key.to_private_key_info(&mut scratch).unwrap(),
        LeafKey::P384(key) => key.to_private_key_info(&mut scratch).unwrap(),
        _ => panic!("not a key these tests export"),
    };
    let mut der = vec![0u8; info.encoded_len().unwrap()];
    info.encode_out(&mut der).unwrap();
    let key = path(&format!("{name}-key.der"));
    std::fs::write(&key, der).unwrap();
    [
        pem(&format!("{name}-cert"), &credential.chain[..1]),
        pem(&format!("{name}-chain"), &credential.chain[1..]),
        key,
    ]
}

/// Reads the child's standard output until a line has `mark`, and returns what was read.
fn read_until(output: &mut impl BufRead, mark: &str) -> String {
    let mut seen = String::new();
    loop {
        let mut line = String::new();
        assert!(output.read_line(&mut line).unwrap() > 0, "no '{mark}' in: {seen}");
        seen.push_str(&line);
        if line.contains(mark) {
            return seen;
        }
    }
}

struct Killed(Child);

impl Drop for Killed {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// What a server of this crate made of one `s_client`: what the request came to, or was
/// refused with, the certificate the client is then known by, and the line it sent.
type Served = (Result<Option<ClientAuthentication>, TLSError>, Option<Vec<u8>>, String);

/// Serves one connection: the handshake, a request for the client's certificate, a line
/// each way, and whatever the client sends until it closes.
fn serve(required: bool) -> (u16, thread::JoinHandle<Served>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let serving = thread::spawn(move || {
        trusting_clients(|verifier| {
            let held = Held::new(&pki().p256);
            let credentials = [held.credential()];
            let config = ServerConfig::new(&credentials)
                .unwrap()
                .with_client_certificate_on_request(verifier)
                .unwrap();
            let (socket, _) = listener.accept().unwrap();
            socket.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
            let mut buffers = Buffers::new();
            let mut connection = ServerConnection::new(&config, buffers.lend()).unwrap();
            let mut rng = rng();
            let mut stream = Stream::new(&mut connection, socket, &mut rng);
            stream.handshake().unwrap();
            assert_eq!(stream.connection().peer_end_entity(), None);
            // The stream has the connection's RNG: the request's context is from another.
            let asked = stream
                .connection_mut()
                .request_client_authentication(demand(required), &mut self::rng());
            stream.write_all(b"asked\n").unwrap();
            stream.flush().unwrap();
            let mut line = Vec::new();
            let read = stream.read_to_end(&mut line);
            let outcome = match (asked, read) {
                (Err(error), _) => Err(error),
                (Ok(()), Err(error)) => Err(bouncycastle_tls::stream::tls_error(&error).unwrap()),
                (Ok(()), Ok(_)) => Ok(stream.connection().client_authentication()),
            };
            let end_entity = stream.connection().peer_end_entity().map(<[u8]>::to_vec);
            (outcome, end_entity, String::from_utf8_lossy(&line).into_owned())
        })
    });
    (port, serving)
}

/// Runs `s_client` with `args` against a server that asks, has it send a line once it
/// has read the server's, which follows the request, and close.
fn s_client(required: bool, args: &[&str]) -> (Served, String) {
    let root = pem("pha-root", std::slice::from_ref(&pki().root));
    let (port, serving) = serve(required);
    let address = format!("127.0.0.1:{port}");
    let mut all = vec!["s_client", "-connect", &address[..], "-tls1_3", "-CAfile", &root];
    all.extend_from_slice(&["-verify_return_error", "-verify_hostname", HOST, "-servername", HOST]);
    all.extend_from_slice(args);
    let child = Command::new(program())
        .args(&all)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut child = Killed(child);
    let mut output = BufReader::new(child.0.stdout.take().unwrap());
    let mut input = child.0.stdin.take().unwrap();
    let mut seen = read_until(&mut output, "asked");
    // The answer has gone by now: the request came before the line.
    let _ = input.write_all(b"from openssl\n");
    drop(input);
    output.read_to_string(&mut seen).unwrap();
    (serving.join().unwrap(), seen)
}

#[test]
fn s_client_answers_a_request_of_this_crates_server() {
    require_openssl();
    let [cert, chain, key] = files("pha-client", &pki().p384);
    let credential = ["-cert", &cert[..], "-cert_chain", &chain, "-key", &key, "-keyform", "DER"];
    // With a certificate: the client is the certificate's from the answer on.
    let ((outcome, end_entity, line), output) =
        s_client(true, &[&["-enable_pha"][..], &credential].concat());
    assert_eq!(outcome, Ok(Some(ClientAuthentication::Authenticated)), "{output}");
    assert_eq!(end_entity.as_deref(), Some(&pki().p384.chain[0][..]));
    assert_eq!(line, "from openssl\n");
    // Without one: it declines, and is refused where one is required.
    let ((outcome, end_entity, line), output) = s_client(false, &["-enable_pha"]);
    assert_eq!(outcome, Ok(Some(ClientAuthentication::Declined)), "{output}");
    assert_eq!((end_entity, &line[..]), (None, "from openssl\n"));
    let ((outcome, end_entity, _), output) = s_client(true, &["-enable_pha"]);
    assert_eq!(outcome, Err(TLSError::CertificateRequired), "{output}");
    assert_eq!(end_entity, None);
    // A client that does not offer the extension is not asked.
    let ((outcome, end_entity, line), output) = s_client(true, &credential);
    assert!(matches!(outcome, Err(TLSError::InvalidInput(_))), "{outcome:?} {output}");
    assert_eq!((end_entity, &line[..]), (None, "from openssl\n"));
}

#[test]
fn this_crates_client_answers_a_request_of_s_server() {
    require_openssl();
    let root = pem("pha-server-root", std::slice::from_ref(&pki().root));
    let [cert, chain, key] = files("pha-server", &pki().p256);
    for credential in [true, false] {
        // A port of the system's choosing, given up for `s_server` to take.
        let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let port = port.to_string();
        let mut args = vec!["s_server", "-accept", &port[..], "-tls1_3", "-naccept", "1"];
        args.extend_from_slice(&["-cert", &cert, "-cert_chain", &chain, "-key", &key]);
        args.extend_from_slice(&["-keyform", "DER", "-CAfile", &root, "-verify_return_error"]);
        let child = Command::new(program())
            .args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut child = Killed(child);
        let mut output = BufReader::new(child.0.stdout.take().unwrap());
        let mut errors = child.0.stderr.take().unwrap();
        let mut input = child.0.stdin.take().unwrap();
        let mut seen = read_until(&mut output, "ACCEPT");

        let held = Held::new(&pki().p384);
        trusting(|verifier| {
            let config = ClientConfig::new(HOST, verifier).unwrap().with_post_handshake_auth(true);
            let config = if credential {
                config.with_credential(held.credential()).unwrap()
            } else {
                config
            };
            let socket = TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
            socket.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
            let mut buffers = Buffers::new();
            let mut rng = rng();
            let mut connection = ClientConnection::new(&config, buffers.lend(), &mut rng).unwrap();
            let mut stream = Stream::new(&mut connection, socket, &mut rng);
            stream.write_all(b"from bc-rust\n").unwrap();
            stream.flush().unwrap();
            seen.push_str(&read_until(&mut output, "from bc-rust"));
            assert_eq!(held.key.signed.get(), 0);
            // The request, then a line: the line is read once the request has been
            // answered, and a second after `s_server` has taken the answer. `s_server`
            // takes a command as one read of its input, so the line is written apart.
            input.write_all(b"c\n").unwrap();
            input.flush().unwrap();
            thread::sleep(Duration::from_millis(500));
            input.write_all(b"asked\n").unwrap();
            input.flush().unwrap();
            let mut line = [0u8; 6];
            stream.read_exact(&mut line).unwrap();
            assert_eq!(&line, b"asked\n");
            assert_eq!(held.key.signed.get(), usize::from(credential));
            input.write_all(b"again\n").unwrap();
            input.flush().unwrap();
            stream.read_exact(&mut line).unwrap();
            assert_eq!(&line, b"again\n");
            stream.write_all(b"once more\n").unwrap();
            stream.flush().unwrap();
            seen.push_str(&read_until(&mut output, "once more"));
            stream.close().unwrap();
        });
        drop(input);
        output.read_to_string(&mut seen).unwrap();
        errors.read_to_string(&mut seen).unwrap();
        assert_eq!(seen.contains("verify return:1"), credential, "{seen}");
    }
}

/// The request that goes with `required`.
fn demand(required: bool) -> ClientCertificate {
    if required { ClientCertificate::Required } else { ClientCertificate::Requested }
}
