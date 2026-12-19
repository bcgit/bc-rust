//! Resumption with `openssl s_client` (RFC 9846 Section 2.2) over TCP on the loopback
//! interface: a server of this crate, with the tests' ticket protector, sends tickets
//! that `s_client` keeps as a session (`-sess_out`) and resumes (`-sess_in`).
//!
//! The OpenSSL program is `BC_OPENSSL` if set, else `openssl` on the path. A test here
//! fails when it does not run or is older than 3.0.

mod client_common;
mod server_common;

use bouncycastle_tls::connection::Endpoint;

use bouncycastle_tls::codepoint::CipherSuite;
use bouncycastle_tls::group::SupportedGroup;
use bouncycastle_tls::server::{ServerConfig, ServerConnection};
use bouncycastle_tls::stream::Stream;
use client_common::{Buffers, HOST, pki, rng};
use server_common::{Clock, Held, ticket_protector};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::{Command, Stdio};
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

/// Serves `connections` of them at a port of the system's choosing, one after another,
/// each with a line and a close: whether each was resumed, and how often the
/// credential's key has signed after it.
fn serve(
    suite: CipherSuite,
    group: SupportedGroup,
    connections: usize,
) -> (u16, thread::JoinHandle<Vec<(bool, usize)>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let serving = thread::spawn(move || {
        let held = Held::new(&pki().p256);
        let credentials = [held.credential()];
        let (protector, clock) = (ticket_protector(), Clock::at(1_800_000_000_000));
        let (suites, groups) = ([suite], [group]);
        let config = ServerConfig::new(&credentials)
            .unwrap()
            .with_cipher_suites(&suites)
            .unwrap()
            .with_groups(&groups)
            .unwrap()
            .with_tickets(&protector, &clock);
        let mut served = Vec::new();
        for _ in 0..connections {
            let (socket, _) = listener.accept().unwrap();
            socket.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
            let mut buffers = Buffers::new();
            let mut connection = ServerConnection::new(&config, buffers.lend()).unwrap();
            let mut rng = rng();
            let mut stream = Stream::new(&mut connection, socket, &mut rng);
            stream.write_all(b"from bc-rust\n").unwrap();
            stream.close().unwrap();
            // The peer's close, however it ends the transport.
            let _ = stream.read_to_end(&mut Vec::new());
            served.push((stream.connection().is_resumed(), held.key.signed.get()));
        }
        served
    });
    (port, serving)
}

#[test]
fn s_client_resumes_a_session_with_a_server_of_this_crate() {
    require_openssl();
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"));
    let path = |file: &str| dir.join(file).to_str().unwrap().to_string();
    let (der, root) = (path("resumption-root.der"), path("resumption-root.pem"));
    std::fs::write(&der, &pki().root).unwrap();
    openssl(&["x509", "-inform", "DER", "-in", &der, "-out", &root]).unwrap();

    let cases = [
        (CipherSuite::TLS_AES_128_GCM_SHA256, SupportedGroup::X25519),
        (CipherSuite::TLS_AES_256_GCM_SHA384, SupportedGroup::X25519),
        (CipherSuite::TLS_CHACHA20_POLY1305_SHA256, SupportedGroup::Secp256r1),
        // `s_client` sends no share for it: a HelloRetryRequest each time.
        (CipherSuite::TLS_AES_128_GCM_SHA256, SupportedGroup::Secp384r1),
    ];
    for (i, (suite, group)) in cases.into_iter().enumerate() {
        let (port, serving) = serve(suite, group, 3);
        let address = format!("127.0.0.1:{port}");
        let sessions = [0, 1].map(|n| path(&format!("resumption-session-{i}-{n}")));
        let s_client = |args: &[&str]| {
            let mut all = vec!["s_client", "-connect", &address[..], "-tls1_3", "-CAfile", &root];
            all.extend_from_slice(&["-verify_return_error", "-verify_hostname", HOST]);
            all.extend_from_slice(&["-servername", HOST, "-ign_eof"]);
            all.extend_from_slice(args);
            let output = openssl(&all).unwrap();
            assert!(output.contains("from bc-rust"), "{output}");
            assert!(output.contains("Verify return code: 0 (ok)"), "{output}");
            output
        };
        let output = s_client(&["-sess_out", &sessions[0]]);
        assert!(output.contains("New, TLSv1.3"), "{output}");
        let output = s_client(&["-sess_in", &sessions[0], "-sess_out", &sessions[1]]);
        assert!(output.contains("Reused, TLSv1.3"), "{output}");
        // The session of a ticket of the resumed connection.
        let output = s_client(&["-sess_in", &sessions[1]]);
        assert!(output.contains("Reused, TLSv1.3"), "{output}");
        assert_eq!(serving.join().unwrap(), [(false, 1), (true, 1), (true, 1)], "{suite:?}");
    }
}
