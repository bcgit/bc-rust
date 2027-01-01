//! Tests for the `tls-client` and `tls-server` subcommands, each run as a subprocess and
//! joined over TCP on the loopback interface: what is negotiated under each option, data
//! in both directions, and how each end exits.

mod tls_common;

use tls_common::{Ended, Process, connect, connect_as, pki, serve};

/// A connection between a server and a client with the arguments given: the client sends
/// `to_server` and closes, and the server answers with `to_client` once it has that, and
/// closes. What each wrote, the client first.
fn exchange(
    server_args: &[&str],
    client_args: &[&str],
    to_server: &[u8],
    to_client: &[u8],
) -> [Ended; 2] {
    let (mut server, address) = serve(server_args);
    let mut client = connect(&address, client_args);
    client.write(to_server);
    client.close_stdin();
    // Or the server's exit, where the handshake is one that fails.
    tls_common::wait_for("the client's data", || {
        (server.stdout().len() == to_server.len() || server.has_exited()).then_some(())
    });
    server.write(to_client);
    server.close_stdin();
    [client.end(), server.end()]
}

fn message(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i ^ (i >> 8) ^ (i >> 16)) as u8).collect()
}

/// An exchange that both ends are to leave with success, having read the other's data.
fn exchange_ok(server_args: &[&str], client_args: &[&str]) -> [Ended; 2] {
    let (to_server, to_client) = (message(40_000), message(70_001));
    let ended = exchange(server_args, client_args, &to_server, &to_client);
    ended[0].assert_ok("client");
    ended[1].assert_ok("server");
    assert!(ended[0].stdout == to_client, "what the client read");
    assert!(ended[1].stdout == to_server, "what the server read");
    ended
}

fn p256() -> [String; 2] {
    pki().credential("p256")
}

#[test]
fn each_cipher_suite_is_negotiated() {
    let [cert, key] = p256();
    for suite in
        ["TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"]
    {
        let ended =
            exchange_ok(&["--cert", &cert, "--key", &key, "-v"], &["--suites", suite, "-v"]);
        for end in &ended {
            assert_eq!(end.reported("Cipher suite:"), Some(suite));
            // The default groups: the hybrid first.
            assert_eq!(end.reported("Group:"), Some("X25519MLKEM768"));
        }
        assert_eq!(ended[1].reported("Server name:"), Some("localhost"));
        assert_eq!(ended[1].reported("Client certificate:"), Some("none"));
    }
}

/// Each group, named by the client; and a group the client sent no share for, which costs
/// a HelloRetryRequest, by the server's choice of it.
#[test]
fn each_group_is_negotiated() {
    let [cert, key] = p256();
    for group in ["x25519", "secp256r1", "secp384r1", "mlkem768", "X25519MLKEM768"] {
        let server = ["--cert", &cert[..], "--key", &key, "-v", "--groups", group];
        let ended = exchange_ok(&server, &["--groups", group, "-v"]);
        assert_eq!(ended[0].reported("Group:"), Some(group));
        assert_eq!(ended[1].reported("Group:"), Some(group));
    }
    let server = ["--cert", &cert[..], "--key", &key, "-v", "--groups", "secp384r1,x25519"];
    let ended = exchange_ok(
        &[&server[..], &["--enforce-group-order"]].concat(),
        &["--groups", "x25519,secp384r1", "-v"],
    );
    assert_eq!(ended[0].reported("Group:"), Some("secp384r1"));
    let ended = exchange_ok(&server, &["--groups", "x25519,secp384r1", "-v"]);
    assert_eq!(ended[0].reported("Group:"), Some("x25519"));
    let client = ["--groups", "x25519,secp384r1", "--key-shares", "secp384r1", "-v"];
    let ended = exchange_ok(&server, &client);
    assert_eq!(ended[0].reported("Group:"), Some("secp384r1"));
}

/// A server's credential of each kind of key, ML-DSA and SM2 among them, and a client's.
#[test]
fn each_kind_of_credential_authenticates_a_server_and_a_client() {
    let root = pki().root();
    for (kind, scheme) in [
        ("p256", "ecdsa_secp256r1_sha256"),
        ("ed25519", "ed25519"),
        ("mldsa65", "mldsa65"),
        ("sm2", "sm2sig_sm3"),
    ] {
        let [cert, key] = pki().credential(kind);
        let credential = ["--cert", &cert[..], "--key", &key, "-v"];
        let server = [&credential[..], &["--client-trust-anchors", &root, "--require-client-cert"]];
        let ended = exchange_ok(&server.concat(), &credential);
        assert_eq!(ended[0].reported("Client signature scheme:"), Some(scheme), "{kind}");
        let sent = ended[1].reported("Client certificate:").unwrap();
        assert!(sent.ends_with("octets"), "{sent}");
    }
}

/// A server with two credentials uses the first that the client's schemes allow.
#[test]
fn a_server_chooses_among_its_credentials() {
    let ([cert, key], [other_cert, other_key]) = (p256(), pki().credential("ed25519"));
    let server = ["--cert", &cert[..], "--key", &key, "--cert", &other_cert, "--key", &other_key];
    exchange_ok(&server, &["--signature-schemes", "ed25519,ecdsa_secp256r1_sha256"]);
    // Neither is a key for the one scheme this client takes.
    let ended = exchange(&server, &["--signature-schemes", "rsa_pss_rsae_sha256"], b"", b"");
    assert!(!ended[0].status.success() && !ended[1].status.success());
}

#[test]
fn a_client_certificate_is_asked_for_or_required() {
    let ([cert, key], root) = (p256(), pki().root());
    let asking = ["--cert", &cert[..], "--key", &key, "-v", "--client-trust-anchors", &root];
    let ended = exchange_ok(&asking, &[]);
    assert_eq!(ended[1].reported("Client certificate:"), Some("none"));
    // Required, and not sent: the server refuses, and the client hears of it.
    let requiring = [&asking[..], &["--require-client-cert"]].concat();
    let ended = exchange(&requiring, &[], b"unheard", b"");
    assert!(!ended[0].status.success() && !ended[1].status.success());
    assert!(ended[1].stderr.contains("Error:"), "{}", ended[1].stderr);
    assert!(ended[1].stdout.is_empty());
}

#[test]
fn both_ends_export_the_same_keying_material() {
    let [cert, key] = p256();
    let mut exported = Vec::new();
    for request in ["EXPORTER-test:32", "EXPORTER-test:32:00ff", "EXPORTER-other:77"] {
        let server = ["--cert", &cert[..], "--key", &key, "--export", request];
        let ended = exchange_ok(&server, &["--export", request]);
        let material = ended[0].reported("Keying material:").unwrap().to_string();
        assert_eq!(ended[1].reported("Keying material:"), Some(&material[..]));
        exported.push(material);
    }
    assert_eq!((exported[0].len(), exported[2].len()), (64, 154));
    assert_ne!(exported[0], exported[1]);
}

/// `--channel-binding` is the export RFC 9266 Section 2 defines, at either end.
#[test]
fn both_ends_write_the_same_channel_binding() {
    let [cert, key] = p256();
    let asked = ["--channel-binding", "--export", "EXPORTER-Channel-Binding:32"];
    let server = [&["--cert", &cert[..], "--key", &key], &asked[..]].concat();
    let ended = exchange_ok(&server, &asked);
    let binding = ended[0].reported("Channel binding:").unwrap();
    assert_eq!(binding.len(), 64);
    assert_eq!(ended[0].reported("Keying material:"), Some(binding));
    assert_eq!(ended[1].reported("Channel binding:"), Some(binding));
    assert_eq!(exchange_ok(&server, &[])[0].reported("Channel binding:"), None);
}

/// Each end updates its keys after the handshake and asks the other to: the data of both
/// directions is read under keys that were updated twice.
#[test]
fn keys_are_updated_at_either_end() {
    let [cert, key] = p256();
    let server = ["--cert", &cert[..], "--key", &key];
    exchange_ok(&server, &["--key-update"]);
    exchange_ok(&[&server[..], &["--key-update"]].concat(), &[]);
    exchange_ok(&[&server[..], &["--key-update"]].concat(), &["--key-update"]);
}

#[test]
fn an_application_protocol_is_agreed() {
    let [cert, key] = p256();
    let server = ["--cert", &cert[..], "--key", &key, "-v", "--alpn", "h2,http/1.1"];
    let ended = exchange_ok(&server, &["--alpn", "http/1.1", "-v"]);
    assert_eq!(ended[0].reported("ALPN:"), Some("http/1.1"));
    assert_eq!(ended[1].reported("ALPN:"), Some("http/1.1"));
    let ended = exchange(&server, &["--alpn", "smtp"], b"", b"");
    assert!(!ended[0].status.success() && !ended[1].status.success());
}

/// The compatibility mode is on unless the client turns it off, and a server takes either:
/// a ClientHello has a session id of 32 octets with it, and an empty one without (RFC 9846
/// Appendix E.4).
#[test]
fn the_compatibility_mode_can_be_turned_off() {
    use std::io::Read;
    let [cert, key] = p256();
    exchange_ok(&["--cert", &cert, "--key", &key], &["--no-compatibility-mode"]);
    for (args, session_id_len) in [(&[][..], 32), (&["--no-compatibility-mode"], 0)] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let client = connect(&address, args);
        let (mut socket, _) = listener.accept().unwrap();
        socket.set_read_timeout(Some(tls_common::LIMIT)).unwrap();
        // The record's header, the message's, the version and the random come first.
        let mut hello = [0u8; 5 + 4 + 2 + 32 + 1];
        socket.read_exact(&mut hello).unwrap();
        assert_eq!((hello[0], hello[5]), (22, 1), "a ClientHello");
        assert_eq!(hello[43], session_id_len, "{args:?}");
        drop(socket);
        assert!(!client.end().status.success());
    }
}

#[test]
fn a_server_that_is_not_trusted_is_refused() {
    let ([cert, key], other) = (p256(), pki().other_root());
    let ended =
        exchange(&["--cert", &cert, "--key", &key], &["--trust-anchors", &other], b"unsent", b"");
    assert!(!ended[0].status.success() && !ended[1].status.success());
    assert!(ended[0].stderr.contains("Error:"), "{}", ended[0].stderr);
    assert!(ended[1].stdout.is_empty(), "nothing reached the server");
}

/// What an exchange that the end at `refusing` (0 the client, 1 the server) refused for
/// `says` came to: both ends fail, the refusing one saying why, and no data is read.
fn assert_refused(ended: &[Ended; 2], refusing: usize, says: &str) {
    assert!(!ended[0].status.success() && !ended[1].status.success());
    assert!(ended[refusing].stderr.contains(says), "{}", ended[refusing].stderr);
    assert!(ended[0].stdout.is_empty() && ended[1].stdout.is_empty());
}

/// `--crls`: a server is accepted when the CRLs settle its certificate's status and do
/// not list it, with whatever other CRLs beside them, and refused when one lists it or
/// none that is current is its issuer's.
#[test]
fn a_client_checks_the_server_against_its_crls() {
    let ([cert, key], pki) = (p256(), pki());
    let server = ["--cert", &cert[..], "--key", &key];
    let crl = |kind| pki.crl(kind);
    exchange_ok(&server, &["--crls", &crl("current")]);
    exchange_ok(&server, &["--crls", &crl("other"), "--crls", &crl("current")]);
    // Both in one file.
    let both = pki.path("crls-both.pem");
    let content = [crl("stale"), crl("current")].map(|file| std::fs::read_to_string(file).unwrap());
    std::fs::write(&both, content.concat()).unwrap();
    exchange_ok(&server, &["--crls", &both]);
    // The other credentials are not on the CRL that lists this one.
    let [other_cert, other_key] = pki.credential("ed25519");
    exchange_ok(&["--cert", &other_cert, "--key", &other_key], &["--crls", &crl("revoking")]);

    let ended = exchange(&server, &["--crls", &crl("revoking")], b"unsent", b"");
    assert_refused(&ended, 0, "a certificate of the peer's is revoked");
    let ended =
        exchange(&server, &["--crls", &crl("current"), "--crls", &crl("revoking")], b"unsent", b"");
    assert_refused(&ended, 0, "a certificate of the peer's is revoked");
    for unsettled in ["other", "stale"] {
        let ended = exchange(&server, &["--crls", &crl(unsettled)], b"unsent", b"");
        assert_refused(&ended, 0, "certificate not accepted");
    }
}

/// `--client-crls`: the same of a client's certificate, at the server; a client that
/// sends none is served as without them.
#[test]
fn a_server_checks_a_client_against_its_crls() {
    let ([cert, key], pki) = (p256(), pki());
    let [server_cert, server_key] = pki.credential("ed25519");
    let (root, crl) = (pki.root(), |kind| pki.crl(kind));
    let asking =
        ["--cert", &server_cert[..], "--key", &server_key, "--client-trust-anchors", &root];
    let client = ["--cert", &cert[..], "--key", &key];
    exchange_ok(&[&asking[..], &["--client-crls", &crl("current")]].concat(), &client);
    let two = ["--client-crls", &crl("other")[..], "--client-crls", &crl("current")];
    exchange_ok(&[&asking[..], &two].concat(), &client);
    let listing = crl("revoking");
    let revoking = [&asking[..], &["--client-crls", &listing]].concat();
    exchange_ok(&revoking, &[]);
    // The server's own certificate, which the CRL lists, is not what it checks.
    let listed = ["--cert", &cert[..], "--key", &key, "--client-trust-anchors", &root];
    let [other_cert, other_key] = pki.credential("mldsa65");
    exchange_ok(
        &[&listed[..], &["--client-crls", &listing]].concat(),
        &["--cert", &other_cert, "--key", &other_key],
    );

    let ended = exchange(&revoking, &client, b"unheard", b"");
    assert_refused(&ended, 1, "a certificate of the peer's is revoked");
    for unsettled in ["other", "stale"] {
        let unsettled = crl(unsettled);
        let server = [&asking[..], &["--client-crls", &unsettled]].concat();
        let ended = exchange(&server, &client, b"unheard", b"");
        assert_refused(&ended, 1, "certificate not accepted");
    }
}

/// A server whose transport ends without a close_notify has cut the data short: the
/// client says so and fails, having written what it read.
#[test]
fn a_connection_cut_short_is_an_error() {
    let [cert, key] = p256();
    let (mut server, address) = serve(&["--cert", &cert, "--key", &key]);
    let mut client = connect(&address, &[]);
    server.write(b"partial");
    tls_common::wait_for("the server's data", || (client.stdout() == b"partial").then_some(()));
    drop(server);
    let ended = client.end();
    assert!(!ended.status.success());
    assert!(ended.stderr.contains("Error:"), "{}", ended.stderr);
    client =
        Process::bc_rust(&["tls-client", "--connect", &address, "--trust-anchors", &pki().root()]);
    assert!(!client.end().status.success(), "nothing is listening any more");
}

/// More than the sockets between the two hold, each way at once: neither end waits for
/// the other to read before it reads itself.
#[test]
fn bulk_data_goes_both_ways_at_once() {
    let [cert, key] = p256();
    let (to_server, to_client) = (message(5_000_000), message(5_000_011));
    let (mut server, address) = serve(&["--cert", &cert, "--key", &key]);
    let mut client = connect(&address, &[]);
    let (to, from) = (client.feed(to_server.clone()), server.feed(to_client.clone()));
    to.finish();
    from.finish();
    let (client, server) = (client.end(), server.end());
    client.assert_ok("client");
    server.assert_ok("server");
    assert!(client.stdout == to_client, "what the client read");
    assert!(server.stdout == to_server, "what the server read");
}

/// A server that accepts more than one connection serves the next after one that failed:
/// a client that refuses it, and one that says nothing for as long as a handshake may
/// take. It reports each, and exits with an error.
#[test]
fn a_failed_connection_does_not_end_a_server_that_accepts_more() {
    let ([cert, key], other) = (p256(), pki().other_root());
    let (mut server, address) =
        serve(&["--cert", &cert, "--key", &key, "--accept", "3", "--handshake-timeout", "1"]);
    server.close_stdin();
    let refusing = connect(&address, &["--trust-anchors", &other]).end();
    assert!(!refusing.status.success());
    let silent = std::net::TcpStream::connect(&address).unwrap();
    server.wait_for_output("no handshake within 1 seconds");
    drop(silent);
    let mut third = connect(&address, &[]);
    third.write(b"served");
    third.close_stdin();
    let (third, server) = (third.end(), server.end());
    third.assert_ok("the third client");
    assert_eq!(server.stdout, b"served");
    // The two failures, each reported once as it happened, and nothing for the exit.
    let reported: Vec<&str> = server.stderr.lines().collect();
    assert_eq!(reported.len(), 3, "{}", server.stderr);
    assert!(reported[0].starts_with("Listening on "), "{}", server.stderr);
    assert!(reported[1..].iter().all(|line| line.starts_with("Error: 127.0.0.1:")));
    assert_eq!(server.status.code(), Some(255), "{}", server.stderr);
}

/// A stdin that cannot be read ends a server that is waiting for a client, at once and
/// with an error.
#[cfg(unix)]
#[test]
fn a_stdin_that_cannot_be_read_ends_a_server_nobody_connects_to() {
    let [cert, key] = p256();
    let args = ["tls-server", "--listen", "127.0.0.1:0", "--cert", &cert, "--key", &key];
    let started = std::time::Instant::now();
    let server = Process::bc_rust_unreadable_stdin(&args).end();
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    assert_eq!(server.stderr.matches("Error: reading stdin:").count(), 1, "{}", server.stderr);
    assert_eq!(server.status.code(), Some(255), "{}", server.stderr);
}

/// And a client, which says so once.
#[cfg(unix)]
#[test]
fn a_stdin_that_cannot_be_read_ends_a_client() {
    let [cert, key] = p256();
    let (_server, address) = serve(&["--cert", &cert, "--key", &key]);
    let client = connect_as(&address, &[], Process::bc_rust_unreadable_stdin).end();
    assert_eq!(client.stderr.matches("Error: reading stdin:").count(), 1, "{}", client.stderr);
    assert_eq!(client.stderr.lines().count(), 1, "{}", client.stderr);
    assert_eq!(client.status.code(), Some(255), "{}", client.stderr);
}

/// A client whose stdout nothing reads any more ends when it has the server's data to
/// write there, as the other commands end: without an error.
#[test]
fn a_stdout_that_is_not_read_ends_a_client_quietly() {
    let [cert, key] = p256();
    let (mut server, address) = serve(&["--cert", &cert, "--key", &key]);
    let client = connect_as(&address, &[], Process::bc_rust_unread_stdout);
    server.write(&message(100_000));
    let client = client.end();
    assert_eq!(client.status.code(), Some(0), "{}", client.stderr);
    assert_eq!(client.stderr, "");
}

/// `--accept 2` serves two clients in turn; stdin goes to the first.
#[test]
fn a_server_accepts_more_than_one_connection() {
    let [cert, key] = p256();
    let (mut server, address) = serve(&["--cert", &cert, "--key", &key, "--accept", "2"]);
    server.write(b"for the first");
    server.close_stdin();
    let mut first = connect(&address, &[]);
    first.write(b"one,");
    first.close_stdin();
    let first = first.end();
    let mut second = connect(&address, &[]);
    second.write(b"two");
    second.close_stdin();
    let (second, server) = (second.end(), server.end());
    first.assert_ok("first");
    second.assert_ok("second");
    server.assert_ok("server");
    assert_eq!((&first.stdout[..], &second.stdout[..]), (&b"for the first"[..], &b""[..]));
    assert_eq!(server.stdout, b"one,two");
}

/// A server sends tickets, two unless `--tickets` says another number, and resumes the
/// sessions a client kept of them: of a first connection, and of a resumed one. Its
/// ticket key is the run's, so that another run takes none of them; and with
/// `--tickets 0` it sends none and takes none.
#[test]
fn a_server_resumes_the_sessions_of_its_tickets() {
    let [cert, key] = p256();
    let files = [0, 1, 2].map(|n| pki().path(&format!("cli-session-{n}")));
    let client = |address: &str, args: &[&str]| {
        let mut client = connect(address, &[args, &["-v"]].concat());
        client.write(b"hello");
        client.close_stdin();
        let client = client.end();
        client.assert_ok("client");
        client
    };
    let server_args = ["--cert", &cert[..], "--key", &key, "-v"];

    let (mut server, address) = serve(&[&server_args[..], &["--accept", "3"]].concat());
    server.close_stdin();
    let first = client(&address, &["--session-out", &files[0]]);
    assert_eq!(first.reported("Resumed:"), Some("no"));
    let second = client(&address, &["--session-in", &files[0], "--session-out", &files[1]]);
    assert_eq!(second.reported("Resumed:"), Some("yes"));
    let third = client(&address, &["--session-in", &files[1]]);
    assert_eq!(third.reported("Resumed:"), Some("yes"));
    let server = server.end();
    server.assert_ok("server");
    assert_eq!(server.stdout, b"hellohellohello");
    assert_eq!(server.stderr.matches("Resumed: no").count(), 1, "{}", server.stderr);
    assert_eq!(server.stderr.matches("Resumed: yes").count(), 2, "{}", server.stderr);

    // Another run, another key.
    let (mut server, address) = serve(&server_args);
    server.close_stdin();
    let fourth = client(&address, &["--session-in", &files[1]]);
    assert_eq!(fourth.reported("Resumed:"), Some("no"));
    server.end().assert_ok("server");

    let (mut server, address) =
        serve(&[&server_args[..], &["--accept", "2", "--tickets", "0"]].concat());
    server.close_stdin();
    client(&address, &["--session-out", &files[2]]);
    assert!(!std::path::Path::new(&files[2]).exists());
    let sixth = client(&address, &["--session-in", &files[1]]);
    assert_eq!(sixth.reported("Resumed:"), Some("no"));
    let server = server.end();
    server.assert_ok("server");
    assert_eq!(server.stderr.matches("Resumed: no").count(), 2, "{}", server.stderr);

    // One ticket is one session: the file is as long as one record of it.
    let (mut server, address) = serve(&[&server_args[..], &["--tickets", "1"]].concat());
    server.close_stdin();
    client(&address, &["--session-out", &files[2]]);
    assert!(std::path::Path::new(&files[2]).exists());
    server.end().assert_ok("server");

    // The most there can be asked for: those there is the room for are sent, and the
    // session kept of them is resumed.
    let (mut server, address) =
        serve(&[&server_args[..], &["--accept", "2", "--tickets", "255"]].concat());
    server.close_stdin();
    client(&address, &["--session-out", &files[0]]);
    let resumed = client(&address, &["--session-in", &files[0]]);
    assert_eq!(resumed.reported("Resumed:"), Some("yes"));
    server.end().assert_ok("server");
}

#[test]
fn the_arguments_are_checked() {
    let ([cert, key], root) = (p256(), pki().root());
    let refused = |args: &[&str], says: &str| {
        let ended = Process::bc_rust(args).end();
        assert!(!ended.status.success(), "{args:?}");
        assert!(ended.stderr.contains(says), "{args:?}: {}", ended.stderr);
    };
    let client = ["tls-client", "--connect", "127.0.0.1:1", "--trust-anchors", &root[..]];
    refused(&[&client[..], &["--suites", "TLS_NULL"]].concat(), "is not one of");
    refused(
        &[&client[..], &["--groups", "x25519", "--key-shares", "secp256r1"]].concat(),
        "--groups",
    );
    refused(&[&client[..], &["--key-shares", "x25519"]].concat(), "--key-shares needs --groups");
    refused(&[&client[..], &["--cert", &cert]].concat(), "--key");
    refused(&["tls-client", "--connect", "127.0.0.1:1"], "--trust-anchors");
    refused(&["tls-client", "--connect", "127.0.0.1:1", "--trust-anchors", &key], "no certificate");
    let server = ["tls-server", "--listen", "127.0.0.1:0"];
    refused(&[&server[..], &["--cert", &cert, "--key", &cert]].concat(), "PRIVATE KEY");
    refused(&[&server[..], &["--cert", &cert, "--cert", &cert, "--key", &key]].concat(), "pairs");
    let mismatched = pki().credential("ed25519");
    refused(
        &[&server[..], &["--cert", &mismatched[0], "--key", &key]].concat(),
        "certificate is not its key's",
    );
    // A key of the certificate's kind that is not the certificate's.
    let other = pki().credential("p256-other");
    refused(
        &[&server[..], &["--cert", &cert, "--key", &other[1]]].concat(),
        "is not its certificate's key",
    );
    refused(&[&client[..], &["--cert", &cert, "--key", &other[1]]].concat(), "certificate's key");
    refused(
        &[&server[..], &["--cert", &cert, "--key", &key, "--accept", "0"]].concat(),
        "--accept",
    );
    // A file of CRLs that has none, or one that is not a CRL, and CRLs for clients that
    // are not asked for a certificate.
    refused(&[&client[..], &["--crls", &cert]].concat(), "no CRL");
    let not_crl = pki().path("not-crl.pem");
    std::fs::write(
        &not_crl,
        std::fs::read_to_string(&cert).unwrap().replace("CERTIFICATE", "X509 CRL"),
    )
    .unwrap();
    refused(&[&client[..], &["--crls", &not_crl]].concat(), "a CRL does not decode");
    let crl = pki().crl("current");
    refused(
        &[&server[..], &["--cert", &cert, "--key", &key, "--client-crls", &crl]].concat(),
        "--client-trust-anchors",
    );
    // A ticket count is an octet.
    refused(
        &[&server[..], &["--cert", &cert, "--key", &key, "--tickets", "256"]].concat(),
        "--tickets",
    );
    // What is wrong with an option is said before anything is connected to.
    let unmet = Process::bc_rust(&[&client[..], &["--export", "label:0"]].concat()).end();
    assert!(unmet.stderr.contains("--export") && !unmet.stderr.contains("connecting"));
    assert_eq!(unmet.status.code(), Some(255), "as the other commands exit");
    let missing = pki().path("missing.pem");
    let unread =
        Process::bc_rust(&["tls-client", "--connect", "127.0.0.1:1", "--trust-anchors", &missing]);
    assert_eq!(unread.end().status.code(), Some(255));
    let long = pki().path("long.pem");
    std::fs::write(&long, vec![b'\n'; (1 << 20) + 1]).unwrap();
    refused(&["tls-client", "--connect", "127.0.0.1:1", "--trust-anchors", &long], "longer than");
    // Where to connect to, and who is there.
    let to = |connect| ["tls-client", "--connect", connect, "--trust-anchors", &root[..]];
    refused(&to("localhost"), "has no port");
    refused(&to("localhost:https"), "is not a port");
    refused(&to("::1"), "[ADDRESS]:PORT");
    // A session that is not there, is not a record, or is longer than one.
    let missing = pki().path("no-session");
    refused(&[&client[..], &["--session-in", &missing]].concat(), "couldn't read file");
    for (name, content) in [("bad-session", vec![1u8; 40]), ("long-session", vec![1u8; 70_000])] {
        let file = pki().path(name);
        std::fs::write(&file, content).unwrap();
        refused(&[&client[..], &["--session-in", &file]].concat(), "--session-in:");
    }
    refused(&to("2001:db8::1:443"), "[ADDRESS]:PORT");
    refused(&to(":443"), "no host");
    let help = Process::bc_rust(&["--help"]).end();
    let help = String::from_utf8_lossy(&help.stdout).into_owned();
    assert!(help.contains("tls-client") && help.contains("tls-server"), "{help}");
}

/// The tests' private keys are their owner's alone, in a directory that is, and both go
/// with the test.
#[cfg(unix)]
#[test]
fn the_tests_keys_are_private_and_removed() {
    use std::os::unix::fs::PermissionsExt;
    fn mode(path: &std::path::Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }
    let dir = std::thread::spawn(|| {
        let pki = pki();
        assert_eq!(mode(&pki.dir), 0o700);
        for kind in ["p256", "p256-other", "ed25519", "mldsa65", "sm2"] {
            assert_eq!(mode(std::path::Path::new(&pki.credential(kind)[1])), 0o600, "{kind}");
        }
        pki.dir.clone()
    })
    .join()
    .unwrap();
    assert!(!dir.exists(), "{dir:?}");
    // And with a test that fails.
    let (to, from) = std::sync::mpsc::channel();
    let failed = std::thread::spawn(move || {
        to.send(pki().dir.clone()).unwrap();
        panic!("a test that fails");
    })
    .join();
    assert!(failed.is_err() && !from.recv().unwrap().exists());
}
