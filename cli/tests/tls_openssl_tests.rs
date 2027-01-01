//! `tls-client` against `openssl s_server` and `openssl s_client` against `tls-server`,
//! over TCP on the loopback interface: the cipher suites, the groups OpenSSL 3.0 has, a
//! HelloRetryRequest, each kind of credential at either end, client authentication, a
//! KeyUpdate from each side, the exporter, the `tls-exporter` channel binding and CRLs that
//! `openssl ca` made; and, with OpenSSL 3.5, the hybrid and ML-KEM groups and ML-DSA
//! credentials.
//!
//! The OpenSSL program is `BC_OPENSSL` if set, else `openssl` on the path. Every test here
//! fails when it does not run or is older than 3.0, and the post-quantum ones when it is
//! older than 3.5.

mod tls_common;

use std::process::Command;
use std::rc::Rc;
use std::sync::OnceLock;
use tls_common::{Ended, HOST, Process, connect, pki, serve, wait_for};

const LABEL: &str = "EXPORTER-interop";
const EXPORT: &str = "EXPORTER-interop:40";

/// The variable naming the OpenSSL program, when `openssl` on the path is not the one to run.
const OPENSSL_VARIABLE: &str = "BC_OPENSSL";

/// What OpenSSL made for the tests: a CA of its own and an RSA credential under it, and a
/// file of that CA and the tests' root together.
struct OpenSSL {
    ca: [String; 2],
    rsa: [String; 2],
    both_roots: String,
}

/// The OpenSSL program: `BC_OPENSSL` if set and not empty, else `openssl` on the path.
fn program() -> &'static str {
    static PROGRAM: OnceLock<String> = OnceLock::new();
    PROGRAM.get_or_init(|| {
        let named = std::env::var(OPENSSL_VARIABLE).ok().filter(|program| !program.is_empty());
        named.unwrap_or_else(|| "openssl".to_string())
    })
}

fn openssl_run(args: &[&str]) -> Option<String> {
    let output = Command::new(program()).args(args).output().ok()?;
    output.status.success().then(|| String::from_utf8_lossy(&output.stdout).into_owned())
}

/// What `openssl version` wrote and its major and minor numbers, or why there are none.
fn version() -> &'static Result<(String, [u32; 2]), String> {
    static FOUND: OnceLock<Result<(String, [u32; 2]), String>> = OnceLock::new();
    FOUND.get_or_init(|| {
        let program = program();
        let version = openssl_run(&["version"]).ok_or(format!("{program:?} does not run"))?;
        let version = version.trim().to_string();
        let numbers = version.strip_prefix("OpenSSL ").unwrap_or("");
        let mut numbers = numbers.split(['.', ' ']).map(|number| number.parse::<u32>().ok());
        match (numbers.next().flatten(), numbers.next().flatten()) {
            (Some(major), Some(minor)) => Ok((version, [major, minor])),
            _ => Err(format!("{program:?} reports '{version}', which is not OpenSSL")),
        }
    })
}

/// Why the OpenSSL program is not of the version `floor`, major and minor, or later, if it
/// is not.
fn older_than(floor: [u32; 2]) -> Option<String> {
    match version() {
        Err(reason) => Some(reason.clone()),
        Ok((_, numbers)) if *numbers >= floor => None,
        Ok((version, _)) => Some(format!("{:?} reports '{version}'", program())),
    }
}

/// Panics unless the OpenSSL program is of the version `floor` or later: an interoperation
/// test that did not run has not passed.
fn require(floor: [u32; 2]) {
    if let Some(reason) = older_than(floor) {
        let [major, minor] = floor;
        panic!(
            "these tests need OpenSSL {major}.{minor} or later, and {reason}; put one first on \
             the path, or set {OPENSSL_VARIABLE} to its `openssl`"
        );
    }
}

/// A credential for the tests' host under OpenSSL's CA, with a new key of `algorithm`, as
/// the files `name.pem` and `name.key`.
fn issue(ca: &[String; 2], name: &str, algorithm: &str) -> Option<[String; 2]> {
    let pki = pki();
    let [cert, key, request] =
        ["pem", "key", "csr"].map(|kind| pki.path(&format!("{name}.{kind}")));
    openssl_run(&[
        "req",
        "-newkey",
        algorithm,
        "-nodes",
        "-keyout",
        &key,
        "-out",
        &request,
        "-subj",
        "/CN=localhost",
        "-addext",
        "subjectAltName=DNS:localhost",
    ])?;
    let [ca, ca_key] = ca;
    openssl_run(&[
        "x509", "-req", "-in", &request, "-CA", ca, "-CAkey", ca_key, "-CAcreateserial", "-out",
        &cert, "-days", "30", "-copy_extensions", "copy",
    ])?;
    Some([cert, key])
}

thread_local! {
    /// What OpenSSL made for the test that asks, in the directory of its certificates.
    static MADE: Result<Rc<OpenSSL>, String> = OpenSSL::new().map(Rc::new);
}

impl OpenSSL {
    fn new() -> Result<Self, String> {
        let pki = pki();
        let (ca, ca_key) = (pki.path("openssl-ca.pem"), pki.path("openssl-ca.key"));
        openssl_run(&[
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-keyout",
            &ca_key,
            "-out",
            &ca,
            "-subj",
            "/CN=openssl-ca",
            "-days",
            "30",
        ])
        .ok_or("openssl made no CA")?;
        let ca = [ca, ca_key];
        let rsa = issue(&ca, "openssl-rsa", "rsa:2048").ok_or("openssl made no certificate")?;
        let both_roots = pki.path("both-roots.pem");
        let both =
            [&ca[0], &pki.root()].map(|file| std::fs::read_to_string(file).unwrap()).concat();
        std::fs::write(&both_roots, both).unwrap();
        Ok(OpenSSL { ca, rsa, both_roots })
    }

    /// The ML-DSA credential of `kind`, made at its first asking.
    fn mldsa(&self, kind: &str) -> [String; 2] {
        let made = pki().credential(kind);
        if std::path::Path::new(&made[0]).exists() {
            return made;
        }
        let algorithm = format!("ML-DSA-{}", kind.trim_start_matches("openssl-mldsa"));
        issue(&self.ca, kind, &algorithm).unwrap_or_else(|| panic!("openssl made no {algorithm}"))
    }
}

/// What the OpenSSL program made. Panics if it is not one these tests are written against.
fn openssl() -> Rc<OpenSSL> {
    require([3, 0]);
    MADE.with(|made| match made {
        Ok(openssl) => openssl.clone(),
        Err(reason) => panic!("{:?}: {reason}", program()),
    })
}

/// CRLs of OpenSSL's CA that `openssl ca` made, current for 30 days: one that lists
/// nothing and one that lists the RSA credential's certificate.
fn openssl_crls(openssl: &OpenSSL) -> [String; 2] {
    let pki = pki();
    let (config, index) = (pki.path("openssl-ca.cnf"), pki.path("openssl-index.txt"));
    let section = "[ca]\ndefault_ca = ca_default\n[ca_default]\ndefault_md = sha256\n";
    std::fs::write(&config, format!("{section}database = {index}\n")).unwrap();
    std::fs::write(&index, "").unwrap();
    let [ca, ca_key] = &openssl.ca;
    let ca = ["ca", "-config", &config[..], "-keyfile", ca_key, "-cert", ca];
    let crls = ["openssl-empty.crl", "openssl-revoking.crl"].map(|file| pki.path(file));
    let gencrl =
        |out| openssl_run(&[&ca[..], &["-gencrl", "-crldays", "30", "-out", out]].concat());
    let made = gencrl(&crls[0])
        .and(openssl_run(&[&ca[..], &["-revoke", &openssl.rsa[0]]].concat()))
        .and(gencrl(&crls[1]));
    made.expect("openssl made no CRLs");
    crls
}

/// The same, of an OpenSSL that has the hybrid, ML-KEM and ML-DSA. Panics if it is older
/// than 3.5.
fn post_quantum_openssl() -> Rc<OpenSSL> {
    require([3, 5]);
    openssl()
}

/// The certificate and key of a credential, and the root it is under: one of the tests'
/// own, OpenSSL's RSA one, or one of OpenSSL's ML-DSA ones (`openssl-mldsa44`, `-mldsa65`,
/// `-mldsa87`), which need OpenSSL 3.5.
fn credential(openssl: &OpenSSL, kind: &str) -> ([String; 2], String) {
    match kind {
        "rsa" => (openssl.rsa.clone(), openssl.ca[0].clone()),
        "openssl-mldsa44" | "openssl-mldsa65" | "openssl-mldsa87" => {
            (openssl.mldsa(kind), openssl.ca[0].clone())
        }
        kind => (pki().credential(kind), pki().root()),
    }
}

fn wait_for_stdout(process: &Process, text: &str) {
    wait_for(text, || String::from_utf8_lossy(&process.stdout()).contains(text).then_some(()));
}

/// An `s_server` with the credential of `kind` and `args`, for one connection, and where:
/// at a port of the system's choosing, which it names once it is listening.
fn s_server(openssl: &OpenSSL, kind: &str, args: &[&str]) -> (Process, String) {
    let ([cert, key], _) = credential(openssl, kind);
    let mut all = vec!["s_server", "-accept", "0", "-naccept", "1", "-tls1_3"];
    all.extend_from_slice(&["-cert", &cert, "-key", &key]);
    all.extend_from_slice(&["-keymatexport", LABEL, "-keymatexportlen", "40"]);
    all.extend_from_slice(args);
    let mut server = Process::spawn(program(), &all);
    let listening = server.wait_for_output("ACCEPT ");
    let port = listening.rsplit(':').next().unwrap();
    assert!(port.parse::<u16>().is_ok_and(|port| port != 0), "ACCEPT {listening}");
    (server, format!("localhost:{port}"))
}

/// An `s_client` of the server at `address` that trusts `root`.
fn s_client(address: &str, root: &str, args: &[&str]) -> Process {
    let mut all = vec!["s_client", "-connect", address, "-tls1_3", "-CAfile", root];
    all.extend_from_slice(&["-verify_return_error", "-verify_hostname", HOST]);
    all.extend_from_slice(&["-servername", HOST]);
    all.extend_from_slice(&["-keymatexport", LABEL, "-keymatexportlen", "40"]);
    all.extend_from_slice(args);
    Process::spawn(program(), &all)
}

/// A KeyUpdate as `openssl -msg` writes one it sent or read (`>>>`, `<<<`) that asks for
/// the peer's or does not (1, 0).
fn key_update(direction: &str, request: u8) -> String {
    format!("{direction} TLS 1.3, Handshake [length 0005], KeyUpdate\n    18 00 00 01 0{request}")
}

/// A line each way, a KeyUpdate that `openssl` asks for with a line each way under the
/// keys after it, and each side's close, `ours` first. `K` is OpenSSL's command for the
/// update, which it takes when it is all that it reads: nothing follows it until
/// `openssl`, which was started with `-msg`, has written that it sent its KeyUpdate and
/// read the one `ours` answered with.
fn converse(ours: &mut Process, theirs: &mut Process) {
    ours.write(b"from bc-rust\n");
    wait_for_stdout(theirs, "from bc-rust");
    theirs.write(b"from openssl\n");
    wait_for_stdout(ours, "from openssl");
    theirs.write(b"K\n");
    wait_for_stdout(theirs, &key_update(">>>", 1));
    wait_for_stdout(theirs, &key_update("<<<", 0));
    theirs.write(b"openssl again\n");
    wait_for_stdout(ours, "openssl again");
    ours.write(b"bc-rust again\n");
    wait_for_stdout(theirs, "bc-rust again");
    ours.close_stdin();
}

/// What OpenSSL exported, as `ours` reports its own.
fn their_keying_material(theirs: &Ended) -> String {
    let output = String::from_utf8_lossy(&theirs.stdout);
    let at = output.find("Keying material: ").expect("no keying material from openssl");
    output[at + 17..].lines().next().unwrap().trim().to_lowercase()
}

/// `tls-client` with `client_args` against an `s_server` with the credential of `kind`
/// and `server_args`: a conversation, and what the client reported.
fn client_case(kind: &str, server_args: &[&str], client_args: &[&str]) -> Ended {
    let [client, _] = client_case_both(kind, server_args, client_args);
    client
}

/// The same, with what `s_server` wrote after the client's.
fn client_case_both(kind: &str, server_args: &[&str], client_args: &[&str]) -> [Ended; 2] {
    let openssl = openssl();
    let (_, root) = credential(&openssl, kind);
    let (mut server, address) = s_server(&openssl, kind, &[server_args, &["-msg"]].concat());
    let mut all = vec!["--trust-anchors", &root[..], "--export", EXPORT, "-v"];
    all.extend_from_slice(client_args);
    let mut client = connect(&address, &all);
    converse(&mut client, &mut server);
    let (client, server) = (client.end(), server.end());
    client.assert_ok("tls-client");
    assert!(server.status.success(), "s_server: {server:?}");
    assert_eq!(client.reported("Keying material:"), Some(&their_keying_material(&server)[..]));
    [client, server]
}

/// `s_client` with `client_args` against a `tls-server` with the credential of `kind` and
/// `server_args`: a conversation, and what the server reported.
fn server_case(kind: &str, server_args: &[&str], client_args: &[&str]) -> Ended {
    let [server, _] = server_case_both(kind, server_args, client_args);
    server
}

/// The same, with what `s_client` wrote after the server's.
fn server_case_both(kind: &str, server_args: &[&str], client_args: &[&str]) -> [Ended; 2] {
    let openssl = openssl();
    let ([cert, key], root) = credential(&openssl, kind);
    let mut all = vec!["--cert", &cert[..], "--key", &key, "--export", EXPORT, "-v"];
    all.extend_from_slice(server_args);
    let (mut server, address) = serve(&all);
    let mut client = s_client(&address, &root, &[client_args, &["-msg"]].concat());
    converse(&mut server, &mut client);
    client.close_stdin();
    let (client, server) = (client.end(), server.end());
    server.assert_ok("tls-server");
    assert!(client.status.success(), "s_client: {client:?}");
    assert_eq!(server.reported("Keying material:"), Some(&their_keying_material(&client)[..]));
    [server, client]
}

const SUITES: [&str; 3] =
    ["TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"];

/// This crate's names of the groups OpenSSL 3.0 has, and OpenSSL's.
const GROUPS: [(&str, &str); 3] =
    [("x25519", "X25519"), ("secp256r1", "P-256"), ("secp384r1", "P-384")];

/// This crate's names of the hybrid and the ML-KEM groups, and OpenSSL 3.5's.
const POST_QUANTUM_GROUPS: [(&str, &str); 4] = [
    ("X25519MLKEM768", "X25519MLKEM768"),
    ("mlkem512", "MLKEM512"),
    ("mlkem768", "MLKEM768"),
    ("mlkem1024", "MLKEM1024"),
];

/// The ML-DSA credentials OpenSSL 3.5 makes, and the signature scheme of each.
const MLDSA: [(&str, &str); 3] = [
    ("openssl-mldsa44", "mldsa44"),
    ("openssl-mldsa65", "mldsa65"),
    ("openssl-mldsa87", "mldsa87"),
];

/// Whether OpenSSL wrote `line` as a line of its standard output.
fn wrote(theirs: &Ended, line: &str) -> bool {
    String::from_utf8_lossy(&theirs.stdout).lines().any(|written| written.trim() == line)
}

/// How many ServerHello messages `openssl -msg` wrote that it sent or read (`>>>`, `<<<`):
/// two when the first was a HelloRetryRequest.
fn server_hellos(theirs: &Ended, direction: &str) -> usize {
    let output = String::from_utf8_lossy(&theirs.stdout);
    let hellos = output.lines().filter(|line| {
        line.starts_with(direction) && line.contains("Handshake") && line.ends_with(", ServerHello")
    });
    hellos.count()
}

#[test]
fn the_client_and_s_server_agree_on_each_suite_and_group() {
    for (i, suite) in SUITES.into_iter().enumerate() {
        let (ours, theirs) = GROUPS[i];
        let server = ["-ciphersuites", suite, "-groups", theirs];
        // The server's one suite and group, out of everything the client offers by default.
        let client = client_case("p256", &server, &[]);
        assert_eq!(client.reported("Cipher suite:"), Some(suite));
        assert_eq!(client.reported("Group:"), Some(ours));
        // And the client's one of each, out of the server's.
        let client = client_case("p256", &[], &["--suites", suite, "--groups", ours]);
        assert_eq!(client.reported("Cipher suite:"), Some(suite));
        assert_eq!(client.reported("Group:"), Some(ours));
    }
}

/// A HelloRetryRequest from `s_server`, for a group the client sent no share for; with
/// the compatibility mode and without, and with the client's own KeyUpdate first.
#[test]
fn the_client_answers_s_servers_hello_retry_request() {
    let server = ["-groups", "P-384"];
    let groups = ["--groups", "x25519,secp384r1"];
    let client = client_case("p256", &server, &groups);
    assert_eq!(client.reported("Group:"), Some("secp384r1"));
    for more in [&["--no-compatibility-mode"][..], &["--key-update"]] {
        let client = client_case("ed25519", &server, &[&groups[..], more].concat());
        assert_eq!(client.reported("Group:"), Some("secp384r1"));
    }
    // The default key shares, the hybrid's among them, which OpenSSL 3.0 does not know.
    let client = client_case("p256", &["-groups", "P-256"], &[]);
    assert_eq!(client.reported("Group:"), Some("secp256r1"));
}

#[test]
fn the_client_authenticates_to_s_server_with_each_kind_of_key() {
    let openssl = openssl();
    let asking = ["-Verify", "2", "-CAfile", &openssl.both_roots[..], "-verify_return_error"];
    for (server_kind, kind, scheme) in [
        ("rsa", "p256", "ecdsa_secp256r1_sha256"),
        ("p256", "ed25519", "ed25519"),
        ("ed25519", "rsa", "rsa_pss_rsae_sha256"),
    ] {
        let ([cert, key], _) = credential(&openssl, kind);
        let client = client_case(server_kind, &asking, &["--cert", &cert, "--key", &key]);
        assert_eq!(client.reported("Client signature scheme:"), Some(scheme));
    }
    // Asked and not required, a client with no credential is served.
    let asking = ["-verify", "2", "-CAfile", &openssl.both_roots[..], "-verify_return_error"];
    let client = client_case("p256", &asking, &[]);
    assert_eq!(client.reported("Client signature scheme:"), None);
}

/// What `s_server` refuses, and what the client does: each ends with an error.
#[test]
fn the_client_and_s_server_refuse_each_other() {
    let openssl = openssl();
    let failed = |server_args: &[&str], client_args: &[&str]| {
        let (server, address) = s_server(&openssl, "p256", server_args);
        let mut client = connect(&address, client_args);
        client.write(b"unheard\n");
        client.close_stdin();
        let client = client.end();
        assert!(!client.status.success(), "{server_args:?} {client_args:?}");
        assert!(client.stderr.contains("Error:"), "{}", client.stderr);
        assert!(!String::from_utf8_lossy(&server.stdout()).contains("unheard"));
        client.stderr
    };
    // A certificate is required, and the client has none or one the server does not trust.
    let (root, other_root) = (pki().root(), pki().other_root());
    let requiring = ["-Verify", "2", "-CAfile", &other_root[..], "-verify_return_error"];
    failed(&requiring, &[]);
    let [cert, key] = pki().credential("ed25519");
    failed(&requiring, &["--cert", &cert, "--key", &key]);
    // A server the client does not trust, and one with no group or suite of the client's.
    failed(&[], &["--trust-anchors", &other_root]);
    failed(&["-groups", "P-521"], &["--trust-anchors", &root]);
    failed(&["-ciphersuites", SUITES[0]], &["--suites", SUITES[1]]);
}

#[test]
fn s_client_and_the_server_agree_on_each_suite_and_group() {
    for (i, suite) in SUITES.into_iter().enumerate() {
        let (ours, theirs) = GROUPS[i];
        let client = ["-ciphersuites", suite, "-groups", theirs];
        let server = server_case("p256", &[], &client);
        assert_eq!(server.reported("Cipher suite:"), Some(suite));
        assert_eq!(server.reported("Group:"), Some(ours));
        assert_eq!(server.reported("Server name:"), Some(HOST));
        let server = server_case("p256", &["--suites", suite, "--groups", ours], &[]);
        assert_eq!(server.reported("Cipher suite:"), Some(suite));
        assert_eq!(server.reported("Group:"), Some(ours));
    }
}

/// A HelloRetryRequest to `s_client`, which sends a share for the first of its groups
/// alone: for the server's only group, and for the first in the order it enforces; with
/// OpenSSL's compatibility mode and without, and with the server's own KeyUpdate first.
#[test]
fn s_client_answers_the_servers_hello_retry_request() {
    let offered = ["-groups", "X25519:P-384"];
    let server = server_case("p256", &["--groups", "secp384r1"], &offered);
    assert_eq!(server.reported("Group:"), Some("secp384r1"));
    let ordered = ["--groups", "secp384r1,x25519"];
    let server = server_case("ed25519", &ordered, &offered);
    assert_eq!(server.reported("Group:"), Some("x25519"));
    let enforced = [&ordered[..], &["--enforce-group-order", "--key-update"]].concat();
    for more in [&[][..], &["-no_middlebox"]] {
        let server = server_case("ed25519", &enforced, &[&offered[..], more].concat());
        assert_eq!(server.reported("Group:"), Some("secp384r1"));
    }
}

#[test]
fn s_client_authenticates_to_the_server_with_each_kind_of_key() {
    let openssl = openssl();
    let requiring = ["--client-trust-anchors", &openssl.both_roots[..], "--require-client-cert"];
    for (server_kind, kind) in [("rsa", "p256"), ("p256", "ed25519"), ("ed25519", "rsa")] {
        let ([cert, key], _) = credential(&openssl, kind);
        let server = server_case(server_kind, &requiring, &["-cert", &cert, "-key", &key]);
        let sent = server.reported("Client certificate:").unwrap().to_string();
        assert!(sent.ends_with("octets"), "{sent}");
    }
    let server = server_case("rsa", &requiring[..2], &[]);
    assert_eq!(server.reported("Client certificate:"), Some("none"));
}

/// What the server refuses of `s_client`: it ends with an error, having read nothing.
#[test]
fn the_server_refuses_s_client() {
    let openssl = openssl();
    let (root, other_root) = (pki().root(), pki().other_root());
    let [cert, key] = pki().credential("p256");
    let failed = |server_args: &[&str], client_args: &[&str]| {
        let all = [&["--cert", &cert[..], "--key", &key][..], server_args].concat();
        let (server, address) = serve(&all);
        let mut client = s_client(&address, &root, client_args);
        client.write(b"unheard\n");
        let server = server.end();
        assert!(!server.status.success(), "{server_args:?} {client_args:?}");
        assert!(server.stderr.contains("Error:"), "{}", server.stderr);
        assert!(server.stdout.is_empty());
    };
    // A certificate is required, and the client has none or one that is not trusted.
    let requiring = ["--client-trust-anchors", &other_root[..], "--require-client-cert"];
    failed(&requiring, &[]);
    let ([client_cert, client_key], _) = credential(&openssl, "rsa");
    failed(&requiring, &["-cert", &client_cert, "-key", &client_key]);
    // No group of the client's, and no suite.
    failed(&["--groups", "mlkem768"], &[]);
    failed(&["--suites", SUITES[1]], &["-ciphersuites", SUITES[0]]);
}

/// The `tls-exporter` channel binding (RFC 9266) under each suite, against what `s_server`
/// and `s_client` export for its label and length. They export without a context, which in
/// TLS 1.3 is the same as with an empty one (RFC 9846 Section 7.5).
#[test]
fn openssl_exports_the_channel_binding_of_either_command() {
    let openssl = openssl();
    let ([cert, key], root) = credential(&openssl, "p256");
    for suite in SUITES {
        // Of an option given twice, OpenSSL takes the last.
        let label = ["-keymatexport", "EXPORTER-Channel-Binding", "-keymatexportlen", "32"];
        let theirs = [&label[..], &["-ciphersuites", suite]].concat();
        let agree = |mut ours: Process, theirs: Process| {
            ours.write(b"from bc-rust\n");
            wait_for_stdout(&theirs, "from bc-rust");
            ours.close_stdin();
            let (ours, theirs) = (ours.end(), theirs.end());
            ours.assert_ok("bc-rust");
            let binding = their_keying_material(&theirs);
            assert_eq!(binding.len(), 64);
            assert_eq!(ours.reported("Channel binding:"), Some(&binding[..]));
        };
        let (server, address) = s_server(&openssl, "p256", &theirs);
        agree(connect(&address, &["--trust-anchors", &root, "--channel-binding"]), server);
        let (server, address) = serve(&["--cert", &cert, "--key", &key, "--channel-binding"]);
        agree(server, s_client(&address, &root, &theirs));
    }
}

/// `--key-update` asks for the peer's keys to be updated with this side's, at either
/// command: OpenSSL reads a KeyUpdate that requests one, and sends its own.
#[test]
fn a_key_update_from_either_command_asks_for_openssls() {
    let [_, server] = client_case_both("p256", &[], &["--key-update"]);
    let trace = String::from_utf8_lossy(&server.stdout).into_owned();
    assert!(trace.contains(&key_update("<<<", 1)), "{trace}");
    assert!(trace.contains(&key_update(">>>", 0)), "{trace}");
    let [_, client] = server_case_both("p256", &["--key-update"], &[]);
    let trace = String::from_utf8_lossy(&client.stdout).into_owned();
    assert!(trace.contains(&key_update("<<<", 1)), "{trace}");
    assert!(trace.contains(&key_update(">>>", 0)), "{trace}");
}

/// More than the sockets hold, each way at once, with `s_server` and with `s_client`:
/// lines of digits, which neither takes for one of its commands.
#[test]
fn bulk_data_goes_both_ways_at_once_with_openssl() {
    let openssl = openssl();
    let lines = |seed: usize| -> Vec<u8> {
        let line = |i: usize| format!("{:063}\n", i.wrapping_mul(seed)).into_bytes();
        (0..32_768).flat_map(line).collect()
    };
    let (from_ours, from_theirs) = (lines(7919), lines(104_729));
    let within = |all: &[u8], part: &[u8]| {
        String::from_utf8_lossy(all).contains(&String::from_utf8_lossy(part)[..])
    };
    let run = |mut ours: Process, mut theirs: Process| {
        let (feeding, fed) = (ours.feed(from_ours.clone()), theirs.feed(from_theirs.clone()));
        // OpenSSL ends the connection at the other side's close_notify as at the end of
        // its own stdin, with whatever it had still to send, and `s_server` ends at its
        // stdin without a close_notify: neither stdin ends until all has come both ways,
        // and OpenSSL's not until it has answered the close.
        wait_for("the data from openssl", || {
            (ours.stdout_len() >= from_theirs.len()).then_some(())
        });
        wait_for("the data to openssl", || {
            let all = theirs.stdout_len() >= from_ours.len();
            (all && within(&theirs.stdout(), &from_ours)).then_some(())
        });
        feeding.finish();
        let ours = ours.end();
        fed.finish();
        let theirs = theirs.end();
        ours.assert_ok("bc-rust");
        assert!(theirs.status.success(), "openssl: {:?}", theirs.status);
        assert!(ours.stdout == from_theirs, "what bc-rust read");
    };
    let ([cert, key], root) = credential(&openssl, "p256");
    let (server, address) = s_server(&openssl, "p256", &[]);
    run(connect(&address, &["--trust-anchors", &root]), server);
    let (server, address) = serve(&["--cert", &cert, "--key", &key]);
    run(server, s_client(&address, &root, &[]));
}

/// `tls-client` with `client_args` against the `s_server` at `address`: a line each way,
/// the client's close, and what the client reported. The server is left to accept again.
fn client_session(server: &mut Process, address: &str, n: usize, client_args: &[&str]) -> Ended {
    let root = pki().root();
    let mut all = vec!["--trust-anchors", &root[..], "-v"];
    all.extend_from_slice(client_args);
    let mut client = connect(address, &all);
    let (ours, theirs) = (format!("from bc-rust {n}\n"), format!("from openssl {n}\n"));
    client.write(ours.as_bytes());
    wait_for_stdout(server, ours.trim());
    server.write(theirs.as_bytes());
    wait_for_stdout(&client, theirs.trim());
    client.close_stdin();
    let client = client.end();
    client.assert_ok("tls-client");
    client
}

/// `s_client` resumes a session with `tls-server`, and then a session of a ticket of
/// that connection, under each hash: the server signs once in three connections, and
/// says which it resumed.
#[test]
fn s_client_resumes_a_session_with_the_server() {
    let openssl = openssl();
    let ([cert, key], root) = credential(&openssl, "p256");
    let ticket = "<<< TLS 1.3, Handshake [length";
    for (i, suite) in SUITES.into_iter().enumerate() {
        let files = [0, 1].map(|n| pki().path(&format!("openssl-session-{i}-{n}")));
        let args = ["--cert", &cert[..], "--key", &key, "--suites", suite, "--accept", "3", "-v"];
        let (mut server, address) = serve(&args);
        server.close_stdin();
        let session = |args: &[&str]| {
            let mut client = s_client(&address, &root, &[args, &["-msg"]].concat());
            // Both of the server's tickets have come.
            wait_for("the tickets", || {
                let output = String::from_utf8_lossy(&client.stdout()).into_owned();
                let tickets = output.lines().filter(|line| {
                    line.starts_with(ticket) && line.ends_with(", NewSessionTicket")
                });
                (tickets.count() == 2).then_some(())
            });
            client.close_stdin();
            let client = client.end();
            assert!(client.status.success(), "s_client: {client:?}");
            String::from_utf8_lossy(&client.stdout).into_owned()
        };
        let output = session(&["-sess_out", &files[0]]);
        assert!(output.contains("New, TLSv1.3"), "{output}");
        let output = session(&["-sess_in", &files[0], "-sess_out", &files[1]]);
        assert!(output.contains("Reused, TLSv1.3"), "{output}");
        let output = session(&["-sess_in", &files[1]]);
        assert!(output.contains("Reused, TLSv1.3"), "{output}");
        let server = server.end();
        server.assert_ok("tls-server");
        assert_eq!(server.stderr.matches("Resumed: no").count(), 1, "{}", server.stderr);
        assert_eq!(server.stderr.matches("Resumed: yes").count(), 2, "{}", server.stderr);
    }
}

/// Resumption with `s_server` (RFC 9846 Section 2.2): the session of a ticket it sent is
/// taken by it on a later connection, without its certificate, and so is the session of
/// a ticket of that connection; under each hash, and with a HelloRetryRequest between. A
/// server with another ticket key does not take it, and is authenticated as ever.
#[test]
fn the_client_resumes_a_session_with_s_server() {
    let openssl = openssl();
    let certificate = ">>> TLS 1.3, Handshake [length";
    let cases = [
        (SUITES[0], &[][..], &[][..]),
        (SUITES[1], &[][..], &[][..]),
        (SUITES[2], &["-groups", "P-384"][..], &["--groups", "x25519,secp384r1"][..]),
    ];
    for (i, (suite, server_args, client_args)) in cases.into_iter().enumerate() {
        let files = [0, 1].map(|n| pki().path(&format!("session-{i}-{n}")));
        // A file others may read is under the first name, and a link to another file
        // under the second.
        let linked = pki().path(&format!("session-{i}-linked"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::write(&files[0], b"not a session").unwrap();
            std::fs::set_permissions(&files[0], std::fs::Permissions::from_mode(0o644)).unwrap();
            std::fs::write(&linked, b"another file").unwrap();
            std::os::unix::fs::symlink(&linked, &files[1]).unwrap();
        }
        let args = [server_args, &["-naccept", "3", "-ciphersuites", suite, "-msg"]].concat();
        let (mut server, address) = s_server(&openssl, "p256", &args);
        let first = [client_args, &["--session-out", &files[0]]].concat();
        let client = client_session(&mut server, &address, 1, &first);
        assert_eq!(client.reported("Resumed:"), Some("no"));
        let second =
            [client_args, &["--session-in", &files[0], "--session-out", &files[1]]].concat();
        let client = client_session(&mut server, &address, 2, &second);
        assert_eq!(client.reported("Resumed:"), Some("yes"));
        assert_eq!(client.reported("Cipher suite:"), Some(suite));
        let third = [client_args, &["--session-in", &files[1]]].concat();
        let client = client_session(&mut server, &address, 3, &third);
        assert_eq!(client.reported("Resumed:"), Some("yes"));
        let server = server.end();
        assert!(server.status.success(), "s_server: {server:?}");
        // One Certificate from the server in three connections.
        let output = String::from_utf8_lossy(&server.stdout);
        let sent = output.lines().filter(|line| line.starts_with(certificate));
        assert_eq!(sent.filter(|line| line.ends_with(", Certificate")).count(), 1, "{output}");

        // Another server, with a ticket key of its own.
        let (mut server, address) = s_server(&openssl, "p256", &["-ciphersuites", suite]);
        let fourth = [client_args, &["--session-in", &files[1]]].concat();
        let client = client_session(&mut server, &address, 4, &fourth);
        assert_eq!(client.reported("Resumed:"), Some("no"));
        #[cfg(unix)]
        for file in &files {
            use std::os::unix::fs::PermissionsExt;
            // Each is a file of its own, the owner's alone, whatever was there before.
            let metadata = std::fs::symlink_metadata(file).unwrap();
            assert!(metadata.file_type().is_file(), "{file}");
            assert_eq!(metadata.permissions().mode() & 0o777, 0o600, "{file}");
        }
        #[cfg(unix)]
        assert_eq!(std::fs::read(&linked).unwrap(), b"another file");
        // Nothing is left of the files the records were written to.
        let directory = std::path::Path::new(&files[0]).parent().unwrap();
        let left = std::fs::read_dir(directory).unwrap().filter_map(Result::ok);
        let left: Vec<_> =
            left.filter(|entry| entry.path().extension() == Some("tmp".as_ref())).collect();
        assert!(left.is_empty(), "{left:?}");
    }
}

/// `--crls` with OpenSSL's CRLs against `s_server` with the credential they are about: it
/// is accepted under the CRL that lists nothing, and refused under the one that lists it
/// with an alert `s_server` reads as certificate_revoked.
#[test]
fn the_client_checks_s_server_against_openssls_crls() {
    let openssl = openssl();
    let [empty, revoking] = openssl_crls(&openssl);
    client_case("rsa", &[], &["--crls", &empty]);
    let (mut server, address) = s_server(&openssl, "rsa", &[]);
    let mut client = connect(&address, &["--trust-anchors", &openssl.ca[0], "--crls", &revoking]);
    client.write(b"unheard\n");
    client.close_stdin();
    let client = client.end();
    assert!(!client.status.success());
    assert!(client.stderr.contains("a certificate of the peer's is revoked"), "{}", client.stderr);
    server.wait_for_output("alert certificate revoked");
    assert!(!String::from_utf8_lossy(&server.stdout()).contains("unheard"));
}

/// `--client-crls` with OpenSSL's CRLs against `s_client` with the credential they are
/// about, likewise.
#[test]
fn the_server_checks_s_client_against_openssls_crls() {
    let openssl = openssl();
    let [empty, revoking] = openssl_crls(&openssl);
    let ([client_cert, client_key], _) = credential(&openssl, "rsa");
    let client = ["-cert", &client_cert[..], "-key", &client_key];
    let requiring = ["--client-trust-anchors", &openssl.ca[0][..], "--require-client-cert"];
    let server =
        server_case("p256", &[&requiring[..], &["--client-crls", &empty]].concat(), &client);
    let sent = server.reported("Client certificate:").unwrap().to_string();
    assert!(sent.ends_with("octets"), "{sent}");

    let [cert, key] = pki().credential("p256");
    let all =
        [&["--cert", &cert[..], "--key", &key], &requiring[..], &["--client-crls", &revoking]];
    let (server, address) = serve(&all.concat());
    let mut s_client = s_client(&address, &pki().root(), &client);
    s_client.write(b"unheard\n");
    let server = server.end();
    assert!(!server.status.success());
    assert!(server.stderr.contains("a certificate of the peer's is revoked"), "{}", server.stderr);
    assert!(server.stdout.is_empty());
    s_client.wait_for_output("alert certificate revoked");
}

/// With neither side told what to offer, the key exchange is over the hybrid, which is
/// first in this crate's defaults and in OpenSSL 3.5's, in one flight.
#[test]
fn the_hybrid_is_the_group_of_both_sides_defaults() {
    post_quantum_openssl();
    let [client, server] = client_case_both("p256", &[], &[]);
    assert_eq!(client.reported("Group:"), Some("X25519MLKEM768"));
    assert_eq!(server_hellos(&server, ">>>"), 1);
    let [server, client] = server_case_both("p256", &[], &[]);
    assert_eq!(server.reported("Group:"), Some("X25519MLKEM768"));
    assert!(wrote(&client, "Negotiated TLS1.3 group: X25519MLKEM768"), "{client:?}");
    assert_eq!(server_hellos(&client, "<<<"), 1);
}

#[test]
fn the_client_and_s_server_agree_on_each_post_quantum_group() {
    post_quantum_openssl();
    let all = POST_QUANTUM_GROUPS.map(|(_, theirs)| theirs).join(":");
    for (i, (ours, theirs)) in POST_QUANTUM_GROUPS.into_iter().enumerate() {
        let suite = SUITES[i % SUITES.len()];
        // The server's one group, and the client's one out of the server's.
        for groups in [theirs, &all[..]] {
            let server = ["-ciphersuites", suite, "-groups", groups];
            let [client, server] = client_case_both("p256", &server, &["--groups", ours]);
            assert_eq!(client.reported("Cipher suite:"), Some(suite));
            assert_eq!(client.reported("Group:"), Some(ours));
            assert!(wrote(&server, &format!("Shared groups: {theirs}")), "{server:?}");
        }
    }
}

#[test]
fn s_client_and_the_server_agree_on_each_post_quantum_group() {
    post_quantum_openssl();
    let all = POST_QUANTUM_GROUPS.map(|(ours, _)| ours).join(",");
    for (i, (ours, theirs)) in POST_QUANTUM_GROUPS.into_iter().enumerate() {
        let suite = SUITES[i % SUITES.len()];
        // The server's one group, and the client's one out of the server's.
        for groups in [ours, &all[..]] {
            let server = ["--suites", suite, "--groups", groups];
            let [server, client] = server_case_both("p256", &server, &["-groups", theirs]);
            assert_eq!(server.reported("Cipher suite:"), Some(suite));
            assert_eq!(server.reported("Group:"), Some(ours));
            let negotiated = format!("Negotiated TLS1.3 group: {theirs}");
            assert!(wrote(&client, &negotiated), "{client:?}");
        }
    }
}

/// A HelloRetryRequest for each post-quantum group, from `s_server` to a client that sent
/// a share for x25519 alone, and from the server to `s_client`, which did the same.
#[test]
fn a_hello_retry_request_asks_for_each_post_quantum_group() {
    post_quantum_openssl();
    for (ours, theirs) in POST_QUANTUM_GROUPS {
        let groups = format!("x25519,{ours}");
        let [client, server] =
            client_case_both("ed25519", &["-groups", theirs], &["--groups", &groups]);
        assert_eq!(client.reported("Group:"), Some(ours));
        assert_eq!(server_hellos(&server, ">>>"), 2);
        let offered = format!("X25519:{theirs}");
        let [server, client] =
            server_case_both("ed25519", &["--groups", ours], &["-groups", &offered]);
        assert_eq!(server.reported("Group:"), Some(ours));
        assert_eq!(server_hellos(&client, "<<<"), 2);
    }
}

/// `s_server` with each ML-DSA credential OpenSSL made, which the client verifies, asks
/// for the client's: another of them, and the ML-DSA-65 one this library made.
#[test]
fn the_client_and_s_server_authenticate_with_ml_dsa() {
    let openssl = post_quantum_openssl();
    let asking = ["-Verify", "2", "-CAfile", &openssl.both_roots[..], "-verify_return_error"];
    let [m44, m65, m87] = MLDSA;
    for (server_kind, (kind, scheme)) in
        [(m44.0, m65), (m65.0, m87), (m87.0, m44), (m44.0, ("mldsa65", "mldsa65"))]
    {
        let ([cert, key], _) = credential(&openssl, kind);
        let client = ["--cert", &cert[..], "--key", &key];
        let [client, server] = client_case_both(server_kind, &asking, &client);
        assert_eq!(client.reported("Client signature scheme:"), Some(scheme));
        assert!(wrote(&server, &format!("Peer signature type: {scheme}")), "{server:?}");
    }
}

/// The server with each ML-DSA credential, OpenSSL's and this library's, which `s_client`
/// verifies, requires the client's, which is another of OpenSSL's.
#[test]
fn s_client_and_the_server_authenticate_with_ml_dsa() {
    let openssl = post_quantum_openssl();
    let requiring = ["--client-trust-anchors", &openssl.both_roots[..], "--require-client-cert"];
    let [m44, m65, m87] = MLDSA;
    for ((server_kind, scheme), kind) in
        [(m44, m65.0), (m65, m87.0), (m87, m44.0), (("mldsa65", "mldsa65"), m44.0)]
    {
        let ([cert, key], _) = credential(&openssl, kind);
        let client = ["-cert", &cert[..], "-key", &key];
        let [server, client] = server_case_both(server_kind, &requiring, &client);
        let sent = server.reported("Client certificate:").unwrap().to_string();
        assert!(sent.ends_with("octets"), "{sent}");
        assert!(wrote(&client, &format!("Peer signature type: {scheme}")), "{client:?}");
    }
}
