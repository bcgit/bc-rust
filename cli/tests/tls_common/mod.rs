//! What the TLS command tests share: certificates and keys made here and written as PEM
//! files, for each test and removed with it, and child processes that are written to and
//! read from while they run, waited for with a limit and killed when dropped.

#![allow(dead_code)]

use bouncycastle::core::traits::KeyPairGenerator;
use bouncycastle::digest::sha2::SHA256;
use bouncycastle::ec::P256;
use bouncycastle::ec::ecdsa::{ECDSA, ECDSAPrivateKey};
use bouncycastle::ec::ed25519::Ed25519PrivateKey;
use bouncycastle::ec::sm2::SM2PrivateKey;
use bouncycastle::pqc::mldsa::MLDSA65PrivateKey;
use bouncycastle::rng::DefaultRNG;
use bouncycastle_pkix::asn1::{IA5String, Int, SequenceOf};
use bouncycastle_pkix::operator::KeySigner;
use bouncycastle_pkix::pem;
use bouncycastle_pkix::pkcs::algorithms::ExportablePrivateKey;
use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
use bouncycastle_pkix::x509::{
    BasicConstraints, CRLBuilder, CertificateBuilder, ExtensionsBuilder, GeneralName, GeneralNames,
    KeyUsage, NameBuilder, RevokedCertificate, Time, Validity,
};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// The path to the binary under test, resolved by cargo.
pub const BC_RUST: &str = env!("CARGO_BIN_EXE_bc-rust");

/// The name the certificates are for.
pub const HOST: &str = "localhost";

/// How long anything a test waits for may take.
pub const LIMIT: Duration = Duration::from_secs(30);

type CaKey = ECDSAPrivateKey<P256, SHA256>;

/// A certificate for `key`, for the tests' host or a CA's, under `issuer`.
fn issue(
    issuer_name: &str,
    issuer: &CaKey,
    subject_name: &str,
    key: &impl SubjectPublicKey,
    ca: bool,
    serial: u8,
) -> Vec<u8> {
    let signer = KeySigner::<ECDSA<P256, SHA256>, _, 64>::new(issuer, &mut DefaultRNG::default());
    let (mut issuer_scratch, mut subject_scratch) = (Vec::new(), Vec::new());
    let (mut spki_scratch, mut extensions_scratch) = (Vec::new(), Vec::new());
    let issuer_name =
        NameBuilder::new_vec_backed(&mut issuer_scratch).with_common_name(issuer_name).finish();
    let subject =
        NameBuilder::new_vec_backed(&mut subject_scratch).with_common_name(subject_name).finish();
    let mut extensions = ExtensionsBuilder::new_vec_backed(&mut extensions_scratch);
    if ca {
        extensions = extensions
            .with_basic_constraints(true, BasicConstraints::ca())
            .with_key_usage(true, KeyUsage::keyCertSign | KeyUsage::cRLSign);
    } else {
        let names = [GeneralName::DNSName(IA5String::new(HOST).unwrap())];
        extensions = extensions
            .with_subject_alt_name(false, &GeneralNames::from_slice(&names))
            .with_key_usage(true, KeyUsage::digitalSignature);
    }
    let serial = [serial];
    let year = |year| Time::new(year, 1, 1, 0, 0, 0).unwrap();
    CertificateBuilder::new(
        Int::new(&serial).unwrap(),
        issuer_name.unwrap(),
        Validity::new(year(2020), year(2045)),
        subject.unwrap(),
        key.to_spki_vec_backed(&mut spki_scratch).unwrap(),
    )
    .with_extensions(extensions.finish().unwrap())
    .sign(signer.unwrap())
    .unwrap()
}

/// A CRL of `issuer`'s from 2020 until `until`, which lists the serial number `revoked`.
fn issue_crl(issuer_name: &str, issuer: &CaKey, until: u16, revoked: Option<u8>) -> Vec<u8> {
    let signer = KeySigner::<ECDSA<P256, SHA256>, _, 64>::new(issuer, &mut DefaultRNG::default());
    let mut scratch = Vec::new();
    let issuer_name = NameBuilder::new_vec_backed(&mut scratch).with_common_name(issuer_name);
    let year = |year| Time::new(year, 1, 1, 0, 0, 0).unwrap();
    let serial = [revoked.unwrap_or(0)];
    let entries = [RevokedCertificate::new(Int::new(&serial).unwrap(), year(2020))];
    let mut builder =
        CRLBuilder::new(issuer_name.finish().unwrap(), year(2020)).with_next_update(year(until));
    if revoked.is_some() {
        builder = builder.with_revoked_certificates(SequenceOf::from_slice(&entries));
    }
    builder.sign(signer.unwrap()).unwrap()
}

/// The files of a test's certificates and keys: a root, a credential of each kind of key
/// under it for [`HOST`], a root nothing is under, and CRLs of both. The directory is the owner's alone
/// and goes when this is dropped.
pub struct Pki {
    pub dir: PathBuf,
}

impl Drop for Pki {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Makes a directory that only its owner reaches.
fn create_private_dir(dir: &Path) {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir).unwrap();
}

/// Writes a file that only its owner reads.
fn write_private(file: &Path, content: &[u8]) {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(file).unwrap().write_all(content).unwrap();
}

impl Pki {
    pub fn path(&self, file: &str) -> String {
        self.dir.join(file).to_str().unwrap().to_string()
    }

    /// The trusted root's certificate.
    pub fn root(&self) -> String {
        self.path("root.pem")
    }

    /// A root that issued none of the credentials.
    pub fn other_root(&self) -> String {
        self.path("other-root.pem")
    }

    /// The CRL of `kind`. The root's: `current`, which lists nothing, `revoking`, which
    /// lists the `p256` credential's certificate, and `stale`, whose time has passed; and
    /// `other`, the other root's.
    pub fn crl(&self, kind: &str) -> String {
        self.path(&format!("crl-{kind}.pem"))
    }

    /// The certificate and the key of the credential of `kind`: `p256`, `p256-other`,
    /// `ed25519` or `mldsa65`.
    pub fn credential(&self, kind: &str) -> [String; 2] {
        [self.path(&format!("{kind}.pem")), self.path(&format!("{kind}.key"))]
    }
}

fn write_credential(
    dir: &Path,
    kind: &str,
    certificate: &[u8],
    root: &[u8],
    key: &impl ExportablePrivateKey,
) {
    let mut scratch = vec![0u8; 16384];
    let info = key.to_private_key_info(&mut scratch).unwrap();
    let mut der = vec![0u8; info.encoded_len().unwrap()];
    let n = info.encode_out(&mut der).unwrap();
    let chain = pem::encode("CERTIFICATE", certificate).unwrap()
        + &pem::encode("CERTIFICATE", root).unwrap();
    std::fs::write(dir.join(format!("{kind}.pem")), chain).unwrap();
    let key = pem::encode("PRIVATE KEY", &der[..n]).unwrap();
    write_private(&dir.join(format!("{kind}.key")), key.as_bytes());
}

thread_local! {
    /// A test's certificates and keys: each test is a thread, whose end drops them,
    /// however the test ended.
    static PKI: Rc<Pki> = Rc::new(Pki::new());
}

/// The certificates and keys of the test that asks, made at its first asking in a
/// directory of its own under cargo's for the tests' files.
pub fn pki() -> Rc<Pki> {
    PKI.with(Rc::clone)
}

impl Pki {
    fn new() -> Self {
        static MADE: AtomicUsize = AtomicUsize::new(0);
        let made = MADE.fetch_add(1, Ordering::Relaxed);
        let name = format!("tls-{}-{}-{made}", env!("CARGO_CRATE_NAME"), std::process::id());
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
        let _ = std::fs::remove_dir_all(&dir);
        create_private_dir(&dir);
        let mut rng = DefaultRNG::default();
        let (root_pk, root_key) = CaKey::generate(&mut rng).unwrap();
        let root = issue("root", &root_key, "root", &root_pk, true, 1);
        std::fs::write(dir.join("root.pem"), pem::encode("CERTIFICATE", &root).unwrap()).unwrap();
        let (other_pk, other_key) = CaKey::generate(&mut rng).unwrap();
        let other = issue("other", &other_key, "other", &other_pk, true, 1);
        let other = pem::encode("CERTIFICATE", &other).unwrap();
        std::fs::write(dir.join("other-root.pem"), other).unwrap();
        for (kind, crl) in [
            ("current", issue_crl("root", &root_key, 2045, None)),
            ("revoking", issue_crl("root", &root_key, 2045, Some(2))),
            ("stale", issue_crl("root", &root_key, 2021, None)),
            ("other", issue_crl("other", &other_key, 2045, None)),
        ] {
            let crl = pem::encode("X509 CRL", &crl).unwrap();
            std::fs::write(dir.join(format!("crl-{kind}.pem")), crl).unwrap();
        }

        let (pk, key) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
        let leaf = issue("root", &root_key, "p256", &pk, false, 2);
        write_credential(&dir, "p256", &leaf, &root, &key);
        let (pk, key) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
        let leaf = issue("root", &root_key, "p256-other", &pk, false, 6);
        write_credential(&dir, "p256-other", &leaf, &root, &key);
        let (pk, key) = Ed25519PrivateKey::generate(&mut rng).unwrap();
        let leaf = issue("root", &root_key, "ed25519", &pk, false, 3);
        write_credential(&dir, "ed25519", &leaf, &root, &key);
        let (pk, key) = SM2PrivateKey::generate(&mut rng).unwrap();
        let leaf = issue("root", &root_key, "sm2", &pk, false, 8);
        write_credential(&dir, "sm2", &leaf, &root, &key);
        let (pk, key) = MLDSA65PrivateKey::generate(&mut rng).unwrap();
        let leaf = issue("root", &root_key, "mldsa65", &pk, false, 5);
        write_credential(&dir, "mldsa65", &leaf, &root, &key);
        Pki { dir }
    }
}

/// Waits until `done` returns something, at most [`LIMIT`].
pub fn wait_for<T>(what: &str, mut done: impl FnMut() -> Option<T>) -> T {
    let start = Instant::now();
    loop {
        if let Some(value) = done() {
            return value;
        }
        assert!(start.elapsed() < LIMIT, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(5));
    }
}

/// What a process has written to one of its pipes, and the thread that reads it.
struct Collected {
    octets: Arc<Mutex<Vec<u8>>>,
    reader: Option<JoinHandle<()>>,
}

/// A child process whose output is collected as it runs. Dropping it kills it.
pub struct Process {
    name: String,
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: Collected,
    stderr: Collected,
}

/// A process's stdin being written on a thread of its own, for more than a pipe holds.
pub struct Feeding {
    written: Receiver<()>,
    close: Sender<()>,
    writer: JoinHandle<()>,
}

impl Feeding {
    /// Waits for all of it to have been written, at most [`LIMIT`], and ends the
    /// process's stdin.
    pub fn finish(self) {
        self.written.recv_timeout(LIMIT).expect("the process has not read its stdin");
        let _ = self.close.send(());
        self.writer.join().unwrap();
    }
}

/// What a process wrote, and how it ended.
#[derive(Debug)]
pub struct Ended {
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: String,
}

fn collect(mut from: impl Read + Send + 'static) -> Collected {
    let octets = Arc::new(Mutex::new(Vec::new()));
    let to = octets.clone();
    let reader = thread::spawn(move || {
        let mut chunk = [0u8; 4096];
        while let Ok(n @ 1..) = from.read(&mut chunk) {
            to.lock().unwrap().extend_from_slice(&chunk[..n]);
        }
    });
    Collected { octets, reader: Some(reader) }
}

impl Process {
    pub fn spawn(program: &str, args: &[&str]) -> Self {
        Self::spawn_on(program, args, Stdio::piped(), Stdio::piped())
    }

    /// `program` with `args` on the stdin and stdout given: what it writes to a stdout
    /// that is not a pipe of this process's making is not collected.
    fn spawn_on(program: &str, args: &[&str], stdin: Stdio, stdout: Stdio) -> Self {
        let mut child = Command::new(program)
            .args(args)
            .stdin(stdin)
            .stdout(stdout)
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|error| panic!("failed to spawn {program}: {error}"));
        let stdin = child.stdin.take();
        let stdout = match child.stdout.take() {
            Some(stdout) => collect(stdout),
            None => collect(std::io::empty()),
        };
        let stderr = collect(child.stderr.take().unwrap());
        Process { name: format!("{program} {}", args[0]), child, stdin, stdout, stderr }
    }

    /// `bc-rust` with `args`.
    pub fn bc_rust(args: &[&str]) -> Self {
        Self::spawn(BC_RUST, args)
    }

    /// `bc-rust` with `args`, its stdin a directory: one that opens and cannot be read.
    #[cfg(unix)]
    pub fn bc_rust_unreadable_stdin(args: &[&str]) -> Self {
        let directory = std::fs::File::open(env!("CARGO_MANIFEST_DIR")).unwrap();
        Self::spawn_on(BC_RUST, args, directory.into(), Stdio::piped())
    }

    /// `bc-rust` with `args`, its stdout a pipe that nothing reads from any more.
    pub fn bc_rust_unread_stdout(args: &[&str]) -> Self {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        Self::spawn_on(BC_RUST, args, Stdio::piped(), writer.into())
    }

    /// Writes to the process's stdin. A process that has gone is found out by what the
    /// test expects of it next.
    pub fn write(&mut self, data: &[u8]) {
        if let Some(stdin) = self.stdin.as_mut() {
            let _ = stdin.write_all(data).and_then(|()| stdin.flush());
        }
    }

    /// Ends the process's stdin.
    pub fn close_stdin(&mut self) {
        self.stdin = None;
    }

    /// Writes `data` to the process's stdin on a thread of its own, which keeps the stdin
    /// open until it is told to [`finish`](Feeding::finish).
    pub fn feed(&mut self, data: Vec<u8>) -> Feeding {
        let mut stdin = self.stdin.take().expect("the process's stdin has been closed");
        let ((close, closed), (done, written)) = (channel(), channel());
        let writer = thread::spawn(move || {
            if stdin.write_all(&data).and_then(|()| stdin.flush()).is_ok() {
                let _ = done.send(());
                let _ = closed.recv();
            }
        });
        Feeding { written, close, writer }
    }

    pub fn has_exited(&mut self) -> bool {
        self.child.try_wait().unwrap().is_some()
    }

    pub fn stdout(&self) -> Vec<u8> {
        self.stdout.octets.lock().unwrap().clone()
    }

    /// How much the process has written to stdout.
    pub fn stdout_len(&self) -> usize {
        self.stdout.octets.lock().unwrap().len()
    }

    pub fn stderr(&self) -> String {
        String::from_utf8_lossy(&self.stderr.octets.lock().unwrap()).into_owned()
    }

    fn output(&self) -> String {
        format!("{}{}", String::from_utf8_lossy(&self.stdout()), self.stderr())
    }

    /// Waits for `text` in what the process has written to stdout or stderr, and returns
    /// the rest of that line.
    pub fn wait_for_output(&mut self, text: &str) -> String {
        let start = Instant::now();
        loop {
            let output = self.output();
            if let Some(at) = output.find(text) {
                let rest = &output[at + text.len()..];
                if let Some(end) = rest.find('\n') {
                    return rest[..end].trim().to_string();
                }
            }
            let ended = self.child.try_wait().unwrap().is_some();
            assert!(
                !ended && start.elapsed() < LIMIT,
                "{}: no '{text}' ({}) in:\n{output}",
                self.name,
                if ended { "it has exited" } else { "timed out" },
            );
            thread::sleep(Duration::from_millis(5));
        }
    }

    /// Waits for the process to exit, and for its output to have been read.
    pub fn end(mut self) -> Ended {
        let start = Instant::now();
        let status = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            assert!(
                start.elapsed() < LIMIT,
                "{}: still running; it wrote:\n{}",
                self.name,
                self.output()
            );
            thread::sleep(Duration::from_millis(5));
        };
        // The readers end with the pipes, which the process's exit closed: what they
        // hold is then the whole of it.
        for reader in [self.stdout.reader.take(), self.stderr.reader.take()] {
            let reader = reader.expect("a process ends once");
            wait_for("the output", || reader.is_finished().then_some(()));
            reader.join().unwrap();
        }
        Ended { status, stdout: self.stdout(), stderr: self.stderr() }
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Ended {
    /// The rest of the line of stderr that starts with `label`.
    pub fn reported(&self, label: &str) -> Option<&str> {
        self.stderr.lines().find_map(|line| line.strip_prefix(label)).map(str::trim)
    }

    pub fn assert_ok(&self, who: &str) {
        assert!(self.status.success(), "{who}: {:?}\n{}", self.status, self.stderr);
    }
}

/// A `tls-server` with `args` after its address, and the address it is listening at.
pub fn serve(args: &[&str]) -> (Process, String) {
    let mut all = vec!["tls-server", "--listen", "127.0.0.1:0"];
    all.extend_from_slice(args);
    let mut server = Process::bc_rust(&all);
    let address = server.wait_for_output("Listening on ");
    (server, address)
}

/// A `tls-client` of the server at `address` with `args`, trusting the tests' root unless
/// `args` say what to trust.
pub fn connect(address: &str, args: &[&str]) -> Process {
    connect_as(address, args, Process::bc_rust)
}

/// [`connect`], with the process started by `start`.
pub fn connect_as(address: &str, args: &[&str], start: fn(&[&str]) -> Process) -> Process {
    let root = pki().root();
    let mut all = vec!["tls-client", "--connect", address, "--server-name", HOST];
    if !args.contains(&"--trust-anchors") {
        all.extend_from_slice(&["--trust-anchors", &root]);
    }
    all.extend_from_slice(args);
    start(&all)
}
