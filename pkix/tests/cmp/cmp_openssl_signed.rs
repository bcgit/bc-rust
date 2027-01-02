//! Signed messages with OpenSSL's `cmp` on the other side: what it signs, refuses, encrypts and
//! confirms. Skipped, with a note, where there is no `openssl` with the command.

use super::cmp_common::{Contents, Identity, null_dn, rng, trusting};
#[cfg(all(feature = "ecdh", feature = "mlkem", feature = "rsa"))]
use super::cmp_keys::{ECKey, RSAKey, Subject};
use super::cmp_openssl::MockServer;
#[cfg(all(feature = "ecdh", feature = "mlkem", feature = "rsa"))]
use super::{cmp_openssl::openssl, scratch_common::ScratchDir};

#[cfg(all(feature = "ecdh", feature = "mlkem", feature = "rsa"))]
use std::{
    io::{Read, Write},
    net::TcpListener,
    process::{Command, Stdio},
};

use bouncycastle_pkix::asn1::Int;
use bouncycastle_pkix::cmp::lightweight::{
    EnrolmentRequest, Transaction, issued_certificate, rejection,
};
use bouncycastle_pkix::cmp::{
    CMPError, PKIBody, PKIFailureInfo, PKIMessage, PKIMessageBuilder, Pvno,
};
use bouncycastle_pkix::crmf::{CertReqMessages, CertReqMsg, CertReqMsgBuilder, CertTemplate};
use bouncycastle_pkix::pkcs::algorithms::ExportablePrivateKey;
use bouncycastle_pkix::x509::KeyUsage;

fn signing<'c>(subject: &'c str, key_identifier: &'c [u8]) -> Contents<'c> {
    Contents {
        key_usage: Some(KeyUsage::digitalSignature),
        key_identifier: Some(key_identifier),
        ..Contents::new(subject, "CA")
    }
}

/// The key of `identity`, as a PKCS #8 file.
fn key_file(identity: &Identity) -> Vec<u8> {
    let mut scratch = [0; 256];
    bouncycastle_pkix::asn1::encode_to_vec(&identity.key.to_private_key_info(&mut scratch).unwrap())
        .unwrap()
}

/// OpenSSL accepts a request under the header made here, and answers with a refusal: in an `ip`,
/// and in an error message. Both are signed by its certificate and read as what they are.
#[test]
fn openssl_refuses_a_request() {
    let ca = Identity::ca("CA");
    let server = Identity::new(&signing("server", b"the server's"), Some(&ca));
    let client = Identity::new(&signing("client", b"the client's"), Some(&ca));
    let key = key_file(&server);
    let files: [(&str, &[u8]); 3] =
        [("ca", &ca.certificate), ("server", &server.certificate), ("key", &key)];
    // badCertTemplate and badPOP
    let bits = PKIFailureInfo::badCertTemplate | PKIFailureInfo::badPOP;
    let failure = bits.to_string();
    for in_error in [false, true] {
        #[rustfmt::skip]
        let mut arguments = vec![
            "-srv_cert", "@server", "-srv_key", "@key", "-srv_trusted", "@ca", "-rsp_cert", "@ca",
            "-pkistatus", "2", "-failurebits", &failure, "-statusstring", "not today",
        ];
        if in_error {
            arguments.push("-send_error");
        }
        let name = if in_error { "cmp-openssl-error" } else { "cmp-openssl-reject" };
        let Some(mut openssl) = MockServer::start_with(name, &files, &arguments, 1) else { return };

        let certificates = [client.certificate()];
        let certificate = &certificates[0];
        let template = CertTemplate::new()
            .with_subject(certificate.subject().clone())
            .with_public_key(certificate.subject_public_key_info().clone());
        let request =
            CertReqMsgBuilder::new(Int::small(0), template).sign(client.signer()).unwrap();
        let requests = [CertReqMsg::from_der(&request).unwrap()];
        let mut transaction = Transaction::start(&mut rng()).unwrap();
        let header =
            transaction.header_for_certificate(Pvno::cmp2000, certificate, null_dn()).unwrap();
        let ir =
            PKIMessageBuilder::new(header, PKIBody::ir(CertReqMessages::from_slice(&requests)))
                .with_extra_certs(&certificates)
                .sign(client.signer())
                .unwrap();
        let answer = openssl.answer(&ir);
        let message = PKIMessage::from_der(&answer).unwrap();
        let signer = trusting(&ca, |params| message.verify_signed_by_sender(&params)).unwrap();
        assert_eq!(signer, server.certificate());
        transaction.accept(&message).unwrap();
        assert_eq!(matches!(message.body(), PKIBody::error(_)), in_error);
        let issued = issued_certificate(&message, EnrolmentRequest::ir);
        assert!(matches!(issued, Err(CMPError::Rejected)), "{issued:?}");
        let status = rejection(&message).unwrap().unwrap();
        // Its error message has a reason of its own.
        let (bits, text) = match in_error {
            true => (PKIFailureInfo::badRequest, "error processing message"),
            false => (bits, "not today"),
        };
        assert_eq!(status.fail_info.as_ref().unwrap().bits(), bits, "{}", openssl.log());
        assert_eq!(status.text(), Some(text));
    }
}

/// Runs OpenSSL's `cmp` with `arguments`, in which `@name` is the path of `name` in `dir`, against
/// a server of `answer`s here. Returns what it reported, if it succeeded, and what it answered last.
#[cfg(all(feature = "ecdh", feature = "mlkem", feature = "rsa"))]
fn client_of(
    program: &str,
    dir: &ScratchDir,
    arguments: &[&str],
    mut answer: impl FnMut(&[u8]) -> Vec<u8>,
) -> Result<String, String> {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let log = std::fs::File::create(dir.join("client.log")).unwrap();
    let mut client = Command::new(program)
        .args(["cmp", "-server", &format!("127.0.0.1:{port}"), "-keep_alive", "0"])
        .args(["-no_proxy", "127.0.0.1", "-msg_timeout", "20"])
        .args(arguments.iter().map(|argument| match argument.strip_prefix('@') {
            Some(name) => dir.join(name).to_str().unwrap().to_string(),
            None => argument.to_string(),
        }))
        .stdin(Stdio::null())
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .spawn()
        .unwrap();
    let status = loop {
        if let Some(status) = client.try_wait().unwrap() {
            break status;
        }
        let Ok((mut stream, _)) = listener.accept() else {
            std::thread::sleep(std::time::Duration::from_millis(5));
            continue;
        };
        stream.set_nonblocking(false).unwrap();
        stream.set_read_timeout(Some(std::time::Duration::from_secs(20))).unwrap();
        let (mut request, mut octets) = (Vec::new(), [0; 4096]);
        let body = loop {
            let count = stream.read(&mut octets).unwrap();
            assert!(count > 0, "a request cut short");
            request.extend_from_slice(&octets[..count]);
            let Some(end) = request.windows(4).position(|four| four == b"\r\n\r\n") else {
                continue;
            };
            let head = String::from_utf8_lossy(&request[..end]).to_ascii_lowercase();
            let len = head.lines().find_map(|line| line.strip_prefix("content-length:")).unwrap();
            if request.len() == end + 4 + len.trim().parse::<usize>().unwrap() {
                break &request[end + 4..];
            }
        };
        let reply = answer(body);
        let head = format!(
            "HTTP/1.0 200 OK\r\nContent-Type: application/pkixcmp\r\nContent-Length: {}\r\n\r\n",
            reply.len()
        );
        stream.write_all(&[head.as_bytes(), &reply].concat()).unwrap();
    };
    let log = std::fs::read_to_string(dir.join("client.log")).unwrap();
    if status.success() { Ok(log) } else { Err(log) }
}

/// OpenSSL asks for a certificate for a key that cannot sign, decrypts the one that is encrypted
/// here for it, and confirms it by its hash.
#[cfg(all(feature = "ecdh", feature = "mlkem", feature = "rsa"))]
fn openssl_opens_a_certificate<S: Subject>(name: &str, algorithm: &[&str]) {
    use super::cmp_common::null_dn;
    use bouncycastle_pkix::asn1::{Null, SequenceOf};
    use bouncycastle_pkix::cmp::lightweight::single_request;
    use bouncycastle_pkix::cmp::{CertRepMessage, CertResponse};
    use bouncycastle_pkix::crmf::{POPOPrivKey, ProofOfPossession, SubsequentMessage};
    use bouncycastle_pkix::operator::aes::{AESMode, AESOutputEncryptor};
    use bouncycastle_pkix::x509::Certificate;

    let Some(program) = openssl(name) else { return };
    // Before 3.5 it reads an encrypted certificate in the deprecated form alone.
    let version = Command::new(&program).arg("version").output().unwrap().stdout;
    let version = String::from_utf8(version).unwrap();
    let mut numbers = version.split([' ', '.']).skip(1).map_while(|number| number.parse().ok());
    if (numbers.next(), numbers.next()) < (Some(3u32), Some(5)) {
        eprintln!("warning: {} is before 3.5; skipping {name}", version.trim());
        return;
    }
    let ca = Identity::ca("CA");
    let server = Identity::new(&signing("server", b"the server's"), Some(&ca));
    let client = Identity::new(&signing("client", b"the client's"), Some(&ca));
    let dir = ScratchDir::new(&format!("bc-pkix-{name}"));
    let made = Command::new(&program)
        .args(["genpkey", "-quiet", "-out", dir.join("new.key").to_str().unwrap(), "-algorithm"])
        .args(algorithm)
        .status();
    assert!(made.unwrap().success());
    for (file, octets) in [
        ("ca", &ca.certificate),
        ("client", &client.certificate),
        ("client.key", &key_file(&client)),
    ] {
        std::fs::write(dir.join(file), octets).unwrap();
    }
    let mut issued = Vec::new();
    let mut transaction: Option<Transaction> = None;
    let mut confirmed = false;
    #[rustfmt::skip]
    let arguments = [
        "-cmd", "cr", "-cert", "@client", "-key", "@client.key", "-trusted", "@ca",
        "-recipient", "/CN=server", "-newkey", "@new.key", "-subject", "/CN=client",
        "-popo", "2", "-certout", "@new.pem",
    ];
    let result = client_of(&program, &dir, &arguments, |message| {
        let message = PKIMessage::from_der(message).unwrap();
        trusting(&ca, |params| message.verify_signed_by_sender(&params)).unwrap();
        let mut rng = rng();
        let mut out = Vec::new();
        let (server_certificate, responses);
        let body = match message.body() {
            PKIBody::cr(_) => {
                transaction = Some(Transaction::accept_request(&message, &mut rng).unwrap());
                let request = single_request(&message).unwrap();
                let (Some(ProofOfPossession::KeyEncipherment(pop))
                | Some(ProofOfPossession::KeyAgreement(pop))) = &request.popo
                else {
                    panic!("{:?}", request.popo)
                };
                assert!(matches!(pop, POPOPrivKey::SubsequentMessage(SubsequentMessage::encrCert)));
                let spki = request.cert_template().public_key.clone().unwrap();
                issued =
                    Contents { serial: 9, ..Contents::new("client", "CA") }.sign(&spki, &ca.key);
                responses = [CertResponse::accepted_encrypted_vec_backed(
                    Int::small(0),
                    &Certificate::from_der(&issued).unwrap(),
                    AESOutputEncryptor::<32>::new(AESMode::CBC, &mut rng).unwrap(),
                    |builder, rid| S::add(&spki, builder, rid, &mut super::cmp_common::rng()),
                    &mut out,
                )
                .unwrap()];
                PKIBody::cp(CertRepMessage::new(SequenceOf::from_slice(&responses)))
            }
            PKIBody::certConf(statuses) => {
                let transaction = transaction.as_mut().unwrap();
                transaction.accept(&message).unwrap();
                transaction.renew_nonce(&mut rng).unwrap();
                let status = statuses.iter().next().unwrap().unwrap();
                let issued = Certificate::from_der(&issued).unwrap();
                assert_eq!(status.confirms(message.header().pvno, &issued), Ok(true));
                confirmed = true;
                PKIBody::pkiconf(Null)
            }
            other => panic!("{other:?}"),
        };
        server_certificate = [server.certificate()];
        let transaction = transaction.as_ref().unwrap();
        let header = transaction
            .header_for_certificate(Pvno::cmp2021, &server_certificate[0], null_dn())
            .unwrap();
        PKIMessageBuilder::new(header, body)
            .with_extra_certs(&server_certificate)
            .sign(server.signer())
            .unwrap()
    });
    assert!(result.is_ok(), "{}", result.unwrap_err());
    assert!(confirmed, "{}", result.unwrap());
}

#[cfg(all(feature = "ecdh", feature = "mlkem", feature = "rsa"))]
#[test]
fn openssl_opens_a_certificate_for_an_rsa_key() {
    openssl_opens_a_certificate::<RSAKey>("cmp-openssl-rsa", &["RSA"]);
}

#[cfg(all(feature = "ecdh", feature = "mlkem", feature = "rsa"))]
#[test]
fn openssl_opens_a_certificate_for_an_ecdh_key() {
    openssl_opens_a_certificate::<ECKey>(
        "cmp-openssl-ecdh",
        &["EC", "-pkeyopt", "ec_paramgen_curve:P-256"],
    );
}
