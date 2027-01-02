//! The client against RFC 8448 Section 6, "Client Authentication": the server's records
//! are the trace's, and the client's flight (its Certificate, CertificateVerify and
//! Finished) and its closure are produced to the trace's octets.
//!
//! The trace does not give the client's private key, so the key here hands out the
//! signature the trace's client made, after checking with the certificate's key that it
//! is a signature over what the client asked to have signed. As in the other traces'
//! tests, the trace's ClientHello is put in the place of the client's own.

use crate::connection::Endpoint;

use super::*;
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::operator::PrivateKeyHandle;
use bouncycastle_pkix::x509::{AlgorithmIdentifier, Time, oid};
use core::sync::atomic::{AtomicUsize, Ordering};

/// The handshake messages of a flight.
pub(crate) fn messages(flight: &[u8]) -> Vec<RawMessage<'_>> {
    let (mut rest, mut messages) = (flight, Vec::new());
    while let Ok(handshake::Next::Message { message, rest: after }) =
        handshake::next_message(rest, handshake::MAX_BODY_LEN)
    {
        messages.push(message);
        rest = after;
    }
    assert!(rest.is_empty());
    messages
}

/// The certificate of a Certificate message that has one.
pub(crate) fn only_certificate(message: &RawMessage<'_>) -> Vec<u8> {
    let certificate = Certificate::decode(message.body).unwrap();
    let mut entries = certificate.entries();
    let only = entries.next().unwrap().cert_data.to_vec();
    assert!(entries.next().is_none());
    only
}

/// Checks an RSASSA-PSS signature under SHA-256 with the 1024-bit key of `certificate`.
pub(crate) fn verify_pss(
    certificate: &[u8],
    content: &[u8],
    signature: &[u8],
) -> Result<(), TLSError> {
    let certificate = X509Certificate::from_der(certificate).unwrap();
    let key: RSAPublicKey<TracePSS> = certificate.public_key().unwrap();
    let provider = KeyVerifierProvider::<TracePSS, _, 128>::new(&key);
    let algorithm = <TracePSS as PKIXSignatureAlgorithm<128>>::algorithm_identifier();
    let mut verifier =
        provider.verifier(&algorithm, signature).map_err(|_| TLSError::SignatureMismatch)?;
    verifier.do_update(content);
    verifier.do_verify_final().map_err(|_| TLSError::SignatureMismatch)
}

/// The trace's client key, which the trace does not give: it answers with the signature
/// the trace's client made, if that is one over what it is asked to sign.
struct TraceKey {
    certificate: Vec<u8>,
    signature: Vec<u8>,
    signed: AtomicUsize,
}

impl PrivateKeyHandle for TraceKey {
    fn algorithm(&self) -> AlgorithmIdentifier<'static> {
        AlgorithmIdentifier::new(oid::RSA_ENCRYPTION)
    }

    fn max_signature_len(&self) -> usize {
        self.signature.len()
    }

    fn sign_out(
        &self,
        message: &[u8],
        _algorithm: &AlgorithmIdentifier<'_>,
        _rng: &mut dyn RNG,
        signature: &mut [u8],
    ) -> Result<usize, PKIXError> {
        verify_pss(&self.certificate, message, &self.signature)
            .expect("the trace's signature is not over what the client signs");
        signature[..self.signature.len()].copy_from_slice(&self.signature);
        self.signed.fetch_add(1, Ordering::Relaxed);
        Ok(self.signature.len())
    }
}

/// Trust in the trace's server certificate by pinning it; its CertificateVerify, an ECDSA
/// one over P-256, is checked as any is.
struct PinnedP256 {
    certificate: Vec<u8>,
}

impl ServerCertificateVerifier for PinnedP256 {
    fn supported_schemes(&self) -> &[SignatureScheme] {
        &[SignatureScheme::ECDSA_SECP256R1_SHA256]
    }

    fn verify_certificates(
        &self,
        certificates: &CertificateMessage<'_>,
        _server_name: &ServerName<'_>,
    ) -> Result<(), TLSError> {
        let mut entries = certificates.entries();
        let pinned = entries.next().is_some_and(|entry| entry.cert_data == self.certificate);
        if pinned && entries.next().is_none() { Ok(()) } else { Err(TLSError::UnknownCA) }
    }

    fn verify_signature(
        &self,
        end_entity: &[u8],
        scheme: SignatureScheme,
        content: &[u8],
        signature: &[u8],
    ) -> Result<(), TLSError> {
        let time = || Time::new(2026, 1, 1, 0, 0, 0).unwrap();
        crate::verify::PKIXServerVerifier::new(&[], &time)
            .verify_signature(end_entity, scheme, content, signature)
    }
}

#[test]
fn the_client_authentication_handshake_of_rfc_8448() {
    let server_flight = h(SERVER_FLIGHT);
    let verifier = PinnedP256 { certificate: only_certificate(&messages(&server_flight)[2]) };
    let client_flight = h(CLIENT_FLIGHT);
    let own = messages(&client_flight);
    let key = TraceKey {
        certificate: only_certificate(&own[0]),
        signature: CertificateVerify::decode(own[1].body).unwrap().signature.to_vec(),
        signed: AtomicUsize::new(0),
    };
    let config = ClientConfig::new("server", &verifier)
        .unwrap()
        .with_groups(&[SupportedGroup::X25519], &[SupportedGroup::X25519])
        .unwrap()
        .with_compatibility_mode(false)
        .with_record_size_limit(Some(0x4001))
        .unwrap()
        .with_credential(Credential::new(&key, &key.certificate))
        .unwrap();
    let mut buffers = Buffers { incoming: vec![0; 0x4001 + 21], ..Buffers::new() };
    let hello = h(CLIENT_HELLO);
    let mut seed = hello[6..38].to_vec();
    seed.extend_from_slice(&h(CLIENT_X25519_KEY));
    let mut rng = FixedSeedRNG::new(seed);
    let mut client = ClientConnection::new(&config, buffers.lend(), &mut rng).unwrap();
    written(&mut client);
    client.inner.driver.transcript = Transcript::new(Profile::Standard);
    client.inner.driver.transcript.update(&hello);

    give(&mut client, SERVER_HELLO_RECORD);
    assert_eq!(client.process(&mut rng), Ok(Status::Progressed));
    // EncryptedExtensions, CertificateRequest, Certificate, CertificateVerify and
    // Finished, in one record: the request lists rsa_pss_rsae_sha256 first of the schemes
    // an RSA key signs a CertificateVerify under.
    give(&mut client, SERVER_FLIGHT_RECORD);
    assert_eq!(client.process(&mut rng), Ok(Status::Established));
    assert_eq!(key.signed.load(Ordering::Relaxed), 1);
    assert_eq!(written(&mut client), h(CLIENT_FLIGHT_RECORD));
    let mut exported = KeyMaterial::<40>::default();
    let len = client.export_keying_material_out(b"EXPORTER-test", b"a context", 40, &mut exported);
    assert_eq!(len, Ok(40));
    assert_eq!(exported.ref_to_bytes(), h(EXPORTED));

    client.close().unwrap();
    assert_eq!(written(&mut client), h(CLIENT_ALERT_RECORD));
    give(&mut client, SERVER_ALERT_RECORD);
    assert_eq!(client.process(&mut rng), Ok(Status::PeerClosed));
}

/// `TLS-Exporter("EXPORTER-test", "a context", 40)` from the trace's exporter
/// secret, `052e3979...2958beb2`, by Python's `hmac` and `hashlib`.
const EXPORTED: &str = concat!(
    "549ff8cd8852bfb3059aaed5a723070a1e59225fb7cb01b490676135343e2edb",
    "60f8f235d297b51f",
);

/// The client's x25519 private key.
pub(crate) const CLIENT_X25519_KEY: &str =
    "c040b2bb8f3addd20fd4058c547003a3c6f9c1cd915d5e535c87d8d191aaf071";

/// The ClientHello.
pub(crate) const CLIENT_HELLO: &str = concat!(
    "010000bc03036a472236328b83af40386d3a3e1f1ce624fa4ed89ab865a4ff0f",
    "4144ce3ae2330000061301130313020100008d0000000b000900000673657276",
    "6572ff01000100000a00140012001d0017001800190100010101020103010400",
    "3300260024001d0020089cc2671f738d9a671e5b2e464981d05b76e361aa22ae",
    "a91f1d49ca10a7a362002b0003020304000d0020001e04030503060302030804",
    "0805080604010501060102010402050206020202002d00020101001c00024001",
);

/// The ServerHello's record.
pub(crate) const SERVER_HELLO_RECORD: &str = concat!(
    "160303005a0200005603033b50fdf1c3d572e40e68953e7fff4e2758459c59af",
    "a0582c0ea032874255fe6e00130100002e00330024001d00206c2e50e865919a",
    "6b5a12dfaf918f92b442567b0f89bc54478c6921366658f062002b00020304",
);

/// The server's flight: EncryptedExtensions, CertificateRequest, Certificate, CertificateVerify and Finished.
pub(crate) const SERVER_FLIGHT: &str = concat!(
    "080000240022000a00140012001d00170018001901000101010201030104001c",
    "00024001000000000d000027000024000d0020001e0403050306030203080408",
    "050806040105010601020104020502060202020b00013b000001370001323082",
    "012e3081d5a003020102020107300a06082a8648ce3d04030230133111300f06",
    "0355040313086563647361323536301e170d3136303733303031323430305a17",
    "0d3236303733303031323430305a30133111300f060355040313086563647361",
    "3235363059301306072a8648ce3d020106082a8648ce3d0301070342000408d5",
    "30161575f4cfe7f154ee3448180086001e88431a79ee62ee6e2f83ef38ba61e9",
    "fb37f34e007a7df4d2f5b56d1f04ece45d621f468406f5c3a15158948dd0a31a",
    "301830090603551d1304023000300b0603551d0f040403020780300a06082a86",
    "48ce3d0403020348003045022100df30fd4507f5edd22c1a6ff86db479ca693f",
    "eeca3b71b3f9ef556b2937c0594d022062e2a47250d320fea83c7e2dcb5b76a5",
    "0e0200c09adbd13fee946e513e011d1100000f00004b040300473045022100d7",
    "a4d34bd54f55fee1a89625678c3dd5e5f60dac73ec940c5c7b9304a02084a902",
    "20289f595ed488b9ac689a3d192b1a8bb38f34af7874c059c9806a1f38269353",
    "e81400002093b70cdf4781985b96345caac701b4e750d3042df1a689d8faca81",
    "2251113c11",
);

/// The server's flight, in one record.
pub(crate) const SERVER_FLIGHT_RECORD: &str = concat!(
    "17030302166d0a7ac079b32a94aa68c4e2893e8bd0d3c185f549c236fbbce3d6",
    "47f08f3c94a2bf424d8708883605ad8955f97718b0213dead13dfb23ebb8381d",
    "a582756612bcb5a5d40847719fbe9f179bfae656f3ecfd59a4c0d35132ce418a",
    "7e46f6b6a60622f8a6c06b28d83360163563be9c37f97eb902326924a72b3ed8",
    "c8381277d1581cab9c3715ac2401398467ad7ebfab3d0c3419e750104f7d62c5",
    "027901f2e4cd4ca5b8071eb03d3c732d83215066dfc4d291d4c1ff3b8d7e4298",
    "f677d4d51dea1168d8f16cb27ba40266313a1fedf9e23cc77f765450f9e96f05",
    "d08f3da245b14d4946f07ec81eed6d56f26bd574f0b7f7c7047037c16fce3b23",
    "754e662fad73e2b7213f6af296769c99a1d38e6232e0ec8dc4f84d6aa6f7de38",
    "87be0057862f9018e0ab396705aa4090ab5f2dff6325a557e7320d4effd46bb4",
    "f997d163207cce6665294aa4465541e3fe37ee7350659ea550d6dcb6af3c5188",
    "52c7a14c3cc15bc32b3273bdf1751da184203135b117d300204fb12d58ca9ac3",
    "4b68eca27030832f7a4b46d2a55757f63fe8f6e85ac47469e6198da88a64586b",
    "f23c69590de822263be75fd836847240c48f8c145cd6bd698962e7edc234ebe5",
    "9231351eef8d7652cf3b08ab3af6e5ec74c58a8da34b39f9b0d6c4279a9a1f82",
    "071729e7059dd7f7b95b9433c4684ce1891a6d33432d52eddb0b8cee9181d403",
    "eccc12991f1ad4aa62c36049713a7bb135fdda6661a05a93f8c16f",
);

/// The client's flight: Certificate, CertificateVerify and Finished.
pub(crate) const CLIENT_FLIGHT: &str = concat!(
    "0b0001bf000001bb0001b6308201b23082011ba003020102020101300d06092a",
    "864886f70d01010b05003011310f300d06035504031306636c69656e74301e17",
    "0d3136303733303031323335395a170d3236303733303031323335395a301131",
    "0f300d06035504031306636c69656e7430819f300d06092a864886f70d010101",
    "050003818d0030818902818100c38175e004a68d093f823b9c379d201fbc0bb7",
    "a1c791905e3fbf76847e44e751ebbcd360bd945c81e5222bcc8846d3a8a0f93e",
    "9bf5bebabd92edf1de1ff19021703e7ab6c0901513f97e39b111f09c9348971c",
    "7b211984a754cd45fe095af0ea4236829bccf7a7fe9b2888e78ab477690a5b9e",
    "1ccbe91c6a4a0f97a7e02842010203010001a31a301830090603551d13040230",
    "00300b0603551d0f040403020780300d06092a864886f70d01010b0500038181",
    "001a7a5a018532b022af0767d486160cff2d167a1915d23835b54594916dc680",
    "be5d2e626076c5d52722ebcc775d7d99f980be2fc94d34acf6cc00ba90cbcfb0",
    "608aa1e7e3971ef0c07a41d47ad8345d1f81fe418a1cf41054429fd217bd777d",
    "c1cf08f05df90799c659361e0f1a8ee4ac0f7897420bdbc823da80a2f2ba2308",
    "1c00000f00008408040080186b2223b503a759c35dba0e9721b4b579138d5f0f",
    "5e6ec7feaaf27f3ad7f386c2c7bd7cb2be52fbf5ed8393f406ee79369692ec7a",
    "c695651d858219e672a8eb7b2a677b640b46ab630edc5f3f2f8272b9c0d906f8",
    "1f84ddc5b8c7bcf955c78a3cf99e5016f73e04eb7dfcb28833f13e8f75ec2ff3",
    "581e2f098ad4157fd6d6ad140000209afe2ba2f63a09d229d8a429e5b37ffd9f",
    "cc73bdb5911b82425972aa2892440f",
);

/// The client's flight, in one record.
pub(crate) const CLIENT_FLIGHT_RECORD: &str = concat!(
    "1703030280b46a63934e673841abaf267403bc677f6b6d2a1e2f12bb5f62683b",
    "fe36a82673f06d6287ddd609bcf2f5fd3225923d24af3c76682c180ee571a17c",
    "a4bfbe2f510dc9a0e1fca5cff2cee87d11cb531a6ef90bf5309a6b63bbbc0b88",
    "ea45103a4304091543859fa11ec032ed873444cd5185ead5f6a76420f0f0286a",
    "cef802c8e4788c23275f1b06da600f4a7decd0bc59d7bef10e649ae32690397f",
    "c3d4ed6f30f801d8cd569b71ad4fa05ea7cf2ac2dfa150d220505d4011b34d09",
    "d53853eba61a101e4f8dca47d8171a884b19259a3dd48c5ac141983edc77814d",
    "25e7f66bbbdb9096839266e06561828ecfb27eafd4e9e81a0b96e3bfa42dae5a",
    "d80359b9a6661402c3a2104177030106dbd8f65bb6a0159d512eb13af22a259f",
    "313bd58c2e21fe053d57f2a962b0a4ea682c96f70b79b560136192823b27be6a",
    "2fb7b1c751ccc0e3303615541485b7b307b423332c11efa80b72f9b80a53e53f",
    "7bb38a3af4c59f8008bad0544e5614e688ff57bccd6935f81f447f420c1c1bf4",
    "058818e90bf5dc716ccae42524856df8250bcdbd7af65f82dd53061d024f6d2f",
    "f5c11e3792a9a70e0ee2a3c20a1b968ac391f8f92831135d25242ada2fe241c2",
    "653ec996339dfa12dfae7a3373df88b07ca27aef6dc266a25f13f75c76039c1f",
    "46fd7a53ae6399c999f4b2aee18e480d6d12bfae226bbdc92a6ad50b4d3bac7a",
    "bc3b3651eb5be56f33bf41127b3ca886dc714a50d1490357bd40d9fd6be42209",
    "a4ddb9ebb2987e29f120f05814614d2c79320015b461fe7324447670a1af5f65",
    "caed15b474ab7faa495016adf808e53b94ef54afbb0e0a3a2732ab597f7d5923",
    "c77386aa5124731f8cc73e703b341c175a454939a77ab64313c15cf3fe03c4f3",
    "3842564976",
);

/// The client's close_notify.
pub(crate) const CLIENT_ALERT_RECORD: &str = "1703030013e4ad7d44c29245339d355962c779b89ef44c58";

/// The server's close_notify.
pub(crate) const SERVER_ALERT_RECORD: &str = "17030300131decc5d6e64bba8a6f21b4fd077497da2a90cb";
