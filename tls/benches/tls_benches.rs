//! A handshake between this crate's client and server, joined in memory, and the record
//! protection of each cipher suite. A handshake is both ends' work, with the making of
//! the two connections, the client's key shares among it, and the validation of the
//! server's certificates; the primitives are benchmarked on their own in their crates.

#[path = "../tests/client_common/mod.rs"]
mod client_common;
#[path = "../tests/server_common/mod.rs"]
mod server_common;

use bouncycastle_tls::connection::Endpoint;

use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::symmetric_key::{
    AEADInPlaceDecryptionKey, AEADInPlaceEncryptionKey, FromKeyMaterial,
};
use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_pkix::certpath::TrustAnchor;
use bouncycastle_pkix::operator::{AnyPrivateKey, Credential};
use bouncycastle_pkix::pkcs::algorithms::ExportablePrivateKey;
use bouncycastle_pkix::x509::Certificate as X509Certificate;
use bouncycastle_pqc::mldsa::MLDSA65PrivateKey;
use bouncycastle_symmetric::aes::{AES128Key, AES256Key};
use bouncycastle_symmetric::chacha20_poly1305_aead::ChaCha20Poly1305Key;
use bouncycastle_symmetric::modes::GCM;
use bouncycastle_tls::client::{ClientConfig, ClientConnection};
use bouncycastle_tls::connection::{ConnectionBuffers, RECOMMENDED_HANDSHAKE_LEN};
use bouncycastle_tls::group::SupportedGroup;
use bouncycastle_tls::hazmat::record::{NONCE_LEN, RecordOpener, RecordSealer, TAG_LEN};
use bouncycastle_tls::record::{ContentType, HEADER_LEN, MAX_FRAGMENT_LEN};
use bouncycastle_tls::resumption::ClientSession;
use bouncycastle_tls::server::{ServerConfig, ServerConnection};
use bouncycastle_tls::verify::PKIXServerVerifier;
use client_common::{HOST, LEAF, issue, now, pki, rng};
use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use server_common::{Clock, Seen, shuttle, ticket_protector};
use std::hint::black_box;

/// A credential as an application holds one: the key out of its `PrivateKeyInfo`, and the
/// chain as one run of DER.
struct Held {
    key: Box<AnyPrivateKey>,
    chain: Vec<u8>,
}

impl Held {
    fn new(key: &impl ExportablePrivateKey, chain: &[Vec<u8>]) -> Self {
        let mut scratch = vec![0u8; 16384];
        let info = key.to_private_key_info(&mut scratch).unwrap();
        let key = Box::new(AnyPrivateKey::from_private_key_info(&info).unwrap());
        Held { key, chain: chain.concat() }
    }

    fn credential(&self) -> Credential<'_> {
        Credential::new(&*self.key, &self.chain)
    }
}

/// The tests' ECDSA P-256 credential, under their P-256 CA.
fn p256() -> Held {
    let credential = &pki().p256;
    let client_common::LeafKey::P256(key) = &credential.key else { unreachable!() };
    Held::new(key, &credential.chain)
}

/// An ML-DSA-65 credential under the same CA.
fn mldsa65() -> Held {
    let (pk, sk) = MLDSA65PrivateKey::generate(&mut rng()).unwrap();
    Held::new(&sk, &[issue("ca", &pki().ca_key, "leaf", &pk, LEAF), pki().ca.clone()])
}

/// The three buffers of each end.
struct Buffers([Vec<u8>; 6]);

impl Buffers {
    fn new() -> Self {
        let lens = [17000, 17000, RECOMMENDED_HANDSHAKE_LEN];
        Buffers(core::array::from_fn(|i| vec![0u8; lens[i % 3]]))
    }

    fn lend(&mut self) -> [ConnectionBuffers<'_>; 2] {
        let [ci, co, ch, si, so, sh] = &mut self.0;
        [
            ConnectionBuffers { incoming: ci, outgoing: co, handshake: ch },
            ConnectionBuffers { incoming: si, outgoing: so, handshake: sh },
        ]
    }
}

/// One handshake of the two configurations to its end, the client offering `session` if
/// there is one: the record of a session the server gave, if it gave any.
fn handshake(
    client: &ClientConfig<'_>,
    server: &ServerConfig<'_>,
    session: Option<&[u8]>,
    buffers: &mut Buffers,
) -> Option<Vec<u8>> {
    let [client_buffers, server_buffers] = buffers.lend();
    let session = session.map(|record| ClientSession::from_bytes(record).unwrap());
    let mut client = match &session {
        Some(session) => {
            ClientConnection::new_resuming(client, client_buffers, &mut rng(), session)
        }
        None => ClientConnection::new(client, client_buffers, &mut rng()),
    }
    .unwrap();
    let mut server = ServerConnection::new(server, server_buffers).unwrap();
    let mut seen = <[Seen; 2]>::default();
    shuttle(&mut client, &mut server, usize::MAX, &mut seen);
    assert!(seen[0].established() && seen[1].established());
    assert_eq!(client.is_resumed(), session.is_some());
    let mut record = vec![0u8; 1024];
    let len = client.session_out(&mut record).unwrap();
    record.truncate(len);
    (len != 0).then_some(record)
}

fn bench_handshakes(c: &mut Criterion) {
    let root = X509Certificate::from_der(&pki().root).unwrap();
    let anchors = [TrustAnchor::from_certificate(&root)];
    let verifier = PKIXServerVerifier::new(&anchors, &now);
    let mut buffers = Buffers::new();
    let x25519 = [SupportedGroup::X25519];

    let mut group = c.benchmark_group("Handshake");
    for (name, held) in [("ECDSA-P256", p256()), ("ML-DSA-65", mldsa65())] {
        let credentials = [held.credential()];
        let server = ServerConfig::new(&credentials).unwrap();
        let client = ClientConfig::new(HOST, &verifier).unwrap();
        group.bench_function(format!("X25519MLKEM768/{name}"), |b| {
            b.iter(|| black_box(handshake(&client, &server, None, &mut buffers)))
        });
    }

    let held = p256();
    let credentials = [held.credential()];
    let server = ServerConfig::new(&credentials).unwrap();
    let client = ClientConfig::new(HOST, &verifier).unwrap().with_groups(&x25519, &x25519).unwrap();
    group.bench_function("X25519/ECDSA-P256", |b| {
        b.iter(|| black_box(handshake(&client, &server, None, &mut buffers)))
    });

    // A resumed handshake: no certificates and no signature, with a key exchange of its
    // own. The one session is offered each time, which this server's protector allows.
    let (protector, clock) = (ticket_protector(), Clock::at(1_800_000_000_000));
    let server = ServerConfig::new(&credentials).unwrap().with_tickets(&protector, &clock);
    let client = ClientConfig::new(HOST, &verifier).unwrap().with_resumption(&clock);
    let session = handshake(&client, &server, None, &mut buffers).unwrap();
    group.bench_function("X25519MLKEM768/resumed", |b| {
        b.iter(|| black_box(handshake(&client, &server, Some(&session), &mut buffers)))
    });
    group.finish();
}

/// A full record of application data sealed, and sealed and opened: an opener opens each
/// record once, in step with the sealer.
fn bench_records<K, const KEY_LEN: usize>(c: &mut Criterion, suite: &str)
where
    K: FromKeyMaterial<KEY_LEN>
        + AEADInPlaceEncryptionKey<KEY_LEN, NONCE_LEN, TAG_LEN>
        + AEADInPlaceDecryptionKey<KEY_LEN, NONCE_LEN, TAG_LEN>,
{
    let key = || {
        let key = KeyMaterial::<KEY_LEN>::from_bytes_as_type(
            &[0x42; KEY_LEN],
            KeyType::SymmetricCipherKey,
        )
        .unwrap();
        K::from_key_material(&key).unwrap()
    };
    let iv = [0x24u8; NONCE_LEN];
    let content = vec![0x5Au8; MAX_FRAGMENT_LEN];
    let mut record = vec![0u8; HEADER_LEN + MAX_FRAGMENT_LEN + 1 + TAG_LEN];

    let mut group = c.benchmark_group("Record");
    group.throughput(Throughput::Bytes(MAX_FRAGMENT_LEN as u64));
    let mut sealer = RecordSealer::new(key(), &iv);
    group.bench_function(format!("{suite}/seal"), |b| {
        b.iter(|| {
            black_box(sealer.seal_out(ContentType::ApplicationData, &content, 0, &mut record))
        })
    });
    let (mut sealer, mut opener) = (RecordSealer::new(key(), &iv), RecordOpener::new(key(), &iv));
    group.bench_function(format!("{suite}/seal+open"), |b| {
        b.iter(|| {
            sealer.seal_out(ContentType::ApplicationData, &content, 0, &mut record).unwrap();
            black_box(opener.open_inplace(&mut record))
        })
    });
    group.finish();
}

fn benches(c: &mut Criterion) {
    bench_handshakes(c);
    bench_records::<AES128Key<GCM>, 16>(c, "TLS_AES_128_GCM_SHA256");
    bench_records::<AES256Key<GCM>, 32>(c, "TLS_AES_256_GCM_SHA384");
    bench_records::<ChaCha20Poly1305Key, 32>(c, "TLS_CHACHA20_POLY1305_SHA256");
}

criterion_group!(tls_benches, benches);
criterion_main!(tls_benches);
