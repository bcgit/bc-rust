//! A handshake whose key exchange and key schedule a device holds
//! ([`HandshakeDevice`]): a client and a server of this crate over a device that is
//! software behind handles, which derives with HKDF's Extract and its Expand
//! over an [`hkdf_label_out`] alone, counts what it is asked and keeps what it was not
//! asked to release.

mod client_common;
mod server_common;

use bouncycastle_tls::connection::Endpoint;

use bouncycastle_core::key_material::{KeyMaterial, KeyMaterial0, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_digest::hkdf::{self, HKDF, HKDFParams};
use bouncycastle_digest::sha2::{SHA256, SHA384};
use bouncycastle_digest::sm3::SM3;
use bouncycastle_tls::TLSError;
use bouncycastle_tls::client::{ClientConfig, ClientConnection};
use bouncycastle_tls::clock::Clock;
use bouncycastle_tls::codepoint::CipherSuite;
use bouncycastle_tls::connection::ConnectionBuffers;
use bouncycastle_tls::device::{DeviceHandle, HandshakeDevice, SuiteHash};
use bouncycastle_tls::group::{
    AnyClientKeyShare, SharedSecret, SupportedGroup, any_server_share_out,
};
use bouncycastle_tls::handshake::messages::KeyUpdate;
use bouncycastle_tls::hazmat::key_schedule::{MAX_HKDF_LABEL_LEN, hkdf_label_out};
use bouncycastle_tls::server::{ServerConfig, ServerConnection};
use client_common::{HOST, pki, rng, suite_hash};
use server_common::{Held, Seen, shuttle, trusting};
use std::collections::HashMap;
use std::sync::Mutex;

use SupportedGroup as G;

type Secret = KeyMaterial<64>;

/// `HKDF-Extract(salt, ikm)`, with the schedule's "0" for no `ikm`.
fn extract<H: HKDFParams>(salt: &dyn KeyMaterialTrait, ikm: Option<&SharedSecret>) -> Secret {
    let mut hkdf = HKDF::<H>::new();
    hkdf.do_extract_init(salt).unwrap();
    match ikm {
        Some(key) => hkdf.do_extract_update_key(key).unwrap(),
        None => hkdf.do_extract_update_bytes(&[0u8; 64][..H::OUTPUT_LEN]).unwrap(),
    };
    let mut prk = Secret::new();
    hkdf.do_extract_final_out(&mut prk).unwrap();
    prk
}

/// `Transcript-Hash("")` under `H`.
fn empty_hash<H: HKDFParams>() -> Vec<u8> {
    let suite = match H::OUTPUT_LEN {
        48 => CipherSuite::TLS_AES_256_GCM_SHA384,
        _ if H::HKDF_ALG_NAME.contains("SM3") => CipherSuite::TLS_SM4_GCM_SM3,
        _ => CipherSuite::TLS_AES_128_GCM_SHA256,
    };
    suite_hash(suite, &[])
}

/// `HKDF-Expand-Label` as a device does it: HKDF-Expand with the `HkdfLabel` as its info.
fn expand<H: HKDFParams>(secret: &Secret, label: &[u8], context: &[u8], out: &mut [u8]) {
    let mut info = [0u8; MAX_HKDF_LABEL_LEN];
    let n = hkdf_label_out(label, context, out.len() as u16, &mut info).unwrap();
    hkdf::hazmat::expand_bytes_out::<H>(secret, &[&info[..n]], out).unwrap();
}

/// `Derive-Secret(secret, "derived", "")` as the salt of the next Extract.
fn derived<H: HKDFParams>(secret: &Secret) -> Secret {
    let mut salt = [0u8; 64];
    let salt = &mut salt[..H::OUTPUT_LEN];
    expand::<H>(secret, b"derived", &empty_hash::<H>(), salt);
    Secret::from_bytes_as_type(salt, KeyType::MACKey).unwrap()
}

/// The Handshake Secret of a handshake without a pre-shared key.
fn handshake_secret<H: HKDFParams>(shared: &SharedSecret) -> Secret {
    let early = extract::<H>(&KeyMaterial0::new(), None);
    extract::<H>(&derived::<H>(&early), Some(shared))
}

fn main_secret<H: HKDFParams>(handshake: &Secret) -> Secret {
    extract::<H>(&derived::<H>(handshake), None)
}

/// What the device holds under a handle.
enum Entry {
    Key(G, Box<Option<AnyClientKeyShare>>),
    Shared(SharedSecret),
    Handshake(Secret),
}

/// A call to the device.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Call {
    Generate,
    Share,
    ClientAgree,
    ServerAgree,
    Handshake,
    Application,
    Release,
}

#[derive(Default)]
struct State {
    next: u64,
    held: HashMap<u64, Entry>,
    calls: HashMap<Call, usize>,
    /// Every shared secret there has been.
    shared: Vec<Vec<u8>>,
}

/// A device in software: the key shares and the secrets are behind its handles.
struct Device {
    groups: Vec<G>,
    exports: bool,
    /// The call that fails.
    broken: Option<Call>,
    /// The derivation that leaves one of its secrets unwritten.
    silent: Option<Call>,
    state: Mutex<State>,
}

const BROKEN: TLSError = TLSError::KeyExchange("the device failed");

impl Device {
    fn serving(groups: &[G]) -> Self {
        Device {
            groups: groups.to_vec(),
            exports: false,
            broken: None,
            silent: None,
            state: Mutex::default(),
        }
    }

    fn new() -> Self {
        Self::serving(&G::ALL)
    }

    fn call(&self, call: Call) -> Result<std::sync::MutexGuard<'_, State>, TLSError> {
        let mut state = self.state.lock().unwrap();
        *state.calls.entry(call).or_default() += 1;
        if self.broken == Some(call) { Err(BROKEN) } else { Ok(state) }
    }

    fn calls(&self, call: Call) -> usize {
        self.state.lock().unwrap().calls.get(&call).copied().unwrap_or(0)
    }

    /// The handles that have not been released.
    fn held(&self) -> usize {
        self.state.lock().unwrap().held.len()
    }

    fn shared(&self) -> Vec<Vec<u8>> {
        self.state.lock().unwrap().shared.clone()
    }
}

fn hold(state: &mut State, entry: Entry) -> DeviceHandle {
    state.next += 1;
    state.held.insert(state.next, entry);
    DeviceHandle(state.next)
}

fn keep(state: &mut State, shared: SharedSecret) -> DeviceHandle {
    state.shared.push(shared.ref_to_bytes().to_vec());
    hold(state, Entry::Shared(shared))
}

impl HandshakeDevice for Device {
    fn serves(&self, group: G) -> bool {
        self.groups.contains(&group)
    }

    fn exports(&self) -> bool {
        self.exports
    }

    fn generate_key(&self, group: G) -> Result<DeviceHandle, TLSError> {
        let mut state = self.call(Call::Generate)?;
        assert!(self.serves(group));
        let mut key = None;
        AnyClientKeyShare::generate_out(group, &mut rng(), &mut key)?;
        Ok(hold(&mut state, Entry::Key(group, Box::new(key))))
    }

    fn client_share_out(
        &self,
        group: G,
        key: DeviceHandle,
        share: &mut [u8],
    ) -> Result<(), TLSError> {
        let state = self.call(Call::Share)?;
        assert_eq!(share.len(), group.client_share_len());
        let Some(Entry::Key(of, key)) = state.held.get(&key.0) else { panic!("no key") };
        assert_eq!(*of, group);
        key.as_ref().as_ref().unwrap().share_out(share).map(drop)
    }

    fn client_agree(
        &self,
        group: G,
        key: DeviceHandle,
        server_share: &[u8],
    ) -> Result<DeviceHandle, TLSError> {
        let mut state = self.call(Call::ClientAgree)?;
        assert_eq!(server_share.len(), group.server_share_len());
        let Some(Entry::Key(of, key)) = state.held.get_mut(&key.0) else { panic!("no key") };
        assert_eq!(*of, group);
        let mut shared = SharedSecret::default();
        key.take().unwrap().shared_secret_out(group.named_group(), server_share, &mut shared)?;
        Ok(keep(&mut state, shared))
    }

    fn server_agree_out(
        &self,
        group: G,
        client_share: &[u8],
        server_share: &mut [u8],
    ) -> Result<DeviceHandle, TLSError> {
        let mut state = self.call(Call::ServerAgree)?;
        assert!(self.serves(group));
        assert_eq!(server_share.len(), group.server_share_len());
        assert_eq!(client_share.len(), group.client_share_len());
        let mut shared = SharedSecret::default();
        any_server_share_out(group, &mut rng(), client_share, server_share, &mut shared)?;
        Ok(keep(&mut state, shared))
    }

    fn handshake_secrets_out(
        &self,
        hash: SuiteHash,
        shared_secret: DeviceHandle,
        transcript_hash: &[u8],
        client: &mut [u8],
        server: &mut [u8],
    ) -> Result<DeviceHandle, TLSError> {
        fn derive<H: HKDFParams>(
            shared: &SharedSecret,
            hash: &[u8],
            client: &mut [u8],
            server: &mut [u8],
        ) -> Secret {
            let handshake = handshake_secret::<H>(shared);
            expand::<H>(&handshake, b"c hs traffic", hash, client);
            expand::<H>(&handshake, b"s hs traffic", hash, server);
            handshake
        }
        let mut state = self.call(Call::Handshake)?;
        assert_eq!([client.len(), server.len(), transcript_hash.len()], [hash.len(); 3]);
        let Some(Entry::Shared(shared)) = state.held.get(&shared_secret.0) else {
            panic!("no secret")
        };
        let handshake = match hash {
            SuiteHash::SHA256 => derive::<SHA256>(shared, transcript_hash, client, server),
            SuiteHash::SHA384 => derive::<SHA384>(shared, transcript_hash, client, server),
            SuiteHash::SM3 => derive::<SM3>(shared, transcript_hash, client, server),
        };
        if self.silent == Some(Call::Handshake) {
            client.fill(0);
        }
        Ok(hold(&mut state, Entry::Handshake(handshake)))
    }

    fn application_secrets_out(
        &self,
        hash: SuiteHash,
        handshake_secret: DeviceHandle,
        transcript_hash: &[u8],
        client: &mut [u8],
        server: &mut [u8],
        exporter: Option<&mut [u8]>,
    ) -> Result<(), TLSError> {
        fn derive<H: HKDFParams>(
            handshake: &Secret,
            hash: &[u8],
            client: &mut [u8],
            server: &mut [u8],
            exporter: Option<&mut [u8]>,
        ) {
            let main = main_secret::<H>(handshake);
            expand::<H>(&main, b"c ap traffic", hash, client);
            expand::<H>(&main, b"s ap traffic", hash, server);
            if let Some(exporter) = exporter {
                expand::<H>(&main, b"exp master", hash, exporter);
            }
        }
        let state = self.call(Call::Application)?;
        assert_eq!(exporter.is_some(), self.exports);
        let Some(Entry::Handshake(handshake)) = state.held.get(&handshake_secret.0) else {
            panic!("no secret")
        };
        let th = transcript_hash;
        match hash {
            SuiteHash::SHA256 => derive::<SHA256>(handshake, th, client, server, exporter),
            SuiteHash::SHA384 => derive::<SHA384>(handshake, th, client, server, exporter),
            SuiteHash::SM3 => derive::<SM3>(handshake, th, client, server, exporter),
        }
        if self.silent == Some(Call::Application) {
            server.fill(0);
        }
        Ok(())
    }

    fn release(&self, handle: DeviceHandle) {
        let mut state = self.state.lock().unwrap();
        *state.calls.entry(Call::Release).or_default() += 1;
        assert!(state.held.remove(&handle.0).is_some(), "a handle released twice, or never given");
    }
}

/// What a run left: what each end saw, the buffers it used, and what `after` made of the
/// two connections.
struct Run<T> {
    seen: [Seen; 2],
    buffers: Vec<Vec<u8>>,
    after: T,
}

/// A handshake between the two configurations, a line of data each way, and `after`.
fn connect<T>(
    client: &ClientConfig<'_>,
    server: &ServerConfig<'_>,
    after: impl FnOnce(
        &mut ClientConnection<'_, '_>,
        &mut ServerConnection<'_, '_>,
        &mut [Seen; 2],
    ) -> T,
) -> Run<T> {
    let mut buffers: Vec<Vec<u8>> = (0..6).map(|_| vec![0u8; 20000]).collect();
    let mut seen = <[Seen; 2]>::default();
    let after = {
        let [ci, co, ch, si, so, sh] = &mut buffers[..] else { unreachable!() };
        let lend =
            |incoming, outgoing, handshake| ConnectionBuffers { incoming, outgoing, handshake };
        let mut client = ClientConnection::new(client, lend(ci, co, ch), &mut rng()).unwrap();
        let mut server = ServerConnection::new(server, lend(si, so, sh)).unwrap();
        shuttle(&mut client, &mut server, usize::MAX, &mut seen);
        if seen[0].established() && seen[1].established() {
            assert_eq!(
                (client.send(b"to the server"), server.send(b"to the client")),
                (Ok(13), Ok(13))
            );
            shuttle(&mut client, &mut server, usize::MAX, &mut seen);
        }
        after(&mut client, &mut server, &mut seen)
    };
    Run { seen, buffers, after }
}

fn assert_established(seen: &[Seen; 2]) {
    assert_eq!((seen[0].error, seen[1].error), (None, None));
    assert!(seen[0].established() && seen[1].established());
    assert_eq!(
        (&seen[0].data[..], &seen[1].data[..]),
        (&b"to the client"[..], &b"to the server"[..])
    );
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|window| window == needle)
}

const SUITES: [CipherSuite; 3] = [
    CipherSuite::TLS_AES_128_GCM_SHA256,
    CipherSuite::TLS_AES_256_GCM_SHA384,
    CipherSuite::TLS_CHACHA20_POLY1305_SHA256,
];

const GROUPS: [G; 7] = [
    G::X25519MLKEM768,
    G::X25519,
    G::Secp256r1,
    G::Secp384r1,
    G::MLKEM512,
    G::MLKEM768,
    G::MLKEM1024,
];

/// Each end, and both, with a device, under every group and suite: the connection is
/// what one without a device is, of the same strength; each end asked its device for one
/// exchange and the two derivations; nothing is left in a device when the connections
/// are dropped; and no buffer of either end has held the shared secret.
#[test]
fn a_device_does_the_exchange_and_the_schedule_of_either_end() {
    let held = Held::new(&pki().p256);
    let credentials = [held.credential()];
    trusting(|servers| {
        for (group, suite) in GROUPS.into_iter().flat_map(|g| SUITES.map(|s| (g, s))) {
            let (groups, suites) = ([group], [suite]);
            let client = ClientConfig::new(HOST, servers).unwrap();
            let client = client.with_groups(&groups, &groups).unwrap();
            let client = client.with_cipher_suites(&suites).unwrap();
            let server = ServerConfig::new(&credentials).unwrap().with_groups(&groups).unwrap();
            let strengths =
                |c: &mut ClientConnection<'_, '_>, s: &mut ServerConnection<'_, '_>, _: &mut _| {
                    assert_eq!((c.cipher_suite(), c.group()), (Some(suite), Some(group)));
                    (c.security_strength(), s.security_strength())
                };
            let plain = connect(&client, &server, strengths);
            assert_established(&plain.seen);
            assert_ne!(plain.after.0, SecurityStrength::None);
            for (at_client, at_server) in [(true, false), (false, true), (true, true)] {
                let (c_device, s_device) = (Device::new(), Device::new());
                let c = if at_client {
                    client.with_handshake_device(&c_device).unwrap()
                } else {
                    client
                };
                let s = if at_server {
                    server.with_handshake_device(&s_device).unwrap()
                } else {
                    server
                };
                let run = connect(&c, &s, |client, server, seen| {
                    // Nothing waits for the connections to be dropped.
                    assert_eq!((c_device.held(), s_device.held()), (0, 0));
                    strengths(client, server, seen)
                });
                assert_established(&run.seen);
                assert_eq!(run.after, plain.after, "{group:?} {suite:?}");
                let asked =
                    |device: &Device, calls: [Call; 3]| calls.map(|call| device.calls(call));
                let client_calls = [Call::Generate, Call::ClientAgree, Call::ServerAgree];
                let schedule = [Call::Handshake, Call::Application, Call::Release];
                if at_client {
                    assert_eq!(asked(&c_device, client_calls), [1, 1, 0]);
                    assert_eq!(asked(&c_device, schedule), [1, 1, 3]);
                    assert!(c_device.calls(Call::Share) >= 1);
                } else {
                    assert!(c_device.state.lock().unwrap().calls.is_empty());
                }
                if at_server {
                    assert_eq!(asked(&s_device, client_calls), [0, 0, 1]);
                    assert_eq!(asked(&s_device, schedule), [1, 1, 2]);
                } else {
                    assert!(s_device.state.lock().unwrap().calls.is_empty());
                }
                assert_eq!((c_device.held(), s_device.held()), (0, 0));
                let secrets = [c_device.shared(), s_device.shared()].concat();
                assert_eq!(secrets.len(), usize::from(at_client) + usize::from(at_server));
                for secret in &secrets {
                    assert!(run.buffers.iter().all(|buffer| !contains(buffer, secret)));
                    assert!(run.seen.iter().all(|seen| !contains(&seen.wire, secret)));
                }
            }
        }
    });
}

/// A key is changed, by either end and at the other's asking, with no call to a device:
/// the next traffic secret comes of the one that is here.
#[test]
fn a_key_update_asks_nothing_of_a_device() {
    let held = Held::new(&pki().p256);
    let credentials = [held.credential()];
    let (c_device, s_device) = (Device::new(), Device::new());
    trusting(|servers| {
        let client = ClientConfig::new(HOST, servers).unwrap().with_handshake_device(&c_device);
        let server = ServerConfig::new(&credentials).unwrap().with_handshake_device(&s_device);
        let run = connect(&client.unwrap(), &server.unwrap(), |client, server, seen| {
            let before =
                [&c_device, &s_device].map(|device| device.state.lock().unwrap().calls.clone());
            client.update_keys(KeyUpdate::Requested).unwrap();
            shuttle(client, server, usize::MAX, seen);
            server.update_keys(KeyUpdate::Requested).unwrap();
            shuttle(client, server, usize::MAX, seen);
            assert_eq!((client.send(b"again"), server.send(b"again")), (Ok(5), Ok(5)));
            shuttle(client, server, usize::MAX, seen);
            let after =
                [&c_device, &s_device].map(|device| device.state.lock().unwrap().calls.clone());
            assert_eq!(before, after);
        });
        assert_eq!((run.seen[0].error, run.seen[1].error), (None, None));
        assert!(run.seen[0].data.ends_with(b"again") && run.seen[1].data.ends_with(b"again"));
    });
}

/// A HelloRetryRequest has the client's device generate a key for the group it names,
/// the first one released; and a client with several key shares has each of them
/// released at the ServerHello.
#[test]
fn a_device_generates_a_key_for_each_share_and_for_a_retry() {
    let held = Held::new(&pki().p256);
    let credentials = [held.credential()];
    trusting(|servers| {
        let offered = [G::X25519, G::Secp256r1, G::MLKEM768];
        let server = ServerConfig::new(&credentials).unwrap();
        let server = server.with_groups(&[G::MLKEM768]).unwrap();
        for (shares, generated) in [(&offered[..1], 2), (&offered[..2], 3)] {
            let device = Device::new();
            let client = ClientConfig::new(HOST, servers).unwrap();
            let client = client.with_groups(&offered, shares).unwrap();
            let client = client.with_handshake_device(&device).unwrap();
            let run = connect(&client, &server, |client, _, _| {
                assert_eq!(device.held(), 0);
                client.group()
            });
            assert_established(&run.seen);
            assert_eq!(run.after, Some(G::MLKEM768));
            assert_eq!(device.calls(Call::Generate), generated);
            // The second ClientHello has the one share, the first's being released.
            assert_eq!(device.calls(Call::Share), generated);
            assert_eq!(device.calls(Call::ClientAgree), 1);
            assert_eq!(device.held(), 0);
        }
    });
}

/// A group a device does not serve is not offered by a client, nor selected by a server,
/// and a configuration none of whose groups the device serves is refused.
#[test]
fn a_group_a_device_does_not_serve_is_left_out() {
    let held = Held::new(&pki().p256);
    let credentials = [held.credential()];
    trusting(|servers| {
        let narrow = Device::serving(&[G::Secp256r1]);
        // The client's first group is one its device does not serve.
        let client = ClientConfig::new(HOST, servers).unwrap().with_handshake_device(&narrow);
        let server = ServerConfig::new(&credentials).unwrap();
        let run = connect(&client.unwrap(), &server, |client, _, _| client.group());
        assert_established(&run.seen);
        assert_eq!(run.after, Some(G::Secp256r1));
        assert_eq!(narrow.held(), 0);

        // The server's is, and the client offers it first.
        let narrow = Device::serving(&[G::Secp256r1]);
        let client = ClientConfig::new(HOST, servers).unwrap();
        let server = ServerConfig::new(&credentials).unwrap().with_handshake_device(&narrow);
        let run = connect(&client, &server.unwrap(), |client, _, _| client.group());
        assert_established(&run.seen);
        assert_eq!(run.after, Some(G::Secp256r1));

        let none = Device::serving(&[G::MLKEM1024]);
        let refused = TLSError::InvalidInput("the device serves no group of the configuration");
        let client = ClientConfig::new(HOST, servers).unwrap();
        assert_eq!(client.with_handshake_device(&none).err(), Some(refused));
        let server = ServerConfig::new(&credentials).unwrap();
        assert_eq!(server.with_handshake_device(&none).err(), Some(refused));
        // Groups that were changed after the device was given are found out by the
        // connection.
        let narrow = Device::serving(&[G::Secp256r1]);
        let client = client.with_handshake_device(&narrow).unwrap();
        let client = client.with_groups(&[G::X25519], &[G::X25519]).unwrap();
        let mut buffers = [(); 3].map(|()| vec![0u8; 20000]);
        let [incoming, outgoing, handshake] = &mut buffers;
        let buffers = ConnectionBuffers { incoming, outgoing, handshake };
        assert!(matches!(
            ClientConnection::new(&client, buffers, &mut rng()).err(),
            Some(TLSError::KeyExchange(_))
        ));
    });
}

/// A device that fails at any call ends the handshake with the error it gave, and the
/// connection that is dropped leaves nothing in it.
#[test]
fn a_device_that_fails_ends_the_handshake_and_is_left_holding_nothing() {
    let held = Held::new(&pki().p256);
    let credentials = [held.credential()];
    trusting(|servers| {
        let client = ClientConfig::new(HOST, servers).unwrap();
        let server = ServerConfig::new(&credentials).unwrap();
        for call in [Call::Share, Call::ClientAgree, Call::Handshake, Call::Application] {
            let device = Device { broken: Some(call), ..Device::new() };
            let client = client.with_handshake_device(&device).unwrap();
            if call == Call::Share {
                let mut buffers = [(); 3].map(|()| vec![0u8; 20000]);
                let [incoming, outgoing, handshake] = &mut buffers;
                let buffers = ConnectionBuffers { incoming, outgoing, handshake };
                assert_eq!(ClientConnection::new(&client, buffers, &mut rng()).err(), Some(BROKEN));
            } else {
                let run = connect(&client, &server, |_, _, _| ());
                assert_eq!(run.seen[0].error, Some(BROKEN), "{call:?}");
                assert!(run.seen[1].error.is_some());
            }
            assert_eq!(device.held(), 0, "{call:?}");
        }
        for call in [Call::ServerAgree, Call::Handshake, Call::Application] {
            let device = Device { broken: Some(call), ..Device::new() };
            let server = server.with_handshake_device(&device).unwrap();
            let run = connect(&client, &server, |_, _, _| ());
            assert_eq!(run.seen[1].error, Some(BROKEN), "{call:?}");
            assert!(run.seen[0].error.is_some());
            assert_eq!(device.held(), 0, "{call:?}");
        }
        // A key generation that fails is a connection that is not made.
        let device = Device { broken: Some(Call::Generate), ..Device::new() };
        let client = client.with_handshake_device(&device).unwrap();
        let mut buffers = [(); 3].map(|()| vec![0u8; 20000]);
        let [incoming, outgoing, handshake] = &mut buffers;
        let buffers = ConnectionBuffers { incoming, outgoing, handshake };
        assert_eq!(ClientConnection::new(&client, buffers, &mut rng()).err(), Some(BROKEN));
        assert_eq!(device.held(), 0);
    });
}

/// A connection exports keying material if its device gives the exporter secret, and
/// then what the other end exports; without it, it exports nothing.
#[test]
fn a_connection_exports_only_what_its_device_gives() {
    let held = Held::new(&pki().p256);
    let credentials = [held.credential()];
    trusting(|servers| {
        for exports in [false, true] {
            let device = Device { exports, ..Device::new() };
            let client = ClientConfig::new(HOST, servers).unwrap().with_handshake_device(&device);
            let server = ServerConfig::new(&credentials).unwrap();
            let run = connect(&client.unwrap(), &server, |client, server, _| {
                let (mut mine, mut theirs) = (KeyMaterial::<32>::new(), KeyMaterial::<32>::new());
                let mine_len =
                    client.export_keying_material_out(b"label", b"context", 32, &mut mine);
                server.export_keying_material_out(b"label", b"context", 32, &mut theirs).unwrap();
                (mine_len, mine.ref_to_bytes().to_vec() == theirs.ref_to_bytes().to_vec())
            });
            assert_established(&run.seen);
            if exports {
                assert_eq!(run.after, (Ok(32), true));
            } else {
                let refused = "the connection's device gives no exporter secret";
                assert_eq!(run.after.0, Err(TLSError::InvalidInput(refused)));
            }
        }
    });
}

/// A device that says nothing of whether it gives the exporter secret, and is the
/// device in it for everything else.
struct Unsaid<'a>(&'a Device);

impl HandshakeDevice for Unsaid<'_> {
    fn serves(&self, group: G) -> bool {
        self.0.serves(group)
    }

    fn generate_key(&self, group: G) -> Result<DeviceHandle, TLSError> {
        self.0.generate_key(group)
    }

    fn client_share_out(
        &self,
        group: G,
        key: DeviceHandle,
        share: &mut [u8],
    ) -> Result<(), TLSError> {
        self.0.client_share_out(group, key, share)
    }

    fn client_agree(
        &self,
        group: G,
        key: DeviceHandle,
        server_share: &[u8],
    ) -> Result<DeviceHandle, TLSError> {
        self.0.client_agree(group, key, server_share)
    }

    fn server_agree_out(
        &self,
        group: G,
        client_share: &[u8],
        server_share: &mut [u8],
    ) -> Result<DeviceHandle, TLSError> {
        self.0.server_agree_out(group, client_share, server_share)
    }

    fn handshake_secrets_out(
        &self,
        hash: SuiteHash,
        shared_secret: DeviceHandle,
        transcript_hash: &[u8],
        client: &mut [u8],
        server: &mut [u8],
    ) -> Result<DeviceHandle, TLSError> {
        self.0.handshake_secrets_out(hash, shared_secret, transcript_hash, client, server)
    }

    fn application_secrets_out(
        &self,
        hash: SuiteHash,
        handshake_secret: DeviceHandle,
        transcript_hash: &[u8],
        client: &mut [u8],
        server: &mut [u8],
        exporter: Option<&mut [u8]>,
    ) -> Result<(), TLSError> {
        let (th, handshake) = (transcript_hash, handshake_secret);
        self.0.application_secrets_out(hash, handshake, th, client, server, exporter)
    }

    fn release(&self, handle: DeviceHandle) {
        self.0.release(handle);
    }
}

/// A device that does not say it gives the exporter secret is not asked for it, and its
/// connection exports nothing and has no channel binding.
#[test]
fn a_device_is_not_asked_for_an_exporter_secret_it_does_not_say_it_gives() {
    let held = Held::new(&pki().p256);
    let credentials = [held.credential()];
    trusting(|servers| {
        // The device underneath refuses to be asked for a secret it was not made to give.
        let device = Device::new();
        let unsaid = Unsaid(&device);
        let client = ClientConfig::new(HOST, servers).unwrap().with_handshake_device(&unsaid);
        let server = ServerConfig::new(&credentials).unwrap();
        let run = connect(&client.unwrap(), &server, |client, _, _| {
            let mut mine = KeyMaterial::<32>::new();
            let mut binding = [0xA5u8; 32];
            let bound = client.tls_exporter_channel_binding_out(&mut binding);
            assert_eq!(binding, [0; 32]);
            (client.export_keying_material_out(b"label", b"context", 32, &mut mine), bound)
        });
        assert_established(&run.seen);
        let refused = "the connection's device gives no exporter secret";
        let refused = Err(TLSError::InvalidInput(refused));
        assert_eq!(run.after, (refused, refused));
        assert_eq!(device.calls(Call::Application), 1);
    });
}

/// A server whose handshake ends while its flight is still going out, and its device
/// still holds the handshake's secret, has it released then, and not only when the
/// connection is dropped.
#[test]
fn a_server_that_fails_with_its_flight_waiting_releases_what_its_device_holds() {
    use bouncycastle_tls::connection::Status;
    use bouncycastle_tls::server::MIN_OUTGOING_LEN;
    let held = Held::new(&pki().rsa);
    let credentials = [held.credential()];
    let device = Device::new();
    trusting(|servers| {
        let client = ClientConfig::new(HOST, servers).unwrap();
        let server = ServerConfig::new(&credentials).unwrap().with_handshake_device(&device);
        let server = server.unwrap();
        let mut buffers = [(); 6].map(|()| vec![0u8; 20000]);
        // The flight, with its RSA chain, is longer than the server's outgoing buffer.
        buffers[4].truncate(MIN_OUTGOING_LEN);
        let [ci, co, ch, si, so, sh] = &mut buffers;
        let lend =
            |incoming, outgoing, handshake| ConnectionBuffers { incoming, outgoing, handshake };
        let mut client = ClientConnection::new(&client, lend(ci, co, ch), &mut rng()).unwrap();
        let mut server = ServerConnection::new(&server, lend(si, so, sh)).unwrap();
        let mut hello = vec![0u8; 20000];
        let n = client.write_tls_out(&mut hello);
        assert_eq!(server.read_tls(&hello[..n]), n);
        assert_eq!(server.process(&mut rng()), Ok(Status::Progressed));
        assert_eq!(server.process(&mut rng()), Ok(Status::WantsWrite));
        assert_eq!(device.held(), 1);
        assert_eq!(server.end_of_input(), Err(TLSError::Truncated));
        assert_eq!(device.held(), 0);
    });
}

struct Fixed;
impl Clock for Fixed {
    fn unix_millis(&self) -> u64 {
        1_906_502_400_000
    }
}

/// A configuration has a device or sessions, not both, in whichever order they are
/// given: the second is refused where it can be, and the connection where it cannot.
#[test]
fn a_configuration_with_a_device_has_no_resumption_and_gives_no_tickets() {
    let held = Held::new(&pki().p256);
    let credentials = [held.credential()];
    let device = Device::new();
    trusting(|servers| {
        let no_resumption =
            TLSError::InvalidInput("a configuration with a handshake device has no resumption");
        let client = ClientConfig::new(HOST, servers).unwrap();
        assert_eq!(
            client.with_resumption(&Fixed).with_handshake_device(&device).err(),
            Some(no_resumption)
        );
        let late = client.with_handshake_device(&device).unwrap().with_resumption(&Fixed);
        let mut buffers = [(); 3].map(|()| vec![0u8; 20000]);
        let [incoming, outgoing, handshake] = &mut buffers;
        let lent = ConnectionBuffers { incoming, outgoing, handshake };
        assert_eq!(ClientConnection::new(&late, lent, &mut rng()).err(), Some(no_resumption));
        assert_eq!(device.calls(Call::Generate), 0);

        let no_tickets =
            TLSError::InvalidInput("a configuration with a handshake device gives no tickets");
        let protector = server_common::ticket_protector();
        let server = ServerConfig::new(&credentials).unwrap();
        assert_eq!(
            server.with_tickets(&protector, &Fixed).with_handshake_device(&device).err(),
            Some(no_tickets)
        );
        let late = server.with_handshake_device(&device).unwrap().with_tickets(&protector, &Fixed);
        let [incoming, outgoing, handshake] = &mut buffers;
        let lent = ConnectionBuffers { incoming, outgoing, handshake };
        assert_eq!(ServerConnection::new(&late, lent).err(), Some(no_tickets));
    });
}

/// A connection that has failed holds nothing in its device, dropped or not: a client
/// that refuses its server's certificate, and the server its alert reaches.
#[test]
fn a_connection_that_fails_releases_what_its_device_holds() {
    let held = Held::new(&pki().p256);
    let credentials = [held.credential()];
    let (c_device, s_device) = (Device::new(), Device::new());
    trusting(|servers| {
        let client = ClientConfig::new("another.test", servers).unwrap();
        let client = client.with_handshake_device(&c_device).unwrap();
        let server = ServerConfig::new(&credentials).unwrap().with_handshake_device(&s_device);
        let run = connect(&client, &server.unwrap(), |_, _, _| {
            assert_eq!(c_device.calls(Call::Handshake), 1);
            (c_device.held(), s_device.held())
        });
        assert!(run.seen[0].error.is_some() && run.seen[1].error.is_some());
        assert_eq!(run.after, (0, 0));
    });
}

/// A secret a device left unwritten is no secret: the handshake ends.
#[test]
fn a_secret_a_device_did_not_write_ends_the_handshake() {
    let held = Held::new(&pki().p256);
    let credentials = [held.credential()];
    trusting(|servers| {
        for call in [Call::Handshake, Call::Application] {
            let device = Device { silent: Some(call), ..Device::new() };
            let client = ClientConfig::new(HOST, servers).unwrap().with_handshake_device(&device);
            let server = ServerConfig::new(&credentials).unwrap();
            let run = connect(&client.unwrap(), &server, |_, _, _| device.held());
            let all_zero = TLSError::KeySchedule("the secret is all zero");
            assert_eq!(run.seen[0].error, Some(all_zero), "{call:?}");
            assert_eq!(run.after, 0);
        }
    });
}

/// The checks of a peer's key share that are made here are made with a device: its
/// length, at either end, before the device is asked, and at a client that a
/// HelloRetryRequest does not name a group a share was sent for.
#[test]
fn a_peers_share_is_checked_before_a_device_is_asked() {
    use bouncycastle_tls::codepoint::{NamedGroup, ProtocolVersion};
    use client_common::{Server, Tweak, hello_retry_request};
    let held = Held::new(&pki().p256);
    let credentials = [held.credential()];
    trusting(|servers| {
        let suite = CipherSuite::TLS_AES_128_GCM_SHA256;
        let device = Device::new();
        let config = ClientConfig::new(HOST, servers).unwrap();
        let config = config.with_groups(&[G::X25519, G::Secp256r1], &[G::X25519]).unwrap();
        let config = config.with_handshake_device(&device).unwrap();
        fn client<'c, 'b>(
            config: &'c ClientConfig<'c>,
            buffers: &'b mut client_common::Buffers,
        ) -> ClientConnection<'c, 'b> {
            ClientConnection::new(config, buffers.lend(), &mut rng()).unwrap()
        }

        let mut buffers = client_common::Buffers::new();
        let mut connection = client(&config, &mut buffers);
        let hello = client_common::written(&mut connection);
        let mut server = Server::accept(&hello, suite, G::X25519);
        let server_hello = server.server_hello(Tweak::ShareOfWrongLength);
        assert_eq!(
            client_common::give(&mut connection, &server_hello).err(),
            Some(TLSError::IllegalParameter("a server key share of the wrong length"))
        );
        assert_eq!((device.calls(Call::ClientAgree), device.held()), (0, 0));

        let mut buffers = client_common::Buffers::new();
        let mut connection = client(&config, &mut buffers);
        let hello = client_common::written(&mut connection);
        let (request, _) = hello_retry_request(&hello, suite, |e| {
            e.selected_group(NamedGroup::X25519)?;
            e.selected_version(ProtocolVersion::TLS_1_3)
        });
        assert_eq!(
            client_common::give(&mut connection, &request).err(),
            Some(TLSError::IllegalParameter("a group a key share was sent for"))
        );
        assert_eq!((device.calls(Call::Generate), device.held()), (2, 0));

        let device = Device::new();
        let config = ServerConfig::new(&credentials).unwrap().with_handshake_device(&device);
        let config = config.unwrap();
        let mut buffers = client_common::Buffers::new();
        let mut connection = ServerConnection::new(&config, buffers.lend()).unwrap();
        let hello = server_common::Hello {
            shares: Some(vec![NamedGroup::X25519]),
            first_share: Some(vec![1; 31]),
            ..Default::default()
        };
        let record = server_common::Client::new(&hello).hello_record();
        assert_eq!(
            server_common::give(&mut connection, &record).err(),
            Some(TLSError::IllegalParameter("a client key share of the wrong length"))
        );
        assert_eq!((device.calls(Call::ServerAgree), device.held()), (0, 0));
    });
}

/// A server's configuration whose groups were changed, after its device was given, to
/// ones the device serves none of is refused when a connection is made of it.
#[test]
fn a_server_none_of_whose_groups_its_device_serves_makes_no_connection() {
    let held = Held::new(&pki().p256);
    let credentials = [held.credential()];
    let device = Device::serving(&[G::Secp256r1]);
    let config = ServerConfig::new(&credentials).unwrap().with_handshake_device(&device).unwrap();
    let config = config.with_groups(&[G::X25519]).unwrap();
    let mut buffers = client_common::Buffers::new();
    assert_eq!(
        ServerConnection::new(&config, buffers.lend()).err(),
        Some(TLSError::InvalidInput("the device serves no group of the configuration"))
    );
}
