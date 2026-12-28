//! TLS 1.3 (RFC 9846). [`client`] is the client and [`server`] the server: a full
//! handshake in which the server authenticates with a certificate, then application data,
//! over buffers the caller gives in [`connection`], with randomness from the RNG the caller
//! passes and with a server's certificates decided on in [`verify`]. Either end may
//! authenticate with ML-DSA (draft-ietf-tls-mldsa-06) as with ECDSA, Ed25519, RSASSA-PSS or
//! SM2 (RFC 8998's sm2sig_sm3).
//! A client may be asked for its certificate in the handshake or, where both
//! configurations have it so, after it (post-handshake authentication, Section 4.7.2).
//! The key exchange is one of [`group`]'s: X25519MLKEM768, x25519, secp256r1 or secp384r1
//! by default, and ML-KEM-512, ML-KEM-768 or ML-KEM-1024 alone (draft-ietf-tls-mlkem-11)
//! where a configuration names it. A client is in the middlebox compatibility mode
//! (RFC 9846 Appendix E.4) unless its configuration turns it off.
//! [`shangmi`] is RFC 8998's profile, TLS_SM4_GCM_SM3 or TLS_SM4_CCM_SM3 over curveSM2
//! under sm2sig_sm3, which a configuration is made for and has nothing else of.
//! It needs no feature: nothing in it allocates. With `std`, `stream` runs a connection
//! over a `std::io` transport as a `Read` and a `Write`.
//!
//! Under it are [`codec`], the presentation language the protocol's messages are written
//! in, [`alert`], the alert protocol, [`record`], the record layer's framing,
//! [`handshake`], the handshake's messages and extensions over the registries in
//! [`codepoint`], [`group`], the key exchange, and under [`hazmat`] the key schedule and
//! the protection of records.
//!
//! # Usage Examples
//! [`client`] and [`server`] each open with a whole connection over a socket: a
//! configuration, the caller's buffers, and the loop of `read_tls`, `process` and
//! `write_tls_out`. `stream` opens with the same two with that loop left to it.
//!
//! # Memory Usage
//! A connection allocates nothing and works in the three buffers of
//! [`connection::ConnectionBuffers`], whose least lengths for a peer are each
//! configuration's `min_buffer_lens`: a CertificateVerify is signed where it is sent from, so the
//! handshake buffer is where an ML-DSA signature's 2420 to 4627 octets go, with the
//! certificates. A record's handshake messages are taken one at a time, so what is read
//! needs room for the messages held together, a peer's Certificate and CertificateVerify,
//! and no more: [`connection::peer_authentication_len`] is that room, and
//! [`connection::RECOMMENDED_HANDSHAKE_LEN`] a length for any peer. As a measure, the
//! least chain there can be, an ML-DSA-87 key with a one-attribute name under an
//! ML-DSA-87 CA, takes 19515 octets for a client and 19577 for a server, each
//! authenticating, and 19447 for a client that does not; a chain with a second CA
//! certificate is some 27 kB.
//!
//! A [`client::ClientConnection`] is 19.0 kB, most of it the room for four key shares,
//! each as large as ML-KEM-1024's private half, and a [`server::ServerConnection`] 2.6 kB.
//! Where `bouncycastle-symmetric` is built with its hardware AES engine (its `asm` feature,
//! which this crate's `asm`, on by default, turns on) they are 19.3 kB and 2.8 kB on AArch64
//! and 19.6 kB and 3.1 kB on x86-64, the AES-GCM keys carrying their GHASH powers and CPU proof.
//! The figures below are peak stack in a release build on x86-64 Linux (rustc
//! 1.97.0-nightly), by `bench_tls_mem_usage` in `mem_usage_benches`, which has the
//! method. Making a client connection generates the key shares in it and writes the
//! ClientHello; the connection the caller is given is 19.0 kB of the figure, and the one
//! `new` builds as much again, within the 24.8 kB of stack it overwrites when it returns
//! so that the copy is not left there:
//!
//! | Key shares offered                              | Peak stack |
//! |-------------------------------------------------|-----------:|
//! | X25519                                          |    44.0 kB |
//! | curveSM2 (RFC 8998's profile)                   |    45.6 kB |
//! | X25519MLKEM768, X25519 (the default)            |    54.4 kB |
//! | ML-KEM-1024, ML-KEM-768, ML-KEM-512, the hybrid |    54.6 kB |
//!
//! With an ML-KEM or X25519MLKEM768 share the peak is in the generation of the deepest of
//! them: ML-KEM-1024's in the last row, the hybrid's in the one above.
//!
//! A whole handshake of the default configuration peaks at this much, the making of the
//! connection included, and so do a full record of application data sent and one
//! received after it. The certificates are P-256 ones, an end entity's and a CA's under
//! a trusted root, validated by [`verify::PKIXServerVerifier`] and
//! [`verify::PKIXClientVerifier`]. The handshake figures vary with what the compiler
//! inlines under thin LTO, by up to 0.4 kB between the two builds measured (rustc 1.100.0 gives
//! 91.1 kB for the client's), and a record's peak is the AEAD's overwriting of the stack it
//! used:
//!
//! | Operation                                                      | Peak stack |
//! |----------------------------------------------------------------|-----------:|
//! | Client handshake                                               |    90.7 kB |
//! | Client handshake, with a certificate of its own                |    90.8 kB |
//! | Server handshake                                               |    28.4 kB |
//! | Server handshake, requiring a client's certificate             |    57.7 kB |
//! | Records, `TLS_AES_128_GCM_SHA256` and `TLS_AES_256_GCM_SHA384` |     3.3 kB |
//! | Records, `TLS_CHACHA20_POLY1305_SHA256`                        |     3.6 kB |
//!
//! # 🚨 Security Considerations 🚨
//! Those of each role are in [`client`] and [`server`], and those of a peer's
//! authentication in [`verify`]. For both roles:
//! - **Only TLS 1.3 is spoken**, with certificates: no earlier version is negotiated, and
//!   there is no external pre-shared key and no early data. A session may be resumed,
//!   with a key exchange of its own, where both configurations ask for it:
//!   [`resumption`] has what that rests on.
//! - **The RNG is the caller's on every call that needs one**, and nothing falls back to
//!   a system one: the key exchange and the signatures are as good as it is.
//! - **A device may do the key exchange and the key schedule** ([`device`]), down to the
//!   traffic secrets, which are in this process whoever derived them.
//! - **A connection's keys are as strong as its key exchange**, capped by the suite's hash
//!   (128 bits under SHA-256 or SM3, 192 under SHA-384) and whatever the
//!   cipher's key length, and a resumed connection's no stronger than the connection its
//!   session came from: `security_strength` reports it. X25519MLKEM768's is the 128 bits
//!   claimed for its secret.
//! - **RFC 8998's suites and group are in no configuration that does not ask for them**,
//!   and one that does negotiates nothing else. Its signature scheme, `sm2sig_sm3`, is
//!   the last of every other configuration's by default: [`shangmi`] has what each rests
//!   on.
//! - **The defaults are not restricted to approved algorithms.** An approved-only (FIPS)
//!   form of them, which would be without `sm2sig_sm3`, is not in this crate.
//! - **An error ends the connection.** Its alert is written if it has one, the keys and
//!   what was read are cleared, and every later call returns the same error.

#![no_std]
#![forbid(unsafe_code)]
#![forbid(missing_docs)]

// The unit tests use `Vec` whatever the features are.
#[cfg(any(feature = "std", test))]
extern crate std;

mod error;

pub mod alert;
pub mod client;
pub mod clock;
pub mod codec;
pub mod codepoint;
pub mod connection;
pub mod device;
pub mod group;
pub mod handshake;
pub mod hazmat;
pub mod record;
pub mod resumption;
pub mod server;
pub mod shangmi;
#[cfg(feature = "std")]
pub mod stream;
mod suite;
pub mod verify;

pub use error::TLSError;
