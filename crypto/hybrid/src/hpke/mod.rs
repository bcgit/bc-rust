//! Hybrid Public Key Encryption (HPKE), as specified in RFC 9180.
//!
//! This module is HPKE itself, in its four modes: a setup on the recipient's public key gives
//! the sender `enc` and an encryption context, the same setup on the private key gives the
//! recipient its context, and the contexts seal and open the messages of the exchange and
//! export secrets from it (RFC 9180 Sections 5 and 6).
//!
//! The KEM is the key's: every key with the
//! [`EncapsulatingKey`](bouncycastle_core::kem_key::EncapsulatingKey) or
//! [`DecapsulatingKey`](bouncycastle_core::kem_key::DecapsulatingKey) role over `()` whose
//! algorithm is a [`bouncycastle_ec::dhkem::HPKE_KEM`] is an HPKE key: X25519's and X448's
//! (`bouncycastle_ec::x25519`, `bouncycastle_ec::x448`) and the ECC CDH keys over P-256, P-384
//! and P-521 (`bouncycastle_ec::eccdh`), each through `bouncycastle_ec::dhkem`'s generic DHKEM.
//!
//! The Base and PSK modes are [`HPKESender`] and [`HPKERecipient`]. The Auth and AuthPSK modes
//! (RFC 9180 Sections 5.1.3 and 5.1.4), in which the sender also uses a key pair of its own
//! whose public key the recipient holds, are [`HPKEAuthSender`] and [`HPKEAuthRecipient`].
//!
//! # Usage Examples
//!
//! ## Encrypting to a public key
//!
//! The suite is the KEM of the key, here DHKEM(X25519, HKDF-SHA256), and the KDF and AEAD named
//! by the parameters. The contexts seal and open in step; each message has its own nonce,
//! derived from its position.
//!
//! ```
//! use bouncycastle_ec::x25519::X25519PrivateKey;
//! use bouncycastle_symmetric::aes::AES128Key;
//! use bouncycastle_symmetric::modes::GCM;
//! use bouncycastle_core::key_material::KeyMaterial;
//! use bouncycastle_hybrid::hpke::{HPKEParams, NT};
//! use bouncycastle_hybrid::prelude::*;
//! use bouncycastle_rng::HashDRBG_SHA512;
//! use bouncycastle_digest::sha2::SHA256;
//!
//! let mut rng = HashDRBG_SHA512::new_from_os();
//! let (pk_r, sk_r) = X25519PrivateKey::generate(&mut rng).unwrap();
//! let params = HPKEParams::<SHA256, AES128Key<GCM>>::new(b"application info");
//!
//! // The sender: `enc` goes to the recipient with the ciphertexts.
//! let (enc, mut sender) = pk_r.setup_sender(&mut rng, params)?;
//! let mut ct = [0u8; 5 + NT];
//! sender.seal_out(b"aad", b"hello", &mut ct)?;
//!
//! // The recipient, with the same parameters.
//! let mut recipient = sk_r.setup_recipient(&enc, params)?;
//! let mut pt = [0u8; 5 + NT];
//! let n = recipient.open_out(b"aad", &ct, &mut pt)?;
//! assert_eq!(&pt[..n], b"hello");
//!
//! // Both sides can export secrets bound to the exchange.
//! let (mut a, mut b) = (KeyMaterial::<32>::new(), KeyMaterial::<32>::new());
//! sender.export_out(b"exporter context", &mut a);
//! recipient.export_out(b"exporter context", &mut b);
//! assert_eq!(a.ref_to_bytes(), b.ref_to_bytes());
//! # Ok::<(), bouncycastle_hybrid::hpke::HPKEError>(())
//! ```
//!
//! To authenticate the sender by its key pair, the setups are
//! `pk_r.setup_auth_sender(&mut rng, &sk_s, params)` and
//! `sk_r.setup_auth_recipient(&enc, &pk_s, params)`.
//! With a pre-shared key the parameters are `params.with_psk(PSK::new(&psk, b"psk id")?)` on
//! both sides. A single message needs no context: `pk_r.seal_out(..)` and `sk_r.open_out(..)`
//! are a setup and one message, and `send_export_out` and `receive_export_out` a setup and one
//! export, for which the AEAD can be [`ExportOnly`].
//!
//! With the crate's `fips` feature every setup passes the FIPS 140-3 module-wide gate, and a
//! context stops at its next step once the module has failed; see [the crate docs](crate#features).
//! HPKE is not an approved service of the module, whatever its suite.
//!
//! # Memory Usage
//!
//! Nothing here allocates, and there are no lookup tables of this module's own. An
//! [`HPKEContext`] holds the AEAD's key object, a 12-byte base nonce, the sequence number
//! and the exporter secret.
//!
//! Peak stack usage in bytes for DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-128-GCM, as the
//! deepest frame chain from the `mem_usage_benches` hpke harness's `measure` wrapper down, the
//! wrapper's own frame included (release build, x86-64, rustc 1.97.0-nightly). The setups
//! include the KEM operation; the figures for the DHKEM alone are in
//! `bouncycastle_ec::x25519`'s and `bouncycastle_ec::eccdh`'s Memory Usage tables.
//!
//! | Operation              | Stack |
//! |------------------------|-------|
//! | `setup_sender`         | 8,056 |
//! | `setup_recipient`      | 7,128 |
//! | `setup_auth_sender`    | 7,384 |
//! | `setup_auth_recipient` | 7,064 |
//! | `seal_out`             | 960   |
//! | `open_out`             | 1,008 |
//! | `export_out`           | 4,768 |
//!
//! # 🚨 Security Considerations 🚨
//!
//! * **The Base mode does not authenticate the sender.** Anyone with the recipient's public key
//!   can send; the PSK mode shows the sender held the pre-shared key, and nothing more.
//! * **The Auth modes authenticate a key pair, and only while the recipient's key is safe.** A
//!   message that opens was sealed by a holder of the sender's private key or of the
//!   recipient's own: whoever has the recipient's private key can forge messages from any
//!   sender to it (key-compromise impersonation, RFC 9180 Sections 4.1 and 9.1.1). The sender's
//!   identity is its public key and nothing else; bind any other identifier through `info`
//!   (Section 5.1.3).
//! * **A pre-shared key must be a key, not a password** (RFC 9180 Section 9.5): HKDF does not
//!   slow a dictionary attack. [`PSK`] requires 32 bytes credited with 256 bits.
//! * **Messages open only in the order they were sealed**, and a context is for one direction
//!   (Section 9.8); a reply needs its own setup, or keys exported from this one.
//! * **The plaintext's length is not hidden** (Section 9.7.6): a ciphertext is 16 bytes longer.
//! * **There is no forward secrecy against the recipient's compromise** (Section 9.7.4): its
//!   private key opens every exchange ever made to it.
//! * **`info` and the PSK identifier are not secret** and are not sent by HPKE; both sides must
//!   already agree on them.
//! * **A context is returned by value** from its setup, a move that does not wipe where it was
//!   built; the context itself wipes its key, nonce and exporter secret when dropped.

mod scheme;

pub use scheme::*;
