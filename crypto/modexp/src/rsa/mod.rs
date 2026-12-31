//! RSA digital signatures, RSASSA-PKCS1-v1_5 and RSASSA-PSS (RFC 8017 §8), the RSASVE
//! key-encapsulation mechanism (NIST SP 800-56B Rev. 2 §7.2.1) and RSAES-OAEP key transport
//! (RFC 8017 §7.1, SP 800-56B Rev. 2 §7.2.2), built on
//! [`bouncycastle_utils`]'s constant-time limb arithmetic ([`bouncycastle_utils::nat`],
//! [`bouncycastle_utils::montgomery`]) rather than a dedicated bignum type, for the same
//! constant-time reasoning that motivates `bouncycastle-ec`'s custom-curve arithmetic: a modular
//! exponentiation over a secret exponent has to run in the same time regardless of the exponent's
//! value, which needs limbs of a fixed width known at compile time.
//!
//! # Scope
//!
//! Signature schemes, plus RSASVE as a KEM ([`RSASVE`]; see below) and RSAES-OAEP for
//! transporting keys ([`RSAES_OAEP`]). There is no RSAES-PKCS1-v1_5 encryption, and OAEP's
//! plaintext is always a key, not a message. A modulus size is a marker type at the
//! module root, [`RSA2048`], [`RSA3072`], [`RSA4096`] and [`RSA8192`], which implement
//! [`size::RSASize`] (the size's lengths and limb types) and [`size::RSASigningSize`] (key
//! generation, the signing roles and the key-establishment roles); [`RSA1024`] and [`RSA1536`]
//! implement `RSASize` only, so a private key, `keygen`, every signing-role impl and every
//! key-establishment role, encapsulation and key transport toward a public key included, are
//! absent for them at compile time rather than refused at run time: they verify signatures.
//!
//! The schemes are generic over the size and the hash: [`RSASSA_PKCS1_v1_5<K, H>`](rsassa_pkcs1_v1_5::RSASSA_PKCS1_v1_5),
//! [`RSASSA_PSS<K, H, P>`](rsassa_pss::RSASSA_PSS) with its parameters `P` (the mask and the
//! salt length: [`Conventional`] unless spelled, what
//! [`PSSHash`] says the hash is conventionally paired with, MGF1 for SHA-2
//! and SHA-3 and the XOF itself for SHAKE under RFC 8702; [`MGF1`] and
//! [`NoSalt`] for the rest), named by scheme and hash
//! (`RSASSA-PSS-SHA256`) at the lesser of the modulus's and the hash's strength. A key is a
//! key for one of them: [`RSAPublicKey<A>`](keys::RSAPublicKey) and
//! [`RSAPrivateKey<A>`](keys::RSAPrivateKey) wrap the key material,
//! [`RSAPublicComponents<K>`](keys::RSAPublicComponents) and
//! [`RSAPrivateComponents<K>`](keys::RSAPrivateComponents), for the algorithm `A` their type
//! names, so `sk.sign(..)` and `pk.verify(..)` resolve from the key and a PSS key cannot sign
//! PKCS#1 v1.5, SP 800-57 Part 1 Rev. 5's one scheme per key pair in the type system, as the
//! ECDSA keys carry their curve and hash. The roles of [`bouncycastle_core::signature_key`] are
//! implemented once over the algorithm traits ([`RSASignatureAlgorithm`] and its signing halves):
//! [`SigningKey`](bouncycastle_core::signature_key::SigningKey) for the PSS schemes (a fresh
//! salt from the caller's RNG per signer),
//! [`DeterministicSigningKey`](bouncycastle_core::signature_key::DeterministicSigningKey) for
//! RSASSA-PKCS1-v1_5, and [`VerifyingKey`](bouncycastle_core::signature_key::VerifyingKey) for
//! all; one-shot or streaming, the same API shape as this workspace's ECDSA, SM2 and ML-DSA
//! modules. The key types implement
//! [`PrivateKey`](bouncycastle_core::traits::PrivateKey)/[`PublicKey`](bouncycastle_core::traits::PublicKey),
//! the bytes carrying no scheme, so a key file is decoded under the key type it is for. A
//! signing size generates a pair for one algorithm from the key type
//! (`RSAPrivateKey::<RSASSA_PSS<RSA2048, SHA256>>::generate(&mut rng)`, FIPS 186-5 Appendix A.1.3,
//! in [`keygen`]), the hash spelled at the call; [`RSASigningSize::keygen`]
//! gives the components, which `key::<A>()` turns into a key. The module also exposes the
//! `*_from_hash` entry points that take the message hash rather than the message, for a caller
//! that already holds the digest.
//!
//! The size modules [`rsa_1024`] through [`rsa_8192`] are aliases over the markers
//! (`rsa_2048::RSA2048_PSS_SHA256` is `RSASSA_PSS<RSA2048, SHA256>`, `SIG_LEN` is
//! `RSA2048::K_LEN`), for code that works at one size; a key at one size is
//! `RSAPrivateKey<rsa_2048::RSA2048_PSS_SHA256>`.
//!
//! RSASVE (SP 800-56B Rev. 2 §7.2.1; BC FIPS Java's `FipsRSA.KTS_SVE`, JCA `RSA-KAS-KEM`;
//! OpenSSL's `"RSASVE"` KEM operation) is [`RSASVE<K>`](rsasve::RSASVE) over the same markers.
//! It implements [`bouncycastle_core`]'s
//! [`KEMEncapsulator`](bouncycastle_core::traits::KEMEncapsulator)/[`KEMDecapsulator`](bouncycastle_core::traits::KEMDecapsulator)
//! over its own key types ([`RSAKEMPublicKey<K>`](RSAKEMPublicKey) and
//! [`RSAKEMPrivateKey<K>`](RSAKEMPrivateKey)), which are kept apart from the signing
//! key types; see [`RSAKEMPublicKey`]'s `# Key separation`. Key generation is
//! `RSAKEMPrivateKey::<RSA2048>::generate(&mut rng)`, the same FIPS 186-5
//! generator the signature keys use. Over `RawSharedSecret` the shared secret is RSASVE's raw secret value
//! `Z`, the full modulus length, which is not a derived key; over
//! [`KDFParams`](bouncycastle_core::kdf_params::KDFParams) naming an HKDF description, the
//! same keys run [`RSASVE_HKDF<K, H>`](rsasve_kdf::RSASVE_HKDF) (`RSASVE-2048-HKDF-SHA256` and
//! so on) and hand out HKDF-Hash(salt, Z, info) at the length the parameters name, the
//! description readable by a key held in a token that runs both steps inside the device.
//!
//! # Usage Examples
//!
//! RSA-2048 with SHA-256 through the `bouncycastle_core` key role traits, spelled with the
//! [`rsa_2048`] aliases, the way code written against those traits (and this workspace's CLI)
//! uses every signature scheme. The key names its scheme, so the calls name nothing:
//!
//! ```
//! use bouncycastle_modexp::rsa::RSASSA_PKCS1_v1_5;
//! use bouncycastle_rng::HashDRBG_SHA512;
//! use bouncycastle_modexp::prelude::*;
//! use bouncycastle_modexp::rsa::{RSAPrivateKey, RSAPublicKey};
//! use bouncycastle_modexp::rsa::rsa_2048::{RSA2048_PKCS1_v1_5_SHA256, RSA2048_PSS_SHA256};
//! # // A genuine RSA-2048 keypair (Wycheproof rsa_pkcs1_2048_sig_gen_test.json's first SHA-256
//! # // group; `tests/rsa_rsa_2048_pkcs1_v1_5_tests.rs` has the full, sourced provenance). A fresh
//! # // pair comes from `RSAPrivateKey::<RSASSA_PKCS1_v1_5<RSA2048, SHA256>>::generate(&mut rng)?`
//! # // instead -- a few seconds of Miller-Rabin in a debug build, so this example uses a fixed one.
//! # const P: [u64; 16] = [0x0ea36cfb3a5b18f1, 0x48a6e65332119129, 0x110ad9e7b48a1c93, 0x569156b90113e2e9, 0xe79813a575cfad9c, 0x69d659d143ec6f17, 0xe81e6bab5ddaa783, 0xbff1c5b80a69f788, 0x978f6c35814f50ee, 0xe6a289ad4cfbf78f, 0x34d5681e5809d415, 0xbb028bda42eeb5d2, 0x41c56e4de086b0d5, 0x58b8d1e24f3b55d0, 0xfb5248247d98cb7d, 0xdc431050f782e894];
//! # const Q: [u64; 16] = [0x669f140cfbc20f25, 0xb97bb03677207d95, 0xfd4e06f3ed7299d4, 0x160f90536abc9492, 0xf5b131f39098f7bc, 0xae8d72c57088d7ab, 0x89b94fbde542aba9, 0x3d3f9880ec47d5e0, 0x1378a6868af3b7a0, 0x5544070beb057c94, 0x16611debc472fac4, 0xe500ffb79f5b8868, 0x308a5e32196603b2, 0xea5fb19eb4eabc38, 0x122273ae3222b598, 0xbd1a81e7977f9898];
//! # const D_P: [u64; 16] = [0x209f33f09515d7c1, 0xb4a9b37656917205, 0x276933bb07e4efb9, 0x8c14019808e00414, 0x289f96da220711e5, 0xfbbd2923d31532fe, 0xc06b414e61c0e1e7, 0x4c23c4588488961d, 0x4dc48ae34514759c, 0x9c786961ae3e2c35, 0x497e8d9c650688e0, 0x18bf08472612dbe5, 0x8885fb161870ee12, 0xf21d7c1479d99d47, 0x9121d91952ffd1c7, 0xa94b528b28f29159];
//! # const D_Q: [u64; 16] = [0xf7597ffb68011d8d, 0x7b3cc538c4bab8c9, 0xa8fa480a81a925af, 0x6d6ede7251a383bf, 0x8a63f788ce3a0f85, 0x0b920502eb478bc9, 0x7e37e755edfe70d9, 0x9cf9948422a16555, 0x0d6d9ea1f2ef71fd, 0xf7efa32ea0cb6e00, 0x0629b114ca7f780f, 0xcf51176359654348, 0x540cdcbd4ad35435, 0x31c02ff1a2bc437c, 0xff2503df78bafed5, 0x3af0e72a933aef09];
//! # const Q_INV: [u64; 16] = [0x552fe4bfce945f7b, 0x67e50c999c67247b, 0xfb54ef17be3b2853, 0x241f5921b5ad3983, 0x02de5eccd143cf31, 0x74e45f6fcc60f216, 0xafa5428a74f12708, 0x88d42294b6a2759b, 0xe923e1097c0c562f, 0xc968b48a91c38b5b, 0x933e85179c0320b0, 0x7993d0445f758d51, 0x9bfc042ee0924b1b, 0x41f956d90fa8a793, 0xee7a87b6483a66ee, 0x2640fbfbcfefb163];
//! let sk = RSAPrivateKey::<RSA2048_PKCS1_v1_5_SHA256>::from_crt_components(&P, &Q, &D_P, &D_Q, &Q_INV, 0x10001)?;
//! let pk = RSAPublicKey::<RSA2048_PKCS1_v1_5_SHA256>::new(sk.n(), sk.e())?;
//! let mut rng = HashDRBG_SHA512::new_from_os();
//!
//! // One-shot. RSA takes no context: `ctx` is `()`.
//! // PKCS#1 v1.5 draws nothing, so it is the deterministic role.
//! let signature = sk.sign_deterministic(b"the message to sign", ())?;
//! pk.verify(b"the message to sign", (), &signature)?;
//!
//! // Streaming: the message arrives in chunks and is hashed as it goes.
//! let mut signer = sk.create_signer_deterministic(())?;
//! signer.do_update(b"the message ");
//! signer.do_update(b"to sign");
//! let streamed = signer.do_final()?;
//! assert_eq!(streamed, signature); // PKCS#1 v1.5 is deterministic
//!
//! let mut verifier = pk.create_verifier(())?;
//! verifier.do_update(b"the message to sign");
//! verifier.do_verify_final(&streamed)?;
//!
//! // `verify` takes a `&[u8]`: a signature of the wrong length is rejected for its length
//! // (RFC 8017 §8.2.2 step 1), one over a different message as invalid.
//! assert!(pk.verify(b"the message to sign", (), &signature[1..]).is_err());
//! assert!(pk.verify(b"a different message", (), &signature).is_err());
//!
//! // The same material as an RSASSA-PSS key is another key: a key is for one scheme, and the
//! // components are what the two share. PSS draws its salt from the RNG handed to the signer,
//! // so two signatures differ.
//! let sk_pss = sk.components().key::<RSA2048_PSS_SHA256>();
//! let pk_pss = pk.components().key::<RSA2048_PSS_SHA256>();
//! let sig_a = sk_pss.sign(b"the message to sign", (), &mut rng)?;
//! let sig_b = sk_pss.sign(b"the message to sign", (), &mut rng)?;
//! assert_ne!(sig_a, sig_b);
//! pk_pss.verify(b"the message to sign", (), &sig_a)?;
//! pk_pss.verify(b"the message to sign", (), &sig_b)?;
//!
//! // A known-answer test replaces the drawn salt with the published one through `set_salt`,
//! // which makes the signature a function of the key and message alone.
//! let mut signer = sk_pss.create_signer((), &mut rng)?;
//! signer.set_salt([0x42u8; 32]);
//! signer.do_update(b"the message to sign");
//! let sig_d = signer.do_final()?;
//! let mut signer = sk_pss.create_signer((), &mut rng)?;
//! signer.set_salt([0x42u8; 32]);
//! signer.do_update(b"the message to sign");
//! assert_eq!(signer.do_final()?, sig_d);
//! pk_pss.verify(b"the message to sign", (), &sig_d)?;
//!
//! // Keys round-trip through the traits' raw fixed-width encoding (see [`RSAPublicComponents`]'s `# Encoding`); the
//! // bytes carry no scheme, so they are decoded under the key type they are for.
//! let pk_again = RSAPublicKey::<RSA2048_PKCS1_v1_5_SHA256>::from_bytes(&pk.encode())?;
//! assert_eq!(pk_again, pk);
//! let sk_again = RSAPrivateKey::<RSA2048_PKCS1_v1_5_SHA256>::from_bytes(&sk.encode())?;
//! assert_eq!(sk_again, sk);
//! # Ok::<(), bouncycastle_core::errors::SignatureError>(())
//! ```
//!
//! RSA-1024 verification, the other major usage pattern: no private key, and so no signing role,
//! exists for this size at all (see `# Scope` above), only `VerifyingKey` on a key typed with
//! the scheme it checks, for signatures produced
//! elsewhere -- here, one of Wycheproof's own genuine `rsa_pkcs1_1024_sig_gen_test.json`
//! signatures (`tests/rsa_rsa_1024_tests.rs` has the full, sourced provenance):
//!
//! ```
//! use bouncycastle_core::signature_key::{OneShotVerifyingKey, VerifyingKey};
//! use bouncycastle_modexp::rsa::RSAPublicKey;
//! use bouncycastle_modexp::rsa::rsa_1024::RSA1024_PKCS1_v1_5_SHA256;
//! # const N: [u64; 16] = [0xd00343468eaacfbf, 0xb7c7044cc202dcca, 0x9686f30f478db649, 0x5179b54951fff6aa, 0xbabb14f550d5d0dd, 0x5405db7c5c8f4cf6, 0x9816e2eda41fd7b9, 0xb31b6abd805bace9, 0xb909dd0f4c6014f2, 0x9c8a5810b6d05990, 0x40760d1f23fe9250, 0x90adb011a919575a, 0x45e48572113cab28, 0xcb9ca9ec12000fc8, 0x91b4fcaf62a14595, 0xac9048a7a4f560af];
//! let sig = bouncycastle_core::hex::decode("41339884a9b3940e8488d666bb158063c6a2a2717cae7f564834a876fcbf7098ecf3acbfabf37d38a8e6127b1e313744f1f896e165efdaea0b2e7673867842b9e94db0868ed9a92bcdcb370a4e20ff275c82595e4400a8b9e9f12482f014846b48216f321266ae6ae6338dbcdc41b711e483e6e3e728772e7f9f5ef95c30196b").unwrap();
//! let msg = [0u8; 20]; // Wycheproof's own genuine message for this signature.
//! let pk = RSAPublicKey::<RSA1024_PKCS1_v1_5_SHA256>::new(&N, 0x10001)?;
//! pk.verify(&msg, (), &sig)?;
//! # Ok::<(), bouncycastle_core::errors::SignatureError>(())
//! ```
//!
//! RSASVE through the `bouncycastle_core` KEM roles on the key types ([`rsa_2048::RSA2048_SVE`] is the
//! algorithm they name). The shared secret is
//! the raw `Z`, which goes through a KDF, as SP 800-56B's KAS1/KAS2 schemes require, before it is
//! used as a key:
//!
//! ```
//! use bouncycastle_core::kdf_params::RawSharedSecret;
//! use bouncycastle_core::key_material::KeyMaterialTrait;
//! use bouncycastle_core::kem_key::{DecapsulatingKey, EncapsulatingKey};
//! use bouncycastle_core::traits::KDF;
//! use bouncycastle_modexp::rsa::rsa_2048::{RSA2048KEMPrivateKey, RSA2048KEMPublicKey, CT_LEN};
//! use bouncycastle_rng::DefaultRNG;
//! # const P: [u64; 16] = [0x0ea36cfb3a5b18f1, 0x48a6e65332119129, 0x110ad9e7b48a1c93, 0x569156b90113e2e9, 0xe79813a575cfad9c, 0x69d659d143ec6f17, 0xe81e6bab5ddaa783, 0xbff1c5b80a69f788, 0x978f6c35814f50ee, 0xe6a289ad4cfbf78f, 0x34d5681e5809d415, 0xbb028bda42eeb5d2, 0x41c56e4de086b0d5, 0x58b8d1e24f3b55d0, 0xfb5248247d98cb7d, 0xdc431050f782e894];
//! # const Q: [u64; 16] = [0x669f140cfbc20f25, 0xb97bb03677207d95, 0xfd4e06f3ed7299d4, 0x160f90536abc9492, 0xf5b131f39098f7bc, 0xae8d72c57088d7ab, 0x89b94fbde542aba9, 0x3d3f9880ec47d5e0, 0x1378a6868af3b7a0, 0x5544070beb057c94, 0x16611debc472fac4, 0xe500ffb79f5b8868, 0x308a5e32196603b2, 0xea5fb19eb4eabc38, 0x122273ae3222b598, 0xbd1a81e7977f9898];
//! # const D_P: [u64; 16] = [0x209f33f09515d7c1, 0xb4a9b37656917205, 0x276933bb07e4efb9, 0x8c14019808e00414, 0x289f96da220711e5, 0xfbbd2923d31532fe, 0xc06b414e61c0e1e7, 0x4c23c4588488961d, 0x4dc48ae34514759c, 0x9c786961ae3e2c35, 0x497e8d9c650688e0, 0x18bf08472612dbe5, 0x8885fb161870ee12, 0xf21d7c1479d99d47, 0x9121d91952ffd1c7, 0xa94b528b28f29159];
//! # const D_Q: [u64; 16] = [0xf7597ffb68011d8d, 0x7b3cc538c4bab8c9, 0xa8fa480a81a925af, 0x6d6ede7251a383bf, 0x8a63f788ce3a0f85, 0x0b920502eb478bc9, 0x7e37e755edfe70d9, 0x9cf9948422a16555, 0x0d6d9ea1f2ef71fd, 0xf7efa32ea0cb6e00, 0x0629b114ca7f780f, 0xcf51176359654348, 0x540cdcbd4ad35435, 0x31c02ff1a2bc437c, 0xff2503df78bafed5, 0x3af0e72a933aef09];
//! # const Q_INV: [u64; 16] = [0x552fe4bfce945f7b, 0x67e50c999c67247b, 0xfb54ef17be3b2853, 0x241f5921b5ad3983, 0x02de5eccd143cf31, 0x74e45f6fcc60f216, 0xafa5428a74f12708, 0x88d42294b6a2759b, 0xe923e1097c0c562f, 0xc968b48a91c38b5b, 0x933e85179c0320b0, 0x7993d0445f758d51, 0x9bfc042ee0924b1b, 0x41f956d90fa8a793, 0xee7a87b6483a66ee, 0x2640fbfbcfefb163];
//! // The same key material as above, as key-establishment keys. A fresh pair comes from
//! // `RSA2048KEMPrivateKey::generate(&mut rng)?` instead.
//! let sk = RSA2048KEMPrivateKey::from_crt_components(&P, &Q, &D_P, &D_Q, &Q_INV, 65537)?;
//! let pk = RSA2048KEMPublicKey::new(sk.n(), sk.e())?;
//!
//! // The encapsulating party: a fresh secret value Z and its ciphertext C = z^e mod n.
//! let (ct, z) = pk.encaps(&mut DefaultRNG::default(), RawSharedSecret)?;
//! assert_eq!(ct.len(), CT_LEN);
//!
//! // The private-key holder recovers the same Z from C.
//! let z_again = sk.decaps(&ct, RawSharedSecret)?;
//! assert_eq!(z_again, z);
//!
//! // Z is a shared secret, not a key: derive the key actually used, here with HKDF-SHA-256
//! // (SP 800-56C Rev. 2's two-step method), binding in whatever context the protocol defines.
//! let key = bouncycastle_digest::hkdf::HKDF_SHA256::default()
//!     .derive_key::<32>(&z, b"example protocol v1")
//!     .expect("HKDF accepts any non-empty input key");
//! assert_eq!(key.key_len(), 32);
//!
//! // Or let the keys do it: over `KDFParams` naming the HKDF's description (its salt, absent
//! // here) and the info, the same keys run RSASVE-2048-HKDF-SHA256 and hand out that key.
//! use bouncycastle_core::kdf_params::{KDFParams, KeyLen};
//! use bouncycastle_digest::hkdf::HKDFDescription;
//! use bouncycastle_digest::sha2::SHA256;
//! let hkdf = HKDFDescription::<SHA256>::new();
//! let params = KDFParams::new(&hkdf, b"example protocol v1", KeyLen::<32>);
//! let (ct, key_a) = pk.encaps(&mut DefaultRNG::default(), params)?;
//! let key_b = sk.decaps(&ct, params)?;
//! assert_eq!(key_a, key_b);
//! assert_eq!(key_a.security_strength(), bouncycastle_core::security_strength::SecurityStrength::_112bit);
//!
//! // A ciphertext outside (1, n - 1) is an error (SP 800-56B §7.1.2.3); a wrong length is a
//! // type error, since the ciphertext is a `[u8; CT_LEN]`.
//! assert!(sk.decaps(&[0u8; CT_LEN], RawSharedSecret).is_err());
//!
//! // RSAES-OAEP on the same keys, selected by its parameters: the label hash, MGF1's hash
//! // (the same unless spelled), the label, and the length of the key to transport. As a KEM
//! // the key is drawn here (KTS-OAEP-basic, SP 800-56B §9.2.3)...
//! use bouncycastle_modexp::rsa::OAEPParams;
//! let oaep = OAEPParams::<SHA256>::new(b"example label");
//! let (ct, key_a) = pk.encaps(&mut DefaultRNG::default(), oaep)?;
//! assert_eq!(sk.decaps(&ct, oaep)?, key_a);
//!
//! // ...and through the key-transport roles the caller supplies it, as CMS and JOSE do.
//! use bouncycastle_core::key_transport_key::{KeyTransportDecryptingKey, KeyTransportEncryptingKey};
//! let ct = pk.transport(&mut DefaultRNG::default(), oaep, &key_a).expect("a 32-byte key fits");
//! // What comes back is bytes in a `Secret`, untyped: the recipient cannot know how they were made.
//! let key_c = sk.recover::<32>(&ct, oaep).expect("the ciphertext is ours, and its key 32 bytes");
//! assert_eq!(&key_c[..], key_a.ref_to_bytes());
//! # Ok::<(), bouncycastle_core::errors::KEMError>(())
//! ```
//!
//! RSASSA-PSS-SHAKE128/256 (RFC 8702 §3.2.1: [`rsa_2048::RSA2048_PSS_SHAKE128`],
//! [`rsa_3072::RSA3072_PSS_SHAKE128`], [`rsa_4096::RSA4096_PSS_SHAKE256`], per §5's recommended
//! pairing) have exactly the shape of `RSA2048_PSS_SHA256` above, `set_salt` included -- see
//! [`rsa_2048`]'s own docs rather than a second, near-identical example here.
//!
//! # Status
//!
//! [`modexp`] (constant-time modular exponentiation over a runtime-supplied modulus), the CRT key types
//! ([`RSAPrivateComponents`], [`RSAPrivateKey`]), the CRT-based RSASP1/RSAVP1 primitives (crate-private, in `rsa_core`),
//! RSASSA-PKCS1-v1_5 ([`RSASSA_PKCS1_v1_5`]), and RSASSA-PSS ([`RSASSA_PSS`]) are implemented,
//! with SHA-256, SHA-384, and SHA-512 wired up at 2048/3072/4096/8192 (both directions), and
//! RSASSA-PKCS1-v1_5 alone at 1024 (SHA-256, SHA-384) and 1536 (verification only, per `# Scope`
//! above), and validated against genuine vectors: Wycheproof for every size except 8192, which
//! it has no key material for at all (cross-checked against BC Java instead); see
//! `tests/rsa_rsa_<size>_tests.rs` for the specifics at each size. Every pairing is an instantiation of the generic
//! schemes the key types' `SigningKey` / `DeterministicSigningKey` / `VerifyingKey` roles name
//! (see `# Scope`), exercised through `bouncycastle_core_test_framework`'s shared signature
//! conformance suite at each size.
//!
//! RSASSA-PSS-SHAKE128 and RSASSA-PSS-SHAKE256 (RFC 8702 §3.2.1 -- SHAKE128/SHAKE256 used
//! natively as both the message hash and the mask generation function, in place of a hash+MGF1
//! split) are the same marker, `RSASSA_PSS<K, SHAKE128>`, under the [`Conventional`]
//! parameters [`PSSHash`] gives a SHAKE, wired up for the pairings RFC 8702
//! §5 recommends: SHAKE128 with RSA-2048/3072 ([`rsa_2048`],
//! [`rsa_3072`]) and SHAKE256 with RSA-4096 ([`rsa_4096`]), each validated against its own
//! genuine Wycheproof `rsa_pss_*_shake*_test.json` vectors. The spelled parameters, another
//! MGF1 hash or salt length ([`MGF1`]) and no salt
//! ([`NoSalt`]), are validated against Wycheproof's
//! `rsa_pss_2048_sha512_mgf1sha256_32_params` and `rsa_pss_2048_sha256_mgf1_0` files.
//!
//! RSASVE ([`RSASVE`]) is implemented at 2048/3072/4096/8192, and with its secret value derived
//! through HKDF over any HMAC hash ([`RSASVE_HKDF`]). It is validated against NIST
//! ACVP-Server's KAS-IFC-SSC (KAS1 at 2048, KAS2 at 3072, both directions) and SP 800-56B RSADP
//! (CRT keys at 2048/3072/4096, out-of-range ciphertexts included) vectors, and against OpenSSL
//! 3.0's `"RSASVE"` KEM operation at every size, 8192 included. See `tests/rsa_rsasve_tests.rs` for
//! the sources.
//!
//! # Memory Usage
//!
//! | Key Object       | PK size on disk | PK size in memory | SK size on disk | SK size in memory |
//! |-------------------|------------------|--------------------|------------------|--------------------|
//! | RSA-1024 (verify-only) | 136        | 136                | --               | --                 |
//! | RSA-1536 (verify-only) | 200        | 200                | --               | --                 |
//! | RSA-2048          | 264              | 264                | 648              | 904                |
//! | RSA-3072          | 392              | 392                | 968              | 1352               |
//! | RSA-4096          | 520              | 520                | 1288             | 1800               |
//! | RSA-8192          | 1032             | 1032               | 2568             | 3592               |
//!
//! The RSASVE key types (`RSAKEMPublicKey<K>`/`RSAKEMPrivateKey<K>`) have the same encodings
//! and the same in-memory sizes as the signature key types above: each wraps one. An RSASVE
//! ciphertext and shared secret are each `nLen` bytes, the same as a signature (256/384/512/1024
//! at 2048/3072/4096/8192).
//!
//! Peak stack usage of an operation on a key the caller already holds, as measured by
//! `bench_rsa_mem_usage` under valgrind massif (`main` calling the one bench; release build,
//! x86-64, rustc 1.97 nightly; the method is in `mem_usage_benches/src/measure.rs`). An
//! encapsulation's figure includes the draw from the caller's RNG, here the default DRBG, and
//! is of the by-value `encaps`, which holds the ciphertext twice, where it builds it and where
//! it returns it: `encaps_out` is the low-stack form. The `validate` row is measured on a
//! key-establishment key and is a signature key's too, both being one function over the modulus.
//!
//! | Operation                  | RSA-2048 | RSA-8192 |
//! |----------------------------|----------|----------|
//! | PKCS#1 v1.5 sign (SHA-256) | 12384    | 41936    |
//! | RSASVE encaps              | 7712     | 23824    |
//! | RSASVE decaps              | 11616    | 39264    |
//! | OAEP encaps (SHA-256)      | 7552     | 25200    |
//! | OAEP decaps (SHA-256)      | 11408    | 37520    |
//! | Public key `validate`      | 8528     | 27088    |
//!
//! All values are in bytes. "On disk" is the `PublicKey`/`PrivateKey` raw layout
//! ([`keys::RSAPublicComponents`]'s and [`keys::RSAPrivateComponents`]'s `# Encoding`: `n || e`,
//! and `p || q || dP || dQ || qInv || e` respectively); "in memory" is `core::mem::size_of`. A
//! signature is the same size as the modulus itself (`K::K_LEN`: 128/192/256/384/512/1024 for
//! 1024/1536/2048/3072/4096/8192). These numbers are produced by `mem_usage_benches`'
//! `bench_rsa_mem_usage` binary's `print_key_sizes()`; that binary is also the stack-usage
//! measurement harness (see its own doc comment for the `valgrind`/`massif` invocation) -- only
//! one representative (scheme, hash) pairing is profiled there per modulus size, since stack
//! usage is dominated by the modulus's own limb count, not by which hash or scheme fed into
//! RSASP1/RSAVP1's modular exponentiation. A `SignatureSigner` / `SignatureVerifier` worker
//! borrows its key for its lifetime and holds the hash state beside it.
//!
//! # The `fips` feature
//!
//! RSA is inside the boundary of the FIPS 140-3 module of `bouncycastle-fips`. With the crate's
//! off-by-default `fips` cargo feature its services are behind one of two gates:
//!
//! * **Signatures wait for the RSA self-test**, `rsa::self_test`: a known-answer test of
//!   RSASSA-PKCS1-v1_5 signing and verifying at 2048 bits with SHA-256 (FIPS 140-3 IG 10.3.A
//!   Resolution 10), which the first signature made or verified runs if nothing has. That is every
//!   signer, verifier, one-shot and `*_from_hash` function and PSS's encodings, of both schemes and
//!   whatever the size and the hash. Waiting for it does not make a signature an approved service:
//!   those are the ones over SHA-2, SHA-3 and, for PSS, SHAKE, which `bouncycastle_fips::approved`
//!   names, and RSA-1024 and RSA-1536 are approved only to verify, as legacy use.
//! * **Key generation waits for it too**, by every route and for both key types, and each new pair
//!   passes a pair-wise consistency test (IG 10.3.A Additional Comment 1) before it is returned: a
//!   signature under the new private key that verifies under the new public key, which serves a
//!   signature pair and a key-establishment one alike. If it fails, the private key is
//!   zeroized, the call returns `SignatureError::ConsistencyCheckFailed`
//!   (`KEMError::ConsistencyCheckFailed` for a KEM key), and the module enters the error state. A
//!   key decoded or made from its numbers is not tested.
//! * **Key validation waits for it too**, of a key pair ([`RSAPrivateComponents::validate`], and
//!   [`RSAKEMPrivateKey::validate`]) and of a received public key ([`RSAKEMPublicKey::validate`],
//!   and [`RSAPublicComponents::validate`] for a signature key). Of a key-establishment key, by
//!   the owner or by the recipient, it is part of an approved key agreement's shared secret
//!   computation (IG D.F, Scenario 1); of a signature key it is the same tests behind the same
//!   gate. A public key's runs where a [`ValidatedRSAPublicKey`] or a
//!   [`ValidatedRSAKEMPublicKey`] is made of a key from elsewhere, and nowhere else unasked.
//! * **RSAES-OAEP waits for it too**: the making of an encapsulator or a decapsulator, and so their
//!   one-shots, and the transport and recovery of a key. It needs no known answer of its own, as
//!   its encryption and decryption run the exponentiations that signatures verify and sign with (IG
//!   D.G, "The SP 800-56Brev2 Self-Tests"); the hash of the label and the one under MGF1 pass their
//!   own gates. It is an approved service over the SHA-2 hashes and not over SHA-1. SP 800-56B Rev.
//!   2 §6.4.1.1 step 3 asks the owner of a key pair to have it validated before its first use,
//!   which is [`RSAKEMPrivateKey::validate`]; [`RSAKEMPrivateKey::generate_validated`] generates a
//!   pair and validates it, as `bouncycastle_fips::approved` does.
//! * **RSASVE waits for it too**, raw and with HKDF: the making of an encapsulator or a
//!   decapsulator, and so their one-shots. It runs the same two exponentiations, and needs no known
//!   answer of its own (IG D.F, Scenario 1, "The applicable self-tests"); HKDF passes its own gate.
//!   What is approved is the shared secret computation (KAS-IFC-SSC), and HKDF as a KDF, not a key
//!   encapsulation mechanism (IG D.S Additional Comment 7) nor the whole of KAS1, whose key
//!   derivation takes a nonce from the party that decapsulates (SP 800-56B Rev. 2 §8.2.2): a
//!   protocol that runs KAS1 puts it in HKDF's `info`, and nothing here asks for it.
//! * **The rest passes the module-wide gate** (`bouncycastle_digest::integrity::module_gate`): the
//!   making and encoding of a private key and the bare exponentiations. They have no self-test
//!   of their own yet and are not approved services.
//!
//! With the feature **a key signs only with a public exponent above 2^16** (FIPS 186-5 Section 5.4
//! (e)). After its gate, whatever makes a signer or a signature refuses a private key with a
//! smaller `e`, with `KeyMaterialError::WeakKey` and before anything is drawn. Such a key is still
//! made, decoded and encoded, and its public key still verifies the signatures that exist under it.
//! Key generation uses 65537 alone, and an `e` of 2^64 or more is no key in any build, `e` being a
//! `u64`. Key-pair validation ([`validate`](RSAPrivateComponents::validate)) refuses an `e` below
//! 65537 with the feature too. Without it a key signs, and a key pair validates, under any odd `e`
//! from 3.
//!
//! Neither lets anything run in the module's error state nor, in a program built with
//! `--cfg bouncycastle_fips_integrity`, unless the software integrity test has passed, which the
//! first use runs if nothing has. The gate's answer comes ahead of any
//! error the arguments would get, and an output buffer is left zeroized. Without the feature none
//! of this is compiled.
//!
//! * **Refused as an error**, `SelfTestNotPassed` of [`SignatureError`], [`KEMError`] or
//!   [`KeyTransportError`]: key generation of both key types, [`keygen::keygen_from_rng`] and
//!   [`keygen::is_probable_prime`]; the making of a private key from its components or primes,
//!   [`validate`](RSAPrivateComponents::validate) on it and on a public key of either kind, and
//!   so a public key's validating constructors, once the decoding, the exponent's bound and the
//!   trial division they share with the plain constructors, which come first and are not gated,
//!   have passed;
//!   [`private_exponent_be_out`](RSAPrivateComponents::private_exponent_be_out) and
//!   [`check_private_exponent_be`](RSAPrivateComponents::check_private_exponent_be); making a
//!   signer, a verifier, an encapsulator or a decapsulator, and so every one-shot; the
//!   `*_from_hash` functions; PSS's `emsa_encode`; and OAEP's `transport_out` and `recover`.
//!   A private key's `from_bytes` refuses with a [`KeyDecodingError`] that says so.
//! * **Refused by a panic** that names the service, there being no `Result`: a private key's
//!   `encode` and `encode_out`, [`modexp::mod_pow`] and [`modexp::mod_pow_public_exponent`], and
//!   PSS's `emsa_verify`.
//! * **A worker made before the module failed** stops at its next step: `do_update` and
//!   `set_salt` panic, and a signer's or verifier's final, `encaps_out` and `decaps_out` return
//!   `SelfTestNotPassed`.
//! * **The hashes have gates of their own**, SHA-1, SHA-2 and SHA-3 a self-test each. One that
//!   fails its self-test when an RSA operation is the first to use it panics there, as the hash
//!   does wherever it is used, or, under HKDF, is the KEM's `SelfTestNotPassed`. A program that
//!   calls `bouncycastle_fips::power_on_self_tests()` at startup has that failure as an `Err`
//!   first.
//! * **Not gated**, since no cryptographic output comes of it: a public key made, decoded,
//!   encoded or read from its private key; a key cloned, compared, formatted or given another
//!   algorithm; a length or a name; EMSA-PKCS1-v1_5's encoding of a hash the caller computed; and
//!   the rest of [`modexp`]'s arithmetic, over values that are not key objects.
//!
//! [`SignatureError`]: bouncycastle_core::errors::SignatureError
//! [`KEMError`]: bouncycastle_core::errors::KEMError
//! [`KeyTransportError`]: bouncycastle_core::errors::KeyTransportError
//! [`KeyDecodingError`]: bouncycastle_core::errors::KeyDecodingError
//!
//! # 🚨 Security Considerations 🚨
//!
//! - **RSASP1 (private-key signing) is not blinded against its input.** [`modexp`]'s `mod_pow` is
//!   constant-time in the *exponent* (the CRT exponents `dP`/`dQ`), which defeats a pure timing
//!   attack, but neither it nor `rsa_core::rsasp1` multiplies the message by a random blinding
//!   factor before exponentiating and removes it afterward. An attacker able to mount a
//!   chosen-message physical side-channel attack (power or cache analysis, not just wall-clock
//!   timing) against many signatures under the same key may still be able to recover information
//!   about `p`/`q`/`dP`/`dQ`, per Kocher (1996) and Boneh & Brumley (2003) -- see [`modexp`]'s own
//!   docs for the exact boundary of what is and is not covered.
//! - **The result of every private-key operation is checked before it is released.** A
//!   signature, a decapsulated secret value or a decrypted OAEP message is computed by the CRT
//!   from two half-size exponentiations; were one of them wrong, through a fault in the
//!   computation or an imported key with a composite factor, the result would be right modulo
//!   one prime at most, and such a value must not leave the library. So the private key carries `e`, and the result `y` of
//!   `x^d mod n` is returned only if `y^e mod n` is `x` again; otherwise signing fails with
//!   `SignatureError::ComputationFault` and decapsulation or decryption with its one failure
//!   error, and the result is wiped. The check costs one public exponentiation per operation.
//!   It does not detect a fault that leaves the result correct, and it is not blinding.
//! - **Private-key operations wipe the stack they used.** Signing, decapsulation and decryption,
//!   and the construction, decoding, encoding, cloning and generation of a private key, run in
//!   a frame of their own whose stack is overwritten afterwards, because values derived from
//!   the key pass through locals, return slots and spilled registers that no `Secret` names.
//!   The wipes are sized by measurement for an optimised build on x86-64: an unoptimised
//!   build's larger frames are not covered, and no test in the crate can see a wipe fall
//!   short, which is what `dev_scripts/check_rsa_stack.sh` searches the stack for.
//!   `keygen::is_probable_prime` wipes likewise; the bare [`modexp`] functions are building
//!   blocks and do not.
//! - **A key the caller moves is the caller's to wipe.** Taking a private key out of the
//!   `Result` a constructor or key generation returns (`unwrap`, `?`, `Ok(key)`, `Box::new`) is
//!   such a move, and leaves the key's components in the caller's own frame; no public
//!   constructor builds a key in place. The same holds for the bytes `encode` returns and the
//!   key `clone` returns: the copy the caller holds is the caller's to wipe. A caller for whom that matters borrows the key from
//!   the `Result` (`as_ref`) and lets the `Result` drop where it was returned, which left
//!   nothing behind in the builds measured.
//! - **Imported keys are not validated for primality.** [`keys::RSAPrivateKey::from_crt_components`]
//!   and decoding check that `p`/`q` are odd and distinct, that `dP`/`dQ`/`qInv` are in range,
//!   that `n = p * q` has exactly the size's bit length (as the public key's constructor checks
//!   of its `n`: a modulus whose top bit is clear is refused, at every size), and that the
//!   components and `e` belong together (RFC 8017 §3.2's three congruences, in constant time).
//!   They do not test `p` and `q` for primality, and a composite `p` or `q` can pass the result
//!   check above on some inputs. [`keys::RSAPrivateComponents::validate`] is SP 800-56B Rev. 2
//!   §6.4.1.4.3's validation of a key pair, primality included, for a key from elsewhere; its
//!   cost is that of some tens of private-key operations, so it is the caller's to ask for. Keys
//!   from this module's own `keygen` meet FIPS 186-5 Appendix A.1.1's criteria by construction,
//!   their primes tested with 25 Miller-Rabin rounds (see [`keygen`]).
//! - **PKCS#1 v1.5 verification accepts the `DigestInfo` with or without `NULL` parameters.**
//!   Signing always writes the `AlgorithmIdentifier` with `parameters NULL`; verification also
//!   accepts it with `parameters` absent, which some implementations produce for a hash OID,
//!   and checks every other byte of the encoding strictly.
//! - **Key generation is not constant-time.** Rejection sampling of prime candidates is
//!   inherently data-dependent in how many candidates it draws and where each is rejected, and the
//!   small-modulus arithmetic on candidates uses ordinary integer division -- see [`keygen`]'s docs
//!   for exactly what is and is not constant-time there. Signing itself is unaffected.
//! - **RSASSA-PSS's salt is only as good as its source.** `SigningKey::create_signer` draws it
//!   from the RNG it is handed, once per signer; `set_salt` on the signer takes the salt itself. Unlike ECDSA's per-message secret `k`, a repeated
//!   or predictable PSS salt does not hand an attacker the private key by itself (there is no
//!   algebraic relation analogous to ECDSA's nonce-reuse equation), but PSS's random-oracle
//!   security argument (RFC 8017 §8.1, Appendix A.2.3's references) assumes the salt is drawn
//!   fresh and unpredictably each time. Signing with a low-quality or unseeded RNG, or reusing a
//!   fixed salt outside a test, weakens that argument even though it will not directly leak `d`.
//! - **There is no context.** RSASSA-PKCS1-v1_5 and RSASSA-PSS (RFC 8017 §8) have no context
//!   input, so `ctx` is `()`. A protocol that needs the binding puts the context in the message
//!   itself.
//! - **RSA-1024 and RSA-1536 are legacy sizes, exposed for verification only.** Both fall below
//!   the 112-bit security level NIST SP 800-131A requires for new use (RSA-1024 offers roughly
//!   80 bits, RSA-1536 roughly 96); this module offers no way to sign with either, or to
//!   encapsulate or transport a key toward a public key of either size (see `# Scope`),
//!   precisely so they can only be used to check signatures against legacy/third-party data, not
//!   to produce new ones or to protect a key.
//! - **RSASVE's shared secret is the raw secret value `Z`, not a key.** SP 800-56B Rev. 2 uses
//!   RSASVE only inside KAS1/KAS2, which always pass `Z` through a key-derivation method (§5.5,
//!   SP 800-56C) together with the parties' identifiers and other context. `Z` is uniform on
//!   `(1, n - 1)`, not on all `nLen`-byte strings, and nothing binds it to either party or to the
//!   protocol. Use it only as KDF input.
//! - **RSASVE decapsulation does not authenticate the ciphertext.** Any `C` in `(1, n - 1)`
//!   recovers *some* `Z`: RSASVE has no redundancy to check, so a corrupted or forged ciphertext
//!   yields a different secret, not an error. Assurance that both sides hold the same key has to
//!   come from key confirmation (SP 800-56B §5.6) or from the protocol's later use of the derived
//!   key, and none of that is provided here.
//! - **RSASVE decapsulation is RSADP on attacker-chosen input, and it is not blinded.** The
//!   RSASP1 bullet above applies here with more force: a ciphertext is chosen by whoever sends
//!   it, so an attacker who can observe a physical side channel during decapsulation needs no
//!   more than the ability to submit ciphertexts. SP 800-56B §7.2.1.3's note (Håstad-Näslund
//!   bit security) is the related concern: the recovered `Z` must not leak through timing either.
//!   `decaps` itself is constant-time in `Z`, but what the caller does with `Z` is up to the
//!   caller.
//! - **Public exponents are limited to 64 bits.** SP 800-56B §6.2.1 allows
//!   `65,537 <= e < 2^256`, but the keys hold `e` as a `u64`, so a key with a larger `e` cannot
//!   be constructed. (ACVP's RSADP vectors use exponents of up to 56 bits.)
//! - **A received public key is validated by the constructor the caller picks.** Every public
//!   key constructor, of a signature key and of a KEM key at every size, checks the modulus's
//!   exact bit length and that no prime below 1024 divides it; a KEM key's also checks
//!   `e >= 65,537`, where a signature key takes any odd `e` from 3. SP 800-89's remaining
//!   plausibility test, that the modulus is composite and not a power of a prime, takes an RNG:
//!   the constructors of a [`ValidatedRSAPublicKey`] and of a [`ValidatedRSAKEMPublicKey`] run
//!   it, and `new`, `from_be` and `PublicKey::from_bytes` do not, nor does any verification or
//!   encapsulation, so a key from one of those is the caller's to pass to `validate` or to make
//!   into the validated type. Full RSA public-key validation is specified
//!   by neither SP 800-89 nor SP 800-56B. See [`RSAPublicComponents`]'s and [`RSAKEMPublicKey`]'s
//!   `# Key validation`.
//! - **RSASSA-PSS's mask and salt length are the key's.** The conventional parameters are MGF1
//!   over the message hash and a salt one hash output long (RFC 8017 §8.1's recommendation, §9.1
//!   note 4's "typical" choice); another MGF1 hash, another salt length or no salt is spelled in
//!   the key's type ([`MGF1`], [`NoSalt`]), so a verifier never guesses them
//!   and a signature made under other parameters is invalid under this key, not interoperable.
//!   §8.1 allows the mask's hash to differ from the message hash and matches them only against
//!   hash substitution, which a key that names its hash prevents; the strength is the size's and
//!   the message hash's.

mod codec;
mod eme_oaep;
mod emsa_pkcs1_v1_5;
mod emsa_pss;
pub mod keygen;
pub(crate) mod keys;
mod mgf1;
pub mod modexp;
pub mod rsa_1024;
pub mod rsa_1536;
pub mod rsa_2048;
pub mod rsa_3072;
pub mod rsa_4096;
pub mod rsa_8192;
mod rsa_core;
pub(crate) mod rsaes_oaep;
pub(crate) mod rsassa;
pub(crate) mod rsassa_pkcs1_v1_5;
pub(crate) mod rsassa_pss;
pub(crate) mod rsasve;
pub(crate) mod rsasve_kdf;
#[cfg(feature = "fips")]
mod self_test;
mod service_gate;
pub(crate) mod size;
mod validated;

pub use keys::{
    RSAPrivateComponents, RSAPrivateKey, RSAPublicComponents, RSAPublicKey, modulus_strength,
};
pub use rsaes_oaep::{OAEPHash, OAEPParams, RSAES_OAEP, RSAOAEPDecapsulator, RSAOAEPEncapsulator};
pub use rsassa::{
    RSADeterministicSignatureAlgorithm, RSADeterministicSigner, RSARandomizedSignatureAlgorithm,
    RSASignatureAlgorithm, RSASigner, RSAVerifier, sign_from_hash, sign_from_hash_deterministic,
    sign_from_hash_with_salt, verify_from_hash,
};
pub use rsassa_pkcs1_v1_5::RSASSA_PKCS1_v1_5;
pub use rsassa_pss::{
    Conventional, MGF1, NoSalt, PSSHash, PSSParams, RSASSA_PSS, SaltedPSS, UnsaltedPSS,
};
pub use rsasve::{
    MAX_GENERATE_ATTEMPTS, MIN_PUBLIC_EXPONENT, RSAKEMPrivateKey, RSAKEMPublicKey, RSASVE,
    RSASVEDecapsulator, RSASVEEncapsulator,
};
pub use rsasve_kdf::{RSASVE_HKDF, RSASVEKDFDecapsulator, RSASVEKDFEncapsulator};
#[cfg(feature = "fips")]
pub use self_test::{self_test, self_test_status};
pub use size::{
    Array, RSA1024, RSA1536, RSA2048, RSA3072, RSA4096, RSA8192, RSASigningSize, RSASize,
    check_lengths, min_strength,
};
pub use validated::{ValidatedRSAKEMPublicKey, ValidatedRSAPublicKey};

/// The private-key arithmetic a signing size routes, for `dev_scripts/rsa_ct_harness` to run
/// under memcheck with the key undefined. Compiled only under
/// `--cfg bouncycastle_rsa_ct_harness`, which `dev_scripts/check_rsa_ct.sh` sets: no build of
/// the library has it, and one with `--cfg bouncycastle_fips_validated` does not compile with it.
#[cfg(bouncycastle_rsa_ct_harness)]
pub mod ct_harness {
    pub use crate::rsa::size::sealed::{EngineToken, PrivateKeyEngine};

    /// The argument the engine's methods take, which nothing outside the crate can make
    /// otherwise.
    pub fn token() -> EngineToken {
        EngineToken::new()
    }
}
