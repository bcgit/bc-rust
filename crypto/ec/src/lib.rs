//! Constant-time elliptic-curve arithmetic over compile-time-selected Weierstrass curves.
//!
//! This crate is the "custom curve" math substrate: per curve, a base-field implementation with a
//! reduction tailored to that curve's prime, over the fixed-width limb arithmetic of
//! [`bouncycastle_utils::nat`].
//!
//! It deliberately does not support a runtime-described generic curve, and that is a
//! constant-time decision rather than a scope one. Field arithmetic on a secret value has to run
//! in the same time whatever the value is, which needs limbs of a fixed width known at compile
//! time; a `BigInteger`-shaped value leaks the magnitude of a secret through the length of its own
//! internal representation, quite apart from its arithmetic being variable-time. So the custom
//! path is not an optimisation here -- it is the only path on which constant-time signing is
//! achievable at all. The cost, accepted deliberately, is that curves are types chosen at compile
//! time and the supported set is fixed by what is implemented.
//!
//! This crate's custom-curve arithmetic, and the Brainpool and SM2 curves alongside it, are based
//! on BC Java's (`org.bouncycastle.math.ec.custom`) equivalent per-curve implementations.
//!
//! The algorithms over that arithmetic, and the Edwards and Montgomery curves, are modules:
//!
//! | Module    | Contents                                                                  |
//! |-----------|---------------------------------------------------------------------------|
//! | [`ecdsa`] | ECDSA (FIPS 186-5), randomized and deterministic (RFC 6979)               |
//! | [`eccdh`] | ECC CDH key agreement (SP 800-56A Rev. 3 Section 5.7.1.2)                 |
//! | [`sm2`]   | SM2 signatures (GB/T 32918.2-2016) and encryption (GB/T 32918.4-2016)     |
//! | [`ed25519`], [`ed448`] | Ed25519 and Ed448, with their pre-hash forms (RFC 8032)      |
//! | [`x25519`], [`x448`]   | X25519 and X448 key agreement (RFC 7748)                     |
//! | [`dhkem`] | The DHKEM of RFC 9180, generic over the Diffie-Hellman group              |
//!
//! # Standards for the Edwards and Montgomery curves
//!
//! Standardization of the Edwards Curve algorithms is spread across a number of documents:
//! * RFC7748 specifies the core elliptic curves "curve25519" and "curve448", as well as the XDH key exchange algorithms X25519 and X448 built on top of them.
//! * RFC8032 specifies the EdDSA digital signature algorithms, also built on top of curve25519 and curve448.
//! * FIPS 186-5 section 7 specifies the EdDSA digital signature algorithms, essentially re-published from RFC 8032.
//! * NIST SP 800-186 gives an excellent treatment of the mathematics of all the families of elliptic curves used in cryptography, including Edwards curves.
//!
//! Note that NIST SP 800-186 §3.2.2 specifies the curves Curve25519 and Curve448, but its Table 2
//! does not list them for key establishment, and NIST SP 800-56A Rev. 3 does not include XDH
//! (X25519 / X448), so X25519 and X448 are not NIST-approved key agreement schemes.
//!
//! # Usage Examples
//!
//! Most callers want [`ecdsa`], [`eccdh`] or [`sm2`] rather than the arithmetic directly. Their
//! key types name a curve marker from here, [`P256`], [`P384`], [`P521`], [`Secp256K1`],
//! [`Bp256r1`], [`Bp384r1`], [`Bp512r1`] or, for key agreement only, [`CurveSM2`]
//! (`ECDSAPrivateKey::<P256, _>::generate(&mut rng)`,
//! `ECCDHPrivateKey::<P256>::generate(&mut rng)`); the marker itself carries nothing. What follows is the layer underneath them.
//!
//! Code written once over the curves takes the curve as a type parameter bound on
//! [`curve::Curve`], which names the curve's types and routes to its arithmetic:
//!
//! ```
//! use bouncycastle_core::errors::RNGError;
//! use bouncycastle_core::traits::RNG;
//! use bouncycastle_ec::curve::{Curve, JacobianPoint};
//! use bouncycastle_ec::{P256, P384};
//! use bouncycastle_rng::HashDRBG_SHA512;
//!
//! /// A fresh key pair's public point, SEC 1 encoded, on any curve.
//! fn fresh_public_key<C: Curve>(rng: &mut dyn RNG) -> Result<C::PkUncompressed, RNGError> {
//!     let (d, (x, y)) = C::keygen_extra_bits(rng)?;
//!     debug_assert_eq!(C::multiply_base_point(&d).to_affine(), Some((x, y)));
//!     Ok(C::encode_uncompressed(&x, &y))
//! }
//!
//! let mut rng = HashDRBG_SHA512::new_from_os();
//! assert_eq!(fresh_public_key::<P256>(&mut rng)?.len(), P256::PK_UNCOMPRESSED_LEN);
//! assert_eq!(fresh_public_key::<P384>(&mut rng)?.len(), 97);
//! # Ok::<(), RNGError>(())
//! ```
//!
//! Field arithmetic, per curve:
//!
//! ```
//! use bouncycastle_ec::hazmat::p256::P256FieldElement;
//!
//! let a = P256FieldElement::from_limbs([7, 0, 0, 0]);
//! let b = P256FieldElement::from_limbs([3, 0, 0, 0]);
//!
//! assert_eq!(a.add(&b), P256FieldElement::from_limbs([10, 0, 0, 0]));
//! assert_eq!(a.sub(&b), P256FieldElement::from_limbs([4, 0, 0, 0]));
//! assert_eq!(a.mul(&b), P256FieldElement::from_limbs([21, 0, 0, 0]));
//! assert_eq!(a.square(), a.mul(&a));
//! assert_eq!(a.mul(&a.invert()), P256FieldElement::ONE);
//! ```
//!
//! `[k]G` for a secret scalar, the operation signing is built on. The scalar type is
//! [`hazmat::p256_scalar::P256Scalar`], which wraps its value in
//! [`bouncycastle_utils::secret::Secret`]; the multiplier is branch-free in `k`:
//!
//! ```
//! use bouncycastle_ec::hazmat::p256_comb::comb_multiply_base_point;
//! use bouncycastle_ec::hazmat::p256_scalar::P256Scalar;
//!
//! let k = P256Scalar::from_limbs([42, 0, 0, 0]);
//! let point = comb_multiply_base_point(&k);
//! let (x, _y) = point.to_affine().expect("[k]G is not the identity for k in [1, n-1]");
//! # let _ = x;
//! ```
//!
//! `[u]G + [v]Q` for *public* scalars, the operation verification is built on. A separate scalar
//! type ([`hazmat::p256_scalar::P256PublicScalar`]) selects the variable-time multiplier, so a
//! secret scalar cannot reach it by accident -- the type system enforces the split rather than a
//! reviewer:
//!
//! ```
//! use bouncycastle_ec::hazmat::p256::P256FieldElement;
//! use bouncycastle_ec::hazmat::p256_domain::{G_X_LIMBS, G_Y_LIMBS};
//! use bouncycastle_ec::hazmat::p256_point::P256JacobianPoint;
//! use bouncycastle_ec::hazmat::p256_scalar::P256PublicScalar;
//! use bouncycastle_ec::hazmat::p256_wnaf::shamir_multiply;
//!
//! let g = P256JacobianPoint::from_affine(
//!     P256FieldElement::from_limbs(G_X_LIMBS),
//!     P256FieldElement::from_limbs(G_Y_LIMBS),
//! );
//! let u = P256PublicScalar::from_limbs([3, 0, 0, 0]);
//! let v = P256PublicScalar::from_limbs([5, 0, 0, 0]);
//!
//! // [3]G + [5]([2]G) == [13]G
//! assert_eq!(
//!     shamir_multiply(&u, &v, &g.double()).to_affine(),
//!     comb_thirteen_g().to_affine(),
//! );
//! # fn comb_thirteen_g() -> P256JacobianPoint {
//! #     use bouncycastle_ec::hazmat::p256_comb::comb_multiply_base_point;
//! #     use bouncycastle_ec::hazmat::p256_scalar::P256Scalar;
//! #     comb_multiply_base_point(&P256Scalar::from_limbs([13, 0, 0, 0]))
//! # }
//! ```
//!
//! SEC 1 encoding and decoding, with the SP 800-186 Appendix D.1.1.1 validation that decoding a
//! public key requires:
//!
//! ```
//! use bouncycastle_ec::hazmat::p256_sec1;
//!
//! let (x, y) = p256_sec1::decode(&hex_g()).expect("G is a valid uncompressed point");
//! assert_eq!(p256_sec1::encode_uncompressed(&x, &y), hex_g());
//! assert!(p256_sec1::decode(&[0x04; 65]).is_none(), "not on the curve");
//! # fn hex_g() -> [u8; 65] {
//! #     use bouncycastle_ec::hazmat::p256::P256FieldElement;
//! #     use bouncycastle_ec::hazmat::p256_domain::{G_X_LIMBS, G_Y_LIMBS};
//! #     bouncycastle_ec::hazmat::p256_sec1::encode_uncompressed(
//! #         &P256FieldElement::from_limbs(G_X_LIMBS),
//! #         &P256FieldElement::from_limbs(G_Y_LIMBS),
//! #     )
//! # }
//! ```
//!
//! Every curve exposes the same shape, with its own module prefix: `p256`, `p384`, `p521`,
//! `p256k1`, `bp256r1`, `bp384r1`, `bp512r1`, `sm2`.
//!
//! # Status
//!
//! All eight curves -- P-256, P-384, P-521, secp256k1, brainpoolP256r1, brainpoolP384r1,
//! brainpoolP512r1 and SM2 -- are complete through domain parameters, branch-free Jacobian point
//! arithmetic, the scalar field, constant-time fixed-base scalar multiplication for signing,
//! variable-time Shamir's-trick multiplication for verification, and SEC 1 point
//! encoding/decoding with public-key validation (SP 800-186 Appendix D.1.1.1; SEC 1 v2/SEC 2 v2
//! for secp256k1; RFC 5639 for the brainpool curves). Signature schemes built on top live in
//! [`ecdsa`] (the seven ECDSA curves) and [`sm2`].
//!
//! # Memory Usage
//!
//! Every type here is a fixed-size array of `u64` limbs with no indirection, so its in-memory size
//! is fully determined by the curve's width. There is no heap allocation anywhere in this crate.
//!
//! | Curve           | `FieldElement` | `JacobianPoint` | `Scalar` | `ScalarField` |
//! |-----------------|----------------|-----------------|----------|---------------|
//! | P-256           | 32             | 96              | 32       | 32            |
//! | P-384           | 48             | 144             | 48       | 48            |
//! | P-521           | 72             | 216             | 72       | 72            |
//! | secp256k1       | 32             | 96              | 32       | 32            |
//! | brainpoolP256r1 | 32             | 96              | 32       | 32            |
//! | brainpoolP384r1 | 48             | 144             | 48       | 48            |
//! | brainpoolP512r1 | 64             | 192             | 64       | 64            |
//! | SM2             | 32             | 96              | 32       | 32            |
//!
//! All values are bytes, from `core::mem::size_of`. A `JacobianPoint` is three field elements
//! (`X`, `Y`, `Z`). P-521's 72 bytes hold a 521-bit value across 9 limbs rather than a tighter
//! bit-packing, which is why it exceeds the 66 bytes its SEC 1 encoding needs.
//!
//! The dominant *stack* cost is not these types but the fixed-base comb tables, which are `const`
//! data rather than stack: 64 entries of two field elements per curve (4 KiB for a 256-bit curve, 9
//! KiB for P-521). [`hazmat::p256_comb::comb_multiply_base_point`] scans all 64 entries under a
//! mask on every round, so that table is read in full regardless of the scalar -- see its docs. The
//! variable-time multiplier keeps a second, smaller `const` table per curve: the 32 odd multiples
//! of `G` its width-7 window over `G` indexes (2 KiB for a 256-bit curve, 4.5 KiB for P-521), read
//! by public digit and so with no scan.
//!
//! # 🚨 Security Considerations 🚨
//!
//! Every arithmetic primitive here is written to be branch-free and to avoid indexing by a secret
//! value, per this workspace's constant-time rules. See [`hazmat::p256`]'s module docs for the
//! field's specific reduction algorithm and the reasoning behind it.
//!
//! Three deliberate exceptions, all marked in their own docs, all reachable only through a type
//! that says so: [`hazmat::p256_wnaf::shamir_multiply`] and its siblings take
//! [`hazmat::p256_scalar::P256PublicScalar`] and branch freely, because verification operates
//! entirely on public data; `P256PublicScalar::invert_vartime` and its siblings invert a public
//! scalar (verification's `s`) by the binary extended Euclidean algorithm in [`inverse_vartime`],
//! for the same reason; and `JacobianPoint::to_affine` branches on the point being the identity, so
//! it is for output boundaries on already-public points, not for secret intermediates.
//!
//! [`hazmat::p256_mul::multiply_point`] and its siblings -- the `[k]Q` of SP 800-56A Rev. 3 Section
//! 5.7.1.2's ECC CDH primitive -- check `Q` only by a debug assertion, and their formulas never
//! read `b`, so in a release build a `Q` that is not on the curve is multiplied, in constant time,
//! on whichever curve it does lie on, and the result reveals `k` modulo the small factors of that
//! curve's order: the invalid-curve attack. `Q` must come from [`hazmat::p256_sec1::decode_point`]
//! (or its siblings), or from this crate's own arithmetic. The decoder's checks are the three steps
//! SP 800-56A Rev. 3 Section 5.6.2.3.4 shares with Section 5.6.2.3.3, and its module docs say why,
//! with `h = 1`, the full routine's fourth step (`nQ = ∅`) holds for every point that passes them.
//! Section 5.6.2.2.1 requires full validation of a static peer key and Section 5.6.2.2.2 allows the
//! partial routine for an ephemeral one on an approved curve; either way it happens in the
//! key-agreement layer, before this function runs.
//!
//! # Features
//!
//! `alloc`, and `std`, which is on by default and implies it, turn on the features of those names
//! in `bouncycastle-core` and `bouncycastle-digest`: the allocating one-shots and `_boxed` finals
//! of the core traits. Of its own, `alloc` adds the allocating forms of SM2 encryption and
//! decryption; without it the crate needs no allocator.
//!
//! `fips`, off by default and for `bouncycastle-fips` to turn on, adds the FIPS 140-3 self-tests
//! of ECDSA and ECC CDH and gates the services of this crate that are in the module on them; see
//! "The `fips` feature" in [`ecdsa`] and in [`eccdh`]. It is a self-test, not a validated module.
//!
//! **What is in the module, and what is not.** Under `fips`, only these are gated, carry a
//! pair-wise consistency test on every generated key pair, and stop in the error state:
//!
//! * [`ecdsa`] over P-256, P-384, P-521, the three Brainpool curves and secp256k1, with a SHA-2
//!   or SHA-3 hash;
//! * [`eccdh`] over P-256, P-384, P-521 and the three Brainpool curves.
//!
//! The pair-wise consistency test also runs where a key reaches those services from outside
//! them: on ECDSA pairs generated over SM3 or RIPEMD-160 on those curves, and on pairs from the
//! DHKEM's `derive_key_pair` on P-256, P-384 and P-521.
//!
//! Everything else in the crate is outside the module and has no gate or self-test of its own:
//! ECDSA over SM3 or RIPEMD-160; ECC CDH over secp256k1 or the SM2 curve; the DHKEM, on every
//! curve; [`sm2`];
//! [`x25519`] and [`x448`], which SP 800-56A Rev. 3 does not include; Ed25519 and Ed448
//! ([`ed25519`], [`ed448`]), which FIPS 186-5 approves but which have no self-test here yet; and
//! the [`curve::Curve`] trait and every [`hazmat`] function, whose key pairs and products are not
//! the output of an approved service. Those that hash with SHA-2 or SHA-3 or derive with HKDF
//! (Ed25519 and Ed448, the DHKEM, and the HKDF forms of X25519 and X448) still go through those
//! functions' gates: they wait for the SHA-2, SHA-3 or HKDF self-test on first use, and refuse or
//! panic in the error state, `Debug` of an Ed25519 or Ed448 private key included. Generate keys
//! and agree secrets in the module through [`ecdsa`] and [`eccdh`].

#![no_std]
#![forbid(unsafe_code)]
#![forbid(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;

pub mod barrett;
pub mod curve;
mod curves;
pub mod dhkem;
pub mod eccdh;
pub mod ecdsa;
pub(crate) mod ed;
pub mod hazmat;
pub mod inverse_vartime;
mod point_format;
pub mod prelude;
mod rng_draw;
pub mod sm2;
pub mod x25519;
pub mod x448;

pub use curves::{Bp256r1, Bp384r1, Bp512r1, CurveSM2, P256, P384, P521, Secp256K1};
pub use ed::{ed448, ed25519};
pub use point_format::PointFormat;
