//! DHKEM over P-256, P-384 and P-521 (RFC 9180 Section 4.1), on the ECC CDH keys; the docs are on
//! [`ECDHKEM`].

use crate::curve::{
    AGREE_STACK_FIXED, AGREE_STACK_PER_LIMB, Curve, DECODE_STACK_FIXED, DECODE_STACK_PER_LIMB,
    FieldElement, JacobianPoint, private_key_from_be_bytes, public_point_wiped,
};
use crate::dhkem::dh_refusal;
use crate::dhkem::{
    AuthDecapsulatingKey, AuthEncapsulatingKey, DHKEM, DHKEMParams, DeriveKeyPairForm, HPKE_KEM,
};
use crate::eccdh::eccdh::{
    ECCDH, assert_self_test_passed, require_self_test_passed, z_bytes_from_product,
};
#[cfg(feature = "fips")]
use crate::eccdh::keys::accept_generated;
use crate::eccdh::keys::{ECCDHPrivateKey, ECCDHPublicKey, draw_out};
use crate::{P256, P384, P521};
use bouncycastle_core::errors::{KEMError, KeyAgreementError, KeyMaterialError};
use bouncycastle_core::kem_key::{DecapsulatingKey, EncapsulatingKey, KEMAlgorithm};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{Algorithm, KEMDecapsulator, KEMEncapsulator, RNG};
use bouncycastle_digest::hkdf::HKDFParams;
use bouncycastle_digest::sha2::{SHA256, SHA384, SHA512};
use bouncycastle_utils::secret::{Secret, zeroize_in_place};
use bouncycastle_utils::stack_wipe::in_wiped_frame_scaled;
use core::marker::PhantomData;

mod sealed {
    pub trait Sealed {}
    impl Sealed for super::P256 {}
    impl Sealed for super::P384 {}
    impl Sealed for super::P521 {}
}

/// A curve RFC 9180 defines a DHKEM over: what Section 7.1 fixes for it, and the three DHKEM
/// operations at that curve's lengths. Implemented for [`P256`], [`P384`] and [`P521`], and
/// sealed.
///
/// The curve also carries the three DHKEM operations at its own lengths, as plumbing for the
/// roles and for [`derive_key_pair`]: the generic [`DHKEM`] names five lengths and a role impl
/// can name only the two in its trait (the ciphertext and the secret), so the curve ties the
/// rest. They are hidden from these docs; the API is the KEM roles on the keys.
pub trait DHKEMCurve: Curve + sealed::Sealed {
    /// The hash of the DHKEM's KDF (Table 2).
    type KDFHash: HKDFParams;
    /// The shared secret, a `KeyMaterial` of Nsecret bytes.
    type SharedSecret: KeyMaterialTrait;
    /// The `kem_id` of Table 2.
    const KEM_ID: u16;
    /// The mask on a `DeriveKeyPair` candidate's first byte (Section 7.1.3: "0xFF for P-256 and
    /// P-384, and 0x01 for P-521").
    const BITMASK: u8;
    /// The KEM's name as Table 2 writes it.
    const KEM_NAME: &'static str;

    /// `Encap(pkR)` into `enc` and `shared_secret`; [`DHKEM::encap_rng_out`].
    #[doc(hidden)]
    fn encap_out(
        pk_r: &ECCDHPublicKey<Self>,
        rng: &mut dyn RNG,
        enc: &mut Self::PkUncompressed,
        shared_secret: &mut Self::SharedSecret,
    ) -> Result<usize, KEMError>;

    /// `Decap(enc, skR)` into `shared_secret`, with `pk_r = pk(skR)` supplied;
    /// [`DHKEM::decap_with_pk_out`].
    #[doc(hidden)]
    fn decap_out(
        enc: &Self::PkUncompressed,
        sk_r: &ECCDHPrivateKey<Self>,
        pk_r: &ECCDHPublicKey<Self>,
        shared_secret: &mut Self::SharedSecret,
    ) -> Result<usize, KEMError>;

    /// `AuthEncap(pkR, skS)` into `enc` and `shared_secret`; [`DHKEM::auth_encap_rng_out`].
    #[doc(hidden)]
    fn auth_encap_out(
        pk_r: &ECCDHPublicKey<Self>,
        sk_s: &ECCDHPrivateKey<Self>,
        rng: &mut dyn RNG,
        enc: &mut Self::PkUncompressed,
        shared_secret: &mut Self::SharedSecret,
    ) -> Result<usize, KEMError>;

    /// `AuthDecap(enc, skR, pkS)` into `shared_secret`, with `pk_r = pk(skR)` supplied;
    /// [`DHKEM::auth_decap_with_pk_out`].
    #[doc(hidden)]
    fn auth_decap_out(
        enc: &Self::PkUncompressed,
        sk_r: &ECCDHPrivateKey<Self>,
        pk_r: &ECCDHPublicKey<Self>,
        pk_s: &ECCDHPublicKey<Self>,
        shared_secret: &mut Self::SharedSecret,
    ) -> Result<usize, KEMError>;

    /// `DeriveKeyPair(ikm)`; [`DHKEM::derive_key_pair`].
    #[doc(hidden)]
    fn derive_key_pair(
        ikm: &impl KeyMaterialTrait,
    ) -> Result<(ECCDHPublicKey<Self>, ECCDHPrivateKey<Self>), KEMError>;
}

impl DHKEMCurve for P256 {
    type KDFHash = SHA256;
    type SharedSecret = KeyMaterial<32>;
    const KEM_ID: u16 = 0x0010;
    const BITMASK: u8 = 0xFF;
    const KEM_NAME: &'static str = "DHKEM(P-256, HKDF-SHA256)";

    fn encap_out(
        pk_r: &ECCDHPublicKey<Self>,
        rng: &mut dyn RNG,
        enc: &mut [u8; 65],
        shared_secret: &mut KeyMaterial<32>,
    ) -> Result<usize, KEMError> {
        DHKEM::<ECCDH<P256>, 65, 32, 32, 32>::encap_rng_out(pk_r, rng, enc, shared_secret)
    }

    fn decap_out(
        enc: &[u8; 65],
        sk_r: &ECCDHPrivateKey<Self>,
        pk_r: &ECCDHPublicKey<Self>,
        shared_secret: &mut KeyMaterial<32>,
    ) -> Result<usize, KEMError> {
        DHKEM::<ECCDH<P256>, 65, 32, 32, 32>::decap_with_pk_out(enc, sk_r, pk_r, shared_secret)
    }

    fn auth_encap_out(
        pk_r: &ECCDHPublicKey<Self>,
        sk_s: &ECCDHPrivateKey<Self>,
        rng: &mut dyn RNG,
        enc: &mut [u8; 65],
        shared_secret: &mut KeyMaterial<32>,
    ) -> Result<usize, KEMError> {
        DHKEM::<ECCDH<P256>, 65, 32, 32, 32>::auth_encap_rng_out(
            pk_r, sk_s, rng, enc, shared_secret,
        )
    }

    fn auth_decap_out(
        enc: &[u8; 65],
        sk_r: &ECCDHPrivateKey<Self>,
        pk_r: &ECCDHPublicKey<Self>,
        pk_s: &ECCDHPublicKey<Self>,
        shared_secret: &mut KeyMaterial<32>,
    ) -> Result<usize, KEMError> {
        DHKEM::<ECCDH<P256>, 65, 32, 32, 32>::auth_decap_with_pk_out(
            enc, sk_r, pk_r, pk_s, shared_secret,
        )
    }

    fn derive_key_pair(
        ikm: &impl KeyMaterialTrait,
    ) -> Result<(ECCDHPublicKey<Self>, ECCDHPrivateKey<Self>), KEMError> {
        DHKEM::<ECCDH<P256>, 65, 32, 32, 32>::derive_key_pair(ikm)
    }
}

impl DHKEMCurve for P384 {
    type KDFHash = SHA384;
    type SharedSecret = KeyMaterial<48>;
    const KEM_ID: u16 = 0x0011;
    const BITMASK: u8 = 0xFF;
    const KEM_NAME: &'static str = "DHKEM(P-384, HKDF-SHA384)";

    fn encap_out(
        pk_r: &ECCDHPublicKey<Self>,
        rng: &mut dyn RNG,
        enc: &mut [u8; 97],
        shared_secret: &mut KeyMaterial<48>,
    ) -> Result<usize, KEMError> {
        DHKEM::<ECCDH<P384>, 97, 48, 48, 48>::encap_rng_out(pk_r, rng, enc, shared_secret)
    }

    fn decap_out(
        enc: &[u8; 97],
        sk_r: &ECCDHPrivateKey<Self>,
        pk_r: &ECCDHPublicKey<Self>,
        shared_secret: &mut KeyMaterial<48>,
    ) -> Result<usize, KEMError> {
        DHKEM::<ECCDH<P384>, 97, 48, 48, 48>::decap_with_pk_out(enc, sk_r, pk_r, shared_secret)
    }

    fn auth_encap_out(
        pk_r: &ECCDHPublicKey<Self>,
        sk_s: &ECCDHPrivateKey<Self>,
        rng: &mut dyn RNG,
        enc: &mut [u8; 97],
        shared_secret: &mut KeyMaterial<48>,
    ) -> Result<usize, KEMError> {
        DHKEM::<ECCDH<P384>, 97, 48, 48, 48>::auth_encap_rng_out(
            pk_r, sk_s, rng, enc, shared_secret,
        )
    }

    fn auth_decap_out(
        enc: &[u8; 97],
        sk_r: &ECCDHPrivateKey<Self>,
        pk_r: &ECCDHPublicKey<Self>,
        pk_s: &ECCDHPublicKey<Self>,
        shared_secret: &mut KeyMaterial<48>,
    ) -> Result<usize, KEMError> {
        DHKEM::<ECCDH<P384>, 97, 48, 48, 48>::auth_decap_with_pk_out(
            enc, sk_r, pk_r, pk_s, shared_secret,
        )
    }

    fn derive_key_pair(
        ikm: &impl KeyMaterialTrait,
    ) -> Result<(ECCDHPublicKey<Self>, ECCDHPrivateKey<Self>), KEMError> {
        DHKEM::<ECCDH<P384>, 97, 48, 48, 48>::derive_key_pair(ikm)
    }
}

impl DHKEMCurve for P521 {
    type KDFHash = SHA512;
    type SharedSecret = KeyMaterial<64>;
    const KEM_ID: u16 = 0x0012;
    const BITMASK: u8 = 0x01;
    const KEM_NAME: &'static str = "DHKEM(P-521, HKDF-SHA512)";

    fn encap_out(
        pk_r: &ECCDHPublicKey<Self>,
        rng: &mut dyn RNG,
        enc: &mut [u8; 133],
        shared_secret: &mut KeyMaterial<64>,
    ) -> Result<usize, KEMError> {
        DHKEM::<ECCDH<P521>, 133, 66, 66, 64>::encap_rng_out(pk_r, rng, enc, shared_secret)
    }

    fn decap_out(
        enc: &[u8; 133],
        sk_r: &ECCDHPrivateKey<Self>,
        pk_r: &ECCDHPublicKey<Self>,
        shared_secret: &mut KeyMaterial<64>,
    ) -> Result<usize, KEMError> {
        DHKEM::<ECCDH<P521>, 133, 66, 66, 64>::decap_with_pk_out(enc, sk_r, pk_r, shared_secret)
    }

    fn auth_encap_out(
        pk_r: &ECCDHPublicKey<Self>,
        sk_s: &ECCDHPrivateKey<Self>,
        rng: &mut dyn RNG,
        enc: &mut [u8; 133],
        shared_secret: &mut KeyMaterial<64>,
    ) -> Result<usize, KEMError> {
        DHKEM::<ECCDH<P521>, 133, 66, 66, 64>::auth_encap_rng_out(
            pk_r, sk_s, rng, enc, shared_secret,
        )
    }

    fn auth_decap_out(
        enc: &[u8; 133],
        sk_r: &ECCDHPrivateKey<Self>,
        pk_r: &ECCDHPublicKey<Self>,
        pk_s: &ECCDHPublicKey<Self>,
        shared_secret: &mut KeyMaterial<64>,
    ) -> Result<usize, KEMError> {
        DHKEM::<ECCDH<P521>, 133, 66, 66, 64>::auth_decap_with_pk_out(
            enc, sk_r, pk_r, pk_s, shared_secret,
        )
    }

    fn derive_key_pair(
        ikm: &impl KeyMaterialTrait,
    ) -> Result<(ECCDHPublicKey<Self>, ECCDHPrivateKey<Self>), KEMError> {
        DHKEM::<ECCDH<P521>, 133, 66, 66, 64>::derive_key_pair(ikm)
    }
}

/// `DeriveKeyPair(ikm)` (RFC 9180 Section 7.1.3) for the curve `C`: the key pair that the
/// rejection sampling over `ikm` gives. `ikm` must be a seed or a full-entropy key, at the
/// curve's strength or more.
///
/// A function of the DHKEM and not a constructor of the key: [`ECCDHPrivateKey`] is also the
/// key of plain ECC CDH, which this derivation is no part of, and `ikm` has no one length for
/// `KeyPairFromSeed` to name.
///
/// With the `fips` feature, a pair on a curve in the ECC CDH module passes ECC CDH's pair-wise
/// consistency test before it is returned, as one from `generate` does: the private key is
/// ECC CDH's.
///
/// # Errors
/// * [`KEMError::KeyGenError`] if `ikm` does not meet those requirements, or if 256 candidates
///   are all refused, a likelihood the RFC calls "negligibly small".
/// * With the `fips` feature, [`KEMError::ConsistencyCheckFailed`] if the pair fails its
///   pair-wise consistency test, which zeroizes it and puts the module in the error state.
pub fn derive_key_pair<C: DHKEMCurve>(
    ikm: &impl KeyMaterialTrait,
) -> Result<(ECCDHPublicKey<C>, ECCDHPrivateKey<C>), KEMError> {
    C::derive_key_pair(ikm)
}

/// The ECC CDH gate as the DHKEM reports it: with the `fips` feature, on a curve in the module,
/// `KEMError::SelfTestNotPassed` unless the ECC CDH self-test, which this runs if it has not run,
/// has passed.
fn kem_gate<C: Curve>() -> Result<(), KEMError> {
    // The gate refuses only with `SelfTestNotPassed`, so the other arm is never taken.
    require_self_test_passed::<C>()
        .map_err(|e| dh_refusal(e, KEMError::GenericError("ECC CDH refused")))
}

/// The curve as the Diffie-Hellman group of a DHKEM (RFC 9180 Sections 4.1 and 7.1).
impl<C, const N_PK: usize, const N_SK: usize, const N_DH: usize> DHKEMParams<N_PK, N_SK, N_DH>
    for ECCDH<C>
where
    C: DHKEMCurve
        + Curve<PkUncompressed = [u8; N_PK], ScalarBytes = [u8; N_SK], FeBytes = [u8; N_DH]>,
{
    type PublicKey = ECCDHPublicKey<C>;
    type PrivateKey = ECCDHPrivateKey<C>;
    type KDFHash = C::KDFHash;
    const KEM_ID: u16 = C::KEM_ID;
    const DERIVE_KEY_PAIR: DeriveKeyPairForm = DeriveKeyPairForm::Candidate { bitmask: C::BITMASK };

    fn with_generated_key_pair<R>(
        rng: &mut dyn RNG,
        f: impl FnOnce(&ECCDHPublicKey<C>, &ECCDHPrivateKey<C>) -> R,
    ) -> Result<R, KEMError> {
        // ECC CDH key generation on the curve, as `keygen_out` runs it: the gate, the draw, and
        // on a curve in the module the pair-wise consistency test. `d` is reduced inside
        // draw_out's wiped frame, straight into `sk`, which is dropped (and so zeroized) here.
        Self::require_self_test_passed()?;
        let mut sk = ECCDHPrivateKey::zeroized();
        // draw_out fails only through the RNG.
        draw_out::<C>(rng, &mut sk).map_err(|e| match e {
            KeyAgreementError::RNGError(e) => KEMError::RNGError(e),
            _ => KEMError::GenericError("ECC key generation failed"),
        })?;
        let pk = Self::pk(&sk);
        #[cfg(feature = "fips")]
        if crate::eccdh::self_test::gated::<C>() {
            accept_generated(&mut sk, &pk).map_err(|_| {
                KEMError::ConsistencyCheckFailed(
                    "the ephemeral key pair failed its consistency test",
                )
            })?;
        }
        Ok(f(&pk, &sk))
    }

    /// Section 7.1.3's `sk = OS2IP(bytes)` and its test `sk == 0 or sk >= order`: `None` unless
    /// the value is in `[1, n-1]`.
    // The key is built in a wiped frame, as the private key's `from_bytes` builds it.
    fn private_key_from_bytes(sk: &[u8; N_SK]) -> Option<ECCDHPrivateKey<C>> {
        in_wiped_frame_scaled::<C::Limbs, DECODE_STACK_PER_LIMB, DECODE_STACK_FIXED, _>(|| {
            private_key_from_be_bytes::<C, _>(
                sk,
                |d| Some(ECCDHPrivateKey::from_scalar(d.clone())),
                || None,
            )
        })
    }

    /// `[d]G`. For a key that was never filled that is `(0, 0)`, not a point; `dh_into` is what
    /// refuses such a key.
    ///
    /// # Panics
    /// With the `fips` feature, on a curve in the module, unless the ECC CDH self-test, which this
    /// runs if it has not run, has passed, as [`ECCDHPrivateKey::pub_key`] refuses: this returns
    /// no `Result`. The DHKEM's own functions call
    /// [`require_self_test_passed`](DHKEMParams::require_self_test_passed) first, and so refuse
    /// through theirs.
    fn pk(sk: &ECCDHPrivateKey<C>) -> ECCDHPublicKey<C> {
        assert_self_test_passed::<C>();
        if !sk.is_filled() {
            return ECCDHPublicKey::at(C::Fe::ZERO, C::Fe::ZERO);
        }
        let (x, y) = public_point_wiped::<C>(sk.scalar());
        ECCDHPublicKey::at(x, y)
    }

    /// With the `fips` feature, on a curve in the module, ECC CDH's pair-wise consistency test, as
    /// on a generated pair: the private key the DHKEM derives is the one ECC CDH agreements take.
    /// A pair that fails is zeroized and the module enters the error state.
    #[cfg_attr(not(feature = "fips"), allow(unused_variables))]
    fn accept_derived_pair(
        pk: &ECCDHPublicKey<C>,
        sk: &mut ECCDHPrivateKey<C>,
    ) -> Result<(), KEMError> {
        #[cfg(feature = "fips")]
        if crate::eccdh::self_test::gated::<C>() {
            return accept_generated(sk, pk).map_err(|_| {
                KEMError::ConsistencyCheckFailed("the derived key pair failed its consistency test")
            });
        }
        Ok(())
    }

    /// With the `fips` feature, on a curve in the module, ECC CDH's gate: `Ok` once the ECC CDH
    /// self-test has passed, after running it if it has not run.
    fn require_self_test_passed() -> Result<(), KEMError> {
        kem_gate::<C>()
    }

    /// Section 4.1: the DH output is "the x-coordinate of the resulting elliptic curve point",
    /// and Section 7.1.4: "senders and recipients MUST ensure the Diffie-Hellman shared secret
    /// is not the point at infinity". The peer's key passed the public-key validation of
    /// Section 7.1.4 when it was decoded.
    fn dh_into(
        sk: &ECCDHPrivateKey<C>,
        pk: &ECCDHPublicKey<C>,
        out: &mut Secret<[u8; N_DH]>,
    ) -> Result<(), KeyAgreementError> {
        // The ECC CDH primitive (SP 800-56A Rev. 3 Section 5.7.1.2), gated as the agreements are;
        // `KeyAgreementError::SelfTestNotPassed` with the `fips` feature.
        if let Err(e) = require_self_test_passed::<C>() {
            zeroize_in_place(&mut **out);
            return Err(e);
        }
        // The group functions are reachable without a key's role (`DHKEM::decap_out`), so the
        // key that has not been filled is refused here as its roles refuse it.
        if !sk.is_filled() {
            zeroize_in_place(&mut **out);
            return Err(KeyMaterialError::ActingOnZeroizedKey.into());
        }
        // In a wiped frame, as ECC CDH's agreement runs: the product's intermediates depend on
        // the private key and on the DH output.
        in_wiped_frame_scaled::<C::Limbs, AGREE_STACK_PER_LIMB, AGREE_STACK_FIXED, _>(|| {
            let q = C::Point::from_affine(pk.x, pk.y);
            let mut p = C::multiply_point(sk.scalar(), &q);
            z_bytes_from_product::<C, N_DH>(&mut p, out)
        })
    }

    /// Section 7.1.1: "the uncompressed Elliptic-Curve-Point-to-Octet-String conversion".
    fn serialize_public_key(pk: &ECCDHPublicKey<C>) -> [u8; N_PK] {
        C::encode_uncompressed(&pk.x, &pk.y)
    }

    /// Section 7.1.1: "the uncompressed Octet-String-to-Elliptic-Curve-Point conversion", with
    /// the validation of Section 7.1.4 (coordinates in range, on the curve, not the point at
    /// infinity), which the curve's decoder performs. Only the uncompressed form is accepted.
    fn deserialize_public_key(pkm: &[u8; N_PK]) -> Result<ECCDHPublicKey<C>, KEMError> {
        // SEC 1 Section 2.3.3: an uncompressed point starts with the octet 04.
        if pkm[0] != 0x04 {
            return Err(KEMError::DecodingError("a DHKEM public key is an uncompressed point"));
        }
        let (x, y) = C::decode(pkm)
            .ok_or(KEMError::DecodingError("invalid or out-of-range point for the curve"))?;
        Ok(ECCDHPublicKey::at(x, y))
    }
}

/// DHKEM over the curve `C` with the KDF RFC 9180 pairs it with (Section 7.1, Table 2): the
/// algorithm of the KEM roles on the ECC CDH keys, as distinct from the agreement [`ECCDH`].
///
/// [`ECCDHPublicKey`] and [`ECCDHPrivateKey`] over [`P256`], [`P384`] and [`P521`] carry the KEM
/// roles, [`EncapsulatingKey`] and [`DecapsulatingKey`], with `()` as the parameters. The KEM
/// itself is `crate::dhkem`'s generic [`DHKEM`], over [`ECCDH`] as its group.
///
/// | KEM                        | `kem_id` | Nsecret | Nenc, Npk | Nsk | Marker                     |
/// |----------------------------|----------|---------|-----------|-----|----------------------------|
/// | DHKEM(P-256, HKDF-SHA256)  | 0x0010   | 32      | 65        | 32  | [`DHKEM_P256_HKDF_SHA256`] |
/// | DHKEM(P-384, HKDF-SHA384)  | 0x0011   | 48      | 97        | 48  | [`DHKEM_P384_HKDF_SHA384`] |
/// | DHKEM(P-521, HKDF-SHA512)  | 0x0012   | 64      | 133       | 66  | [`DHKEM_P521_HKDF_SHA512`] |
///
/// (RFC 9180 Section 7.1, Table 2.) The other curves of this module have no DHKEM in RFC 9180.
///
/// ```
/// use bouncycastle_core::traits::KeyPairGenerator;
/// use bouncycastle_core::kem_key::{DecapsulatingKey, EncapsulatingKey};
/// use bouncycastle_ec::P256;
/// use bouncycastle_ec::eccdh::ECCDHPrivateKey;
/// use bouncycastle_rng::HashDRBG_SHA512;
///
/// let mut rng = HashDRBG_SHA512::new_from_os();
/// let (pk, sk) = ECCDHPrivateKey::<P256>::generate(&mut rng).unwrap();
///
/// // The sender encapsulates against the recipient's public key...
/// let (ct, ss) = pk.encaps(&mut rng, ())?;
///
/// // ...and the recipient recovers the same shared secret from the ciphertext.
/// assert_eq!(sk.decaps(&ct, ())?, ss);
/// # Ok::<(), bouncycastle_core::errors::KEMError>(())
/// ```
///
/// # 🚨 Security Considerations 🚨
///
/// * The shared secret depends on the recipient's long-term key alone: there is no forward
///   secrecy with respect to it (RFC 9180 Section 9.1).
/// * A key agreement key should serve one purpose. A key used here as a DHKEM key should not
///   also be used for raw ECC CDH (SP 800-56A Rev. 3 Section 5.6.3.2).
/// * The ephemeral key of an encapsulation is generated into a key that stays
///   where it is used, in a frame whose stack is overwritten afterwards. The Diffie-Hellman products,
///   `pk(skR)`, `DeriveKeyPair` and the KEM's HKDF steps run the same way, so no private key, DH
///   output or PRK is left on the dead stack (`dev_scripts/check_ecdsa_stack.sh`).
pub struct ECDHKEM<C: DHKEMCurve>(PhantomData<C>);

impl<C: DHKEMCurve> Algorithm for ECDHKEM<C> {
    const ALG_NAME: &'static str = C::KEM_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = C::STRENGTH;
}

impl<C: DHKEMCurve> KEMAlgorithm for ECDHKEM<C> {}

impl<C: DHKEMCurve> HPKE_KEM for ECDHKEM<C> {
    const KEM_ID: u16 = C::KEM_ID;
}

/// DHKEM(P-256, HKDF-SHA256), `kem_id` 0x0010.
#[allow(non_camel_case_types)]
pub type DHKEM_P256_HKDF_SHA256 = ECDHKEM<P256>;
/// DHKEM(P-384, HKDF-SHA384), `kem_id` 0x0011.
#[allow(non_camel_case_types)]
pub type DHKEM_P384_HKDF_SHA384 = ECDHKEM<P384>;
/// DHKEM(P-521, HKDF-SHA512), `kem_id` 0x0012.
#[allow(non_camel_case_types)]
pub type DHKEM_P521_HKDF_SHA512 = ECDHKEM<P521>;

/// The encapsulator an [`ECCDHPublicKey`] hands out through [`EncapsulatingKey`]: `Encap` of
/// RFC 9180 Section 4.1, the ciphertext being the ephemeral public key `enc`. It borrows the
/// recipient's key.
pub struct ECDHKEMEncapsulator<'k, C: DHKEMCurve> {
    pk: &'k ECCDHPublicKey<C>,
}

impl<C: DHKEMCurve> Algorithm for ECDHKEMEncapsulator<'_, C> {
    const ALG_NAME: &'static str = ECDHKEM::<C>::ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = ECDHKEM::<C>::MAX_SECURITY_STRENGTH;
}

impl<C, const N_ENC: usize, const N_SECRET: usize> KEMEncapsulator<N_ENC, N_SECRET>
    for ECDHKEMEncapsulator<'_, C>
where
    C: DHKEMCurve<SharedSecret = KeyMaterial<N_SECRET>> + Curve<PkUncompressed = [u8; N_ENC]>,
{
    /// `Encap(pkR)`, drawing the ephemeral key pair from `rng`.
    ///
    /// # Errors
    /// [`KEMError::RNGError`] if `rng` is weaker than the curve or fails to deliver.
    fn encaps_out(
        &self,
        rng: &mut dyn RNG,
        ct: &mut [u8; N_ENC],
        ss: &mut KeyMaterial<N_SECRET>,
    ) -> Result<usize, KEMError> {
        ct.fill(0);
        ss.zeroize();
        C::encap_out(self.pk, rng, ct, ss)
    }
}

/// The ECC CDH public keys of the three curves encapsulate as that curve's DHKEM, with `()` as
/// the parameters.
impl<C, const N_ENC: usize, const N_SECRET: usize> EncapsulatingKey<(), N_ENC, N_SECRET>
    for ECCDHPublicKey<C>
where
    C: DHKEMCurve<SharedSecret = KeyMaterial<N_SECRET>> + Curve<PkUncompressed = [u8; N_ENC]>,
{
    type Algorithm = ECDHKEM<C>;
    type Encapsulator<'k> = ECDHKEMEncapsulator<'k, C>;

    /// With the `fips` feature, on P-256, P-384 and P-521, `KEMError::SelfTestNotPassed` unless
    /// the ECC CDH self-test, which this runs if it has not run, has passed.
    fn create_encapsulator<'k>(
        &'k self,
        _params: (),
    ) -> Result<ECDHKEMEncapsulator<'k, C>, KEMError> {
        kem_gate::<C>()?;
        Ok(ECDHKEMEncapsulator { pk: self })
    }
}

/// The decapsulator an [`ECCDHPrivateKey`] hands out through [`DecapsulatingKey`]: `Decap` of
/// RFC 9180 Section 4.1. It borrows the recipient's key.
pub struct ECDHKEMDecapsulator<'k, C: DHKEMCurve> {
    sk: &'k ECCDHPrivateKey<C>,
    /// `pk(skR)`, which `Decap` binds into the secret: computed once, when the worker is made.
    pk: ECCDHPublicKey<C>,
}

impl<C: DHKEMCurve> Algorithm for ECDHKEMDecapsulator<'_, C> {
    const ALG_NAME: &'static str = ECDHKEM::<C>::ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = ECDHKEM::<C>::MAX_SECURITY_STRENGTH;
}

impl<C, const N_ENC: usize, const N_SECRET: usize> KEMDecapsulator<N_ENC, N_SECRET>
    for ECDHKEMDecapsulator<'_, C>
where
    C: DHKEMCurve<SharedSecret = KeyMaterial<N_SECRET>> + Curve<PkUncompressed = [u8; N_ENC]>,
{
    /// `Decap(enc, skR)`, with the ciphertext `ct` as `enc`.
    ///
    /// # Errors
    /// [`KEMError::DecapsulationFailed`] if `ct` is not an uncompressed point on the curve.
    fn decaps_out(
        &self,
        ct: &[u8; N_ENC],
        ss: &mut KeyMaterial<N_SECRET>,
    ) -> Result<usize, KEMError> {
        ss.zeroize();
        C::decap_out(ct, self.sk, &self.pk, ss)
    }
}

/// The ECC CDH private keys of the three curves decapsulate as that curve's DHKEM, with `()` as
/// the parameters.
impl<C, const N_ENC: usize, const N_SECRET: usize> DecapsulatingKey<(), N_ENC, N_SECRET>
    for ECCDHPrivateKey<C>
where
    C: DHKEMCurve<SharedSecret = KeyMaterial<N_SECRET>> + Curve<PkUncompressed = [u8; N_ENC]>,
{
    type Algorithm = ECDHKEM<C>;
    type Decapsulator<'k> = ECDHKEMDecapsulator<'k, C>;

    /// [`KEMError::KeyMaterialError`] for a key that was never filled; with the `fips` feature,
    /// `KEMError::SelfTestNotPassed` unless the ECC CDH self-test, which this runs if it has not
    /// run, has passed.
    fn create_decapsulator<'k>(
        &'k self,
        _params: (),
    ) -> Result<ECDHKEMDecapsulator<'k, C>, KEMError> {
        kem_gate::<C>()?;
        self.check_filled()?;
        let (x, y) = public_point_wiped::<C>(self.scalar());
        Ok(ECDHKEMDecapsulator { sk: self, pk: ECCDHPublicKey::at(x, y) })
    }
}

/// `AuthEncap(pkR, skS)` of the curve's DHKEM (RFC 9180 Section 4.1), on the recipient's public
/// key: what HPKE's Auth and AuthPSK modes run over.
impl<C, const N_ENC: usize, const N_SECRET: usize> AuthEncapsulatingKey<N_ENC, N_SECRET>
    for ECCDHPublicKey<C>
where
    C: DHKEMCurve<SharedSecret = KeyMaterial<N_SECRET>> + Curve<PkUncompressed = [u8; N_ENC]>,
{
    type SenderPrivateKey = ECCDHPrivateKey<C>;

    /// # Errors
    /// [`KEMError::RNGError`] if `rng` is weaker than the curve or fails to deliver;
    /// [`KEMError::KeyMaterialError`] if `sk_s` has not been filled.
    fn auth_encaps_out(
        &self,
        rng: &mut dyn RNG,
        sk_s: &ECCDHPrivateKey<C>,
        enc: &mut [u8; N_ENC],
        ss: &mut KeyMaterial<N_SECRET>,
    ) -> Result<usize, KEMError> {
        enc.fill(0);
        ss.zeroize();
        crate::service_gate::admit_kem()?;
        sk_s.check_filled()?;
        C::auth_encap_out(self, sk_s, rng, enc, ss)
    }
}

/// `AuthDecap(enc, skR, pkS)` of the curve's DHKEM (RFC 9180 Section 4.1), on the recipient's
/// private key.
impl<C, const N_ENC: usize, const N_SECRET: usize> AuthDecapsulatingKey<N_ENC, N_SECRET>
    for ECCDHPrivateKey<C>
where
    C: DHKEMCurve<SharedSecret = KeyMaterial<N_SECRET>> + Curve<PkUncompressed = [u8; N_ENC]>,
{
    type SenderPublicKey = ECCDHPublicKey<C>;

    /// # Errors
    /// [`KEMError::DecapsulationFailed`] if `enc` is not an uncompressed point on the curve;
    /// [`KEMError::KeyMaterialError`] if this key has not been filled.
    fn auth_decaps_out(
        &self,
        enc: &[u8; N_ENC],
        pk_s: &ECCDHPublicKey<C>,
        ss: &mut KeyMaterial<N_SECRET>,
    ) -> Result<usize, KEMError> {
        ss.zeroize();
        crate::service_gate::admit_kem()?;
        self.check_filled()?;
        // pk(skR), which AuthDecap binds into the secret.
        let (x, y) = public_point_wiped::<C>(self.scalar());
        C::auth_decap_out(enc, self, &ECCDHPublicKey::at(x, y), pk_s, ss)
    }
}
