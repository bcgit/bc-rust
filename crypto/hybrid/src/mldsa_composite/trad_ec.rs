//! The elliptic-curve traditional components, from [`bouncycastle_ec`]: their keys in that
//! crate's raw encodings, and their signatures as RFC 10073 Section 4 has them.
//!
//! - ECDSA: the public key the uncompressed point `04 || X || Y` (SEC 1 Section 2.3.3), which
//!   Section 4 requires ("MUST be encoded as an uncompressed X9.62 ..., including the leading
//!   byte 0x04"), the private key the scalar at the curve's width, and the signature a DER
//!   `Ecdsa-Sig-Value` (RFC 3279 Section 2.2.3). RFC 10073's private key encoding, an
//!   `ECPrivateKey`, is written and read by `bouncycastle-pkix`.
//! - Ed25519 and Ed448: RFC 8032 Section 3's encodings, the private key the raw 32 or 57 bytes,
//!   which are RFC 10073's too.

use crate::mldsa_composite::engine::TradComponent;
use bouncycastle_core::errors::{KeyDecodingError, SignatureError};
use bouncycastle_core::signature_key::{
    DeterministicOneShotSigningKey, OneShotVerifyingKey, SigningKey,
};
use bouncycastle_core::traits::{
    Algorithm, CollisionResistantHash, FinishToken, KeyPairGenerator, PrivateKey, PublicKey, RNG,
    SignatureSigner,
};
use bouncycastle_ec::curve::Curve;
use bouncycastle_ec::ecdsa::{
    ECDSA, ECDSACurve, ECDSAHash, ECDSAPrivateKey, ECDSAPublicKey, ECDSASigner,
};
use bouncycastle_ec::ed448::{ED448_NAME, Ed448, Ed448PrivateKey, Ed448PublicKey};
use bouncycastle_ec::ed25519::{ED25519_NAME, Ed25519, Ed25519PrivateKey, Ed25519PublicKey};
use bouncycastle_ec::{ed448, ed25519};

/// The octets of a DER TLV whose content is `content_len` octets: its tag, its length in the
/// fewest octets (X.690 Section 10.1), and the content.
const fn tlv_len(content_len: usize) -> usize {
    let length_octets = if content_len < 0x80 {
        1
    } else if content_len < 0x100 {
        2
    } else {
        3
    };
    1 + length_octets + content_len
}

/// The longest DER `Ecdsa-Sig-Value` for a curve whose order is `order_bits` long: `r` and `s`
/// are below the order, so each INTEGER's content is at most the order's byte length, and one
/// sign octet more only where the order's top bit is a byte's top bit (it is for the 256- and
/// 384-bit curves, not for P-521). RFC 10073 Appendix A's sizes are these.
const fn ecdsa_sig_max_len(order_bits: usize) -> usize {
    let bytes = order_bits.div_ceil(8);
    let content = if order_bits.is_multiple_of(8) { bytes + 1 } else { bytes };
    tlv_len(2 * tlv_len(content))
}

/// What a signer returns for a buffer of the wrong length, which the composite never passes: its
/// buffers are cut at the components' lengths.
const SHORT: SignatureError = SignatureError::LengthError("output buffer is too short");

/// SEC 1 Section 2.3.3's indicator of an uncompressed point, the one form RFC 10073 Section 4
/// allows.
const UNCOMPRESSED: u8 = 0x04;

/// ECDSA over the curve `C` with the hash `H`, whose private scalar is `SK_LEN` bytes, public
/// point `PK_LEN` uncompressed and raw signature `r || s` `RAW_SIG_LEN`.
impl<C, H, const SK_LEN: usize, const PK_LEN: usize, const RAW_SIG_LEN: usize> TradComponent
    for ECDSA<C, H>
where
    C: ECDSACurve
        + Curve<
            ScalarBytes = [u8; SK_LEN],
            PkUncompressed = [u8; PK_LEN],
            Signature = [u8; RAW_SIG_LEN],
        > + 'static,
    H: ECDSAHash + CollisionResistantHash + 'static,
{
    type PublicKey = ECDSAPublicKey<C, H>;
    type PrivateKey = ECDSAPrivateKey<C, H>;
    type Signer<'k> = ECDSASigner<'k, C, H>;

    const NAME: &'static str = <ECDSA<C, H> as Algorithm>::ALG_NAME;
    const PK_LEN: usize = PK_LEN;
    const SK_LEN: usize = SK_LEN;
    const SIG_MAX_LEN: usize = ecdsa_sig_max_len(C::ORDER_BITS);
    const SIG_LEN_IS_FIXED: bool = false;

    fn zeroized() -> ECDSAPrivateKey<C, H> {
        ECDSAPrivateKey::zeroized()
    }

    fn generate_out(
        rng: &mut dyn RNG,
        sk: &mut ECDSAPrivateKey<C, H>,
    ) -> Result<(), SignatureError> {
        <ECDSAPrivateKey<C, H> as KeyPairGenerator>::generate_out(rng, sk)
    }

    fn pub_key(sk: &ECDSAPrivateKey<C, H>) -> Result<ECDSAPublicKey<C, H>, SignatureError> {
        sk.pub_key()
    }

    fn encode_public_key(pk: &ECDSAPublicKey<C, H>, out: &mut [u8]) {
        if let Some(out) = out.first_chunk_mut::<PK_LEN>() {
            <ECDSAPublicKey<C, H> as PublicKey<PK_LEN>>::encode_out(pk, out);
        }
    }

    // The ECDSA module also reads the compressed form, which is shorter, and would read another
    // point form of this length were there one; RFC 10073 allows the uncompressed alone, so that
    // a composite public key has one encoding.
    fn decode_public_key(bytes: &[u8]) -> Result<ECDSAPublicKey<C, H>, KeyDecodingError> {
        if bytes.len() != PK_LEN || bytes.first() != Some(&UNCOMPRESSED) {
            return Err(KeyDecodingError(
                "an ECDSA component's public key is the uncompressed point (RFC 10073 Section 4)",
            ));
        }
        <ECDSAPublicKey<C, H> as PublicKey<PK_LEN>>::from_bytes(bytes)
    }

    fn encode_private_key(sk: &ECDSAPrivateKey<C, H>, out: &mut [u8]) {
        if let Some(out) = out.first_chunk_mut::<SK_LEN>() {
            <ECDSAPrivateKey<C, H> as PrivateKey<SK_LEN>>::encode_out(sk, out);
        }
    }

    fn decode_private_key_out(
        bytes: &[u8],
        sk: &mut ECDSAPrivateKey<C, H>,
    ) -> Result<(), KeyDecodingError> {
        *sk = <ECDSAPrivateKey<C, H> as PrivateKey<SK_LEN>>::from_bytes(bytes)?;
        Ok(())
    }

    fn create_signer<'k>(
        sk: &'k ECDSAPrivateKey<C, H>,
        rng: &mut dyn RNG,
    ) -> Result<ECDSASigner<'k, C, H>, SignatureError> {
        <ECDSAPrivateKey<C, H> as SigningKey<ECDSA<C, H>, RAW_SIG_LEN>>::create_signer(sk, (), rng)
    }

    fn finish_signer(
        signer: &mut ECDSASigner<'_, C, H>,
        token: &FinishToken,
        msg: &[u8],
        out: &mut [u8],
    ) -> Result<usize, SignatureError> {
        <ECDSASigner<'_, C, H> as SignatureSigner<RAW_SIG_LEN>>::do_update(signer, msg);
        // `r || s` is public once made, so it needs no wiping.
        let mut raw = [0u8; RAW_SIG_LEN];
        <ECDSASigner<'_, C, H> as SignatureSigner<RAW_SIG_LEN>>::finish_signature_into(
            signer, token, &mut raw,
        )?;
        bouncycastle_ec::ecdsa::der::encode(&raw, out)
    }

    fn verify(pk: &ECDSAPublicKey<C, H>, msg: &[u8], sig: &[u8]) -> Result<(), SignatureError> {
        let mut raw = [0u8; RAW_SIG_LEN];
        bouncycastle_ec::ecdsa::der::decode(sig, &mut raw)
            .map_err(|_| SignatureError::SignatureVerificationFailed)?;
        <ECDSAPublicKey<C, H> as OneShotVerifyingKey<ECDSA<C, H>, RAW_SIG_LEN>>::verify(
            pk,
            msg,
            (),
            &raw,
        )
    }
}

/// Ed25519 (RFC 8032 Section 5.1), pure.
impl TradComponent for Ed25519 {
    type PublicKey = Ed25519PublicKey;
    type PrivateKey = Ed25519PrivateKey;
    // Ed25519 draws nothing and takes its message whole: the signer is the key, and signs at the
    // end.
    type Signer<'k> = &'k Ed25519PrivateKey;

    const NAME: &'static str = ED25519_NAME;
    const PK_LEN: usize = ed25519::PK_LEN;
    const SK_LEN: usize = ed25519::SK_LEN;
    const SIG_MAX_LEN: usize = ed25519::SIG_LEN;
    const SIG_LEN_IS_FIXED: bool = true;

    fn zeroized() -> Ed25519PrivateKey {
        Ed25519PrivateKey::zeroized()
    }

    fn generate_out(rng: &mut dyn RNG, sk: &mut Ed25519PrivateKey) -> Result<(), SignatureError> {
        <Ed25519PrivateKey as KeyPairGenerator>::generate_out(rng, sk)
    }

    fn pub_key(sk: &Ed25519PrivateKey) -> Result<Ed25519PublicKey, SignatureError> {
        sk.pub_key()
    }

    fn encode_public_key(pk: &Ed25519PublicKey, out: &mut [u8]) {
        if let Some(out) = out.first_chunk_mut::<{ ed25519::PK_LEN }>() {
            <Ed25519PublicKey as PublicKey<{ ed25519::PK_LEN }>>::encode_out(pk, out);
        }
    }

    fn decode_public_key(bytes: &[u8]) -> Result<Ed25519PublicKey, KeyDecodingError> {
        <Ed25519PublicKey as PublicKey<{ ed25519::PK_LEN }>>::from_bytes(bytes)
    }

    fn encode_private_key(sk: &Ed25519PrivateKey, out: &mut [u8]) {
        if let Some(out) = out.first_chunk_mut::<{ ed25519::SK_LEN }>() {
            <Ed25519PrivateKey as PrivateKey<{ ed25519::SK_LEN }>>::encode_out(sk, out);
        }
    }

    fn decode_private_key_out(
        bytes: &[u8],
        sk: &mut Ed25519PrivateKey,
    ) -> Result<(), KeyDecodingError> {
        Ed25519PrivateKey::from_bytes_out(bytes, sk)
    }

    fn create_signer<'k>(
        sk: &'k Ed25519PrivateKey,
        _rng: &mut dyn RNG,
    ) -> Result<&'k Ed25519PrivateKey, SignatureError> {
        Ok(sk)
    }

    // A one-shot: there is no worker to finish.
    fn finish_signer(
        sk: &mut &Ed25519PrivateKey,
        _token: &FinishToken,
        msg: &[u8],
        out: &mut [u8],
    ) -> Result<usize, SignatureError> {
        let (out, _) = out.split_first_chunk_mut::<{ ed25519::SIG_LEN }>().ok_or(SHORT)?;
        <Ed25519PrivateKey as DeterministicOneShotSigningKey<Ed25519, { ed25519::SIG_LEN }>>::sign_deterministic_out(*sk, msg, (), out)
    }

    fn verify(pk: &Ed25519PublicKey, msg: &[u8], sig: &[u8]) -> Result<(), SignatureError> {
        <Ed25519PublicKey as OneShotVerifyingKey<Ed25519, { ed25519::SIG_LEN }>>::verify(
            pk,
            msg,
            (),
            sig,
        )
    }
}

/// Ed448 (RFC 8032 Section 5.2), pure, with the empty context: RFC 10073 Section 3.2, "Some
/// implementations of the EdDSA component primitive can also expose a ctx parameter, but even
/// if present, this is not used by Composite ML-DSA."
impl TradComponent for Ed448 {
    type PublicKey = Ed448PublicKey;
    type PrivateKey = Ed448PrivateKey;
    // As for Ed25519.
    type Signer<'k> = &'k Ed448PrivateKey;

    const NAME: &'static str = ED448_NAME;
    const PK_LEN: usize = ed448::PK_LEN;
    const SK_LEN: usize = ed448::SK_LEN;
    const SIG_MAX_LEN: usize = ed448::SIG_LEN;
    const SIG_LEN_IS_FIXED: bool = true;

    fn zeroized() -> Ed448PrivateKey {
        Ed448PrivateKey::zeroized()
    }

    fn generate_out(rng: &mut dyn RNG, sk: &mut Ed448PrivateKey) -> Result<(), SignatureError> {
        <Ed448PrivateKey as KeyPairGenerator>::generate_out(rng, sk)
    }

    fn pub_key(sk: &Ed448PrivateKey) -> Result<Ed448PublicKey, SignatureError> {
        sk.pub_key()
    }

    fn encode_public_key(pk: &Ed448PublicKey, out: &mut [u8]) {
        if let Some(out) = out.first_chunk_mut::<{ ed448::PK_LEN }>() {
            <Ed448PublicKey as PublicKey<{ ed448::PK_LEN }>>::encode_out(pk, out);
        }
    }

    fn decode_public_key(bytes: &[u8]) -> Result<Ed448PublicKey, KeyDecodingError> {
        <Ed448PublicKey as PublicKey<{ ed448::PK_LEN }>>::from_bytes(bytes)
    }

    fn encode_private_key(sk: &Ed448PrivateKey, out: &mut [u8]) {
        if let Some(out) = out.first_chunk_mut::<{ ed448::SK_LEN }>() {
            <Ed448PrivateKey as PrivateKey<{ ed448::SK_LEN }>>::encode_out(sk, out);
        }
    }

    fn decode_private_key_out(
        bytes: &[u8],
        sk: &mut Ed448PrivateKey,
    ) -> Result<(), KeyDecodingError> {
        Ed448PrivateKey::from_bytes_out(bytes, sk)
    }

    fn create_signer<'k>(
        sk: &'k Ed448PrivateKey,
        _rng: &mut dyn RNG,
    ) -> Result<&'k Ed448PrivateKey, SignatureError> {
        Ok(sk)
    }

    // As for Ed25519.
    fn finish_signer(
        sk: &mut &Ed448PrivateKey,
        _token: &FinishToken,
        msg: &[u8],
        out: &mut [u8],
    ) -> Result<usize, SignatureError> {
        let (out, _) = out.split_first_chunk_mut::<{ ed448::SIG_LEN }>().ok_or(SHORT)?;
        <Ed448PrivateKey as DeterministicOneShotSigningKey<Ed448, { ed448::SIG_LEN }>>::sign_deterministic_out(*sk, msg, b"", out)
    }

    fn verify(pk: &Ed448PublicKey, msg: &[u8], sig: &[u8]) -> Result<(), SignatureError> {
        <Ed448PublicKey as OneShotVerifyingKey<Ed448, { ed448::SIG_LEN }>>::verify(
            pk, msg, b"", sig,
        )
    }
}
