//! The keys' own encodings inside a composite, the components' raw encodings one after the
//! other, and the ECDSA component's DER signature (RFC 10073 Section 4: "A signature MUST be
//! encoded as an Ecdsa-Sig-Value"): what each decoder takes and what it refuses. RFC 10073
//! Section 4's key serializations, which carry an RSA or ECDSA key as DER, are
//! `bouncycastle-pkix`'s, and its suite reads them.

mod mldsa_composite_common;

use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::signature_key::{OneShotSigningKey, OneShotVerifyingKey};
use bouncycastle_core::traits::{KeyPairGenerator, PrivateKey, PublicKey};
use bouncycastle_hybrid::mldsa_composite::*;
use bouncycastle_pqc::mldsa::MLDSA87_SIG_LEN;
use mldsa_composite_common::{der, elements, rng, sign};

const MSG: &[u8] = b"an encoding test";

#[allow(clippy::upper_case_acronyms)] // named for its traditional component, as RFC 8017 spells it
type RSA = MLDSA44_RSA2048_PSS_SHA256;
type EC = MLDSA65_ECDSA_P256_SHA512;

/// The RSA component's key is `bouncycastle_modexp`'s raw encoding, the public key `n || e` and
/// the private key `p || q || dP || dQ || qInv || e`, each validated as that module validates it.
#[test]
fn rsa_components() {
    let (pk, sk) = CompositeMLDSAPrivateKey::<RSA>::generate(&mut rng()).unwrap();
    let (pk_bytes, sk_bytes) = (pk.encode(), sk.encode());
    let trad_pk = RSA::MLDSA_PK_LEN;
    let e_at = RSA::PK_LEN - 8;
    assert_eq!(pk_bytes[e_at..], 65537u64.to_be_bytes(), "e, in eight octets");

    // Another odd exponent is another key, under which the private key's signatures do not
    // verify; an even one is no key at all.
    let mut other_e = pk_bytes;
    other_e[e_at..].copy_from_slice(&3u64.to_be_bytes());
    let other = CompositeMLDSAPublicKey::<RSA>::from_bytes(&other_e).unwrap();
    assert!(other != pk);
    let sig = sk.sign(MSG, b"", &mut rng()).unwrap();
    assert_eq!(other.verify(MSG, b"", &sig), Err(SignatureError::SignatureVerificationFailed));
    let mut even_e = pk_bytes;
    even_e[e_at..].copy_from_slice(&65538u64.to_be_bytes());
    assert!(CompositeMLDSAPublicKey::<RSA>::from_bytes(&even_e).is_err());
    // A modulus without its top bit set is not a 2048-bit one.
    let mut short_n = pk_bytes;
    short_n[trad_pk] = 0;
    assert!(CompositeMLDSAPublicKey::<RSA>::from_bytes(&short_n).is_err());

    // The private key's components must belong together.
    let half = 128;
    let d_p_at = 32 + 2 * half;
    let mut wrong_d_p = sk_bytes;
    wrong_d_p[d_p_at + half - 1] ^= 0x02;
    assert!(CompositeMLDSAPrivateKey::<RSA>::from_bytes(&wrong_d_p).is_err());
    let mut wrong_e = sk_bytes;
    wrong_e[RSA::SK_LEN - 8..].copy_from_slice(&65539u64.to_be_bytes());
    assert!(CompositeMLDSAPrivateKey::<RSA>::from_bytes(&wrong_e).is_err());

    // The same ML-DSA seed with another RSA key is another key.
    let (_, other_sk) = CompositeMLDSAPrivateKey::<RSA>::generate(&mut rng()).unwrap();
    let mut mixed = sk_bytes;
    mixed[32..].copy_from_slice(&other_sk.encode()[32..]);
    let mixed = CompositeMLDSAPrivateKey::<RSA>::from_bytes(&mixed).unwrap();
    assert!(mixed != sk);
    assert_eq!(mixed.pub_key().unwrap().encode()[..trad_pk], pk_bytes[..trad_pk]);
}

/// The ECDSA component's public key is the uncompressed point, the one form RFC 10073 Section 4
/// allows ("MUST be encoded as an uncompressed X9.62 [X9.62_2005], including the leading byte
/// 0x04"), so that a composite public key has one encoding; its private key is the scalar.
#[test]
fn ecdsa_points_are_uncompressed() {
    let (pk, sk) = CompositeMLDSAPrivateKey::<EC>::generate(&mut rng()).unwrap();
    let pk_bytes = pk.encode();
    let (mldsa, point) = pk_bytes.split_at(EC::MLDSA_PK_LEN);
    assert_eq!((point.len(), point[0]), (65, 0x04), "the uncompressed point");

    // The compressed form of the same point is shorter, and refused; so is a point of the
    // uncompressed length with any other first octet, SEC 1's hybrid forms among them.
    let mut compressed = vec![0x02 | (point[64] & 1)];
    compressed.extend_from_slice(&point[1..33]);
    assert!(CompositeMLDSAPublicKey::<EC>::from_bytes(&[mldsa, &compressed].concat()).is_err());
    for first in [0x00, 0x02, 0x03, 0x06 | (point[64] & 1), 0x05] {
        let mut other = pk_bytes;
        other[EC::MLDSA_PK_LEN] = first;
        assert!(CompositeMLDSAPublicKey::<EC>::from_bytes(&other).is_err(), "{first:#04x}");
    }
    let mut off_curve = pk_bytes;
    off_curve[EC::PK_LEN - 1] ^= 1;
    assert!(CompositeMLDSAPublicKey::<EC>::from_bytes(&off_curve).is_err());

    // The scalar: zero and past the order are no key.
    let sk_bytes = sk.encode();
    for scalar in [[0u8; 32], [0xFFu8; 32]] {
        let mut bad = sk_bytes;
        bad[32..].copy_from_slice(&scalar);
        assert!(CompositeMLDSAPrivateKey::<EC>::from_bytes(&bad).is_err());
    }
}

/// The ECDSA signature is DER, so a BER form of the same r and s is no signature, nor are the
/// two swapped.
#[test]
fn ecdsa_signature_is_der() {
    let (pk, sk) = CompositeMLDSAPrivateKey::<EC>::generate(&mut rng()).unwrap();
    // A signature two octets short of the longest, so that its BER form below, two octets
    // longer, is still of a length the algorithm's signatures have, and is refused for its
    // encoding rather than its length.
    let sig = loop {
        let sig = sign::<EC, { EC::SIG_MAX_LEN }>(&sk, MSG, b"", &mut rng()).unwrap();
        if sig.len() + 2 <= EC::SIG_MAX_LEN {
            break sig;
        }
    };
    let (mldsa_sig, ecdsa_sig) = sig.split_at(EC::MLDSA_SIG_LEN);
    let parts = elements(ecdsa_sig);
    assert_eq!(parts.len(), 2, "r, s");
    let (r, s) = (der(0x02, parts[0]), der(0x02, parts[1]));
    let padded_r = der(0x02, &[&[0u8, 0u8][..], parts[0]].concat());
    let ber = [mldsa_sig, &der(0x30, &[padded_r, s.clone()].concat())].concat();
    assert_eq!(pk.verify(MSG, b"", &ber), Err(SignatureError::SignatureVerificationFailed));
    let swapped = [mldsa_sig, &der(0x30, &[s, r].concat())].concat();
    assert_eq!(pk.verify(MSG, b"", &swapped), Err(SignatureError::SignatureVerificationFailed));
}

/// P-521's order is 521 bits, so neither r nor s ever takes a sign octet, and the longest
/// signature is RFC 10073 Appendix A's, 139 bytes for ECDSA.
#[test]
fn p521_signatures_fit_sig_max_len() {
    type P521 = MLDSA87_ECDSA_P521_SHA512;
    let (pk, sk) = CompositeMLDSAPrivateKey::<P521>::generate(&mut rng()).unwrap();
    let mut rng = rng();
    for _ in 0..8 {
        let sig = sign::<P521, { P521::SIG_MAX_LEN }>(&sk, MSG, b"", &mut rng).unwrap();
        assert!(sig.len() <= P521::SIG_MAX_LEN && sig.len() > MLDSA87_SIG_LEN + 8);
        pk.verify(MSG, b"", &sig).unwrap();
    }
    assert_eq!(P521::SIG_MAX_LEN, MLDSA87_SIG_LEN + 139);
}
