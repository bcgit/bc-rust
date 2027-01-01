//! EC private keys (RFC 5915) and X25519 and X448 private keys (RFC 8410 Section 7) in
//! `PrivateKeyInfo`: keys OpenSSL 3.0 made (`pkcs8_data`, `openssl genpkey` and, for the EC
//! keys, `openssl pkcs8 -topk8 -nocrypt`, with the public key of each from `openssl pkey
//! -pubout`), and what is written and refused.
#![cfg(all(feature = "ecdh", feature = "std"))]

use bouncycastle_core::errors::{KeyAgreementError, SignatureError};
use bouncycastle_core::traits::{KeyPairGenerator, PrivateKey, PublicKey};
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::curve::Curve;
use bouncycastle_ec::eccdh::{ECCDHPrivateKey, ECCDHPublicKey};
use bouncycastle_ec::ecdsa::{ECDSAPrivateKey, ECDSAPublicKey};
use bouncycastle_ec::x448::{X448PrivateKey, X448PublicKey};
use bouncycastle_ec::x25519::{X25519PrivateKey, X25519PublicKey};
use bouncycastle_ec::{Bp256r1, Bp384r1, Bp512r1, P256, P384, P521, Secp256K1};
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{BitString, Config, ErrorKind, decode_from_slice};
use bouncycastle_pkix::pkcs::PrivateKeyInfo;
use bouncycastle_pkix::pkcs::algorithms::ExportablePrivateKey;
use bouncycastle_pkix::x509::SubjectPublicKeyInfo;
use bouncycastle_pkix::x509::algorithms::{NamedCurve, SubjectPublicKey};
use bouncycastle_rng::DefaultRNG;

fn data(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/pkcs8_data/{name}.der", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// What `key` writes, encoded.
fn written<K: ExportablePrivateKey>(key: &K) -> Vec<u8> {
    let mut scratch = vec![0xA5u8; K::PRIVATE_KEY_INFO_SCRATCH_LEN];
    let info = key.to_private_key_info(&mut scratch).unwrap();
    let mut der = vec![0u8; info.encoded_len().unwrap()];
    info.encode_out(&mut der).unwrap();
    der
}

/// OpenSSL's key on `C` is read as a signing key and as a key agreement key, each with
/// the public key OpenSSL gives for it, and each is written as a key that reads back.
fn an_ec_key_of<C, const SK_LEN: usize, const PK_LEN: usize>(name: &str)
where
    C: NamedCurve
        + bouncycastle_ec::ecdsa::ECDSACurve
        + Curve<ScalarBytes = [u8; SK_LEN], PkUncompressed = [u8; PK_LEN]>,
{
    let (der, public) = (data(name), data(&format!("{name}-pub")));
    let info = PrivateKeyInfo::from_der(&der).unwrap();
    let spki = decode_from_slice::<SubjectPublicKeyInfo<'_>>(&public, &Config::DER).unwrap();

    let signing: ECDSAPrivateKey<C, SHA256> = info.key().unwrap();
    assert_eq!(signing.pub_key().unwrap(), ECDSAPublicKey::from_spki(&spki).unwrap());
    let agreeing: ECCDHPrivateKey<C> = info.key().unwrap();
    assert_eq!(agreeing.pub_key().unwrap(), ECCDHPublicKey::from_spki(&spki).unwrap());

    // Written with the curve and the public key in the ECPrivateKey, which OpenSSL's has
    // the second of alone.
    let again = written(&signing);
    assert_eq!(again, written(&agreeing));
    let read = PrivateKeyInfo::from_der(&again).unwrap();
    assert_eq!(read.key::<ECDSAPrivateKey<C, SHA256>>().unwrap(), signing);
    assert_eq!(read.key::<ECCDHPrivateKey<C>>().unwrap(), agreeing);
    assert!(again.len() > der.len());
    assert!(again.len() <= <ECCDHPrivateKey<C>>::PRIVATE_KEY_INFO_SCRATCH_LEN);
}

#[test]
fn ec_keys_openssl_made_are_read_and_written() {
    an_ec_key_of::<P256, 32, 65>("ec-p256");
    an_ec_key_of::<P384, 48, 97>("ec-p384");
    an_ec_key_of::<P521, 66, 133>("ec-p521");
    an_ec_key_of::<Secp256K1, 32, 65>("ec-secp256k1");
    an_ec_key_of::<Bp256r1, 32, 65>("ec-bp256r1");
    an_ec_key_of::<Bp384r1, 48, 97>("ec-bp384r1");
    an_ec_key_of::<Bp512r1, 64, 129>("ec-bp512r1");
}

#[test]
fn x25519_and_x448_keys_openssl_made_are_read_and_written() {
    let info_der = data("x25519");
    let key: X25519PrivateKey = PrivateKeyInfo::from_der(&info_der).unwrap().key().unwrap();
    let spki = data("x25519-pub");
    let public = X25519PublicKey::from_spki(
        &decode_from_slice::<SubjectPublicKeyInfo<'_>>(&spki, &Config::DER).unwrap(),
    );
    assert_eq!(key.pub_key().unwrap(), public.unwrap());
    let again = written(&key);
    assert_eq!(again.len(), info_der.len());
    let read: X25519PrivateKey = PrivateKeyInfo::from_der(&again).unwrap().key().unwrap();
    assert_eq!(read, key);

    let info_der = data("x448");
    let key: X448PrivateKey = PrivateKeyInfo::from_der(&info_der).unwrap().key().unwrap();
    let spki = data("x448-pub");
    let public = X448PublicKey::from_spki(
        &decode_from_slice::<SubjectPublicKeyInfo<'_>>(&spki, &Config::DER).unwrap(),
    );
    assert_eq!(key.pub_key().unwrap(), public.unwrap());
    let again = written(&key);
    assert_eq!(again.len(), info_der.len());
    let read: X448PrivateKey = PrivateKeyInfo::from_der(&again).unwrap().key().unwrap();
    assert_eq!(read, key);
}

/// A key of another algorithm or curve, a public key that is another key's, and a scalar
/// of another length are refused, each kind of key with its own error.
#[test]
fn what_is_refused() {
    let p256 = data("ec-p256");
    let info = PrivateKeyInfo::from_der(&p256).unwrap();
    assert_eq!(info.key::<ECDSAPrivateKey<P384, SHA256>>(), Err(PKIXError::AlgorithmMismatch));
    assert_eq!(info.key::<ECCDHPrivateKey<Bp256r1>>(), Err(PKIXError::AlgorithmMismatch));
    assert_eq!(info.key::<X25519PrivateKey>(), Err(PKIXError::AlgorithmMismatch));
    let x25519 = data("x25519");
    let x = PrivateKeyInfo::from_der(&x25519).unwrap();
    assert_eq!(x.key::<X448PrivateKey>(), Err(PKIXError::AlgorithmMismatch));
    assert_eq!(x.key::<ECCDHPrivateKey<P256>>(), Err(PKIXError::AlgorithmMismatch));

    // The last octet of the DER is the last of the public point.
    let mut other = p256.clone();
    *other.last_mut().unwrap() ^= 1;
    let info = PrivateKeyInfo::from_der(&other).unwrap();
    assert!(matches!(
        info.key::<ECDSAPrivateKey<P256, SHA256>>(),
        Err(PKIXError::Signature(SignatureError::DecodingError(_)))
    ));
    assert!(matches!(
        info.key::<ECCDHPrivateKey<P256>>(),
        Err(PKIXError::KeyAgreement(KeyAgreementError::DecodingError(_)))
    ));

    // A public key in the PrivateKeyInfo that is another key's.
    let (_, sk) = X25519PrivateKey::generate(&mut DefaultRNG::default()).unwrap();
    let (stranger, _) = X25519PrivateKey::generate(&mut DefaultRNG::default()).unwrap();
    let mut scratch = [0u8; 34];
    let info = sk.to_private_key_info(&mut scratch).unwrap();
    let mut spki = [0u8; 32];
    let stranger = stranger.to_spki(&mut spki).unwrap();
    let info = info.with_public_key(stranger.subject_public_key.clone());
    assert!(matches!(
        info.key::<X25519PrivateKey>(),
        Err(PKIXError::KeyAgreement(KeyAgreementError::DecodingError(_)))
    ));

    // A key that was never filled is not written, and a short scratch is refused.
    let empty = <ECDSAPrivateKey<P256, SHA256>>::zeroized();
    let mut scratch = [0xA5u8; 256];
    assert!(matches!(
        empty.to_private_key_info(&mut scratch),
        Err(PKIXError::InvalidForCreation(_))
    ));
    assert_eq!(scratch, [0u8; 256]);
    assert!(matches!(
        X448PrivateKey::zeroized().to_private_key_info(&mut scratch),
        Err(PKIXError::InvalidForCreation(_))
    ));
    // Short of the raw key, and short of the ECPrivateKey beside it: either way what is
    // asked for is the scratch the type names.
    let key: ECCDHPrivateKey<P256> = PrivateKeyInfo::from_der(&p256).unwrap().key().unwrap();
    const P256_SCRATCH: usize =
        <ECCDHPrivateKey<P256> as ExportablePrivateKey>::PRIVATE_KEY_INFO_SCRATCH_LEN;
    assert_eq!(P256_SCRATCH, 2 * (32 + 65) + 30);
    for short in [90, 200] {
        scratch.fill(0xA5);
        let Err(PKIXError::ASN1(error)) = key.to_private_key_info(&mut scratch[..short]) else {
            panic!("a short scratch")
        };
        assert_eq!(*error.kind(), ErrorKind::InsufficientSize { required: P256_SCRATCH });
        assert_eq!(scratch[..short], [0u8; 256][..short]);
    }
    let x: X25519PrivateKey = PrivateKeyInfo::from_der(&x25519).unwrap().key().unwrap();
    let Err(PKIXError::ASN1(error)) = x.to_private_key_info(&mut scratch[..33]) else {
        panic!("a short scratch")
    };
    assert_eq!(*error.kind(), ErrorKind::InsufficientSize { required: 34 });
}

/// An `ECPrivateKey` (RFC 5915 Section 3) on P-256, each field as given: the curve as its
/// identifier's contents, the public key with its count of unused bits.
fn ec_private_key(
    version: u8,
    scalar: &[u8],
    curve: Option<&[u8]>,
    public: Option<(u8, &[u8])>,
) -> Vec<u8> {
    let tlv = |tag: u8, contents: &[u8]| {
        let mut out = vec![tag, u8::try_from(contents.len()).unwrap()];
        assert!(contents.len() < 128);
        out.extend_from_slice(contents);
        out
    };
    let mut fields = tlv(0x02, &[version]);
    fields.extend(tlv(0x04, scalar));
    if let Some(curve) = curve {
        fields.extend(tlv(0xA0, &tlv(0x06, curve)));
    }
    if let Some((unused, point)) = public {
        let mut bits = vec![unused];
        bits.extend_from_slice(point);
        fields.extend(tlv(0xA1, &tlv(0x03, &bits)));
    }
    tlv(0x30, &fields)
}

/// The fields of the `ECPrivateKey`, and the public key beside it in the `PrivateKeyInfo`,
/// each checked on its own.
#[test]
fn the_ec_private_key_s_fields() {
    const P256_OID: [u8; 8] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
    const P384_OID: [u8; 5] = [0x2B, 0x81, 0x04, 0x00, 0x22];
    let mut rng = DefaultRNG::default();
    let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
    let (stranger, _) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
    let (mut scalar, mut point, mut other) = ([0u8; 32], [0u8; 65], [0u8; 65]);
    sk.encode_out(&mut scalar);
    pk.encode_out(&mut point);
    stranger.encode_out(&mut other);

    let p256 = data("ec-p256");
    let algorithm = PrivateKeyInfo::from_der(&p256).unwrap().private_key_algorithm.clone();
    let read = |inner: &[u8], outer: Option<&[u8; 65]>| {
        let mut info = PrivateKeyInfo::new(algorithm.clone(), inner);
        if let Some(outer) = outer {
            info = info.with_public_key(BitString::new(0, outer).unwrap());
        }
        let signing = info.key::<ECDSAPrivateKey<P256, SHA256>>();
        let agreeing = info.key::<ECCDHPrivateKey<P256>>();
        assert_eq!(signing.is_ok(), agreeing.is_ok());
        match (&signing, &agreeing) {
            (Err(PKIXError::AlgorithmMismatch), Err(e)) => {
                assert_eq!(*e, PKIXError::AlgorithmMismatch)
            }
            (Err(PKIXError::ASN1(_)), Err(e)) => assert!(matches!(e, PKIXError::ASN1(_))),
            (Err(e), Err(f)) => {
                assert!(
                    matches!(e, PKIXError::Signature(SignatureError::DecodingError(_))),
                    "{e:?}"
                );
                assert!(
                    matches!(f, PKIXError::KeyAgreement(KeyAgreementError::DecodingError(_))),
                    "{f:?}"
                );
            }
            _ => {}
        }
        signing
    };

    // With and without the curve and the public key, and the public key in either place
    // or both.
    for curve in [None, Some(&P256_OID[..])] {
        for inner in [None, Some((0, &point[..]))] {
            for outer in [None, Some(&point)] {
                assert_eq!(read(&ec_private_key(1, &scalar, curve, inner), outer).unwrap(), sk);
            }
        }
    }
    // In BER: the SEQUENCE with an indefinite length.
    let definite = ec_private_key(1, &scalar, Some(&P256_OID), Some((0, &point)));
    let mut indefinite = vec![0x30, 0x80];
    indefinite.extend_from_slice(&definite[2..]);
    indefinite.extend_from_slice(&[0, 0]);
    assert_eq!(read(&indefinite, None).unwrap(), sk);

    // A public key that is another key's, in either place, whatever the other holds.
    for (inner, outer) in [
        (Some(&other), None),
        (None, Some(&other)),
        (Some(&point), Some(&other)),
        (Some(&other), Some(&point)),
    ] {
        let key = ec_private_key(1, &scalar, None, inner.map(|point| (0, &point[..])));
        assert!(matches!(read(&key, outer), Err(PKIXError::Signature(_))));
    }
    // Another version, another curve, unused bits, and a scalar that is not the curve's
    // length or is not below its order.
    assert!(matches!(
        read(&ec_private_key(2, &scalar, None, None), None),
        Err(PKIXError::Signature(_))
    ));
    assert_eq!(
        read(&ec_private_key(1, &scalar, Some(&P384_OID), None), None),
        Err(PKIXError::AlgorithmMismatch)
    );
    assert!(matches!(
        read(&ec_private_key(1, &scalar, None, Some((1, &point))), None),
        Err(PKIXError::Signature(_))
    ));
    for bad in [&scalar[1..], &[0xFF; 32][..], &[0u8; 32][..], &[0u8; 33][..]] {
        assert!(matches!(
            read(&ec_private_key(1, bad, None, None), None),
            Err(PKIXError::Signature(_))
        ));
    }
    assert!(matches!(read(&definite[..definite.len() - 1], None), Err(PKIXError::ASN1(_))));
}

/// A public key beside an X448 key that is another key's.
#[test]
fn an_x448_key_with_another_keys_public_key_is_refused() {
    let mut rng = DefaultRNG::default();
    let (own, sk) = X448PrivateKey::generate(&mut rng).unwrap();
    let (stranger, _) = X448PrivateKey::generate(&mut rng).unwrap();
    let (mut scratch, mut spki, mut own_spki) = ([0u8; 58], [0u8; 56], [0u8; 56]);
    let info = sk.to_private_key_info(&mut scratch).unwrap();
    let own = own.to_spki(&mut own_spki).unwrap().subject_public_key.clone();
    assert_eq!(info.clone().with_public_key(own).key::<X448PrivateKey>().unwrap(), sk);
    let stranger = stranger.to_spki(&mut spki).unwrap().subject_public_key.clone();
    assert!(matches!(
        info.with_public_key(stranger).key::<X448PrivateKey>(),
        Err(PKIXError::KeyAgreement(KeyAgreementError::DecodingError(_)))
    ));
}
