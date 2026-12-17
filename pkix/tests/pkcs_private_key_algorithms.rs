//! ML-DSA and ML-KEM private keys in `PrivateKeyInfo`: the example keys of RFC 9881
//! Appendix C.1 and C.4 and of RFC 9935 Appendix C.1 and C.4 (`pkcs8_data`, the DER of each
//! PEM block), and what is written and refused.
#![cfg(all(feature = "mldsa", feature = "mlkem", feature = "std"))]

use bouncycastle_core::errors::{KEMError, SignatureError};
use bouncycastle_core::traits::{KeyPairGenerator, PrivateKey, PublicKey};
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{BitString, ErrorKind, Null};
use bouncycastle_pkix::pkcs::PrivateKeyInfo;
use bouncycastle_pkix::pkcs::algorithms::ExportablePrivateKey;
use bouncycastle_pkix::x509::{AlgorithmIdentifier, AlgorithmParameters, oid};
use bouncycastle_pqc::PreferredKeyFormat;
use bouncycastle_pqc::mldsa::{MLDSA44PrivateKey, MLDSA65PrivateKey, MLDSA87PrivateKey};
use bouncycastle_pqc::mlkem::{MLKEM512PrivateKey, MLKEM768PrivateKey, MLKEM1024PrivateKey};
use bouncycastle_rng::DefaultRNG;

/// The preference of an ML-DSA or an ML-KEM key, whose setters differ in their error.
trait Preferring: ExportablePrivateKey + Clone {
    fn preferred(&self) -> PreferredKeyFormat;
    fn prefer(&mut self, format: PreferredKeyFormat) -> Result<(), ()>;
}

macro_rules! preferring {
    ($($key:ty),*) => {$(
        impl Preferring for $key {
            fn preferred(&self) -> PreferredKeyFormat {
                self.preferred_format()
            }
            fn prefer(&mut self, format: PreferredKeyFormat) -> Result<(), ()> {
                self.set_preferred_format(format).map_err(|_| ())
            }
        }
    )*};
}
preferring!(
    MLDSA44PrivateKey, MLDSA65PrivateKey, MLDSA87PrivateKey, MLKEM512PrivateKey,
    MLKEM768PrivateKey, MLKEM1024PrivateKey
);

fn data(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/pkcs8_data/{name}.der", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// A decoding error of the key's kind: a signature key's is not a KEM key's.
fn is_malformed<K: core::fmt::Debug + 'static>(result: Result<K, PKIXError>, what: &str) {
    let kem = core::any::type_name::<K>().contains("MLKEM");
    match result {
        Err(PKIXError::Signature(SignatureError::DecodingError(_))) if !kem => {}
        Err(PKIXError::KEM(KEMError::DecodingError(_))) if kem => {}
        other => panic!("{what}: {other:?}"),
    }
}

/// A `PrivateKeyInfo` over `private_key` for ML-DSA-44 or ML-KEM-512.
fn info_of(kem: bool, private_key: &[u8]) -> PrivateKeyInfo<'_> {
    let algorithm = if kem { oid::ID_ALG_ML_KEM_512 } else { oid::ID_ML_DSA_44 };
    PrivateKeyInfo::new(AlgorithmIdentifier::new(algorithm), private_key)
}

/// The three forms of one example are one key. The key from the seed or from both, which
/// holds its seed, is written as the `both` form, and the key from the expanded form as
/// that: each the octets of the RFC's example.
fn the_examples_of<K, const SK_LEN: usize>(set: &str)
where
    K: Preferring + PrivateKey<SK_LEN> + PartialEq + core::fmt::Debug,
{
    let [seed_der, expanded_der, both_der] =
        ["seed", "expanded", "both"].map(|form| data(&format!("{set}-{form}")));
    let seed_info = PrivateKeyInfo::from_der(&seed_der).unwrap();
    let expanded_info = PrivateKeyInfo::from_der(&expanded_der).unwrap();
    let from_seed: K = seed_info.key().unwrap();
    let from_expanded: K = expanded_info.key().unwrap();
    let from_both: K = PrivateKeyInfo::from_der(&both_der).unwrap().key().unwrap();
    assert_eq!(from_seed, from_expanded);
    assert_eq!(from_seed, from_both);

    let mut scratch = vec![0xA5u8; K::PRIVATE_KEY_INFO_SCRATCH_LEN];
    for (key, read) in
        [(&from_seed, &both_der), (&from_both, &both_der), (&from_expanded, &expanded_der)]
    {
        let info = key.to_private_key_info(&mut scratch).unwrap();
        let mut der = vec![0u8; info.encoded_len().unwrap()];
        info.encode_out(&mut der).unwrap();
        assert_eq!(&der, read);
    }
    // Each form the key can be told to prefer: the octets of the RFC's examples. A key read
    // from an expanded key has no seed, prefers the expanded key and is written as it.
    assert_eq!(from_seed.preferred(), PreferredKeyFormat::Both);
    assert_eq!(from_both.preferred(), PreferredKeyFormat::Both);
    assert_eq!(from_expanded.preferred(), PreferredKeyFormat::ExpandedKey);
    for key in [&from_seed, &from_both] {
        for (form, read) in [
            (PreferredKeyFormat::SeedOnly, &seed_der),
            (PreferredKeyFormat::ExpandedKey, &expanded_der),
            (PreferredKeyFormat::Both, &both_der),
        ] {
            let mut key = key.clone();
            key.prefer(form).unwrap();
            assert_eq!(key.preferred(), form);
            scratch.fill(0xA5);
            let info = key.to_private_key_info(&mut scratch).unwrap();
            let len = info.private_key.as_bytes().len();
            let mut der = vec![0u8; info.encoded_len().unwrap()];
            info.encode_out(&mut der).unwrap();
            assert_eq!(&der, read, "{form:?}");
            assert!(scratch[len..].iter().all(|b| *b == 0), "{form:?}");
            // In a scratch of its own length, and not in one an octet shorter, which is
            // left cleared.
            scratch.fill(0xA5);
            assert!(key.to_private_key_info(&mut scratch[..len]).is_ok());
            scratch.fill(0xA5);
            let e = key.to_private_key_info(&mut scratch[..len - 1]).map(|_| ()).unwrap_err();
            let PKIXError::ASN1(e) = e else { panic!("{e:?}") };
            assert_eq!(e.kind(), &ErrorKind::InsufficientSize { required: len }, "{form:?}");
            assert!(scratch[..len - 1].iter().all(|b| *b == 0), "{form:?}");
            // The preference is no part of the key.
            assert_eq!(&key, &from_seed);
        }
    }
    // A key with no seed takes no form that has one, and keeps the one it had.
    let mut no_seed = from_expanded.clone();
    assert!(no_seed.prefer(PreferredKeyFormat::SeedOnly).is_err());
    assert!(no_seed.prefer(PreferredKeyFormat::Both).is_err());
    no_seed.prefer(PreferredKeyFormat::ExpandedKey).unwrap();
    assert_eq!(no_seed.preferred(), PreferredKeyFormat::ExpandedKey);

    let both_info = PrivateKeyInfo::from_der(&both_der).unwrap();
    assert_eq!(K::PRIVATE_KEY_INFO_SCRATCH_LEN, both_info.private_key.as_bytes().len());

    // A scratch one octet short of the form written.
    for (key, len) in [
        (&from_seed, K::PRIVATE_KEY_INFO_SCRATCH_LEN),
        (&from_expanded, expanded_info.private_key.as_bytes().len()),
    ] {
        let e = key.to_private_key_info(&mut scratch[..len - 1]).map(|_| ()).unwrap_err();
        let PKIXError::ASN1(e) = e else { panic!("{e:?}") };
        assert_eq!(e.kind(), &ErrorKind::InsufficientSize { required: len });
        assert!(key.to_private_key_info(&mut scratch[..len]).is_ok());
    }
}

#[test]
fn rfc_9881_examples() {
    the_examples_of::<MLDSA44PrivateKey, 2560>("ml-dsa-44");
    the_examples_of::<MLDSA65PrivateKey, 4032>("ml-dsa-65");
    the_examples_of::<MLDSA87PrivateKey, 4896>("ml-dsa-87");
}

#[test]
fn rfc_9935_examples() {
    the_examples_of::<MLKEM512PrivateKey, 1632>("ml-kem-512");
    the_examples_of::<MLKEM768PrivateKey, 2400>("ml-kem-768");
    the_examples_of::<MLKEM1024PrivateKey, 3168>("ml-kem-1024");
}

/// RFC 9881 Appendix C.4 and RFC 9935 Appendix C.4.1.
#[test]
fn the_bad_examples() {
    let key = |name: &str| data(name);
    // Seed and expanded key that are not one key: "the recipient MUST reject".
    let der = key("ml-dsa-44-bad-both");
    is_malformed(PrivateKeyInfo::from_der(&der).unwrap().key::<MLDSA44PrivateKey>(), "both");
    for name in ["ml-kem-512-bad-both", "ml-kem-512-bad-z", "ml-kem-512-bad-hash"] {
        let der = key(name);
        is_malformed(PrivateKeyInfo::from_der(&der).unwrap().key::<MLKEM512PrivateKey>(), name);
    }
    // An expanded key alone whose parts are not of one key pair is not detected, as the
    // appendices say of an implementation that does not regenerate the public key.
    for name in ["ml-dsa-44-bad-tr", "ml-dsa-44-bad-t0"] {
        let der = key(name);
        assert!(PrivateKeyInfo::from_der(&der).unwrap().key::<MLDSA44PrivateKey>().is_ok());
    }
    let der = key("ml-kem-512-bad-s");
    assert!(PrivateKeyInfo::from_der(&der).unwrap().key::<MLKEM512PrivateKey>().is_ok());
}

#[test]
fn what_is_refused() {
    let der = data("ml-dsa-44-seed");
    let info = PrivateKeyInfo::from_der(&der).unwrap();
    let key: MLDSA44PrivateKey = info.key().unwrap();

    // Another parameter set's identifier, another algorithm's, and parameters.
    assert_eq!(info.key::<MLDSA65PrivateKey>().unwrap_err(), PKIXError::AlgorithmMismatch);
    assert_eq!(info.key::<MLKEM512PrivateKey>().unwrap_err(), PKIXError::AlgorithmMismatch);
    let mut with_parameters = info.clone();
    with_parameters.private_key_algorithm.parameters = Some(AlgorithmParameters::Null(Null));
    assert_eq!(
        with_parameters.key::<MLDSA44PrivateKey>().unwrap_err(),
        PKIXError::AlgorithmMismatch
    );

    // The private key: a seed of another length, under another tag, with octets after it,
    // and an expanded key of another length.
    let seed = info.private_key.as_bytes();
    let mut short = seed[..33].to_vec();
    short[1] = 31;
    let mut retagged = seed.to_vec();
    retagged[0] = 0x81;
    let mut trailing = seed.to_vec();
    trailing.push(0);
    let expanded_der = data("ml-dsa-44-expanded");
    let expanded = PrivateKeyInfo::from_der(&expanded_der).unwrap();
    let mut shorter = expanded.private_key.as_bytes()[..2563].to_vec();
    shorter[2..4].copy_from_slice(&2559u16.to_be_bytes());
    for (octets, asn1) in [(&short, false), (&retagged, true), (&trailing, true), (&shorter, false)]
    {
        let changed = PrivateKeyInfo::new(info.private_key_algorithm.clone(), octets);
        let e = changed.key::<MLDSA44PrivateKey>().unwrap_err();
        assert_eq!(matches!(e, PKIXError::ASN1(_)), asn1, "{e:?}");
        assert!(asn1 || matches!(e, PKIXError::Signature(_)), "{e:?}");
    }

    // A public key with the private key must be its own.
    let pk = key.pub_key().unwrap().encode();
    let with_own = info.clone().with_public_key(BitString::new(0, &pk).unwrap());
    assert!(with_own.key::<MLDSA44PrivateKey>().unwrap() == key);
    let mut other = pk;
    other[40] ^= 1;
    let with_other = info.clone().with_public_key(BitString::new(0, &other).unwrap());
    is_malformed(with_other.key::<MLDSA44PrivateKey>(), "another public key");
    let with_unused = info.clone().with_public_key(BitString::new(1, &pk[..pk.len() - 1]).unwrap());
    is_malformed(with_unused.key::<MLDSA44PrivateKey>(), "a public key with unused bits");

    // A key that was never filled is not written.
    let mut scratch = vec![0u8; MLDSA87PrivateKey::PRIVATE_KEY_INFO_SCRATCH_LEN];
    let never = PKIXError::InvalidForCreation("a key that was never filled");
    let unfilled = MLKEM768PrivateKey::zeroized();
    assert_eq!(unfilled.to_private_key_info(&mut scratch).map(|_| ()).unwrap_err(), never);
    let unfilled = MLDSA87PrivateKey::zeroized();
    assert_eq!(unfilled.to_private_key_info(&mut scratch).map(|_| ()).unwrap_err(), never);
}

/// A generated key holds its seed, is written as `both` and reads back as itself.
#[test]
fn generated_keys_round_trip() {
    let mut rng = DefaultRNG::default();
    let (_, sk) = MLDSA65PrivateKey::generate(&mut rng).unwrap();
    let mut scratch = [0u8; MLDSA65PrivateKey::PRIVATE_KEY_INFO_SCRATCH_LEN];
    let info = sk.to_private_key_info(&mut scratch).unwrap();
    // SEQUENCE { OCTET STRING of 32, OCTET STRING of 4032 }.
    assert_eq!(info.private_key.as_bytes().len(), 4 + 34 + 4 + 4032);
    assert_eq!(info.private_key.as_bytes()[..6], [0x30, 0x82, 0x0F, 0xE6, 0x04, 0x20]);
    assert!(info.key::<MLDSA65PrivateKey>().unwrap() == sk);

    let (_, sk) = MLKEM768PrivateKey::generate(&mut rng).unwrap();
    let mut scratch = [0u8; MLKEM768PrivateKey::PRIVATE_KEY_INFO_SCRATCH_LEN];
    let info = sk.to_private_key_info(&mut scratch).unwrap();
    assert_eq!(info.private_key_algorithm.algorithm, oid::ID_ALG_ML_KEM_768);
    assert_eq!(info.private_key.as_bytes().len(), 4 + 66 + 4 + 2400);
    assert!(info.key::<MLKEM768PrivateKey>().unwrap() == sk);
}

/// Encodings of the private key that are not one of the three forms in DER, and values of
/// a form that are not a key, for a signature key and for a KEM key.
#[test]
fn forms_that_are_refused() {
    for kem in [false, true] {
        let set = if kem { "ml-kem-512" } else { "ml-dsa-44" };
        let (seed_len, sk_len) = if kem { (64, 1632) } else { (32, 2560) };
        let read = |private_key: &[u8]| {
            let info = info_of(kem, private_key);
            if kem {
                info.key::<MLKEM512PrivateKey>().map(|_| ())
            } else {
                info.key::<MLDSA44PrivateKey>().map(|_| ())
            }
        };
        let malformed = |private_key: &[u8], what: &str| match (read(private_key), kem) {
            (Err(PKIXError::Signature(SignatureError::DecodingError(_))), false) => {}
            (Err(PKIXError::KEM(KEMError::DecodingError(_))), true) => {}
            (other, _) => panic!("{set} {what}: {other:?}"),
        };
        let not_asn1 = |private_key: &[u8], what: &str| {
            assert!(matches!(read(private_key), Err(PKIXError::ASN1(_))), "{set} {what}");
        };
        let der = |form: &str| data(&format!("{set}-{form}"));
        let (seed_der, expanded_der, both_der) = (der("seed"), der("expanded"), der("both"));
        let seed = PrivateKeyInfo::from_der(&seed_der).unwrap().private_key.as_bytes().to_vec();
        let expanded =
            PrivateKeyInfo::from_der(&expanded_der).unwrap().private_key.as_bytes().to_vec();
        let both = PrivateKeyInfo::from_der(&both_der).unwrap().private_key.as_bytes().to_vec();
        assert!(read(&seed).is_ok() && read(&expanded).is_ok() && read(&both).is_ok());
        let seed_value = &seed[2..];
        let sk = &expanded[4..];
        assert_eq!((seed_value.len(), sk.len()), (seed_len, sk_len));

        // The seed: constructed, with a length in the long form, and under OCTET STRING's
        // own tag, which is the expanded key's.
        let mut constructed = seed.clone();
        constructed[0] = 0xA0;
        not_asn1(&constructed, "a constructed seed");
        let long_form = [&[0x80, 0x81, seed_len as u8][..], seed_value].concat();
        not_asn1(&long_form, "a seed's length in the long form");
        let untagged = [&[0x04, seed_len as u8][..], seed_value].concat();
        malformed(&untagged, "a seed as the expanded key");
        not_asn1(&[], "nothing");

        // The expanded key: constructed.
        let mut constructed = expanded.clone();
        constructed[0] = 0x24;
        not_asn1(&constructed, "a constructed expanded key");

        // Both: in the indefinite form, with a third element, with the seed under its
        // context tag, and with a seed or an expanded key of another length.
        let both_of = |seed: &[u8], sk: &[u8], more: &[u8]| {
            let seed = [&[0x04, seed.len() as u8][..], seed].concat();
            let sk = [&[0x04, 0x82][..], &(sk.len() as u16).to_be_bytes(), sk].concat();
            let body = [&seed[..], &sk, more].concat();
            [&[0x30, 0x82][..], &(body.len() as u16).to_be_bytes(), &body].concat()
        };
        assert_eq!(both_of(seed_value, sk, &[]), both);
        let indefinite = [&[0x30, 0x80][..], &both[4..], &[0, 0]].concat();
        not_asn1(&indefinite, "both in the indefinite form");
        not_asn1(&both_of(seed_value, sk, &[0x05, 0x00]), "both with a third element");
        let mut tagged = both.clone();
        tagged[4] = 0x80;
        not_asn1(&tagged, "both with the seed under [0]");
        malformed(&both_of(&seed_value[1..], sk, &[]), "both with a short seed");
        malformed(&both_of(seed_value, &sk[1..], &[]), "both with a short expanded key");
        malformed(&both_of(seed_value, &[sk, &[0][..]].concat(), &[]), "both, a long key");

        // A seed of zeros is refused as a seed and inside both, and an expanded key of
        // zeros is not a key.
        let zeros = vec![0u8; sk_len];
        malformed(&[&[0x80, seed_len as u8][..], &zeros[..seed_len]].concat(), "a zero seed");
        malformed(&both_of(&zeros[..seed_len], sk, &[]), "both with a zero seed");
        malformed(&both_of(&[], &zeros, &[])[4 + 2..], "an expanded key of zeros");
    }

    // An ML-DSA expanded key whose `tr` alone is zero reads as a key never filled.
    let expanded_der = data("ml-dsa-44-expanded");
    let mut expanded =
        PrivateKeyInfo::from_der(&expanded_der).unwrap().private_key.as_bytes().to_vec();
    expanded[4 + 64..4 + 128].fill(0);
    is_malformed(info_of(false, &expanded).key::<MLDSA44PrivateKey>(), "a zero tr");

    // A KEM key's own refusals are a KEM key's.
    let der = data("ml-kem-512-seed");
    let info = PrivateKeyInfo::from_der(&der).unwrap();
    let key: MLKEM512PrivateKey = info.key().unwrap();
    let mut pk = key.pub_key().unwrap().encode();
    assert!(
        info.clone()
            .with_public_key(BitString::new(0, &pk).unwrap())
            .key::<MLKEM512PrivateKey>()
            .is_ok()
    );
    pk[40] ^= 1;
    let with_other = info.clone().with_public_key(BitString::new(0, &pk).unwrap());
    is_malformed(with_other.key::<MLKEM512PrivateKey>(), "another public key");
    let mut with_parameters = info.clone();
    with_parameters.private_key_algorithm.parameters = Some(AlgorithmParameters::Null(Null));
    assert_eq!(
        with_parameters.key::<MLKEM512PrivateKey>().unwrap_err(),
        PKIXError::AlgorithmMismatch
    );
}

/// The scratch holds nothing of an earlier key after a later, shorter one is written, and
/// nothing at all after a refusal.
#[test]
fn the_scratch_is_cleared_first() {
    let der = data("ml-dsa-44-expanded");
    let key: MLDSA44PrivateKey = PrivateKeyInfo::from_der(&der).unwrap().key().unwrap();
    let mut scratch = vec![0xA5u8; MLDSA44PrivateKey::PRIVATE_KEY_INFO_SCRATCH_LEN];
    let written = key.to_private_key_info(&mut scratch).unwrap().private_key.as_bytes().len();
    assert_eq!(written, 2564);
    assert_eq!(scratch.len(), 2564 + 38);
    assert!(scratch[written..].iter().all(|b| *b == 0));

    scratch.fill(0xA5);
    assert!(MLDSA44PrivateKey::zeroized().to_private_key_info(&mut scratch).is_err());
    assert!(scratch.iter().all(|b| *b == 0));
    scratch.fill(0xA5);
    assert!(key.to_private_key_info(&mut scratch[..written - 1]).is_err());
    assert!(scratch[..written - 1].iter().all(|b| *b == 0));
}
