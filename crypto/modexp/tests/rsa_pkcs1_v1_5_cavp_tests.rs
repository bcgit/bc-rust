//! RSASSA-PKCS1-v1_5 against NIST CAVP's FIPS 186-3 vectors, `bc-test-data/crypto/cavp/rsa`:
//! `SigGen15_186-3.txt`, signing at 2048 and 3072 bits with SHA-2, and `SigVer15_186-3.rsp`,
//! verifying at 1024, 2048 and 3072 bits with SHA-1 and SHA-2, signatures to reject included. The
//! RSA self-test's known answers (`src/rsa/self_test.rs`) are three of these cases. A missing
//! `bc-test-data` checkout is a failure, not a skip.
//!
//! The signing file gives a key as `(n, e, d)`. [`PRIMES`] has the factors of its two moduli,
//! computed from those by the method that `rsa_rsa_2048_pkcs1_v1_5_tests.rs` describes; each is
//! checked against the file's `n` and `d` here before it signs.

use std::collections::BTreeMap;

use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::hex::decode as hex_decode;
use bouncycastle_core::signature_key::{DeterministicOneShotSigningKey, OneShotVerifyingKey};
use bouncycastle_core::traits::PublicKey;
use bouncycastle_core_test_framework::test_data_loaders::bc_test_data;
use bouncycastle_digest::sha1::SHA1;
use bouncycastle_digest::sha2::{SHA224, SHA256, SHA384, SHA512};
use bouncycastle_modexp::rsa::{
    RSA1024, RSA2048, RSA3072, RSAPrivateKey, RSAPublicKey, RSASSA_PKCS1_v1_5,
};

/// `(modulus bits, p, q)` of the two keys of the signing file.
const PRIMES: [(usize, &str, &str); 2] = [
    (
        2048,
        "f364e16ef12017ec95b192308c01e087cee619ab50a5d537cc01841dc92b30bcef0d9f2c6bbd5dc10bdf5b9f6c354a4f9f210520caa72b4f5c36b8d33f10324c55956141891e45b84b49f59ea5bfac6ffa38900aca5099afcd02f6a8257c41ce5bb2e4153832b5c22f91eb389fa2035c3cf9b3374531c483cb30ceb007259b1d",
        "d95c0995fabdfcbccfe63e0f3262f806869ab571e1793e97234cbb9bd4b6872a7695389955cf6ce7245345a5df8021f7d9519563afbc2667f5311fad093de2c02cd069109b630d68e3bf767f8a788a6add7ab199f2d8f6a40b7c1910d9dab52ac80d0d333aacab321a9309dc884ddd4db637a0c1115ae3c08efa683f99eb7331",
    ),
    (
        3072,
        "fa9977bca043a140e06158bc710f33918c7e503f1dd495b4f91920f6214d859f900c6a211849f566bc37417ec8a68f6874ce6160b34707a7341b1c00934e6ba3e60f63c3f4faf486be9780335b4eaee54ddd2f172a91b7a57a07905be685e49921e9d1af40e91b47be5bc1c0dfe3d10ad6b3b6aae0a43f82920c553b2e4932ff630297f2161918c684528373ed0af0d24b069ac4f511d8fd0301eff0365300a1f79e44d4ed21414940103aef3411568aae6f00b7c105453495c7cc6d3a76bcfb",
        "e16ae200e34b1638e158cf98278f3f62f75c97303be14265fbf11816941b366c4f95fdc3a7efe999d74b3919e6b10980ccd6e63e5ca118476b9144e59274c4a4c3f309e0497f9c8e21ce32eda4974cde4f28c66d46b6e63c2ce2bc8c629a974d4256d268dad6c7d5f80c3ad5ed4856d651ed619041acc611d5e2c30a7d11b60e5c665569fd9315120abc590c861e4ecb16df430d9056d517ff060947fe556acc7ba94273398339616f45ada042633bbb1df5e7cc313df660c02f11dc6dd0b96f",
    ),
];

/// The length of every message of both files.
const MSG_LEN: usize = 128;

/// One case: the fields read since the last `[mod = ...]`, the latest value of each.
struct Case {
    bits: usize,
    fields: BTreeMap<String, String>,
}

impl Case {
    fn field(&self, name: &str) -> &str {
        self.fields.get(name).unwrap_or_else(|| panic!("no {name} before this case"))
    }

    /// An integer, or a string the file writes as one, in `len` bytes: the files leave out its
    /// leading zeros, half a byte included, or write more of them than `len` holds.
    fn bytes(&self, name: &str, len: usize) -> Vec<u8> {
        be_bytes(self.field(name), len)
    }

    /// `n || e`, the encoding of a public key.
    fn public_key(&self) -> Vec<u8> {
        [self.bytes("n", self.bits / 8), self.bytes("e", 8)].concat()
    }
}

fn be_bytes(hex: &str, len: usize) -> Vec<u8> {
    let digits = hex.trim_start_matches('0');
    assert!(digits.len() <= 2 * len, "{} digits do not fit {len} bytes", digits.len());
    hex_decode(format!("{digits:0>width$}", width = 2 * len)).unwrap()
}

/// The cases of a file, each ending at a line whose field is `last`.
fn cases(filename: &str, last: &str) -> Vec<Case> {
    let mut cases = Vec::new();
    let (mut bits, mut fields) = (0, BTreeMap::new());
    for line in bc_test_data("crypto/cavp/rsa", filename).lines().map(str::trim) {
        if let Some(value) = line.strip_prefix("[mod = ").and_then(|l| l.strip_suffix(']')) {
            bits = value.parse().unwrap();
            fields = BTreeMap::new();
        } else if let Some((name, value)) =
            line.split_once(" = ").filter(|_| !line.starts_with('#'))
        {
            fields.insert(name.to_string(), value.to_string());
            if name == last {
                cases.push(Case { bits, fields: fields.clone() });
            }
        }
    }
    cases
}

/// Signs a case's message under its key over `RSASSA_PKCS1_v1_5<$size, $hash>` and compares the
/// signature, which then verifies.
macro_rules! sign_case {
    ($case:expr, $size:ty, $hash:ty) => {{
        type Alg = RSASSA_PKCS1_v1_5<$size, $hash>;
        const K_LEN: usize = <$size as bouncycastle_modexp::rsa::RSASize>::K_LEN;
        let case: &Case = $case;
        let (_, p, q) = PRIMES.iter().find(|(bits, ..)| *bits == case.bits).unwrap();
        let (p, q) = (hex_decode(p).unwrap(), hex_decode(q).unwrap());
        let sk = RSAPrivateKey::<Alg>::from_be_primes(&p, &q, &case.bytes("e", 8)).unwrap();
        let d: [u8; K_LEN] = case.bytes("d", K_LEN).try_into().unwrap();
        let pk = sk.pub_key().unwrap();
        assert_eq!(PublicKey::encode(&pk).as_slice(), case.public_key(), "p * q is not n");
        sk.components().check_private_exponent_be(&d).unwrap();

        let msg = case.bytes("Msg", MSG_LEN);
        let sig: [u8; K_LEN] = sk.sign_deterministic(&msg, ()).unwrap();
        assert_eq!(sig.as_slice(), case.bytes("S", K_LEN));
        pk.verify(&msg, (), &sig).unwrap();
    }};
}

#[test]
fn sig_gen_15() {
    let cases = cases("SigGen15_186-3.txt", "S");
    let mut signed = BTreeMap::new();
    for case in &cases {
        let hash = case.field("SHAAlg");
        match (case.bits, hash) {
            (2048, "SHA224") => sign_case!(case, RSA2048, SHA224),
            (2048, "SHA256") => sign_case!(case, RSA2048, SHA256),
            (2048, "SHA384") => sign_case!(case, RSA2048, SHA384),
            (2048, "SHA512") => sign_case!(case, RSA2048, SHA512),
            (3072, "SHA224") => sign_case!(case, RSA3072, SHA224),
            (3072, "SHA256") => sign_case!(case, RSA3072, SHA256),
            (3072, "SHA384") => sign_case!(case, RSA3072, SHA384),
            (3072, "SHA512") => sign_case!(case, RSA3072, SHA512),
            other => panic!("no such signature: {other:?}"),
        }
        *signed.entry((case.bits, hash)).or_insert(0) += 1;
    }
    // Two sizes with four hashes, ten messages each.
    assert_eq!(signed.len(), 8);
    assert!(signed.values().all(|n| *n == 10), "{signed:?}");
}

/// Verifies a case over `RSASSA_PKCS1_v1_5<$size, $hash>`: whether the signature is accepted.
macro_rules! verify_case {
    ($case:expr, $size:ty, $hash:ty) => {{
        let case: &Case = $case;
        let pk = RSAPublicKey::<RSASSA_PKCS1_v1_5<$size, $hash>>::from_bytes(&case.public_key());
        match pk.unwrap().verify(&case.bytes("Msg", MSG_LEN), (), &case.bytes("S", case.bits / 8)) {
            Ok(()) => true,
            // The second is an S that is not below n (RSAVP1 step 1).
            Err(SignatureError::SignatureVerificationFailed | SignatureError::DecodingError(_)) => {
                false
            }
            Err(e) => panic!("{e:?}"),
        }
    }};
}

#[test]
fn sig_ver_15() {
    let cases = cases("SigVer15_186-3.rsp", "Result");
    // Per size and hash, the signatures accepted and those rejected.
    let mut verified = BTreeMap::new();
    for (i, case) in cases.iter().enumerate() {
        let hash = case.field("SHAAlg");
        let accepted = match (case.bits, hash) {
            (1024, "SHA1") => verify_case!(case, RSA1024, SHA1),
            (1024, "SHA224") => verify_case!(case, RSA1024, SHA224),
            (1024, "SHA256") => verify_case!(case, RSA1024, SHA256),
            (1024, "SHA384") => verify_case!(case, RSA1024, SHA384),
            (1024, "SHA512") => verify_case!(case, RSA1024, SHA512),
            (2048, "SHA1") => verify_case!(case, RSA2048, SHA1),
            (2048, "SHA224") => verify_case!(case, RSA2048, SHA224),
            (2048, "SHA256") => verify_case!(case, RSA2048, SHA256),
            (2048, "SHA384") => verify_case!(case, RSA2048, SHA384),
            (2048, "SHA512") => verify_case!(case, RSA2048, SHA512),
            (3072, "SHA1") => verify_case!(case, RSA3072, SHA1),
            (3072, "SHA224") => verify_case!(case, RSA3072, SHA224),
            (3072, "SHA256") => verify_case!(case, RSA3072, SHA256),
            (3072, "SHA384") => verify_case!(case, RSA3072, SHA384),
            (3072, "SHA512") => verify_case!(case, RSA3072, SHA512),
            other => panic!("no such signature: {other:?}"),
        };
        let expected = match &case.field("Result")[..1] {
            "P" => true,
            "F" => false,
            other => panic!("Result = {other}"),
        };
        assert_eq!(accepted, expected, "case {i}: RSA-{} with {hash}", case.bits);
        let (accepts, rejects) = verified.entry((case.bits, hash)).or_insert((0, 0));
        *(if accepted { accepts } else { rejects }) += 1;
    }
    // Three sizes with five hashes; under each of three keys, one signature is good and five not.
    assert_eq!(verified.len(), 15);
    assert!(verified.values().all(|counts| *counts == (3, 15)), "{verified:?}");
}
