//! What every Composite ML-DSA key pair is held to, for the suites that generate one
//! (`mldsa_composite_tests.rs`) and the one that reads RFC 10073's
//! (`mldsa_composite_bc-test-data.rs`): every member of the key types' signing, verifying and
//! encoding API, its refusals included; and the one reading of RFC 10073's key serializations
//! the suites need, to the keys' own encodings, for the vectors' keys.

#![allow(dead_code)]

use bouncycastle_core::errors::{KeyMaterialError, SignatureError};
use bouncycastle_core::key_id::public_key_id;
use bouncycastle_core::signature_key::{
    OneShotVerifyingKey, VariableLengthOneShotSigningKey, VariableLengthSigningKey, VerifyingKey,
};
use bouncycastle_core::traits::{
    AlgorithmInfo, Hash, KeyPairGenerator, PrivateKey, PublicKey, RNG, SignatureVerifier,
    VariableLengthSignatureSigner, XOF, XOFSqueezer,
};
use bouncycastle_core_test_framework::FailingRNG;
use bouncycastle_digest::sha3::SHAKE256;
use bouncycastle_hybrid::mldsa_composite::{
    CompositeMLDSA, CompositeMLDSAPreHasher, CompositeMLDSAPrivateKey, CompositeMLDSAPublicKey,
    CompositeMaxSignatureLen, CompositePrivateKeyLen, CompositePublicKeyLen, MAX_CTX_LEN,
};
use bouncycastle_rng::HashDRBG_SHA512;

pub const MSG: &[u8] = b"The quick brown fox jumps over the lazy dog";
pub const INVALID: Result<(), SignatureError> = Err(SignatureError::SignatureVerificationFailed);
pub const ZEROIZED: SignatureError =
    SignatureError::KeyMaterialError(KeyMaterialError::ActingOnZeroizedKey);

pub fn rng() -> HashDRBG_SHA512 {
    HashDRBG_SHA512::new_from_os()
}

pub fn is_ecdsa<A: CompositeMLDSA>() -> bool {
    A::ALG_NAME.contains("ECDSA")
}

pub fn is_rsa<A: CompositeMLDSA>() -> bool {
    A::ALG_NAME.contains("RSA")
}

/// The signature of `msg` under `ctx`, through the variable-length one-shot, as a `Vec` of its
/// length.
pub fn sign<A: CompositeMaxSignatureLen<SIG_LEN>, const SIG_LEN: usize>(
    sk: &CompositeMLDSAPrivateKey<A>,
    msg: &[u8],
    ctx: &[u8],
    rng: &mut dyn RNG,
) -> Result<Vec<u8>, SignatureError> {
    let mut out = [0u8; SIG_LEN];
    let len = sk.sign_variable_length_out(msg, ctx, rng, &mut out)?;
    Ok(out[..len].to_vec())
}

/// What verifying a signature of `len` bytes that is not a signature gives: `core`'s
/// [`SignatureError::LengthError`] for a length no signature of `A` has, longer than the longest
/// or, where every signature has one length (RSA, EdDSA), any other; otherwise "Invalid
/// signature" (RFC 10073 Section 3.3).
pub fn refusal<A: CompositeMLDSA>(r: Result<(), SignatureError>, len: usize) {
    let name = A::ALG_NAME;
    if len > A::SIG_MAX_LEN || (!is_ecdsa::<A>() && len != A::SIG_MAX_LEN) {
        assert!(matches!(r, Err(SignatureError::LengthError(_))), "{name}: {len} bytes: {r:?}");
    } else {
        assert_eq!(r, INVALID, "{name}: {len} bytes");
    }
}

/// One DER TLV from the front of `input`: its tag, its content and what follows. Test code over
/// RFC 10073's well-formed vectors, so it panics on anything else.
pub fn tlv(input: &[u8]) -> (u8, &[u8], &[u8]) {
    let tag = input[0];
    let (len, header) = match input[1] {
        n if n < 0x80 => (n as usize, 2),
        n => {
            let count = (n & 0x7F) as usize;
            let len = input[2..2 + count].iter().fold(0usize, |acc, &b| (acc << 8) | b as usize);
            (len, 2 + count)
        }
    };
    (tag, &input[header..header + len], &input[header + len..])
}

/// A TLV of `tag` around `content`, its length in the fewest octets.
pub fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = content.len();
    let mut out = vec![tag];
    match len {
        0..0x80 => out.push(len as u8),
        0x80..0x100 => out.extend_from_slice(&[0x81, len as u8]),
        _ => out.extend_from_slice(&[0x82, (len >> 8) as u8, len as u8]),
    }
    out.extend_from_slice(content);
    out
}

/// The contents of the elements of the SEQUENCE `der`.
pub fn elements(der: &[u8]) -> Vec<&[u8]> {
    let (tag, mut rest, after) = tlv(der);
    assert!(tag == 0x30 && after.is_empty(), "a SEQUENCE and nothing after it");
    let mut out = Vec::new();
    while !rest.is_empty() {
        let (_, content, next) = tlv(rest);
        out.push(content);
        rest = next;
    }
    out
}

/// The magnitude of an INTEGER's content, big-endian, at exactly `width` octets.
fn padded(integer: &[u8], width: usize) -> Vec<u8> {
    let magnitude = match integer {
        [0, rest @ ..] if !rest.is_empty() => rest,
        _ => integer,
    };
    assert!(magnitude.len() <= width, "{} octets for {width}", magnitude.len());
    let mut out = vec![0u8; width - magnitude.len()];
    out.extend_from_slice(magnitude);
    out
}

/// A key of `A` serialized as RFC 10073 Section 4.1 has it, in the key's own encoding: the
/// ML-DSA public key as it is, and an RSA component's `RSAPublicKey` as `n || e`, the modulus at
/// its length and the exponent in eight octets; an ECDSA or EdDSA key is the same in both.
pub fn rfc_public_key_to_raw<A: CompositeMLDSA>(rfc: &[u8]) -> Vec<u8> {
    let (mldsa, trad) = rfc.split_at(A::MLDSA_PK_LEN);
    let mut raw = mldsa.to_vec();
    if is_rsa::<A>() {
        let k_len = A::PK_LEN - A::MLDSA_PK_LEN - 8;
        let fields = elements(trad);
        raw.extend_from_slice(&padded(fields[0], k_len));
        raw.extend_from_slice(&padded(fields[1], 8));
    } else {
        raw.extend_from_slice(trad);
    }
    assert_eq!(raw.len(), A::PK_LEN, "{}", A::ALG_NAME);
    raw
}

/// A key of `A` serialized as RFC 10073 Section 4.2 has it, in the key's own encoding: the seed
/// as it is; an RSA component's `RSAPrivateKey` as `p || q || dP || dQ || qInv || e`, the five at
/// half the modulus length and the exponent in eight octets; an ECDSA component's
/// `ECPrivateKey` as its scalar; an EdDSA key the same in both.
pub fn rfc_private_key_to_raw<A: CompositeMLDSA>(rfc: &[u8]) -> Vec<u8> {
    let (seed, trad) = rfc.split_at(32);
    let mut raw = seed.to_vec();
    if is_rsa::<A>() {
        let half = (A::PK_LEN - A::MLDSA_PK_LEN - 8) / 2;
        // version, n, e, d, p, q, dP, dQ, qInv
        let fields = elements(trad);
        for field in &fields[4..9] {
            raw.extend_from_slice(&padded(field, half));
        }
        raw.extend_from_slice(&padded(fields[2], 8));
    } else if is_ecdsa::<A>() {
        // version, privateKey, ...
        raw.extend_from_slice(elements(trad)[1]);
    } else {
        raw.extend_from_slice(trad);
    }
    assert_eq!(raw.len(), A::SK_LEN, "{}", A::ALG_NAME);
    raw
}

/// Every behaviour below, for one key pair.
pub fn exercise<A, const PK_LEN: usize, const SK_LEN: usize, const SIG_LEN: usize>(
    pk: &CompositeMLDSAPublicKey<A>,
    sk: &CompositeMLDSAPrivateKey<A>,
) where
    A: CompositePublicKeyLen<PK_LEN>
        + CompositePrivateKeyLen<SK_LEN>
        + CompositeMaxSignatureLen<SIG_LEN>,
{
    sign_and_verify::<A, SIG_LEN>(pk, sk);
    contexts::<A, SIG_LEN>(pk, sk);
    streaming::<A, SIG_LEN>(pk, sk);
    prehash::<A, SIG_LEN>(pk, sk);
    tampering::<A, SIG_LEN>(pk, sk);
    buffers(sk);
    encodings(pk, sk);
    debug(pk, sk);
}

/// `other`, a public key of the same algorithm whose two components both differ from `pk`'s,
/// verifies none of `sk`'s signatures, and nor does a key with one component of each: both
/// components must verify (RFC 10073 Section 3.3 step 4).
pub fn other_keys<A, const PK_LEN: usize, const SIG_LEN: usize>(
    pk: &CompositeMLDSAPublicKey<A>,
    sk: &CompositeMLDSAPrivateKey<A>,
    other: &CompositeMLDSAPublicKey<A>,
) where
    A: CompositePublicKeyLen<PK_LEN> + CompositeMaxSignatureLen<SIG_LEN>,
{
    let name = A::ALG_NAME;
    let (own, theirs) = (pk.encode(), other.encode());
    let at = A::MLDSA_PK_LEN;
    assert_ne!(own[..at], theirs[..at], "{name}: the ML-DSA components");
    assert_ne!(own[at..], theirs[at..], "{name}: the traditional components");
    let sig = sign::<A, SIG_LEN>(sk, MSG, b"", &mut rng()).unwrap();
    pk.verify(MSG, b"", &sig).unwrap_or_else(|e| panic!("{name}: {e:?}"));
    assert_eq!(other.verify(MSG, b"", &sig), INVALID, "{name}: another key");
    for (mldsa, traditional) in [(&own, &theirs), (&theirs, &own)] {
        let mut spliced = [0u8; PK_LEN];
        spliced[..at].copy_from_slice(&mldsa[..at]);
        spliced[at..].copy_from_slice(&traditional[at..]);
        let spliced = CompositeMLDSAPublicKey::<A>::from_bytes(&spliced).unwrap();
        assert_eq!(spliced.verify(MSG, b"", &sig), INVALID, "{name}: a spliced key");
    }
}

fn sign_and_verify<A: CompositeMaxSignatureLen<SIG_LEN>, const SIG_LEN: usize>(
    pk: &CompositeMLDSAPublicKey<A>,
    sk: &CompositeMLDSAPrivateKey<A>,
) {
    let name = A::ALG_NAME;
    let mut rng = rng();
    let sig = sign::<A, SIG_LEN>(sk, MSG, b"", &mut rng).unwrap();
    pk.verify(MSG, b"", &sig).unwrap_or_else(|e| panic!("{name}: {e:?}"));
    assert!(sig.len() <= A::SIG_MAX_LEN, "{name}");
    // Only an ECDSA component's DER varies in length.
    if !is_ecdsa::<A>() {
        assert_eq!(sig.len(), A::SIG_MAX_LEN, "{name}");
    }
    // ML-DSA is hedged, so two signatures of one message differ, and both verify.
    let again = sign::<A, SIG_LEN>(sk, MSG, b"", &mut rng).unwrap();
    assert_ne!(sig, again, "{name}");
    pk.verify(MSG, b"", &again).unwrap();
    // The empty message, and a long one.
    let sig = sign::<A, SIG_LEN>(sk, b"", b"", &mut rng).unwrap();
    pk.verify(b"", b"", &sig).unwrap();
    assert_eq!(pk.verify(MSG, b"", &sig), INVALID, "{name}");
    let long = [0x5Au8; 10_000];
    let sig = sign::<A, SIG_LEN>(sk, &long, b"", &mut rng).unwrap();
    pk.verify(&long, b"", &sig).unwrap();
    // The signature is the front of the array, and the rest of it is zero.
    let mut out = [0xAAu8; SIG_LEN];
    let len = sk.sign_variable_length_out(MSG, b"", &mut rng, &mut out).unwrap();
    pk.verify(MSG, b"", &out[..len]).unwrap();
    assert!(out[len..].iter().all(|&b| b == 0), "{name}: the array after the signature");
}

fn contexts<A: CompositeMaxSignatureLen<SIG_LEN>, const SIG_LEN: usize>(
    pk: &CompositeMLDSAPublicKey<A>,
    sk: &CompositeMLDSAPrivateKey<A>,
) {
    let name = A::ALG_NAME;
    let mut rng = rng();
    let longest = [0x42u8; MAX_CTX_LEN];
    let sig = sign::<A, SIG_LEN>(sk, MSG, &longest, &mut rng).unwrap();
    pk.verify(MSG, &longest, &sig).unwrap();
    assert_eq!(pk.verify(MSG, &longest[1..], &sig), INVALID, "{name}");
    assert_eq!(pk.verify(MSG, b"", &sig), INVALID, "{name}");

    let sig_a = sign::<A, SIG_LEN>(sk, MSG, b"ctx A", &mut rng).unwrap();
    pk.verify(MSG, b"ctx A", &sig_a).unwrap();
    assert_eq!(pk.verify(MSG, b"ctx B", &sig_a), INVALID, "{name}");

    // Section 3.2 and 3.3 step 1: "If len(ctx) > 255: return error".
    let too_long = [0u8; MAX_CTX_LEN + 1];
    let long_ctx = |r: Result<(), SignatureError>| {
        assert!(matches!(r, Err(SignatureError::LengthError(_))), "{name}: {r:?}");
    };
    let mut out = [0u8; SIG_LEN];
    long_ctx(sk.sign_variable_length_out(MSG, &too_long, &mut rng, &mut out).map(|_| ()));
    long_ctx(sk.create_variable_length_signer(&too_long, &mut rng).map(|_| ()));
    long_ctx(pk.verify(MSG, &too_long, &sig_a));
    long_ctx(pk.create_verifier(&too_long).map(|_| ()));
    let mut out = vec![0u8; A::SIG_MAX_LEN];
    let mut ph = [0u8; 64];
    CompositeMLDSAPreHasher::<A>::hash_out(MSG, &mut ph).unwrap();
    long_ctx(sk.sign_ph_out(&ph[..A::PH_LEN], &too_long, &mut rng, &mut out).map(|_| ()));
    long_ctx(pk.verify_ph(&ph[..A::PH_LEN], &too_long, &sig_a));
}

fn streaming<A: CompositeMaxSignatureLen<SIG_LEN>, const SIG_LEN: usize>(
    pk: &CompositeMLDSAPublicKey<A>,
    sk: &CompositeMLDSAPrivateKey<A>,
) {
    let name = A::ALG_NAME;
    let mut rng = rng();
    let mut signer = sk.create_variable_length_signer(b"ctx", &mut rng).unwrap();
    assert_eq!(signer.alg_name(), name);
    assert_eq!(signer.max_security_strength(), A::MAX_SECURITY_STRENGTH);
    for chunk in MSG.chunks(5) {
        signer.do_update(chunk);
    }
    let mut out = [0u8; SIG_LEN];
    let len = signer.do_final_out(&mut out).unwrap();
    let sig = &out[..len];
    pk.verify(MSG, b"ctx", sig).unwrap_or_else(|e| panic!("{name}: {e:?}"));

    let mut verifier = pk.create_verifier(b"ctx").unwrap();
    assert_eq!(verifier.alg_name(), name);
    verifier.do_update(&MSG[..10]);
    verifier.do_update(&MSG[10..]);
    verifier.do_verify_final(sig).unwrap();

    let mut verifier = pk.create_verifier(b"ctx").unwrap();
    verifier.do_update(&MSG[..10]);
    assert_eq!(verifier.do_verify_final(sig), INVALID, "{name}: a message cut short");
}

fn prehash<A: CompositeMaxSignatureLen<SIG_LEN>, const SIG_LEN: usize>(
    pk: &CompositeMLDSAPublicKey<A>,
    sk: &CompositeMLDSAPrivateKey<A>,
) {
    let name = A::ALG_NAME;
    let mut rng = rng();
    let mut ph = vec![0u8; A::PH_LEN];
    assert_eq!(CompositeMLDSAPreHasher::<A>::hash_out(MSG, &mut ph).unwrap(), A::PH_LEN);
    let mut streamed = CompositeMLDSAPreHasher::<A>::new();
    streamed.do_update(&MSG[..3]);
    streamed.do_update(&MSG[3..]);
    let mut ph2 = vec![0xAAu8; A::PH_LEN + 3];
    assert_eq!(streamed.do_final_out(&mut ph2).unwrap(), A::PH_LEN);
    assert_eq!(&ph2[..A::PH_LEN], ph.as_slice(), "{name}");
    assert!(ph2[A::PH_LEN..].iter().all(|&b| b == 0), "{name}");
    let mut short = vec![0xAAu8; A::PH_LEN - 1];
    assert!(matches!(
        CompositeMLDSAPreHasher::<A>::hash_out(MSG, &mut short),
        Err(SignatureError::LengthError(_))
    ));
    assert!(short.iter().all(|&b| b == 0), "{name}");

    // Section 10.5: Sign_ph over PH( M ) is Sign over M, both ways round.
    let sig = sk.sign_ph(&ph, b"ctx", &mut rng).unwrap();
    pk.verify(MSG, b"ctx", &sig).unwrap_or_else(|e| panic!("{name}: {e:?}"));
    pk.verify_ph(&ph, b"ctx", &sig).unwrap();
    let sig = sign::<A, SIG_LEN>(sk, MSG, b"ctx", &mut rng).unwrap();
    pk.verify_ph(&ph, b"ctx", &sig).unwrap();
    assert_eq!(pk.verify_ph(&ph, b"", &sig), INVALID, "{name}");
    let mut other = ph.clone();
    other[0] ^= 1;
    assert_eq!(pk.verify_ph(&other, b"ctx", &sig), INVALID, "{name}");

    // A digest of the wrong length is refused, signing or verifying.
    let mut out = vec![0xAAu8; A::SIG_MAX_LEN];
    for len in [A::PH_LEN - 1, A::PH_LEN + 1] {
        let wrong = vec![0u8; len];
        assert!(matches!(
            sk.sign_ph_out(&wrong, b"", &mut rng, &mut out),
            Err(SignatureError::LengthError(_))
        ));
        assert!(out.iter().all(|&b| b == 0), "{name}");
        assert!(matches!(pk.verify_ph(&wrong, b"", &sig), Err(SignatureError::LengthError(_))));
    }
}

fn tampering<A: CompositeMaxSignatureLen<SIG_LEN>, const SIG_LEN: usize>(
    pk: &CompositeMLDSAPublicKey<A>,
    sk: &CompositeMLDSAPrivateKey<A>,
) {
    let name = A::ALG_NAME;
    let sig = sign::<A, SIG_LEN>(sk, MSG, b"", &mut rng()).unwrap();
    let split = A::MLDSA_SIG_LEN;
    // Either component altered.
    for index in [0, split - 1, split, sig.len() - 1] {
        let mut bad = sig.clone();
        bad[index] ^= 0x01;
        assert_eq!(pk.verify(MSG, b"", &bad), INVALID, "{name}: byte {index}");
    }
    // Section 3.3 step 2: a signature that does not split into the two components, too short
    // for the ML-DSA one or for both, or with anything after the second, is no signature.
    for len in [0, split - 1, split, split + 1, sig.len() - 1] {
        refusal::<A>(pk.verify(MSG, b"", &sig[..len]), len);
    }
    let mut longer = sig.clone();
    longer.push(0);
    refusal::<A>(pk.verify(MSG, b"", &longer), longer.len());
    // Each component alone, the other a copy of itself where it should be, is no signature.
    let mut doubled = sig[..split].to_vec();
    doubled.extend_from_slice(&sig[..split]);
    refusal::<A>(pk.verify(MSG, b"", &doubled), doubled.len());
}

/// `sign_ph_out` takes a slice, and refuses one that might not take the signature, clearing it.
fn buffers<A: CompositeMLDSA>(sk: &CompositeMLDSAPrivateKey<A>) {
    let name = A::ALG_NAME;
    let mut ph = [0u8; 64];
    CompositeMLDSAPreHasher::<A>::hash_out(MSG, &mut ph).unwrap();
    let mut out = vec![0xAAu8; A::SIG_MAX_LEN - 1];
    assert!(matches!(
        sk.sign_ph_out(&ph[..A::PH_LEN], b"", &mut rng(), &mut out),
        Err(SignatureError::LengthError(_))
    ));
    assert!(out.iter().all(|&b| b == 0), "{name}");
}

fn encodings<A, const PK_LEN: usize, const SK_LEN: usize>(
    pk: &CompositeMLDSAPublicKey<A>,
    sk: &CompositeMLDSAPrivateKey<A>,
) where
    A: CompositePublicKeyLen<PK_LEN> + CompositePrivateKeyLen<SK_LEN>,
{
    let name = A::ALG_NAME;
    assert_eq!((PK_LEN, SK_LEN), (A::PK_LEN, A::SK_LEN), "{name}");
    let pk_bytes = pk.encode();
    assert_eq!(&CompositeMLDSAPublicKey::<A>::from_bytes(&pk_bytes).unwrap(), pk, "{name}");
    let mut out = [0xAAu8; PK_LEN];
    assert_eq!(pk.encode_out(&mut out), PK_LEN, "{name}");
    assert_eq!(out, pk_bytes, "{name}");
    let sk_bytes = sk.encode();
    let decoded = CompositeMLDSAPrivateKey::<A>::from_bytes(&sk_bytes).unwrap();
    assert!(decoded == *sk, "{name}");
    assert_eq!(&decoded.pub_key().unwrap(), pk, "{name}");
    assert_eq!(decoded.encode(), sk_bytes, "{name}");
    let mut out = [0xAAu8; SK_LEN];
    assert_eq!(sk.encode_out(&mut out), SK_LEN, "{name}");
    assert_eq!(out, sk_bytes, "{name}");
    assert!(sk.clone() == *sk && pk.clone() == *pk, "{name}");
    // The private key's encoding is the seed, then the traditional key.
    let (split, seed_len) = (A::MLDSA_PK_LEN, 32);

    // Any other length is refused, a traditional key cut short or overlong among them.
    for len in [0, split - 1, split, split + 1, PK_LEN - 1] {
        assert!(CompositeMLDSAPublicKey::<A>::from_bytes(&pk_bytes[..len]).is_err(), "{name}");
    }
    let mut longer = pk_bytes.to_vec();
    longer.push(0);
    assert!(CompositeMLDSAPublicKey::<A>::from_bytes(&longer).is_err(), "{name}");
    for len in [0, seed_len - 1, seed_len, seed_len + 1, SK_LEN - 1] {
        assert!(CompositeMLDSAPrivateKey::<A>::from_bytes(&sk_bytes[..len]).is_err(), "{name}");
    }
    let mut longer = sk_bytes.to_vec();
    longer.push(0);
    assert!(CompositeMLDSAPrivateKey::<A>::from_bytes(&longer).is_err(), "{name}");

    // An all-zero seed is no seed.
    let mut zero_seed = sk_bytes;
    zero_seed[..seed_len].fill(0);
    assert!(CompositeMLDSAPrivateKey::<A>::from_bytes(&zero_seed).is_err(), "{name}");
    // Another seed is another ML-DSA key, with the same traditional key.
    let mut other_seed = sk_bytes;
    other_seed[0] ^= 1;
    let other = CompositeMLDSAPrivateKey::<A>::from_bytes(&other_seed).unwrap();
    let other_pk = other.pub_key().unwrap().encode();
    assert_ne!(other_pk[..split], pk_bytes[..split], "{name}");
    assert_eq!(other_pk[split..], pk_bytes[split..], "{name}");
    assert!(other != *sk, "{name}");

    // A decoding into a key that held one leaves it holding none on an error, and a key that
    // holds none encodes as zeros.
    let mut target = sk.clone();
    assert!(CompositeMLDSAPrivateKey::<A>::from_bytes_out(&sk_bytes[..40], &mut target).is_err());
    assert_eq!(target.pub_key().map(|_| ()), Err(ZEROIZED), "{name}");
    assert_eq!(target.encode(), [0u8; SK_LEN], "{name}");
    CompositeMLDSAPrivateKey::<A>::from_bytes_out(&sk_bytes, &mut target).unwrap();
    assert!(target == *sk, "{name}");
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The identifier a private key shows, from its public key `pk`: the XOR of the ML-DSA key's,
/// which is the running XOR of tr = H(pk, 64) (FIPS 204 Algorithm 6, line 9) folded to 20 bytes,
/// and the traditional key's, the fold of its public key's encoding, for RSA of the modulus,
/// which is the front of `n || e`.
pub fn private_key_id<A, const PK_LEN: usize>(pk: &CompositeMLDSAPublicKey<A>) -> [u8; 20]
where
    A: CompositePublicKeyLen<PK_LEN>,
{
    let encoding = pk.encode();
    let (mldsa, trad) = encoding.split_at(A::MLDSA_PK_LEN);
    let mut tr = [0u8; 64];
    let mut h = SHAKE256::new();
    Hash::do_update(&mut h, mldsa);
    h.into_squeezer().do_output_out(&mut tr);
    let mut id = [0u8; 20];
    let mut running = 0u8;
    for (i, byte) in tr.iter().enumerate() {
        running ^= byte;
        id[i % 20] ^= running;
    }
    let modulus_len = ["RSA2048", "RSA3072", "RSA4096"]
        .iter()
        .zip([256, 384, 512])
        .find_map(|(size, len)| A::ALG_NAME.contains(size).then_some(len));
    let trad = &trad[..modulus_len.unwrap_or(trad.len())];
    for (byte, trad) in id.iter_mut().zip(public_key_id(trad)) {
        *byte ^= trad;
    }
    id
}

fn debug<A, const PK_LEN: usize>(pk: &CompositeMLDSAPublicKey<A>, sk: &CompositeMLDSAPrivateKey<A>)
where
    A: CompositePublicKeyLen<PK_LEN>,
{
    let name = A::ALG_NAME;
    // The style guide's form: the type with its algorithm, then the identifier.
    let id = hex(&private_key_id(pk));
    assert_eq!(format!("{sk:?}"), format!("CompositeMLDSAPrivateKey<{name}>({id})"));
    assert_eq!(
        format!("{:?}", CompositeMLDSAPrivateKey::<A>::zeroized()),
        format!("CompositeMLDSAPrivateKey<{name}>(no key)")
    );
    let shown = format!("{pk:?}");
    assert!(shown.starts_with(&format!("CompositeMLDSAPublicKey<{name}>")), "{shown}");
    assert_eq!(format!("{pk}"), shown);
}

/// What a key that was never filled does: nothing, and says so, and its encoding is zeros.
pub fn zeroized<A, const SK_LEN: usize, const SIG_LEN: usize>()
where
    A: CompositePrivateKeyLen<SK_LEN> + CompositeMaxSignatureLen<SIG_LEN>,
{
    let name = A::ALG_NAME;
    let sk = CompositeMLDSAPrivateKey::<A>::zeroized();
    let mut rng = rng();
    let mut out = [0xAAu8; SIG_LEN];
    assert_eq!(sk.sign_variable_length_out(MSG, b"", &mut rng, &mut out), Err(ZEROIZED), "{name}");
    assert!(out.iter().all(|&b| b == 0), "{name}");
    let signer = sk.create_variable_length_signer(b"", &mut rng);
    assert_eq!(signer.map(|_| ()), Err(ZEROIZED), "{name}");
    let mut ph = [0u8; 64];
    CompositeMLDSAPreHasher::<A>::hash_out(MSG, &mut ph).unwrap();
    let mut out = vec![0xAAu8; A::SIG_MAX_LEN];
    assert_eq!(sk.sign_ph_out(&ph[..A::PH_LEN], b"", &mut rng, &mut out), Err(ZEROIZED), "{name}");
    assert!(out.iter().all(|&b| b == 0), "{name}");
    assert_eq!(sk.encode(), [0u8; SK_LEN], "{name}");
    assert!(sk.pub_key().is_err(), "{name}");
    assert!(<CompositeMLDSAPrivateKey<A> as KeyPairGenerator>::zeroized() == sk, "{name}");
}

/// Key generation: fresh keys, each pair consistent, and nothing left behind by a failure.
pub fn generation<A: CompositeMLDSA>() -> (CompositeMLDSAPublicKey<A>, CompositeMLDSAPrivateKey<A>)
{
    let name = A::ALG_NAME;
    let mut rng = rng();
    let (pk, sk) = CompositeMLDSAPrivateKey::<A>::generate(&mut rng).unwrap();
    assert_eq!(sk.pub_key().unwrap(), pk, "{name}");
    let (pk2, sk2) = CompositeMLDSAPrivateKey::<A>::generate(&mut rng).unwrap();
    assert!(pk2 != pk && sk2 != sk, "{name}");
    // Section 3.1 step 2: a component's failure is the composite's, and a key the caller holds
    // is left holding none.
    let mut target = sk2.clone();
    assert!(CompositeMLDSAPrivateKey::<A>::generate_out(&mut FailingRNG, &mut target).is_err());
    assert_eq!(target.pub_key().map(|_| ()), Err(ZEROIZED), "{name}");
    (pk, sk)
}
