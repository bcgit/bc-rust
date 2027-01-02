//! An ML-DSA key in a device that signs only a message representative
//! (`bouncycastle_pqc::mldsa::MLDSAMuSigningKey`), with the signing roles its type takes
//! through `MLDSAMuSigner`: a `KeySigner` over it signs a certificate, CMS signed-data and a
//! message longer than the device takes, as it does for a key in memory, and so does a
//! `HandleSigner` over its `PrivateKeyHandle`.
#![cfg(all(feature = "mldsa", feature = "std"))]

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::signature_key::{
    OneShotSigningKey, OneShotVerifyingKey, SigningKey, sign_out_with_signer,
};
use bouncycastle_core::traits::{KeyPairGenerator, RNG};
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{Int, OctetString};
use bouncycastle_pkix::cms::{ContentInfo, SignerIdentifier, sign_data};
use bouncycastle_pkix::operator::{
    AnyKeyVerifierProvider, ContentSigner, HandleSigner, KeySigner, PKIXSignatureAlgorithm,
    PrivateKeyHandle, StreamingPrivateKeyHandle,
};
use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
use bouncycastle_pkix::x509::{
    AlgorithmIdentifier, Certificate, CertificateBuilder, NameBuilder, Time, Validity,
};
use bouncycastle_pqc::mldsa::{
    MLDSA_MU_LEN, MLDSA_TR_LEN, MLDSA65, MLDSA65_SIG_LEN, MLDSA65Params, MLDSA65PrivateKey,
    MLDSA65PublicKey, MLDSAMuSigner, MLDSAMuSigningKey, MLDSAPrivateKeyTrait, MLDSAPublicKeyTrait,
};
use bouncycastle_rng::DefaultRNG;

/// The most octets the device takes in one call.
const DEVICE_LIMIT: usize = MLDSA_MU_LEN;

/// Stands in for a token: the private key is "inside", and all that is exposed is the
/// signing of a message representative, with the device's own randomness. The public key
/// is held beside it, as a host holds it. It counts its calls.
struct DeviceKey {
    inside: MLDSA65PrivateKey,
    public: MLDSA65PublicKey,
    calls: AtomicUsize,
    /// The device fails, having written part of a signature.
    broken: AtomicBool,
}

impl DeviceKey {
    fn generate() -> Self {
        let (public, inside) = MLDSA65PrivateKey::generate(&mut DefaultRNG::default()).unwrap();
        DeviceKey { inside, public, calls: AtomicUsize::new(0), broken: AtomicBool::new(false) }
    }

    /// The device's call.
    fn sign(
        &self,
        input: &[u8],
        signature: &mut [u8; MLDSA65_SIG_LEN],
    ) -> Result<usize, SignatureError> {
        assert!(input.len() <= DEVICE_LIMIT);
        self.calls.fetch_add(1, Ordering::Relaxed);
        let mu = input.try_into().unwrap();
        if self.broken.load(Ordering::Relaxed) {
            signature[..100].fill(0xEE);
            return Err(SignatureError::GenericError("the device failed"));
        }
        self.inside.sign_mu_out(mu, &mut DefaultRNG::default(), signature)
    }
}

impl MLDSAMuSigningKey<MLDSA65Params, MLDSA65_SIG_LEN> for DeviceKey {
    fn tr(&self) -> Result<[u8; MLDSA_TR_LEN], SignatureError> {
        Ok(self.public.compute_tr())
    }

    fn sign_mu_out(
        &self,
        mu: &[u8; MLDSA_MU_LEN],
        output: &mut [u8; MLDSA65_SIG_LEN],
    ) -> Result<(), SignatureError> {
        self.sign(mu, output)?;
        Ok(())
    }
}

impl SigningKey<MLDSA65, MLDSA65_SIG_LEN> for DeviceKey {
    type Signer<'k> = MLDSAMuSigner<'k, MLDSA65Params, Self>;

    fn create_signer<'k>(
        &'k self,
        ctx: &[u8],
        _rng: &mut dyn RNG,
    ) -> Result<Self::Signer<'k>, SignatureError> {
        MLDSAMuSigner::new(self, ctx)
    }
}

impl OneShotSigningKey<MLDSA65, MLDSA65_SIG_LEN> for DeviceKey {
    fn sign_out(
        &self,
        msg: &[u8],
        ctx: &[u8],
        rng: &mut dyn RNG,
        output: &mut [u8; MLDSA65_SIG_LEN],
    ) -> Result<usize, SignatureError> {
        sign_out_with_signer(self.create_signer(ctx, rng), msg, output)
    }
}

fn ml_dsa_65() -> AlgorithmIdentifier<'static> {
    <MLDSA65 as PKIXSignatureAlgorithm<MLDSA65_SIG_LEN>>::algorithm_identifier()
}

impl PrivateKeyHandle for DeviceKey {
    fn algorithm(&self) -> AlgorithmIdentifier<'static> {
        ml_dsa_65()
    }

    fn max_signature_len(&self) -> usize {
        MLDSA65_SIG_LEN
    }

    fn sign_out(
        &self,
        message: &[u8],
        algorithm: &AlgorithmIdentifier<'_>,
        rng: &mut dyn RNG,
        signature: &mut [u8],
    ) -> Result<usize, PKIXError> {
        if *algorithm != ml_dsa_65() {
            return Err(PKIXError::AlgorithmMismatch);
        }
        let signature = signature.first_chunk_mut().expect("the caller reserved the longest");
        Ok(OneShotSigningKey::sign_out(self, message, &[], rng, signature)?)
    }
}

impl StreamingPrivateKeyHandle for DeviceKey {
    type Signer<'k> = KeySigner<'k, MLDSA65, DeviceKey, MLDSA65_SIG_LEN>;

    fn signer<'k>(
        &'k self,
        algorithm: &AlgorithmIdentifier<'_>,
        rng: &'k mut dyn RNG,
        _scratch: &'k mut [u8],
    ) -> Result<Self::Signer<'k>, PKIXError> {
        if *algorithm != ml_dsa_65() {
            return Err(PKIXError::AlgorithmMismatch);
        }
        KeySigner::new(self, rng)
    }
}

const CONTENT: &[u8] = b"signed by a key that is given sixty-four octets";

/// A self-signed certificate of the device's key and CMS signed-data over `CONTENT`, each
/// with a signer `signer` makes, verified under the public key.
fn signs_a_certificate_and_signed_data<'k, S: ContentSigner>(
    device: &'k DeviceKey,
    mut signer: impl FnMut(&'k DeviceKey) -> S,
) {
    let (mut spki, mut name) = ([0u8; MLDSA65PublicKey::SPKI_SCRATCH_LEN], [0u8; 64]);
    let spki = device.public.to_spki(&mut spki).unwrap();
    let provider = AnyKeyVerifierProvider::from_spki(&spki).unwrap();
    let name = NameBuilder::new(&mut name).with_common_name("device").finish().unwrap();
    let validity = Validity::new(
        Time::new(2026, 1, 1, 0, 0, 0).unwrap(),
        Time::new(2036, 1, 1, 0, 0, 0).unwrap(),
    );

    let serial = Int::new(&[7]).unwrap();
    let der = CertificateBuilder::new(serial, name.clone(), validity, name, spki.clone())
        .sign(signer(device))
        .unwrap();
    let certificate = Certificate::from_der(&der).unwrap();
    assert_eq!(certificate.signature_algorithm, ml_dsa_65());
    certificate.verify_signature(&provider).unwrap();
    assert_eq!(device.calls.load(Ordering::Relaxed), 1);

    let sid = SignerIdentifier::SubjectKeyIdentifier(OctetString::new(&[0xAB; 20]));
    let message = sign_data(CONTENT, &sid, None, signer(device)).unwrap();
    let info = ContentInfo::from_ber(&message, &mut []).unwrap();
    let signed = info.signed_data().unwrap();
    let signer_info = signed.signers().next().unwrap().unwrap();
    assert_eq!(signer_info.signature_algorithm, ml_dsa_65());
    signed.verify_signer(&signer_info, &provider).unwrap();
    assert_eq!(device.calls.load(Ordering::Relaxed), 2);
}

/// An RNG for a signer to borrow for as long as it likes.
fn rng() -> &'static mut DefaultRNG {
    Box::leak(Box::new(DefaultRNG::default()))
}

/// Through `HandleSigner`, which gathers what is signed and gives the handle the whole of
/// it: the handle makes 𝜇 of that, and the device is given nothing longer.
#[test]
fn a_handle_that_computes_mu_signs_through_a_handle_signer() {
    let device = DeviceKey::generate();
    signs_a_certificate_and_signed_data(&device, |device| {
        let gathered = Box::leak(Box::new(Vec::new()));
        HandleSigner::new_vec_backed(device, &ml_dsa_65(), rng(), gathered).unwrap()
    });
}

/// Through `KeySigner`, as for a key in memory: nothing is gathered.
#[test]
fn a_key_signer_signs_a_certificate_and_signed_data() {
    let device = DeviceKey::generate();
    signs_a_certificate_and_signed_data(&device, |device| {
        let signer = device.signer(&ml_dsa_65(), rng(), &mut []).unwrap();
        assert_eq!(signer.algorithm_identifier(), ml_dsa_65());
        assert_eq!(signer.max_signature_value_len(), MLDSA65_SIG_LEN);
        signer
    });
    let other = AlgorithmIdentifier::new(bouncycastle_pkix::x509::oid::ID_ML_DSA_44);
    assert!(matches!(device.signer(&other, rng(), &mut []), Err(PKIXError::AlgorithmMismatch)));
}

/// A message far longer than the device takes, given in pieces of uneven lengths: the
/// signature is the key's over the whole message, with the empty context, and over the
/// message's 𝜇, and is not one over a message that differs.
#[test]
fn a_key_signer_signs_a_long_message_in_pieces() {
    let device = DeviceKey::generate();
    let message: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    let mut signer = device.signer(&ml_dsa_65(), rng(), &mut []).unwrap();
    let mut rest = &message[..];
    for len in (1..).map(|i| i * 997) {
        let (piece, after) = rest.split_at(len.min(rest.len()));
        signer.do_update(piece);
        rest = after;
        if rest.is_empty() {
            break;
        }
    }
    let mut signature = [0u8; MLDSA65_SIG_LEN];
    assert_eq!(signer.do_final_out(&mut signature).unwrap(), MLDSA65_SIG_LEN);
    assert_eq!(device.calls.load(Ordering::Relaxed), 1);

    device.public.verify(&message, &[], &signature).unwrap();
    let mu = device.public.compute_mu(&message, &[]).unwrap();
    device.public.verify_mu(&mu, &signature).unwrap();
    assert!(device.public.verify(&message[1..], &[], &signature).is_err());
    assert!(device.public.verify(&message, b"ctx", &signature).is_err());

    // The whole of it at once is the same signer.
    let signer = device.signer(&ml_dsa_65(), rng(), &mut []).unwrap();
    let value = signer.sign(&message).unwrap();
    device.public.verify(&message, &[], &value).unwrap();
    let signer = device.signer(&ml_dsa_65(), rng(), &mut []).unwrap();
    assert!(matches!(
        signer.sign_out(&message, &mut [0u8; MLDSA65_SIG_LEN - 1]),
        Err(PKIXError::ASN1(_))
    ));
}

/// A device that fails part-way leaves none of what it wrote: the value, which the signature
/// is made in, is zeroed.
#[test]
fn a_device_that_fails_leaves_nothing_of_what_it_wrote() {
    let device = DeviceKey::generate();
    device.broken.store(true, Ordering::Relaxed);
    let mut signer = device.signer(&ml_dsa_65(), rng(), &mut []).unwrap();
    signer.do_update(CONTENT);
    let mut value = [0x11u8; MLDSA65_SIG_LEN];
    assert!(matches!(signer.do_final_out(&mut value), Err(PKIXError::Signature(_))));
    assert_eq!(value, [0u8; MLDSA65_SIG_LEN]);
    assert_eq!(device.calls.load(Ordering::Relaxed), 1);
}
