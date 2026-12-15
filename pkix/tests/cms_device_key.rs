//! A signer whose key lives elsewhere: a mock device implements `ContentSigner` directly,
//! buffers the bytes it is given, asks the device for a signature at the end and writes it
//! out in the DER form the device returns, with no `SigningKey` role, no signature length in
//! the type and no conversion through the key's raw form. The builder sees only the trait,
//! so a hardware key signs a message like a software one.
#![cfg(feature = "ecdsa")]

use core::cell::Cell;

use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::signature_key::OneShotSigningKey;
use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_digest::sha2::{SHA256, SHA384};
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::der;
use bouncycastle_ec::ecdsa::{ECDSAPrivateKey, ECDSAPublicKey};
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::OctetString;
use bouncycastle_pkix::cms::{CMSError, ContentInfo, SignedDataBuilder, SignerIdentifier, oid};
use bouncycastle_pkix::operator::{
    ContentSigner, KeyVerifierProvider, MAX_DIGEST_LEN, WithDigest, digest_identifier, digest_out,
    sign_encoded,
};
use bouncycastle_pkix::x509::{
    AlgorithmIdentifier, CRLBuilder, NameBuilder, Time, oid as x509_oid,
};
use bouncycastle_rng::DefaultRNG;

/// Stands in for a token: the private key is "inside" and only `sign` is exposed, drawing
/// the device's own randomness, counting the calls and returning the DER `Ecdsa-Sig-Value`
/// most devices produce. It reports `over` more octets than it wrote.
struct DeviceKey {
    inside: ECDSAPrivateKey<P256, SHA256>,
    calls: Cell<usize>,
    over: usize,
}

impl DeviceKey {
    fn sign(&self, message: &[u8], out: &mut [u8]) -> usize {
        self.calls.set(self.calls.get() + 1);
        let mut signature = [0u8; 64];
        self.inside.sign_out(message, (), &mut DefaultRNG::default(), &mut signature).unwrap();
        der::encode(&signature, &mut out[..der::max_len(32)]).unwrap() + self.over
    }
}

/// The content digest the device is set to, which the signer learns when it is asked.
#[derive(Clone, Copy)]
enum Digest {
    SHA256,
    SHA384,
    /// Says it wrote this many octets.
    OfLength(usize),
    Failing,
}

/// The signer: buffers what it is given and asks the device at the end.
struct DeviceSigner<'k> {
    key: &'k DeviceKey,
    digest: Digest,
    message: [u8; 512],
    len: usize,
}

impl ContentSigner for DeviceSigner<'_> {
    fn digest_algorithm_identifier(&self) -> Result<AlgorithmIdentifier<'static>, PKIXError> {
        match self.digest {
            Digest::SHA384 => digest_identifier::<SHA384>(),
            _ => digest_identifier::<SHA256>(),
        }
    }

    fn content_digest_out(
        &self,
        content: &[u8],
        out: &mut [u8; MAX_DIGEST_LEN],
    ) -> Result<usize, PKIXError> {
        match self.digest {
            Digest::SHA256 => Ok(digest_out::<SHA256>(content, out)),
            Digest::SHA384 => Ok(digest_out::<SHA384>(content, out)),
            Digest::OfLength(len) => Ok(len),
            Digest::Failing => Err(PKIXError::AlgorithmMismatch),
        }
    }

    fn algorithm_identifier(&self) -> AlgorithmIdentifier<'static> {
        AlgorithmIdentifier::new(x509_oid::ECDSA_WITH_SHA256)
    }

    fn max_signature_value_len(&self) -> usize {
        der::max_len(32)
    }

    fn do_update(&mut self, chunk: &[u8]) {
        self.message[self.len..self.len + chunk.len()].copy_from_slice(chunk);
        self.len += chunk.len();
    }

    fn do_final_out(self, out: &mut [u8]) -> Result<usize, PKIXError> {
        Ok(self.key.sign(&self.message[..self.len], out))
    }
}

#[test]
fn a_key_that_only_exposes_sign_makes_a_verifiable_signer() {
    let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut DefaultRNG::default()).unwrap();
    let device = DeviceKey { inside: sk, calls: Cell::new(0), over: 0 };
    let content = b"signed by a key the builder never holds";
    let sid = SignerIdentifier::SubjectKeyIdentifier(OctetString::new(&[0xD0; 20]));

    let mut scratch = [0u8; 1024];
    let mut builder = SignedDataBuilder::<2>::new_bounded(content, &mut scratch);
    builder
        .add_signer(
            &sid,
            DeviceSigner { key: &device, digest: Digest::SHA256, message: [0; 512], len: 0 },
        )
        .unwrap();
    let mut out = [0u8; 1024];
    let len = builder.finish_out(&mut out).unwrap();
    assert_eq!(device.calls.get(), 1);

    let signed = ContentInfo::from_ber(&out[..len], &mut []).unwrap().signed_data().unwrap();
    let signer = signed.signers().next().unwrap().unwrap();
    signer.verify::<SHA256, _>(&oid::ID_DATA, content, &KeyVerifierProvider::new(&pk)).unwrap();
    // The public key is the only thing shared with the verifier.
    let _: &ECDSAPublicKey<P256, SHA256> = &pk;
}

/// The content digest is what the signer says when it is asked, not a type's: the same
/// signer type digests under SHA-384, and the message names that.
#[test]
fn the_digest_is_the_signers_at_run_time() {
    let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut DefaultRNG::default()).unwrap();
    let device = DeviceKey { inside: sk, calls: Cell::new(0), over: 0 };
    let content = b"digested as the device is set";
    let sid = SignerIdentifier::SubjectKeyIdentifier(OctetString::new(&[0xD0; 20]));
    let signer = |digest| DeviceSigner { key: &device, digest, message: [0; 512], len: 0 };

    let mut scratch = [0u8; 1024];
    let mut builder = SignedDataBuilder::<2>::new_bounded(content, &mut scratch);
    builder.add_signer(&sid, signer(Digest::SHA384)).unwrap();
    let mut out = [0u8; 1024];
    let len = builder.finish_out(&mut out).unwrap();
    let signed = ContentInfo::from_ber(&out[..len], &mut []).unwrap().signed_data().unwrap();
    let info = signed.signers().next().unwrap().unwrap();
    assert_eq!(info.digest_algorithm, digest_identifier::<SHA384>().unwrap());
    let provider = WithDigest::<SHA384, _>::new(KeyVerifierProvider::new(&pk));
    info.verify::<SHA384, _>(&oid::ID_DATA, content, &provider).unwrap();

    // A digest the signer cannot give, and a length that is not a digest's, are refused.
    let refused = |digest| {
        let mut scratch = [0u8; 1024];
        let mut builder = SignedDataBuilder::<2>::new_bounded(content, &mut scratch);
        let added = builder.add_signer(&sid, signer(digest));
        let mut out = [0u8; 1024];
        added.and_then(|()| builder.finish_out(&mut out)).unwrap_err()
    };
    assert_eq!(refused(Digest::Failing), CMSError::PKIX(PKIXError::AlgorithmMismatch));
    for len in [0, MAX_DIGEST_LEN + 1, 100] {
        assert!(matches!(
            refused(Digest::OfLength(len)),
            CMSError::PKIX(PKIXError::InvalidForCreation(_))
        ));
    }
}

/// A signer that reports a value longer than the space it was given has signed nothing
/// that can be carried: the structure is refused, not built around a value cut to nothing.
#[test]
fn a_value_length_past_the_signers_space_is_refused() {
    let (_, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut DefaultRNG::default()).unwrap();
    let content = b"signed, and misreported";
    let sid = SignerIdentifier::SubjectKeyIdentifier(OctetString::new(&[0xD0; 20]));
    let longest = der::max_len(32);

    for over in [longest, 1000, usize::MAX - longest] {
        let device = DeviceKey { inside: sk.clone(), calls: Cell::new(0), over };
        let signer =
            || DeviceSigner { key: &device, digest: Digest::SHA256, message: [0; 512], len: 0 };
        let refused = || {
            SignatureError::LengthError(
                "the signer reported a signature value longer than its buffer",
            )
        };

        let mut out = [0u8; 256];
        let signed = sign_encoded(&OctetString::new(content), signer(), &mut out).map(|_| ());
        assert_eq!(signed, Err(PKIXError::Signature(refused())), "{over}");

        let mut scratch = [0u8; 1024];
        let mut builder = SignedDataBuilder::<2>::new_bounded(content, &mut scratch);
        let added = builder.add_signer(&sid, signer());
        assert_eq!(added, Err(CMSError::Signature(refused())), "{over}");

        let mut name = [0u8; 64];
        let issuer = NameBuilder::new(&mut name).with_common_name("device CA").finish().unwrap();
        let crl = CRLBuilder::new(issuer, Time::new(2026, 12, 14, 0, 0, 0).unwrap());
        let mut out = [0xA5u8; 1024];
        assert_eq!(
            crl.sign_out(signer(), &mut out),
            Err(PKIXError::Signature(refused())),
            "{over}"
        );
        assert_eq!(out, [0u8; 1024]);
        assert_eq!(device.calls.get(), 3);
    }

    // What it wrote, reported as it is, is the whole of the value.
    let device = DeviceKey { inside: sk, calls: Cell::new(0), over: 0 };
    let signer = DeviceSigner { key: &device, digest: Digest::SHA256, message: [0; 512], len: 0 };
    let mut out = [0u8; 256];
    let (_, value) = sign_encoded(&OctetString::new(content), signer, &mut out).unwrap();
    assert_eq!(value[0], 0x30);
    assert_eq!(value.len(), usize::from(value[1]) + 2);
}
