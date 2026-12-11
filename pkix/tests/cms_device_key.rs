//! A signer whose key lives elsewhere: a mock device implements `ContentSigner` directly,
//! buffers the bytes it is given, asks the device for a signature at the end and writes it
//! out in the DER form the device returns, with no `SigningKey` role, no signature length in
//! the type and no conversion through the key's raw form. The builder sees only the trait,
//! so a hardware key signs a message like a software one.

use core::cell::Cell;

use bouncycastle_core::signature_key::OneShotSigningKey;
use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::der;
use bouncycastle_ec::ecdsa::{ECDSAPrivateKey, ECDSAPublicKey};
use bouncycastle_pkix::PkixError;
use bouncycastle_pkix::asn1::OctetString;
use bouncycastle_pkix::cms::{ContentInfo, SignedDataBuilder, SignerIdentifier, oid};
use bouncycastle_pkix::operator::ContentSigner;
use bouncycastle_pkix::operator::KeyVerifierProvider;
use bouncycastle_pkix::x509::{AlgorithmIdentifier, oid as x509_oid};
use bouncycastle_rng::DefaultRNG;

/// Stands in for a token: the private key is "inside" and only `sign` is exposed, drawing
/// the device's own randomness, counting the calls and returning the DER `Ecdsa-Sig-Value`
/// most devices produce.
struct DeviceKey {
    inside: ECDSAPrivateKey<P256, SHA256>,
    calls: Cell<usize>,
}

impl DeviceKey {
    fn sign(&self, message: &[u8], out: &mut [u8]) -> usize {
        self.calls.set(self.calls.get() + 1);
        let mut signature = [0u8; 64];
        self.inside.sign_out(message, (), &mut DefaultRNG::default(), &mut signature).unwrap();
        der::encode(&signature, &mut out[..der::max_len(32)]).unwrap()
    }
}

/// The signer: buffers what it is given and asks the device at the end.
struct DeviceSigner<'k> {
    key: &'k DeviceKey,
    message: [u8; 512],
    len: usize,
}

impl ContentSigner for DeviceSigner<'_> {
    type Digest = SHA256;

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

    fn do_final_out(self, out: &mut [u8]) -> Result<usize, PkixError> {
        Ok(self.key.sign(&self.message[..self.len], out))
    }
}

#[test]
fn a_key_that_only_exposes_sign_makes_a_verifiable_signer() {
    let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut DefaultRNG::default()).unwrap();
    let device = DeviceKey { inside: sk, calls: Cell::new(0) };
    let content = b"signed by a key the builder never holds";
    let sid = SignerIdentifier::SubjectKeyIdentifier(OctetString::new(&[0xD0; 20]));

    let mut scratch = [0u8; 1024];
    let mut builder = SignedDataBuilder::<2>::new_bounded(content, &mut scratch);
    builder.add_signer(&sid, DeviceSigner { key: &device, message: [0; 512], len: 0 }).unwrap();
    let mut out = [0u8; 1024];
    let len = builder.finish_out(&mut out).unwrap();
    assert_eq!(device.calls.get(), 1);

    let signed = ContentInfo::from_ber(&out[..len], &mut []).unwrap().signed_data().unwrap();
    let signer = signed.signers().next().unwrap().unwrap();
    signer.verify::<SHA256, _>(&oid::ID_DATA, content, &KeyVerifierProvider::new(&pk)).unwrap();
    // The public key is the only thing shared with the verifier.
    let _: &ECDSAPublicKey<P256, SHA256> = &pk;
}
