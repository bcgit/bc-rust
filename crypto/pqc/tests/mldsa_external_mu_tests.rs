//! A key that signs only a message representative, as a key in a device does: it takes the
//! signing roles through `MLDSAMuSigner`, and what it signs verifies as any ML-DSA signature.

use std::cell::Cell;

use bouncycastle_core::errors::{KeyMaterialError, SignatureError};
use bouncycastle_core::signature_key::{
    OneShotSigningKey, OneShotVerifyingKey, SigningKey, sign_out_with_signer,
};
use bouncycastle_core::traits::{Algorithm, AlgorithmInfo, KeyPairGenerator, RNG, SignatureSigner};
use bouncycastle_pqc::mldsa::{
    MLDSA_MU_LEN, MLDSA_TR_LEN, MLDSA44, MLDSA44_SIG_LEN, MLDSA44Params, MLDSA44PrivateKey,
    MLDSA44PublicKey, MLDSAMuSigner, MLDSAMuSigningKey, MLDSAPrivateKeyTrait, MLDSAPublicKeyTrait,
};
use bouncycastle_rng::DefaultRNG;

/// Stands in for a token: the private key is "inside", and all that reaches it is a message
/// representative and the randomizer. The public key is held beside it, as a host holds it.
struct DeviceKey {
    inside: MLDSA44PrivateKey,
    public: MLDSA44PublicKey,
    /// What the device was last given.
    given: Cell<[u8; MLDSA_MU_LEN]>,
    /// The `tr` the host holds for the key is all zeros.
    no_tr: Cell<bool>,
    calls: Cell<usize>,
    /// The device fails, having written part of a signature.
    broken: Cell<bool>,
    /// The public key cannot be read.
    unreadable: Cell<bool>,
}

impl DeviceKey {
    fn generate() -> Self {
        let (public, inside) = MLDSA44PrivateKey::generate(&mut DefaultRNG::default()).unwrap();
        DeviceKey {
            inside,
            public,
            given: Cell::new([0; MLDSA_MU_LEN]),
            no_tr: Cell::new(false),
            calls: Cell::new(0),
            broken: Cell::new(false),
            unreadable: Cell::new(false),
        }
    }
}

impl MLDSAMuSigningKey<MLDSA44Params, MLDSA44_SIG_LEN> for DeviceKey {
    fn tr(&self) -> Result<[u8; MLDSA_TR_LEN], SignatureError> {
        if self.unreadable.get() {
            return Err(SignatureError::GenericError("the device gave no public key"));
        }
        if self.no_tr.get() {
            return Ok([0u8; MLDSA_TR_LEN]);
        }
        Ok(self.public.compute_tr())
    }

    fn sign_mu_out(
        &self,
        mu: &[u8; MLDSA_MU_LEN],
        output: &mut [u8; MLDSA44_SIG_LEN],
    ) -> Result<(), SignatureError> {
        self.calls.set(self.calls.get() + 1);
        self.given.set(*mu);
        if self.broken.get() {
            output[..100].fill(0xEE);
            return Err(SignatureError::GenericError("the device failed"));
        }
        // The device draws its own randomness.
        self.inside.sign_mu_out(mu, &mut DefaultRNG::default(), output)?;
        Ok(())
    }
}

impl SigningKey<MLDSA44, MLDSA44_SIG_LEN> for DeviceKey {
    type Signer<'k> = MLDSAMuSigner<'k, MLDSA44Params, Self>;

    fn create_signer<'k>(
        &'k self,
        ctx: &[u8],
        _rng: &mut dyn RNG,
    ) -> Result<Self::Signer<'k>, SignatureError> {
        MLDSAMuSigner::new(self, ctx)
    }
}

impl OneShotSigningKey<MLDSA44, MLDSA44_SIG_LEN> for DeviceKey {
    fn sign_out(
        &self,
        msg: &[u8],
        ctx: &[u8],
        rng: &mut dyn RNG,
        output: &mut [u8; MLDSA44_SIG_LEN],
    ) -> Result<usize, SignatureError> {
        sign_out_with_signer(self.create_signer(ctx, rng), msg, output)
    }
}

/// A message far longer than a device takes, in pieces of uneven lengths: the device is
/// given its 𝜇 under the context, once, and the signature is the key's over the message
/// and that context and no other.
#[test]
fn a_long_message_in_pieces_is_signed_from_its_mu() {
    let device = DeviceKey::generate();
    let message: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    let mut rng = DefaultRNG::default();
    let mut signer = device.create_signer(b"ctx", &mut rng).unwrap();
    assert_eq!(signer.alg_name(), MLDSA44::ALG_NAME);
    let mut rest = &message[..];
    for len in (1..).map(|i| i * 997) {
        let (piece, after) = rest.split_at(len.min(rest.len()));
        signer.do_update(piece);
        rest = after;
        if rest.is_empty() {
            break;
        }
    }
    let signature: [u8; MLDSA44_SIG_LEN] = signer.do_final().unwrap();

    assert_eq!(device.calls.get(), 1);
    let mu = device.given.get();
    assert_eq!(mu, device.public.compute_mu(&message, b"ctx").unwrap());
    device.public.verify(&message, b"ctx", &signature).unwrap();
    device.public.verify_mu(&mu, &signature).unwrap();
    assert!(device.public.verify(&message[1..], b"ctx", &signature).is_err());
    assert!(device.public.verify(&message, b"", &signature).is_err());
}

/// The one-shot is the same signer, and it asks nothing of the RNG it is given: the
/// randomizer is the device's.
#[test]
fn the_one_shot_signs_without_the_callers_rng() {
    let device = DeviceKey::generate();
    let mut rng = bouncycastle_core_test_framework::FailingRNG;
    let first = device.sign(b"message", b"", &mut rng).unwrap();
    let second = device.sign(b"message", b"", &mut rng).unwrap();
    device.public.verify(b"message", b"", &first).unwrap();
    device.public.verify(b"message", b"", &second).unwrap();
    assert_ne!(first, second);
}

/// A context too long, which the key is not asked about, a public key that cannot be read,
/// a `tr` of zeros and a device that fails are each an error, and the last leaves nothing
/// of what the device wrote, by the one-shot or by the signer's own final.
#[test]
fn what_the_signer_refuses() {
    let device = DeviceKey::generate();
    let mut rng = DefaultRNG::default();
    assert!(matches!(
        device.create_signer(&[0u8; 256], &mut rng),
        Err(SignatureError::LengthError(_))
    ));
    assert!(device.create_signer(&[0u8; 255], &mut rng).is_ok());

    device.unreadable.set(true);
    assert!(matches!(
        device.create_signer(&[0u8; 256], &mut rng),
        Err(SignatureError::LengthError(_))
    ));
    assert!(matches!(
        device.create_signer(b"", &mut rng),
        Err(SignatureError::GenericError("the device gave no public key"))
    ));
    let mut output = [0x11u8; MLDSA44_SIG_LEN];
    assert!(device.sign_out(b"message", b"", &mut rng, &mut output).is_err());
    assert_eq!(output, [0u8; MLDSA44_SIG_LEN]);
    assert_eq!(device.calls.get(), 0);

    device.unreadable.set(false);
    device.no_tr.set(true);
    assert!(matches!(
        device.create_signer(b"", &mut rng),
        Err(SignatureError::KeyMaterialError(KeyMaterialError::ActingOnZeroizedKey))
    ));
    assert_eq!(device.calls.get(), 0);

    device.no_tr.set(false);
    device.broken.set(true);
    let failed = Err(SignatureError::GenericError("the device failed"));
    let mut output = [0x11u8; MLDSA44_SIG_LEN];
    assert_eq!(device.sign_out(b"message", b"", &mut rng, &mut output), failed);
    assert_eq!(output, [0u8; MLDSA44_SIG_LEN]);
    let mut output = [0x11u8; MLDSA44_SIG_LEN];
    let mut signer = device.create_signer(b"", &mut rng).unwrap();
    signer.do_update(b"message");
    assert_eq!(signer.do_final_out(&mut output), failed);
    assert_eq!(output, [0u8; MLDSA44_SIG_LEN]);
    assert_eq!(device.calls.get(), 2);
}

/// The key is used as `dyn` by its signer, as a store holds it.
#[test]
fn a_signer_serves_a_key_held_as_dyn() {
    let device = DeviceKey::generate();
    let key: &dyn MLDSAMuSigningKey<MLDSA44Params, MLDSA44_SIG_LEN> = &device;
    let mut signer = MLDSAMuSigner::new(key, b"").unwrap();
    SignatureSigner::<MLDSA44_SIG_LEN>::do_update(&mut signer, b"message");
    let signature: [u8; MLDSA44_SIG_LEN] = signer.do_final().unwrap();
    device.public.verify(b"message", b"", &signature).unwrap();
}
