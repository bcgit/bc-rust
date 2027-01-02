//! A DHKEM over a group whose private keys are in a device, one that reports a Diffie-Hellman it
//! did not write: no shared secret is made of it, in any of the four operations, whichever of an
//! authenticated operation's two the device left out.

use bouncycastle_core::errors::{KEMError, KeyAgreementError};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{Algorithm, KeyPairGenerator, RNG};
use bouncycastle_ec::dhkem::{DHKEM, DHKEMParams, DeriveKeyPairForm};
use bouncycastle_ec::x25519::{X25519, X25519PrivateKey, X25519PublicKey};
use bouncycastle_rng::HashDRBG_SHA512;
use bouncycastle_utils::secret::Secret;
use std::cell::Cell;

thread_local! {
    /// How many more Diffie-Hellmans the device computes before it leaves one, and only one,
    /// unwritten.
    static COMPUTES: Cell<usize> = const { Cell::new(usize::MAX) };
}

/// X25519, with its Diffie-Hellman the device's.
struct Device;

type Software = DHKEM<X25519, 32, 32, 32, 32>;
type Hardware = DHKEM<Device, 32, 32, 32, 32>;

impl Algorithm for Device {
    const ALG_NAME: &'static str = "X25519 in a device";
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_128bit;
}

impl DHKEMParams<32, 32, 32> for Device {
    type PublicKey = X25519PublicKey;
    type PrivateKey = X25519PrivateKey;
    type KDFHash = <X25519 as DHKEMParams<32, 32, 32>>::KDFHash;
    const KEM_ID: u16 = <X25519 as DHKEMParams<32, 32, 32>>::KEM_ID;
    const DERIVE_KEY_PAIR: DeriveKeyPairForm = DeriveKeyPairForm::Expand;

    fn with_generated_key_pair<R>(
        rng: &mut dyn RNG,
        f: impl FnOnce(&X25519PublicKey, &X25519PrivateKey) -> R,
    ) -> Result<R, KEMError> {
        X25519::with_generated_key_pair(rng, f)
    }

    fn private_key_from_bytes(sk: &[u8; 32]) -> Option<X25519PrivateKey> {
        X25519::private_key_from_bytes(sk)
    }

    fn pk(sk: &X25519PrivateKey) -> X25519PublicKey {
        X25519::pk(sk)
    }

    fn dh_into(
        sk: &X25519PrivateKey,
        pk: &X25519PublicKey,
        out: &mut Secret<[u8; 32]>,
    ) -> Result<(), KeyAgreementError> {
        match COMPUTES.get() {
            0 => {
                COMPUTES.set(usize::MAX);
                Ok(())
            }
            n => {
                COMPUTES.set(n - 1);
                X25519::dh_into(sk, pk, out)
            }
        }
    }

    fn serialize_public_key(pk: &X25519PublicKey) -> [u8; 32] {
        X25519::serialize_public_key(pk)
    }

    fn deserialize_public_key(pkm: &[u8; 32]) -> Result<X25519PublicKey, KEMError> {
        X25519::deserialize_public_key(pkm)
    }
}

#[test]
fn a_diffie_hellman_that_was_not_written_makes_no_secret() {
    let mut rng = HashDRBG_SHA512::new_from_os();
    let (pk_r, sk_r) = X25519PrivateKey::generate(&mut rng).unwrap();
    let (mut enc, mut theirs) = ([0x11; 32], KeyMaterial::<32>::new());
    let mut ours = KeyMaterial::<32>::new();

    // The device that computes them all agrees with the software.
    Hardware::encap_rng_out(&pk_r, &mut rng, &mut enc, &mut ours).unwrap();
    Software::decap_out(&enc, &sk_r, &mut theirs).unwrap();
    assert_eq!(ours.ref_to_bytes(), theirs.ref_to_bytes());
    Hardware::decap_out(&enc, &sk_r, &mut ours).unwrap();
    assert_eq!(ours.ref_to_bytes(), theirs.ref_to_bytes());

    COMPUTES.set(0);
    let refused = Hardware::encap_rng_out(&pk_r, &mut rng, &mut enc, &mut ours);
    assert!(matches!(refused, Err(KEMError::InvalidPublicKey(_))), "{refused:?}");
    assert_eq!((enc, ours.key_len()), ([0; 32], 0));
    let (enc, _) = Software::encap_rng(&pk_r, &mut rng).unwrap();
    COMPUTES.set(0);
    let refused = Hardware::decap_out(&enc, &sk_r, &mut theirs);
    assert_eq!((refused, theirs.key_len()), (Err(KEMError::DecapsulationFailed), 0));
}

#[test]
fn neither_diffie_hellman_of_an_authenticated_operation_may_be_missing() {
    let mut rng = HashDRBG_SHA512::new_from_os();
    let (pk_r, sk_r) = X25519PrivateKey::generate(&mut rng).unwrap();
    let (pk_s, sk_s) = X25519PrivateKey::generate(&mut rng).unwrap();
    let (mut enc, mut ours) = ([0x11; 32], KeyMaterial::<32>::new());
    let mut theirs = KeyMaterial::<32>::new();

    COMPUTES.set(2);
    Hardware::auth_encap_rng_out(&pk_r, &sk_s, &mut rng, &mut enc, &mut ours).unwrap();
    Software::auth_decap_out(&enc, &sk_r, &pk_s, &mut theirs).unwrap();
    assert_eq!(ours.ref_to_bytes(), theirs.ref_to_bytes());
    COMPUTES.set(2);
    Hardware::auth_decap_out(&enc, &sk_r, &pk_s, &mut ours).unwrap();
    assert_eq!(ours.ref_to_bytes(), theirs.ref_to_bytes());

    let good = enc;
    for computes in [0, 1] {
        COMPUTES.set(computes);
        let refused = Hardware::auth_encap_rng_out(&pk_r, &sk_s, &mut rng, &mut enc, &mut ours);
        assert!(matches!(refused, Err(KEMError::InvalidPublicKey(_))), "{computes}: {refused:?}");
        assert_eq!((enc, ours.key_len()), ([0; 32], 0), "{computes}");

        COMPUTES.set(computes);
        let refused = Hardware::auth_decap_out(&good, &sk_r, &pk_s, &mut theirs);
        // pkE's is the first, pkS's the second.
        match computes {
            0 => assert_eq!(refused, Err(KEMError::DecapsulationFailed)),
            _ => assert!(matches!(refused, Err(KEMError::InvalidPublicKey(_))), "{refused:?}"),
        }
        assert_eq!(theirs.key_len(), 0, "{computes}");
    }
}
