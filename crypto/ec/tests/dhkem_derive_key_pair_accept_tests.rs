//! `DHKEMParams::accept_derived_pair`: `DHKEM::derive_key_pair` hands the group every pair it
//! derives, as `(pk(sk), sk)`, in both forms of `DeriveKeyPair` (RFC 9180 Section 7.1.3), and
//! returns the group's refusal instead of the pair.

use bouncycastle_core::errors::{KEMError, KeyAgreementError};
use bouncycastle_core::key_material::{KeyMaterial256, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{Algorithm, RNG};
use bouncycastle_ec::dhkem::{DHKEM, DHKEMParams, DeriveKeyPairForm};
use bouncycastle_ec::x25519::X25519;
use bouncycastle_utils::secret::Secret;
use std::cell::RefCell;

thread_local! {
    /// Every pair the group under test has been asked to accept, in order.
    static CHECKED: RefCell<Vec<([u8; 32], [u8; 32])>> = const { RefCell::new(Vec::new()) };
}

/// A group whose keys are 32 bytes, deriving in the `Expand` form or the `Candidate` form, that
/// records each pair it is asked to accept and refuses it unless `ACCEPT`.
struct Checking<const CANDIDATE: bool, const ACCEPT: bool>;

impl<const CANDIDATE: bool, const ACCEPT: bool> Algorithm for Checking<CANDIDATE, ACCEPT> {
    const ALG_NAME: &'static str = "test group";
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_128bit;
}

impl<const CANDIDATE: bool, const ACCEPT: bool> DHKEMParams<32, 32, 32>
    for Checking<CANDIDATE, ACCEPT>
{
    type PublicKey = [u8; 32];
    type PrivateKey = [u8; 32];
    type KDFHash = <X25519 as DHKEMParams<32, 32, 32>>::KDFHash;
    const KEM_ID: u16 = 0xFFFD;
    const DERIVE_KEY_PAIR: DeriveKeyPairForm = if CANDIDATE {
        DeriveKeyPairForm::Candidate { bitmask: 0xFF }
    } else {
        DeriveKeyPairForm::Expand
    };

    fn private_key_from_bytes(sk: &[u8; 32]) -> Option<[u8; 32]> {
        Some(*sk)
    }

    fn pk(sk: &[u8; 32]) -> [u8; 32] {
        sk.map(|b| !b)
    }

    fn accept_derived_pair(pk: &[u8; 32], sk: &mut [u8; 32]) -> Result<(), KEMError> {
        CHECKED.with_borrow_mut(|checked| checked.push((*pk, *sk)));
        if ACCEPT {
            Ok(())
        } else {
            *sk = [0; 32];
            Err(KEMError::ConsistencyCheckFailed("refused by the test group"))
        }
    }

    fn with_generated_key_pair<R>(
        _: &mut dyn RNG,
        _: impl FnOnce(&[u8; 32], &[u8; 32]) -> R,
    ) -> Result<R, KEMError> {
        unimplemented!("only DeriveKeyPair is exercised")
    }

    fn dh_into(
        _: &[u8; 32],
        _: &[u8; 32],
        _: &mut Secret<[u8; 32]>,
    ) -> Result<(), KeyAgreementError> {
        unimplemented!("only DeriveKeyPair is exercised")
    }

    fn serialize_public_key(pk: &[u8; 32]) -> [u8; 32] {
        *pk
    }

    fn deserialize_public_key(pkm: &[u8; 32]) -> Result<[u8; 32], KEMError> {
        Ok(*pkm)
    }
}

/// The pairs `Checking<CANDIDATE, ACCEPT>` was asked to accept by one `derive_key_pair`, and its
/// result.
fn derive<const CANDIDATE: bool, const ACCEPT: bool>()
-> (Vec<([u8; 32], [u8; 32])>, Result<([u8; 32], [u8; 32]), KEMError>) {
    let ikm = KeyMaterial256::from_bytes_as_type(&[0x5A; 32], KeyType::Seed).unwrap();
    CHECKED.with_borrow_mut(Vec::clear);
    let result = DHKEM::<Checking<CANDIDATE, ACCEPT>, 32, 32, 32, 32>::derive_key_pair(&ikm);
    (CHECKED.with_borrow(Vec::clone), result)
}

/// An accepted pair is the one the group checked, `(pk(sk), sk)`, checked once.
#[test]
fn the_returned_pair_is_the_checked_one() {
    for (checked, result) in [derive::<false, true>(), derive::<true, true>()] {
        let (pk, sk) = result.unwrap();
        assert_eq!(checked, vec![(pk, sk)]);
        assert_eq!(pk, sk.map(|b| !b));
    }
}

/// A refused pair is not returned: the group's error is.
#[test]
fn a_refused_pair_is_not_returned() {
    for (checked, result) in [derive::<false, false>(), derive::<true, false>()] {
        assert_eq!(checked.len(), 1);
        assert_eq!(result, Err(KEMError::ConsistencyCheckFailed("refused by the test group")));
    }
}
