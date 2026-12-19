//! The Composite ML-DSA workers are not `Clone`: a copy of a signer would sign two messages with
//! the randomness drawn for one, an ECDSA component's `k` among it, and two ECDSA signatures
//! under one `k` give away the traditional private key. Checked at compile time: `NotClone<A>`
//! has one impl for every type and a second for every `Clone` type, so `<T as NotClone<_>>` can
//! be inferred only for a `T` that is not `Clone`. The keys, which are `Clone`, are the control:
//! for them the impl has to be named.

use bouncycastle_hybrid::mldsa_composite::{
    CompositeMLDSAFixedLengthSigner, CompositeMLDSAPrivateKey, CompositeMLDSAPublicKey,
    CompositeMLDSASigner, CompositeMLDSAVerifier, MLDSA44_Ed25519_SHA512,
    MLDSA44_RSA2048_PSS_SHA256, MLDSA65_ECDSA_P256_SHA512,
};

trait NotClone<A> {
    fn witness() {}
}
impl<T: ?Sized> NotClone<()> for T {}
impl<T: Clone> NotClone<u8> for T {}

type WithECDSA = MLDSA65_ECDSA_P256_SHA512;
type WithRSA = MLDSA44_RSA2048_PSS_SHA256;
type WithEd25519 = MLDSA44_Ed25519_SHA512;

#[test]
fn the_workers_are_not_clone() {
    <CompositeMLDSASigner<'static, WithECDSA> as NotClone<_>>::witness();
    <CompositeMLDSASigner<'static, WithRSA> as NotClone<_>>::witness();
    <CompositeMLDSAFixedLengthSigner<'static, WithEd25519> as NotClone<_>>::witness();
    <CompositeMLDSAFixedLengthSigner<'static, WithRSA> as NotClone<_>>::witness();
    <CompositeMLDSAVerifier<'static, WithECDSA> as NotClone<_>>::witness();
}

#[test]
fn the_keys_are_clone() {
    <CompositeMLDSAPrivateKey<WithECDSA> as NotClone<u8>>::witness();
    <CompositeMLDSAPublicKey<WithECDSA> as NotClone<u8>>::witness();
}
