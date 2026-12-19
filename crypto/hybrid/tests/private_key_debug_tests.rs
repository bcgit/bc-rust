//! What `Debug` shows of the Composite ML-DSA private keys: the key's type with its algorithm and
//! an identifier of its public key, and `no key` for a key never filled. The framework's key
//! suites hold every key type to showing nothing of the private key.

use bouncycastle_core::key_id::public_key_id;
use bouncycastle_core::traits::{KeyPairGenerator, PublicKey};
use bouncycastle_hybrid::mldsa_composite::{CompositeMLDSAPrivateKey, MLDSA65_ECDSA_P256_SHA512};
use bouncycastle_rng::HashDRBG_SHA512;

/// Composite ML-DSA has no hash of its own over a public key, so its identifier is the XOR fold
/// of the composite public key's encoding, both components' (`core::key_id::fmt_private_key`).
#[test]
fn composite_mldsa_keys_show_the_folded_public_key() {
    let (pk, sk) = CompositeMLDSAPrivateKey::<MLDSA65_ECDSA_P256_SHA512>::generate(
        &mut HashDRBG_SHA512::new_from_os(),
    )
    .unwrap();
    let expected: String = public_key_id(&pk.encode()).iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        format!("{sk:?}"),
        format!("CompositeMLDSAPrivateKey<MLDSA65-ECDSA-P256-SHA512>({expected})")
    );
    assert_eq!(
        format!("{:?}", CompositeMLDSAPrivateKey::<MLDSA65_ECDSA_P256_SHA512>::zeroized()),
        "CompositeMLDSAPrivateKey<MLDSA65-ECDSA-P256-SHA512>(no key)"
    );
}
