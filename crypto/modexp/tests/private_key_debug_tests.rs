//! What `Debug` shows of the RSA private keys: the key's type with its algorithm or size and the
//! identifier of its public key (the modulus folded to 20 bytes), and `no key` for a key never
//! filled. The framework's key suites hold both key types to showing nothing of the private key.

use bouncycastle_core::key_id::public_key_id;
use bouncycastle_core::traits::{KeyPairGenerator, PublicKey};
use bouncycastle_modexp::rsa::RSAPrivateKey;
use bouncycastle_modexp::rsa::rsa_2048::{RSA2048_PSS_SHA256, RSA2048KEMPrivateKey};
use bouncycastle_rng::DefaultRNG;

/// The identifier: the modulus, the first 256 bytes of an RSA-2048 public key's encoding, folded
/// to 20 bytes.
fn id(public: &[u8]) -> String {
    public_key_id(&public[..256]).iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn rsa_keys_show_the_folded_modulus() {
    let mut rng = DefaultRNG::default();

    let (pk, sk) = RSAPrivateKey::<RSA2048_PSS_SHA256>::generate(&mut rng).unwrap();
    let expected = id(&pk.encode());
    assert_eq!(format!("{sk:?}"), format!("RSAPrivateKey<RSASSA-PSS-SHA256>({expected})"));

    let (pk, sk) = RSA2048KEMPrivateKey::generate(&mut rng).unwrap();
    let expected = id(&pk.encode());
    assert_eq!(format!("{sk:?}"), format!("RSAKEMPrivateKey<RSA-2048>({expected})"));
}

#[test]
fn a_key_never_filled_shows_no_key() {
    assert_eq!(
        format!("{:?}", RSAPrivateKey::<RSA2048_PSS_SHA256>::zeroized()),
        "RSAPrivateKey<RSASSA-PSS-SHA256>(no key)"
    );
    assert_eq!(
        format!("{:?}", RSA2048KEMPrivateKey::zeroized()),
        "RSAKEMPrivateKey<RSA-2048>(no key)"
    );
}
