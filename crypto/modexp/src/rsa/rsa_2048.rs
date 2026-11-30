//! RSA-2048: the generic types at this size, as aliases over the marker [`RSA2048`]:
//! every (scheme, hash) pairing offered at this size, the lengths, and RSASVE; a key is
//! `RSAPrivateKey<RSA2048_PSS_SHA256>` and so on, and comes from its `generate`.
//! Every (scheme, hash) pairing is an algorithm marker the key role traits are implemented over.
//! PSS's salt length is the hash's own output length throughout, RFC 8017 §9.1 note 4's
//! "typical" choice and Wycheproof's own `rsa_pss_*_mgf1_<hLen>_test.json`.

use crate::rsa::rsassa_pkcs1_v1_5::RSASSA_PKCS1_v1_5;
use crate::rsa::rsassa_pss::RSASSA_PSS;
use crate::rsa::rsasve::{RSAKEMPrivateKey, RSAKEMPublicKey};
pub use crate::rsa::size::RSA2048;
use crate::rsa::size::RSASize;
use bouncycastle_digest::sha2::{SHA256, SHA384, SHA512};
use bouncycastle_digest::sha3::SHAKE128;

/// Encoded length of an RSA-2048 public key: `n || e`.
pub const PK_LEN: usize = RSA2048::PK_LEN;
/// Length of an RSA-2048 signature: the modulus's.
pub const SIG_LEN: usize = RSA2048::K_LEN;
/// Encoded length of an RSA-2048 private key: `p || q || dP || dQ || qInv || e`.
pub const SK_LEN: usize = RSA2048::SK_LEN;

/// RSASSA-PKCS1-v1_5 with SHA-256 at RSA-2048.
#[allow(non_camel_case_types)]
pub type RSA2048_PKCS1_v1_5_SHA256 = RSASSA_PKCS1_v1_5<RSA2048, SHA256>;
/// RSASSA-PKCS1-v1_5 with SHA-384 at RSA-2048.
#[allow(non_camel_case_types)]
pub type RSA2048_PKCS1_v1_5_SHA384 = RSASSA_PKCS1_v1_5<RSA2048, SHA384>;
/// RSASSA-PKCS1-v1_5 with SHA-512 at RSA-2048.
#[allow(non_camel_case_types)]
pub type RSA2048_PKCS1_v1_5_SHA512 = RSASSA_PKCS1_v1_5<RSA2048, SHA512>;
/// RSASSA-PSS with SHA-256 (and MGF1 over it) at RSA-2048.
#[allow(non_camel_case_types)]
pub type RSA2048_PSS_SHA256 = RSASSA_PSS<RSA2048, SHA256>;
/// RSASSA-PSS with SHA-384 (and MGF1 over it) at RSA-2048.
#[allow(non_camel_case_types)]
pub type RSA2048_PSS_SHA384 = RSASSA_PSS<RSA2048, SHA384>;
/// RSASSA-PSS with SHA-512 (and MGF1 over it) at RSA-2048.
#[allow(non_camel_case_types)]
pub type RSA2048_PSS_SHA512 = RSASSA_PSS<RSA2048, SHA512>;
/// RSASSA-PSS with SHAKE128 as hash and mask (RFC 8702 §3.2.1, §5's pairing for this size) at RSA-2048.
#[allow(non_camel_case_types)]
pub type RSA2048_PSS_SHAKE128 = RSASSA_PSS<RSA2048, SHAKE128>;

/// An RSA-2048 key-establishment private key.
pub type RSA2048KEMPrivateKey = RSAKEMPrivateKey<RSA2048>;
/// An RSA-2048 key-establishment public key.
pub type RSA2048KEMPublicKey = RSAKEMPublicKey<RSA2048>;
/// Length of an RSASVE-2048 ciphertext: `nLen`.
pub const CT_LEN: usize = RSA2048::K_LEN;
/// Length of an RSASVE-2048 shared secret, the secret value `Z`: `nLen`.
pub const SS_LEN: usize = RSA2048::K_LEN;
/// RSASVE at RSA-2048; `RSA2048KEMPrivateKey::generate` gives the KEM pair.
#[allow(non_camel_case_types)]
pub type RSA2048_SVE = crate::rsa::rsasve::RSASVE<RSA2048>;
/// RSAES-OAEP at RSA-2048 with the label hash `H` and MGF1 over `M`; the key-establishment
/// keys above run it under [`OAEPParams`](crate::rsa::OAEPParams).
#[allow(non_camel_case_types)]
pub type RSA2048_OAEP<H, M = H> = crate::rsa::rsaes_oaep::RSAES_OAEP<RSA2048, H, M>;
