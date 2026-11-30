//! RSA-4096: the generic types at this size, as aliases over the marker [`RSA4096`]:
//! every (scheme, hash) pairing offered at this size, the lengths, and RSASVE; a key is
//! `RSAPrivateKey<RSA4096_PSS_SHA256>` and so on, and comes from its `generate`.
//! Every (scheme, hash) pairing is an algorithm marker the key role traits are implemented over.
//! PSS's salt length is the hash's own output length throughout, RFC 8017 §9.1 note 4's
//! "typical" choice and Wycheproof's own `rsa_pss_*_mgf1_<hLen>_test.json`.

use crate::rsa::rsassa_pkcs1_v1_5::RSASSA_PKCS1_v1_5;
use crate::rsa::rsassa_pss::RSASSA_PSS;
use crate::rsa::rsasve::{RSAKEMPrivateKey, RSAKEMPublicKey};
pub use crate::rsa::size::RSA4096;
use crate::rsa::size::RSASize;
use bouncycastle_digest::sha2::{SHA256, SHA384, SHA512};
use bouncycastle_digest::sha3::SHAKE256;

/// Encoded length of an RSA-4096 public key: `n || e`.
pub const PK_LEN: usize = RSA4096::PK_LEN;
/// Length of an RSA-4096 signature: the modulus's.
pub const SIG_LEN: usize = RSA4096::K_LEN;
/// Encoded length of an RSA-4096 private key: `p || q || dP || dQ || qInv || e`.
pub const SK_LEN: usize = RSA4096::SK_LEN;

/// RSASSA-PKCS1-v1_5 with SHA-256 at RSA-4096.
#[allow(non_camel_case_types)]
pub type RSA4096_PKCS1_v1_5_SHA256 = RSASSA_PKCS1_v1_5<RSA4096, SHA256>;
/// RSASSA-PKCS1-v1_5 with SHA-384 at RSA-4096.
#[allow(non_camel_case_types)]
pub type RSA4096_PKCS1_v1_5_SHA384 = RSASSA_PKCS1_v1_5<RSA4096, SHA384>;
/// RSASSA-PKCS1-v1_5 with SHA-512 at RSA-4096.
#[allow(non_camel_case_types)]
pub type RSA4096_PKCS1_v1_5_SHA512 = RSASSA_PKCS1_v1_5<RSA4096, SHA512>;
/// RSASSA-PSS with SHA-256 (and MGF1 over it) at RSA-4096.
#[allow(non_camel_case_types)]
pub type RSA4096_PSS_SHA256 = RSASSA_PSS<RSA4096, SHA256>;
/// RSASSA-PSS with SHA-384 (and MGF1 over it) at RSA-4096.
#[allow(non_camel_case_types)]
pub type RSA4096_PSS_SHA384 = RSASSA_PSS<RSA4096, SHA384>;
/// RSASSA-PSS with SHA-512 (and MGF1 over it) at RSA-4096.
#[allow(non_camel_case_types)]
pub type RSA4096_PSS_SHA512 = RSASSA_PSS<RSA4096, SHA512>;
/// RSASSA-PSS with SHAKE256 as hash and mask (RFC 8702 §3.2.1, §5's pairing for this size) at RSA-4096.
#[allow(non_camel_case_types)]
pub type RSA4096_PSS_SHAKE256 = RSASSA_PSS<RSA4096, SHAKE256>;

/// An RSA-4096 key-establishment private key.
pub type RSA4096KEMPrivateKey = RSAKEMPrivateKey<RSA4096>;
/// An RSA-4096 key-establishment public key.
pub type RSA4096KEMPublicKey = RSAKEMPublicKey<RSA4096>;
/// Length of an RSASVE-4096 ciphertext: `nLen`.
pub const CT_LEN: usize = RSA4096::K_LEN;
/// Length of an RSASVE-4096 shared secret, the secret value `Z`: `nLen`.
pub const SS_LEN: usize = RSA4096::K_LEN;
/// RSASVE at RSA-4096; `RSA4096KEMPrivateKey::generate` gives the KEM pair.
#[allow(non_camel_case_types)]
pub type RSA4096_SVE = crate::rsa::rsasve::RSASVE<RSA4096>;
/// RSAES-OAEP at RSA-4096 with the label hash `H` and MGF1 over `M`; the key-establishment
/// keys above run it under [`OAEPParams`](crate::rsa::OAEPParams).
#[allow(non_camel_case_types)]
pub type RSA4096_OAEP<H, M = H> = crate::rsa::rsaes_oaep::RSAES_OAEP<RSA4096, H, M>;
