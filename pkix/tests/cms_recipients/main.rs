//! The recipients of the `cms` module's enveloped and authenticated messages, by kind.

#[cfg(all(feature = "pbe", feature = "std"))]
#[path = "../cms_common/mod.rs"]
mod cms_common;
#[cfg(any(all(feature = "aes", feature = "rsa"), feature = "ecdh"))]
#[path = "../scratch_common/mod.rs"]
mod scratch_common;

mod cms_ecdh;
mod cms_faulty_device_key;
mod cms_kem_token_key;
mod cms_key_agree_token_key;
mod cms_ml_kem;
mod cms_password_recipient;
mod cms_recipient_for;
mod cms_recipient_rng;
mod cms_rsa_oaep;
mod cms_xdh;
