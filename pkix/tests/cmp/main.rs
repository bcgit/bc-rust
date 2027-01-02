//! The `cmp` and `crmf` modules.

#[cfg(all(feature = "alloc", feature = "ecdsa", feature = "mac"))]
#[path = "../ber_common/mod.rs"]
mod ber_common;
#[cfg(all(feature = "alloc", feature = "ecdsa", feature = "mac"))]
#[path = "../pbmac1_common/mod.rs"]
mod pbmac1_common;
#[cfg(all(feature = "alloc", feature = "ecdsa", feature = "mac"))]
#[path = "../scratch_common/mod.rs"]
mod scratch_common;
#[cfg(all(feature = "alloc", feature = "ecdsa", feature = "mac"))]
#[path = "../tsp_common/mod.rs"]
mod tsp_common;

mod cmp_bc_java;
#[cfg(all(feature = "alloc", feature = "ecdsa", feature = "mac"))]
mod cmp_common;
#[cfg(all(feature = "alloc", feature = "ecdsa", feature = "mac"))]
mod cmp_confirmation;
#[cfg(all(
    feature = "ecdh",
    feature = "ecdsa",
    feature = "mac",
    feature = "mlkem",
    feature = "rsa",
    feature = "std"
))]
mod cmp_encrypted_certificate;
mod cmp_kem_mac;
#[cfg(all(
    feature = "ecdh",
    feature = "ecdsa",
    feature = "mac",
    feature = "mlkem",
    feature = "rsa",
    feature = "std"
))]
mod cmp_keys;
mod cmp_lightweight;
mod cmp_messages;
mod cmp_oid_tests;
mod cmp_openssl;
#[cfg(all(feature = "alloc", feature = "ecdsa", feature = "mac"))]
mod cmp_openssl_signed;
#[cfg(all(
    feature = "ecdh",
    feature = "ecdsa",
    feature = "mac",
    feature = "mlkem",
    feature = "rsa",
    feature = "std"
))]
mod cmp_pop_challenge;
mod cmp_rejection;
mod cmp_signer;
mod cmp_sizes;
#[cfg(all(feature = "alloc", feature = "ecdsa", feature = "mac"))]
mod cmp_stored;
mod crmf_bc_java;
mod crmf_oid_tests;
mod crmf_round_trip;
mod crmf_sizes;
