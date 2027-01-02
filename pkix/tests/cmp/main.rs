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
mod cmp_kem_mac;
mod cmp_lightweight;
mod cmp_messages;
mod cmp_oid_tests;
mod cmp_openssl;
mod cmp_sizes;
mod crmf_bc_java;
mod crmf_oid_tests;
mod crmf_round_trip;
mod crmf_sizes;
