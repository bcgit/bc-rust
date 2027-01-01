//! The `tsp` and `ers` modules.

#[cfg(all(feature = "alloc", feature = "ecdsa"))]
#[path = "../ber_common/mod.rs"]
mod ber_common;
#[cfg(all(feature = "ecdsa", feature = "rsa"))]
#[path = "../scratch_common/mod.rs"]
mod scratch_common;
#[cfg(feature = "ecdsa")]
#[path = "../tsp_common/mod.rs"]
mod tsp_common;

mod ers_bc_java;
mod ers_oid_tests;
mod ers_round_trip;
mod ers_sizes;
mod ers_vectors;
mod tsp_bc_java;
mod tsp_messages;
mod tsp_oid_tests;
mod tsp_openssl;
mod tsp_round_trip;
mod tsp_sizes;
mod tsp_validate;
mod tsp_verify;
