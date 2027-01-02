//! The `cmc` module's messages in CMS.

#[cfg(all(feature = "alloc", feature = "ecdsa"))]
#[path = "../cmc_cms_common/mod.rs"]
mod cmc_cms_common;
#[cfg(all(feature = "alloc", feature = "ecdsa"))]
#[path = "../scratch_common/mod.rs"]
mod scratch_common;

mod cmc_cms_bc_java;
mod cmc_encryption;
mod cmc_no_signature;
mod cmc_openssl;
mod cmc_pop_challenge;
mod cmc_proofs;
mod cmc_shared_secret;
mod cmc_signed;
