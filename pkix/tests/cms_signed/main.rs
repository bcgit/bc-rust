//! Signed-data of the `cms` module: its signers, its attributes and its readers.

#[cfg(all(feature = "alloc", feature = "ecdsa"))]
#[path = "../ber_common/mod.rs"]
mod ber_common;
#[path = "../cms_common/mod.rs"]
mod cms_common;
#[cfg(all(feature = "ecdsa", feature = "std"))]
#[path = "../cms_signer_common/mod.rs"]
mod cms_signer_common;
#[cfg(any(
    all(feature = "alloc", feature = "ecdsa"),
    all(feature = "ecdsa", feature = "rsa", feature = "std")
))]
#[path = "../scratch_common/mod.rs"]
mod scratch_common;
#[cfg(all(feature = "ecdsa", feature = "std"))]
#[path = "../tsp_common/mod.rs"]
mod tsp_common;

mod cms_algorithm_protection;
mod cms_bare_content;
mod cms_bc_java;
mod cms_ber_attributes;
mod cms_content_type;
mod cms_create;
mod cms_crls_and_signing_time;
mod cms_device_key;
mod cms_ecdsa_signer;
mod cms_find_signer;
mod cms_finish_vec;
mod cms_mldsa_composite;
mod cms_mldsa_signed_data;
mod cms_rejections;
mod cms_rsa_signer;
mod cms_signed_attribute_rules;
mod cms_signed_data_crls;
mod cms_signed_data_detached;
mod cms_signed_data_stream;
mod cms_signer_attributes;
mod cms_signer_attributes_openssl;
mod cms_stream_growing_readers;
mod cms_verify_signer;
