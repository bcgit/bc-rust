//! The `operator` module.

#[cfg(all(
    feature = "ecdsa",
    feature = "eddsa",
    feature = "mldsa",
    feature = "rsa",
    feature = "std"
))]
#[path = "../scratch_common/mod.rs"]
mod scratch_common;

mod operator_any_key_verifier;
mod operator_any_private_key;
mod operator_ecdh_pop;
mod operator_handle_signer;
mod operator_key_length_aliases;
mod operator_mac;
mod operator_mu_signer;
mod operator_oid_tests;
mod operator_owned_key_signer;
mod operator_params_scratch_len;
mod operator_password;
mod operator_pbes2_bc_java;
mod operator_pbes2_no_alloc;
mod operator_pbes2_openssl;
mod operator_sha1_with_rsa;
mod operator_signer_one_call;
mod operator_unwrap_out_clears;
mod operator_variable_length_signer;
