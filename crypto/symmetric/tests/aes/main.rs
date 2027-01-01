//! The AES tests, one test program. `Cargo.toml` says which tests are not in it.

#[path = "../aes_common/acvp_gcm_helpers.rs"]
mod acvp_gcm_helpers;
#[path = "../aes_common/acvp_helpers.rs"]
mod acvp_helpers;
#[path = "../aes_common/cmac_helpers.rs"]
mod cmac_helpers;
#[path = "../aes_common/gmac_helpers.rs"]
mod gmac_helpers;

mod aes_aes_internal_new_from_raw_key_tests;
mod aes_aes_internal_tests;
mod aes_alg_name_tests;
#[path = "aes_cbc_bc-test-data.rs"]
mod aes_cbc_bc_test_data;
mod aes_cbc_cs_bc_fips_tests;
#[path = "aes_cbc_cs_bc-test-data.rs"]
mod aes_cbc_cs_bc_test_data;
mod aes_cbc_cs_rfc3962_tests;
mod aes_cbc_cs_tests;
mod aes_cbc_wycheproof;
#[path = "aes_ccm_bc-test-data.rs"]
mod aes_ccm_bc_test_data;
mod aes_ccm_key_tests;
mod aes_ccm_wycheproof;
#[path = "aes_cfb8_bc-test-data.rs"]
mod aes_cfb8_bc_test_data;
#[path = "aes_cfb_bc-test-data.rs"]
mod aes_cfb_bc_test_data;
#[path = "aes_cmac_bc-test-data.rs"]
mod aes_cmac_bc_test_data;
mod aes_cmac_key_tests;
mod aes_cmac_tests;
mod aes_cmac_wycheproof;
mod aes_ctr_bc_java_tests;
#[path = "aes_ctr_bc-test-data.rs"]
mod aes_ctr_bc_test_data;
mod aes_ctr_seek_tests;
mod aes_ctr_vector_tests;
mod aes_dyn_worker_tests;
#[path = "aes_ecb_bc-test-data.rs"]
mod aes_ecb_bc_test_data;
mod aes_electronic_code_book_tests;
mod aes_fips197_tests;
mod aes_gcm_bc_java_tests;
#[path = "aes_gcm_bc-test-data.rs"]
mod aes_gcm_bc_test_data;
mod aes_gcm_siv_key_tests;
mod aes_gcm_siv_rfc8452_tests;
mod aes_gcm_siv_tests;
mod aes_gcm_siv_wycheproof;
mod aes_gcm_tests;
mod aes_gcm_wycheproof;
#[path = "aes_gmac_bc-test-data.rs"]
mod aes_gmac_bc_test_data;
mod aes_gmac_key_tests;
mod aes_gmac_wycheproof;
mod aes_key_tests;
#[path = "aes_kw_bc-test-data.rs"]
mod aes_kw_bc_test_data;
mod aes_kw_inv_cavp_tests;
mod aes_kw_tests;
mod aes_kw_wycheproof;
mod aes_mode_key_tests;
#[path = "aes_ofb_bc-test-data.rs"]
mod aes_ofb_bc_test_data;
mod aes_padded_alias_tests;
#[path = "aes_self_test_vectors_bc-test-data.rs"]
mod aes_self_test_vectors_bc_test_data;
mod aes_sp800_38a_cbc_tests;
mod aes_sp800_38a_cfb8_tests;
mod aes_sp800_38a_cfb_tests;
mod aes_sp800_38a_ecb_tests;
mod aes_sp800_38a_ofb_tests;
mod aes_sp800_38c_tests;
mod aes_stream_mode_alias_tests;
mod aes_worker_not_clone_tests;
mod aes_xts_acvp_tests;
mod aes_xts_tests;
mod aes_xts_wycheproof;
