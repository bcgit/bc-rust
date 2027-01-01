//! Certificates and CRLs of the `x509` module that are signed or verified.

#[cfg(any(all(feature = "ecdsa", feature = "mldsa"), feature = "rsa"))]
#[path = "../scratch_common/mod.rs"]
mod scratch_common;
#[cfg(any(feature = "ecdsa", feature = "mldsa", feature = "rsa"))]
#[path = "../x509_common/mod.rs"]
mod x509_common;

mod x509_ber_signatures;
mod x509_c509_vectors;
mod x509_certificate_builder_shortcuts;
mod x509_create;
mod x509_crl;
mod x509_der_form;
mod x509_key_identifier;
mod x509_mldsa_certificates;
mod x509_mldsa_composite_certificates;
mod x509_rsa_certificates;
mod x509_rsa_pss_certificates;
mod x509_self_signed;
mod x509_server_name;
mod x509_signed_create;
mod x509_subject_public_key;
mod x509_to_spki_and_sign;
