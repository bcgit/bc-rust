//! Every certificate of the NIST PKITS suite (bc-test-data/PKITS/certs, 405 DER files)
//! decodes under strict DER, re-encodes to the same bytes, and its extensions read. The
//! totals were counted once with `openssl x509 -inform DER -noout -text` over the same files
//! (basicConstraints present, CA:TRUE, pathlen present, keyUsage present and critical,
//! basicConstraints critical) and are pinned here.

#[path = "x509_common/mod.rs"]
mod common;

use bouncycastle_pkix::x509::{Certificate, KeyUsage, Version, oid};

#[test]
fn every_pkits_certificate_decodes_and_round_trips() {
    let Some(certs) = common::pkits_certs() else { return };
    assert_eq!(certs.len(), 405);
    let (mut with_bc, mut ca, mut path_len, mut bc_critical) = (0, 0, 0, 0);
    let (mut with_ku, mut ku_critical, mut key_cert_sign) = (0, 0, 0);
    let known = [oid::ID_CE_BASIC_CONSTRAINTS, oid::ID_CE_KEY_USAGE];
    let mut nonconforming_serials = Vec::new();
    for (name, der) in &certs {
        let cert = Certificate::from_der(der).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(cert.tbs().version, Version::V3, "{name}");
        assert_eq!(cert.signature_algorithm, cert.tbs().signature, "{name}");
        if !cert.tbs().serial_number_is_conforming() {
            nonconforming_serials.push(name.as_str());
        }
        assert_eq!(cert.signature_value.unused_bits(), 0, "{name}");
        // The signed bytes are a slice of the input.
        let raw = cert.tbs_raw();
        assert!(der.windows(raw.len()).any(|w| w == raw), "{name}: tbs_raw not in the input");

        let extensions = cert.tbs().extensions.as_ref().unwrap_or_else(|| panic!("{name}"));
        for extension in extensions.iter() {
            extension.unwrap_or_else(|e| panic!("{name}: {e:?}"));
        }
        if let Some(bc) = extensions.basic_constraints().unwrap_or_else(|e| panic!("{name}: {e:?}"))
        {
            with_bc += 1;
            ca += usize::from(bc.is_ca());
            path_len += usize::from(bc.path_len_constraint().is_some());
            let ext = extensions.get(&oid::ID_CE_BASIC_CONSTRAINTS).unwrap().unwrap();
            bc_critical += usize::from(ext.critical);
        }
        if let Some(ku) = extensions.key_usage().unwrap_or_else(|e| panic!("{name}: {e:?}")) {
            with_ku += 1;
            key_cert_sign += usize::from(ku.has(KeyUsage::keyCertSign));
            let ext = extensions.get(&oid::ID_CE_KEY_USAGE).unwrap().unwrap();
            ku_critical += usize::from(ext.critical);
        }
        // PKITS carries critical name and policy constraints too; the question must answer
        // without error on every certificate.
        extensions.unrecognized_critical(&known).unwrap_or_else(|e| panic!("{name}: {e:?}"));

        let mut out = vec![0u8; cert.encoded_len().unwrap()];
        let written = cert.encode_out(&mut out).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(&out[..written], &der[..], "{name}: re-encoding differs");
    }
    assert_eq!((with_bc, ca, path_len, bc_critical), (187, 185, 9, 185));
    assert_eq!((with_ku, ku_critical), (405, 402));
    // keyCertSign is asserted in the 185 CA certificates and in three invalid test cases that
    // assert it without cA (basicConstraintsCriticalcAFalseCACert and its two siblings), while
    // two CA certificates leave it clear.
    assert_eq!(key_cert_sign, 186);
    // The suite's one negative serial number (Section 4.1.2.2's "non-conforming CAs") decodes.
    assert_eq!(nonconforming_serials, ["InvalidNegativeSerialNumberTest15EE.crt"]);
}
