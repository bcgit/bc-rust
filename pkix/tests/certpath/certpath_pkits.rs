//! The validator against NIST's Public Key Interoperability Test Suite (PKITS), Certification
//! Path Validation, version 1.0.1: the certificates and CRLs of `PKITS_data.zip`, from
//! bc-test-data/PKITS/2011, and in `certpath_pkits_cases.in` each test of Section 4 with its
//! certification path, its settings and whether "The path should validate successfully",
//! taken from the text of `PKITS.pdf`.
#![cfg(all(feature = "rsa", feature = "std"))]

use bouncycastle_core_test_framework::test_data_loaders::bc_test_data_root;
use bouncycastle_pkix::asn1::OID;
use bouncycastle_pkix::certpath::{
    CertPath, CertPathBuilder, CertPathError, CertPathValidator, PKIXBuilderParameters,
    PKIXParameters, PolicyTree, TrustAnchor, X509CertSelector,
};
use bouncycastle_pkix::x509::oid::ANY_POLICY;
use bouncycastle_pkix::x509::{Certificate, CertificateList, Time};
use std::path::PathBuf;

struct Case {
    id: &'static str,
    name: &'static str,
    /// The certificates after the trust anchor's, in the specification's order: the
    /// target last.
    path: &'static [&'static str],
    crls: &'static [&'static str],
    explicit_policy: bool,
    policy_mapping_inhibit: bool,
    any_policy_inhibit: bool,
    /// The `n` of each NIST-test-policy-`n` in the initial-policy-set; empty for any-policy.
    policies: &'static [u8],
    valid: bool,
}

const CASES: &[Case] = &include!("../certpath_pkits_cases.in");

/// The tests whose paths are valid and are refused here, for a feature this module says it
/// does not have.
const NOT_SERVED: &[(&str, &str)] = &[
    ("4.1.4", "DSA signatures"),
    ("4.1.5", "DSA signatures, with parameters inherited from the issuer's key"),
];

/// bc-test-data's PKITS directory; panics if bc-test-data or the directory is not there.
fn pkits_dir() -> PathBuf {
    let dir = bc_test_data_root().join("PKITS/2011");
    assert!(dir.is_dir(), "bc-test-data has no PKITS test suite at {}", dir.display());
    dir
}

fn read(kind: &str, name: &str) -> Vec<u8> {
    let extension = if kind == "certs" { "crt" } else { "crl" };
    let path = pkits_dir().join(format!("{kind}/{name}.{extension}"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn policy(n: u8) -> OID<'static> {
    // 2.16.840.1.101.3.2.1.48.n
    const POLICIES: [[u8; 9]; 6] = {
        let mut all = [[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x02, 0x01, 0x30]; 6];
        let _ = &mut all;
        all
    };
    static ENCODED: [[u8; 10]; 6] = {
        let mut all = [[0u8; 10]; 6];
        let mut i = 0;
        while i < 6 {
            let mut j = 0;
            while j < 9 {
                all[i][j] = POLICIES[i][j];
                j += 1;
            }
            all[i][9] = i as u8 + 1;
            i += 1;
        }
        all
    };
    OID::new(&ENCODED[usize::from(n) - 1]).unwrap()
}

struct Outcomes {
    /// The validator's, over the certificates in the order the specification lists them.
    validated: Result<(), CertPathError>,
    /// The builder's, for the last certificate listed out of the others.
    built: Result<usize, CertPathError>,
}

/// Runs one case through the validator and the builder.
fn run(case: &Case) -> Option<Outcomes> {
    let root_der = read("certs", "TrustAnchorRootCertificate");
    let root = Certificate::from_der(&root_der).unwrap();
    let ders: Vec<Vec<u8>> = case.path.iter().rev().map(|name| read("certs", name)).collect();
    let crl_ders: Vec<Vec<u8>> = case.crls.iter().map(|name| read("crls", name)).collect();
    // A certificate that does not decode is not one a path can be valid with, and a CRL
    // that does not is one that cannot be used.
    let decoded: Result<Vec<_>, _> = ders.iter().map(|der| Certificate::from_der(der)).collect();
    let certificates = decoded.ok()?;
    let crls: Vec<_> =
        crl_ders.iter().filter_map(|der| CertificateList::from_der(der).ok()).collect();
    let policies: Vec<_> = case.policies.iter().map(|n| policy(*n)).collect();

    let anchors = [TrustAnchor::from_certificate(&root)];
    let params = PKIXParameters::new(&anchors, date())
        .with_certificates(&certificates[1..])
        .with_crls(&crls)
        .with_initial_policies(&policies)
        .with_explicit_policy_required(case.explicit_policy)
        .with_policy_mapping_inhibited(case.policy_mapping_inhibit)
        .with_any_policy_inhibited(case.any_policy_inhibit);

    let cert_path = CertPath::new(&certificates);
    assert!(!cert_path.is_validated());
    let validated = CertPathValidator::new().validate(&cert_path, &params).map(|result| {
        assert!(result.cert_path().is_validated());
        assert_eq!(result.cert_path().len(), certificates.len());
        assert_eq!(result.public_key(), &certificates[0].tbs().subject_public_key_info);
        assert_eq!(result.trust_anchor().trusted_cert(), Some(&root));
    });

    let selector = X509CertSelector::new().with_certificate(&certificates[0]);
    let builder_params = PKIXBuilderParameters::new(params, selector);
    let mut storage = [const { None }; 8];
    let built = CertPathBuilder::new().build(&builder_params, &mut storage).map(|result| {
        assert!(result.cert_path().is_validated());
        assert_eq!(result.cert_path().target(), Some(&certificates[0]));
        // The validator accepts the path the builder found, the CRL signers' paths it
        // has to build for itself included.
        let again: Vec<_> = result.cert_path().certificates().cloned().collect();
        let again = CertPath::new(&again);
        let validated = CertPathValidator::new().validate(&again, builder_params.parameters());
        assert!(validated.is_ok(), "{}: {:?}", case.id, validated.err());
        result.cert_path().len()
    });
    let on_heap = CertPathBuilder::new().build_vec_backed(&builder_params);
    assert_eq!(on_heap.map(|result| result.cert_path().len()), built, "{}", case.id);
    Some(Outcomes { validated, built })
}

fn date() -> Time {
    Time::new(2020, 6, 1, 12, 0, 0).unwrap()
}

#[test]
fn every_case_has_the_expected_result() {
    pkits_dir();
    let mut wrong = Vec::new();
    for case in CASES {
        let not_served = NOT_SERVED.iter().any(|(id, _)| *id == case.id);
        let expected = case.valid && !not_served;
        let Some(outcomes) = run(case) else {
            if expected {
                wrong.push(format!("{} {}: does not decode", case.id, case.name));
            }
            continue;
        };
        if outcomes.built.is_ok() != expected {
            wrong.push(format!("{} {}: built {:?}", case.id, case.name, outcomes.built));
        }
        // The validator is given every certificate listed, which is more than the path
        // where the list has the certificate of a CRL's signer in it.
        let whole = outcomes.built.as_ref().is_ok_and(|len| *len == case.path.len());
        if outcomes.validated.is_ok() != (expected && whole) {
            wrong.push(format!("{} {}: validated {:?}", case.id, case.name, outcomes.validated));
        }
    }
    assert!(wrong.is_empty(), "{} of {}:\n{}", wrong.len(), CASES.len(), wrong.join("\n"));
}

/// A valid policy tree's nodes as policy, depth and parent, and the
/// user-constrained-policy-set, by PKITS Section 4.8's note 4: "the set containing the
/// valid_policy from each node in the valid_policy_tree in which the valid_policy is not
/// anyPolicy and the valid_policy of that node's parent is anyPolicy", sorted. No tree
/// here has "a leaf node with a valid_policy of anyPolicy", for which the set is any-policy.
fn described(tree: Option<&PolicyTree<'_>>, n: usize) -> (Vec<String>, Vec<String>) {
    let tree = tree.expect("a valid policy tree");
    let nodes: Vec<_> = tree.nodes().collect();
    assert!(tree.policies_at(n).all(|policy| *policy != ANY_POLICY));
    let all = nodes
        .iter()
        .map(|node| format!("{:?} {} {}", node.valid_policy(), node.depth(), node.parent()))
        .collect();
    let mut set: Vec<_> = nodes
        .iter()
        .filter(|node| *node.valid_policy() != ANY_POLICY)
        .filter(|node| *nodes[node.parent()].valid_policy() == ANY_POLICY)
        .map(|node| format!("{:?}", node.valid_policy()))
        .collect();
    set.sort();
    (all, set)
}

/// The valid policy tree of a path that validates is the same from the validator, the
/// builder and the builder on the heap, and gives the user-constrained-policy-set of the
/// test's Expected Result: for 4.8.13 with the initial-policy-set any-policy, that of "The
/// authorities-constrained-policy-set will be {NIST-test-policy-1, NIST-test-policy-2,
/// NIST-test-policy-3}", and for 4.10.3 with {NIST-test-policy-2}, "the
/// user-constrained-policy-set will be {NIST-test-policy-2}".
#[test]
fn a_valid_policy_tree_is_the_one_the_test_describes() {
    let expected: [(&str, &[u8], &[u8]); 2] =
        [("4.8.13.1", &[], &[1, 2, 3]), ("4.10.3.2", &[2], &[2])];
    for (id, initial, set) in expected {
        let case = CASES.iter().find(|case| case.id == id).unwrap();
        let root_der = read("certs", "TrustAnchorRootCertificate");
        let root = Certificate::from_der(&root_der).unwrap();
        let ders: Vec<Vec<u8>> = case.path.iter().rev().map(|name| read("certs", name)).collect();
        let certificates: Vec<_> =
            ders.iter().map(|der| Certificate::from_der(der).unwrap()).collect();
        let crl_ders: Vec<Vec<u8>> = case.crls.iter().map(|name| read("crls", name)).collect();
        let crls: Vec<_> =
            crl_ders.iter().map(|der| CertificateList::from_der(der).unwrap()).collect();
        let policies: Vec<_> = initial.iter().map(|n| policy(*n)).collect();
        let anchors = [TrustAnchor::from_certificate(&root)];
        let params = PKIXParameters::new(&anchors, date())
            .with_certificates(&certificates[1..])
            .with_crls(&crls)
            .with_initial_policies(&policies);
        let n = certificates.len();

        let cert_path = CertPath::new(&certificates);
        let validated = CertPathValidator::new().validate(&cert_path, &params).unwrap();
        let (nodes, constrained) = described(validated.policy_tree(), n);
        let set: Vec<_> = set.iter().map(|n| format!("{:?}", policy(*n))).collect();
        assert_eq!(constrained, set, "{id}");

        let selector = X509CertSelector::new().with_certificate(&certificates[0]);
        let builder_params = PKIXBuilderParameters::new(params, selector);
        let mut storage = [const { None }; 8];
        let built = CertPathBuilder::new().build(&builder_params, &mut storage).unwrap();
        assert_eq!(built.cert_path().len(), n, "{id}");
        assert_eq!(described(built.policy_tree(), n), (nodes.clone(), set.clone()), "{id}");
        let on_heap = CertPathBuilder::new().build_vec_backed(&builder_params).unwrap();
        assert_eq!(described(on_heap.policy_tree(), n), (nodes, set), "{id}");
    }
}
