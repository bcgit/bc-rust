//! The collections that wrap a `SEQUENCE OF` report its length: the number of elements, and
//! whether there are none.

use bouncycastle_pkix::asn1::{Config, Decode, SequenceOf, SliceReader};
use bouncycastle_pkix::cmp::PKIMessages;
use bouncycastle_pkix::crmf::{CertReqMessages, Controls, RegInfo};
use bouncycastle_pkix::tsp::PKIFreeText;
use bouncycastle_pkix::x509::{
    AuthorityInfoAccess, CRLDistributionPoints, CertificatePolicies, ExtendedKeyUsage,
    GeneralNames, GeneralSubtrees, PolicyMappings, SubjectDirectoryAttributes, SubjectInfoAccess,
};

/// A `SEQUENCE OF` three elements, which are counted as it is read and decoded when asked for.
const THREE: [u8; 8] = [0x30, 0x06, 0x30, 0x00, 0x30, 0x00, 0x30, 0x00];

fn three<'a, T: Decode<'a>>() -> SequenceOf<'a, T> {
    let mut reader = SliceReader::new(&THREE, &Config::DER);
    reader.read().unwrap()
}

macro_rules! lengths {
    ($($name:ident),*) => {$(
        let full = $name(three());
        assert_eq!((full.len(), full.is_empty()), (3, false), stringify!($name));
        let empty = $name(SequenceOf::from_slice(&[]));
        assert_eq!((empty.len(), empty.is_empty()), (0, true), stringify!($name));
    )*};
}

#[test]
fn each_collection_reports_its_sequences_length() {
    lengths!(
        AuthorityInfoAccess,
        CRLDistributionPoints,
        CertReqMessages,
        CertificatePolicies,
        Controls,
        ExtendedKeyUsage,
        GeneralNames,
        GeneralSubtrees,
        PKIFreeText,
        PKIMessages,
        PolicyMappings,
        RegInfo,
        SubjectDirectoryAttributes,
        SubjectInfoAccess
    );
}
