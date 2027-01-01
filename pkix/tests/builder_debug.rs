//! `Debug` of a builder shows neither what has been put in it nor what the caller's buffer
//! held.

use bouncycastle_pkix::asn1::{Int, OctetString, SequenceOf, oid};
use bouncycastle_pkix::cmc::{
    BodyPartID, DecryptedPOP, PKIDataBuilder, PKIResponseBuilder, PopLinkRandom, RevokeRequest,
};
use bouncycastle_pkix::crmf::{ControlsBuilder, RegInfoBuilder};
use bouncycastle_pkix::x509::{
    AlgorithmIdentifier, CRLReason, ExtensionsBuilder, Name, NameBuilder,
};

const SECRET: &[u8] = b"Z[\\]";
/// What a buffer holds before it is lent.
const HELD: u8 = 0xC3;

/// That `debug` has the length of the buffer and neither the secret nor what it held, as
/// numbers, hexadecimal or text.
#[track_caller]
fn check(debug: &str, buffer_len: usize) {
    for octets in ["90, 91", "5a5b", "5a, 5b", "0x5a", "z[", "195, 195", "c3c3", "c3, c3"] {
        assert!(!debug.to_lowercase().contains(octets), "{octets} in {debug}");
    }
    assert!(debug.contains(&format!("Scratch(<{buffer_len} octets>)")), "{debug}");
}

#[test]
fn of_a_cmc_message() {
    let sha256 =
        AlgorithmIdentifier { algorithm: oid!("2.16.840.1.101.3.4.2.1"), parameters: None };
    let revoke = RevokeRequest {
        issuer_name: Name(SequenceOf::from_slice(&[])),
        serial_number: Int::new(&[7]).unwrap(),
        reason: CRLReason::KeyCompromise,
        invalidity_date: None,
        shared_secret: Some(OctetString::new(SECRET)),
        comment: None,
    };
    let random = PopLinkRandom(OctetString::new(SECRET));
    let pop = DecryptedPOP {
        body_part_id: BodyPartID(1),
        the_pop_alg_id: sha256,
        the_pop: OctetString::new(SECRET),
    };

    let mut scratch = [HELD; 300];
    let mut builder = PKIDataBuilder::new(&mut scratch);
    check(&format!("{builder:?}"), 300);
    builder.add_control(&revoke).unwrap();
    check(&format!("{builder:?}"), 300);
    builder.add_control(&random).unwrap();
    builder.add_control(&pop).unwrap();
    check(&format!("{builder:?} {builder:#?}"), 300);
    let message = builder.finish().unwrap();
    assert_eq!(message.windows(SECRET.len()).filter(|w| *w == SECRET).count(), 3);

    let mut scratch = [HELD; 200];
    let mut builder = PKIResponseBuilder::new(&mut scratch);
    builder.add_control(&random).unwrap();
    check(&format!("{builder:?}"), 200);
}

#[test]
fn of_crmf_controls_and_x509_structures() {
    let token = core::str::from_utf8(SECRET).unwrap();
    let mut scratch = [HELD; 100];
    check(&format!("{:?}", ControlsBuilder::new(&mut scratch).with_reg_token(token)), 100);
    let value = OctetString::new(SECRET);
    let id = oid!("1.3.6.1.4.1.22554.999.1");
    check(&format!("{:?}", RegInfoBuilder::new(&mut scratch).with_value(id.clone(), &value)), 100);
    check(&format!("{:?}", NameBuilder::new(&mut scratch).with_common_name(token)), 100);
    check(&format!("{:?}", ExtensionsBuilder::new(&mut scratch)), 100);
}

/// A scratch that grows, whose length is that of the `Vec` so far.
#[cfg(feature = "alloc")]
#[test]
fn of_a_growing_scratch() {
    let mut scratch = vec![HELD; 2];
    let mut builder = PKIDataBuilder::new_vec_backed(&mut scratch);
    check(&format!("{builder:?}"), 2);
    builder.add_control(&PopLinkRandom(OctetString::new(SECRET))).unwrap();
    // The control, and no header of the message yet.
    check(&format!("{builder:?}"), 23);
}

#[cfg(feature = "pbe")]
#[test]
fn of_a_pkcs12_file() {
    use bouncycastle_pkix::pkcs12::{BagAttributes, PFXBuilder, SafeContentsBuilder};
    let mut scratch = [HELD; 200];
    let builder = SafeContentsBuilder::new(&mut scratch).with_secret(
        oid!("1.3.6.1.4.1.22554.999.1"),
        &[0x04, 0x04, 0x5A, 0x5B, 0x5C, 0x5D],
        &BagAttributes::none(),
    );
    check(&format!("{builder:?}"), 200);
    let contents = builder.finish().unwrap().to_vec();
    assert!(contents.windows(SECRET.len()).any(|w| w == SECRET));
    let mut scratch = [HELD; 250];
    check(&format!("{:?}", PFXBuilder::new(&mut scratch).with_safe_contents(&contents)), 250);
}
