//! The checks that no extension and no certificate policy repeats (RFC 5280 Sections 4.2 and
//! 4.2.1.4): bounded by `MAX_EXTENSIONS`, and not passed by an element that does not decode.

use bouncycastle_pkix::asn1::{Config, ErrorKind, decode_from_slice};
use bouncycastle_pkix::x509::{CertificatePolicies, Extensions, MAX_EXTENSIONS};

/// A SEQUENCE of `contents`.
fn sequence(contents: &[u8]) -> Vec<u8> {
    let mut out = vec![0x30];
    match contents.len() {
        n @ 0..=0x7F => out.push(n as u8),
        n @ 0x80..=0xFF => out.extend([0x81, n as u8]),
        n => {
            let len = (n as u32).to_be_bytes();
            let skip = len.iter().take_while(|b| **b == 0).count();
            out.push(0x80 | (4 - skip) as u8);
            out.extend(&len[skip..]);
        }
    }
    out.extend(contents);
    out
}

/// The OBJECT IDENTIFIER 1.2.3.(128 + `n`), a last arc of two octets, for `n` below 16256.
fn id(n: usize) -> Vec<u8> {
    let arc = n + 128;
    vec![0x06, 0x04, 0x2A, 0x03, 0x80 | (arc >> 7) as u8, (arc & 0x7F) as u8]
}

/// An extension `id(n)` whose value is a NULL.
fn extension(n: usize) -> Vec<u8> {
    sequence(&[id(n), vec![0x04, 0x02, 0x05, 0x00]].concat())
}

/// A `PolicyInformation` of `id(n)` alone.
fn policy(n: usize) -> Vec<u8> {
    sequence(&id(n))
}

fn extensions(elements: &[Vec<u8>]) -> Result<usize, ErrorKind> {
    let der = sequence(&elements.concat());
    decode_from_slice::<Extensions>(&der, &Config::DER)
        .map(|e| e.len())
        .map_err(|e| e.kind().clone())
}

fn policies(elements: &[Vec<u8>]) -> Result<usize, ErrorKind> {
    let der = sequence(&elements.concat());
    decode_from_slice::<CertificatePolicies>(&der, &Config::DER)
        .map(|p| p.len())
        .map_err(|e| e.kind().clone())
}

#[test]
fn a_repeated_extension_is_refused_wherever_it_is() {
    assert_eq!(extensions(&[extension(1), extension(2), extension(3)]), Ok(3));
    for (i, j) in [(0, 1), (0, 2), (1, 2)] {
        let mut ids = [1, 2, 3];
        ids[j] = ids[i];
        let elements: Vec<_> = ids.iter().map(|n| extension(*n)).collect();
        assert_eq!(extensions(&elements), Err(ErrorKind::ConstraintViolated), "{i} and {j}");
    }
    // One identifier a prefix of the other is not a repeat.
    let short = sequence(&[vec![0x06, 0x02, 0x2A, 0x03], vec![0x04, 0x02, 0x05, 0x00]].concat());
    let long =
        sequence(&[vec![0x06, 0x03, 0x2A, 0x03, 0x04], vec![0x04, 0x02, 0x05, 0x00]].concat());
    assert_eq!(extensions(&[short, long]), Ok(2));
}

#[test]
fn a_repeated_policy_is_refused_wherever_it_is() {
    assert_eq!(policies(&[policy(1), policy(2), policy(3)]), Ok(3));
    for (i, j) in [(0, 1), (0, 2), (1, 2)] {
        let mut ids = [1, 2, 3];
        ids[j] = ids[i];
        let elements: Vec<_> = ids.iter().map(|n| policy(*n)).collect();
        assert_eq!(policies(&elements), Err(ErrorKind::ConstraintViolated), "{i} and {j}");
    }
}

// A repeat on either side of an element that does not decode is found. The element itself is
// refused when it is read.
#[test]
fn a_repeat_is_found_past_an_element_that_does_not_decode() {
    // An extension whose value is an INTEGER where the OCTET STRING goes, one that starts
    // with no identifier, and an element that is not a SEQUENCE.
    let no_value = sequence(&[id(9), vec![0x02, 0x01, 0x05]].concat());
    let no_id = sequence(&[0x02, 0x01, 0x05]);
    let no_sequence = vec![0x05, 0x00];
    for broken in [no_value.clone(), no_id.clone(), no_sequence.clone()] {
        let repeat = [extension(1), broken.clone(), extension(1)];
        assert_eq!(extensions(&repeat), Err(ErrorKind::ConstraintViolated));
        assert_eq!(extensions(&[extension(1), broken.clone(), extension(2)]), Ok(3));
        assert_eq!(extensions(&[broken, extension(1)]), Ok(2));
    }
    // The broken element's identifier counts as one.
    assert_eq!(extensions(&[extension(9), no_value]), Err(ErrorKind::ConstraintViolated));

    for broken in [no_id, no_sequence] {
        let repeat = [policy(1), broken.clone(), policy(1)];
        assert_eq!(policies(&repeat), Err(ErrorKind::ConstraintViolated));
        assert_eq!(policies(&[policy(1), broken, policy(2)]), Ok(3));
    }

    // Read lazily, the list gives the broken element's own error.
    let der = sequence(&[extension(1), sequence(&[0x02, 0x01, 0x05])].concat());
    let read = decode_from_slice::<Extensions>(&der, &Config::DER).unwrap();
    let results: Vec<_> = read.iter().map(|e| e.is_ok()).collect();
    assert_eq!(results, [true, false]);
}

#[test]
fn the_bound_on_the_number_of_elements_is_kept() {
    let most: Vec<_> = (0..MAX_EXTENSIONS).map(extension).collect();
    assert_eq!(extensions(&most), Ok(MAX_EXTENSIONS));
    let over: Vec<_> = (0..=MAX_EXTENSIONS).map(extension).collect();
    assert_eq!(extensions(&over), Err(ErrorKind::ConstraintViolated));
    // The repeat is found in a full value: the first and the last.
    let mut repeated = most;
    repeated[MAX_EXTENSIONS - 1] = extension(0);
    assert_eq!(extensions(&repeated), Err(ErrorKind::ConstraintViolated));

    // An element with no identifier counts toward the bound.
    let mut broken: Vec<_> = (0..MAX_EXTENSIONS).map(extension).collect();
    broken[0] = vec![0x05, 0x00];
    assert_eq!(extensions(&broken), Ok(MAX_EXTENSIONS));
    broken.push(extension(MAX_EXTENSIONS));
    assert_eq!(extensions(&broken), Err(ErrorKind::ConstraintViolated));

    let most: Vec<_> = (0..MAX_EXTENSIONS).map(policy).collect();
    assert_eq!(policies(&most), Ok(MAX_EXTENSIONS));
    let over: Vec<_> = (0..=MAX_EXTENSIONS).map(policy).collect();
    assert_eq!(policies(&over), Err(ErrorKind::ConstraintViolated));
}

// What follows the identifier is not read by the check: two policies that decode, with the
// same identifier and a qualifier that does not.
#[test]
fn a_repeat_is_found_whatever_follows_the_identifier() {
    for qualifier in [vec![0x05, 0x00], vec![0x30, 0x02, 0x05, 0x05], vec![0x1F, 0x05, 0x00]] {
        let qualifiers = sequence(&sequence(&[id(5), qualifier].concat()));
        let policy = sequence(&[id(4), qualifiers].concat());
        assert_eq!(policies(&[policy.clone(), policy]), Err(ErrorKind::ConstraintViolated));
    }
}
