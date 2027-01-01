//! Name comparison, RFC 5280 Section 7.1.

use crate::x509::{AttributeTypeAndValue, AttributeValue, Name, RelativeDistinguishedName};

/// The characters of `text` as caseIgnoreMatch compares them, to the extent done here:
/// leading and trailing spaces dropped, inner runs of them made one, and ASCII letters
/// folded. Characters outside ASCII are compared as they are.
fn prepared(text: &str) -> impl Iterator<Item = char> + '_ {
    let mut pending_space = false;
    let mut started = false;
    text.chars()
        .filter_map(move |c| {
            if c == ' ' {
                pending_space = started;
                return None;
            }
            started = true;
            Some((core::mem::take(&mut pending_space), c.to_ascii_lowercase()))
        })
        .flat_map(|(space, c)| space.then_some(' ').into_iter().chain(Some(c)))
}

/// Section 7.1: "Two naming attributes match if the attribute types are the same and the
/// values of the attributes are an exact match after processing with the string preparation
/// algorithm." The preparation is [`prepared`]'s, for values with a string form here
/// (PrintableString, UTF8String, IA5String); any other value matches only its own encoding.
fn attributes_match(a: &AttributeTypeAndValue<'_>, b: &AttributeTypeAndValue<'_>) -> bool {
    if a.r#type != b.r#type {
        return false;
    }
    if a.value == b.value {
        return true;
    }
    match (a.value.as_str(), b.value.as_str()) {
        (Some(a), Some(b)) => prepared(a).eq(prepared(b)),
        _ => false,
    }
}

/// "Two relative distinguished names RDN1 and RDN2 match if they have the same number of
/// naming attributes and for each naming attribute in RDN1 there is a matching naming
/// attribute in RDN2."
pub(crate) fn rdns_match(
    a: &RelativeDistinguishedName<'_>,
    b: &RelativeDistinguishedName<'_>,
) -> bool {
    // Each way: with a value twice in one of them, one way alone would pass.
    let each_in = |a: &RelativeDistinguishedName<'_>, b: &RelativeDistinguishedName<'_>| {
        a.iter()
            .all(|x| x.is_ok_and(|x| b.iter().any(|y| y.is_ok_and(|y| attributes_match(&x, &y)))))
    };
    a.len() == b.len() && each_in(a, b) && each_in(b, a)
}

/// Whether the first `b.len()` relative distinguished names of `a` match `b`'s, in order.
pub(crate) fn starts_with(a: &Name<'_>, b: &Name<'_>) -> bool {
    a.len() >= b.len()
        && a.iter()
            .zip(b.iter())
            .all(|(x, y)| matches!((x, y), (Ok(x), Ok(y)) if rdns_match(&x, &y)))
}

/// Section 7.1: "Two distinguished names DN1 and DN2 match if they have the same number of
/// RDNs, for each RDN in DN1 there is a matching RDN in DN2, and the matching RDNs appear
/// in the same order in both DNs."
pub(crate) fn names_match(a: &Name<'_>, b: &Name<'_>) -> bool {
    a.len() == b.len() && starts_with(a, b)
}

/// Whether any attribute of `name` has a value that is not empty once [`prepared`]; one that is no
/// string here counts if it has contents.
pub(crate) fn has_characters(name: &Name<'_>) -> bool {
    let attributes = name.iter().flatten().flat_map(|rdn| rdn.iter().flatten());
    attributes.map(|attribute| attribute.value).any(|value| match value {
        AttributeValue::TeletexString(s) => !s.as_bytes().is_empty(),
        AttributeValue::UniversalString(s) => !s.as_bytes().is_empty(),
        AttributeValue::BMPString(s) => !s.as_bytes().is_empty(),
        AttributeValue::Unknown(value) => !value.contents().is_empty(),
        value => value.as_str().is_some_and(|text| prepared(text).next().is_some()),
    })
}
