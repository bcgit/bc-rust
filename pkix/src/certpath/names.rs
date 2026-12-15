//! Name comparison (RFC 5280 Section 7.1) and the subtrees of the name constraints
//! extension (Section 4.2.1.10).

use crate::asn1::IA5String;
use crate::certpath::error::CertPathReason;
use crate::certpath::validator::Comparisons;
pub(in crate::certpath) use crate::x509::name_match::{names_match, rdns_match, starts_with};
use crate::x509::oid::ID_EMAIL_ADDRESS;
use crate::x509::{Certificate, GeneralName, Name, NameConstraints, RelativeDistinguishedName};

/// Whether `name` is `issuer` with `rdn` after it: a distribution point's
/// `nameRelativeToCRLIssuer` written out in full.
pub(in crate::certpath) fn is_issuer_with_rdn(
    name: &Name<'_>,
    issuer: &Name<'_>,
    rdn: &RelativeDistinguishedName<'_>,
) -> bool {
    name.len() == issuer.len().saturating_add(1)
        && starts_with(name, issuer)
        && name.iter().last().is_some_and(|last| last.is_ok_and(|last| rdns_match(&last, rdn)))
}

/// Whether `name` is a directory name that `is` holds of.
pub(in crate::certpath) fn directory_name_is(
    name: &GeneralName<'_>,
    is: impl FnOnce(&Name<'_>) -> bool,
) -> bool {
    matches!(name, GeneralName::DirectoryName(name) if is(name))
}

/// Whether two general names are the same name, a directory name by [`names_match`] and
/// any other form by its encoding.
pub(in crate::certpath) fn general_names_match(a: &GeneralName<'_>, b: &GeneralName<'_>) -> bool {
    match (a, b) {
        (GeneralName::DirectoryName(a), GeneralName::DirectoryName(b)) => names_match(a, b),
        _ => a == b,
    }
}

fn ends_with_ignore_case(text: &str, suffix: &str) -> bool {
    let (text, suffix) = (text.as_bytes(), suffix.as_bytes());
    text.len() >= suffix.len()
        && text.get(text.len() - suffix.len()..).is_some_and(|end| end.eq_ignore_ascii_case(suffix))
}

/// Whether `host` is a host name that can be compared label by label: letters, digits,
/// hyphens and underscores in labels with a period between them, none empty. A name with a
/// trailing period, or with anything else in it, is another spelling of some name that a
/// comparison of the text would not find.
fn is_host(host: &str) -> bool {
    !host.is_empty()
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

/// A host against a constraint that is a host, or with a leading period a domain: "the
/// constraint \".example.com\" is satisfied by both host.example.com and
/// my.host.example.com. However, the constraint \".example.com\" is not satisfied by
/// \"example.com\"."
fn host_within(host: &str, constraint: &str) -> Result<bool, CertPathReason> {
    let domain = constraint.strip_prefix('.');
    if !is_host(host) || !is_host(domain.unwrap_or(constraint)) {
        return Err(CertPathReason::InvalidName);
    }
    Ok(match domain {
        Some(_) => host.len() > constraint.len() && ends_with_ignore_case(host, constraint),
        None => host.eq_ignore_ascii_case(constraint),
    })
}

/// A DNS name: "Any DNS name that can be constructed by simply adding zero or more labels
/// to the left-hand side of the name satisfies the name constraint." A constraint with a
/// leading period, which the RFC gives no meaning for this form, is read as a URI's is.
fn dns_name_within(name: &str, constraint: &str) -> Result<bool, CertPathReason> {
    if constraint.starts_with('.') {
        return host_within(name, constraint);
    }
    if !is_host(name) || !(constraint.is_empty() || is_host(constraint)) {
        return Err(CertPathReason::InvalidName);
    }
    if !ends_with_ignore_case(name, constraint) {
        return Ok(false);
    }
    let labels = name.len() - constraint.len();
    Ok(constraint.is_empty() || labels == 0 || name.as_bytes().get(labels - 1) == Some(&b'.'))
}

/// [`dns_name_within`] for a name that may begin with the wildcard label, which stands for
/// every name with a label in its place. Such a name is within a permitted subtree when
/// all of those are, and within an excluded one when any of them is: when the names it
/// stands for are within the subtree, or the subtree is among them.
fn dns_within(name: &str, constraint: &str, excluded: bool) -> Result<bool, CertPathReason> {
    let Some(parent) = name.strip_prefix("*.") else {
        return dns_name_within(name, constraint);
    };
    let within = dns_name_within(parent, constraint)?;
    let constraint_host = constraint.strip_prefix('.').unwrap_or(constraint);
    let reaches = excluded
        && constraint_host.len() > parent.len()
        && dns_name_within(constraint_host, parent)?;
    Ok(within || reaches)
}

/// A mail address: the constraint is a mailbox, a host, or with a leading period a domain.
fn rfc822_within(address: &str, constraint: &str) -> Result<bool, CertPathReason> {
    let Some((local, host)) = address.rsplit_once('@') else {
        return Err(CertPathReason::InvalidName);
    };
    match constraint.rsplit_once('@') {
        Some((mailbox, mailbox_host)) => Ok(local == mailbox && host_within(host, mailbox_host)?),
        None if constraint.is_empty() && is_host(host) => Ok(true),
        None => host_within(host, constraint),
    }
}

/// The host of a URI. Section 4.2.1.10: a URI "that does not include an authority component
/// with a host name specified as a fully qualified domain name (e.g., if the URI either
/// does not include an authority component or includes an authority component in which the
/// host name is specified as an IP address)" is to be rejected when a constraint applies.
/// So is one whose host is not plainly a host name ([`is_host`]), or whose authority has a
/// character that parsers of URIs are known to disagree about.
///
/// The authority is what RFC 3986 Section 3 makes it: `URI = scheme ":" hier-part ..`, with
/// `hier-part = "//" authority path-abempty` the one form that has an authority, and
/// (Section 3.1) `scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`. A `//` later in the
/// URI is in its path, its query or its fragment.
fn uri_host(uri: &str) -> Result<&str, CertPathReason> {
    let (scheme, rest) = uri.split_once(':').ok_or(CertPathReason::InvalidName)?;
    let is_scheme = scheme.bytes().next().is_some_and(|b| b.is_ascii_alphabetic())
        && scheme.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
    let authority = rest.strip_prefix("//").filter(|_| is_scheme);
    let authority = authority.ok_or(CertPathReason::InvalidName)?;
    let authority = authority.split(['/', '?', '#']).next().unwrap_or("");
    let host = authority.rsplit_once('@').map_or(authority, |(_, host)| host);
    let host = host.split_once(':').map_or(host, |(host, _)| host);
    let is_address = host.bytes().all(|b| b.is_ascii_digit() || b == b'.');
    let odd = authority.bytes().any(|b| b == b'\\' || b <= b' ' || b >= 0x7F);
    if odd || !is_host(host) || is_address {
        return Err(CertPathReason::InvalidName);
    }
    Ok(host)
}

/// An address against a constraint of the address and its mask, 8 octets for IPv4 and 32
/// for IPv6.
fn ip_within(address: &[u8], constraint: &[u8]) -> Result<bool, CertPathReason> {
    if !matches!(address.len(), 4 | 16) || !matches!(constraint.len(), 8 | 32) {
        return Err(CertPathReason::InvalidName);
    }
    let (base, mask) = constraint.split_at(constraint.len() / 2);
    Ok(address.len() == base.len()
        && address.iter().zip(base).zip(mask).all(|((a, b), m)| a & m == b & m))
}

/// Whether `name` is within the subtree `base` roots, which is an excluded one if
/// `excluded`: `None` if they are of different forms, so that the subtree says nothing
/// about the name.
///
/// # Errors
/// [`CertPathReason::InvalidName`] for a name with no comparable form, and for a form whose
/// constraints are not processed here (`otherName`, `x400Address`, `ediPartyName`,
/// `registeredID`): "the application MUST either process the constraint or reject the
/// certificate".
fn within(
    name: &GeneralName<'_>,
    base: &GeneralName<'_>,
    excluded: bool,
) -> Result<Option<bool>, CertPathReason> {
    Ok(Some(match (name, base) {
        (GeneralName::DirectoryName(name), GeneralName::DirectoryName(base)) => {
            starts_with(name, base)
        }
        (GeneralName::DNSName(name), GeneralName::DNSName(base)) => {
            dns_within(name.as_str(), base.as_str(), excluded)?
        }
        (GeneralName::RFC822Name(name), GeneralName::RFC822Name(base)) => {
            rfc822_within(name.as_str(), base.as_str())?
        }
        (
            GeneralName::UniformResourceIdentifier(name),
            GeneralName::UniformResourceIdentifier(base),
        ) => host_within(uri_host(name.as_str())?, base.as_str())?,
        (GeneralName::IPAddress(name), GeneralName::IPAddress(base)) => {
            ip_within(name.as_bytes(), base.as_bytes())?
        }
        (GeneralName::OtherName(_), GeneralName::OtherName(_))
        | (GeneralName::EDIPartyName(_), GeneralName::EDIPartyName(_))
        | (GeneralName::RegisteredID(_), GeneralName::RegisteredID(_)) => {
            return Err(CertPathReason::InvalidName);
        }
        (GeneralName::Unknown(name), GeneralName::Unknown(base))
            if name.header().tag() == base.header().tag() =>
        {
            return Err(CertPathReason::InvalidName);
        }
        _ => return Ok(None),
    }))
}

/// The octets one comparison is counted for besides itself.
const OCTETS_A_COMPARISON: usize = 64;

/// What [`within`] is to `comparisons`: one, with one more for each
/// [`OCTETS_A_COMPARISON`] of two names whose text is read through, and for two directory
/// names, whose octets count once for each attribute of their widest relative distinguished
/// name, also the attributes that are compared, each of a relative distinguished name with
/// each of the one it is set against.
fn comparisons_of(name: &GeneralName<'_>, base: &GeneralName<'_>) -> usize {
    let text = |a: &IA5String<'_>, b: &IA5String<'_>| {
        1 + a.as_str().len().saturating_add(b.as_str().len()) / OCTETS_A_COMPARISON
    };
    match (name, base) {
        (GeneralName::DNSName(a), GeneralName::DNSName(b))
        | (GeneralName::RFC822Name(a), GeneralName::RFC822Name(b))
        | (GeneralName::UniformResourceIdentifier(a), GeneralName::UniformResourceIdentifier(b)) => {
            text(a, b)
        }
        (GeneralName::DirectoryName(name), GeneralName::DirectoryName(base)) => {
            // Each attribute of a relative distinguished name is read once for each of
            // the one it is set against: the octets count once for each attribute of the
            // widest.
            let (attributes, widest) = name.iter().zip(base.iter()).fold(
                (0usize, 1usize),
                |(sum, widest), pair| match pair {
                    (Ok(a), Ok(b)) => (
                        sum.saturating_add(a.len().saturating_mul(b.len())),
                        widest.max(a.len()).max(b.len()),
                    ),
                    _ => (sum, widest),
                },
            );
            let octets = name.0.encoded_len().saturating_add(base.0.encoded_len());
            (octets / OCTETS_A_COMPARISON)
                .saturating_mul(widest)
                .saturating_add(attributes)
                .saturating_add(1)
        }
        _ => 1,
    }
}

/// One name of a certificate against one name constraints extension: outside every
/// excluded subtree, and within a permitted subtree if any is of the name's form.
fn check_name(
    name: &GeneralName<'_>,
    constraints: &NameConstraints<'_>,
    comparisons: &mut Comparisons,
) -> Result<(), CertPathReason> {
    // Every subtree is read for each name, whatever its form.
    let lists = [&constraints.excluded_subtrees, &constraints.permitted_subtrees];
    let octets =
        lists.into_iter().flatten().map(|subtrees| subtrees.0.encoded_len()).sum::<usize>();
    comparisons.spend(octets / OCTETS_A_COMPARISON)?;
    if let Some(excluded) = &constraints.excluded_subtrees {
        for subtree in excluded.iter() {
            let subtree = subtree.map_err(|e| CertPathReason::Malformed(e.into()))?;
            comparisons.spend(comparisons_of(name, &subtree.base))?;
            if let Some(inside) = within(name, &subtree.base, true)? {
                // "the minimum MUST be zero, and maximum MUST be absent", and other values
                // are not processed.
                if inside || subtree.minimum != 0 || subtree.maximum.is_some() {
                    return Err(CertPathReason::InvalidName);
                }
            }
        }
    }
    if let Some(permitted) = &constraints.permitted_subtrees {
        let mut constrained = false;
        for subtree in permitted.iter() {
            let subtree = subtree.map_err(|e| CertPathReason::Malformed(e.into()))?;
            comparisons.spend(comparisons_of(name, &subtree.base))?;
            if let Some(inside) = within(name, &subtree.base, false)? {
                if subtree.minimum != 0 || subtree.maximum.is_some() {
                    return Err(CertPathReason::InvalidName);
                }
                if inside {
                    return Ok(());
                }
                constrained = true;
            }
        }
        if constrained {
            return Err(CertPathReason::InvalidName);
        }
    }
    Ok(())
}

/// Whether the extension has a subtree of mail addresses.
fn constrains_rfc822(constraints: &NameConstraints<'_>) -> Result<bool, CertPathReason> {
    let lists = [&constraints.permitted_subtrees, &constraints.excluded_subtrees];
    for subtree in lists.into_iter().flatten().flat_map(|subtrees| subtrees.iter()) {
        let subtree = subtree.map_err(|e| CertPathReason::Malformed(e.into()))?;
        if matches!(subtree.base, GeneralName::RFC822Name(_)) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Section 6.1.3 (b) and (c) for one certificate under one name constraints extension: the
/// subject, when it is not empty, each name of the subject alternative name extension, and
/// each `emailAddress` attribute of the subject as an `rfc822Name` when that extension has
/// no mail address of its own. The RFC asks that of a certificate with no subject
/// alternative name at all; one with other names there and its address in the subject is
/// held to the same.
///
/// The permitted subtrees of several extensions intersect and their excluded subtrees add
/// up (Section 6.1.4 (g)), which is what checking a certificate under each extension in
/// turn comes to: a name is in the intersection when it is in every set, and in the union
/// when it is in any.
pub(in crate::certpath) fn check_certificate(
    certificate: &Certificate<'_>,
    constraints: &NameConstraints<'_>,
    comparisons: &mut Comparisons,
) -> Result<(), CertPathReason> {
    let malformed = |e: crate::PKIXError| CertPathReason::Malformed(e);
    let subject = &certificate.tbs().subject;
    if !subject.is_empty() {
        check_name(&GeneralName::DirectoryName(subject.clone()), constraints, comparisons)?;
    }
    let alt_names = match certificate.extensions() {
        Some(extensions) => extensions.subject_alt_name().map_err(malformed)?,
        None => None,
    };
    let mut has_address = false;
    for name in alt_names.iter().flat_map(|names| names.iter()) {
        let name = name.map_err(|e| malformed(e.into()))?;
        has_address |= matches!(name, GeneralName::RFC822Name(_));
        check_name(&name, constraints, comparisons)?;
    }
    if has_address || !constrains_rfc822(constraints)? {
        return Ok(());
    }
    for rdn in subject.iter() {
        for attribute in rdn.map_err(|e| malformed(e.into()))?.iter() {
            let attribute = attribute.map_err(|e| malformed(e.into()))?;
            if attribute.r#type != ID_EMAIL_ADDRESS {
                continue;
            }
            // An address in a string type that is not IA5String is compared as its text.
            let address = attribute.value.as_str().and_then(|text| IA5String::new(text).ok());
            let Some(address) = address else { return Err(CertPathReason::InvalidName) };
            check_name(&GeneralName::RFC822Name(address), constraints, comparisons)?;
        }
    }
    Ok(())
}
