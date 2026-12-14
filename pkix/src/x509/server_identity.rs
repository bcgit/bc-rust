//! Whether a certificate is a server's, by name (RFC 9525): the caller's reference
//! identifier, a DNS name or an IP address, against the certificate's subjectAltName.

use core::net::IpAddr;

use crate::PKIXError;
use crate::x509::{Certificate, GeneralName};

/// The longest DNS name in its text form, without a final dot (RFC 1035 Section 2.3.4's 255
/// octets on the wire).
const MAX_NAME_LEN: usize = 253;
/// "Labels must be 63 characters or less" (RFC 1035 Section 2.3.1).
const MAX_LABEL_LEN: usize = 63;

/// A DNS name to look for in a certificate, a DNS-ID reference identifier (RFC 9525 Section
/// 6.1.1): letters, digits and hyphens in labels of 1 to 63 characters, with no wildcard.
/// An internationalized name is given in its A-label form (`xn--..`); nothing here converts
/// a U-label. One final dot, the root's, is dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DNSName<'a>(&'a str);

impl<'a> DNSName<'a> {
    /// `name` as a reference identifier.
    ///
    /// # Errors
    /// [`PKIXError::InvalidServerName`] if `name` is empty or too long, has a wildcard, an
    /// empty or an over-long label, a character that is not a letter, a digit or a hyphen, or a label
    /// that starts or ends with a hyphen, or ends in a label that is a number, decimal or
    /// `0x` hexadecimal: resolvers and URL parsers read such a name as an IPv4 address in
    /// one of its forms (`192.0.2.7`, `127.1`, `0x7f.0.0.1`, `2130706433`), and "Consistent
    /// classification of identifiers avoids this problem" (RFC 9525 Section 7.4).
    pub fn new(name: &'a str) -> Result<Self, PKIXError> {
        let name = name.strip_suffix('.').unwrap_or(name);
        if name.is_empty() || name.len() > MAX_NAME_LEN {
            return Err(PKIXError::InvalidServerName("a DNS name of 1 to 253 characters"));
        }
        if name.contains('*') {
            return Err(PKIXError::InvalidServerName(
                "a wildcard is for a certificate's names, not the name looked for",
            ));
        }
        if !name.split('.').all(is_label) {
            return Err(PKIXError::InvalidServerName(
                "labels of letters, digits and inner hyphens, 1 to 63 characters each",
            ));
        }
        if ends_in_a_number(name) {
            return Err(PKIXError::InvalidServerName(
                "a name whose last label is a number is an IP address, not a DNS name",
            ));
        }
        Ok(DNSName(name))
    }

    /// The name, without a final dot.
    pub fn as_str(&self) -> &'a str {
        self.0
    }

    /// Whether `presented`, a certificate's dNSName, is this name (RFC 9525 Section 6.3):
    /// label by label without regard to ASCII case, a presented `*` as "the complete
    /// content of the left-most label" standing for one label of this name. A presented
    /// name that is not a DNS name, or has a wildcard anywhere else, "is invalid and MUST
    /// be ignored".
    fn is_presented_as(&self, presented: &str) -> bool {
        let presented = presented.strip_suffix('.').unwrap_or(presented);
        let (wildcard, presented_rest) = match presented.strip_prefix("*.") {
            Some(rest) => (true, rest),
            None => (false, presented),
        };
        if presented_rest.is_empty()
            || !presented_rest.split('.').all(is_label)
            || ends_in_a_number(presented_rest)
        {
            return false;
        }
        let reference_rest = match (wildcard, self.0.split_once('.')) {
            (false, _) => self.0,
            // "A wildcard in a presented identifier can only match one label".
            (true, Some((_, rest))) => rest,
            (true, None) => return false,
        };
        reference_rest.eq_ignore_ascii_case(presented_rest)
    }
}

/// A label in the preferred name syntax (RFC 1035 Section 2.3.1), which an A-label is in
/// too, except that it may start with a digit (RFC 1123 Section 2.1).
fn is_label(label: &str) -> bool {
    let octets = label.as_bytes();
    (1..=MAX_LABEL_LEN).contains(&octets.len())
        && octets.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-')
        && octets.first() != Some(&b'-')
        && octets.last() != Some(&b'-')
}

/// Whether the last label of `name` is a number as an IPv4 address's text may have one: all
/// digits, or `0x` and hexadecimal digits. No top-level domain is either.
fn ends_in_a_number(name: &str) -> bool {
    let last = name.rsplit('.').next().unwrap_or(name).as_bytes();
    let hex = match last {
        [b'0', b'x' | b'X', rest @ ..] => rest.iter().all(u8::is_ascii_hexdigit),
        _ => false,
    };
    hex || last.iter().all(u8::is_ascii_digit)
}

/// What a client expects a server's certificate to name: a reference identifier of RFC
/// 9525, as a DNS-ID or an IP-ID. An SRV-ID or a URI-ID, which a protocol must ask for, is
/// not one of these.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServerName<'a> {
    /// A DNS name.
    DNS(DNSName<'a>),
    /// An IP address.
    IP(IpAddr),
}

impl<'a> ServerName<'a> {
    /// `name` as an address if it is one in text form, and as a DNS name if not.
    ///
    /// # Errors
    /// As [`DNSName::new`].
    pub fn new(name: &'a str) -> Result<Self, PKIXError> {
        match name.parse::<IpAddr>() {
            Ok(address) => Ok(ServerName::IP(address)),
            Err(_) => Ok(ServerName::DNS(DNSName::new(name)?)),
        }
    }
}

impl Certificate<'_> {
    /// Checks that the certificate is `name`'s: that an entry of its subjectAltName
    /// matches (RFC 9525 Section 6). A DNS name is matched against the dNSName entries,
    /// an address "octet-for-octet" against the iPAddress entries (Section 6.4). The
    /// subject's common name is not looked at: "The Common Name RDN MUST NOT be used to
    /// identify a service" (Section 2).
    ///
    /// Nothing else about the certificate is checked here: its path, validity and usage are
    /// [`certpath`](crate::certpath)'s.
    ///
    /// # Errors
    /// [`PKIXError::ServerNameMismatch`] if no entry matches, which includes a certificate
    /// with no subjectAltName, and [`PKIXError::ASN1`] if the extension does not decode.
    pub fn verify_server_name(&self, name: &ServerName<'_>) -> Result<(), PKIXError> {
        let extensions = self.tbs().extensions.as_ref().ok_or(PKIXError::ServerNameMismatch)?;
        let names = extensions.subject_alt_name()?.ok_or(PKIXError::ServerNameMismatch)?;
        for presented in names.iter() {
            let matched = match (name, presented?) {
                (ServerName::DNS(name), GeneralName::DNSName(presented)) => {
                    name.is_presented_as(presented.as_str())
                }
                (ServerName::IP(IpAddr::V4(address)), GeneralName::IPAddress(presented)) => {
                    presented.as_bytes() == address.octets()
                }
                (ServerName::IP(IpAddr::V6(address)), GeneralName::IPAddress(presented)) => {
                    presented.as_bytes() == address.octets()
                }
                _ => false,
            };
            if matched {
                return Ok(());
            }
        }
        Err(PKIXError::ServerNameMismatch)
    }
}
