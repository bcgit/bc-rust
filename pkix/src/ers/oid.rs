//! The object identifiers of RFC 4998 Appendix A, under which an evidence record travels
//! as an unsigned attribute of a CMS signed-data or enveloped-data message.

use crate::asn1::{Oid, oid};

/// `id-aa-er-internal ::= { iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1) pkcs9(9)
/// smime(16) id-aa(2) 49 }`: an evidence record over the message it is carried in.
pub const ID_AA_ER_INTERNAL: Oid<'static> = oid!("1.2.840.113549.1.9.16.2.49");

/// `id-aa-er-external ::= { iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1) pkcs9(9)
/// smime(16) id-aa(2) 50 }`: an evidence record over a message whose content is detached.
pub const ID_AA_ER_EXTERNAL: Oid<'static> = oid!("1.2.840.113549.1.9.16.2.50");
