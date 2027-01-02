//! The certificate and its fields, RFC 5280 Section 4.1.

use crate::asn1::{
    Any, Asn1, BitString, Config, ContentCodec, Encode, Error, FixedTag, GeneralizedTime, Int,
    Null, OID, Rules, SliceReader, Tag, UTCTime, ValueError, WithRaw, encode_to_slice,
};

use crate::PKIXError;
use crate::asn1::codec::Identifier;
#[cfg(feature = "digest")]
use crate::asn1::{DerFormWork, codec::Length, der_form_len_within, write_der_form};
use crate::asn1::{
    NO_IMPLICIT_STRINGS, Tolerance, Tolerances, definite_out, has_constructed_strings,
};

/// BER, with what DER alone forbids of a value's members as well: [`Certificate::from_ber`]
/// and [`CertificateList::from_ber`](crate::x509::CertificateList::from_ber) read under it.
pub(in crate::x509) const BER: Config = Config::BER.with_tolerances(
    Tolerances::NONE.with(Tolerance::UnsortedSetOf).with(Tolerance::EncodedDefault),
);

/// `ber` as the types here read it, which borrow their strings: itself if it has no string
/// in segments, and if it has one, its re-encoding in `scratch`, which is zeroized first.
/// The signed part, the first member, is copied there as it was read unless it has such a
/// string itself, so that a signature over its encoding can still be checked.
pub(in crate::x509) fn unsegmented<'a>(
    ber: &'a [u8],
    scratch: &'a mut [u8],
) -> Result<&'a [u8], Error> {
    scratch.fill(0);
    if !has_constructed_strings(ber, &BER, NO_IMPLICIT_STRINGS)? {
        return Ok(ber);
    }
    let whole: Any<'_> = crate::asn1::decode_from_slice(ber, &BER)?;
    let signed: Any<'_> = whole.contents_reader(&BER).read()?;
    let kept = !has_constructed_strings(signed.raw(), &BER, NO_IMPLICIT_STRINGS)?;
    let sequence = Identifier { tag: Tag::SEQUENCE, constructed: true };
    let first = core::cell::Cell::new(kept);
    let signed_part = |path: &[Identifier]| path == [sequence, sequence] && first.replace(false);
    let len = definite_out(ber, scratch, &BER, NO_IMPLICIT_STRINGS, &signed_part)?;
    Ok(scratch.get(..len).unwrap_or_default())
}
use crate::x509::algorithms::SubjectPublicKey;
use crate::x509::extensions::Extensions;
use crate::x509::name::Name;

/// `Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }` (RFC 5280
/// Section 4.1).
///
/// Decoded with [`from_der`](Self::from_der); built from its parts with [`new`](Self::new)
/// and written with [`encode_out`](Self::encode_out).
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct Certificate<'a> {
    /// The signed part, with the exact bytes the signature covers when decoded; empty bytes on
    /// a value built here, where the encoder re-encodes the value (DER is canonical, so the
    /// two are the same octets).
    pub tbs_certificate: WithRaw<'a, TBSCertificate<'a>>,
    /// The algorithm the CA signed with. "MUST contain the same algorithm identifier as the
    /// signature field in the sequence tbsCertificate" (Section 4.1.1.2).
    pub signature_algorithm: AlgorithmIdentifier<'a>,
    /// The signature "computed upon the ASN.1 DER encoded tbsCertificate" (Section 4.1.1.3), as
    /// whole octets.
    pub signature_value: BitString<'a>,
}

impl<'a> Certificate<'a> {
    /// A certificate from its parts, for a signature made elsewhere: `signature_value` is the
    /// signature over the DER of `tbs` ([`TBSCertificate::encode_out`]) and
    /// `signature_algorithm` is `tbs.signature`.
    pub fn new(
        tbs: TBSCertificate<'a>,
        signature_algorithm: AlgorithmIdentifier<'a>,
        signature_value: BitString<'a>,
    ) -> Self {
        Certificate {
            tbs_certificate: WithRaw { value: tbs, raw: &[] },
            signature_algorithm,
            signature_value,
        }
    }

    /// Decodes a DER certificate, the whole of `der`. The signed part is held to the DER
    /// form ([`WithRaw`](crate::asn1::WithRaw)) in the names and the extension list too,
    /// which are otherwise read as they are asked for, so what is read here is what was
    /// signed; [`from_ber`](Self::from_ber) reads a certificate in another encoding and
    /// verifies it over its DER form. An extension's value, the contents of an OCTET
    /// STRING, and an encoded DEFAULT are checked when the extension is read.
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] for anything the strict DER rules refuse, a profile constraint
    /// broken (see [`TBSCertificate`], [`Extensions`], [`BasicConstraints`]) and trailing
    /// bytes after the certificate.
    ///
    /// [`BasicConstraints`]: crate::x509::extensions::BasicConstraints
    pub fn from_der(der: &'a [u8]) -> Result<Self, PKIXError> {
        Self::from_ber_with(der, &Config::DER)
    }

    /// The certificates in `ders`, one in each as [`from_der`](Self::from_der) reads it, in that
    /// order: a chain read from files or a database.
    ///
    /// # Errors
    /// Those of [`from_der`](Self::from_der) for the first that has one, and then no certificate.
    #[cfg(feature = "alloc")]
    pub fn from_ders<D: AsRef<[u8]>>(ders: &'a [D]) -> Result<alloc::vec::Vec<Self>, PKIXError> {
        ders.iter().map(|der| Self::from_der(der.as_ref())).collect()
    }

    /// Decodes a certificate in BER, the whole of `ber`: any length form, an encoded DEFAULT
    /// and the members of a SET in any order, as [`from_ber_with`](Self::from_ber_with)
    /// reads under [`Config::BER`] with every tolerance, and beyond that a string in
    /// segments. One with such a string is written again into `scratch` with its strings
    /// whole and read there, for which [`definite_len`](crate::asn1::definite_len) of its
    /// length serves; without one `scratch` may be empty. `scratch` is zeroized first.
    ///
    /// [`verify_signature`](Self::verify_signature) is over the DER form of what was
    /// signed, whichever way it was read. A provider that accepts the encoding as it was
    /// read is given that of `ber` unless the signed part has a string in segments, when
    /// it is the encoding in `scratch`.
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] for anything the BER rules refuse, a constraint of the types
    /// broken, trailing bytes, and a `scratch` that is too short.
    pub fn from_ber(ber: &'a [u8], scratch: &'a mut [u8]) -> Result<Self, PKIXError> {
        Self::from_ber_with(crate::x509::certificate::unsegmented(ber, scratch)?, &BER)
    }

    /// As [`from_ber`](Self::from_ber), with `scratch` made the length `ber` needs.
    ///
    /// # Errors
    /// Those of [`from_ber`](Self::from_ber), less the one for a short `scratch`.
    #[cfg(feature = "alloc")]
    pub fn from_ber_vec_backed(
        ber: &'a [u8],
        scratch: &'a mut alloc::vec::Vec<u8>,
    ) -> Result<Self, PKIXError> {
        scratch.clear();
        scratch.resize(crate::asn1::definite_len(ber.len()), 0);
        Self::from_ber(ber, scratch)
    }

    /// As [`from_der`](Self::from_der) under the caller's ASN.1 configuration, for a
    /// certificate with a deviation the configuration's tolerances name: an encoded DEFAULT
    /// (`version v1`, `critical FALSE`) or an unsorted relative distinguished name.
    ///
    /// # Errors
    /// Those of [`from_der`](Self::from_der), less what `config` tolerates.
    pub fn from_ber_with(der: &'a [u8], config: &Config) -> Result<Self, PKIXError> {
        let mut reader = SliceReader::new(der, config);
        let certificate = reader.read::<Self>()?;
        reader.finish()?;
        Ok(certificate)
    }

    /// The signed part.
    pub fn tbs(&self) -> &TBSCertificate<'a> {
        &self.tbs_certificate.value
    }

    /// The serial number.
    pub fn serial_number(&self) -> &Int<'a> {
        &self.tbs().serial_number
    }

    /// The issuer's name.
    pub fn issuer(&self) -> &Name<'a> {
        &self.tbs().issuer
    }

    /// The period the certificate is valid for.
    pub fn validity(&self) -> &Validity {
        &self.tbs().validity
    }

    /// The subject's name.
    pub fn subject(&self) -> &Name<'a> {
        &self.tbs().subject
    }

    /// The subject's public key, as the certificate carries it.
    pub fn subject_public_key_info(&self) -> &SubjectPublicKeyInfo<'a> {
        &self.tbs().subject_public_key_info
    }

    /// The extensions, which a version 1 or 2 certificate does not have.
    pub fn extensions(&self) -> Option<&Extensions<'a>> {
        self.tbs().extensions.as_ref()
    }

    /// Whether the certificate allows every key usage in `bits`
    /// ([`KeyUsage`](crate::x509::KeyUsage)'s constants): it has no key usage extension,
    /// which restricts nothing, or its extension has every bit.
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if the extension does not decode.
    pub fn key_usage_allows(&self, bits: u16) -> Result<bool, PKIXError> {
        let key_usage = self.extensions().map(Extensions::key_usage).transpose()?.flatten();
        Ok(key_usage.is_none_or(|usage| usage.has(bits)))
    }

    /// Whether the certificate's key usage is within `bits`
    /// ([`KeyUsage`](crate::x509::KeyUsage)'s constants): it has no key usage extension, or
    /// its extension has no bit outside them. An extension has a bit at least, so one
    /// that is within `bits` has one of them.
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if the extension does not decode.
    pub fn key_usage_within(&self, bits: u16) -> Result<bool, PKIXError> {
        let key_usage = self.extensions().map(Extensions::key_usage).transpose()?.flatten();
        Ok(key_usage.is_none_or(|usage| usage.has_only(bits)))
    }

    /// The subject's public key as a `K`, as [`SubjectPublicKeyInfo::public_key`] reads it:
    /// `let key: MLDSA65PublicKey = certificate.public_key()?`. Nothing about the
    /// certificate is checked: whether to trust the key is the caller's decision.
    ///
    /// # Errors
    /// As [`SubjectPublicKey::from_spki`].
    pub fn public_key<K: SubjectPublicKey>(&self) -> Result<K, PKIXError> {
        self.tbs().subject_public_key_info.public_key()
    }

    /// The bytes the signature covers, as decoded; empty on a value built with
    /// [`new`](Self::new), whose DER is [`TBSCertificate::encode_out`]'s.
    pub fn tbs_raw(&self) -> &'a [u8] {
        self.tbs_certificate.raw
    }

    /// Hands `sink` the DER form of the certificate as it was read, in pieces: the octets that were
    /// read, if they were DER.
    ///
    /// # Errors
    /// [`PKIXError::NoSignedBytes`] for a certificate that was not decoded, and
    /// [`PKIXError::ASN1`] as [`write_der_form`](crate::asn1::write_der_form), or for a signature
    /// algorithm identifier of more than 512 octets.
    #[cfg(feature = "digest")]
    pub(crate) fn write_der_form(&self, sink: &mut dyn FnMut(&[u8])) -> Result<(), PKIXError> {
        let tbs = self.tbs_raw();
        if tbs.is_empty() {
            return Err(PKIXError::NoSignedBytes);
        }
        let mut algorithm = [0; 512];
        let algorithm = encode_to_slice(&self.signature_algorithm, &mut algorithm)?;
        let signature = self.signature_value.data();
        let octets = |len: usize| u64::try_from(len).unwrap_or(u64::MAX);
        let sequence = Identifier { tag: Tag::SEQUENCE, constructed: true };
        let bit_string = Identifier { tag: Tag::BIT_STRING, constructed: false };
        let signature_len = octets(signature.len()).saturating_add(1);
        let (mut outer, mut inner) = ([0; 15], [0; 15]);
        let inner = header(bit_string, signature_len, &mut inner)?;

        let work = DerFormWork::for_len(tbs.len().saturating_add(algorithm.len()));
        let len = der_form_len_within(tbs, &BER, &work)?
            .saturating_add(der_form_len_within(algorithm, &BER, &work)?)
            .saturating_add(octets(inner.len()))
            .saturating_add(signature_len);
        sink(header(sequence, len, &mut outer)?);
        write_der_form(tbs, &BER, sink)?;
        write_der_form(algorithm, &BER, sink)?;
        sink(inner);
        sink(&[self.signature_value.unused_bits()]);
        sink(signature);
        Ok(())
    }

    /// The length of the DER encoding, for sizing [`encode_out`](Self::encode_out)'s buffer.
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if a value cannot be encoded.
    pub fn encoded_len(&self) -> Result<usize, PKIXError> {
        encoded_len(self)
    }

    /// Writes the DER encoding into the front of `out`, zeroized first, and returns its
    /// length.
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if `out` is shorter than [`encoded_len`](Self::encoded_len), with
    /// nothing written, or a value cannot be encoded.
    pub fn encode_out(&self, out: &mut [u8]) -> Result<usize, PKIXError> {
        encode_out(self, out)
    }

    /// The DER encoding: [`encode_out`](Self::encode_out) into a buffer sized here.
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if a value cannot be encoded.
    #[cfg(feature = "alloc")]
    pub fn encode(&self) -> Result<alloc::vec::Vec<u8>, PKIXError> {
        Ok(crate::asn1::encode_to_vec(self)?)
    }
}

/// The header of a value of `len` octets, in the front of `out`.
#[cfg(feature = "digest")]
fn header(id: Identifier, len: u64, out: &mut [u8; 15]) -> Result<&[u8], Error> {
    let mut n = id.encode(out)?;
    n += Length::Definite(len).encode(out.get_mut(n..).unwrap_or_default())?;
    Ok(out.get(..n).unwrap_or_default())
}

/// `TBSCertificate` (RFC 5280 Section 4.1), the part the CA signs.
///
/// Decoding and encoding both hold the version to the fields present (Sections 4.1.2.1, 4.1.2.8
/// and 4.1.2.9): extensions need `v3`, a unique identifier needs `v2` or `v3`; a value breaking
/// that is [`ErrorKind::ConstraintViolated`](bouncycastle_pkix::asn1::ErrorKind::ConstraintViolated).
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
#[asn1(validate = version_covers_fields)]
#[allow(clippy::upper_case_acronyms)]
pub struct TBSCertificate<'a> {
    /// `[0] EXPLICIT Version DEFAULT v1`.
    #[asn1(explicit = 0, default = Version::V1, tolerate(encoded_default))]
    pub version: Version,
    /// `CertificateSerialNumber ::= INTEGER`, as encoded: a conforming CA issues a positive
    /// integer of at most 20 octets, and a user "SHOULD be prepared to gracefully handle"
    /// others (Section 4.1.2.2); [`serial_number_is_conforming`](Self::serial_number_is_conforming)
    /// says which this is.
    pub serial_number: Int<'a>,
    /// The signature algorithm, the same as the certificate's `signatureAlgorithm` (Section
    /// 4.1.2.3).
    pub signature: AlgorithmIdentifier<'a>,
    /// The issuer's distinguished name, non-empty (Section 4.1.2.4).
    pub issuer: Name<'a>,
    /// The validity period, inclusive at both ends (Section 4.1.2.5).
    pub validity: Validity,
    /// The subject's distinguished name; empty only when the subject is named by a
    /// subjectAltName extension (Section 4.1.2.6).
    pub subject: Name<'a>,
    /// The subject's public key and its algorithm (Section 4.1.2.7).
    pub subject_public_key_info: SubjectPublicKeyInfo<'a>,
    /// `[1] IMPLICIT UniqueIdentifier OPTIONAL`; a conforming CA does not generate one
    /// (Section 4.1.2.8).
    #[asn1(implicit = 1)]
    pub issuer_unique_id: Option<BitString<'a>>,
    /// `[2] IMPLICIT UniqueIdentifier OPTIONAL`.
    #[asn1(implicit = 2)]
    pub subject_unique_id: Option<BitString<'a>>,
    /// `[3] EXPLICIT Extensions OPTIONAL`, present only in a `v3` certificate (Section
    /// 4.1.2.9).
    #[asn1(explicit = 3)]
    pub extensions: Option<Extensions<'a>>,
}

/// Section 4.1.2.1: "When extensions are used .. version MUST be 3"; Section 4.1.2.8: the
/// unique identifiers "MUST only appear if the version is 2 or 3".
fn version_covers_fields(tbs: &TBSCertificate<'_>) -> bool {
    let extensions_need_v3 = tbs.extensions.is_none() || tbs.version == Version::V3;
    let unique_ids_need_v2 = (tbs.issuer_unique_id.is_none() && tbs.subject_unique_id.is_none())
        || tbs.version != Version::V1;
    extensions_need_v3 && unique_ids_need_v2
}

impl<'a> TBSCertificate<'a> {
    /// A certificate of the basic fields: `v1`, with no unique identifiers and no extensions
    /// (Section 4.1.2.1: "If only basic fields are present, the version SHOULD be 1").
    /// [`with_extensions`](Self::with_extensions) adds the extensions.
    pub fn new(
        serial_number: Int<'a>,
        signature: AlgorithmIdentifier<'a>,
        issuer: Name<'a>,
        validity: Validity,
        subject: Name<'a>,
        subject_public_key_info: SubjectPublicKeyInfo<'a>,
    ) -> Self {
        TBSCertificate {
            version: Version::V1,
            serial_number,
            signature,
            issuer,
            validity,
            subject,
            subject_public_key_info,
            issuer_unique_id: None,
            subject_unique_id: None,
            extensions: None,
        }
    }

    /// Sets the extensions, and the version to `v3` (Section 4.1.2.1: "When extensions are
    /// used, as expected in this profile, version MUST be 3").
    pub fn with_extensions(mut self, extensions: Extensions<'a>) -> Self {
        self.version = Version::V3;
        self.extensions = Some(extensions);
        self
    }

    /// Whether the serial number is one a conforming CA issues: positive and at most 20 octets
    /// (Section 4.1.2.2).
    pub fn serial_number_is_conforming(&self) -> bool {
        match self.serial_number.unsigned_bytes() {
            // A non-negative INTEGER's magnitude is at most 20 octets, and not zero.
            Ok(magnitude) => magnitude.len() <= 20 && magnitude.iter().any(|&b| b != 0),
            Err(_) => false,
        }
    }

    /// The length of the DER encoding, for sizing [`encode_out`](Self::encode_out)'s buffer.
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if a value cannot be encoded.
    pub fn encoded_len(&self) -> Result<usize, PKIXError> {
        encoded_len(self)
    }

    /// Writes the DER encoding, the bytes a signature covers, into the front of `out`,
    /// zeroized first, and returns its length.
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if `out` is shorter than [`encoded_len`](Self::encoded_len), with
    /// nothing written, or a value cannot be encoded.
    pub fn encode_out(&self, out: &mut [u8]) -> Result<usize, PKIXError> {
        encode_out(self, out)
    }

    /// The DER encoding: [`encode_out`](Self::encode_out) into a buffer sized here.
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if a value cannot be encoded.
    #[cfg(feature = "alloc")]
    pub fn encode(&self) -> Result<alloc::vec::Vec<u8>, PKIXError> {
        Ok(crate::asn1::encode_to_vec(self)?)
    }
}

pub(in crate::x509) fn encoded_len<T: Encode>(value: &T) -> Result<usize, PKIXError> {
    Ok(value.encoded_len()?)
}

pub(in crate::x509) fn encode_out<T: Encode>(
    value: &T,
    out: &mut [u8],
) -> Result<usize, PKIXError> {
    out.fill(0);
    Ok(encode_to_slice(value, out)?.len())
}

/// `Version ::= INTEGER { v1(0), v2(1), v3(2) }` (RFC 5280 Section 4.1.2.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Version {
    /// `v1(0)`: the basic fields only.
    V1 = 0,
    /// `v2(1)`: a unique identifier and no extensions.
    V2 = 1,
    /// `v3(2)`: extensions, "as expected in this profile".
    V3 = 2,
}

impl FixedTag for Version {
    const TAG: Tag = Tag::INTEGER;
    const CONSTRUCTED: bool = false;
}

impl<'a> ContentCodec<'a> for Version {
    fn decode_content(content: &'a [u8], rules: Rules) -> Result<Self, ValueError> {
        match u8::decode_content(content, rules)? {
            0 => Ok(Version::V1),
            1 => Ok(Version::V2),
            2 => Ok(Version::V3),
            _ => Err(ValueError::IntegerOutOfRange),
        }
    }

    fn content_len(&self) -> usize {
        1
    }

    fn encode_content(&self, out: &mut [u8]) -> Result<usize, Error> {
        (*self as u8).encode_content(out)
    }
}

/// `Validity ::= SEQUENCE { notBefore Time, notAfter Time }` (RFC 5280 Section 4.1.2.5).
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct Validity {
    /// When the period begins.
    pub not_before: Time,
    /// When it ends, inclusive; [`Time::no_well_defined_expiration`] for a certificate with
    /// none.
    pub not_after: Time,
}

impl Validity {
    /// The period from `not_before` to `not_after`, inclusive.
    pub const fn new(not_before: Time, not_after: Time) -> Self {
        Validity { not_before, not_after }
    }
}

/// `Time ::= CHOICE { utcTime UTCTime, generalTime GeneralizedTime }` (RFC 5280 Section
/// 4.1.2.5), both in UTC to the second: "GeneralizedTime values MUST NOT include fractional
/// seconds" (Section 4.1.2.5.2), and one with a fraction that is not zero is refused on decode and encode.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
#[asn1(validate = whole_seconds)]
pub enum Time {
    /// `YYMMDDHHMMSSZ`, for dates through 2049 (Section 4.1.2.5.1).
    UTCTime(UTCTime),
    /// `YYYYMMDDHHMMSSZ`, for dates in 2050 or later (Section 4.1.2.5.2).
    GeneralTime(GeneralizedTime),
}

fn whole_seconds(time: &Time) -> bool {
    match time {
        Time::UTCTime(_) => true,
        Time::GeneralTime(time) => time.nanos() == 0,
    }
}

impl Time {
    /// A time in UTC, in the form the profile requires for its year: UTCTime through 2049,
    /// GeneralizedTime from 2050 (Section 4.1.2.5), and GeneralizedTime before 1950, which
    /// UTCTime's two-digit year cannot express.
    ///
    /// # Errors
    /// [`PKIXError::InvalidForCreation`] if the fields are not a calendar date and time.
    pub fn new(
        year: u16,
        month: u8,
        day: u8,
        hour: u8,
        minute: u8,
        second: u8,
    ) -> Result<Time, PKIXError> {
        // The calendar checks (month length, leap years, ranges) are the ASN.1 time types'.
        let invalid = |_| PKIXError::InvalidForCreation("not a calendar date and time");
        if (1950..=2049).contains(&year) {
            UTCTime::new(year, month, day, hour, minute, second).map(Time::UTCTime).map_err(invalid)
        } else {
            GeneralizedTime::new(year, month, day, hour, minute, second, 0)
                .map(Time::GeneralTime)
                .map_err(invalid)
        }
    }

    /// Midnight UTC at the start of a date: [`new`](Self::new) with the time `00:00:00`.
    ///
    /// # Errors
    /// As [`new`](Self::new).
    pub fn from_date(year: u16, month: u8, day: u8) -> Result<Time, PKIXError> {
        Time::new(year, month, day, 0, 0, 0)
    }

    /// The time `seconds` after 1970-01-01T00:00:00Z, as a clock that counts them gives it,
    /// by the proleptic Gregorian calendar and with no leap seconds.
    ///
    /// # Errors
    /// [`PKIXError::InvalidForCreation`] for a time past the year 9999.
    pub fn from_unix_seconds(seconds: u64) -> Result<Time, PKIXError> {
        let (days, second) = (seconds / 86_400, seconds % 86_400);
        // The civil date of a day number, counted in 400-year eras of 146097 days from
        // 0000-03-01, so that a leap day is the last of its year.
        let shifted = days.checked_add(719_468);
        let shifted =
            shifted.ok_or(PKIXError::InvalidForCreation("not a calendar date and time"))?;
        let (era, day_of_era) = (shifted / 146_097, shifted % 146_097);
        let year_of_era =
            (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
        let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
        let shifted_month = (5 * day_of_year + 2) / 153;
        let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
        let month = if shifted_month < 10 { shifted_month + 3 } else { shifted_month - 9 };
        let year = year_of_era + era * 400 + u64::from(month <= 2);
        // A year `new` cannot take is refused: a cast would hand it a different one.
        let year = u16::try_from(year).unwrap_or(u16::MAX);
        // The rest are below 60: day and month by the arithmetic above.
        Time::new(
            year,
            month as u8,
            day as u8,
            (second / 3600) as u8,
            (second / 60 % 60) as u8,
            (second % 60) as u8,
        )
    }

    /// The seconds from 1970-01-01T00:00:00Z to this time, negative before it: the inverse
    /// of [`from_unix_seconds`](Self::from_unix_seconds).
    pub fn to_unix_seconds(&self) -> i64 {
        let (year, month, day, hour, minute, second) = self.fields();
        // The day number of a civil date, counted in 400-year eras of 146097 days from
        // 0000-03-01, so that a leap day is the last of its year.
        let year = i64::from(year) - i64::from(month <= 2);
        let (era, year_of_era) = (year.div_euclid(400), year.rem_euclid(400));
        let shifted_month = i64::from(if month > 2 { month - 3 } else { month + 9 });
        let day_of_year = (153 * shifted_month + 2) / 5 + i64::from(day) - 1;
        let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
        let days = era * 146_097 + day_of_era - 719_468;
        days * 86_400 + i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second)
    }

    /// `99991231235959Z`, the `notAfter` of a certificate with no well-defined expiration
    /// date (Section 4.1.2.5).
    pub fn no_well_defined_expiration() -> Time {
        match GeneralizedTime::decode_content(b"99991231235959Z", Rules::DER) {
            Ok(time) => Time::GeneralTime(time),
            // The literal is a valid GeneralizedTime; the branch only satisfies the type.
            Err(_) => unreachable!("99991231235959Z is a valid GeneralizedTime"),
        }
    }

    /// The year.
    pub fn year(&self) -> u16 {
        match self {
            Time::UTCTime(t) => t.year(),
            Time::GeneralTime(t) => t.year(),
        }
    }

    /// The calendar fields `(year, month, day, hour, minute, second)`.
    pub fn fields(&self) -> (u16, u8, u8, u8, u8, u8) {
        match self {
            Time::UTCTime(t) => (t.year(), t.month(), t.day(), t.hour(), t.minute(), t.second()),
            Time::GeneralTime(t) => {
                (t.year(), t.month(), t.day(), t.hour(), t.minute(), t.second())
            }
        }
    }
}

/// The same time as a GeneralizedTime whatever its year, which most structures other than a
/// certificate have.
impl From<Time> for GeneralizedTime {
    fn from(time: Time) -> Self {
        match time {
            Time::UTCTime(time) => time.into(),
            Time::GeneralTime(time) => time,
        }
    }
}

/// `2026-12-14 10:30:05Z`, as [`UTCTime`]'s and [`GeneralizedTime`]'s.
impl core::fmt::Display for Time {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Time::UTCTime(t) => core::fmt::Display::fmt(t, f),
            Time::GeneralTime(t) => core::fmt::Display::fmt(t, f),
        }
    }
}

/// `AlgorithmIdentifier ::= SEQUENCE { algorithm OBJECT IDENTIFIER, parameters ANY DEFINED BY
/// algorithm OPTIONAL }` (RFC 5280 Section 4.1.1.2).
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct AlgorithmIdentifier<'a> {
    /// The algorithm.
    pub algorithm: OID<'a>,
    /// Its parameters, in the form the algorithm's specification gives them.
    pub parameters: Option<AlgorithmParameters<'a>>,
}

impl<'a> AlgorithmIdentifier<'a> {
    /// An identifier with no parameters, the form the signature algorithms here take.
    pub const fn new(algorithm: OID<'a>) -> Self {
        AlgorithmIdentifier { algorithm, parameters: None }
    }
}

/// The `parameters` of an [`AlgorithmIdentifier`]: the forms this module can build, and any
/// other as its raw encoding.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
#[asn1(extensible)]
pub enum AlgorithmParameters<'a> {
    /// `NULL`, as RSA's identifiers carry.
    Null(Null),
    /// An OBJECT IDENTIFIER, as an EC key's `namedCurve` is.
    OID(OID<'a>),
    /// Anything else, as decoded.
    Unknown(Any<'a>),
}

/// `SubjectPublicKeyInfo ::= SEQUENCE { algorithm AlgorithmIdentifier, subjectPublicKey BIT
/// STRING }` (RFC 5280 Section 4.1.2.7).
///
/// The key's encoding inside the BIT STRING is the key algorithm's specification's; decoding
/// it is the key type's business.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct SubjectPublicKeyInfo<'a> {
    /// The key's algorithm and parameters.
    pub algorithm: AlgorithmIdentifier<'a>,
    /// The key.
    pub subject_public_key: BitString<'a>,
}

impl SubjectPublicKeyInfo<'_> {
    /// The key as a `K`, the algorithm identifier and its parameters checked against the
    /// key type: `let key: MLDSA65PublicKey = spki.public_key()?`.
    ///
    /// # Errors
    /// As [`SubjectPublicKey::from_spki`].
    pub fn public_key<K: SubjectPublicKey>(&self) -> Result<K, PKIXError> {
        K::from_spki(self)
    }

    /// The length of the DER encoding, for sizing [`encode_out`](Self::encode_out)'s buffer.
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if a value cannot be encoded.
    pub fn encoded_len(&self) -> Result<usize, PKIXError> {
        encoded_len(self)
    }

    /// Writes the DER encoding into the front of `out`, zeroized first, and returns its
    /// length.
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if `out` is shorter than [`encoded_len`](Self::encoded_len), with
    /// nothing written, or a value cannot be encoded.
    pub fn encode_out(&self, out: &mut [u8]) -> Result<usize, PKIXError> {
        encode_out(self, out)
    }

    /// The DER encoding: [`encode_out`](Self::encode_out) into a buffer sized here.
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if a value cannot be encoded.
    #[cfg(feature = "alloc")]
    pub fn encode(&self) -> Result<alloc::vec::Vec<u8>, PKIXError> {
        Ok(crate::asn1::encode_to_vec(self)?)
    }
}

impl<'a> SubjectPublicKeyInfo<'a> {
    /// Decodes a DER `SubjectPublicKeyInfo`, the whole of `der`: a public key as a file
    /// holds it.
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] for anything the strict DER rules refuse and trailing bytes.
    pub fn from_der(der: &'a [u8]) -> Result<Self, PKIXError> {
        let mut reader = SliceReader::new(der, &Config::DER);
        let info = reader.read::<Self>()?;
        reader.finish()?;
        Ok(info)
    }
}

impl<'a> SubjectPublicKeyInfo<'a> {
    /// `key` as a `SubjectPublicKeyInfo`, its encoding written into `scratch` and borrowed
    /// from it; `[0u8; K::SPKI_SCRATCH_LEN]` serves every key of the type.
    ///
    /// # Errors
    /// As [`SubjectPublicKey::to_spki`].
    pub fn from_key<K: SubjectPublicKey>(
        key: &K,
        scratch: &'a mut [u8],
    ) -> Result<Self, PKIXError> {
        key.to_spki(scratch)
    }

    /// [`from_key`](Self::from_key) into a `Vec` that is lengthened to what the key needs:
    /// an empty one will do. What it held is overwritten.
    ///
    /// # Errors
    /// As [`from_key`](Self::from_key), less the scratch's.
    #[cfg(feature = "alloc")]
    pub fn from_key_vec_backed<K: SubjectPublicKey>(
        key: &K,
        scratch: &'a mut alloc::vec::Vec<u8>,
    ) -> Result<Self, PKIXError> {
        key.to_spki_vec_backed(scratch)
    }
}

/// The leftmost 160 bits of `H` over `key`.
#[cfg(feature = "digest")]
fn leftmost_160_bits<H: bouncycastle_core::traits::HashOneShot>(key: &[u8]) -> [u8; 20] {
    let mut digest = [0u8; 64];
    H::hash_out(key, &mut digest);
    // A hash here is of 20 octets or more.
    digest.first_chunk::<20>().copied().unwrap_or([0; 20])
}

/// Key identifiers made from the key, for a subject key identifier extension and the
/// authority key identifier of what the key signs. Each is a hash of "the value of the BIT
/// STRING subjectPublicKey (excluding the tag, length, and number of unused bits)": the
/// octets as they stand, the last with its unused bits, which every key form here has none
/// of.
#[cfg(feature = "digest")]
impl SubjectPublicKeyInfo<'_> {
    /// The 160-bit SHA-1 hash of the key, RFC 5280 Section 4.2.1.2's method (1). SHA-1 is
    /// an identifier here, not a security use.
    pub fn key_identifier(&self) -> [u8; 20] {
        leftmost_160_bits::<bouncycastle_digest::sha1::SHA1>(self.subject_public_key.data())
    }

    /// The leftmost 160 bits of the SHA-256 hash of the key, RFC 7093 Section 2's method 1.
    pub fn key_identifier_sha256(&self) -> [u8; 20] {
        leftmost_160_bits::<bouncycastle_digest::sha2::SHA256>(self.subject_public_key.data())
    }

    /// The leftmost 160 bits of the SHA-384 hash of the key, RFC 7093 Section 2's method 2.
    pub fn key_identifier_sha384(&self) -> [u8; 20] {
        leftmost_160_bits::<bouncycastle_digest::sha2::SHA384>(self.subject_public_key.data())
    }

    /// The leftmost 160 bits of the SHA-512 hash of the key, RFC 7093 Section 2's method 3.
    pub fn key_identifier_sha512(&self) -> [u8; 20] {
        leftmost_160_bits::<bouncycastle_digest::sha2::SHA512>(self.subject_public_key.data())
    }
}
