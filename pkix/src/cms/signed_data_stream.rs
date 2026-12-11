//! Signed-data written and read a piece at a time. The content passes through as it is;
//! its digest is the caller's to compute as it goes, with the signer's hash on the way out
//! and with the hashes the header names on the way in.

use crate::asn1::{Asn1, Config, Error, ErrorKind, Oid, SequenceOf, SetOf, Tag, decode_from_slice};
use crate::asn1::{SetOfIter, sort_der_set_of};
#[cfg(feature = "digest")]
use crate::cms::content_digest::ContentDigests;
#[cfg(feature = "digest")]
use crate::cms::verify::digest_refused;
use crate::operator::{ContentSigner, zeroized_on_error};
#[cfg(feature = "digest")]
use crate::operator::{ContentVerifierProvider, MAX_DIGEST_LEN};
use crate::scratch::Scratch;
use crate::x509::{AlgorithmIdentifier, Certificate};

use crate::cms::create::encode_signer_info_over;
use crate::cms::error::CmsError;
use crate::cms::oid::{ID_DATA, ID_SIGNED_DATA};
use crate::cms::signed_data::{
    CertificateChoices, EncapsulatedContentInfo, RevocationInfoChoice, SignerIdentifier, SignerInfo,
};
use crate::cms::stream::{
    Opening, Out, Piece, Scanner, Seen, Segments, StreamEvent, StreamStep, insufficient, malformed,
};

/// Starts a signed-data message over `id-data` content that is written a piece at a
/// time. The signers are named before the content, since the message's version and digest
/// algorithms precede it, and sign after it, once the content's digest is known.
pub struct SignedDataStreamBuilder<'a, const MAX_SIGNERS: usize = 8> {
    certificates: &'a [Certificate<'a>],
    digest_algorithms: [Option<AlgorithmIdentifier<'static>>; MAX_SIGNERS],
    version: u8,
    detached: bool,
}

impl SignedDataStreamBuilder<'_> {
    /// A builder for up to 8 signers, with none yet, for a message that carries its
    /// content.
    pub fn new() -> Self {
        Self::new_bounded()
    }
}

impl<'a, const MAX_SIGNERS: usize> SignedDataStreamBuilder<'a, MAX_SIGNERS> {
    /// As [`new`](SignedDataStreamBuilder::new), for up to `MAX_SIGNERS` signers:
    /// `SignedDataStreamBuilder::<2>::new_bounded()`.
    pub fn new_bounded() -> Self {
        SignedDataStreamBuilder {
            certificates: &[],
            digest_algorithms: [const { None }; MAX_SIGNERS],
            version: 1,
            detached: false,
        }
    }

    /// Includes `certificates`, which follow the content, in the order given.
    pub fn with_certificates(mut self, certificates: &'a [Certificate<'a>]) -> Self {
        self.certificates = certificates;
        self
    }

    /// Leaves the content out of the message: an external signature (RFC 5652 Section
    /// 5.2), over content that is digested and not written.
    pub fn detached(mut self) -> Self {
        self.detached = true;
        self
    }

    /// Names a signer that [`SignedDataStreamWriter::signer_out`] will sign with: its
    /// identifier's form fixes the version and `signer` gives the digest algorithm.
    ///
    /// # Errors
    /// [`CmsError::Asn1`] with `CapacityExceeded` past `MAX_SIGNERS` distinct digest
    /// algorithms, and the signer's own if it has no digest algorithm.
    pub fn add_signer<S: ContentSigner>(
        &mut self,
        sid: &SignerIdentifier<'_>,
        signer: &S,
    ) -> Result<(), CmsError> {
        let digest_algorithm = signer.digest_algorithm_identifier()?;
        // Each distinct digest algorithm once (Section 5.1).
        if !self.digest_algorithms.iter().flatten().any(|a| *a == digest_algorithm) {
            let slot = self.digest_algorithms.iter_mut().find(|slot| slot.is_none());
            *slot.ok_or(Error::new(ErrorKind::CapacityExceeded, 0))? = Some(digest_algorithm);
        }
        if matches!(sid, SignerIdentifier::SubjectKeyIdentifier(_)) {
            self.version = 3;
        }
        Ok(())
    }

    /// The most [`start_out`](Self::start_out) writes.
    #[cfg(feature = "std")]
    pub(in crate::cms) fn start_len(&self) -> Result<usize, CmsError> {
        use crate::asn1::Encode;
        // The digest algorithms, and 64 for the fixed fields and the headers.
        let mut len = 64usize;
        for algorithm in self.digest_algorithms.iter().flatten() {
            len += algorithm.encoded_len()?;
        }
        Ok(len)
    }

    /// Writes the start of a BER `ContentInfo`, everything before the content, into the
    /// front of `out`, and returns its length with the writer for the rest.
    ///
    /// # Errors
    /// [`CmsError::Asn1`] with `InsufficientSize`; `out` is left zeroized.
    pub fn start_out(
        self,
        out: &mut [u8],
    ) -> Result<(usize, SignedDataStreamWriter<'a>), CmsError> {
        let mut digest_algorithms: [AlgorithmIdentifier<'static>; MAX_SIGNERS] =
            core::array::from_fn(|i| {
                let algorithm = self.digest_algorithms.get(i).and_then(Clone::clone);
                algorithm.unwrap_or(AlgorithmIdentifier::new(ID_DATA))
            });
        let count = self.digest_algorithms.iter().flatten().count();
        let digest_algorithms = digest_algorithms.get_mut(..count).unwrap_or_default();
        let len = zeroized_on_error(out, |out| {
            let mut sort_scratch = [0u8; 64];
            sort_der_set_of(digest_algorithms, &mut sort_scratch)?;
            let mut out = Out::new(out);
            // ContentInfo, its contentType, [0] EXPLICIT, SignedData.
            out.bytes(&[0x30, 0x80])?;
            out.value(&ID_SIGNED_DATA)?;
            out.bytes(&[0xa0, 0x80, 0x30, 0x80])?;
            out.value(&self.version)?;
            out.value(&SetOf::from_slice(digest_algorithms))?;
            if self.detached {
                let absent = EncapsulatedContentInfo { e_content_type: ID_DATA, e_content: None };
                out.value(&absent)?;
            } else {
                // EncapsulatedContentInfo, as far as eContent [0] EXPLICIT and its
                // constructed OCTET STRING.
                out.bytes(&[0x30, 0x80])?;
                out.value(&ID_DATA)?;
                out.bytes(&[0xa0, 0x80, 0x24, 0x80])?;
            }
            Ok::<_, CmsError>(out.len())
        })?;
        let state = if self.detached { State::AfterContent } else { State::Content };
        #[cfg(feature = "digest")]
        let digests = {
            let mut digests = ContentDigests::default();
            for algorithm in self.digest_algorithms.iter().flatten() {
                digests.add(&algorithm.algorithm);
            }
            digests
        };
        let writer = SignedDataStreamWriter {
            certificates: self.certificates,
            state,
            #[cfg(feature = "digest")]
            digests,
        };
        Ok((len, writer))
    }
}

impl<const MAX_SIGNERS: usize> Default for SignedDataStreamBuilder<'_, MAX_SIGNERS> {
    fn default() -> Self {
        Self::new_bounded()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Content,
    AfterContent,
    Signers,
}

/// Writes the content, the signers and the end of a signed-data message begun by
/// [`SignedDataStreamBuilder::start_out`].
///
/// With the `digest` feature the writer digests the content it is given under each
/// signer's algorithm, for [`signer_over_content_out`](Self::signer_over_content_out).
pub struct SignedDataStreamWriter<'a> {
    certificates: &'a [Certificate<'a>],
    state: State,
    #[cfg(feature = "digest")]
    digests: ContentDigests,
}

impl SignedDataStreamWriter<'_> {
    /// The most [`finish_out`](Self::finish_out) writes, for a message without
    /// certificates.
    pub const FINISH_LEN: usize = 16;

    /// Writes `content` as one segment into the front of `out`, which must hold
    /// [`SEGMENT_OVERHEAD`](crate::cms::SEGMENT_OVERHEAD) more than it, and returns the
    /// length written.
    ///
    /// # Errors
    /// [`CmsError::ContentNotDetached`] for a detached message or once a signer has
    /// been written, and [`CmsError::Asn1`] with `InsufficientSize`.
    pub fn update_out(&mut self, content: &[u8], out: &mut [u8]) -> Result<usize, CmsError> {
        if self.state != State::Content {
            return Err(CmsError::ContentNotDetached);
        }
        let mut out = Out::new(out);
        out.segment(|body| {
            let slot = body.get_mut(..content.len()).ok_or_else(|| insufficient(content.len()))?;
            slot.copy_from_slice(content);
            Ok::<_, CmsError>(content.len())
        })?;
        #[cfg(feature = "digest")]
        self.digests.do_update(content);
        Ok(out.len())
    }

    /// Digests `content` without writing it: the content of a detached message, which
    /// [`update_out`](Self::update_out) is not given.
    #[cfg(feature = "digest")]
    pub fn digest_content(&mut self, content: &[u8]) {
        self.digests.do_update(content);
    }

    /// [`signer_out`](Self::signer_out) over the digest the writer has kept of the
    /// content.
    ///
    /// # Errors
    /// [`CmsError::NoContentDigest`] if the writer kept none under the signer's digest
    /// algorithm, and as [`signer_out`](Self::signer_out).
    #[cfg(feature = "digest")]
    pub fn signer_over_content_out<S: ContentSigner>(
        &mut self,
        sid: &SignerIdentifier<'_>,
        signer: S,
        out: &mut [u8],
    ) -> Result<usize, CmsError> {
        let algorithm = signer.digest_algorithm_identifier()?;
        let mut digest = [0u8; MAX_DIGEST_LEN];
        let len = self
            .digests
            .digest_out(&algorithm.algorithm, &mut digest)
            .ok_or(CmsError::NoContentDigest)?;
        self.signer_out(sid, signer, digest.get(..len).unwrap_or(&[]), out)
    }

    /// The octets [`open_signers`](Self::open_signers) writes at most: nothing once the
    /// signers are open, and before that the end of the content, the certificates and
    /// their header, and the start of the signers.
    #[cfg(feature = "std")]
    fn open_signers_len(&self) -> Result<usize, CmsError> {
        if self.state == State::Signers {
            return Ok(0);
        }
        let mut len = 6 + 2;
        for certificate in self.certificates {
            len += crate::asn1::Encode::encoded_len(certificate)?;
        }
        Ok(len + 8)
    }

    /// A buffer length that serves [`signer_out`](Self::signer_out): what opens the
    /// signers, the `SignerInfo` twice over and the signature value's working space, with
    /// 256 for each copy of the attributes, the algorithm identifiers and the headers.
    #[cfg(feature = "std")]
    pub(in crate::cms) fn signer_len<S: ContentSigner>(
        &self,
        sid: &SignerIdentifier<'_>,
        signer: &S,
    ) -> Result<usize, CmsError> {
        let sid = crate::asn1::Encode::encoded_len(sid)?;
        Ok(self.open_signers_len()? + 2 * sid + 3 * signer.max_signature_value_len() + 512)
    }

    /// A buffer length that serves [`finish_out`](Self::finish_out).
    #[cfg(feature = "std")]
    pub(in crate::cms) fn finish_len(&self) -> Result<usize, CmsError> {
        Ok(self.open_signers_len()? + Self::FINISH_LEN)
    }

    /// Ends the content, and writes the certificates and the start of the signers.
    fn open_signers(&mut self, out: &mut Out<'_>) -> Result<(), CmsError> {
        if self.state == State::Content {
            // The OCTET STRING, eContent, EncapsulatedContentInfo.
            out.ends(3)?;
        }
        if self.state != State::Signers {
            if !self.certificates.is_empty() {
                // certificates [0] IMPLICIT, in the order given.
                let at = out.len();
                out.value(&SequenceOf::from_slice(self.certificates))?;
                out.retag(at, 0xa0);
            }
            out.bytes(&[0x31, 0x80])?;
            self.state = State::Signers;
        }
        Ok(())
    }

    /// Writes one signer's `SignerInfo` into the front of `out`, preceded, for the first,
    /// by the end of the content and the certificates, and returns the length. `digest`
    /// is the content's under the signer's digest algorithm, and `sid` and `signer` are
    /// as the builder was given.
    ///
    /// # Errors
    /// [`CmsError::Asn1`] with `InsufficientSize`, and the signer's own; `out` is left
    /// zeroized and the writer is not to be used further.
    pub fn signer_out<S: ContentSigner>(
        &mut self,
        sid: &SignerIdentifier<'_>,
        signer: S,
        digest: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CmsError> {
        zeroized_on_error(out, |out| {
            let mut out = Out::new(out);
            self.open_signers(&mut out)?;
            let (len, _, _) =
                encode_signer_info_over(&ID_DATA, digest, None, sid, signer, out.free())?;
            out.claim(len);
            Ok(out.len())
        })
    }

    /// Writes the end of the message into the front of `out` and returns the length:
    /// at most [`FINISH_LEN`](Self::FINISH_LEN) octets once a signer has been written.
    ///
    /// # Errors
    /// [`CmsError::Asn1`] with `InsufficientSize`.
    pub fn finish_out(mut self, out: &mut [u8]) -> Result<usize, CmsError> {
        let mut out = Out::new(out);
        self.open_signers(&mut out)?;
        // signerInfos, SignedData, [0], ContentInfo.
        out.ends(4)?;
        Ok(out.len())
    }
}

/// What a signed-data message has before its content: `SignedData`'s version and digest
/// algorithms and the content's type (RFC 5652 Section 5.1).
#[derive(Asn1, Clone, Debug)]
pub struct SignedDataHeader<'a> {
    /// The syntax version, which is not interpreted.
    #[asn1(constraint = "0..5")]
    pub version: u8,
    /// The digest algorithms of the signers: what the content is to be digested with as
    /// it is read.
    pub digest_algorithms: SetOf<'a, AlgorithmIdentifier<'a>>,
    /// The content's type.
    pub e_content_type: Oid<'a>,
}

/// What a signed-data message has after its content: the certificates, the CRLs and the
/// signers.
#[derive(Asn1, Clone, Debug)]
pub struct SignedDataTrailer<'a> {
    /// The certificates.
    #[asn1(implicit = 0)]
    pub certificates: Option<SetOf<'a, CertificateChoices<'a>>>,
    /// The CRLs.
    #[asn1(implicit = 1)]
    pub crls: Option<SetOf<'a, RevocationInfoChoice<'a>>>,
    /// The signers, each verified with
    /// [`SignerInfo::verify_digest`](crate::cms::SignerInfo::verify_digest).
    pub signer_infos: SetOf<'a, SignerInfo<'a>>,
}

impl<'a> SignedDataTrailer<'a> {
    /// The signers.
    pub fn signers(&self) -> SetOfIter<'a, SignerInfo<'a>> {
        self.signer_infos.iter()
    }

    /// The certificate `sid` names among the message's, as
    /// [`SignedData::find_certificate`](crate::cms::SignedData::find_certificate) finds it.
    ///
    /// # Errors
    /// [`CmsError::Asn1`] if a certificate or its extensions do not decode.
    pub fn find_certificate(
        &self,
        sid: &SignerIdentifier<'_>,
    ) -> Result<Option<Certificate<'a>>, CmsError> {
        crate::cms::signed_data::find_certificate(&self.certificates, sid)
    }
}

#[derive(Clone, Copy)]
enum Reading {
    /// The fields of `SignedData`, before `EncapsulatedContentInfo`.
    Fields,
    /// The fields of `EncapsulatedContentInfo`, before the content.
    Info,
    Content(Segments),
    /// What is left of `EncapsulatedContentInfo` after the content.
    AfterContent,
    /// The certificates, the CRLs and the signers.
    Tail,
    /// What follows `SignedData`.
    Closing,
}

/// Reads a signed-data message a piece at a time, BER or DER: [`step`](Self::step) is
/// given the input as it arrives and reports the header, then the content in pieces
/// (none for an external signature), then the end, when the trailer has the signers.
/// `scratch` holds the header and the trailer as encoded: the certificates are most of
/// it.
pub struct SignedDataStreamReader<'s> {
    scanner: Scanner<'s>,
    opening: Opening,
    state: Reading,
    header: (usize, usize),
    trailer: (usize, usize),
    #[cfg(feature = "digest")]
    digests: ContentDigests,
}

impl<'s> SignedDataStreamReader<'s> {
    /// A reader at the start of a message.
    pub fn new(scratch: &'s mut [u8]) -> Self {
        Self::over(Scratch::Fixed(scratch))
    }

    /// As [`new`](Self::new), with a scratch that is lengthened to what the message has
    /// around its content: an empty `Vec` will do. Nothing bounds that, so a message of
    /// unknown origin is better read over a slice.
    #[cfg(feature = "alloc")]
    pub fn new_vec_backed(scratch: &'s mut alloc::vec::Vec<u8>) -> Self {
        Self::over(Scratch::Growing(scratch))
    }

    fn over(scratch: Scratch<'s>) -> Self {
        SignedDataStreamReader {
            scanner: Scanner::new(scratch),
            opening: Opening::ContentInfo,
            state: Reading::Fields,
            header: (0, 0),
            trailer: (0, 0),
            #[cfg(feature = "digest")]
            digests: ContentDigests::default(),
        }
    }

    /// Reads on from `input`, as
    /// [`EnvelopedDataStreamReader::step`](crate::cms::EnvelopedDataStreamReader::step)
    /// does.
    ///
    /// # Errors
    /// [`CmsError::NotSignedData`] for another content type, [`CmsError::Asn1`] for a
    /// message that is not a signed-data one, is cut short, or has a header and trailer
    /// longer than the scratch (`InsufficientSize`).
    pub fn step<'a>(&mut self, input: &'a [u8], eof: bool) -> Result<StreamStep<'a>, CmsError> {
        let (opening, state) = (&mut self.opening, &mut self.state);
        let (header, trailer) = (&mut self.header, &mut self.trailer);
        let step = self.scanner.step(input, eof, |scanner, seen, raw| {
            if *opening != Opening::Open {
                opening.advance(scanner, &seen, raw, &ID_SIGNED_DATA, CmsError::NotSignedData)?;
                return Ok(None);
            }
            match (*state, seen) {
                (Reading::Fields, Seen::Start(tag, true, 3)) if tag == Tag::SEQUENCE => {
                    *state = Reading::Info;
                }
                (Reading::Fields, Seen::Start(_, _, 3)) => scanner.capture(raw, 3)?,
                // eContent [0] EXPLICIT, around the OCTET STRING.
                (Reading::Info, Seen::Start(tag, true, 4)) if tag == Tag::context(0) => {
                    *header = scanner.seal()?;
                    *state = Reading::Content(Segments::at(4));
                    return Ok(Some(StreamEvent::Header));
                }
                (Reading::Info, Seen::Start(_, _, 4)) => scanner.capture(raw, 4)?,
                (Reading::Fields | Reading::Info | Reading::Tail, Seen::Captured) => {}
                // No eContent: an external signature.
                (Reading::Info, Seen::Finish(3)) => {
                    *header = scanner.seal()?;
                    *state = Reading::Tail;
                    return Ok(Some(StreamEvent::Header));
                }
                (Reading::Content(segments), seen) => match segments.take(scanner, seen)? {
                    Piece::Framing => {}
                    Piece::Content(bytes) => return Ok(Some(StreamEvent::Content(bytes))),
                    Piece::End => *state = Reading::AfterContent,
                },
                (Reading::AfterContent, Seen::Finish(3)) => *state = Reading::Tail,
                (Reading::Tail, Seen::Start(_, _, 3)) => scanner.capture(raw, 3)?,
                (Reading::Tail, Seen::Finish(2)) => {
                    *trailer = scanner.seal()?;
                    *state = Reading::Closing;
                }
                (Reading::Closing, Seen::Finish(1)) => {}
                (Reading::Closing, Seen::Finish(0)) => scanner.finish(),
                _ => return Err(malformed(scanner.position())),
            }
            Ok(None)
        })?;
        // The content is digested as it passes, under each algorithm the header names.
        #[cfg(feature = "digest")]
        match step.event {
            StreamEvent::Header => {
                let header: SignedDataHeader<'_> =
                    decode_from_slice(self.scanner.sealed(self.header), &Config::BER)?;
                for algorithm in header.digest_algorithms.iter() {
                    self.digests.add(&algorithm?.algorithm);
                }
            }
            StreamEvent::Content(content) => self.digests.do_update(content),
            _ => {}
        }
        Ok(step)
    }

    /// Digests `content` held outside the message: a detached message's, of which
    /// [`step`](Self::step) reports none. Called once the header has been reported.
    #[cfg(feature = "digest")]
    pub fn digest_content(&mut self, content: &[u8]) {
        self.digests.do_update(content);
    }

    /// Verifies `signer`, one of the trailer's, over the content as it was read, once
    /// [`step`](Self::step) has reported the end: the checks of
    /// [`SignedData::verify_signer`](crate::cms::SignedData::verify_signer), with the
    /// digest the reader kept under the signer's algorithm, which the provider must
    /// accept for its key.
    ///
    /// # Errors
    /// [`CmsError::NoContentDigest`] if the reader kept no digest under the signer's
    /// algorithm, for which [`SignerInfo::verify_digest`] takes one the caller computed;
    /// [`CmsError::NoSignedAttributes`] for a signer whose signature is over the content
    /// itself; and those of [`SignerInfo::verify`].
    #[cfg(feature = "digest")]
    pub fn verify_signer<P: ContentVerifierProvider>(
        &self,
        signer: &SignerInfo<'_>,
        provider: &P,
    ) -> Result<(), CmsError> {
        let header = self.header()?;
        let mut kept = [0u8; MAX_DIGEST_LEN];
        let len = self
            .digests
            .digest_out(&signer.digest_algorithm.algorithm, &mut kept)
            .ok_or(CmsError::NoContentDigest)?;
        if signer.signed_attrs.is_none() {
            return Err(CmsError::NoSignedAttributes);
        }
        signer.verify_with(&header.e_content_type, &[], provider, |algorithm, out| {
            // The provider is asked for a digest, of nothing, so that it refuses an
            // algorithm it does not accept for its key, parameters included.
            signer.check_sha1_digest()?;
            provider.content_digest_out(algorithm, &[], out).map_err(digest_refused)?;
            out.fill(0);
            out.get_mut(..len).unwrap_or_default().copy_from_slice(kept.get(..len).unwrap_or(&[]));
            Ok(len)
        })
    }

    /// The header, once [`step`](Self::step) has reported it.
    ///
    /// # Errors
    /// [`CmsError::Asn1`] if what precedes the content is not a signed-data message's.
    pub fn header(&self) -> Result<SignedDataHeader<'_>, CmsError> {
        Ok(decode_from_slice(self.scanner.sealed(self.header), &Config::BER)?)
    }

    /// The trailer, once [`step`](Self::step) has reported the end.
    ///
    /// # Errors
    /// [`CmsError::Asn1`] if what follows the content is not a signed-data message's.
    pub fn trailer(&self) -> Result<SignedDataTrailer<'_>, CmsError> {
        Ok(decode_from_slice(self.scanner.sealed(self.trailer), &Config::BER)?)
    }
}
