//! The protection of the record layer (RFC 9846 Sections 5.2 to 5.4): a record sealed and
//! opened under a traffic key. See [`bouncycastle_core::hazmat`] for what the path means.
//!
//! A [`RecordSealer`] and a [`RecordOpener`] each hold one direction's AEAD key, its IV and
//! its sequence number; a key change is a new one. Both work on the caller's buffer, one
//! whole record at a time.
//!
//! # 🚨 Security Considerations 🚨
//!
//! The nonce of a record is the IV and the count of records sealed, so the key and IV are
//! to be one traffic secret's (`TrafficSecret::key_out` and `iv`) and given to one sealer
//! only: a second sealer under the same pair, or one made again after records were sent,
//! repeats nonces, which under AES-GCM and ChaCha20-Poly1305 gives up the plaintexts and
//! the authentication key. Nothing here checks either.
//!
//! A record that does not open ends the connection (`bad_record_mac`); an opener is not to
//! be handed another record after an error. The plaintext of a record that failed is
//! zeroized. The scan for the content type looks at every octet of the plaintext and
//! branches on none; what follows it, the clearing of the type and padding and whatever
//! the caller does with a content of the length returned, is not constant in the padding's
//! length.

use crate::TLSError;
use crate::record::{
    ContentType, HEADER_LEN, LEGACY_VERSION, MAX_FRAGMENT_LEN, RecordHeader, check_for_sending,
    split,
};
use bouncycastle_core::symmetric_key::{AEADInPlaceDecryptionKey, AEADInPlaceEncryptionKey};
use bouncycastle_utils::secret::Secret;

/// The length of the per-record nonce of the AEADs TLS 1.3 uses (Section 5.3).
pub const NONCE_LEN: usize = 12;

/// The length of their tag.
pub const TAG_LEN: usize = 16;

/// One direction's write state: the IV and the sequence number (Section 5.3). The number is
/// held as its bytes, so that the struct has alignment 1 and no padding, of its own or
/// after a key of alignment 4 in a [`RecordSealer`] or [`RecordOpener`]: padding is not
/// written when a value is made, and carries what its memory held before into every copy.
struct Sequence {
    iv: Secret<[u8; NONCE_LEN]>,
    number: [u8; 8],
}

/// The size of the field `_` borrows from an `S`, for an assertion that names every field.
// rustc 1.88 does not count a use from a `const _` item as one.
#[allow(dead_code)]
const fn field<S, T>(_: fn(&S) -> &T) -> usize {
    size_of::<T>()
}

const _: () = assert!(
    align_of::<Sequence>() == 1
        && size_of::<Sequence>() == field(|s: &Sequence| &s.iv) + field(|s: &Sequence| &s.number),
    "Sequence has padding"
);

impl Sequence {
    fn new(iv: &[u8; NONCE_LEN]) -> Self {
        let mut sequence = Sequence { iv: Secret::new(), number: [0; 8] };
        sequence.iv.copy_from_slice(iv);
        sequence
    }

    fn number(&self) -> u64 {
        u64::from_ne_bytes(self.number)
    }

    fn set_number(&mut self, number: u64) {
        self.number = number.to_ne_bytes();
    }

    /// The nonce of the next record: "The 64-bit record sequence number is encoded in
    /// network byte order and padded to the left with zeros to iv_length", then "XORed with
    /// either the static client_write_iv or server_write_iv".
    ///
    /// The last sequence number is not used, so that the count never wraps: "If a TLS
    /// implementation would need to wrap a sequence number, it MUST either rekey ... or
    /// terminate the connection".
    ///
    /// Written to `nonce`, which its caller wipes: the first nonce under a key is the IV.
    fn nonce(&self, nonce: &mut Secret<[u8; NONCE_LEN]>) -> Result<(), TLSError> {
        if self.number() == u64::MAX {
            return Err(TLSError::SequenceExhausted);
        }
        nonce.copy_from_slice(&*self.iv);
        for (byte, sequence) in nonce[NONCE_LEN - 8..].iter_mut().zip(self.number().to_be_bytes()) {
            *byte ^= sequence;
        }
        Ok(())
    }
}

/// The header of a protected record whose `encrypted_record` is `length` octets, which is
/// also the AEAD's additional data (Section 5.2).
fn protected_header(length: usize) -> [u8; HEADER_LEN] {
    let length = (length as u16).to_be_bytes();
    [
        ContentType::ApplicationData.to_u8(),
        LEGACY_VERSION[0],
        LEGACY_VERSION[1],
        length[0],
        length[1],
    ]
}

/// Protects the records one side sends under one traffic key.
pub struct RecordSealer<K> {
    key: K,
    sequence: Sequence,
}

impl<K> RecordSealer<K> {
    /// That this type has no padding of its own: `suite` evaluates it for each suite's key.
    // rustc 1.88 does not count a use from a `const _` item as one.
    #[allow(dead_code)]
    pub(crate) const NO_PADDING: () = assert!(
        size_of::<Self>() == field(|s: &Self| &s.key) + field(|s: &Self| &s.sequence),
        "a record's sealer or opener has padding"
    );

    /// A sealer under a traffic secret's key and IV (Section 7.3), at sequence number 0.
    /// The IV is copied, and the copy wiped when the sealer is dropped.
    pub fn new(key: K, iv: &[u8; NONCE_LEN]) -> Self {
        RecordSealer { key, sequence: Sequence::new(iv) }
    }

    /// The number of records sealed under the key, for the limit of Section 5.5.
    pub fn records_sealed(&self) -> u64 {
        self.sequence.number()
    }

    /// The length of the record [`seal_out`](Self::seal_out) writes for a content and a
    /// padding of the lengths.
    ///
    /// # Errors
    /// [`TLSError::InvalidForSending`] when content, type and padding are over 2^14 + 1
    /// octets: "the full encoded TLSInnerPlaintext MUST NOT exceed 2^14 + 1 octets"
    /// (Section 5.4).
    pub const fn seal_out_len(content_len: usize, padding_len: usize) -> Result<usize, TLSError> {
        match content_len.checked_add(padding_len) {
            Some(len) if len <= MAX_FRAGMENT_LEN => Ok(HEADER_LEN + len + 1 + TAG_LEN),
            _ => Err(TLSError::InvalidForSending("content and padding are over 2^14 octets")),
        }
    }

    /// Writes `content` to the front of `out` as one `TLSCiphertext` record of the type,
    /// followed by `padding_len` octets of zero padding (Section 5.4), and returns the
    /// record's length. The rest of `out` is zero.
    ///
    /// # Errors
    /// - [`TLSError::InvalidForSending`] for a `change_cipher_spec`, for an empty handshake
    ///   or alert record, and when content, type and padding are over 2^14 + 1 octets.
    /// - [`TLSError::OutputTooShort`].
    /// - [`TLSError::SequenceExhausted`] when the key has no sequence number left.
    /// - [`TLSError::RecordProtection`] if the AEAD refuses.
    ///
    /// After any of them `out` is all zero.
    pub fn seal_out<const KEY_LEN: usize>(
        &mut self,
        content_type: ContentType,
        content: &[u8],
        padding_len: usize,
        out: &mut [u8],
    ) -> Result<usize, TLSError>
    where
        K: AEADInPlaceEncryptionKey<KEY_LEN, NONCE_LEN, TAG_LEN>,
    {
        out.fill(0);
        if content_type == ContentType::ChangeCipherSpec {
            return Err(TLSError::InvalidForSending("a change_cipher_spec is never protected"));
        }
        check_for_sending(content_type, content.len())?;
        let required = Self::seal_out_len(content.len(), padding_len)?;
        let inner_len = required - HEADER_LEN - TAG_LEN;
        let out = out.get_mut(..required).ok_or(TLSError::OutputTooShort { required })?;
        let mut nonce = Secret::<[u8; NONCE_LEN]>::new();
        self.sequence.nonce(&mut nonce)?;

        let header = protected_header(inner_len + TAG_LEN);
        let (out_header, body) = out.split_at_mut(HEADER_LEN);
        let (inner, out_tag) = body.split_at_mut(inner_len);
        out_header.copy_from_slice(&header);
        // struct { opaque content[..]; ContentType type; uint8 zeros[..]; } TLSInnerPlaintext
        inner[..content.len()].copy_from_slice(content);
        inner[content.len()] = content_type.to_u8();
        // The padding is the zeros `out` was cleared to.

        match self.key.encrypt_detached_inplace_nonce(&nonce, &header, inner) {
            Ok((_, tag)) => {
                out_tag.copy_from_slice(&tag);
                self.sequence.set_number(self.sequence.number() + 1);
                Ok(required)
            }
            Err(_) => {
                out.fill(0);
                Err(TLSError::RecordProtection("the AEAD refused the record"))
            }
        }
    }
}

/// Opens the records one side receives under one traffic key.
pub struct RecordOpener<K> {
    key: K,
    sequence: Sequence,
}

impl<K> RecordOpener<K> {
    /// That this type has no padding of its own: `suite` evaluates it for each suite's key.
    // rustc 1.88 does not count a use from a `const _` item as one.
    #[allow(dead_code)]
    pub(crate) const NO_PADDING: () = assert!(
        size_of::<Self>() == field(|s: &Self| &s.key) + field(|s: &Self| &s.sequence),
        "a record's sealer or opener has padding"
    );

    /// An opener under a traffic secret's key and IV (Section 7.3), at sequence number 0.
    /// The IV is copied, and the copy wiped when the opener is dropped.
    pub fn new(key: K, iv: &[u8; NONCE_LEN]) -> Self {
        RecordOpener { key, sequence: Sequence::new(iv) }
    }

    /// The number of records opened under the key.
    pub fn records_opened(&self) -> u64 {
        self.sequence.number()
    }

    /// Opens `record`, one whole `TLSCiphertext` record, where it is, and returns the type
    /// of its content and the content's length; the content is then
    /// `record[HEADER_LEN..][..length]`, and what follows it in `record` is zero.
    ///
    /// Only a protected record is for this. One that may come in the clear while protected
    /// records are expected, a `change_cipher_spec` or an alert, is told by its header
    /// ([`RecordHeader::read`]) and taken to [`read_plaintext`](crate::record::read_plaintext)
    /// before this is tried: "this record may appear at a point at the handshake where the
    /// implementation is expecting protected records, and so it is necessary to detect
    /// this condition prior to attempting to deprotect the record" (Section 5).
    ///
    /// # Errors
    /// - [`TLSError::InvalidInput`] if `record` is not one whole record.
    /// - [`TLSError::UnexpectedMessage`] if its outer type is not `application_data`, if
    ///   the plaintext has no content type ("If a receiving implementation does not find a
    ///   non-zero octet in the cleartext"), names an unknown one or `change_cipher_spec`,
    ///   or is an empty handshake or alert record.
    /// - [`TLSError::RecordOverflow`] if the encrypted record is over 2^14 + 256 octets or
    ///   its plaintext over 2^14 + 1.
    /// - [`TLSError::BadRecordMAC`] if it does not open, or is shorter than a tag.
    /// - [`TLSError::SequenceExhausted`].
    ///
    /// After an error other than the first, what followed the header in `record` is zero.
    pub fn open_inplace<const KEY_LEN: usize>(
        &mut self,
        record: &mut [u8],
    ) -> Result<(ContentType, usize), TLSError>
    where
        K: AEADInPlaceDecryptionKey<KEY_LEN, NONCE_LEN, TAG_LEN>,
    {
        let (header, length) = split(record)?;
        let (aad, body) = record.split_at_mut(HEADER_LEN);
        let result = self.open_body(header, length, aad, body);
        if result.is_err() {
            body.fill(0);
        }
        result
    }

    fn open_body<const KEY_LEN: usize>(
        &mut self,
        header: RecordHeader,
        length: usize,
        aad: &[u8],
        body: &mut [u8],
    ) -> Result<(ContentType, usize), TLSError>
    where
        K: AEADInPlaceDecryptionKey<KEY_LEN, NONCE_LEN, TAG_LEN>,
    {
        // "The outer opaque_type field of a TLSCiphertext record is always set to the
        // value 23"; a protected change_cipher_spec is among what this refuses.
        if header.content_type != ContentType::ApplicationData {
            return Err(TLSError::UnexpectedMessage("a record that is not protected"));
        }
        // What cannot hold a tag cannot open.
        let inner_len = length.checked_sub(TAG_LEN).ok_or(TLSError::BadRecordMAC)?;
        let mut nonce = Secret::<[u8; NONCE_LEN]>::new();
        self.sequence.nonce(&mut nonce)?;
        let (inner, tag) = body.split_at_mut(inner_len);
        let tag: &[u8; TAG_LEN] = (&*tag).try_into().map_err(|_| TLSError::BadRecordMAC)?;
        self.key
            .decrypt_detached_inplace(&nonce, aad, inner, tag)
            .map_err(|_| TLSError::BadRecordMAC)?;
        self.sequence.set_number(self.sequence.number() + 1);
        if inner_len > MAX_FRAGMENT_LEN + 1 {
            return Err(TLSError::RecordOverflow);
        }

        // "the receiving implementation scans the field from the end toward the beginning
        // until it finds a non-zero octet. This non-zero octet is the content type"
        // (Section 5.4). Every octet is looked at and none is branched on.
        let mut type_at = 0usize;
        let mut type_octet = 0u8;
        for (i, &octet) in inner.iter().enumerate() {
            // All ones when the octet is not zero.
            let mask = 0u8.wrapping_sub((octet | octet.wrapping_neg()) >> 7);
            let wide = 0usize.wrapping_sub(usize::from(mask & 1));
            type_at = (type_at & !wide) | (i & wide);
            type_octet = (type_octet & !mask) | (octet & mask);
        }
        if type_octet == 0 {
            return Err(TLSError::UnexpectedMessage("a record with no content type"));
        }
        let content_type = ContentType::from_u8(type_octet)?;
        match content_type {
            ContentType::ChangeCipherSpec => {
                Err(TLSError::UnexpectedMessage("a protected change_cipher_spec"))
            }
            // "Implementations MUST NOT send Handshake and Alert records that have a
            // zero-length TLSInnerPlaintext.content; if such a message is received, the
            // receiving implementation MUST terminate the connection with an
            // "unexpected_message" alert."
            ContentType::Handshake | ContentType::Alert if type_at == 0 => {
                Err(TLSError::UnexpectedMessage("an empty handshake or alert record"))
            }
            _ => {
                // The type and the tag go, leaving the content alone in the buffer.
                body[type_at..].fill(0);
                Ok((content_type, type_at))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The nonce of Section 5.3, and the end of the sequence numbers, which no test can
    /// seal its way to.
    #[test]
    fn the_nonce_is_the_iv_xor_the_sequence_number() {
        let iv = [0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B];
        let mut sequence = Sequence::new(&iv);
        let mut nonce = Secret::<[u8; NONCE_LEN]>::new();
        assert_eq!(sequence.nonce(&mut nonce), Ok(()));
        assert_eq!(*nonce, iv);
        sequence.set_number(0x0102_0304_0506_0708);
        assert_eq!(sequence.nonce(&mut nonce), Ok(()));
        assert_eq!(
            *nonce,
            [0x10, 0x11, 0x12, 0x13, 0x15, 0x17, 0x15, 0x13, 0x1D, 0x1F, 0x1D, 0x13]
        );
        sequence.set_number(u64::MAX - 1);
        assert!(sequence.nonce(&mut nonce).is_ok());
        sequence.set_number(u64::MAX);
        assert_eq!(sequence.nonce(&mut nonce), Err(TLSError::SequenceExhausted));
    }

    struct NoKey;

    impl AEADInPlaceEncryptionKey<16, NONCE_LEN, TAG_LEN> for NoKey {
        fn encrypt_detached_inplace(
            &self,
            _: &mut dyn bouncycastle_core::traits::RNG,
            _: &[u8],
            _: &mut [u8],
        ) -> Result<
            ([u8; NONCE_LEN], usize, [u8; TAG_LEN]),
            bouncycastle_core::errors::SymmetricCipherError,
        > {
            unreachable!()
        }
        fn encrypt_detached_inplace_nonce(
            &self,
            _: &[u8; NONCE_LEN],
            _: &[u8],
            _: &mut [u8],
        ) -> Result<(usize, [u8; TAG_LEN]), bouncycastle_core::errors::SymmetricCipherError>
        {
            unreachable!()
        }
    }
    impl AEADInPlaceDecryptionKey<16, NONCE_LEN, TAG_LEN> for NoKey {
        fn decrypt_detached_inplace(
            &self,
            _: &[u8; NONCE_LEN],
            _: &[u8],
            _: &mut [u8],
            _: &[u8; TAG_LEN],
        ) -> Result<usize, bouncycastle_core::errors::SymmetricCipherError> {
            unreachable!()
        }
    }

    /// A sealer and an opener out of sequence numbers refuse, and write nothing.
    #[test]
    fn a_key_out_of_sequence_numbers_protects_nothing() {
        let mut sealer = RecordSealer::new(NoKey, &[0; NONCE_LEN]);
        sealer.sequence.set_number(u64::MAX);
        let mut out = [0u8; 64];
        assert_eq!(
            sealer.seal_out(ContentType::ApplicationData, b"data", 0, &mut out),
            Err(TLSError::SequenceExhausted)
        );
        assert_eq!(out, [0u8; 64]);
        let mut opener = RecordOpener::new(NoKey, &[0; NONCE_LEN]);
        opener.sequence.set_number(u64::MAX);
        let mut record =
            [23, 3, 3, 0, 17, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17];
        assert_eq!(opener.open_inplace(&mut record), Err(TLSError::SequenceExhausted));
        assert_eq!(record[HEADER_LEN..], [0u8; 17]);
    }
}
