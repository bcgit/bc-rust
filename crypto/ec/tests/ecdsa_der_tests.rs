//! Known-answer and malformed-input tests for [`bouncycastle_ec::ecdsa::der`].
//!
//! The known-answer `der` bytes below were computed independently in Python (not from this crate),
//! reproducing ITU-T X.690 §8.3/§10.1's rules directly: strip redundant leading zero bytes from
//! each magnitude, prepend a `0x00` pad byte if the remaining leading byte's high bit is set, then
//! wrap both `INTEGER` TLVs in a `SEQUENCE` TLV, using the short-form length under 128 and the
//! one-octet long form (`0x81 <len>`) at or above it. `random.seed(20260915)`.

use bouncycastle_core::errors::SignatureError;
use bouncycastle_ec::ecdsa::der::{decode, encode, max_len};

/// [`encode`] over `r` and `s` held apart, as the vectors below have them.
fn encode_rs(r: &[u8], s: &[u8], out: &mut [u8]) -> usize {
    encode(&[r, s].concat(), out).expect("a signature of two equal widths and room for it")
}

/// [`decode`] into `r_out` and `s_out` held apart, which are the same width.
fn decode_rs(bytes: &[u8], r_out: &mut [u8], s_out: &mut [u8]) -> Result<(), SignatureError> {
    let mut sig = vec![0xEEu8; r_out.len() + s_out.len()];
    let result = decode(bytes, &mut sig).map(|written| {
        assert_eq!(written, sig.len(), "decode reports the whole of its output");
    });
    let (r, s) = sig.split_at(r_out.len());
    r_out.copy_from_slice(r);
    s_out.copy_from_slice(s);
    result
}

fn round_trip(r: &[u8], s: &[u8], expected_der: &[u8]) {
    let mut out = vec![0u8; max_len(r.len())];
    let len = encode_rs(r, s, &mut out);
    assert_eq!(&out[..len], expected_der, "encode mismatch for r={r:x?} s={s:x?}");

    let mut r_out = vec![0u8; r.len()];
    let mut s_out = vec![0u8; s.len()];
    decode_rs(&out[..len], &mut r_out, &mut s_out).expect("decode must accept its own encoding");
    assert_eq!(r_out, r, "decoded r mismatch");
    assert_eq!(s_out, s, "decoded s mismatch");
}

#[test]
fn known_answer_p256_width_with_high_bit_leading_r() {
    let r: [u8; 32] = [
        0xb5, 0x69, 0x34, 0xaa, 0x08, 0xce, 0x96, 0x42, 0xe5, 0x51, 0x14, 0x1f, 0x3a, 0x4e, 0x63,
        0x80, 0x06, 0x8e, 0xfd, 0xe9, 0x54, 0xfb, 0x3d, 0xd9, 0x9b, 0x68, 0xa0, 0x81, 0x44, 0x98,
        0x38, 0x9e,
    ];
    let s: [u8; 32] = [
        0xee, 0x4c, 0x9a, 0x49, 0x52, 0x05, 0xaa, 0x3f, 0x4c, 0xaa, 0x6b, 0x21, 0x7b, 0x55, 0x4c,
        0x63, 0x9b, 0xfc, 0xbc, 0xd0, 0x8c, 0x0e, 0x9a, 0xca, 0x1d, 0x3b, 0x0d, 0x6c, 0x33, 0x66,
        0xba, 0x1b,
    ];
    let der: [u8; 72] = [
        0x30, 0x46, 0x02, 0x21, 0x00, 0xb5, 0x69, 0x34, 0xaa, 0x08, 0xce, 0x96, 0x42, 0xe5, 0x51,
        0x14, 0x1f, 0x3a, 0x4e, 0x63, 0x80, 0x06, 0x8e, 0xfd, 0xe9, 0x54, 0xfb, 0x3d, 0xd9, 0x9b,
        0x68, 0xa0, 0x81, 0x44, 0x98, 0x38, 0x9e, 0x02, 0x21, 0x00, 0xee, 0x4c, 0x9a, 0x49, 0x52,
        0x05, 0xaa, 0x3f, 0x4c, 0xaa, 0x6b, 0x21, 0x7b, 0x55, 0x4c, 0x63, 0x9b, 0xfc, 0xbc, 0xd0,
        0x8c, 0x0e, 0x9a, 0xca, 0x1d, 0x3b, 0x0d, 0x6c, 0x33, 0x66, 0xba, 0x1b,
    ];
    assert_eq!(max_len(32), 72);
    round_trip(&r, &s, &der);
}

#[test]
fn known_answer_p384_width() {
    let r: [u8; 48] = [
        0xda, 0xe6, 0x75, 0x8d, 0xde, 0xf4, 0xca, 0x42, 0x50, 0x9e, 0x3e, 0x99, 0x1b, 0x7b, 0x5d,
        0xde, 0x45, 0x33, 0x51, 0x75, 0x7a, 0xda, 0x92, 0xab, 0xff, 0x46, 0x9a, 0x00, 0x38, 0x12,
        0x9a, 0x83, 0x07, 0xcb, 0x61, 0x2c, 0xd9, 0x0e, 0xa2, 0xbf, 0xbe, 0x91, 0xf3, 0xa4, 0x01,
        0xaa, 0xa3, 0x36,
    ];
    let s: [u8; 48] = [
        0x66, 0xe4, 0x3d, 0xf2, 0x32, 0xf4, 0x70, 0x09, 0x57, 0x97, 0x67, 0x0f, 0x52, 0xcb, 0x5a,
        0xea, 0xd8, 0x65, 0x7c, 0x26, 0x41, 0xd1, 0x7a, 0x64, 0x75, 0x55, 0x7b, 0xbd, 0xe6, 0x48,
        0x8b, 0xd4, 0xdf, 0xe7, 0x75, 0x4c, 0xe5, 0xfb, 0xe6, 0xbf, 0x06, 0xd8, 0x2f, 0xd6, 0x95,
        0x0c, 0x5e, 0x6b,
    ];
    let der: [u8; 103] = [
        0x30, 0x65, 0x02, 0x31, 0x00, 0xda, 0xe6, 0x75, 0x8d, 0xde, 0xf4, 0xca, 0x42, 0x50, 0x9e,
        0x3e, 0x99, 0x1b, 0x7b, 0x5d, 0xde, 0x45, 0x33, 0x51, 0x75, 0x7a, 0xda, 0x92, 0xab, 0xff,
        0x46, 0x9a, 0x00, 0x38, 0x12, 0x9a, 0x83, 0x07, 0xcb, 0x61, 0x2c, 0xd9, 0x0e, 0xa2, 0xbf,
        0xbe, 0x91, 0xf3, 0xa4, 0x01, 0xaa, 0xa3, 0x36, 0x02, 0x30, 0x66, 0xe4, 0x3d, 0xf2, 0x32,
        0xf4, 0x70, 0x09, 0x57, 0x97, 0x67, 0x0f, 0x52, 0xcb, 0x5a, 0xea, 0xd8, 0x65, 0x7c, 0x26,
        0x41, 0xd1, 0x7a, 0x64, 0x75, 0x55, 0x7b, 0xbd, 0xe6, 0x48, 0x8b, 0xd4, 0xdf, 0xe7, 0x75,
        0x4c, 0xe5, 0xfb, 0xe6, 0xbf, 0x06, 0xd8, 0x2f, 0xd6, 0x95, 0x0c, 0x5e, 0x6b,
    ];
    assert_eq!(max_len(48), 104);
    round_trip(&r, &s, &der);
}

#[test]
fn known_answer_p521_width_needs_long_form_sequence_length() {
    let r: [u8; 66] = [
        0x98, 0x75, 0x61, 0x66, 0xf7, 0x56, 0x00, 0x55, 0x83, 0x14, 0x3a, 0x81, 0xc4, 0x2d, 0x75,
        0x24, 0x06, 0x41, 0x2c, 0xc4, 0x85, 0x64, 0x39, 0xec, 0xe1, 0x3d, 0x35, 0xc9, 0x75, 0x84,
        0xbf, 0x8e, 0x55, 0x30, 0x80, 0xa1, 0x80, 0x16, 0xf1, 0x1c, 0xfe, 0x73, 0xec, 0x3e, 0x55,
        0x64, 0xf6, 0x7d, 0xed, 0x41, 0xee, 0xce, 0x2b, 0xeb, 0xa2, 0xdc, 0x71, 0xf5, 0x50, 0x78,
        0x1d, 0x99, 0x57, 0x0d, 0x1d, 0x85,
    ];
    let s: [u8; 66] = [
        0xd6, 0xcb, 0x5a, 0xf0, 0xb8, 0x1b, 0x5c, 0xef, 0x92, 0x40, 0xdb, 0xd9, 0xce, 0xaf, 0x3e,
        0xd9, 0x86, 0x43, 0x0d, 0x12, 0xce, 0x9a, 0xda, 0x86, 0x61, 0xf4, 0xf7, 0x7b, 0x45, 0x69,
        0xc7, 0x4c, 0x2c, 0xd5, 0x20, 0xad, 0xb4, 0x6b, 0xec, 0x91, 0x60, 0x03, 0x8e, 0x33, 0x9b,
        0x16, 0x71, 0x00, 0xe2, 0xa0, 0xf8, 0xce, 0x2d, 0x13, 0xd1, 0xd0, 0x79, 0x07, 0x2f, 0xbf,
        0x3d, 0x2a, 0xb7, 0x27, 0x26, 0x18,
    ];
    let der: [u8; 141] = [
        0x30, 0x81, 0x8a, 0x02, 0x43, 0x00, 0x98, 0x75, 0x61, 0x66, 0xf7, 0x56, 0x00, 0x55, 0x83,
        0x14, 0x3a, 0x81, 0xc4, 0x2d, 0x75, 0x24, 0x06, 0x41, 0x2c, 0xc4, 0x85, 0x64, 0x39, 0xec,
        0xe1, 0x3d, 0x35, 0xc9, 0x75, 0x84, 0xbf, 0x8e, 0x55, 0x30, 0x80, 0xa1, 0x80, 0x16, 0xf1,
        0x1c, 0xfe, 0x73, 0xec, 0x3e, 0x55, 0x64, 0xf6, 0x7d, 0xed, 0x41, 0xee, 0xce, 0x2b, 0xeb,
        0xa2, 0xdc, 0x71, 0xf5, 0x50, 0x78, 0x1d, 0x99, 0x57, 0x0d, 0x1d, 0x85, 0x02, 0x43, 0x00,
        0xd6, 0xcb, 0x5a, 0xf0, 0xb8, 0x1b, 0x5c, 0xef, 0x92, 0x40, 0xdb, 0xd9, 0xce, 0xaf, 0x3e,
        0xd9, 0x86, 0x43, 0x0d, 0x12, 0xce, 0x9a, 0xda, 0x86, 0x61, 0xf4, 0xf7, 0x7b, 0x45, 0x69,
        0xc7, 0x4c, 0x2c, 0xd5, 0x20, 0xad, 0xb4, 0x6b, 0xec, 0x91, 0x60, 0x03, 0x8e, 0x33, 0x9b,
        0x16, 0x71, 0x00, 0xe2, 0xa0, 0xf8, 0xce, 0x2d, 0x13, 0xd1, 0xd0, 0x79, 0x07, 0x2f, 0xbf,
        0x3d, 0x2a, 0xb7, 0x27, 0x26, 0x18,
    ];
    assert_eq!(max_len(66), 141);
    round_trip(&r, &s, &der);
}

#[test]
fn known_answer_leading_zero_bytes_are_stripped() {
    let r: [u8; 32] = [
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0xdb, 0xf6, 0xe5, 0x8b,
        0xd9, 0x78, 0x0f, 0xc3, 0x9f, 0x02, 0x17, 0x24, 0xaa, 0x45, 0x1e, 0x83, 0xdf, 0x39, 0x7f,
        0xb5, 0xfd,
    ];
    let s: [u8; 32] = [
        0x19, 0x72, 0x06, 0x95, 0x3e, 0x09, 0x64, 0xbe, 0x7a, 0xe5, 0xe5, 0xc5, 0xb1, 0x87, 0x7d,
        0x19, 0xeb, 0xdb, 0xd8, 0x56, 0xbd, 0xee, 0x3f, 0xcf, 0xb7, 0x48, 0xa9, 0x47, 0x34, 0xfd,
        0x96, 0x5c,
    ];
    let der: [u8; 60] = [
        0x30, 0x3a, 0x02, 0x16, 0x05, 0xdb, 0xf6, 0xe5, 0x8b, 0xd9, 0x78, 0x0f, 0xc3, 0x9f, 0x02,
        0x17, 0x24, 0xaa, 0x45, 0x1e, 0x83, 0xdf, 0x39, 0x7f, 0xb5, 0xfd, 0x02, 0x20, 0x19, 0x72,
        0x06, 0x95, 0x3e, 0x09, 0x64, 0xbe, 0x7a, 0xe5, 0xe5, 0xc5, 0xb1, 0x87, 0x7d, 0x19, 0xeb,
        0xdb, 0xd8, 0x56, 0xbd, 0xee, 0x3f, 0xcf, 0xb7, 0x48, 0xa9, 0x47, 0x34, 0xfd, 0x96, 0x5c,
    ];
    round_trip(&r, &s, &der);
}

#[test]
fn known_answer_r_is_zero() {
    let r = [0u8; 32];
    let s: [u8; 32] = [
        0xad, 0x24, 0x8e, 0xb6, 0x65, 0xa3, 0x91, 0x5e, 0xd6, 0x06, 0x63, 0xdf, 0xd2, 0xf9, 0x87,
        0xad, 0x92, 0xc6, 0x34, 0xb1, 0x6f, 0x85, 0x5c, 0xe9, 0x19, 0xc4, 0xd6, 0x28, 0x7f, 0x33,
        0x88, 0xad,
    ];
    let der: [u8; 40] = [
        0x30, 0x26, 0x02, 0x01, 0x00, 0x02, 0x21, 0x00, 0xad, 0x24, 0x8e, 0xb6, 0x65, 0xa3, 0x91,
        0x5e, 0xd6, 0x06, 0x63, 0xdf, 0xd2, 0xf9, 0x87, 0xad, 0x92, 0xc6, 0x34, 0xb1, 0x6f, 0x85,
        0x5c, 0xe9, 0x19, 0xc4, 0xd6, 0x28, 0x7f, 0x33, 0x88, 0xad,
    ];
    round_trip(&r, &s, &der);
}

#[test]
fn max_len_boundary_at_the_short_to_long_form_transition() {
    // content_len = 2*(n+3); n=60 -> 126 (< 0x80, short-form header), n=61 -> 128 (>= 0x80,
    // long-form header). None of this crate's actual curve widths (32/48/66) land near this
    // boundary, so it needs a dedicated, curve-independent check.
    assert_eq!(max_len(60), 2 + 126);
    assert_eq!(max_len(61), 3 + 128);
}

#[test]
fn round_trip_at_the_sequence_content_length_128_boundary() {
    // r, s both 61 bytes with the high bit set (forcing a pad byte each): every INTEGER TLV is
    // 2 + 61 + 1 = 64 bytes, so the SEQUENCE content is exactly 128 bytes -- the smallest width at
    // which the SEQUENCE's own length must use the long form (0x81 0x80), per max_len's docs.
    let r = [0xffu8; 61];
    let s = [0xffu8; 61];
    let mut out = vec![0u8; max_len(61)];
    let len = encode_rs(&r, &s, &mut out);
    assert_eq!(len, 131);
    assert_eq!(
        &out[..3],
        &[0x30, 0x81, 0x80],
        "SEQUENCE length must use the long form at exactly 128"
    );

    let mut r_out = vec![0u8; 61];
    let mut s_out = vec![0u8; 61];
    decode_rs(&out[..len], &mut r_out, &mut s_out)
        .expect("must accept a minimal long-form length of exactly 128");
    assert_eq!(r_out, r);
    assert_eq!(s_out, s);
}

#[test]
fn decode_rejects_indefinite_length_even_when_the_rest_looks_like_a_valid_128_byte_body() {
    // Builds on the same 61-byte encoding as the test above: its SEQUENCE content is genuinely 128
    // valid bytes, so a decoder that mistreated the outer length octet 0x80 as "short form, value
    // 128" (instead of the indefinite-length marker DER forbids) would find a declared length that
    // matches the buffer and content that parses as two valid INTEGERs -- and wrongly accept it.
    // This is what makes the test discriminate the bug from a coincidental reject, unlike a buffer
    // where the trailing content doesn't line up.
    let r = [0xffu8; 61];
    let s = [0xffu8; 61];
    let mut out = vec![0u8; max_len(61)];
    let len = encode_rs(&r, &s, &mut out);
    assert_eq!(&out[..3], &[0x30, 0x81, 0x80]);

    let mut malformed = vec![0x30, 0x80];
    malformed.extend_from_slice(&out[3..len]);

    let mut r_out = vec![0xEEu8; 61];
    let mut s_out = vec![0xEEu8; 61];
    // The one error every malformed encoding gives, with both outputs left zeroized.
    assert!(matches!(
        decode_rs(&malformed, &mut r_out, &mut s_out),
        Err(SignatureError::DecodingError(_))
    ));
    assert!(r_out.iter().chain(s_out.iter()).all(|b| *b == 0));
}

/// An output that is not two equal widths is the caller's mistake, not the encoding's: both
/// integers of this signature would fit, and it is still refused, with the buffer zeroized.
#[test]
fn decode_refuses_an_output_that_is_not_two_widths_as_a_length_error() {
    let (_, _, der) = valid_der();
    let mut odd = [0xEEu8; 65];
    assert!(matches!(decode(&der, &mut odd), Err(SignatureError::LengthError(_))));
    assert_eq!(odd, [0u8; 65]);
    assert!(matches!(decode(&der, &mut []), Err(SignatureError::LengthError(_))));
}

#[test]
fn encode_refuses_a_signature_that_is_not_two_widths() {
    let mut out = [0xEEu8; 72];
    assert!(matches!(encode(&[7u8; 63], &mut out), Err(SignatureError::LengthError(_))));
    assert_eq!(out, [0u8; 72], "a refused call zeroizes its output buffer");
    out.fill(0xEE);
    assert!(matches!(encode(&[], &mut out), Err(SignatureError::LengthError(_))));
    assert_eq!(out, [0u8; 72]);
}

/// The encoding of this signature is 70 bytes, two short of `max_len(32)`: 70 are enough, and 69
/// are refused with nothing written.
#[test]
fn encode_needs_only_the_length_it_writes() {
    let (r, s, der) = valid_der();
    assert_eq!(der.len(), 70);
    let sig = [r, s].concat();
    let mut exact = [0xEEu8; 70];
    assert_eq!(encode(&sig, &mut exact), Ok(70));
    assert_eq!(exact[..], der[..]);
    let mut short = [0xEEu8; 69];
    assert!(matches!(encode(&sig, &mut short), Err(SignatureError::LengthError(_))));
    assert_eq!(short, [0u8; 69]);
    // One of the three header octets short, where the content needs the long-form length.
    let mut short = [0xEEu8; 130];
    assert!(matches!(encode(&[0xFFu8; 122], &mut short), Err(SignatureError::LengthError(_))));
    assert_eq!(short, [0u8; 130]);
}

/// The SEQUENCE's content is described by one length octet: 255 bytes is the most, which two
/// 124-byte integers with a pad byte each (2 * 127 = 254) fit and two of 125 (256) do not.
#[test]
fn encode_refuses_a_signature_wider_than_one_length_octet_describes() {
    let mut out = [0xEEu8; 300];
    assert_eq!(encode(&[0xFFu8; 248], &mut out), Ok(3 + 254));
    assert_eq!(out[..3], [0x30, 0x81, 0xFE]);
    assert!(matches!(encode(&[0xFFu8; 250], &mut out), Err(SignatureError::LengthError(_))));
    assert_eq!(out, [0u8; 300]);
    // Without the pad bytes the same widths give 2 * 127 = 254: the content decides, not the width.
    assert_eq!(encode(&[0x7Fu8; 250], &mut out), Ok(3 + 254));
    // Exactly 255: one integer with its pad byte (128) and one without (127).
    let at_bound = [[0xFFu8; 125], [0x7Fu8; 125]].concat();
    assert_eq!(encode(&at_bound, &mut out), Ok(3 + 255));
    assert_eq!(out[..3], [0x30, 0x81, 0xFF]);
}

/// An INTEGER whose own content reaches 128 bytes takes two length octets, which the SEQUENCE's
/// length and the room asked of `out` both count: 127 bytes of 0xFF need a pad byte, so `r` is
/// `02 81 80 00 FF..` (131 bytes), a zero `s` is `02 01 00`, and the whole is 137.
#[test]
fn encode_counts_an_integer_with_a_long_form_length() {
    let sig = [[0xFFu8; 127], [0x00u8; 127]].concat();
    let mut short = [0xEEu8; 136];
    assert!(matches!(encode(&sig, &mut short), Err(SignatureError::LengthError(_))));
    assert_eq!(short, [0u8; 136]);

    let mut out = [0xEEu8; 137];
    assert_eq!(encode(&sig, &mut out), Ok(137));
    assert_eq!(out[..8], [0x30, 0x81, 0x86, 0x02, 0x81, 0x80, 0x00, 0xFF]);
    assert_eq!(out[134..], [0x02, 0x01, 0x00]);
    let mut back = [0xEEu8; 254];
    assert_eq!(decode(&out, &mut back), Ok(254), "decode accepts encode's output");
    assert_eq!(back[..], sig[..]);

    // Two such integers, 131 and 129 bytes, are past what one length octet describes.
    let wide = [[0xFFu8; 127], [0x7Fu8; 127]].concat();
    let mut out = [0xEEu8; 300];
    assert!(matches!(encode(&wide, &mut out), Err(SignatureError::LengthError(_))));
}

/// A refusal after `r` was read leaves nothing of it behind: `s` here is negative.
#[test]
fn decode_zeroizes_r_when_s_is_refused() {
    let mut der = vec![0u8; max_len(32)];
    let len = encode_rs(&[7u8; 32], &[9u8; 32], &mut der);
    let (mut r_out, mut s_out) = ([0xEEu8; 32], [0xEEu8; 32]);
    // 30 44 02 20 r 02 20 s: the first content octet of `s` is at 38, and its top bit is the sign.
    assert_eq!((len, der[36], der[37]), (70, 0x02, 0x20));
    der[38] = 0x80;
    assert!(matches!(
        decode_rs(&der[..len], &mut r_out, &mut s_out),
        Err(SignatureError::DecodingError(_))
    ));
    assert!(r_out.iter().chain(s_out.iter()).all(|b| *b == 0));
}

fn valid_der() -> ([u8; 32], [u8; 32], Vec<u8>) {
    let r = [7u8; 32];
    let s = [9u8; 32];
    let mut out = vec![0u8; max_len(32)];
    let len = encode_rs(&r, &s, &mut out);
    out.truncate(len);
    (r, s, out)
}

#[test]
fn decode_rejects_trailing_bytes() {
    let (_, _, mut der) = valid_der();
    der.push(0x00);
    let mut r_out = [0u8; 32];
    let mut s_out = [0u8; 32];
    assert!(decode_rs(&der, &mut r_out, &mut s_out).is_err(), "must reject a trailing extra byte");
}

#[test]
fn decode_rejects_truncated_input() {
    let (_, _, der) = valid_der();
    let mut r_out = [0u8; 32];
    let mut s_out = [0u8; 32];
    for cut in 1..der.len() {
        assert!(
            decode_rs(&der[..cut], &mut r_out, &mut s_out).is_err(),
            "must reject truncation to {cut} bytes"
        );
    }
}

#[test]
fn decode_rejects_wrong_outer_tag() {
    let (_, _, mut der) = valid_der();
    der[0] = 0x31; // SET instead of SEQUENCE
    let mut r_out = [0u8; 32];
    let mut s_out = [0u8; 32];
    assert!(decode_rs(&der, &mut r_out, &mut s_out).is_err());
}

#[test]
fn decode_rejects_wrong_integer_tag() {
    let (_, _, mut der) = valid_der();
    der[2] = 0x03; // BIT STRING instead of INTEGER
    let mut r_out = [0u8; 32];
    let mut s_out = [0u8; 32];
    assert!(decode_rs(&der, &mut r_out, &mut s_out).is_err());
}

#[test]
fn decode_rejects_non_canonical_leading_zero_pad() {
    // r's INTEGER content is `00 07`: its high bit is not set (0x07), so the 0x00 pad byte in
    // front of it is redundant -- ITU-T X.690 §8.3.2 forbids exactly this.
    let malformed: [u8; 9] = [0x30, 0x07, 0x02, 0x02, 0x00, 0x07, 0x02, 0x01, 0x09];
    let mut r_out = [0u8; 1];
    let mut s_out = [0u8; 1];
    assert!(decode_rs(&malformed, &mut r_out, &mut s_out).is_err());
}

#[test]
fn decode_rejects_negative_integer() {
    // A lone 0x80 content byte has its high bit set with no 0x00 pad -- a negative two's-complement
    // value, which r/s can never legitimately be.
    let malformed: [u8; 7] = [0x30, 0x05, 0x02, 0x01, 0x80, 0x02, 0x00];
    let mut r_out = [0u8; 1];
    let mut s_out = [0u8; 1];
    // second INTEGER's content_len 0 also invalid (empty content), but the negative check on the
    // first INTEGER must reject before that's even reached.
    assert!(decode_rs(&malformed, &mut r_out, &mut s_out).is_err());
}

#[test]
fn decode_rejects_indefinite_length() {
    // 0x80 as the outer SEQUENCE's length octet is BER's indefinite-length form (X.690 §8.1.3.6),
    // not a definite length; DER (§10.1) requires the definite form.
    let der: [u8; 9] = [0x30, 0x80, 0x02, 0x01, 0x07, 0x02, 0x01, 0x09, 0x00];
    let mut r_out = [0u8; 1];
    let mut s_out = [0u8; 1];
    assert!(decode_rs(&der, &mut r_out, &mut s_out).is_err());
}

#[test]
fn decode_rejects_non_minimal_long_form_length() {
    // SEQUENCE content is 6 bytes (fits in the short form), but this encodes its length with the
    // long form anyway (0x81 0x06) -- ITU-T X.690 §10.1 requires the minimum number of octets.
    let malformed: [u8; 10] = [0x30, 0x81, 0x06, 0x02, 0x01, 0x07, 0x02, 0x01, 0x09, 0x00];
    let mut r_out = [0u8; 1];
    let mut s_out = [0u8; 1];
    assert!(decode_rs(&malformed, &mut r_out, &mut s_out).is_err());
}

#[test]
fn decode_rejects_integer_wider_than_output() {
    let (_, _, der) = valid_der();
    let mut r_out = [0u8; 16]; // r is actually 32 bytes wide
    let mut s_out = [0u8; 16];
    assert!(decode_rs(&der, &mut r_out, &mut s_out).is_err());
}

/// xorshift64* PRNG, fixed seed: same rationale as this crate's field-arithmetic property tests.
struct Xorshift64(u64);

impl Xorshift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_bytes(&mut self, n: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(n);
        while out.len() < n {
            out.extend_from_slice(&self.next_u64().to_le_bytes());
        }
        out.truncate(n);
        out
    }
}

#[test]
fn round_trips_over_many_pseudorandom_widths_and_values() {
    let mut rng = Xorshift64(0xD1CE5EED_D1CE5EEDu64);
    for &n in &[32usize, 48, 66] {
        for _ in 0..200 {
            let r = rng.next_bytes(n);
            let s = rng.next_bytes(n);
            let mut out = vec![0u8; max_len(n)];
            let len = encode_rs(&r, &s, &mut out);
            assert!(len <= max_len(n));

            let mut r_out = vec![0u8; n];
            let mut s_out = vec![0u8; n];
            decode_rs(&out[..len], &mut r_out, &mut s_out).expect("round trip must decode");
            assert_eq!(r_out, r);
            assert_eq!(s_out, s);

            // Any single flipped bit in a well-formed encoding must not silently decode to a
            // *different* valid-looking (r, s) pair with a truncated read -- either it's rejected,
            // or (rarely, e.g. a bit flip inside an unused zero-padding position that DER forbids
            // anyway) it still equals the original; check it's never a mismatched success.
            for bit_pos in [0usize, len.saturating_sub(1)] {
                let mut flipped = out[..len].to_vec();
                flipped[bit_pos] ^= 0xFF;
                let mut fr = vec![0u8; n];
                let mut fs = vec![0u8; n];
                if decode_rs(&flipped, &mut fr, &mut fs).is_ok() {
                    assert!(
                        fr != r || fs != s,
                        "corrupting byte {bit_pos} must not be silently ok"
                    );
                }
            }
        }
    }
}

#[test]
fn decode_rejects_empty_integer_content() {
    // X.690 §8.3.1: an INTEGER's content is one or more octets, so `02 00` is malformed on its own
    // (unlike `decode_rejects_negative_integer`, where the empty second INTEGER sits behind a
    // negative first one that is rejected before it is ever reached). The second INTEGER is
    // well-formed, so the empty first one is the only thing that can be rejecting this.
    let malformed: [u8; 7] = [0x30, 0x05, 0x02, 0x00, 0x02, 0x01, 0x09];
    let mut r_out = [0u8; 1];
    let mut s_out = [0u8; 1];
    assert!(decode_rs(&malformed, &mut r_out, &mut s_out).is_err());
}

#[test]
fn decode_rejects_sequence_content_not_exactly_filled_by_the_two_integers() {
    // The SEQUENCE's declared length matches the buffer (so this is neither truncation nor
    // trailing bytes after the SEQUENCE), and both INTEGERs are well-formed, but two more bytes
    // sit inside the SEQUENCE after them: `Ecdsa-Sig-Value` has exactly two components.
    let malformed: [u8; 10] = [0x30, 0x08, 0x02, 0x01, 0x07, 0x02, 0x01, 0x09, 0x05, 0x00];
    let mut r_out = [0u8; 1];
    let mut s_out = [0u8; 1];
    assert!(decode_rs(&malformed, &mut r_out, &mut s_out).is_err());
}
