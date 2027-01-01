//! The presentation-language reader and writer (RFC 9846 Section 3).

use bouncycastle_tls::TLSError;
use bouncycastle_tls::codec::{Prefix, Reader, Writer};
use bouncycastle_tls::connection::ConnectionBuffers;

fn cut_short<T: core::fmt::Debug>(result: Result<T, TLSError>) {
    assert!(matches!(result, Err(TLSError::Decode("a value is cut short"))), "{result:?}");
}

#[test]
fn integers_are_big_endian_and_bounded_by_the_data() {
    let data = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D];
    let mut reader = Reader::new(&data);
    assert_eq!(reader.u8(), Ok(0x01));
    assert_eq!(reader.u16(), Ok(0x0203));
    assert_eq!(reader.u24(), Ok(0x04_0506));
    assert_eq!(reader.u32(), Ok(0x0708_090A));
    assert_eq!(reader.rest(), [0x0B, 0x0C, 0x0D]);
    assert!(!reader.is_empty());
    assert_eq!(reader.finish(), Err(TLSError::Decode("data follows the end of a value")));
    // A read that does not fit takes nothing.
    cut_short(reader.u32());
    cut_short(reader.array::<4>());
    cut_short(reader.bytes(4));
    assert_eq!(reader.array::<2>(), Ok([0x0B, 0x0C]));
    assert_eq!(reader.bytes(1), Ok(&[0x0D][..]));
    assert_eq!(reader.bytes(0), Ok(&[][..]));
    assert!(reader.is_empty());
    assert_eq!(reader.finish(), Ok(()));
    cut_short(reader.u8());
    cut_short(reader.u16());
    cut_short(Reader::new(&[1, 2]).u24());
}

#[test]
fn vectors_are_read_under_their_bounds() {
    // opaque mandatory<300..400>, in the document's example, has a two-octet length.
    for (prefix, header) in
        [(Prefix::U8, &[3][..]), (Prefix::U16, &[0, 3]), (Prefix::U24, &[0, 0, 3])]
    {
        let data = [header, &[0xAA, 0xBB, 0xCC, 0xDD]].concat();
        let mut reader = Reader::new(&data);
        assert_eq!(reader.vector(prefix, 0..=3), Ok(&[0xAA, 0xBB, 0xCC][..]));
        assert_eq!(reader.rest(), [0xDD]);
        // A length outside the bounds, each way, and one past the data.
        let out_of_range = Err(TLSError::Decode("a vector's length is out of range"));
        assert_eq!(Reader::new(&data).vector(prefix, 4..=9), out_of_range);
        assert_eq!(Reader::new(&data).vector(prefix, 0..=2), out_of_range);
        assert_eq!(Reader::new(&data).vector(prefix, 3..=3), Ok(&[0xAA, 0xBB, 0xCC][..]));
        cut_short(Reader::new(&data[..data.len() - 2]).vector(prefix, 0..=3));
        cut_short(Reader::new(&header[..header.len() - 1]).vector(prefix, 0..=3));
        assert_eq!((prefix.width(), prefix.max()), (header.len(), (1 << (8 * header.len())) - 1));
    }
    // The length is all of the field's octets.
    let mut long = vec![0x01, 0x02, 0x03];
    long.resize(3 + 0x01_0203, 0x5A);
    assert_eq!(
        Reader::new(&long).vector(Prefix::U24, 0..=0xFF_FFFF).map(<[u8]>::len),
        Ok(0x01_0203)
    );
    assert_eq!(Reader::new(&long).vector(Prefix::U16, 0..=0xFFFF).map(<[u8]>::len), Ok(0x0102));
    assert_eq!(Reader::new(&[0, 0]).vector(Prefix::U16, 0..=9), Ok(&[][..]));
}

#[test]
fn what_is_written_is_what_is_read() {
    let mut out = [0xEEu8; 32];
    let mut writer = Writer::new(&mut out);
    assert!(writer.is_empty());
    writer.u8(0x01).unwrap();
    writer.u16(0x0203).unwrap();
    writer.u24(0x04_0506).unwrap();
    writer.u32(0x0708_090A).unwrap();
    writer.bytes(&[0x0B]).unwrap();
    assert_eq!(writer.u24(0x0100_0000), Err(TLSError::InvalidForSending("a uint24 is under 2^24")));
    writer.u24(0xFF_FFFF).unwrap();
    assert_eq!(writer.len(), 14);
    assert!(!writer.is_empty());
    assert_eq!(writer.written(), [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0xFF, 0xFF, 0xFF]);
    assert_eq!(writer.finish(), [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0xFF, 0xFF, 0xFF]);
    assert_eq!(out[14..], [0xEE; 18]);
}

#[test]
fn vectors_are_written_with_their_length_and_nest() {
    let mut out = [0xEEu8; 16];
    let mut writer = Writer::new(&mut out);
    writer
        .vector(Prefix::U16, 1..=100, |w| {
            w.u8(0x11)?;
            w.vector(Prefix::U8, 0..=255, |w| w.bytes(&[0x22, 0x33]))?;
            w.vector(Prefix::U24, 0..=10, |_| Ok(()))
        })
        .unwrap();
    assert_eq!(writer.written(), [0, 7, 0x11, 2, 0x22, 0x33, 0, 0, 0]);

    // Contents outside the bounds, each way, and an error of the contents' own, leave
    // the writer where it was.
    let out_of_range = Err(TLSError::InvalidForSending("a vector's length is out of range"));
    assert_eq!(writer.vector(Prefix::U8, 2..=4, |w| w.u8(1)), out_of_range);
    assert_eq!(writer.vector(Prefix::U8, 0..=1, |w| w.u16(1)), out_of_range);
    let failed = Err(TLSError::IllegalParameter("the contents' own"));
    assert_eq!(writer.vector(Prefix::U8, 0..=9, |w| w.u8(1).and(failed)), failed);
    assert_eq!(writer.len(), 9);
    // What does not fit says how much would.
    assert_eq!(
        writer.vector(Prefix::U16, 0..=9, |w| w.bytes(&[0; 6])),
        Err(TLSError::OutputTooShort { required: 17 })
    );
    assert_eq!(writer.len(), 9);
    writer.vector(Prefix::U16, 5..=5, |w| w.bytes(&[0x44; 5])).unwrap();
    assert_eq!(writer.finish()[9..], [0, 5, 0x44, 0x44, 0x44, 0x44, 0x44]);
    // No room for the length field itself.
    let mut none = [0u8; 2];
    let mut writer = Writer::new(&mut none);
    assert_eq!(
        writer.vector(Prefix::U24, 0..=9, |_| Ok(())),
        Err(TLSError::OutputTooShort { required: 3 })
    );
    assert_eq!(writer.u32(1), Err(TLSError::OutputTooShort { required: 4 }));
    assert!(writer.is_empty());

    // More than the field holds, whatever the bounds say; and a full field.
    let mut large = vec![0u8; 300];
    let mut writer = Writer::new(&mut large);
    assert_eq!(writer.vector(Prefix::U8, 0..=1000, |w| w.bytes(&[7; 256])), out_of_range);
    writer.vector(Prefix::U8, 0..=1000, |w| w.bytes(&[7; 255])).unwrap();
    assert_eq!(writer.written()[..2], [255, 7]);
    let mut reader = Reader::new(writer.written());
    assert_eq!(reader.vector(Prefix::U8, 0..=255), Ok(&[7u8; 255][..]));
    reader.finish().unwrap();
}

/// A codepoint this crate knows has its registry name, which is how it is shown; one it
/// does not is shown as its value.
#[test]
fn a_known_codepoint_is_shown_by_its_name() {
    use bouncycastle_tls::codepoint::{CipherSuite, NamedGroup, SignatureScheme};
    assert_eq!(CipherSuite::TLS_AES_256_GCM_SHA384.name(), Some("TLS_AES_256_GCM_SHA384"));
    assert_eq!(CipherSuite::TLS_SM4_CCM_SM3.name(), Some("TLS_SM4_CCM_SM3"));
    assert_eq!(CipherSuite(0x1304).name(), None);
    assert_eq!(format!("{:?}", CipherSuite::TLS_AES_128_GCM_SHA256), "TLS_AES_128_GCM_SHA256");
    assert_eq!(format!("{:?}", CipherSuite(0xC6)), "TLS_SM4_GCM_SM3");
    assert_eq!(format!("{:?}", CipherSuite(0x1304)), "CipherSuite(0x1304)");
    assert_eq!(NamedGroup::X25519MLKEM768.name(), Some("X25519MLKEM768"));
    assert_eq!(NamedGroup::CURVE_SM2.name(), Some("curveSM2"));
    assert_eq!(NamedGroup(0x0019).name(), None);
    assert_eq!(format!("{:?}", NamedGroup::MLKEM768), "mlkem768");
    assert_eq!(format!("{:?}", NamedGroup(0x19)), "NamedGroup(0x0019)");
    assert_eq!(SignatureScheme::ECDSA_SECP256R1_SHA256.name(), Some("ecdsa_secp256r1_sha256"));
    assert_eq!(SignatureScheme::SM2SIG_SM3.name(), Some("sm2sig_sm3"));
    assert_eq!(SignatureScheme::MLDSA87.name(), Some("mldsa87"));
    assert_eq!(SignatureScheme(0x0907).name(), None);
    assert_eq!(format!("{:?}", SignatureScheme::ED448), "ed448");
    assert_eq!(format!("{:?}", SignatureScheme(0x0907)), "SignatureScheme(0x0907)");
}

/// Every code point this crate names: its name and its value are the registry's (RFC 9846
/// Appendices B.3.1.3, B.3.1.4 and B.4, RFC 8998 Section 2, RFC 10024 Section 7.1,
/// draft-ietf-tls-mlkem-11 Section 4.1 and draft-ietf-tls-mldsa-06 Section 3), it is
/// shown by the name, and it converts to and from the value.
#[test]
fn every_named_codepoint_has_its_registry_name_and_value() {
    use bouncycastle_tls::codepoint::{CipherSuite, NamedGroup, SignatureScheme};
    let suites = [
        (CipherSuite::TLS_AES_128_GCM_SHA256, "TLS_AES_128_GCM_SHA256", 0x1301),
        (CipherSuite::TLS_AES_256_GCM_SHA384, "TLS_AES_256_GCM_SHA384", 0x1302),
        (CipherSuite::TLS_CHACHA20_POLY1305_SHA256, "TLS_CHACHA20_POLY1305_SHA256", 0x1303),
        (CipherSuite::TLS_SM4_GCM_SM3, "TLS_SM4_GCM_SM3", 0x00C6),
        (CipherSuite::TLS_SM4_CCM_SM3, "TLS_SM4_CCM_SM3", 0x00C7),
    ];
    for (suite, name, value) in suites {
        assert_eq!((suite.name(), format!("{suite:?}")), (Some(name), name.to_string()));
        assert_eq!((u16::from(suite), CipherSuite::from(value)), (value, suite));
    }
    let groups = [
        (NamedGroup::SECP256R1, "secp256r1", 0x0017),
        (NamedGroup::SECP384R1, "secp384r1", 0x0018),
        (NamedGroup::X25519, "x25519", 0x001D),
        (NamedGroup::CURVE_SM2, "curveSM2", 41),
        (NamedGroup::X25519MLKEM768, "X25519MLKEM768", 4588),
        (NamedGroup::MLKEM512, "mlkem512", 0x0200),
        (NamedGroup::MLKEM768, "mlkem768", 0x0201),
        (NamedGroup::MLKEM1024, "mlkem1024", 0x0202),
    ];
    for (group, name, value) in groups {
        assert_eq!((group.name(), format!("{group:?}")), (Some(name), name.to_string()));
        assert_eq!((u16::from(group), NamedGroup::from(value)), (value, group));
    }
    let schemes = [
        (SignatureScheme::RSA_PKCS1_SHA256, "rsa_pkcs1_sha256", 0x0401),
        (SignatureScheme::RSA_PKCS1_SHA384, "rsa_pkcs1_sha384", 0x0501),
        (SignatureScheme::RSA_PKCS1_SHA512, "rsa_pkcs1_sha512", 0x0601),
        (SignatureScheme::ECDSA_SECP256R1_SHA256, "ecdsa_secp256r1_sha256", 0x0403),
        (SignatureScheme::ECDSA_SECP384R1_SHA384, "ecdsa_secp384r1_sha384", 0x0503),
        (SignatureScheme::ECDSA_SECP521R1_SHA512, "ecdsa_secp521r1_sha512", 0x0603),
        (SignatureScheme::RSA_PSS_RSAE_SHA256, "rsa_pss_rsae_sha256", 0x0804),
        (SignatureScheme::RSA_PSS_RSAE_SHA384, "rsa_pss_rsae_sha384", 0x0805),
        (SignatureScheme::RSA_PSS_RSAE_SHA512, "rsa_pss_rsae_sha512", 0x0806),
        (SignatureScheme::ED25519, "ed25519", 0x0807),
        (SignatureScheme::ED448, "ed448", 0x0808),
        (SignatureScheme::RSA_PSS_PSS_SHA256, "rsa_pss_pss_sha256", 0x0809),
        (SignatureScheme::RSA_PSS_PSS_SHA384, "rsa_pss_pss_sha384", 0x080A),
        (SignatureScheme::RSA_PSS_PSS_SHA512, "rsa_pss_pss_sha512", 0x080B),
        (SignatureScheme::RSA_PKCS1_SHA1, "rsa_pkcs1_sha1", 0x0201),
        (SignatureScheme::ECDSA_SHA1, "ecdsa_sha1", 0x0203),
        (SignatureScheme::SM2SIG_SM3, "sm2sig_sm3", 0x0708),
        (SignatureScheme::MLDSA44, "mldsa44", 0x0904),
        (SignatureScheme::MLDSA65, "mldsa65", 0x0905),
        (SignatureScheme::MLDSA87, "mldsa87", 0x0906),
    ];
    for (scheme, name, value) in schemes {
        assert_eq!((scheme.name(), format!("{scheme:?}")), (Some(name), name.to_string()));
        assert_eq!((u16::from(scheme), SignatureScheme::from(value)), (value, scheme));
    }
}

/// `Debug` of what holds a caller's buffer gives its lengths, and neither what was written nor what
/// was there before.
#[test]
fn debug_shows_no_octet_of_a_buffer() {
    let mut buffer = [0xAB; 8];
    let mut writer = Writer::new(&mut buffer);
    writer.bytes(&[0xCD; 3]).unwrap();
    assert_eq!(format!("{writer:?}"), "Writer(<3 of 8 octets>)");

    let mut reader = Reader::new(&[0xAB; 6]);
    reader.u8().unwrap();
    assert_eq!(format!("{reader:?}"), "Reader(<5 octets left>)");

    let (mut incoming, mut outgoing, mut handshake) = ([0xAB; 5], [0xAB; 6], [0xAB; 7]);
    let buffers = ConnectionBuffers {
        incoming: &mut incoming,
        outgoing: &mut outgoing,
        handshake: &mut handshake,
    };
    assert_eq!(format!("{buffers:?}"), "ConnectionBuffers(<5, 6 and 7 octets>)");
}
