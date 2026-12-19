//! The handshake messages and their extensions: what each accepts at both ends of its
//! ranges, what each refuses and with which alert, and what is carried without being
//! known. The traces of RFC 8448 are in `handshake_trace_tests.rs`.

use bouncycastle_core::traits::Hash;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_tls::TLSError;
use bouncycastle_tls::alert::AlertDescription;
use bouncycastle_tls::codec::Writer;
use bouncycastle_tls::codepoint::{
    CipherSuite, ExtensionType, HandshakeType, NamedGroup, ProtocolVersion, SignatureScheme,
};
use bouncycastle_tls::handshake::extensions::{
    Extensions, ExtensionsWriter, KeyShareEntry, MAX_UNLISTED_EXTENSIONS, MessageKind, PskIdentity,
    PskKeyExchangeMode,
};
use bouncycastle_tls::handshake::messages::{
    Certificate, CertificateRequest, CertificateVerify, ClientHello, Downgrade,
    EncryptedExtensions, Finished, HELLO_RETRY_REQUEST_RANDOM, KeyUpdate, NewSessionTicket,
    ServerHello,
};
use bouncycastle_tls::handshake::{
    HEADER_LEN, Handshake, MAX_BODY_LEN, Next, RawMessage, next_message,
};

use MessageKind::{
    Certificate as CT, CertificateRequest as CR, ClientHello as CH, EncryptedExtensions as EE,
    HelloRetryRequest as HRR, NewSessionTicket as NST, ServerHello as SH,
};

const KINDS: [MessageKind; 7] = [CH, SH, HRR, EE, CR, CT, NST];
const RANDOM: [u8; 32] = [0x5A; 32];
const SUITES: [CipherSuite; 1] = [CipherSuite::TLS_AES_128_GCM_SHA256];

/// An extension this crate does not know, to make up a ClientHello's eight octets of
/// extensions.
const FILLER: ExtensionType = ExtensionType(0xFF01);

type Extend<'f> = &'f dyn Fn(&mut ExtensionsWriter<'_, '_>) -> Result<(), TLSError>;

/// Writes with `write` into a buffer that holds the largest message.
fn encode(
    write: impl FnOnce(&mut Writer<'_>) -> Result<(), TLSError>,
) -> Result<Vec<u8>, TLSError> {
    let mut buffer = vec![0u8; HEADER_LEN + (1 << 17)];
    let mut out = Writer::new(&mut buffer);
    write(&mut out)?;
    Ok(out.written().to_vec())
}

/// A message of `kind` with the extensions `extend` writes, after what the message needs
/// to be read as its kind when `baseline` is set: a ClientHello's eight octets, a server
/// hello's `supported_versions`, a CertificateRequest's `signature_algorithms`.
fn message(kind: MessageKind, baseline: bool, extend: Extend<'_>) -> Result<Vec<u8>, TLSError> {
    encode(|out| match kind {
        CH => ClientHello::write(out, &RANDOM, &[], SUITES, |e| {
            if baseline {
                e.raw(FILLER, &[0; 4])?;
            }
            extend(e)
        }),
        SH | HRR => {
            let random = if kind == HRR { &HELLO_RETRY_REQUEST_RANDOM } else { &RANDOM };
            ServerHello::write(out, random, &[], SUITES[0], |e| {
                if baseline {
                    e.selected_version(ProtocolVersion::TLS_1_3)?;
                }
                extend(e)
            })
        }
        EE => EncryptedExtensions::write(out, extend),
        CR => CertificateRequest::write(out, &[], |e| {
            if baseline {
                e.signature_algorithms([SignatureScheme::ED25519])?;
            }
            extend(e)
        }),
        CT => Certificate::write(out, &[], |list| list.entry(&[0x30, 0x00], extend)),
        NST => NewSessionTicket::write(out, 30, 7, &[], &[1], extend),
    })
}

fn framed(encoded: &[u8]) -> RawMessage<'_> {
    match next_message(encoded, MAX_BODY_LEN).unwrap() {
        Next::Message { message, rest } => {
            assert!(rest.is_empty());
            message
        }
        Next::Incomplete { needed } => panic!("{needed} octets short"),
    }
}

/// The extensions of a decoded message; of a Certificate, its first entry's.
fn extensions_of<'a>(message: &Handshake<'a>) -> Extensions<'a> {
    match message {
        Handshake::ClientHello(m) => m.extensions,
        Handshake::ServerHello(m) => m.extensions,
        Handshake::EncryptedExtensions(m) => m.extensions,
        Handshake::CertificateRequest(m) => m.extensions,
        Handshake::Certificate(m) => m.entries().next().unwrap().extensions,
        Handshake::NewSessionTicket(m) => m.extensions,
        other => panic!("{other:?} has no extensions"),
    }
}

/// Whether a message of `kind` with the extensions `extend` writes decodes.
fn accepts(kind: MessageKind, baseline: bool, extend: Extend<'_>) -> Result<(), TLSError> {
    let encoded = message(kind, baseline, extend).unwrap();
    let decoded = Handshake::decode(framed(&encoded))?;
    assert_eq!(extensions_of(&decoded).message(), kind);
    Ok(())
}

/// Whether a message of `kind` whose one extension, beside the baseline, is `data` under
/// `extension_type` decodes.
fn accepts_raw(
    kind: MessageKind,
    extension_type: ExtensionType,
    data: &[u8],
) -> Result<(), TLSError> {
    accepts(kind, true, &|e| e.raw(extension_type, data))
}

/// Decodes a message of `kind` with `extend`'s extensions and hands them to `read`.
fn read(kind: MessageKind, extend: Extend<'_>, read: impl FnOnce(Extensions<'_>)) {
    let encoded = message(kind, true, extend).unwrap();
    read(extensions_of(&Handshake::decode(framed(&encoded)).unwrap()));
}

fn decode_error(result: Result<(), TLSError>) {
    assert!(matches!(result, Err(TLSError::Decode(_))), "{result:?}");
}

fn illegal_parameter(result: Result<(), TLSError>) {
    assert!(matches!(result, Err(TLSError::IllegalParameter(_))), "{result:?}");
}

/// A vector's encoding: its length in `width` octets, then `contents`.
fn vector(width: usize, contents: &[u8]) -> Vec<u8> {
    let mut out = contents.len().to_be_bytes()[size_of::<usize>() - width..].to_vec();
    out.extend_from_slice(contents);
    out
}

/// Data an extension of a type is well formed with in a message of a kind.
fn sample(extension_type: ExtensionType, kind: MessageKind) -> Vec<u8> {
    match (extension_type, kind) {
        (ExtensionType::SERVER_NAME, CH) => vec![0, 4, 0, 0, 1, b'a'],
        (ExtensionType::SUPPORTED_VERSIONS, CH) => vec![2, 3, 4],
        (ExtensionType::SUPPORTED_VERSIONS, _) => vec![3, 4],
        (ExtensionType::SIGNATURE_ALGORITHMS | ExtensionType::SIGNATURE_ALGORITHMS_CERT, _) => {
            vec![0, 2, 4, 3]
        }
        (ExtensionType::SUPPORTED_GROUPS, _) => vec![0, 2, 0, 0x1D],
        (ExtensionType::KEY_SHARE, CH) => vec![0, 0],
        (ExtensionType::KEY_SHARE, SH) => vec![0, 0x1D, 0, 1, 0xAA],
        (ExtensionType::KEY_SHARE, _) => vec![0, 0x17],
        (ExtensionType::COOKIE, _) => vec![0, 1, 0xAA],
        (ExtensionType::CERTIFICATE_AUTHORITIES, _) => vec![0, 4, 0, 2, 0x30, 0],
        (ExtensionType::APPLICATION_LAYER_PROTOCOL_NEGOTIATION, _) => vec![0, 3, 2, b'h', b'2'],
        (ExtensionType::RECORD_SIZE_LIMIT, _) => vec![0x40, 0],
        (ExtensionType::EARLY_DATA, NST) => vec![0, 0, 4, 0],
        (ExtensionType::PRE_SHARED_KEY, SH) => vec![0, 0],
        (ExtensionType::PRE_SHARED_KEY, CH) => offered_psks(&[(&[0xAA], 0)], &[&[0xBB; 32]]),
        (ExtensionType::PSK_KEY_EXCHANGE_MODES, CH) => vec![1, 1],
        _ => Vec::new(),
    }
}

/// The table of RFC 9846 Section 4.3, and the "TLS 1.3" column of the IANA registry for
/// `max_fragment_length`, `signed_certificate_timestamp` and `record_size_limit`.
const TABLE: [(ExtensionType, &[MessageKind]); 23] = [
    (ExtensionType::SERVER_NAME, &[CH, EE, CR]),
    (ExtensionType::MAX_FRAGMENT_LENGTH, &[CH, EE]),
    (ExtensionType::STATUS_REQUEST, &[CH, CR, CT]),
    (ExtensionType::SUPPORTED_GROUPS, &[CH, EE]),
    (ExtensionType::SIGNATURE_ALGORITHMS, &[CH, CR]),
    (ExtensionType::USE_SRTP, &[CH, EE]),
    (ExtensionType::HEARTBEAT, &[CH, EE]),
    (ExtensionType::APPLICATION_LAYER_PROTOCOL_NEGOTIATION, &[CH, EE]),
    (ExtensionType::SIGNED_CERTIFICATE_TIMESTAMP, &[CH, CR, CT]),
    (ExtensionType::CLIENT_CERTIFICATE_TYPE, &[CH, EE]),
    (ExtensionType::SERVER_CERTIFICATE_TYPE, &[CH, EE]),
    (ExtensionType::PADDING, &[CH]),
    (ExtensionType::KEY_SHARE, &[CH, SH, HRR]),
    (ExtensionType::PRE_SHARED_KEY, &[CH, SH]),
    (ExtensionType::PSK_KEY_EXCHANGE_MODES, &[CH]),
    (ExtensionType::EARLY_DATA, &[CH, EE, NST]),
    (ExtensionType::COOKIE, &[CH, HRR]),
    (ExtensionType::SUPPORTED_VERSIONS, &[CH, SH, HRR]),
    (ExtensionType::CERTIFICATE_AUTHORITIES, &[CH, CR]),
    (ExtensionType::OID_FILTERS, &[CR]),
    (ExtensionType::POST_HANDSHAKE_AUTH, &[CH]),
    (ExtensionType::SIGNATURE_ALGORITHMS_CERT, &[CH, CR]),
    (ExtensionType::RECORD_SIZE_LIMIT, &[CH, EE]),
];

#[test]
fn an_extension_is_accepted_only_in_the_messages_it_is_for() {
    for (extension_type, messages) in TABLE {
        for kind in KINDS {
            // The baseline is left out where the extension in hand is the baseline's.
            let baseline = !matches!(
                (extension_type, kind),
                (ExtensionType::SUPPORTED_VERSIONS, SH | HRR)
                    | (ExtensionType::SIGNATURE_ALGORITHMS, CR)
            );
            let data = sample(extension_type, kind);
            let result = accepts(kind, baseline, &|e| e.raw(extension_type, &data));
            if messages.contains(&kind) {
                assert_eq!(result, Ok(()), "{extension_type:?} in {kind:?}");
            } else {
                assert_eq!(
                    result,
                    Err(TLSError::IllegalParameter("an extension in a message it is not for")),
                    "{extension_type:?} in {kind:?}"
                );
            }
        }
    }
}

/// GREASE values and others this crate does not know: an extension of such a type is
/// kept in every message, a server's included, where whether it answers one that was sent
/// is for whoever knows what was sent; `types` is what that is checked over.
#[test]
fn an_extension_that_is_not_known_is_kept_in_every_message() {
    for extension_type in [ExtensionType(0x0A0A), ExtensionType(0xFF02), ExtensionType(35)] {
        for kind in KINDS {
            assert_eq!(
                accepts_raw(kind, extension_type, &[1, 2, 3]),
                Ok(()),
                "{extension_type:?} in {kind:?}"
            );
            read(kind, &|e| e.raw(extension_type, &[1, 2, 3]), |extensions| {
                assert_eq!(extensions.get(extension_type), Some(&[1, 2, 3][..]));
                assert!(!extensions.contains(ExtensionType(0x1A1A)));
                assert_eq!(extensions.types().last(), Some(extension_type));
                assert_eq!(extensions.types().count(), extensions.iter().count());
            });
        }
    }
    // The types are given in the order sent, for a response to be held to its requests.
    read(
        EE,
        &|e| {
            e.raw(ExtensionType(0xFF02), &[])?;
            e.alpn_protocols([&b"h2"[..]])?;
            e.raw(ExtensionType(0x0A0A), &[9])
        },
        |extensions| {
            assert!(extensions.types().eq([
                ExtensionType(0xFF02),
                ExtensionType::APPLICATION_LAYER_PROTOCOL_NEGOTIATION,
                ExtensionType(0x0A0A),
            ]));
        },
    );
    // One this crate knows is still held to its messages.
    illegal_parameter(accepts_raw(EE, ExtensionType::COOKIE, &[0, 1, 0xAA]));
}

#[test]
fn an_extension_comes_once() {
    for kind in KINDS {
        for (extension_type, messages) in TABLE {
            // The baseline of these two kinds is itself one of the type.
            let baseline = matches!(
                (extension_type, kind),
                (ExtensionType::SUPPORTED_VERSIONS, SH | HRR)
                    | (ExtensionType::SIGNATURE_ALGORITHMS, CR)
            );
            if !messages.contains(&kind) {
                continue;
            }
            let data = sample(extension_type, kind);
            let once = accepts(kind, true, &|e| {
                if baseline { Ok(()) } else { e.raw(extension_type, &data) }
            });
            assert_eq!(once, Ok(()), "{extension_type:?} in {kind:?}");
            // The first pre_shared_key of two in a ClientHello is one that is not last,
            // which the writer does not write.
            if extension_type == ExtensionType::PRE_SHARED_KEY && kind == CH {
                let twice = client_hello_of(&[
                    (ExtensionType::SUPPORTED_VERSIONS, &[2, 3, 4]),
                    (extension_type, &data),
                    (extension_type, &data),
                ]);
                illegal_parameter(Handshake::decode(framed(&twice)).map(drop));
                continue;
            }
            let twice = accepts(kind, true, &|e| {
                e.raw(extension_type, &data)?;
                if baseline { Ok(()) } else { e.raw(extension_type, &data) }
            });
            assert_eq!(
                twice,
                Err(TLSError::IllegalParameter("two extensions of one type")),
                "{extension_type:?} in {kind:?}"
            );
        }
    }
}

/// A repeat is found whatever the type: below 64 by its bit, and from 64 up among the
/// types the block has held, in every kind of message.
#[test]
fn an_extension_this_crate_does_not_know_comes_once_too() {
    let repeated = Err(TLSError::IllegalParameter("two extensions of one type"));
    for kind in KINDS {
        for extension_type in [63, 64, 64 + 13, 127, 128, 0x0A0A, 0xFF02, 0xFFFF] {
            let extension_type = ExtensionType(extension_type);
            // Another type with the same low six bits, which a mask taken modulo 64 would
            // take for the first.
            let other = match extension_type.0 {
                low @ ..128 => ExtensionType(low + 256),
                high => ExtensionType(high ^ 64),
            };
            let twice = accepts(kind, true, &|e| {
                e.raw(extension_type, &[])?;
                e.raw(other, &[])?;
                e.raw(extension_type, &[1])
            });
            assert_eq!(twice, repeated, "{extension_type:?} in {kind:?}");
            let once = accepts(kind, true, &|e| {
                e.raw(extension_type, &[])?;
                e.raw(other, &[])
            });
            assert_eq!(once, Ok(()), "{extension_type:?} in {kind:?}");
        }
    }
    assert_eq!(TLSError::IllegalParameter("").alert(), Some(AlertDescription::IllegalParameter));
}

/// A block holds as many extensions of the types 64 and over as the repeats are looked for
/// among, and one more is over the limit; the types below 64 are not counted.
#[test]
fn a_block_holds_64_extensions_of_the_types_64_and_over() {
    // The baseline of a ClientHello is one such extension.
    let fill = |kind: MessageKind, count: u16, last: Option<u16>| {
        let baseline = u16::from(kind == CH);
        accepts(kind, true, &|e| {
            for i in 0..count - baseline {
                e.raw(ExtensionType(0x4000 + i), &[])?;
            }
            // Types below 64 take none of the room.
            if kind == CH {
                e.raw(ExtensionType::PADDING, &[])?;
                e.raw(ExtensionType(63), &[])?;
            }
            last.map_or(Ok(()), |last| e.raw(ExtensionType(last), &[]))
        })
    };
    assert_eq!(MAX_UNLISTED_EXTENSIONS, 64);
    for kind in KINDS {
        assert_eq!(fill(kind, 64, None), Ok(()), "{kind:?}");
        assert_eq!(fill(kind, 63, Some(0x7000)), Ok(()), "{kind:?}");
        // A repeat of the first and of the last of 64 is found before the room runs out.
        let repeated = Err(TLSError::IllegalParameter("two extensions of one type"));
        let first = if kind == CH { FILLER.0 } else { 0x4000 };
        let last = if kind == CH { 0x4000 + 62 } else { 0x4000 + 63 };
        assert_eq!(fill(kind, 64, Some(first)), repeated, "{kind:?}");
        assert_eq!(fill(kind, 64, Some(last)), repeated, "{kind:?}");
        let over = fill(kind, 64, Some(0x7000));
        assert_eq!(
            over,
            Err(TLSError::LimitExceeded("over 64 extensions of the types 64 and over")),
            "{kind:?}"
        );
        assert_eq!(over.unwrap_err().alert(), Some(AlertDescription::InternalError));
        assert_eq!(fill(kind, 65, None), over, "{kind:?}");
    }
}

/// RFC 8449 Section 5: a client that receives both `max_fragment_length` and
/// `record_size_limit` ends the handshake; a server ignores the former.
#[test]
fn max_fragment_length_and_record_size_limit_do_not_come_together_from_a_server() {
    let mfl = ExtensionType::MAX_FRAGMENT_LENGTH;
    for first in [true, false] {
        let both = |kind| {
            accepts(kind, true, &|e| {
                if first {
                    e.raw(mfl, &[1])?;
                }
                e.record_size_limit(1024)?;
                if first { Ok(()) } else { e.raw(mfl, &[1]) }
            })
        };
        assert_eq!(
            both(EE),
            Err(TLSError::IllegalParameter("max_fragment_length and record_size_limit together"))
        );
        assert_eq!(both(CH), Ok(()));
    }
    assert_eq!(accepts_raw(EE, mfl, &[1]), Ok(()));
    assert_eq!(accepts(EE, true, &|e| e.record_size_limit(1024)), Ok(()));
}

/// The extensions whose whole data is a fixed length: `early_data` is `Empty` in a
/// ClientHello and EncryptedExtensions and a `uint32` in a NewSessionTicket (Section
/// 4.3.10), a ServerHello's `pre_shared_key` is a `uint16` (Section 4.3.11), and a
/// ClientHello's `post_handshake_auth` is empty.
#[test]
fn early_data_and_a_selected_identity_are_of_their_length() {
    let early_data = ExtensionType::EARLY_DATA;
    for kind in [CH, EE] {
        assert_eq!(accepts_raw(kind, early_data, &[]), Ok(()));
        decode_error(accepts_raw(kind, early_data, &[0]));
        decode_error(accepts_raw(kind, early_data, &[0, 0, 4, 0]));
    }
    assert_eq!(accepts_raw(NST, early_data, &[0, 0, 4, 0]), Ok(()));
    assert_eq!(accepts_raw(NST, early_data, &[0xFF; 4]), Ok(()));
    for wrong in [&[][..], &[0, 0, 4], &[0, 0, 4, 0, 0]] {
        decode_error(accepts_raw(NST, early_data, wrong));
    }
    let psk = ExtensionType::PRE_SHARED_KEY;
    assert_eq!(accepts_raw(SH, psk, &[0, 0]), Ok(()));
    assert_eq!(accepts_raw(SH, psk, &[0xFF, 0xFF]), Ok(()));
    for wrong in [&[][..], &[0], &[0, 0, 0]] {
        decode_error(accepts_raw(SH, psk, wrong));
    }
    // `struct {} PostHandshakeAuth` (Section 4.3.6).
    let post_handshake_auth = ExtensionType::POST_HANDSHAKE_AUTH;
    assert_eq!(accepts_raw(CH, post_handshake_auth, &[]), Ok(()));
    decode_error(accepts_raw(CH, post_handshake_auth, &[0]));
}

/// The `extension_data` of a ClientHello's `pre_shared_key`: `OfferedPsks` of identities,
/// each with its `obfuscated_ticket_age`, and of binders.
fn offered_psks(identities: &[(&[u8], u32)], binders: &[&[u8]]) -> Vec<u8> {
    let identities: Vec<u8> = identities
        .iter()
        .flat_map(|(identity, age)| [vector(2, identity), age.to_be_bytes().to_vec()].concat())
        .collect();
    let binders: Vec<u8> = binders.iter().flat_map(|binder| vector(1, binder)).collect();
    [vector(2, &identities), vector(2, &binders)].concat()
}

/// A ClientHello whose block of extensions is `extensions`, each a type and its data,
/// written without the writer's checks.
fn client_hello_of(extensions: &[(ExtensionType, &[u8])]) -> Vec<u8> {
    let block: Vec<u8> = extensions
        .iter()
        .flat_map(|(extension_type, data)| {
            [extension_type.0.to_be_bytes().to_vec(), vector(2, data)].concat()
        })
        .collect();
    let body = client_hello_body(&[], &[0x13, 0x01], &[0], Some(&block));
    [vec![1], vector(3, &body)].concat()
}

#[test]
fn pre_shared_key_is_the_last_extension_of_a_client_hello() {
    let psk = ExtensionType::PRE_SHARED_KEY;
    let data = sample(psk, CH);
    assert_eq!(accepts(CH, true, &|e| e.raw(psk, &data)), Ok(()));
    let versions = (ExtensionType::SUPPORTED_VERSIONS, &[2, 3, 4][..]);
    let padding = (ExtensionType::PADDING, &[][..]);
    let decode = |encoded: &[u8]| Handshake::decode(framed(encoded)).map(drop);
    assert_eq!(decode(&client_hello_of(&[versions, padding, (psk, &data)])), Ok(()));
    for not_last in [
        client_hello_of(&[versions, (psk, &data), padding]),
        client_hello_of(&[(psk, &data), versions]),
        client_hello_of(&[(psk, &data), versions, padding]),
    ] {
        let error = decode(&not_last).unwrap_err();
        assert_eq!(error, TLSError::IllegalParameter("pre_shared_key is not the last extension"));
        assert_eq!(error.alert(), Some(AlertDescription::IllegalParameter));
    }
    // And none can be written after it, by its own method or as it comes.
    let identity = PskIdentity { identity: &[0xAA], obfuscated_ticket_age: 0 };
    let after: [Extend<'_>; 4] = [
        &|e| e.raw(ExtensionType::PADDING, &[]),
        &|e| e.raw(FILLER, &[]),
        &|e| e.supported_versions([ProtocolVersion::TLS_1_3]),
        &|e| e.psk_key_exchange_modes([PskKeyExchangeMode::PSK_DHE_KE]),
    ];
    for after in after {
        for typed in [true, false] {
            let written = message(CH, true, &|e| {
                if typed {
                    e.pre_shared_key([identity], [&[0xBB; 32][..]])?;
                } else {
                    e.raw(psk, &data)?;
                }
                after(e)
            });
            assert_eq!(
                written,
                Err(TLSError::InvalidForSending("an extension after pre_shared_key"))
            );
        }
    }
    // "but can appear anywhere in the ServerHello extensions block".
    assert_eq!(
        accepts(SH, false, &|e| {
            e.raw(psk, &[0, 0])?;
            e.selected_version(ProtocolVersion::TLS_1_3)
        }),
        Ok(())
    );
}

/// `PskKeyExchangeMode ke_modes<1..255>` (Section 4.3.9), in a ClientHello alone.
#[test]
fn psk_key_exchange_modes() {
    let modes = ExtensionType::PSK_KEY_EXCHANGE_MODES;
    let (ke, dhe_ke) = (PskKeyExchangeMode::PSK_KE, PskKeyExchangeMode::PSK_DHE_KE);
    read(CH, &|e| e.psk_key_exchange_modes([dhe_ke]), |extensions| {
        assert_eq!(extensions.get(modes), Some(&[1, 1][..]));
        let read = extensions.psk_key_exchange_modes().unwrap();
        assert_eq!(read.iter().collect::<Vec<_>>(), [dhe_ke]);
        assert!(read.contains(dhe_ke) && !read.contains(ke));
        assert_eq!(extensions.offered_psks(), None);
    });
    // A mode this crate does not know is carried.
    let other = PskKeyExchangeMode(0x7F);
    read(CH, &|e| e.psk_key_exchange_modes([other, ke, dhe_ke]), |extensions| {
        let read = extensions.psk_key_exchange_modes().unwrap();
        assert_eq!(read.iter().collect::<Vec<_>>(), [other, ke, dhe_ke]);
        assert!(read.contains(ke) && read.contains(other));
    });
    assert_eq!(accepts_raw(CH, modes, &vector(1, &[0; 255])), Ok(()));
    for wrong in [&[][..], &[0], &[1], &[2, 1], &[1, 1, 0], &[0, 1, 1]] {
        decode_error(accepts_raw(CH, modes, wrong));
    }
    let none: [PskKeyExchangeMode; 0] = [];
    let written = message(CH, true, &|e| e.psk_key_exchange_modes(none));
    assert!(matches!(written, Err(TLSError::InvalidForSending(_))), "{written:?}");
    let written = message(CH, true, &|e| e.psk_key_exchange_modes([ke; 256]));
    assert!(matches!(written, Err(TLSError::InvalidForSending(_))), "{written:?}");
    // "The server MUST NOT send a "psk_key_exchange_modes" extension."
    for kind in [SH, HRR, EE, CR, CT, NST] {
        illegal_parameter(accepts_raw(kind, modes, &[1, 1]));
    }
}

/// `OfferedPsks` (Section 4.3.11): identities and a binder for each.
#[test]
fn offered_psks_are_identities_and_a_binder_for_each() {
    let psk = ExtensionType::PRE_SHARED_KEY;
    let ticket = [0x11u8; 300];
    let first = PskIdentity { identity: &ticket, obfuscated_ticket_age: 0xFAD6_AACB };
    let second = PskIdentity { identity: &[0x22], obfuscated_ticket_age: 0 };
    let (short, long) = ([0x33u8; 32], [0x44u8; 48]);
    read(CH, &|e| e.pre_shared_key([first, second], [&short[..], &long[..]]), |extensions| {
        let data = extensions.get(psk).unwrap();
        assert_eq!(data, offered_psks(&[(&ticket, 0xFAD6_AACB), (&[0x22], 0)], &[&short, &long]));
        let offered = extensions.offered_psks().unwrap();
        assert_eq!(offered.identities().collect::<Vec<_>>(), [first, second]);
        assert_eq!(offered.binders().collect::<Vec<_>>(), [&short[..], &long[..]]);
        // The binders' field: its length, and each binder's with it.
        assert_eq!(offered.binders_len(), 2 + (1 + 32) + (1 + 48));
        assert!(
            data.ends_with(&[vec![0, 82, 32], short.to_vec(), vec![48], long.to_vec()].concat())
        );
        assert_eq!(extensions.selected_identity(), None);
    });

    // The bounds of each vector: `identity<1..2^16-1>` in `identities<7..2^16-1>`, and
    // `PskBinderEntry<32..255>` in `binders<33..2^16-1>`.
    let binder = [0x33u8; 32];
    let accepted = |data: &[u8]| accepts_raw(CH, psk, data);
    assert_eq!(accepted(&offered_psks(&[(&[1], 0)], &[&binder])), Ok(()));
    assert_eq!(accepted(&offered_psks(&[(&[1], 0)], &[&[0x33; 255]])), Ok(()));
    assert_eq!(accepted(&offered_psks(&[(&[1; 0xFF00], 0)], &[&binder])), Ok(()));
    decode_error(accepted(&offered_psks(&[(&[], 0)], &[&binder])));
    decode_error(accepted(&offered_psks(&[], &[&binder])));
    decode_error(accepted(&offered_psks(&[(&[1], 0)], &[&binder[..31]])));
    decode_error(accepted(&offered_psks(&[(&[1], 0)], &[])));
    // A binder under 32 octets, in a list that is long enough.
    decode_error(accepted(&offered_psks(&[(&[1], 0), (&[2], 0)], &[&binder, &binder[..31]])));
    decode_error(accepted(&offered_psks(&[(&[1], 0), (&[2], 0)], &[&binder, &[]])));
    decode_error(accepted(&[]));
    // What is left over, in the extension and in each vector.
    let whole = offered_psks(&[(&[1], 0)], &[&binder]);
    decode_error(accepted(&[whole.clone(), vec![0]].concat()));
    decode_error(accepted(&whole[..whole.len() - 1]));
    let cut_age = [vector(2, &[0, 1, 1, 0, 0, 0]), vector(2, &vector(1, &binder))].concat();
    decode_error(accepted(&cut_age));
    let cut_binder = [vector(2, &[0, 1, 1, 0, 0, 0, 0]), vector(2, &[&[33][..], &binder].concat())];
    decode_error(accepted(&cut_binder.concat()));

    // "one for each value in the identities list": another number is illegal_parameter.
    let uneven = [
        offered_psks(&[(&[1], 0), (&[2], 0)], &[&binder]),
        offered_psks(&[(&[1], 0)], &[&binder, &binder]),
    ];
    for data in uneven {
        assert_eq!(
            accepted(&data),
            Err(TLSError::IllegalParameter("the binders are not one for each identity"))
        );
    }
    for (identities, binders) in
        [(vec![first, second], vec![&binder[..]]), (vec![first], vec![&binder[..]; 2])]
    {
        let written = message(CH, true, &|e| e.pre_shared_key(identities.clone(), binders.clone()));
        assert_eq!(
            written,
            Err(TLSError::InvalidForSending("the binders are not one for each identity"))
        );
    }
    // What does not fit its field is not written.
    let empty = PskIdentity { identity: &[], obfuscated_ticket_age: 0 };
    for (identities, binders) in [
        (vec![empty], vec![&binder[..]]),
        (vec![first], vec![&binder[..31]]),
        (vec![first], vec![&[0u8; 256][..]]),
        (vec![], vec![]),
    ] {
        let written = message(CH, true, &|e| e.pre_shared_key(identities.clone(), binders.clone()));
        assert!(matches!(written, Err(TLSError::InvalidForSending(_))), "{written:?}");
    }
}

/// A ServerHello's `selected_identity`, and a ticket's `max_early_data_size`.
#[test]
fn a_selected_identity_and_a_tickets_early_data_size_are_read() {
    read(SH, &|e| e.selected_identity(0x0102), |extensions| {
        assert_eq!(extensions.get(ExtensionType::PRE_SHARED_KEY), Some(&[1, 2][..]));
        assert_eq!(extensions.selected_identity(), Some(0x0102));
        assert_eq!(extensions.offered_psks(), None);
    });
    // In a ServerHello it "can appear anywhere", and extensions follow it.
    read(
        SH,
        &|e| {
            e.selected_identity(0)?;
            e.raw(FILLER, &[])
        },
        |extensions| assert_eq!(extensions.selected_identity(), Some(0)),
    );
    read(NST, &|e| e.raw(ExtensionType::EARLY_DATA, &[0, 0, 4, 0]), |extensions| {
        assert_eq!(extensions.max_early_data_size(), Some(0x400));
    });
    read(NST, &|_| Ok(()), |extensions| assert_eq!(extensions.max_early_data_size(), None));
    read(EE, &|e| e.raw(ExtensionType::EARLY_DATA, &[]), |extensions| {
        assert_eq!(extensions.max_early_data_size(), None);
    });
}

#[test]
fn supported_versions() {
    let ty = ExtensionType::SUPPORTED_VERSIONS;
    // `ProtocolVersion versions<2..254>`.
    decode_error(accepts_raw(CH, ty, &[]));
    decode_error(accepts_raw(CH, ty, &[0]));
    decode_error(accepts_raw(CH, ty, &[1, 3]));
    decode_error(accepts_raw(CH, ty, &[3, 3, 4, 3]));
    decode_error(accepts_raw(CH, ty, &[2, 3, 4, 0]));
    decode_error(accepts_raw(CH, ty, &[4, 3, 4]));
    assert_eq!(accepts_raw(CH, ty, &[2, 3, 3]), Ok(()));
    assert_eq!(accepts_raw(CH, ty, &vector(1, &[3; 254])), Ok(()));
    decode_error(accepts_raw(CH, ty, &vector(1, &[3; 255])));
    // `ProtocolVersion selected_version`.
    for random in [RANDOM, HELLO_RETRY_REQUEST_RANDOM] {
        let decode = |extensions: &[u8]| {
            ServerHello::decode(&server_hello_body(&random, &[], 0, Some(extensions))).map(drop)
        };
        decode_error(decode(&[0, 43, 0, 1, 3]));
        decode_error(decode(&[0, 43, 0, 3, 3, 4, 0]));
        assert_eq!(decode(&[0, 43, 0, 2, 3, 4]), Ok(()));
    }

    let grease = ProtocolVersion(0x7A7A);
    read(CH, &|e| e.supported_versions([grease, ProtocolVersion::TLS_1_3]), |extensions| {
        let versions = extensions.supported_versions().unwrap();
        assert!(versions.iter().eq([grease, ProtocolVersion::TLS_1_3]));
        assert!(!versions.is_empty());
    });
    read(HRR, &|_| Ok(()), |extensions| {
        assert_eq!(extensions.selected_version(), Some(ProtocolVersion::TLS_1_3));
    });

    let none: [ProtocolVersion; 0] = [];
    let invalid = Err(TLSError::InvalidForSending("a vector's length is out of range"));
    assert_eq!(message(CH, true, &|e| e.supported_versions(none)), invalid);
    assert_eq!(message(CH, true, &|e| e.supported_versions([grease; 128])), invalid);
    assert!(message(CH, true, &|e| e.supported_versions([grease; 127])).is_ok());
}

#[test]
fn signature_algorithms() {
    for ty in [ExtensionType::SIGNATURE_ALGORITHMS, ExtensionType::SIGNATURE_ALGORITHMS_CERT] {
        // `SignatureScheme supported_signature_algorithms<2..2^16-2>`.
        decode_error(accepts_raw(CH, ty, &[]));
        decode_error(accepts_raw(CH, ty, &[0, 0]));
        decode_error(accepts_raw(CH, ty, &[0, 1, 4]));
        decode_error(accepts_raw(CH, ty, &[0, 3, 4, 3, 5]));
        decode_error(accepts_raw(CH, ty, &[0, 2, 4, 3, 5]));
        decode_error(accepts_raw(CH, ty, &[0, 4, 4, 3]));
        assert_eq!(accepts_raw(CH, ty, &[0, 2, 4, 3]), Ok(()));
        // The most a block of extensions holds of them: all of it but the two headers.
        let fill = |len: usize| accepts(CH, false, &|e| e.raw(ty, &vector(2, &vec![8; len])));
        assert_eq!(fill(0xFFFF - 6 - 1), Ok(()));
        decode_error(fill(0xFFFF - 6));
    }
    let schemes = [SignatureScheme(0x0B0B), SignatureScheme::ED25519];
    read(
        CH,
        &|e| {
            e.signature_algorithms(schemes)?;
            e.signature_algorithms_cert([SignatureScheme::RSA_PKCS1_SHA256])
        },
        |extensions| {
            assert!(extensions.signature_algorithms().unwrap().iter().eq(schemes));
            assert!(
                extensions
                    .signature_algorithms_cert()
                    .unwrap()
                    .iter()
                    .eq([SignatureScheme::RSA_PKCS1_SHA256])
            );
        },
    );
    let none: [SignatureScheme; 0] = [];
    let invalid = Err(TLSError::InvalidForSending("a vector's length is out of range"));
    assert_eq!(message(CH, true, &|e| e.signature_algorithms(none)), invalid);
    assert_eq!(message(CH, true, &|e| e.signature_algorithms_cert(none)), invalid);
}

#[test]
fn supported_groups() {
    let ty = ExtensionType::SUPPORTED_GROUPS;
    // `NamedGroup named_group_list<2..2^16-1>`.
    for kind in [CH, EE] {
        decode_error(accepts_raw(kind, ty, &[]));
        decode_error(accepts_raw(kind, ty, &[0, 0]));
        decode_error(accepts_raw(kind, ty, &[0, 3, 0, 0x1D, 0]));
        decode_error(accepts_raw(kind, ty, &[0, 2, 0, 0x1D, 0]));
        assert_eq!(accepts_raw(kind, ty, &[0, 2, 0, 0x1D]), Ok(()));
        let fill = |len: usize| accepts(kind, false, &|e| e.raw(ty, &vector(2, &vec![0x1A; len])));
        assert_eq!(fill(0xFFFF - 6 - 1), Ok(()));
        decode_error(fill(0xFFFF - 6));
    }
    let groups = [NamedGroup(0x2A2A), NamedGroup::X25519MLKEM768, NamedGroup::X25519];
    read(EE, &|e| e.supported_groups(groups), |extensions| {
        let read = extensions.supported_groups().unwrap();
        assert!(read.iter().eq(groups));
        assert!(read.contains(NamedGroup::X25519MLKEM768) && !read.contains(NamedGroup::SECP384R1));
    });
    let none: [NamedGroup; 0] = [];
    assert_eq!(
        message(CH, true, &|e| e.supported_groups(none)),
        Err(TLSError::InvalidForSending("a vector's length is out of range"))
    );
}

#[test]
fn key_share() {
    let ty = ExtensionType::KEY_SHARE;
    // `KeyShareEntry client_shares<0..2^16-1>`, of `opaque key_exchange<1..2^16-1>`.
    decode_error(accepts_raw(CH, ty, &[]));
    decode_error(accepts_raw(CH, ty, &[0]));
    decode_error(accepts_raw(CH, ty, &[0, 0, 0]));
    decode_error(accepts_raw(CH, ty, &[0, 1, 0]));
    decode_error(accepts_raw(CH, ty, &[0, 4, 0, 0x1D, 0, 0]));
    decode_error(accepts_raw(CH, ty, &[0, 5, 0, 0x1D, 0, 2, 9]));
    decode_error(accepts_raw(CH, ty, &[0, 6, 0, 0x1D, 0, 1, 9, 0]));
    assert_eq!(accepts_raw(CH, ty, &[0, 0]), Ok(()));
    assert_eq!(accepts_raw(CH, ty, &[0, 5, 0, 0x1D, 0, 1, 9]), Ok(()));
    // `KeyShareEntry server_share`.
    let server = |data: &[u8]| accepts(SH, true, &|e| e.raw(ty, data));
    decode_error(server(&[]));
    decode_error(server(&[0, 0x1D]));
    decode_error(server(&[0, 0x1D, 0, 0]));
    decode_error(server(&[0, 0x1D, 0, 1, 9, 0]));
    assert_eq!(server(&[0, 0x1D, 0, 1, 9]), Ok(()));
    // `NamedGroup selected_group`.
    let retry = |data: &[u8]| accepts(HRR, true, &|e| e.raw(ty, data));
    decode_error(retry(&[0]));
    decode_error(retry(&[0, 0x17, 0]));
    assert_eq!(retry(&[0, 0x17]), Ok(()));

    // No shares: a request for a HelloRetryRequest.
    let none: [KeyShareEntry<'_>; 0] = [];
    read(CH, &|e| e.key_shares(none), |extensions| {
        let shares = extensions.key_shares().unwrap();
        assert!(shares.is_empty());
        assert_eq!(shares.iter().count(), 0);
    });
    read(HRR, &|e| e.selected_group(NamedGroup::X25519MLKEM768), |extensions| {
        assert_eq!(extensions.selected_group(), Some(NamedGroup::X25519MLKEM768));
    });
    let empty = KeyShareEntry { group: NamedGroup::X25519, key_exchange: &[] };
    let invalid = Err(TLSError::InvalidForSending("a vector's length is out of range"));
    assert_eq!(message(CH, true, &|e| e.key_shares([empty])), invalid);
    assert_eq!(message(SH, true, &|e| e.key_share(empty)), invalid);
}

/// The shares of X25519MLKEM768, at the sizes of RFC 10024 Section
/// 4.1: 1216 octets from the client, 1120 from the server; and a share of a group this
/// crate has never heard of beside it.
#[test]
fn the_hybrid_key_share_is_carried_whole() {
    let client: Vec<u8> = (0..1216u32).map(|i| i as u8).collect();
    let server: Vec<u8> = (0..1120u32).map(|i| (i * 7) as u8).collect();
    let grease = KeyShareEntry { group: NamedGroup(0x3A3A), key_exchange: &[0] };
    let hybrid = KeyShareEntry { group: NamedGroup::X25519MLKEM768, key_exchange: &client };
    let x25519 = KeyShareEntry { group: NamedGroup::X25519, key_exchange: &[7; 32] };
    assert_eq!(NamedGroup::X25519MLKEM768, NamedGroup(4588));
    read(CH, &|e| e.key_shares([grease, hybrid, x25519]), |extensions| {
        let shares = extensions.key_shares().unwrap();
        assert!(!shares.is_empty());
        assert!(shares.iter().eq([grease, hybrid, x25519]));
        assert_eq!(shares.find(NamedGroup::X25519MLKEM768), Some(hybrid));
        assert_eq!(shares.find(NamedGroup::X25519), Some(x25519));
        assert_eq!(shares.find(NamedGroup::SECP256R1), None);
    });
    let hybrid = KeyShareEntry { group: NamedGroup::X25519MLKEM768, key_exchange: &server };
    read(SH, &|e| e.key_share(hybrid), |extensions| {
        assert_eq!(extensions.key_share(), Some(hybrid));
    });
}

#[test]
fn cookie() {
    let ty = ExtensionType::COOKIE;
    // `opaque cookie<1..2^16-1>`.
    for kind in [CH, HRR] {
        decode_error(accepts_raw(kind, ty, &[]));
        decode_error(accepts_raw(kind, ty, &[0, 0]));
        decode_error(accepts_raw(kind, ty, &[0, 2, 1]));
        decode_error(accepts_raw(kind, ty, &[0, 1, 1, 2]));
        assert_eq!(accepts_raw(kind, ty, &[0, 1, 1]), Ok(()));
        read(kind, &|e| e.cookie(b"crumbs"), |extensions| {
            assert_eq!(extensions.cookie(), Some(&b"crumbs"[..]));
        });
    }
    // As long as a block of extensions has room for.
    assert_eq!(accepts(CH, false, &|e| e.cookie(&[5; 0xFFFF - 6])), Ok(()));
    assert_eq!(
        message(CH, true, &|e| e.cookie(&[])),
        Err(TLSError::InvalidForSending("a vector's length is out of range"))
    );
}

#[test]
fn certificate_authorities() {
    let ty = ExtensionType::CERTIFICATE_AUTHORITIES;
    // `DistinguishedName authorities<3..2^16-1>` of `opaque DistinguishedName<1..2^16-1>`.
    for kind in [CH, CR] {
        decode_error(accepts_raw(kind, ty, &[]));
        decode_error(accepts_raw(kind, ty, &[0, 0]));
        decode_error(accepts_raw(kind, ty, &[0, 2, 0, 0]));
        decode_error(accepts_raw(kind, ty, &[0, 3, 0, 1, 9, 9]));
        decode_error(accepts_raw(kind, ty, &[0, 5, 0, 1, 9, 0, 0]));
        decode_error(accepts_raw(kind, ty, &[0, 5, 0, 1, 9, 0, 2]));
        assert_eq!(accepts_raw(kind, ty, &[0, 3, 0, 1, 9]), Ok(()));
        let names: [&[u8]; 2] = [&[0x30, 0], &[0x30, 1, 5]];
        read(kind, &|e| e.certificate_authorities(names), |extensions| {
            let read = extensions.certificate_authorities().unwrap();
            assert_eq!(read.iter().collect::<Vec<_>>(), names);
        });
        read(kind, &|_| Ok(()), |extensions| {
            assert!(extensions.certificate_authorities().is_none());
        });
    }
    let (none, empty): ([&[u8]; 0], [&[u8]; 1]) = ([], [&[]]);
    for result in [
        message(CR, true, &|e| e.certificate_authorities(none)),
        message(CR, true, &|e| e.certificate_authorities(empty)),
    ] {
        assert_eq!(result, Err(TLSError::InvalidForSending("a vector's length is out of range")));
    }
}

#[test]
fn server_name() {
    let ty = ExtensionType::SERVER_NAME;
    // `ServerName server_name_list<1..2^16-1>`, of `opaque HostName<1..2^16-1>`.
    decode_error(accepts_raw(CH, ty, &[]));
    decode_error(accepts_raw(CH, ty, &[0, 0]));
    decode_error(accepts_raw(CH, ty, &[0, 1, 0]));
    decode_error(accepts_raw(CH, ty, &[0, 3, 0, 0, 0]));
    decode_error(accepts_raw(CH, ty, &[0, 4, 0, 0, 2, b'a']));
    decode_error(accepts_raw(CH, ty, &[0, 4, 0, 0, 1, b'a', 0]));
    decode_error(accepts_raw(CH, ty, &[0, 5, 0, 0, 1, b'a']));
    assert_eq!(accepts_raw(CH, ty, &[0, 4, 0, 0, 1, b'a']), Ok(()));
    // A name of another type begins with a 16-bit length, and may be empty.
    assert_eq!(accepts_raw(CH, ty, &[0, 3, 1, 0, 0]), Ok(()));
    assert_eq!(accepts_raw(CH, ty, &[0, 3, 0xFF, 0, 0]), Ok(()));
    assert_eq!(accepts_raw(CH, ty, &[0, 7, 9, 0, 0, 0, 0, 1, b'a']), Ok(()));
    // "The ServerNameList MUST NOT contain more than one name of the same name_type."
    let twice = Err(TLSError::IllegalParameter("two server names of one type"));
    assert_eq!(accepts_raw(CH, ty, &[0, 8, 0, 0, 1, b'a', 0, 0, 1, b'b']), twice);
    assert_eq!(accepts_raw(CH, ty, &[0, 6, 0xFF, 0, 0, 0xFF, 0, 0]), twice);
    // A server's is empty.
    assert_eq!(accepts_raw(EE, ty, &[]), Ok(()));
    assert_eq!(accepts_raw(EE, ty, &[0]), Err(TLSError::Decode("an empty extension has data")));

    read(CH, &|e| e.server_name(b"example.net"), |extensions| {
        assert_eq!(extensions.host_name(), Some(&b"example.net"[..]));
    });
    read(CH, &|e| e.raw(ty, &[0, 7, 9, 0, 0, 0, 0, 1, b'a']), |extensions| {
        assert_eq!(extensions.host_name(), Some(&b"a"[..]));
    });
    read(CH, &|e| e.raw(ty, &[0, 3, 1, 0, 0]), |extensions| {
        assert_eq!(extensions.host_name(), None);
        assert!(extensions.contains(ty));
    });
    assert_eq!(
        message(CH, true, &|e| e.server_name(&[])),
        Err(TLSError::InvalidForSending("a vector's length is out of range"))
    );
}

#[test]
fn application_layer_protocol_negotiation() {
    let ty = ExtensionType::APPLICATION_LAYER_PROTOCOL_NEGOTIATION;
    // `opaque ProtocolName<1..2^8-1>; ProtocolName protocol_name_list<2..2^16-1>`.
    for kind in [CH, EE] {
        decode_error(accepts_raw(kind, ty, &[]));
        decode_error(accepts_raw(kind, ty, &[0, 0]));
        decode_error(accepts_raw(kind, ty, &[0, 1, 0]));
        decode_error(accepts_raw(kind, ty, &[0, 2, 0, 0]));
        decode_error(accepts_raw(kind, ty, &[0, 2, 2, b'h']));
        decode_error(accepts_raw(kind, ty, &[0, 2, 1, b'h', 0]));
        decode_error(accepts_raw(kind, ty, &[0, 3, 1, b'h', 0]));
        assert_eq!(accepts_raw(kind, ty, &[0, 2, 1, b'h']), Ok(()));
        assert_eq!(accepts_raw(kind, ty, &vector(2, &vector(1, &[b'x'; 255]))), Ok(()));
    }
    // "the "ProtocolNameList" MUST contain exactly one "ProtocolName"".
    assert_eq!(accepts_raw(CH, ty, &[0, 4, 1, b'a', 1, b'b']), Ok(()));
    assert_eq!(
        accepts_raw(EE, ty, &[0, 4, 1, b'a', 1, b'b']),
        Err(TLSError::IllegalParameter("a server's ALPN extension names one protocol"))
    );

    let names: [&[u8]; 2] = [b"h2", b"http/1.1"];
    read(CH, &|e| e.alpn_protocols(names), |extensions| {
        assert!(extensions.alpn_protocols().unwrap().iter().eq(names));
        assert_eq!(extensions.alpn_protocol(), None);
    });
    read(EE, &|e| e.alpn_protocols([&b"h2"[..]]), |extensions| {
        assert_eq!(extensions.alpn_protocol(), Some(&b"h2"[..]));
        assert!(extensions.alpn_protocols().is_none());
    });
    let invalid = Err(TLSError::InvalidForSending("a vector's length is out of range"));
    let none: [&[u8]; 0] = [];
    assert_eq!(message(CH, true, &|e| e.alpn_protocols(none)), invalid);
    assert_eq!(message(CH, true, &|e| e.alpn_protocols([&[][..]])), invalid);
    assert_eq!(message(CH, true, &|e| e.alpn_protocols([&[0u8; 256][..]])), invalid);
}

#[test]
fn record_size_limit() {
    let ty = ExtensionType::RECORD_SIZE_LIMIT;
    for kind in [CH, EE] {
        decode_error(accepts_raw(kind, ty, &[]));
        decode_error(accepts_raw(kind, ty, &[1]));
        decode_error(accepts_raw(kind, ty, &[1, 0, 0]));
        // RFC 8449 Section 4: under 64 is `illegal_parameter`.
        assert_eq!(
            accepts_raw(kind, ty, &[0, 63]),
            Err(TLSError::IllegalParameter("a record size limit under 64"))
        );
        assert_eq!(
            accepts_raw(kind, ty, &[0, 0]).unwrap_err().alert(),
            Some(AlertDescription::IllegalParameter)
        );
        assert_eq!(accepts_raw(kind, ty, &[0, 64]), Ok(()));
        // A limit over the protocol's is the state machine's to judge.
        assert_eq!(accepts_raw(kind, ty, &[0xFF, 0xFF]), Ok(()));
        read(kind, &|e| e.record_size_limit(64), |extensions| {
            assert_eq!(extensions.record_size_limit(), Some(64));
        });
        read(kind, &|e| e.record_size_limit(0x4001), |extensions| {
            assert_eq!(extensions.record_size_limit(), Some(0x4001));
        });
    }
    assert_eq!(
        message(CH, true, &|e| e.record_size_limit(63)),
        Err(TLSError::InvalidForSending("a record size limit under 64"))
    );
}

/// A block of extensions that does not parse as one, in every message that has one.
#[test]
fn a_block_of_extensions_is_whole_extensions() {
    for kind in KINDS {
        // An extension the kind may carry, whose four octets of data are well formed.
        let extension_type = match kind {
            CH => ExtensionType::PADDING,
            SH | EE => FILLER,
            HRR => ExtensionType::COOKIE,
            NST => ExtensionType::EARLY_DATA,
            CR => ExtensionType::OID_FILTERS,
            CT => ExtensionType::STATUS_REQUEST,
        };
        let encoded = message(kind, true, &|e| e.raw(extension_type, &[0, 2, 1, 1])).unwrap();
        assert_eq!(Handshake::decode(framed(&encoded)).map(drop), Ok(()));
        let message = framed(&encoded);
        // The last extension's length says one octet more than there is.
        let mut body = message.body.to_vec();
        let at = body.len() - 5;
        assert_eq!(body[at], 4);
        body[at] = 5;
        let result = Handshake::decode(RawMessage { body: &body, ..message }).map(drop);
        decode_error(result);
        // And one less: an octet is left that is no extension.
        body[at] = 3;
        let result = Handshake::decode(RawMessage { body: &body, ..message }).map(drop);
        decode_error(result);
    }
}

/// A ClientHello's body: the fields in order, each as given.
fn client_hello_body(
    session_id: &[u8],
    suites: &[u8],
    compression: &[u8],
    extensions: Option<&[u8]>,
) -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend_from_slice(&RANDOM);
    body.extend(vector(1, session_id));
    body.extend(vector(2, suites));
    body.extend(vector(1, compression));
    if let Some(extensions) = extensions {
        body.extend(vector(2, extensions));
    }
    body
}

/// `supported_versions` offering TLS 1.3, and a filler of `fill` octets of data.
fn tls13_extensions(fill: Option<usize>) -> Vec<u8> {
    let mut block = vec![0, 43, 0, 3, 2, 3, 4];
    if let Some(fill) = fill {
        block.extend([0xFF, 0x01]);
        block.extend(vector(2, &vec![0; fill]));
    }
    block
}

#[test]
fn client_hello() {
    let decode = |body: &[u8]| ClientHello::decode(body).map(drop);
    let tls13 = tls13_extensions(Some(0));
    let suites = [0x13, 0x01];
    assert_eq!(decode(&client_hello_body(&[], &suites, &[0], Some(&tls13))), Ok(()));

    // `opaque legacy_session_id<0..32>`.
    assert_eq!(decode(&client_hello_body(&[7; 32], &suites, &[0], Some(&tls13))), Ok(()));
    decode_error(decode(&client_hello_body(&[7; 33], &suites, &[0], Some(&tls13))));
    // `CipherSuite cipher_suites<2..2^16-2>`.
    decode_error(decode(&client_hello_body(&[], &[], &[0], Some(&tls13))));
    decode_error(decode(&client_hello_body(&[], &[0x13], &[0], Some(&tls13))));
    decode_error(decode(&client_hello_body(&[], &[0x13, 1, 0x13], &[0], Some(&tls13))));
    assert_eq!(decode(&client_hello_body(&[], &[0x13; 0xFFFE], &[0], Some(&tls13))), Ok(()));
    decode_error(decode(&client_hello_body(&[], &[0x13; 0xFFFF], &[0], Some(&tls13))));
    // `opaque legacy_compression_methods<1..2^8-1>`.
    decode_error(decode(&client_hello_body(&[], &suites, &[], Some(&tls13))));
    // `Extension extensions<7..2^16-1>` (RFC 9846 Section 4.2.2): supported_versions alone
    // is the seven octets.
    assert_eq!(tls13_extensions(None).len(), 7);
    assert_eq!(
        decode(&client_hello_body(&[], &suites, &[0], Some(&tls13_extensions(None)))),
        Ok(())
    );
    let most = tls13_extensions(Some(0xFFFF - 7 - 4));
    assert_eq!(most.len(), 0xFFFF);
    assert_eq!(decode(&client_hello_body(&[], &suites, &[0], Some(&most))), Ok(()));
    // Nothing follows the extensions.
    let mut body = client_hello_body(&[], &suites, &[0], Some(&tls13));
    body.push(0);
    decode_error(decode(&body));
    // The random is thirty-two octets.
    decode_error(decode(&[3, 3, 0, 0]));

    // A TLS 1.3 hello offers the null compression method and no other.
    for compression in [&[1][..], &[0, 1], &[1, 0], &[0, 0]] {
        assert_eq!(
            decode(&client_hello_body(&[], &suites, compression, Some(&tls13))),
            Err(TLSError::IllegalParameter("a compression method is offered"))
        );
    }

    // A hello that does not offer TLS 1.3 is read for what it is: with other compression
    // methods, with no extensions, with extensions that do not name the version.
    let earlier = [
        client_hello_body(&[], &suites, &[1, 0], None),
        client_hello_body(&[], &suites, &[1, 0], Some(&[])),
        client_hello_body(&[], &suites, &[1, 0], Some(&[0, 43, 0, 3, 2, 3, 3])),
        client_hello_body(&[], &suites, &[1, 0], Some(&[0, 10, 0, 4, 0, 2, 0, 0x1D])),
    ];
    for body in &earlier {
        let hello = ClientHello::decode(body).unwrap();
        assert!(!hello.offers_tls13());
        assert_eq!(hello.legacy_compression_methods, [1, 0]);
        assert_eq!(hello.legacy_version, ProtocolVersion::TLS_1_2);
        assert_eq!(hello.random, RANDOM);
    }
    assert!(ClientHello::decode(&earlier[0]).unwrap().extensions.is_empty());
    assert!(!ClientHello::decode(&earlier[2]).unwrap().extensions.is_empty());
    // TLS 1.3 anywhere in the list is an offer of it.
    let listed = [0, 43, 0, 5, 4, 3, 3, 3, 4, 0xFF, 1, 0, 0];
    assert!(
        ClientHello::decode(&client_hello_body(&[], &suites, &[0], Some(&listed)))
            .unwrap()
            .offers_tls13()
    );

    // GREASE in every list, and a suite this crate does not know, are carried.
    let suites = [CipherSuite(0x4A4A), CipherSuite::TLS_AES_256_GCM_SHA384, CipherSuite(0xC02F)];
    let encoded = encode(|out| {
        ClientHello::write(out, &RANDOM, &[9; 32], suites, |e| {
            e.supported_versions([ProtocolVersion::TLS_1_3])?;
            e.raw(ExtensionType(0x4A4A), &[])
        })
    })
    .unwrap();
    let Handshake::ClientHello(hello) = Handshake::decode(framed(&encoded)).unwrap() else {
        panic!()
    };
    assert!(hello.cipher_suites.iter().eq(suites));
    assert!(hello.cipher_suites.contains(CipherSuite::TLS_AES_256_GCM_SHA384));
    assert!(!hello.cipher_suites.contains(CipherSuite::TLS_AES_128_GCM_SHA256));
    assert!(!hello.cipher_suites.is_empty());
    assert_eq!(hello.legacy_session_id, [9; 32]);

    // What the writer does not send.
    let none: [CipherSuite; 0] = [];
    let invalid = Err(TLSError::InvalidForSending("a vector's length is out of range"));
    let extend: Extend<'_> = &|e| e.raw(FILLER, &[0; 4]);
    assert_eq!(encode(|out| ClientHello::write(out, &RANDOM, &[], none, extend)), invalid);
    assert_eq!(encode(|out| ClientHello::write(out, &RANDOM, &[0; 33], SUITES, extend)), invalid);
    let short: Extend<'_> = &|e| e.raw(FILLER, &[0; 3]);
    assert_eq!(encode(|out| ClientHello::write(out, &RANDOM, &[], SUITES, short)), invalid);
    assert!(encode(|out| ClientHello::write(out, &RANDOM, &[], SUITES, extend)).is_ok());
}

#[test]
fn the_extensions_a_tls13_client_hello_is_to_have() {
    let check = |extend: Extend<'_>| {
        let encoded = message(CH, true, extend).unwrap();
        let Handshake::ClientHello(hello) = Handshake::decode(framed(&encoded)).unwrap() else {
            panic!()
        };
        hello.check_mandatory_extensions()
    };
    let schemes =
        |e: &mut ExtensionsWriter<'_, '_>| e.signature_algorithms([SignatureScheme::ED25519]);
    let groups = |e: &mut ExtensionsWriter<'_, '_>| e.supported_groups([NamedGroup::X25519]);
    let shares = |e: &mut ExtensionsWriter<'_, '_>| e.key_shares([] as [KeyShareEntry<'_>; 0]);
    let psk = |e: &mut ExtensionsWriter<'_, '_>| {
        let psk = ExtensionType::PRE_SHARED_KEY;
        e.raw(psk, &sample(psk, CH))
    };
    let either = Err(TLSError::MissingExtension(
        "signature_algorithms and supported_groups, or pre_shared_key",
    ));
    let together = Err(TLSError::MissingExtension("supported_groups and key_share go together"));

    assert_eq!(check(&|e| schemes(e).and(groups(e)).and(shares(e))), Ok(()));
    assert_eq!(check(&|_| Ok(())), either);
    assert_eq!(check(&|e| schemes(e)), either);
    assert_eq!(check(&|e| groups(e).and(shares(e))), either);
    assert_eq!(check(&|e| schemes(e).and(groups(e))), together);
    assert_eq!(check(&|e| schemes(e).and(shares(e))), either);
    // With a pre-shared key, neither is needed, and the pair still goes together.
    assert_eq!(check(&|e| psk(e)), Ok(()));
    assert_eq!(check(&|e| groups(e).and(shares(e)).and(psk(e))), Ok(()));
    assert_eq!(check(&|e| groups(e).and(psk(e))), together);
    assert_eq!(check(&|e| shares(e).and(psk(e))), together);
    assert_eq!(TLSError::MissingExtension("x").alert(), Some(AlertDescription::MissingExtension));
}

/// A ServerHello's body: the fields in order, each as given.
fn server_hello_body(
    random: &[u8; 32],
    session_id: &[u8],
    compression: u8,
    extensions: Option<&[u8]>,
) -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend_from_slice(random);
    body.extend(vector(1, session_id));
    body.extend([0x13, 0x01, compression]);
    if let Some(extensions) = extensions {
        body.extend(vector(2, extensions));
    }
    body
}

#[test]
fn server_hello() {
    let decode = |body: &[u8]| ServerHello::decode(body).map(drop);
    let tls13 = [0, 43, 0, 2, 3, 4];
    assert_eq!(decode(&server_hello_body(&RANDOM, &[], 0, Some(&tls13))), Ok(()));
    assert_eq!(decode(&server_hello_body(&RANDOM, &[7; 32], 0, Some(&tls13))), Ok(()));
    decode_error(decode(&server_hello_body(&RANDOM, &[7; 33], 0, Some(&tls13))));
    let mut body = server_hello_body(&RANDOM, &[], 0, Some(&tls13));
    body.push(0);
    decode_error(decode(&body));
    // "legacy_compression_method: A single byte which MUST have the value 0."
    for random in [RANDOM, HELLO_RETRY_REQUEST_RANDOM] {
        assert_eq!(
            decode(&server_hello_body(&random, &[], 1, Some(&tls13))),
            Err(TLSError::IllegalParameter("a compression method is selected"))
        );
    }

    // A hello without supported_versions is a server on an earlier version: it is read,
    // its extensions are not judged, and it says so.
    let renegotiation_info = [0xFF, 0x01, 0, 1, 0];
    for extensions in [None, Some(&[][..]), Some(&renegotiation_info[..])] {
        let body = server_hello_body(&RANDOM, &[], 1, extensions);
        let hello = ServerHello::decode(&body).unwrap();
        assert_eq!(hello.selected_version(), None);
        assert_eq!(hello.legacy_compression_method, 1);
        assert_eq!(hello.legacy_version, ProtocolVersion::TLS_1_2);
        assert_eq!(hello.cipher_suite, CipherSuite::TLS_AES_128_GCM_SHA256);
        assert_eq!(hello.extensions.is_empty(), extensions.is_none_or(<[u8]>::is_empty));
    }
    // Its extensions are still extensions.
    decode_error(decode(&server_hello_body(&RANDOM, &[], 0, Some(&[0xFF, 0x01, 0, 2, 0]))));
    // With supported_versions, the same extension is kept for whoever knows whether it
    // was asked for.
    let mut both = tls13.to_vec();
    both.extend(renegotiation_info);
    let body = server_hello_body(&RANDOM, &[], 0, Some(&both));
    let hello = ServerHello::decode(&body).unwrap();
    assert!(
        hello.extensions.types().eq([ExtensionType::SUPPORTED_VERSIONS, ExtensionType(0xFF01)])
    );
    assert_eq!(
        TLSError::UnsupportedExtension("x").alert(),
        Some(AlertDescription::UnsupportedExtension)
    );
    assert_eq!(TLSError::UnsupportedExtension("x").to_string(), "unsupported extension: x");
    assert_eq!(TLSError::MissingExtension("y").to_string(), "missing extension: y");

    // The writer's floor: `Extension extensions<6..2^16-1>`.
    let invalid = Err(TLSError::InvalidForSending("a vector's length is out of range"));
    let short: Extend<'_> = &|e| e.raw(FILLER, &[0]);
    assert_eq!(encode(|out| ServerHello::write(out, &RANDOM, &[], SUITES[0], short)), invalid);
    assert_eq!(
        encode(
            |out| ServerHello::write(out, &RANDOM, &[0; 33], SUITES[0], |e| e.raw(FILLER, &[0; 2]))
        ),
        invalid
    );
}

#[test]
fn a_hello_retry_request_is_told_by_its_random() {
    let mut sha256 = SHA256::new();
    sha256.do_update(b"HelloRetryRequest");
    assert_eq!(sha256.do_final(), HELLO_RETRY_REQUEST_RANDOM);

    let tls13 = [0, 43, 0, 2, 3, 4];
    let retry = server_hello_body(&HELLO_RETRY_REQUEST_RANDOM, &[], 0, Some(&tls13));
    assert!(ServerHello::decode(&retry).unwrap().is_hello_retry_request());
    // One bit away, at either end, and it is a ServerHello.
    for at in [0, 31] {
        let mut random = HELLO_RETRY_REQUEST_RANDOM;
        random[at] ^= 1;
        let hello = server_hello_body(&random, &[], 0, Some(&tls13));
        assert!(!ServerHello::decode(&hello).unwrap().is_hello_retry_request());
    }
    // A cookie is a HelloRetryRequest's and not a ServerHello's; a share is the reverse.
    let cookie = [0, 43, 0, 2, 3, 4, 0, 44, 0, 3, 0, 1, 9];
    assert!(
        ServerHello::decode(&server_hello_body(&HELLO_RETRY_REQUEST_RANDOM, &[], 0, Some(&cookie)))
            .is_ok()
    );
    illegal_parameter(
        ServerHello::decode(&server_hello_body(&RANDOM, &[], 0, Some(&cookie))).map(drop),
    );
    let share = [0, 43, 0, 2, 3, 4, 0, 51, 0, 5, 0, 0x1D, 0, 1, 9];
    assert!(ServerHello::decode(&server_hello_body(&RANDOM, &[], 0, Some(&share))).is_ok());
    decode_error(
        ServerHello::decode(&server_hello_body(&HELLO_RETRY_REQUEST_RANDOM, &[], 0, Some(&share)))
            .map(drop),
    );
}

#[test]
fn the_downgrade_signal_is_read_from_the_end_of_the_random() {
    let with = |tail: &[u8; 8]| {
        let mut random = RANDOM;
        random[24..].copy_from_slice(tail);
        let body = server_hello_body(&random, &[], 0, None);
        ServerHello::decode(&body).unwrap().downgrade()
    };
    assert_eq!(with(b"DOWNGRD\x01"), Some(Downgrade::TLS12));
    assert_eq!(with(b"DOWNGRD\x00"), Some(Downgrade::TLS11OrBelow));
    assert_eq!(with(b"DOWNGRD\x02"), None);
    assert_eq!(with(b"dOWNGRD\x01"), None);
    assert_eq!(with(&[0x5A; 8]), None);
    // Only the end is looked at.
    let mut random = RANDOM;
    random[..8].copy_from_slice(b"DOWNGRD\x01");
    let body = server_hello_body(&random, &[], 0, None);
    assert_eq!(ServerHello::decode(&body).unwrap().downgrade(), None);
}

#[test]
fn encrypted_extensions() {
    assert_eq!(EncryptedExtensions::decode(&[0, 0]).map(|m| m.extensions.is_empty()), Ok(true));
    decode_error(EncryptedExtensions::decode(&[]).map(drop));
    decode_error(EncryptedExtensions::decode(&[0]).map(drop));
    decode_error(EncryptedExtensions::decode(&[0, 0, 0]).map(drop));
    decode_error(EncryptedExtensions::decode(&[0, 1, 0]).map(drop));
    let encoded = encode(|out| EncryptedExtensions::write(out, |_| Ok(()))).unwrap();
    assert_eq!(encoded, [8, 0, 0, 2, 0, 0]);
}

#[test]
fn certificate_request() {
    let decode = |body: &[u8]| CertificateRequest::decode(body).map(drop);
    let schemes = [0, 13, 0, 4, 0, 2, 8, 7];
    let body =
        |context: &[u8], extensions: &[u8]| [vector(1, context), vector(2, extensions)].concat();
    assert_eq!(decode(&body(&[], &schemes)), Ok(()));
    // `opaque certificate_request_context<0..2^8-1>`.
    let request = body(&[4; 255], &schemes);
    let request = CertificateRequest::decode(&request).unwrap();
    assert_eq!(request.certificate_request_context, [4; 255]);
    assert!(
        request.extensions.signature_algorithms().unwrap().iter().eq([SignatureScheme::ED25519])
    );
    // `Extension extensions<0..2^16-1>` (RFC 9846 Section 4.4.2): a block of none is
    // the structure, and lacks the extension the message is to have.
    assert_eq!(decode(&body(&[], &[])), Err(TLSError::MissingExtension("signature_algorithms")));
    decode_error(decode(&[0]));
    let mut trailing = body(&[], &schemes);
    trailing.push(0);
    decode_error(decode(&trailing));
    // "The "signature_algorithms" extension MUST be specified".
    let missing = Err(TLSError::MissingExtension("signature_algorithms"));
    assert_eq!(decode(&body(&[], &[0, 50, 0, 4, 0, 2, 8, 7])), missing);
    assert_eq!(decode(&body(&[], &[0xFF, 1, 0, 0])), missing);
    // "Clients MUST ignore unrecognized extensions."
    assert_eq!(decode(&body(&[], &[&[0xFF, 1, 0, 0][..], &schemes].concat())), Ok(()));

    let encoded = encode(|out| {
        CertificateRequest::write(out, &[1, 2], |e| {
            e.signature_algorithms([SignatureScheme::ED25519])
        })
    })
    .unwrap();
    let Handshake::CertificateRequest(request) = Handshake::decode(framed(&encoded)).unwrap()
    else {
        panic!()
    };
    assert_eq!(request.certificate_request_context, [1, 2]);
    let invalid = Err(TLSError::InvalidForSending("a vector's length is out of range"));
    // A block of no extensions is the structure's to hold, `extensions<0..2^16-1>`.
    assert_eq!(
        encode(|out| CertificateRequest::write(out, &[], |_| Ok(()))),
        Ok(vec![13, 0, 0, 3, 0, 0, 0])
    );
    assert_eq!(
        encode(|out| CertificateRequest::write(out, &[0; 256], |e| e.raw(FILLER, &[]))),
        invalid
    );
}

#[test]
fn certificate() {
    let decode = |body: &[u8]| Certificate::decode(body).map(drop);
    let body = |context: &[u8], list: &[u8]| [vector(1, context), vector(3, list)].concat();
    let entry = |cert: &[u8], extensions: &[u8]| [vector(3, cert), vector(2, extensions)].concat();

    // No entries: what a client with no certificate sends.
    let empty = body(&[], &[]);
    let certificate = Certificate::decode(&empty).unwrap();
    assert!(certificate.is_empty());
    assert_eq!(certificate.entries().count(), 0);

    let status = [0, 5, 0, 1, 9];
    let list = [entry(b"first", &status), entry(b"second", &[]), entry(b"3", &[])].concat();
    let encoded = body(&[6; 255], &list);
    let certificate = Certificate::decode(&encoded).unwrap();
    assert!(!certificate.is_empty());
    assert_eq!(certificate.certificate_request_context, [6; 255]);
    let entries: Vec<_> = certificate.entries().collect();
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0].cert_data, b"first");
    assert_eq!(entries[0].extensions.get(ExtensionType::STATUS_REQUEST), Some(&[9][..]));
    assert_eq!(entries[1].cert_data, b"second");
    assert!(entries[1].extensions.is_empty());
    assert_eq!(entries[2].cert_data, b"3");

    // `opaque cert_data<1..2^24-1>`.
    decode_error(decode(&body(&[], &entry(&[], &[]))));
    // An entry cut short, and octets after the list.
    decode_error(decode(&body(&[], &list[..list.len() - 1])));
    decode_error(decode(&body(&[], &[0, 0, 1, 7])));
    let mut trailing = body(&[], &list);
    trailing.push(0);
    decode_error(decode(&trailing));
    decode_error(decode(&[]));
    decode_error(decode(&[0, 0, 0]));
    // An entry's extensions are judged as any block is.
    illegal_parameter(decode(&body(&[], &entry(b"c", &[0, 0, 0, 0]))));
    assert_eq!(
        decode(&body(&[], &[entry(b"c", &[]), entry(b"d", &[0xFF, 1, 0, 0])].concat())),
        Ok(())
    );
    illegal_parameter(decode(&body(
        &[],
        &[entry(b"c", &[]), entry(b"d", &[0xFF, 1, 0, 0, 0xFF, 1, 0, 0])].concat(),
    )));
    decode_error(decode(&body(&[], &entry(b"c", &[0, 5, 0, 2, 9]))));

    let written = encode(|out| {
        Certificate::write(out, &[6; 255], |list| {
            list.entry(b"first", |e| e.raw(ExtensionType::STATUS_REQUEST, &[9]))?;
            list.entry(b"second", |_| Ok(()))?;
            list.entry(b"3", |_| Ok(()))
        })
    })
    .unwrap();
    assert_eq!(framed(&written).body, encoded);
    assert_eq!(framed(&written).msg_type, HandshakeType::CERTIFICATE);
    let invalid = Err(TLSError::InvalidForSending("a vector's length is out of range"));
    assert_eq!(
        encode(|out| Certificate::write(out, &[], |list| list.entry(&[], |_| Ok(())))),
        invalid
    );
    assert_eq!(encode(|out| Certificate::write(out, &[0; 256], |_| Ok(()))), invalid);
    assert_eq!(
        encode(|out| Certificate::write(out, &[], |_| Ok(()))).unwrap(),
        [11, 0, 0, 4, 0, 0, 0, 0]
    );
}

#[test]
fn certificate_verify_and_finished() {
    let verify = CertificateVerify::decode(&[8, 7, 0, 0]).unwrap();
    assert_eq!(verify.algorithm, SignatureScheme::ED25519);
    assert!(verify.signature.is_empty());
    let verify = CertificateVerify::decode(&[0xFE, 0xFF, 0, 2, 5, 6]).unwrap();
    assert_eq!(verify.algorithm, SignatureScheme(0xFEFF));
    assert_eq!(verify.signature, [5, 6]);
    decode_error(CertificateVerify::decode(&[8]).map(drop));
    decode_error(CertificateVerify::decode(&[8, 7, 0]).map(drop));
    decode_error(CertificateVerify::decode(&[8, 7, 0, 2, 5]).map(drop));
    decode_error(CertificateVerify::decode(&[8, 7, 0, 1, 5, 6]).map(drop));
    let most = vec![1u8; 0xFFFF];
    let encoded =
        encode(|out| CertificateVerify::write(out, SignatureScheme::ED25519, &most)).unwrap();
    assert_eq!(encoded.len(), HEADER_LEN + 4 + 0xFFFF);
    let Handshake::CertificateVerify(verify) = Handshake::decode(framed(&encoded)).unwrap() else {
        panic!()
    };
    assert_eq!(verify.signature, most);
    assert_eq!(
        encode(|out| CertificateVerify::write(out, SignatureScheme::ED25519, &vec![1u8; 0x1_0000])),
        Err(TLSError::InvalidForSending("a vector's length is out of range"))
    );

    assert_eq!(Finished::decode(&[1, 2, 3]).verify_data, [1, 2, 3]);
    assert_eq!(encode(|out| Finished::write(out, &[1, 2, 3])).unwrap(), [20, 0, 0, 3, 1, 2, 3]);
}

#[test]
fn new_session_ticket() {
    let decode = |body: &[u8]| NewSessionTicket::decode(body).map(drop);
    let body = |nonce: &[u8], ticket: &[u8], extensions: &[u8]| {
        [
            &[0, 0, 0x1C, 0x20, 1, 2, 3, 4][..],
            &vector(1, nonce),
            &vector(2, ticket),
            &vector(2, extensions),
        ]
        .concat()
    };
    let early_data = [0, 42, 0, 4, 0, 0, 4, 0];
    let encoded = body(&[9; 255], &[8; 0xFFFF], &early_data);
    let ticket = NewSessionTicket::decode(&encoded).unwrap();
    assert_eq!(ticket.ticket_lifetime, 7200);
    assert_eq!(ticket.ticket_age_add, 0x0102_0304);
    assert_eq!(ticket.ticket_nonce, [9; 255]);
    assert_eq!(ticket.ticket, [8; 0xFFFF]);
    assert_eq!(ticket.extensions.get(ExtensionType::EARLY_DATA), Some(&[0, 0, 4, 0][..]));
    assert_eq!(decode(&body(&[], &[1], &[])), Ok(()));
    // `opaque ticket<1..2^16-1>`.
    decode_error(decode(&body(&[], &[], &[])));
    // `Extension extensions<0..2^16-1>` (RFC 9846 Section 4.7.1): one extension of the
    // most data fills it.
    let most = [&[0xFF, 1][..], &vector(2, &vec![0; 0xFFFF - 4])].concat();
    assert_eq!(decode(&body(&[], &[1], &most)), Ok(()));
    // "Clients MUST ignore unrecognized extensions."
    assert_eq!(decode(&body(&[], &[1], &[0x0A, 0x0A, 0, 0])), Ok(()));
    illegal_parameter(decode(&body(&[], &[1], &[0, 0, 0, 0])));
    let mut trailing = body(&[], &[1], &[]);
    trailing.push(0);
    decode_error(decode(&trailing));
    decode_error(decode(&encoded[..7]));

    let written = encode(|out| {
        NewSessionTicket::write(out, 7200, 0x0102_0304, &[9; 255], &[8; 0xFFFF], |e| {
            e.raw(ExtensionType::EARLY_DATA, &[0, 0, 4, 0])
        })
    })
    .unwrap();
    assert_eq!(framed(&written).body, encoded);
    let invalid = Err(TLSError::InvalidForSending("a vector's length is out of range"));
    assert_eq!(encode(|out| NewSessionTicket::write(out, 1, 2, &[], &[], |_| Ok(()))), invalid);
    assert_eq!(
        encode(|out| NewSessionTicket::write(out, 1, 2, &[0; 256], &[1], |_| Ok(()))),
        invalid
    );
    let most = encode(|out| {
        NewSessionTicket::write(out, 1, 2, &[], &[1], |e| e.raw(FILLER, &vec![0; 0xFFFF - 4]))
    })
    .unwrap();
    assert_eq!(decode(framed(&most).body), Ok(()));
}

#[test]
fn key_update() {
    assert_eq!(KeyUpdate::decode(&[0]), Ok(KeyUpdate::NotRequested));
    assert_eq!(KeyUpdate::decode(&[1]), Ok(KeyUpdate::Requested));
    assert_eq!(
        KeyUpdate::decode(&[2]),
        Err(TLSError::IllegalParameter("a KeyUpdate request that is neither value"))
    );
    illegal_parameter(KeyUpdate::decode(&[255]).map(drop));
    decode_error(KeyUpdate::decode(&[]).map(drop));
    decode_error(KeyUpdate::decode(&[0, 0]).map(drop));
    for (request, encoded) in
        [(KeyUpdate::NotRequested, [24, 0, 0, 1, 0]), (KeyUpdate::Requested, [24, 0, 0, 1, 1])]
    {
        assert_eq!(encode(|out| request.write(out)).unwrap(), encoded);
        assert_eq!(Handshake::decode(framed(&encoded)), Ok(Handshake::KeyUpdate(request)));
        // Without room for all of it, nothing of it is written, the type octet included.
        for room in 0..encoded.len() {
            let mut buffer = [0u8; 8];
            let mut out = Writer::new(&mut buffer[..room + 2]);
            out.u16(0xABCD).unwrap();
            assert!(matches!(request.write(&mut out), Err(TLSError::OutputTooShort { .. })));
            assert_eq!(out.written(), [0xAB, 0xCD]);
        }
    }
}

#[test]
fn a_message_is_taken_from_the_front_of_a_buffer() {
    let next = |buffer| next_message(buffer, MAX_BODY_LEN).unwrap();
    assert_eq!(next(&[]), Next::Incomplete { needed: 4 });
    assert_eq!(next(&[20]), Next::Incomplete { needed: 3 });
    assert_eq!(next(&[20, 0, 0]), Next::Incomplete { needed: 1 });
    assert_eq!(next(&[20, 0, 1, 2]), Next::Incomplete { needed: 258 });
    assert_eq!(next(&[20, 0xFF, 0xFF, 0xFF, 9]), Next::Incomplete { needed: 0xFF_FFFE });
    // A message with no body, another after it, and the start of a third.
    let buffer = [5, 0, 0, 0, 24, 0, 0, 1, 1, 20, 0];
    let Next::Message { message, rest } = next(&buffer) else { panic!() };
    assert_eq!(message.msg_type, HandshakeType::END_OF_EARLY_DATA);
    assert_eq!((message.body, message.encoded), (&[][..], &buffer[..4]));
    let Next::Message { message, rest } = next(rest) else { panic!() };
    assert_eq!(message.msg_type, HandshakeType::KEY_UPDATE);
    assert_eq!((message.body, message.encoded), (&[1][..], &buffer[4..9]));
    assert_eq!(rest, [20, 0]);
    assert_eq!(next(rest), Next::Incomplete { needed: 2 });
}

/// A message longer than the caller takes is refused from its header, before any of its
/// body is waited for.
#[test]
fn a_message_over_the_callers_limit_is_refused_from_its_header() {
    let over = Err(TLSError::LimitExceeded("a handshake message is longer than is taken"));
    // A body of 258 octets, of which one is there.
    let header = [11, 0, 1, 2, 9];
    assert_eq!(next_message(&header, 258), Ok(Next::Incomplete { needed: 257 }));
    assert_eq!(next_message(&header, 257), over);
    assert_eq!(next_message(&header[..4], 257), over);
    assert_eq!(next_message(&header, 0), over);
    // Before the header is whole nothing is known of the length.
    assert_eq!(next_message(&header[..3], 0), Ok(Next::Incomplete { needed: 1 }));
    // A whole message at the limit, and over it.
    let buffer = [24, 0, 0, 1, 1, 20];
    assert!(matches!(next_message(&buffer, 1), Ok(Next::Message { rest: [20], .. })));
    assert_eq!(next_message(&buffer, 0), over);
    assert!(matches!(next_message(&[5, 0, 0, 0], 0), Ok(Next::Message { .. })));
    assert_eq!(next_message(&[20, 0xFF, 0xFF, 0xFF], MAX_BODY_LEN - 1), over);
    assert_eq!(TLSError::LimitExceeded("").alert(), Some(AlertDescription::InternalError));
}

/// The errors a state machine ends a negotiation with name their alerts.
#[test]
fn the_negotiation_errors_name_their_alerts() {
    for (error, alert, text) in [
        (TLSError::ProtocolVersion("x"), AlertDescription::ProtocolVersion, "protocol version: x"),
        (
            TLSError::HandshakeFailure("x"),
            AlertDescription::HandshakeFailure,
            "handshake failure: x",
        ),
        (TLSError::LimitExceeded("x"), AlertDescription::InternalError, "over a local limit: x"),
        (
            TLSError::UnsupportedExtension("x"),
            AlertDescription::UnsupportedExtension,
            "unsupported extension: x",
        ),
    ] {
        assert_eq!(error.alert(), Some(alert));
        assert_eq!(error.to_string(), text);
    }
}

#[test]
fn a_type_that_is_no_tls13_message_is_unexpected() {
    let of = |msg_type: u8, body: &'static [u8]| {
        Handshake::decode(RawMessage { msg_type: HandshakeType(msg_type), body, encoded: &[] })
    };
    assert_eq!(of(5, &[]), Ok(Handshake::EndOfEarlyData));
    decode_error(of(5, &[0]).map(drop));
    assert_eq!(of(20, &[1]), Ok(Handshake::Finished(Finished { verify_data: &[1] })));
    // hello_request, server_key_exchange, message_hash and an unassigned one.
    for msg_type in [0, 12, HandshakeType::MESSAGE_HASH.0, 99] {
        let result = of(msg_type, &[]);
        assert_eq!(result, Err(TLSError::UnexpectedMessage("not a TLS 1.3 handshake message")));
        assert_eq!(result.unwrap_err().alert(), Some(AlertDescription::UnexpectedMessage));
    }
}
