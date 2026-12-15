//! CRLs in a signed-data made here: both builders write them in the order given, which
//! is not DER's, the reader hands them back in it, and the version is unchanged (RFC 5652
//! Section 5.1 raises it only for "crls with a type of other").
#![cfg(all(feature = "ecdsa", feature = "std"))]

#[path = "cms_signer_common/mod.rs"]
mod common;

use bouncycastle_pkix::cms::{
    ContentInfo, RevocationInfoChoice, SignedDataBuilder, SignedDataStreamBuilder,
    SignedDataStreamReader, SignedDataStreamWriter, SignerIdentifier, StreamInput, StreamOutput,
};
use bouncycastle_pkix::operator::{KeySigner, KeyVerifierProvider};
use bouncycastle_pkix::x509::{CRLBuilder, Certificate, CertificateList, Time};
use bouncycastle_rng::DefaultRNG;
use common::{CONTENT, ec_certificate, ec_key};

#[test]
fn crls_are_written_and_read_in_the_order_given() {
    let (pk, sk) = ec_key();
    let signer = || KeySigner::new(&sk, &mut DefaultRNG::default()).unwrap();
    let certificate_der = ec_certificate(&pk, &sk);
    let certificate = Certificate::from_der(&certificate_der).unwrap();
    let issuer = certificate.tbs().subject.clone();
    let crl = |day: u8| {
        let this_update = Time::new(2026, 12, day, 0, 0, 0).unwrap();
        CRLBuilder::new(issuer.clone(), this_update).sign(signer()).unwrap()
    };
    // Three, the largest encoding first and the smallest in the middle: no DER order.
    let mut ders = [crl(1), crl(2), crl(3)];
    ders.sort();
    ders.swap(0, 2);
    ders.swap(1, 2);
    assert!(ders[0] > ders[2] && ders[2] > ders[1]);
    let crls: Vec<CertificateList<'_>> =
        ders.iter().map(|der| CertificateList::from_der(der).unwrap()).collect();
    let certificates = [certificate.clone()];
    let sid = SignerIdentifier::from_certificate(&certificate);

    let mut scratch = Vec::new();
    let mut builder = SignedDataBuilder::new_vec_backed(CONTENT, &mut scratch)
        .with_certificates(&certificates)
        .with_crls(&crls);
    builder.add_signer(&sid, signer()).unwrap();
    let built = builder.finish().unwrap();

    let mut builder = SignedDataStreamBuilder::<1>::new_bounded()
        .with_certificates(&certificates)
        .with_crls(&crls);
    builder.add_signer(&sid, &signer()).unwrap();
    let mut out = vec![0u8; 4096];
    let mut streamed = Vec::new();
    let (len, mut writer) = builder.start_stream_out(&mut out).unwrap();
    streamed.extend_from_slice(&out[..len]);
    let len = writer.update_out(CONTENT, &mut out).unwrap();
    streamed.extend_from_slice(&out[..len]);
    let len = writer.signer_over_content_out(&sid, signer(), &mut out).unwrap();
    streamed.extend_from_slice(&out[..len]);
    let len = writer.finish_out(&mut out[..SignedDataStreamWriter::FINISH_LEN]).unwrap();
    streamed.extend_from_slice(&out[..len]);

    for message in [&built, &streamed] {
        let mut scratch = Vec::new();
        let info = ContentInfo::from_ber_vec_backed(message, &mut scratch).unwrap();
        let signed = info.signed_data().unwrap();
        // A signer named by issuer and serial number, id-data, and CRLs: version 1.
        assert_eq!(signed.version, 1);
        let choices = signed.crls.as_ref().unwrap();
        assert!(choices.iter().all(|choice| matches!(choice, Ok(RevocationInfoChoice::CRL(_)))));
        let read: Vec<Vec<u8>> = signed
            .crls()
            .map(|crl| {
                let crl = crl.unwrap();
                let mut der = vec![0u8; crl.encoded_len().unwrap()];
                crl.encode_out(&mut der).unwrap();
                der
            })
            .collect();
        assert_eq!(read, ders);
        assert_eq!(signed.certificates().next().unwrap().unwrap(), certificate);
        let signer = signed.signers().next().unwrap().unwrap();
        signed.verify_signer(&signer, &KeyVerifierProvider::new(&pk)).unwrap();
    }

    // Without CRLs there is no `crls` field.
    let mut scratch = Vec::new();
    let mut builder = SignedDataBuilder::new_vec_backed(CONTENT, &mut scratch).with_crls(&[]);
    builder.add_signer(&sid, signer()).unwrap();
    let message = builder.finish().unwrap();
    let info = ContentInfo::from_ber(&message, &mut []).unwrap();
    assert!(info.signed_data().unwrap().crls.is_none());
}

/// The `std` output sizes its buffers for the CRLs: twelve of them, more than a signer's
/// working space, go out before the first signer.
#[test]
fn the_std_output_makes_room_for_the_crls() {
    let (pk, sk) = ec_key();
    let signer = || KeySigner::new(&sk, &mut DefaultRNG::default()).unwrap();
    let certificate_der = ec_certificate(&pk, &sk);
    let certificate = Certificate::from_der(&certificate_der).unwrap();
    let this_update = Time::new(2026, 12, 1, 0, 0, 0).unwrap();
    let der =
        CRLBuilder::new(certificate.tbs().subject.clone(), this_update).sign(signer()).unwrap();
    let crls = vec![CertificateList::from_der(&der).unwrap(); 12];
    let sid = SignerIdentifier::from_certificate(&certificate);

    let mut builder = SignedDataStreamBuilder::<1>::new_bounded().with_crls(&crls);
    builder.add_signer(&sid, &signer()).unwrap();
    let mut output = StreamOutput::new(Vec::new());
    let mut writer = builder.start_stream(&mut output).unwrap();
    output.write_signed_content(&mut writer, CONTENT).unwrap();
    output.write_signer(&mut writer, &sid, signer()).unwrap();
    output.finish_signed(writer).unwrap();
    let message = output.into_inner();

    let mut scratch = Vec::new();
    let info = ContentInfo::from_ber_vec_backed(&message, &mut scratch).unwrap();
    let signed = info.signed_data().unwrap();
    assert_eq!(signed.crls().count(), 12);
    let signer = signed.signers().next().unwrap().unwrap();
    signed.verify_signer(&signer, &KeyVerifierProvider::new(&pk)).unwrap();
}

/// A stream reader keeps what follows the content as one SEQUENCE, whose header is longer
/// for 64 KiB and over: CRLs of that much are read, and the signer verifies.
#[test]
fn a_stream_reader_reads_crls_of_64_kib_and_over() {
    let (pk, sk) = ec_key();
    let signer = || KeySigner::new(&sk, &mut DefaultRNG::default()).unwrap();
    let certificate_der = ec_certificate(&pk, &sk);
    let certificate = Certificate::from_der(&certificate_der).unwrap();
    let this_update = Time::new(2026, 12, 1, 0, 0, 0).unwrap();
    let der =
        CRLBuilder::new(certificate.tbs().subject.clone(), this_update).sign(signer()).unwrap();
    let count = (1 << 16) / der.len() + 1;
    let crls = vec![CertificateList::from_der(&der).unwrap(); count];
    let sid = SignerIdentifier::from_certificate(&certificate);

    let mut builder = SignedDataStreamBuilder::<1>::new_bounded().with_crls(&crls);
    builder.add_signer(&sid, &signer()).unwrap();
    let mut output = StreamOutput::new(Vec::new());
    let mut writer = builder.start_stream(&mut output).unwrap();
    output.write_signed_content(&mut writer, CONTENT).unwrap();
    output.write_signer(&mut writer, &sid, signer()).unwrap();
    output.finish_signed(writer).unwrap();
    let message = output.into_inner();

    let mut scratch = Vec::new();
    let mut reader = SignedDataStreamReader::new_vec_backed(&mut scratch);
    let mut input = StreamInput::new(&message[..], 1024);
    input.read_header(&mut reader).unwrap();
    let mut read = Vec::new();
    while let Some(piece) = input.read_content(&mut reader).unwrap() {
        read.extend_from_slice(piece);
    }
    assert_eq!(read, CONTENT);
    let trailer = reader.trailer().unwrap();
    assert_eq!(trailer.crls.as_ref().unwrap().iter().count(), count);
    let signer = trailer.signers().next().unwrap().unwrap();
    reader.verify_signer(&signer, &KeyVerifierProvider::new(&pk)).unwrap();
}
