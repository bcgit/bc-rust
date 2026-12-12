//! An evidence record (RFC 4998) from its making to its second renewal, every party in one
//! program: an archive puts three documents under one time-stamp and takes an evidence
//! record for one of them; it renews the record's time-stamp, then its hash tree under
//! SHA-512; and a relying party checks the record against the document and verifies each
//! time-stamp. The record is written to the path given as the first argument (default
//! `document.ers`).
//!
//! ```text
//! cargo run -p bouncycastle-pkix --example ers_round_trip -- document.ers
//! openssl asn1parse -inform DER -in document.ers
//! ```
//!
//! Verifying against the certificate the TSA here hands over proves only that the record
//! is consistent with itself; a real relying party trusts each TSA's certificate first, as
//! of the time of the time-stamp that follows (RFC 4998 Section 5.3).

use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
use bouncycastle_pkix::asn1::{GeneralizedTime, Int, OID, oid};
use bouncycastle_pkix::ers::{ArchiveTimeStampBuilder, EvidenceRecord};
use bouncycastle_pkix::operator::KeySigner;
use bouncycastle_pkix::operator::oid::{ID_SHA256, ID_SHA512};
use bouncycastle_pkix::tsp::{MessageImprint, TimeStampReq, TimeStampTokenBuilder};
use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
use bouncycastle_pkix::x509::{
    CertificateBuilder, ExtensionsBuilder, NameBuilder, Time, Validity, oid as x509_oid,
};
use bouncycastle_rng::DefaultRNG;

const DOCUMENT: &[u8] = b"The quick brown fox jumps over the lazy dog.";
const OTHERS: [&[u8]; 2] = [b"another document", b"and a third"];

type TsaKey = ECDSAPrivateKey<P256, SHA256>;
type Fallible<T> = Result<T, Box<dyn std::error::Error>>;

/// A TSA: its key and certificate, and the minutes on its clock.
struct Tsa {
    key: TsaKey,
    certificate: Vec<u8>,
    minute: u8,
}

fn main() -> Fallible<()> {
    let path = std::env::args().nth(1).unwrap_or_else(|| "document.ers".to_owned());
    let mut tsa = Tsa::new()?;

    // --- The archive makes the record -------------------------------------------------

    // One hash tree over everything archived today, one time-stamp over its root, and a
    // record for each document with the part of the tree that leads from it to the root.
    let mut builder = ArchiveTimeStampBuilder::new(ID_SHA256)?;
    let index = builder.add_data_object(DOCUMENT)?;
    for other in OTHERS {
        builder.add_data_object(other)?;
    }
    let token = tsa.time_stamp(ID_SHA256, &builder.root_hash()?)?;
    let record_der = builder.evidence_record(index, &token)?;

    // --- Before the TSA's certificate or signature algorithm fails ---------------------

    // Time-stamp renewal: a new time-stamp over the last one.
    let record = EvidenceRecord::from_ber(&record_der, &mut [])?;
    let token = tsa.time_stamp(ID_SHA256, &record.time_stamp_renewal_hash()?)?;
    let record_der = record.renew_time_stamp(&token)?;

    // --- Before SHA-256 fails ---------------------------------------------------------

    // Hash-tree renewal: the document is hashed again, under SHA-512, with everything
    // the record holds so far.
    let record = EvidenceRecord::from_ber(&record_der, &mut [])?;
    let documents = [DOCUMENT];
    let renewal_hash = record.hash_tree_renewal_hash(&ID_SHA512, &documents)?;
    let token = tsa.time_stamp(ID_SHA512, &renewal_hash)?;
    let record_der = record.renew_hash_tree(&ID_SHA512, &documents, &token)?;
    std::fs::write(&path, &record_der)?;
    println!("wrote {path} ({} bytes)", record_der.len());

    // --- The relying party checks -----------------------------------------------------

    // The hash trees and the order of the time-stamps against the document, then each
    // time-stamp's signature.
    let record = EvidenceRecord::from_ber(&record_der, &mut [])?;
    record.verify_data_objects(&documents)?;
    for chain in record.archive_time_stamp_chains() {
        for archive_time_stamp in chain?.value.iter() {
            let token = archive_time_stamp?.time_stamp_token()?;
            token.verify_by_certificate(&tsa.certificate)?;
            println!("time-stamped at {:?}", token.tst_info().gen_time);
        }
    }
    Ok(())
}

impl Tsa {
    /// A key and a self-signed certificate whose extended key usage is critical and names
    /// time-stamping alone (RFC 3161 Section 2.3).
    fn new() -> Fallible<Self> {
        let mut rng = DefaultRNG::default();
        let (pk, key) = TsaKey::generate(&mut rng)?;
        let mut spki_scratch = Vec::new();
        let mut name_scratch = Vec::new();
        let name = NameBuilder::new_vec_backed(&mut name_scratch)
            .with_common_name("Example TSA")
            .finish()?;
        let mut extensions_scratch = Vec::new();
        let extensions = ExtensionsBuilder::new_vec_backed(&mut extensions_scratch)
            .with_extended_key_usage(true, &[x509_oid::ID_KP_TIME_STAMPING])
            .finish()?;
        let certificate = CertificateBuilder::self_signed(
            Int::new(&[0x01])?,
            name,
            Validity::new(Time::new(2026, 1, 1, 0, 0, 0)?, Time::new(2036, 1, 1, 0, 0, 0)?),
            pk.to_spki_vec_backed(&mut spki_scratch)?,
        )
        .with_extensions(extensions)
        .sign(KeySigner::new(&key, &mut rng)?)?;
        Ok(Tsa { key, certificate, minute: 0 })
    }

    /// The TSA's token over `digest`, a minute after its last.
    fn time_stamp(&mut self, algorithm: OID<'static>, digest: &[u8]) -> Fallible<Vec<u8>> {
        let mut rng = DefaultRNG::default();
        let request = TimeStampReq::new(MessageImprint::new(algorithm, digest));
        self.minute += 1;
        let serial_number = [self.minute];
        let token = TimeStampTokenBuilder::for_request(
            &self.certificate,
            &request,
            oid!("1.3.6.1.4.1.22554.5.1"),
            Int::new(&serial_number)?,
            GeneralizedTime::new(2026, 12, 11, 9, self.minute, 0, 0)?,
        )?
        .sign(KeySigner::new(&self.key, &mut rng)?)?;
        Ok(token)
    }
}
