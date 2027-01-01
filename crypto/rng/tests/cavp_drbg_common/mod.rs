//! The reader of the NIST CAVP DRBG response files and the CAVP procedure, shared by
//! `cavp_hash_drbg.rs`, `cavp_hmac_drbg.rs` and `cavp_ctr_drbg.rs`: the mechanisms' files have one
//! format.

use bouncycastle_core::errors::EntropySourceError;
use bouncycastle_core::hex::decode as hex_decode;
use bouncycastle_core::key_material::{KeyMaterial512, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core_test_framework::test_data_loaders::bc_test_data;
use bouncycastle_rng::hazmat::NewUninitialized;
use bouncycastle_rng::{
    EntropySource, EntropySupplied, ReseedPolicy, ReseedingDRBG, SP800_90A_DRBG,
};

/// One `COUNT` block: the fields in file order, with the two `AdditionalInput` lines kept apart.
#[derive(Default)]
pub struct Record {
    count: String,
    entropy: Vec<u8>,
    nonce: Vec<u8>,
    personalization: Vec<u8>,
    entropy_reseed: Option<Vec<u8>>,
    additional_reseed: Vec<u8>,
    additional: Vec<Vec<u8>>,
    entropy_pr: Vec<Vec<u8>>,
    returned_bits: Vec<u8>,
}

/// Every record, tagged with the name of its section: the hash, or the cipher and whether the
/// derivation function is used.
fn parse(contents: &str) -> Vec<(&str, Record)> {
    let mut out = Vec::new();
    let mut name: Option<&str> = None;
    let mut record: Option<Record> = None;
    for line in contents.lines().map(str::trim) {
        if line.starts_with('#') {
            continue;
        }
        if line.is_empty() {
            if let (Some(n), Some(r)) = (name, record.take()) {
                out.push((n, r));
            }
            continue;
        }
        if let Some(section) = line.strip_prefix('[') {
            let section = section.trim_end_matches(']');
            if !section.contains('=') {
                name = Some(section);
            }
            continue;
        }
        let (key, value) = line.split_once('=').expect("a `key = value` line");
        let (key, value) = (key.trim(), value.trim());
        let bytes = || hex_decode(value).expect("hex");
        if key == "COUNT" {
            record = Some(Record { count: value.to_string(), ..Default::default() });
            continue;
        }
        let r = record.as_mut().expect("a field inside a COUNT block");
        match key {
            "EntropyInput" => r.entropy = bytes(),
            "Nonce" => r.nonce = bytes(),
            "PersonalizationString" => r.personalization = bytes(),
            "EntropyInputReseed" => r.entropy_reseed = Some(bytes()),
            "AdditionalInputReseed" => r.additional_reseed = bytes(),
            "AdditionalInput" => r.additional.push(bytes()),
            "EntropyInputPR" => r.entropy_pr.push(bytes()),
            "ReturnedBits" => r.returned_bits = bytes(),
            other => panic!("unexpected field {other}"),
        }
    }
    if let (Some(n), Some(r)) = (name, record.take()) {
        out.push((n, r));
    }
    out
}

fn seed(bytes: &[u8]) -> KeyMaterial512 {
    KeyMaterial512::from_bytes_as_type(bytes, KeyType::Seed).expect("a seed")
}

/// Drives one record as the CAVP procedure does and returns the second generate's output.
pub fn run<D: SP800_90A_DRBG + NewUninitialized>(
    r: &Record,
    strength: SecurityStrength,
) -> Vec<u8> {
    let mut drbg = D::new_uninitialized();
    drbg.instantiate(false, seed(&r.entropy), &seed(&r.nonce), &r.personalization, strength)
        .unwrap_or_else(|e| panic!("COUNT {}: instantiate: {e:?}", r.count));
    if let Some(entropy_reseed) = &r.entropy_reseed {
        drbg.reseed(&seed(entropy_reseed), &r.additional_reseed)
            .unwrap_or_else(|e| panic!("COUNT {}: reseed: {e:?}", r.count));
    }
    assert_eq!(r.additional.len(), 2, "COUNT {}: two AdditionalInput lines", r.count);
    // Through `generate_out`, so that the vectors run without the crate's `alloc` feature.
    let mut out = vec![0u8; r.returned_bits.len()];
    drbg.generate_out(&r.additional[0], &mut out)
        .unwrap_or_else(|e| panic!("COUNT {}: first generate: {e:?}", r.count));
    drbg.generate_out(&r.additional[1], &mut out)
        .unwrap_or_else(|e| panic!("COUNT {}: second generate: {e:?}", r.count));
    out
}

/// The entropy inputs of a record, in the order the DRBG asks for them.
struct VectorSource(std::vec::IntoIter<Vec<u8>>);

impl EntropySource for VectorSource {
    fn get_entropy_out(
        &mut self,
        _min_entropy_bits: usize,
        out: &mut [u8],
    ) -> Result<EntropySupplied, EntropySourceError> {
        let entropy = self.0.next().expect("one entropy input for each request");
        out[..entropy.len()].copy_from_slice(&entropy);
        Ok(EntropySupplied { len: entropy.len(), entropy_bits: 8 * entropy.len() })
    }

    fn is_prediction_resistant(&self) -> bool {
        true
    }

    fn is_full_entropy(&self) -> bool {
        true
    }
}

/// Drives one record of a prediction-resistance file through a [`ReseedingDRBG`] over `D`, whose
/// source gives the record's entropy inputs, and returns the second generate's output. The nonce
/// goes at the end of the first entropy input, next to which every mechanism puts it.
pub fn run_prediction_resistance<D: SP800_90A_DRBG + NewUninitialized>(r: &Record) -> Vec<u8> {
    assert_eq!((r.additional.len(), r.entropy_pr.len()), (2, 2), "COUNT {}", r.count);
    let first = [r.entropy.as_slice(), &r.nonce].concat();
    let source =
        VectorSource(vec![first, r.entropy_pr[0].clone(), r.entropy_pr[1].clone()].into_iter());
    let mut drbg =
        ReseedingDRBG::<D, _>::new(source, &r.personalization, ReseedPolicy::PredictionResistance)
            .unwrap_or_else(|e| panic!("COUNT {}: new: {e:?}", r.count));
    let mut out = vec![0u8; r.returned_bits.len()];
    for additional in &r.additional {
        drbg.generate_out(additional, &mut out)
            .unwrap_or_else(|e| panic!("COUNT {}: generate: {e:?}", r.count));
    }
    out
}

/// Runs each of `sections`, named as in the file, of `crypto/cavp/drbg/{dir}/{file}` through its
/// function, a call of [`run`] or [`run_prediction_resistance`], and asserts that it has 240
/// records. Other sections are skipped.
pub fn check_file(dir: &str, file: &str, sections: &[(&str, fn(&Record) -> Vec<u8>)]) {
    let contents = bc_test_data(&format!("crypto/cavp/drbg/{dir}"), file);
    let records = parse(&contents);
    for (section, run) in sections {
        let mut count = 0;
        for (_, r) in records.iter().filter(|(name, _)| name == section) {
            assert_eq!(run(r), r.returned_bits, "{dir}/{file} {section} COUNT {}", r.count);
            count += 1;
        }
        println!("{dir}/{file}: {count} {section} vectors passed");
        assert_eq!(count, 240, "{dir}/{file}: the [{section}] section");
    }
}
