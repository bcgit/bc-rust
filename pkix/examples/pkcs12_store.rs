//! Writes a PKCS #12 key store (RFC 7292) with `PFXCredentialStoreBuilder`, an ML-DSA-65
//! key with its certificate under one alias and a certificate on its own under another,
//! and reads it back with `PFXCredentialStore`.
//!
//! ```text
//! cargo run -p bouncycastle-pkix --example pkcs12_store [file.p12]
//! ```

use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_pkix::asn1::Int;
use bouncycastle_pkix::operator::{CredentialStore, KeySigner};
use bouncycastle_pkix::pkcs::algorithms::ExportablePrivateKey;
use bouncycastle_pkix::pkcs12::{PFXCredentialStore, PFXCredentialStoreBuilder, PKCS12Password};
use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
use bouncycastle_pkix::x509::{CertificateBuilder, NameBuilder, Time, Validity};
use bouncycastle_pqc::mldsa::{MLDSA65, MLDSA65PrivateKey, MLDSA65PublicKey, MLDSATrait};
use bouncycastle_rng::DefaultRNG;

/// A key pair and its self-signed certificate.
fn entity(
    common_name: &str,
    rng: &mut DefaultRNG,
) -> Result<(MLDSA65PublicKey, MLDSA65PrivateKey, Vec<u8>), Box<dyn std::error::Error>> {
    let seed = KeyMaterial::<32>::from_rng_as_type(rng, 32, KeyType::Seed)?;
    let (pk, sk) = MLDSA65::keygen_from_seed(&seed)?;
    let (mut name_scratch, mut spki_scratch) = (Vec::new(), Vec::new());
    let name = NameBuilder::new_vec_backed(&mut name_scratch).with_common_name(common_name);
    let certificate = CertificateBuilder::self_signed(
        Int::new(&[0x01])?,
        name.finish()?,
        Validity::new(Time::new(2026, 1, 1, 0, 0, 0)?, Time::new(2036, 1, 1, 0, 0, 0)?),
        pk.to_spki_vec_backed(&mut spki_scratch)?,
    )
    .sign(KeySigner::new(&sk, rng)?)?;
    Ok((pk, sk, certificate))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut rng = DefaultRNG::default();
    let (_, sk, certificate) = entity("ML-DSA signer", &mut rng)?;
    let (_, _, trusted) = entity("A trust anchor", &mut rng)?;

    // The PrivateKeyInfo: RFC 9881 Section 6's `both`, the seed and the expanded key.
    let mut private_key = vec![0u8; MLDSA65PrivateKey::PRIVATE_KEY_INFO_SCRATCH_LEN];
    let key_info = sk.to_private_key_info(&mut private_key)?;

    // The file: the key encrypted in its bag, the certificates encrypted together, under
    // PBMAC1, each with a salt from the RNG and the default iterations.
    let password = PKCS12Password::new("correct horse battery staple")?;
    let file = PFXCredentialStoreBuilder::new(&password, &mut rng)
        .with_private_key("signer", &key_info, &[&certificate])
        .with_certificate("anchor", &trusted)
        .finish()?;
    private_key.fill(0);
    println!("a key store of {} octets", file.len());
    if let Some(path) = std::env::args().nth(1) {
        std::fs::write(&path, &file)?;
        println!("written to {path}");
    }

    // Reading it verifies the MAC and opens every key.
    let store = PFXCredentialStore::from_ber(&file, &password)?;
    for alias in store.aliases() {
        let credential = store.credential(alias)?.ok_or("an alias with no entry")?;
        let chain = credential.certificates_der();
        println!("key {alias:?}, with {} octets of certificates", chain.len());
        assert_eq!(chain, certificate);
    }
    assert_eq!(store.certificates().collect::<Vec<_>>(), [&certificate[..], &trusted]);
    println!("read back: the key, its certificate and the certificate on its own");
    Ok(())
}
