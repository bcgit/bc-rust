//! Builds a PKCS #12 key store (RFC 7292) holding an ML-DSA-65 private key and its
//! certificate, then reads it back: the key in a shrouded bag and the certificate in an
//! encrypted `SafeContents`, both under PBES2 with AES-256, and the file under PBMAC1
//! (RFC 9579).
//!
//! ```text
//! cargo run -p bouncycastle-pkix --example pkcs12_mldsa [file.p12]
//! ```

use core::num::NonZeroU32;

use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::traits::RNG;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_pkix::asn1::Int;
use bouncycastle_pkix::operator::pbe::PBES2Encryptor;
use bouncycastle_pkix::operator::{KeySigner, KeyVerifierProvider};
use bouncycastle_pkix::pkcs::PrivateKeyInfo;
use bouncycastle_pkix::pkcs12::{
    BagAttributes, BagValue, PFX, PFXBuilder, PKCS12_PBMAC1, PKCS12Password, SafeContents,
    SafeContentsBuilder, SafeContentsInfo,
};
use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
use bouncycastle_pkix::x509::oid::ID_ML_DSA_65;
use bouncycastle_pkix::x509::{
    AlgorithmIdentifier, Certificate, CertificateBuilder, NameBuilder, Time, Validity,
};
use bouncycastle_pqc::mldsa::{MLDSA65, MLDSATrait};
use bouncycastle_rng::DefaultRNG;

const ITERATIONS: NonZeroU32 = NonZeroU32::new(10_000).unwrap();

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut rng = DefaultRNG::default();

    // The key pair, from a seed: the seed is the form of the private key that is stored.
    let seed = KeyMaterial::<32>::from_rng_as_type(&mut rng, 32, KeyType::Seed)?;
    let (pk, sk) = MLDSA65::keygen_from_seed(&seed)?;

    // Its self-signed certificate.
    let (mut name_scratch, mut spki_scratch) = (Vec::new(), Vec::new());
    let name = NameBuilder::new_vec_backed(&mut name_scratch)
        .with_common_name("ML-DSA signer")
        .finish()?;
    let certificate = CertificateBuilder::self_signed(
        Int::new(&[0x01])?,
        name,
        Validity::new(Time::new(2026, 1, 1, 0, 0, 0)?, Time::new(2036, 1, 1, 0, 0, 0)?),
        pk.to_spki_vec_backed(&mut spki_scratch)?,
    )
    .sign(KeySigner::new(&sk, &mut rng)?)?;

    // The PrivateKeyInfo: RFC 9881 Section 6's `seed [0] OCTET STRING (SIZE (32))`.
    let mut private_key = [0u8; 34];
    private_key[..2].copy_from_slice(&[0x80, 0x20]);
    private_key[2..].copy_from_slice(seed.ref_to_bytes());
    let key_info = PrivateKeyInfo::new(AlgorithmIdentifier::new(ID_ML_DSA_65), &private_key);

    // Salts for the three derivations, and the password.
    let mut salts = [[0u8; 16]; 3];
    for salt in &mut salts {
        rng.next_bytes_out(salt)?;
    }
    let password = PKCS12Password::new("correct horse battery staple")?;
    // The key and its certificate are matched by the identifier they share.
    let attributes =
        BagAttributes::none().with_friendly_name("ml-dsa-65 signer").with_local_key_id(&[0x01]);

    // One SafeContents with the key, encrypted in its bag ...
    let (mut key_params, mut keys_scratch) = ([0u8; 128], Vec::new());
    let key_encryptor = PBES2Encryptor::<SHA256, 32>::new(
        password.as_utf8(),
        &salts[0],
        ITERATIONS,
        &mut rng,
        &mut key_params,
    )?;
    let keys = SafeContentsBuilder::new_vec_backed(&mut keys_scratch)
        .with_shrouded_key(&key_info, key_encryptor, &attributes)
        .finish()?;

    // ... and one with the certificate, which is encrypted whole.
    let (mut cert_params, mut certs_scratch) = ([0u8; 128], Vec::new());
    let cert_encryptor = PBES2Encryptor::<SHA256, 32>::new(
        password.as_utf8(),
        &salts[1],
        ITERATIONS,
        &mut rng,
        &mut cert_params,
    )?;
    let certs = SafeContentsBuilder::new_vec_backed(&mut certs_scratch)
        .with_certificate(&certificate, &attributes)
        .finish()?;

    // The file, with its MAC.
    let (mut mac_params, mut pfx_scratch) = ([0u8; 128], Vec::new());
    let mac = PKCS12_PBMAC1::<SHA256>::new(&password, &salts[2], ITERATIONS, &mut mac_params)?;
    let pfx_der = PFXBuilder::new_vec_backed(&mut pfx_scratch)
        .with_encrypted_safe_contents(certs, cert_encryptor)
        .with_safe_contents(keys)
        .build(mac)?;
    private_key.fill(0);
    println!("a key store of {} octets", pfx_der.len());
    if let Some(path) = std::env::args().nth(1) {
        std::fs::write(&path, &pfx_der)?;
        println!("written to {path}");
    }

    // Reading it: the MAC first, then the contents.
    let pfx = PFX::from_ber(&pfx_der, &mut [])?;
    pfx.verify_mac(&password)?;
    let decryptor = password.decryptor();
    let mut work = vec![0u8; pfx_der.len()];
    let (mut found_key, mut found_certificate) = (None, None);
    for info in pfx.authenticated_safe()?.iter() {
        let mut opened = vec![0u8; pfx_der.len()];
        let safe = match info? {
            SafeContentsInfo::Plain(safe) => safe,
            SafeContentsInfo::Encrypted(encrypted) => {
                let len = SafeContents::decrypt_out(&encrypted, &decryptor, &mut opened)?;
                SafeContents::from_ber(&opened[..len], &mut [])?
            }
            SafeContentsInfo::Other(_) => continue,
        };
        for bag in safe.iter() {
            let bag = bag?;
            match bag.value()? {
                BagValue::ShroudedKey(encrypted) => {
                    let len = encrypted.decrypt_out(&decryptor, &mut work)?;
                    let key_info = PrivateKeyInfo::from_der(&work[..len])?;
                    assert_eq!(key_info.private_key_algorithm.algorithm, ID_ML_DSA_65);
                    let seed = &key_info.private_key.as_bytes()[2..];
                    let seed = KeyMaterial::<32>::from_bytes_as_type(seed, KeyType::Seed)?;
                    found_key = Some(MLDSA65::keygen_from_seed(&seed)?);
                }
                BagValue::Cert(cert) => {
                    found_certificate = Some(cert.x509_certificate_der()?.to_vec())
                }
                _ => {}
            }
        }
    }
    work.fill(0);

    // The key that came out is the one the certificate is for.
    let (found_pk, _found_sk) = found_key.ok_or("no key in the store")?;
    let found_certificate = found_certificate.ok_or("no certificate in the store")?;
    Certificate::from_der(&found_certificate)?
        .verify_signature(&KeyVerifierProvider::new(&found_pk))?;
    println!("read back: the key verifies its certificate");
    Ok(())
}
