//! Builds a BCFKS key store, Bouncy Castle's, holding an ECDSA P-256 private key with its
//! certificate under the key's own password, the certificate again as one the store
//! trusts and an AES key, at Bouncy Castle Java's defaults, then reads it back. A Java
//! `KeyStore.getInstance("BCFKS", "BC")` loads the file.
//!
//! ```text
//! cargo run --release -p bouncycastle-pkix --example bcfks_round_trip [file.bcfks]
//! ```

use bouncycastle_core::traits::{KeyPairGenerator, RNG};
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
use bouncycastle_pkix::asn1::{GeneralizedTime, Int, OctetString, oid};
use bouncycastle_pkix::bcfks::{
    BCFKSBuilder, BCFKSCredentialStore, BCFKSDecryptor, BCFKSProtection, ObjectStore, SecretKeyData,
};
use bouncycastle_pkix::operator::{CredentialStore, KeySigner};
use bouncycastle_pkix::pkcs::algorithms::ExportablePrivateKey;
use bouncycastle_pkix::pkcs12::PKCS12Password;
use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
use bouncycastle_pkix::x509::{CertificateBuilder, NameBuilder, Time, Validity};
use bouncycastle_rng::DefaultRNG;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut rng = DefaultRNG::default();

    // The key pair and its self-signed certificate.
    let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng)?;
    let (mut name_scratch, mut spki_scratch) = (Vec::new(), Vec::new());
    let name = NameBuilder::new_vec_backed(&mut name_scratch)
        .with_common_name("BCFKS example")
        .finish()?;
    let certificate = CertificateBuilder::self_signed(
        Int::new(&[0x01])?,
        name,
        Validity::new(Time::new(2026, 12, 1, 0, 0, 0)?, Time::new(2036, 12, 1, 0, 0, 0)?),
        pk.to_spki_vec_backed(&mut spki_scratch)?,
    )
    .sign(KeySigner::new(&sk, &mut rng)?)?;
    type Key = ECDSAPrivateKey<P256, SHA256>;
    let mut private_key = vec![0u8; Key::PRIVATE_KEY_INFO_SCRATCH_LEN];
    let key_info = sk.to_private_key_info(&mut private_key)?;

    // An AES-256 key, which Java names by NIST's `aes` arc whatever its length.
    let mut aes = [0u8; 32];
    rng.next_bytes_out(&mut aes)?;
    let secret = SecretKeyData {
        key_algorithm: oid!("2.16.840.1.101.3.4.1"),
        key_bytes: OctetString::new(&aes),
    };

    // The store: each key is encrypted as it is added, and the whole as it is finished.
    let store_password = PKCS12Password::new("correct horse battery staple")?;
    let key_password = PKCS12Password::new("the key's own password")?;
    let mut scratch = Vec::new();
    let store =
        BCFKSBuilder::new_vec_backed(&mut scratch, GeneralizedTime::new(2026, 12, 30, 0, 0, 0, 0)?)
            .with_private_key("signer", &key_info, &[&certificate], &key_password, &mut rng)
            .with_certificate("trusted", &certificate)
            .with_secret_key("aes", &secret, &key_password, &mut rng)
            .finish(&store_password, BCFKSProtection::new(), &mut rng)?;
    private_key.fill(0);
    println!("a key store of {} octets", store.len());
    if let Some(path) = std::env::args().nth(1) {
        std::fs::write(&path, &store)?;
        println!("written to {path}");
    }

    // Reading it: the MAC first, then the data, then each key under its password.
    let decryptor = BCFKSDecryptor::new(&store_password);
    let verified = ObjectStore::from_der(&store)?.verify_mac(&decryptor)?;
    let credentials =
        BCFKSCredentialStore::from_verified(&verified, &decryptor, &[("signer", &key_password)])?;
    let credential = credentials.credential("signer")?.ok_or("no key in the store")?;
    assert_eq!(credential.certificates_der(), certificate);
    assert_eq!(credentials.certificate_der("trusted"), Some(&certificate[..]));

    let mut data = vec![0u8; verified.store_data_out_len()];
    let data = verified.store_data_out(&decryptor, &mut data)?;
    let mut key = [0u8; 128];
    let entry = data.entry("aes")?.ok_or("no secret key in the store")?;
    let read = entry.secret_key()?.secret_key_out(&decryptor.under(&key_password), &mut key)?;
    assert_eq!(read.key_bytes.as_bytes(), aes);
    println!("read back: a private key with its certificate, a certificate and a secret key");
    Ok(())
}
