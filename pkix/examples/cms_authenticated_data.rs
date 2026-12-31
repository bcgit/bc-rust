//! CMS authenticated-data (RFC 5652 Section 9): content under HMAC with SHA-256, with
//! authenticated attributes, for a recipient who holds a password, then verified.
//!
//! ```text
//! cargo run -p bouncycastle-pkix --example cms_authenticated_data
//! ```

use bouncycastle_core::traits::RNG;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_pkix::cms::{AuthenticatedAttributes, AuthenticatedDataBuilder, ContentInfo};
use bouncycastle_pkix::operator::Password;
use bouncycastle_pkix::operator::mac::HMACOutputCalculator;
use bouncycastle_pkix::operator::pbe::{PBKDF2_PWRI_KEK_AES256KeyWrapper, PBKDF2KeyUnwrapper};
use bouncycastle_rng::DefaultRNG;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut rng = DefaultRNG::default();
    let content = b"The quick brown fox jumps over the lazy dog.";
    let password = Password::new("correct horse battery staple")?;

    // The sender: a fresh HMAC key, wrapped under a key derived from the password. With
    // attributes the MAC is over them, the digest of the content among them.
    let calculator = HMACOutputCalculator::<SHA256>::new(&mut rng)?;
    let mut salt = [0u8; 16];
    rng.next_bytes_out(&mut salt)?;
    let mut parameters = [0u8; 64];
    let wrapper =
        PBKDF2_PWRI_KEK_AES256KeyWrapper::<SHA256>::new(&password, &salt, 10_000, &mut parameters)?;
    let mut scratch = Vec::new();
    let mut builder = AuthenticatedDataBuilder::new_vec_backed(&mut scratch, calculator)
        .with_attributes(AuthenticatedAttributes::new());
    builder.add_password_recipient(&wrapper, &mut rng)?;
    let message = builder.finish(content)?;
    println!("authenticated-data: {} octets", message.len());

    // The recipient: the content is returned only once the MAC has verified.
    let info = ContentInfo::from_ber(&message, &mut [])?;
    let authenticated = info.authenticated_data()?;
    let recipient = authenticated.password_recipients().next().ok_or("no password recipient")??;
    let verified = authenticated.verify(&recipient, &PBKDF2KeyUnwrapper::new(&password))?;
    assert_eq!(verified, content);
    println!("verified: {}", String::from_utf8_lossy(verified));
    Ok(())
}
