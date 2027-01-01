//! The RNG a recipient is added with: wrappers of each kind alive together and served by
//! one RNG, a key agreement wrapper's originator key generated for each recipient, and a
//! failing RNG's error as the error of the add, which leaves the builder as it was.

#![cfg(all(
    feature = "alloc",
    feature = "aes",
    feature = "ecdh",
    feature = "mlkem",
    feature = "pbe",
    feature = "rsa"
))]

use bouncycastle_core::errors::RNGError;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{HashOneShot, KeyPairGenerator, RNG};
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::P256;
use bouncycastle_ec::eccdh::ECCDHPrivateKey;
use bouncycastle_ec::x25519::{X25519, X25519PrivateKey};
use bouncycastle_modexp::rsa::{RSA2048, RSAKEMPrivateKey};
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::OctetString;
use bouncycastle_pkix::cms::{
    AuthEnvelopedDataBuilder, ContentInfo, EnvelopedDataBuilder, OriginatorIdentifierOrKey,
    RecipientIdentifier, RecipientInfo,
};
use bouncycastle_pkix::operator::Password;
use bouncycastle_pkix::operator::aes::{
    AES_GCMOutputEncryptor, AESKeyWrap, AESMode, AESOutputEncryptor,
};
use bouncycastle_pkix::operator::ecdh::ECDHKeyWrapper;
use bouncycastle_pkix::operator::kem::{KEM_AESKeyUnwrapper, KEM_AESKeyWrapper};
use bouncycastle_pkix::operator::key_agree::KeyAgreeRecipientKeyUnwrapper;
use bouncycastle_pkix::operator::mac::MIN_ITERATIONS;
use bouncycastle_pkix::operator::oid::ID_SHA256;
use bouncycastle_pkix::operator::pbe::{
    PBES2Encryptor, PBKDF2_PWRI_KEKKeyWrapper, PBKDF2KeyUnwrapper,
};
use bouncycastle_pkix::operator::rsa_oaep::{RSA_OAEPKeyUnwrapper, RSA_OAEPKeyWrapper};
use bouncycastle_pkix::operator::xdh::{XDH_HKDF, XDHKeyWrapper};
use bouncycastle_pkix::tsp::{MessageImprint, TSPError, TimeStampReq};
use bouncycastle_pqc::mlkem::MLKEM768PrivateKey;
use bouncycastle_rng::DefaultRNG;

const CONTENT: &[u8] = b"one RNG, every recipient";
const SALT: [u8; 8] = [0x5A; 8];

fn rid(name: &'static [u8]) -> RecipientIdentifier<'static> {
    RecipientIdentifier::SubjectKeyIdentifier(OctetString::new(name))
}

fn kek() -> AESKeyWrap<16> {
    let kek = KeyMaterial::<16>::from_bytes_as_type(&[7; 16], KeyType::SymmetricCipherKey).unwrap();
    AESKeyWrap::<16>::from_key_material(&kek).unwrap()
}

/// An RNG that draws until `failing` is set, and counts its draws.
struct Switched {
    failing: bool,
    draws: usize,
    rng: DefaultRNG,
}

impl Switched {
    fn new() -> Self {
        Switched { failing: false, draws: 0, rng: DefaultRNG::default() }
    }

    fn draw(&mut self) -> Result<(), RNGError> {
        if self.failing {
            return Err(RNGError::GenericError("switched off"));
        }
        self.draws += 1;
        Ok(())
    }
}

impl RNG for Switched {
    fn next_int(&mut self) -> Result<u32, RNGError> {
        self.draw()?;
        self.rng.next_int()
    }

    fn next_bytes_out(&mut self, out: &mut [u8]) -> Result<usize, RNGError> {
        self.draw()?;
        self.rng.next_bytes_out(out)
    }

    fn fill_keymaterial_out(&mut self, out: &mut dyn KeyMaterialTrait) -> Result<usize, RNGError> {
        self.draw()?;
        self.rng.fill_keymaterial_out(out)
    }

    fn security_strength(&self) -> SecurityStrength {
        self.rng.security_strength()
    }
}

/// The originator key of each key agreement recipient of `message`, in the message's order.
fn originator_keys(message: &[u8]) -> Vec<Vec<u8>> {
    let info = ContentInfo::from_ber(message, &mut []).unwrap();
    let enveloped = info.enveloped_data().unwrap();
    let keys = enveloped.recipients().filter_map(|recipient| match recipient.unwrap() {
        RecipientInfo::KeyAgree(recipient) => match recipient.originator {
            OriginatorIdentifierOrKey::OriginatorKey(key) => Some(key.public_key.data().to_vec()),
            _ => panic!("an originator key"),
        },
        _ => None,
    });
    keys.collect()
}

/// A wrapper of each kind is made before any is used and holds no RNG: the one RNG is
/// lent to each add in turn, and each recipient opens the message.
#[test]
fn wrappers_alive_together_are_served_by_one_rng() {
    let mut rng = Switched::new();
    let (rsa_pk, rsa_sk) = RSAKEMPrivateKey::<RSA2048>::generate(&mut rng).unwrap();
    let (kem_pk, kem_sk) = MLKEM768PrivateKey::generate(&mut rng).unwrap();
    let (ec_pk, ec_sk) = ECCDHPrivateKey::<P256>::generate(&mut rng).unwrap();
    let (x_pk, x_sk) = X25519PrivateKey::generate(&mut rng).unwrap();
    let pw = Password::from_bytes(b"a longer pass phrase").unwrap();
    let mut pwri_scratch = [0u8; 64];

    let rsa_wrapper = RSA_OAEPKeyWrapper::<_, SHA256>::new(&rsa_pk);
    let kem_wrapper = KEM_AESKeyWrapper::<_, SHA256, 32>::new(&kem_pk);
    let ec_wrapper = ECDHKeyWrapper::<P256, SHA256, 32>::new(&ec_pk);
    let x_wrapper = XDHKeyWrapper::<X25519, XDH_HKDF<SHA256>, 32>::new(&x_pk);
    let pwri =
        PBKDF2_PWRI_KEKKeyWrapper::<SHA256, 16>::new(&pw, &SALT, MIN_ITERATIONS, &mut pwri_scratch)
            .unwrap();

    let mut scratch = vec![0u8; 8192];
    let encryptor = AESOutputEncryptor::<32>::new(AESMode::CBC, &mut rng).unwrap();
    let mut builder = EnvelopedDataBuilder::new(&mut scratch, encryptor);
    let mut before = rng.draws;
    // Each of these draws; the AES key wrap of a KEK recipient does not.
    builder.add_key_trans_recipient(&rid(b"rsa"), &rsa_wrapper, &mut rng).unwrap();
    assert!(rng.draws > before);
    before = rng.draws;
    builder.add_kem_recipient(&rid(b"kem"), &kem_wrapper, &mut rng).unwrap();
    assert!(rng.draws > before);
    before = rng.draws;
    builder.add_key_agree_recipient(&rid(b"ecdh"), &ec_wrapper, &mut rng).unwrap();
    assert!(rng.draws > before);
    before = rng.draws;
    builder.add_key_agree_recipient(&rid(b"xdh"), &x_wrapper, &mut rng).unwrap();
    assert!(rng.draws > before);
    before = rng.draws;
    builder.add_password_recipient(&pwri, &mut rng).unwrap();
    assert!(rng.draws > before);
    before = rng.draws;
    builder.add_kek_recipient(b"kek", &kek(), &mut rng).unwrap();
    assert_eq!(rng.draws, before);
    let message = builder.finish(CONTENT).unwrap();

    let info = ContentInfo::from_ber(&message, &mut []).unwrap();
    let enveloped = info.enveloped_data().unwrap();
    assert_eq!(enveloped.recipients().count(), 6);
    let by = |name| enveloped.recipient_for(&rid(name)).unwrap();
    let rsa = RSA_OAEPKeyUnwrapper::new(&rsa_sk);
    assert_eq!(enveloped.decrypt(&by(b"rsa"), &rsa).unwrap(), CONTENT);
    let kem = KEM_AESKeyUnwrapper::new(&kem_sk);
    assert_eq!(enveloped.decrypt(&by(b"kem"), &kem).unwrap(), CONTENT);
    let ecdh = KeyAgreeRecipientKeyUnwrapper::new(&ec_sk);
    assert_eq!(enveloped.decrypt(&by(b"ecdh"), &ecdh).unwrap(), CONTENT);
    let xdh = KeyAgreeRecipientKeyUnwrapper::new(&x_sk);
    assert_eq!(enveloped.decrypt(&by(b"xdh"), &xdh).unwrap(), CONTENT);
    let by_password = enveloped.password_recipients().next().unwrap().unwrap();
    let password = PBKDF2KeyUnwrapper::new(&pw);
    assert_eq!(enveloped.decrypt(&by_password, &password).unwrap(), CONTENT);
    let by_kek = enveloped.recipient_for_kek(b"kek").unwrap();
    assert_eq!(enveloped.decrypt(&by_kek, &kek()).unwrap(), CONTENT);
}

/// One key agreement wrapper added twice generates an originator key each time: the two
/// entries carry different keys, and the recipient opens the message through either.
#[test]
fn a_key_agreement_wrapper_generates_an_originator_key_for_each_recipient() {
    let mut rng = DefaultRNG::default();
    let (ec_pk, ec_sk) = ECCDHPrivateKey::<P256>::generate(&mut rng).unwrap();
    let (x_pk, x_sk) = X25519PrivateKey::generate(&mut rng).unwrap();
    let ec_wrapper = ECDHKeyWrapper::<P256, SHA256, 32>::new(&ec_pk);
    let x_wrapper = XDHKeyWrapper::<X25519, XDH_HKDF<SHA256>, 32>::new(&x_pk);

    let mut scratch = vec![0u8; 4096];
    let encryptor = AESOutputEncryptor::<32>::new(AESMode::CBC, &mut rng).unwrap();
    let mut builder = EnvelopedDataBuilder::new(&mut scratch, encryptor);
    builder.add_key_agree_recipient(&rid(b"ecdh-1"), &ec_wrapper, &mut rng).unwrap();
    builder.add_key_agree_recipient(&rid(b"ecdh-2"), &ec_wrapper, &mut rng).unwrap();
    builder.add_key_agree_recipient(&rid(b"xdh-1"), &x_wrapper, &mut rng).unwrap();
    builder.add_key_agree_recipient(&rid(b"xdh-2"), &x_wrapper, &mut rng).unwrap();
    let message = builder.finish(CONTENT).unwrap();

    let keys = originator_keys(&message);
    // The entries are a SET OF, in DER's order: the shorter X25519 ones come first.
    assert_eq!(keys.iter().map(Vec::len).collect::<Vec<_>>(), [32, 32, 65, 65]);
    assert_ne!(keys[0], keys[1]);
    assert_ne!(keys[2], keys[3]);

    let info = ContentInfo::from_ber(&message, &mut []).unwrap();
    let enveloped = info.enveloped_data().unwrap();
    let ecdh = KeyAgreeRecipientKeyUnwrapper::new(&ec_sk);
    let xdh = KeyAgreeRecipientKeyUnwrapper::new(&x_sk);
    for name in [&b"ecdh-1"[..], b"ecdh-2"] {
        let by = enveloped
            .recipient_for(&RecipientIdentifier::SubjectKeyIdentifier(OctetString::new(name)));
        assert_eq!(enveloped.decrypt(&by.unwrap(), &ecdh).unwrap(), CONTENT);
    }
    for name in [&b"xdh-1"[..], b"xdh-2"] {
        let by = enveloped
            .recipient_for(&RecipientIdentifier::SubjectKeyIdentifier(OctetString::new(name)));
        assert_eq!(enveloped.decrypt(&by.unwrap(), &xdh).unwrap(), CONTENT);
    }
}

/// With an RNG that fails, each kind of recipient whose wrapper draws is refused with an
/// error and is not added, and the builder goes on as it was: a recipient added with a
/// working RNG is the message's one recipient, and opens it.
#[test]
fn a_failing_rng_refuses_the_recipient_and_leaves_the_builder_usable() {
    let mut rng = Switched::new();
    let (rsa_pk, rsa_sk) = RSAKEMPrivateKey::<RSA2048>::generate(&mut rng).unwrap();
    let (kem_pk, _) = MLKEM768PrivateKey::generate(&mut rng).unwrap();
    let (ec_pk, _) = ECCDHPrivateKey::<P256>::generate(&mut rng).unwrap();
    let (x_pk, _) = X25519PrivateKey::generate(&mut rng).unwrap();
    let pw = Password::from_bytes(b"a longer pass phrase").unwrap();
    let mut pwri_scratch = [0u8; 64];
    let rsa_wrapper = RSA_OAEPKeyWrapper::<_, SHA256>::new(&rsa_pk);
    let kem_wrapper = KEM_AESKeyWrapper::<_, SHA256, 32>::new(&kem_pk);
    let ec_wrapper = ECDHKeyWrapper::<P256, SHA256, 32>::new(&ec_pk);
    let x_wrapper = XDHKeyWrapper::<X25519, XDH_HKDF<SHA256>, 32>::new(&x_pk);
    let pwri =
        PBKDF2_PWRI_KEKKeyWrapper::<SHA256, 16>::new(&pw, &SALT, MIN_ITERATIONS, &mut pwri_scratch)
            .unwrap();
    let rsa = RSA_OAEPKeyUnwrapper::new(&rsa_sk);

    let mut scratch = vec![0u8; 8192];
    let encryptor = AESOutputEncryptor::<32>::new(AESMode::CBC, &mut rng).unwrap();
    let mut builder = EnvelopedDataBuilder::new(&mut scratch, encryptor);
    rng.failing = true;
    assert!(builder.add_key_trans_recipient(&rid(b"rsa"), &rsa_wrapper, &mut rng).is_err());
    assert!(builder.add_kem_recipient(&rid(b"kem"), &kem_wrapper, &mut rng).is_err());
    assert!(builder.add_key_agree_recipient(&rid(b"ecdh"), &ec_wrapper, &mut rng).is_err());
    assert!(builder.add_key_agree_recipient(&rid(b"xdh"), &x_wrapper, &mut rng).is_err());
    assert!(builder.add_password_recipient(&pwri, &mut rng).is_err());
    rng.failing = false;
    builder.add_key_trans_recipient(&rid(b"rsa"), &rsa_wrapper, &mut rng).unwrap();
    let message = builder.finish(CONTENT).unwrap();
    let info = ContentInfo::from_ber(&message, &mut []).unwrap();
    let enveloped = info.enveloped_data().unwrap();
    assert_eq!(enveloped.recipients().count(), 1);
    // No password recipient was added, so the version is not 3 for one.
    assert_eq!(enveloped.version, 2);
    let by = enveloped.recipient_for(&rid(b"rsa")).unwrap();
    assert_eq!(enveloped.decrypt(&by, &rsa).unwrap(), CONTENT);

    // The same of authenticated-enveloped-data.
    let encryptor = AES_GCMOutputEncryptor::<32>::new(&mut rng).unwrap();
    let mut builder = AuthEnvelopedDataBuilder::new(&mut scratch, encryptor);
    rng.failing = true;
    assert!(builder.add_key_trans_recipient(&rid(b"rsa"), &rsa_wrapper, &mut rng).is_err());
    assert!(builder.add_kem_recipient(&rid(b"kem"), &kem_wrapper, &mut rng).is_err());
    assert!(builder.add_key_agree_recipient(&rid(b"ecdh"), &ec_wrapper, &mut rng).is_err());
    assert!(builder.add_key_agree_recipient(&rid(b"xdh"), &x_wrapper, &mut rng).is_err());
    assert!(builder.add_password_recipient(&pwri, &mut rng).is_err());
    rng.failing = false;
    builder.add_key_trans_recipient(&rid(b"rsa"), &rsa_wrapper, &mut rng).unwrap();
    let message = builder.finish(CONTENT).unwrap();
    let info = ContentInfo::from_ber(&message, &mut []).unwrap();
    let auth = info.auth_enveloped_data().unwrap();
    assert_eq!(auth.recipients().count(), 1);
    let by = auth.recipient_for(&rid(b"rsa")).unwrap();
    assert_eq!(auth.decrypt(&by, &rsa).unwrap(), CONTENT);
}

/// An RNG whose keys are whole and whose every other draw is an octet short.
struct Short(DefaultRNG);

impl RNG for Short {
    fn next_int(&mut self) -> Result<u32, RNGError> {
        self.0.next_int()
    }

    fn next_bytes_out(&mut self, out: &mut [u8]) -> Result<usize, RNGError> {
        Ok(self.0.next_bytes_out(out)? - 1)
    }

    fn fill_keymaterial_out(&mut self, out: &mut dyn KeyMaterialTrait) -> Result<usize, RNGError> {
        self.0.fill_keymaterial_out(out)
    }

    fn security_strength(&self) -> SecurityStrength {
        self.0.security_strength()
    }
}

/// No IV and no nonce is made of fewer octets than it has.
#[test]
fn a_short_draw_makes_no_iv_or_nonce() {
    let mut rng = Short(DefaultRNG::default());
    for mode in [AESMode::CBC, AESMode::CFB] {
        let refused = AESOutputEncryptor::<16>::new(mode, &mut rng);
        assert!(matches!(refused, Err(PKIXError::Cipher(_))));
    }
    let refused = AES_GCMOutputEncryptor::<16>::new(&mut rng);
    assert!(matches!(refused, Err(PKIXError::Cipher(_))));

    let pw = Password::from_bytes(b"a longer pass phrase").unwrap();
    let mut scratch = [0u8; 160];
    let refused = PBES2Encryptor::<SHA256, 16>::new_ccm(
        &pw, &[0x5A; 16], MIN_ITERATIONS, &mut rng, &mut scratch,
    );
    assert!(matches!(refused, Err(PKIXError::Cipher(_))));

    let digest = SHA256::hash(CONTENT);
    let imprint = MessageImprint::new(ID_SHA256, &digest);
    let mut nonce = [0u8; 8];
    let refused = TimeStampReq::new(imprint).with_random_nonce(&mut rng, &mut nonce);
    assert!(matches!(refused, Err(TSPError::RNG(_))));
}
