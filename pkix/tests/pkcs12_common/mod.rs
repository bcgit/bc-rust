//! What the tests of the PKCS #12 store and of its builder share: an entity with a P-256
//! key that issues certificates.

use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::{ECDSAPrivateKey, ECDSAPublicKey};
use bouncycastle_pkix::asn1::Int;
use bouncycastle_pkix::operator::KeySigner;
use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
use bouncycastle_pkix::x509::{CertificateBuilder, NameBuilder, Time, Validity};
use bouncycastle_rng::DefaultRNG;

pub struct Entity {
    pub name: &'static str,
    pub pk: ECDSAPublicKey<P256, SHA256>,
    pub sk: ECDSAPrivateKey<P256, SHA256>,
}

impl Entity {
    /// A new key pair, for the common name `name`.
    pub fn new(name: &'static str) -> Self {
        let (pk, sk) = ECDSAPrivateKey::generate(&mut DefaultRNG::default()).unwrap();
        Entity { name, pk, sk }
    }

    /// The DER of a certificate for `subject`'s key, signed with this one's.
    pub fn issue(&self, subject: &Entity) -> Vec<u8> {
        let mut rng = DefaultRNG::default();
        let (mut a, mut b, mut c) = (Vec::new(), Vec::new(), Vec::new());
        let issuer = NameBuilder::new_vec_backed(&mut a).with_common_name(self.name).finish();
        let name = NameBuilder::new_vec_backed(&mut b).with_common_name(subject.name).finish();
        let year = |year| Time::new(year, 1, 1, 0, 0, 0).unwrap();
        CertificateBuilder::new(
            Int::new(&[1]).unwrap(),
            issuer.unwrap(),
            Validity::new(year(2026), year(2036)),
            name.unwrap(),
            subject.pk.to_spki_vec_backed(&mut c).unwrap(),
        )
        .sign(KeySigner::new(&self.sk, &mut rng).unwrap())
        .unwrap()
    }
}
