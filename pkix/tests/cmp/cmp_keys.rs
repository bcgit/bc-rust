//! Keys that cannot sign, each behind a stand-in for the device that holds the private key, for
//! the tests of what CMP encrypts to one.

use std::cell::Cell;

use bouncycastle_core::key_material::KeyMaterialTrait;
use bouncycastle_core::traits::{KeyPairGenerator, RNG};
use bouncycastle_digest::sha2::{SHA256, SHA512};
use bouncycastle_ec::P256;
use bouncycastle_ec::eccdh::{ECCDHPrivateKey, ECCDHPublicKey};
use bouncycastle_ec::x448::{X448, X448PrivateKey, X448PublicKey};
use bouncycastle_ec::x25519::{X25519, X25519PrivateKey, X25519PublicKey};
use bouncycastle_modexp::rsa::{RSA2048, RSAKEMPrivateKey, RSAKEMPublicKey};
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{Config, decode_from_slice};
use bouncycastle_pkix::cmp::lightweight::{EncryptedCertificate, IssuedCertificate};
use bouncycastle_pkix::cmp::{CMPError, PopAnswer, PopChallenges};
use bouncycastle_pkix::cms::{CMSError, EnvelopedDataBuilder, RecipientIdentifier};
use bouncycastle_pkix::crmf::{POPOPrivKey, ProofOfPossession, SubsequentMessage};
use bouncycastle_pkix::operator::OutputEncryptor;
use bouncycastle_pkix::operator::ecdh::ECDHKeyWrapper;
use bouncycastle_pkix::operator::kem::{
    KEM_AESKeyUnwrapper, KEM_AESKeyWrapper, KEMKDF, KEMPrivateKey,
};
use bouncycastle_pkix::operator::key_agree::{
    KeyAgreeKDF, KeyAgreePrivateKey, KeyAgreeRecipientKeyUnwrapper,
};
use bouncycastle_pkix::operator::rsa_oaep::{
    KeyTransportPrivateKey, RSA_OAEPKeyUnwrapper, RSA_OAEPKeyWrapper, RSA_OAEPParameters,
};
use bouncycastle_pkix::operator::xdh::{XDH_HKDF, XDHKeyWrapper};
use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
use bouncycastle_pkix::x509::{AlgorithmIdentifier, SubjectPublicKeyInfo};
use bouncycastle_pqc::mlkem::{MLKEM768PrivateKey, MLKEM768PublicKey};

use super::cmp_common::rng;

/// A private key that the client has no octets of.
pub struct Device<K> {
    inside: K,
    pub asked: Cell<usize>,
    /// Whether the device says that it has done what it was asked, and does nothing.
    pub silent: Cell<bool>,
}

impl<K> Device<K> {
    /// `None` if it does nothing.
    fn ask(&self) -> Option<&K> {
        self.asked.set(self.asked.get() + 1);
        (!self.silent.get()).then_some(&self.inside)
    }
}

impl<K: KeyTransportPrivateKey> KeyTransportPrivateKey for Device<K> {
    fn algorithm(&self) -> AlgorithmIdentifier<'static> {
        self.inside.algorithm()
    }

    fn recover_key_out(
        &self,
        parameters: &RSA_OAEPParameters,
        encrypted: &[u8],
        key: &mut [u8],
    ) -> Result<usize, PKIXError> {
        self.ask().map_or(Ok(32), |inside| inside.recover_key_out(parameters, encrypted, key))
    }
}

impl<K: KeyAgreePrivateKey> KeyAgreePrivateKey for Device<K> {
    fn algorithm(&self) -> AlgorithmIdentifier<'static> {
        self.inside.algorithm()
    }

    fn derive_kek_out(
        &self,
        originator: &[u8],
        kdf: &KeyAgreeKDF<'_>,
        kek: &mut dyn KeyMaterialTrait,
    ) -> Result<(), PKIXError> {
        self.ask().map_or(Ok(()), |inside| inside.derive_kek_out(originator, kdf, kek))
    }
}

impl<K: KEMPrivateKey> KEMPrivateKey for Device<K> {
    fn kem_algorithm(&self) -> AlgorithmIdentifier<'static> {
        self.inside.kem_algorithm()
    }

    fn derive_kek_out(
        &self,
        ct: &[u8],
        kdf: &KEMKDF<'_>,
        kek: &mut dyn KeyMaterialTrait,
    ) -> Result<(), PKIXError> {
        self.ask().map_or(Ok(()), |inside| inside.derive_kek_out(ct, kdf, kek))
    }
}

/// A key pair that cannot sign.
pub trait Subject {
    fn new() -> Self;
    fn spki(&self) -> SubjectPublicKeyInfo<'_>;
    /// How often the device was asked.
    fn asked(&self) -> usize;
    fn silence(&self);
    /// Adds the holder of the key in `spki`, as the other side does it.
    fn add<E: OutputEncryptor>(
        spki: &SubjectPublicKeyInfo<'_>,
        builder: &mut EnvelopedDataBuilder<'_, E>,
        rid: &RecipientIdentifier<'_>,
        rng: &mut dyn RNG,
    ) -> Result<(), CMSError>;
    fn open_certificate<'b>(
        &self,
        certificate: &EncryptedCertificate<'_>,
        requested_key: &SubjectPublicKeyInfo<'_>,
        out: &'b mut [u8],
    ) -> Result<IssuedCertificate<'b>, CMPError>;
    fn open_challenge(&self, challenges: &mut PopChallenges<'_, '_>)
    -> Result<PopAnswer, CMPError>;
    /// The choice of a request's proof of possession.
    fn proof(message: SubsequentMessage) -> ProofOfPossession<'static>;
}

macro_rules! subject {
    ($name:ident, $sk:ty, $pk:ty, $add:ident, |$key:ident| $wrapper:expr, $unwrapper:ident, $pop:ident) => {
        pub struct $name {
            spki: Vec<u8>,
            device: Device<$sk>,
        }

        impl Subject for $name {
            fn new() -> Self {
                let (pk, inside) = <$sk>::generate(&mut rng()).unwrap();
                let spki = pk.to_spki_vec_backed(&mut Vec::new()).unwrap().encode().unwrap();
                let device = Device { inside, asked: Cell::new(0), silent: Cell::new(false) };
                $name { spki, device }
            }

            fn spki(&self) -> SubjectPublicKeyInfo<'_> {
                decode_from_slice(&self.spki, &Config::DER).unwrap()
            }

            fn asked(&self) -> usize {
                self.device.asked.get()
            }

            fn silence(&self) {
                self.device.silent.set(true);
            }

            fn add<E: OutputEncryptor>(
                spki: &SubjectPublicKeyInfo<'_>,
                builder: &mut EnvelopedDataBuilder<'_, E>,
                rid: &RecipientIdentifier<'_>,
                rng: &mut dyn RNG,
            ) -> Result<(), CMSError> {
                let $key = <$pk>::from_spki(spki).unwrap();
                builder.$add(rid, &$wrapper, rng)
            }

            fn open_certificate<'b>(
                &self,
                certificate: &EncryptedCertificate<'_>,
                requested_key: &SubjectPublicKeyInfo<'_>,
                out: &'b mut [u8],
            ) -> Result<IssuedCertificate<'b>, CMPError> {
                certificate.open(requested_key, &$unwrapper::new(&self.device), out)
            }

            fn open_challenge(
                &self,
                challenges: &mut PopChallenges<'_, '_>,
            ) -> Result<PopAnswer, CMPError> {
                challenges.open_next(&$unwrapper::new(&self.device))
            }

            fn proof(message: SubsequentMessage) -> ProofOfPossession<'static> {
                ProofOfPossession::$pop(POPOPrivKey::SubsequentMessage(message))
            }
        }
    };
}

subject!(
    RSAKey,
    RSAKEMPrivateKey<RSA2048>,
    RSAKEMPublicKey<RSA2048>,
    add_key_trans_recipient,
    |key| RSA_OAEPKeyWrapper::<RSA2048, SHA256>::new(&key),
    RSA_OAEPKeyUnwrapper,
    KeyEncipherment
);
subject!(
    ECKey,
    ECCDHPrivateKey<P256>,
    ECCDHPublicKey<P256>,
    add_key_agree_recipient,
    |key| ECDHKeyWrapper::<P256, SHA256, 16>::new(&key),
    KeyAgreeRecipientKeyUnwrapper,
    KeyAgreement
);
subject!(
    X25519Key,
    X25519PrivateKey,
    X25519PublicKey,
    add_key_agree_recipient,
    |key| XDHKeyWrapper::<X25519, XDH_HKDF<SHA256>, 16>::new(&key),
    KeyAgreeRecipientKeyUnwrapper,
    KeyAgreement
);
subject!(
    X448Key,
    X448PrivateKey,
    X448PublicKey,
    add_key_agree_recipient,
    |key| XDHKeyWrapper::<X448, XDH_HKDF<SHA512>, 32>::new(&key),
    KeyAgreeRecipientKeyUnwrapper,
    KeyAgreement
);
subject!(
    MLKEMKey,
    MLKEM768PrivateKey,
    MLKEM768PublicKey,
    add_kem_recipient,
    |key| KEM_AESKeyWrapper::<_, SHA256, 32>::new(&key),
    KEM_AESKeyUnwrapper,
    KeyEncipherment
);
