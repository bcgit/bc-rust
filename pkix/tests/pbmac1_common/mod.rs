//! What the tests of PBMAC1 in CMP and in CRMF share: a calculator whose derived key is of
//! a length the caller chooses, which `PBMAC1Calculator` does not write, and a salt under
//! which a key one octet longer is the same HMAC key.

use core::num::NonZeroU32;

use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::symmetric_key::{FromAnyKeyMaterial, MACGenerationKey};
use bouncycastle_core::traits::MACGenerator;
use bouncycastle_digest::hmac::HMACKey;
use bouncycastle_digest::pbkdf2::hazmat::derive_key_allow_weak_out;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{Any, Null, OctetString, encode_to_vec};
use bouncycastle_pkix::operator::mac::{
    ID_HMAC_WITH_SHA256, ID_PBKDF2, ID_PBMAC1, MACCalculator, PBKDF2_params,
    PBKDF2AlgorithmIdentifier, PBKDF2Salt, PBMAC1_params,
};
use bouncycastle_pkix::x509::{AlgorithmIdentifier, AlgorithmParameters};

/// The iteration count of everything here.
pub const ITERATIONS: u32 = 1000;

/// PBKDF2 under HMAC with SHA-256 of `password`: `len` octets, of at most 128.
pub fn pbkdf2(password: &[u8], salt: &[u8], len: usize) -> Vec<u8> {
    let octets = KeyMaterial::<64>::from_bytes_as_type(password, KeyType::MACKey).unwrap();
    let iterations = NonZeroU32::new(ITERATIONS).unwrap();
    let mut dk = KeyMaterial::<128>::new();
    derive_key_allow_weak_out::<SHA256>(&octets, salt, iterations, len, &mut dk).unwrap();
    dk.ref_to_bytes().to_vec()
}

/// The first salt, counting up, under which the 33rd octet PBKDF2 derives from `password`
/// is zero: the key of 33 octets is then the HMAC key that the key of 32 is.
pub fn salt_with_a_zero_33rd_octet(password: &[u8]) -> [u8; 16] {
    (0u32..100_000)
        .map(|n| {
            let mut salt = [0x5Au8; 16];
            salt[..4].copy_from_slice(&n.to_be_bytes());
            salt
        })
        .find(|salt| pbkdf2(password, salt, 33)[32] == 0)
        .expect("a salt in 100 000 that makes one octet zero")
}

/// `der` with the `keyLength` of its PBKDF2 parameters, which is `from`, made `to`: the
/// INTEGER before the `prf`, HMAC with SHA-256, which is there once.
pub fn with_key_length(der: &[u8], from: u8, to: u8) -> Vec<u8> {
    let before =
        [0x02, 0x01, from, 0x30, 0x0C, 0x06, 0x08, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x09];
    let found: Vec<usize> = (0..der.len()).filter(|&at| der[at..].starts_with(&before)).collect();
    let [at] = found[..] else { panic!("keyLength found at {found:?}") };
    let mut altered = der.to_vec();
    altered[at + 2] = to;
    altered
}

/// PBMAC1 with PBKDF2 and HMAC, both over SHA-256, and a derived key of `key_len` octets.
pub struct ChosenKeyLength<'s> {
    key: Vec<u8>,
    parameters: &'s [u8],
    data: Vec<u8>,
}

impl<'s> ChosenKeyLength<'s> {
    /// The calculator under `password` and `salt`, its parameters in `parameters`.
    pub fn new(password: &[u8], salt: &[u8], key_len: usize, parameters: &'s mut Vec<u8>) -> Self {
        let hmac = || AlgorithmIdentifier {
            algorithm: ID_HMAC_WITH_SHA256,
            parameters: Some(AlgorithmParameters::Null(Null)),
        };
        *parameters = encode_to_vec(&PBMAC1_params {
            key_derivation_func: PBKDF2AlgorithmIdentifier {
                algorithm: ID_PBKDF2,
                parameters: PBKDF2_params {
                    salt: PBKDF2Salt::Specified(OctetString::new(salt)),
                    iteration_count: ITERATIONS,
                    key_length: Some(key_len as u32),
                    prf: Some(hmac()),
                },
            },
            message_auth_scheme: hmac(),
        })
        .unwrap();
        ChosenKeyLength { key: pbkdf2(password, salt, key_len), parameters, data: Vec::new() }
    }
}

impl<'s> MACCalculator<'s> for ChosenKeyLength<'s> {
    fn algorithm_identifier(&self) -> AlgorithmIdentifier<'s> {
        let parameters = Any::from_der(self.parameters).unwrap();
        AlgorithmIdentifier {
            algorithm: ID_PBMAC1,
            parameters: Some(AlgorithmParameters::Unknown(parameters)),
        }
    }

    fn max_mac_len(&self) -> usize {
        32
    }

    fn do_update(&mut self, data: &[u8]) {
        self.data.extend_from_slice(data);
    }

    fn do_final_out(self, out: &mut [u8]) -> Result<usize, PKIXError> {
        let dk = KeyMaterial::<128>::from_bytes_as_type(&self.key, KeyType::MACKey).unwrap();
        let key = HMACKey::<SHA256>::from_key_material_allow_weak(&dk)?;
        let mut generator = key.create_generator();
        generator.do_update(&self.data);
        let mac: [u8; 32] = generator.do_final();
        out[..32].copy_from_slice(&mac);
        Ok(32)
    }
}
