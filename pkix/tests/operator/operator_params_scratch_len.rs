//! `params_scratch_len` serves every password-based operator that encodes its parameters
//! into a scratch, and their `new_vec_backed` forms make the same operators.
#![cfg(all(feature = "alloc", feature = "pbe"))]

use bouncycastle_digest::scrypt::ScryptParams;
use bouncycastle_digest::sha2::{SHA256, SHA512};
use bouncycastle_pkix::operator::mac::{
    MACCalculator, PBMAC1Calculator, PasswordBasedMACCalculator, params_scratch_len,
};
use bouncycastle_pkix::operator::pbe::{
    PBES2Encryptor, PBES2ScryptEncryptor, PBKDF2_AESKeyWrapper, PBKDF2_PWRI_KEKKeyWrapper,
};
use bouncycastle_pkix::operator::{Password, PasswordEncryptor};
use bouncycastle_pkix::pkcs12::{PKCS12_PBMAC1, PKCS12Password};
use bouncycastle_pkix::x509::{AlgorithmIdentifier, AlgorithmParameters};
use bouncycastle_rng::DefaultRNG;

const ITERATIONS: u32 = 100;
const SALT_LENS: [usize; 11] = [0, 1, 8, 16, 64, 111, 127, 128, 255, 256, 70_000];

fn parameters_len(algorithm: &AlgorithmIdentifier<'_>) -> usize {
    let Some(AlgorithmParameters::Unknown(parameters)) = &algorithm.parameters else {
        panic!("{algorithm:?}")
    };
    parameters.raw().len()
}

/// What the tests cannot reach, which the length must still cover: an iteration count of
/// five octets where these have one, and the headers of the four values around a salt at
/// ten octets each where a salt of 70,000 has them at four.
const UNREACHED: usize = 4 + 4 * 6;

#[test]
fn the_length_is_a_const_and_is_the_salt_and_128() {
    const LEN: usize = params_scratch_len(16);
    let scratch = [0u8; LEN];
    assert_eq!(scratch.len(), 144);
    assert_eq!(params_scratch_len(0), 128);
    assert_eq!(params_scratch_len(usize::MAX), usize::MAX);
}

#[test]
fn the_length_serves_each_operator_with_room_for_what_is_not_reached() {
    let password = Password::new("correct horse battery staple").unwrap();
    let mut rng = DefaultRNG::default();
    let scrypt = ScryptParams::new(7, 4, 3).unwrap();
    let mut work = vec![0u8; scrypt.work_len()];
    for salt_len in SALT_LENS {
        let salt = vec![0x5Au8; salt_len];
        let mut scratch = vec![0u8; params_scratch_len(salt_len)];
        let bound = scratch.len() - UNREACHED;

        let pbm =
            PasswordBasedMACCalculator::<SHA512>::new(&password, &salt, ITERATIONS, &mut scratch)
                .unwrap();
        assert!(parameters_len(&pbm.algorithm_identifier()) <= bound, "{salt_len}");
        let pbmac1 =
            PBMAC1Calculator::<SHA512>::new(&password, &salt, ITERATIONS, &mut scratch).unwrap();
        assert!(parameters_len(&pbmac1.algorithm_identifier()) <= bound, "{salt_len}");
        let pbes2 =
            PBES2Encryptor::<SHA512, 32>::new(&password, &salt, ITERATIONS, &mut rng, &mut scratch)
                .unwrap();
        assert!(parameters_len(&pbes2.algorithm_identifier()) <= bound, "{salt_len}");
        let ccm = PBES2Encryptor::<SHA512, 32>::new_ccm(
            &password, &salt, ITERATIONS, &mut rng, &mut scratch,
        )
        .unwrap();
        assert!(parameters_len(&ccm.algorithm_identifier()) <= bound, "{salt_len}");
        // scrypt's parameters reach less of their length: N in two octets of nine, and r
        // and p in one of five each.
        let scrypt = PBES2ScryptEncryptor::<32>::new_ccm(
            &password, &salt, scrypt, &mut work, &mut rng, &mut scratch,
        )
        .unwrap();
        assert!(parameters_len(&scrypt.algorithm_identifier()) <= bound - 15 + 4, "{salt_len}");
        // The recipient wrappers encode PBKDF2's parameters alone, a part of PBES2's.
        PBKDF2_AESKeyWrapper::<SHA512, 32>::new(&password, &salt, ITERATIONS, &mut scratch)
            .unwrap();
        PBKDF2_PWRI_KEKKeyWrapper::<SHA512, 32>::new(&password, &salt, ITERATIONS, &mut scratch)
            .unwrap();
    }
}

#[test]
fn the_vec_backed_forms_make_the_same_operators() {
    let password = Password::new("correct horse battery staple").unwrap();
    let mut rng = DefaultRNG::default();
    let salt = [0x5Au8; 16];
    let mut fixed = [0u8; params_scratch_len(16)];

    // A `Vec` that is empty is lengthened, and one that is long enough is left its length.
    for start in [0, 1000] {
        let mut grown = vec![0xFFu8; start];
        let a = PasswordBasedMACCalculator::<SHA256>::new(&password, &salt, ITERATIONS, &mut fixed)
            .unwrap()
            .algorithm_identifier();
        let b = PasswordBasedMACCalculator::<SHA256>::new_vec_backed(
            &password, &salt, ITERATIONS, &mut grown,
        )
        .unwrap();
        assert_eq!(parameters_len(&a), parameters_len(&b.algorithm_identifier()));
        let mut mac = [0u8; 64];
        let mut b = b;
        b.do_update(b"message");
        assert_eq!(b.do_final_out(&mut mac).unwrap(), 32);
        assert_eq!(grown.len(), start.max(params_scratch_len(16)));
    }

    let mut grown = Vec::new();
    let mut tags = [[0u8; 64]; 2];
    let mut a = PBMAC1Calculator::<SHA512>::new(&password, &salt, ITERATIONS, &mut fixed).unwrap();
    a.do_update(b"message");
    a.do_final_out(&mut tags[0]).unwrap();
    let mut b =
        PBMAC1Calculator::<SHA512>::new_vec_backed(&password, &salt, ITERATIONS, &mut grown)
            .unwrap();
    b.do_update(b"message");
    b.do_final_out(&mut tags[1]).unwrap();
    assert_eq!(tags[0], tags[1]);
    assert_ne!(tags[0], [0u8; 64]);

    let mut grown = Vec::new();
    let pbes2 = PBES2Encryptor::<SHA256, 16>::new_vec_backed(
        &password, &salt, ITERATIONS, &mut rng, &mut grown,
    )
    .unwrap();
    let by_slice =
        PBES2Encryptor::<SHA256, 16>::new(&password, &salt, ITERATIONS, &mut rng, &mut fixed)
            .unwrap();
    assert_eq!(
        parameters_len(&pbes2.algorithm_identifier()),
        parameters_len(&by_slice.algorithm_identifier())
    );
    assert_eq!(grown.len(), params_scratch_len(16));

    let mut grown = Vec::new();
    PBKDF2_AESKeyWrapper::<SHA256, 16>::new_vec_backed(&password, &salt, ITERATIONS, &mut grown)
        .unwrap();
    assert_eq!(grown.len(), params_scratch_len(16));
    let mut grown = Vec::new();
    PBKDF2_PWRI_KEKKeyWrapper::<SHA256, 16>::new_vec_backed(
        &password, &salt, ITERATIONS, &mut grown,
    )
    .unwrap();
    assert_eq!(grown.len(), params_scratch_len(16));

    let pkcs12 = PKCS12Password::new("correct horse battery staple").unwrap();
    let mut grown = Vec::new();
    PKCS12_PBMAC1::<SHA256>::new_vec_backed(&pkcs12, &salt, 1000, &mut grown).unwrap();
    assert_eq!(grown.len(), params_scratch_len(16));
    assert!(PKCS12_PBMAC1::<SHA256>::new_vec_backed(&pkcs12, &[], 1000, &mut grown).is_err());
}
