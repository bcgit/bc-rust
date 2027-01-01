//! The program of `release_known_answer_tests.rs`, which changes known-answer vectors in its
//! binary. With no argument it powers on; with the name of an algorithm
//! (`SelfTestedAlgorithm::name`) it runs that algorithm's self-test alone, so that a change can
//! be put down to one self-test where two share their vectors. Prints the error and exits 1 if
//! a self-test fails.

use std::process::ExitCode;

use bouncycastle_core::fips::SelfTestedAlgorithm;
use bouncycastle_digest::{concatkdf, hkdf, hmac, pbkdf2, sha1, sha2, sha3, x963kdf};
use bouncycastle_ec::{eccdh, ecdsa, ed448, ed25519};
use bouncycastle_fips::{SelfTestError, power_on_self_tests};
use bouncycastle_modexp::rsa;
use bouncycastle_pqc::{lms, mldsa, mldsa_lowmemory, mlkem, mlkem_lowmemory, slhdsa};
use bouncycastle_symmetric::{aes, ascon, kbkdf, tdes};

/// The self-test of `algorithm`.
fn self_test_of(algorithm: SelfTestedAlgorithm) -> fn() -> Result<(), SelfTestError> {
    match algorithm {
        SelfTestedAlgorithm::SHA1 => sha1::self_test,
        SelfTestedAlgorithm::SHA256 => sha2::sha256_self_test,
        SelfTestedAlgorithm::SHA512 => sha2::sha512_self_test,
        SelfTestedAlgorithm::HMAC => hmac::self_test,
        SelfTestedAlgorithm::SHA3 => sha3::self_test,
        SelfTestedAlgorithm::AES => aes::self_test,
        SelfTestedAlgorithm::TDES => tdes::self_test,
        SelfTestedAlgorithm::AsconHash => ascon::hash_self_test,
        SelfTestedAlgorithm::AsconAEAD => ascon::aead_self_test,
        SelfTestedAlgorithm::HKDF => hkdf::self_test,
        SelfTestedAlgorithm::ConcatKDF => concatkdf::self_test,
        SelfTestedAlgorithm::X963KDF => x963kdf::self_test,
        SelfTestedAlgorithm::PBKDF2 => pbkdf2::self_test,
        SelfTestedAlgorithm::KBKDF => kbkdf::self_test,
        SelfTestedAlgorithm::Hash_DRBG => bouncycastle_rng::hash_drbg_self_test,
        SelfTestedAlgorithm::HMAC_DRBG => bouncycastle_rng::hmac_drbg_self_test,
        SelfTestedAlgorithm::CTR_DRBG => bouncycastle_rng::ctr_drbg_self_test,
        SelfTestedAlgorithm::ECDSA => ecdsa::self_test,
        SelfTestedAlgorithm::Ed25519 => ed25519::self_test,
        SelfTestedAlgorithm::Ed448 => ed448::self_test,
        SelfTestedAlgorithm::ECC_CDH => eccdh::self_test,
        SelfTestedAlgorithm::RSA => rsa::self_test,
        SelfTestedAlgorithm::SLHDSA => slhdsa::self_test,
        SelfTestedAlgorithm::LMS => lms::self_test,
        SelfTestedAlgorithm::MLKEM => mlkem::self_test,
        SelfTestedAlgorithm::MLKEMLowMemory => mlkem_lowmemory::self_test,
        SelfTestedAlgorithm::MLDSA => mldsa::self_test,
        SelfTestedAlgorithm::MLDSALowMemory => mldsa_lowmemory::self_test,
        other => panic!("{} has no known-answer test here", other.name()),
    }
}

fn main() -> ExitCode {
    let result = match std::env::args().nth(1) {
        None => power_on_self_tests(),
        Some(name) => {
            let named = SelfTestedAlgorithm::ALL.into_iter().find(|a| a.name() == name);
            self_test_of(named.unwrap_or_else(|| panic!("no algorithm is named {name}")))()
        }
    };
    if let Err(e) = result {
        eprintln!("{e:?}");
        return ExitCode::FAILURE;
    }
    println!("passed");
    ExitCode::SUCCESS
}
