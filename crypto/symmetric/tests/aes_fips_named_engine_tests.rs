//! With the `fips` feature: an AES key on an engine named in its type is made only where that is
//! the engine the process runs, the one the AES self-test has run (FIPS 140-3 IG 10.3.A has each
//! implementation of an algorithm self-tested before it is used). `Bitsliced` is the one engine
//! every build can name: in a process that runs AES on the CPU's instructions a key on it is
//! refused, at every key length, through `KeyExpansion` and through a mode key, and in a process
//! that runs the portable engine (a CPU without the instructions, a build without `asm`, or
//! `BC_AES_ENGINE=portable`) it is made. One test in its own binary, as the engine and the
//! self-test status are process-global.

#[path = "aes_common/fips_helpers.rs"]
mod fips_helpers;

use bouncycastle_core::errors::SymmetricCipherError;
use bouncycastle_core::fips::SelfTestStatus;
use bouncycastle_core::hazmat::KeyExpansion;
use bouncycastle_core::key_material::KeyType;
use bouncycastle_core::symmetric_key::FromKeyMaterial;
use bouncycastle_symmetric::BlockCipherKey;
use bouncycastle_symmetric::aes::hazmat::AESInternal;
use bouncycastle_symmetric::aes::hazmat::engine::Bitsliced;
use bouncycastle_symmetric::aes::{
    AES128Params, AES192Params, AES256Params, engine_name, self_test_status,
};
use bouncycastle_symmetric::modes::GCM;
use fips_helpers::{assert_every_key_admitted, material};

type Portable128 = AESInternal<AES128Params, Bitsliced<AES128Params>>;
type Portable192 = AESInternal<AES192Params, Bitsliced<AES192Params>>;
type Portable256 = AESInternal<AES256Params, Bitsliced<AES256Params>>;

/// One key on `Bitsliced` by each route: both `KeyExpansion` constructors at each key length,
/// and a GCM key.
fn keys_on_the_named_engine() -> [(&'static str, Result<(), SymmetricCipherError>); 7] {
    let cipher = KeyType::SymmetricCipherKey;
    [
        ("AES-128 new", Portable128::new(&material::<16>(cipher)).map(drop)),
        ("AES-128 new_allow_weak", Portable128::new_allow_weak(&material::<16>(cipher)).map(drop)),
        ("AES-192 new", Portable192::new(&material::<24>(cipher)).map(drop)),
        ("AES-192 new_allow_weak", Portable192::new_allow_weak(&material::<24>(cipher)).map(drop)),
        ("AES-256 new", Portable256::new(&material::<32>(cipher)).map(drop)),
        ("AES-256 new_allow_weak", Portable256::new_allow_weak(&material::<32>(cipher)).map(drop)),
        (
            "AES-128 GCM key",
            BlockCipherKey::<Portable128, GCM>::from_key_material(&material::<16>(cipher))
                .map(drop),
        ),
    ]
}

#[test]
fn a_key_on_a_named_engine_is_made_only_where_the_process_runs_that_engine() {
    let portable = engine_name() == "portable";
    for (name, result) in keys_on_the_named_engine() {
        if portable {
            assert_eq!(result, Ok(()), "{name}");
        } else {
            assert_eq!(result, Err(SymmetricCipherError::EngineNotSelfTested), "{name}");
        }
    }
    // The refusal is of the engine, before the gate: it has not run the self-test, and it is not
    // a failure of the module.
    if !portable {
        assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    }
    assert_eq!(bouncycastle_core::fips::error_state(), None);

    // Keys on the default engine are made as ever, and the named engine is still refused once
    // the self-test has passed.
    assert_every_key_admitted();
    assert_eq!(self_test_status(), SelfTestStatus::Passed);
    for (name, result) in keys_on_the_named_engine() {
        assert_eq!(result.is_ok(), portable, "{name}");
    }
}
