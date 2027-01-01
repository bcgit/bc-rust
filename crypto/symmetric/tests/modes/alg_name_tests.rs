//! Each mode reports the [`ModeNames`], [`KWNames`] or [`CBCCSNames`] constant for *its* mode, and the wrappers
//! forward it.
//!
//! The toy gives every mode a different name, so a mode that read another mode's constant -- CFB's
//! for CFB8, say -- or fell back to the permutation's own `ALG_NAME` fails here, independently of
//! any real cipher. Strength is not a mode's to change; it stays the permutation's.

use super::common;

use bouncycastle_core::hazmat::Mode;
use bouncycastle_core::key_material::KeyType;
use bouncycastle_core::traits::Algorithm;
use bouncycastle_symmetric::modes::hazmat::ecb::{ECB, ECBWorker};
use bouncycastle_symmetric::modes::{
    Blocks, CBC, CBC_CS1, CBC_CS2, CBC_CS3, CBCCSNames, CBCCSWorker, CBCWorker, CCM, CCM_Packet,
    CCMPacketDecryptor, CCMPacketEncryptor, CFB, CFB8, CFB8Worker, CFBWorker, CMACWorker, CS1, CS2,
    CS3, CTR, CTRWorker, CTS, GCMWorker, GMACWorker, KWInvNames, KWNames, KWPWorker, KWWorker,
    ModeNames, OFB, OFBWorker,
};
use bouncycastle_symmetric::padding::{
    NoPadding, PKCS7, PaddedBlockCipherDecryptor, PaddedBlockCipherEncryptor,
};
use bouncycastle_symmetric::{Decrypting, Encrypting};
use common::Toy;

fn check<A: Algorithm>(name: &str) {
    assert_eq!(A::ALG_NAME, name);
    assert_eq!(A::MAX_SECURITY_STRENGTH, Toy::MAX_SECURITY_STRENGTH, "{name}");
}

#[test]
fn the_toy_names_every_mode_differently() {
    let names = [
        Toy::ALG_NAME,
        Toy::CBC_ALG_NAME,
        Toy::CBC_CS1_ALG_NAME,
        Toy::CBC_CS2_ALG_NAME,
        Toy::CBC_CS3_ALG_NAME,
        Toy::CCM_ALG_NAME,
        Toy::CFB_ALG_NAME,
        Toy::CFB8_ALG_NAME,
        Toy::CMAC_ALG_NAME,
        Toy::CTR_ALG_NAME,
        Toy::ECB_ALG_NAME,
        Toy::GCM_ALG_NAME,
        Toy::GMAC_ALG_NAME,
        Toy::KW_ALG_NAME,
        Toy::KWP_ALG_NAME,
        Toy::KW_INV_ALG_NAME,
        Toy::KWP_INV_ALG_NAME,
        Toy::OFB_ALG_NAME,
    ];
    for (i, a) in names.iter().enumerate() {
        for b in &names[i + 1..] {
            assert_ne!(a, b, "the checks below could not tell these two apart");
        }
    }
}

#[test]
fn each_mode_reports_its_own_name() {
    check::<CBCWorker<'_, Toy, Encrypting, 16>>(Toy::CBC_ALG_NAME);
    check::<CBCWorker<'_, Toy, Decrypting, 16>>(Toy::CBC_ALG_NAME);
    check::<CBCCSWorker<'_, Toy, Encrypting, CS1>>(Toy::CBC_CS1_ALG_NAME);
    check::<CBCCSWorker<'_, Toy, Decrypting, CS1>>(Toy::CBC_CS1_ALG_NAME);
    check::<CBCCSWorker<'_, Toy, Encrypting, CS2>>(Toy::CBC_CS2_ALG_NAME);
    check::<CBCCSWorker<'_, Toy, Decrypting, CS2>>(Toy::CBC_CS2_ALG_NAME);
    check::<CBCCSWorker<'_, Toy, Encrypting, CS3>>(Toy::CBC_CS3_ALG_NAME);
    check::<CBCCSWorker<'_, Toy, Decrypting, CS3>>(Toy::CBC_CS3_ALG_NAME);
    check::<ECBWorker<'_, Toy, Encrypting, 16>>(Toy::ECB_ALG_NAME);
    check::<ECBWorker<'_, Toy, Decrypting, 16>>(Toy::ECB_ALG_NAME);
    check::<CFBWorker<'_, Toy, Encrypting, 16>>(Toy::CFB_ALG_NAME);
    check::<CFBWorker<'_, Toy, Decrypting, 16>>(Toy::CFB_ALG_NAME);
    check::<CFB8Worker<'_, Toy, Encrypting, 16>>(Toy::CFB8_ALG_NAME);
    check::<CFB8Worker<'_, Toy, Decrypting, 16>>(Toy::CFB8_ALG_NAME);
    check::<GCMWorker<'_, Toy, Encrypting, 16>>(Toy::GCM_ALG_NAME);
    check::<GCMWorker<'_, Toy, Decrypting, 16>>(Toy::GCM_ALG_NAME);
    check::<CCMPacketEncryptor<'_, Toy, 16, 12, 16, 16, 32>>(Toy::CCM_ALG_NAME);
    check::<CCMPacketDecryptor<'_, Toy, 16, 12, 16, 16, 32>>(Toy::CCM_ALG_NAME);
    check::<CMACWorker<'_, Toy, Encrypting, 16>>(Toy::CMAC_ALG_NAME);
    check::<CMACWorker<'_, Toy, Decrypting, 16>>(Toy::CMAC_ALG_NAME);
    check::<GMACWorker<'_, Toy, Encrypting, 16>>(Toy::GMAC_ALG_NAME);
    check::<GMACWorker<'_, Toy, Decrypting, 16>>(Toy::GMAC_ALG_NAME);
    check::<KWWorker<'_, Toy, Encrypting>>(Toy::KW_ALG_NAME);
    check::<KWWorker<'_, Toy, Decrypting>>(Toy::KW_ALG_NAME);
    check::<KWPWorker<'_, Toy, Encrypting>>(Toy::KWP_ALG_NAME);
    check::<KWPWorker<'_, Toy, Decrypting>>(Toy::KWP_ALG_NAME);
}

/// The padding layer and the stream-cipher wrapper add no name of their own.
#[test]
fn the_wrappers_forward_the_inner_name() {
    check::<CTRWorker<'_, Toy, Encrypting, 16, 12>>(Toy::CTR_ALG_NAME);
    check::<CTRWorker<'_, Toy, Decrypting, 16, 12>>(Toy::CTR_ALG_NAME);
    check::<OFBWorker<'_, Toy, Encrypting, 16>>(Toy::OFB_ALG_NAME);
    check::<OFBWorker<'_, Toy, Decrypting, 16>>(Toy::OFB_ALG_NAME);
    check::<PaddedBlockCipherEncryptor<CBCWorker<'_, Toy, Encrypting, 16>, PKCS7, 16, 16>>(
        Toy::CBC_ALG_NAME,
    );
    check::<PaddedBlockCipherDecryptor<CBCWorker<'_, Toy, Decrypting, 16>, PKCS7, 16, 16>>(
        Toy::CBC_ALG_NAME,
    );
    check::<PaddedBlockCipherEncryptor<ECBWorker<'_, Toy, Encrypting, 16>, NoPadding, 0, 16>>(
        Toy::ECB_ALG_NAME,
    );
    check::<PaddedBlockCipherDecryptor<ECBWorker<'_, Toy, Decrypting, 16>, NoPadding, 0, 16>>(
        Toy::ECB_ALG_NAME,
    );
}

/// A mode type asks for a cipher key, whatever the padding or frame parameters.
#[test]
fn each_mode_type_asks_for_a_cipher_key() {
    fn check<M: Mode<Toy>>(name: &str) {
        assert_eq!(M::KEY_TYPE, KeyType::SymmetricCipherKey, "{name}");
    }
    check::<CBC<Blocks>>(Toy::CBC_ALG_NAME);
    check::<CBC_CS1>(Toy::CBC_CS1_ALG_NAME);
    check::<CBC_CS2>(Toy::CBC_CS2_ALG_NAME);
    check::<CBC_CS3>(Toy::CBC_CS3_ALG_NAME);
    check::<CBC<PKCS7>>(Toy::CBC_ALG_NAME);
    check::<CBC<NoPadding>>(Toy::CBC_ALG_NAME);
    check::<ECB<Blocks>>(Toy::ECB_ALG_NAME);
    check::<ECB<PKCS7>>(Toy::ECB_ALG_NAME);
    check::<CFB>(Toy::CFB_ALG_NAME);
    check::<CFB8>(Toy::CFB8_ALG_NAME);
    check::<CTR>(Toy::CTR_ALG_NAME);
    check::<CTR<15>>(Toy::CTR_ALG_NAME);
    check::<OFB>(Toy::OFB_ALG_NAME);
    check::<CCM>(Toy::CCM_ALG_NAME);
    check::<CCM_Packet<12, 16, 16, 32>>(Toy::CCM_ALG_NAME);
}

/// Each ciphertext-stealing mode type carries its variant's name, and `CTS`, which is `CBC_CS3`,
/// CBC-CS3's.
#[test]
fn each_cbc_cs_mode_type_reports_its_variant() {
    assert_eq!(<CBC_CS1 as Mode<Toy>>::ALG_NAME, Toy::CBC_CS1_ALG_NAME);
    assert_eq!(<CBC_CS2 as Mode<Toy>>::ALG_NAME, Toy::CBC_CS2_ALG_NAME);
    assert_eq!(<CBC_CS3 as Mode<Toy>>::ALG_NAME, Toy::CBC_CS3_ALG_NAME);
    assert_eq!(<CTS as Mode<Toy>>::ALG_NAME, Toy::CBC_CS3_ALG_NAME);
}
