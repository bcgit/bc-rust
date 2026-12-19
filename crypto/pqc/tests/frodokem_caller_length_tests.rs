//! The lengths a caller can choose: every FrodoKEM entry point that takes a slice of run-time
//! length (`from_bytes` and `from_bytes_out` of each key type), in both forms and every parameter
//! set, given 0 bytes, one byte short, exactly the encoding's length and one byte long. Only the
//! exact length decodes; the others are refused with an error, not a panic, and a refused
//! `from_bytes_out` leaves its destination cleared.

use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::traits::{KeyPairFromSeed, PrivateKey, PublicKey};
use bouncycastle_pqc::frodokem::{
    FrodoKEM976AESParams, FrodoKEM976SHAKEParams, FrodoKEM1344AESParams, FrodoKEM1344SHAKEParams,
    FrodoKEMParams, KeyGenRandomnessLen, PrivateKeyLen, PublicKeyLen, eFrodoKEM976AESParams,
    eFrodoKEM976SHAKEParams, eFrodoKEM1344AESParams, eFrodoKEM1344SHAKEParams,
};
use bouncycastle_pqc::{frodokem, frodokem_lowmemory};

/// `valid` cut or padded to each boundary length, with whether that length is the exact one.
fn boundaries(valid: &[u8]) -> [(Vec<u8>, bool); 4] {
    let len = valid.len();
    let mut long = valid.to_vec();
    long.push(0);
    [(Vec::new(), false), (valid[..len - 1].to_vec(), false), (valid.to_vec(), true), (long, false)]
}

fn check<P, const PK_LEN: usize, const SK_LEN: usize, const KG_LEN: usize>()
where
    P: PublicKeyLen<PK_LEN> + PrivateKeyLen<SK_LEN> + KeyGenRandomnessLen<KG_LEN>,
{
    let name = P::ALG_NAME;
    let bytes: [u8; KG_LEN] = core::array::from_fn(|i| (i as u8).wrapping_mul(37) ^ 0xa5);
    let seed = KeyMaterial::<KG_LEN>::from_bytes_as_type(&bytes, KeyType::Seed).unwrap();
    let (pk, sk) = frodokem::FrodoKEMPrivateKey::<P>::from_seed(&seed).unwrap();
    let (lpk, lsk) = frodokem_lowmemory::FrodoKEMSeedPrivateKey::<P>::from_seed(&seed).unwrap();
    let pk_bytes = pk.encode();
    let sk_bytes = sk.encode();
    let seed_bytes = lsk.encode();

    for (input, exact) in boundaries(&pk_bytes) {
        let len = input.len();
        let std = frodokem::FrodoKEMPublicKey::<P>::from_bytes(&input);
        assert_eq!(std.is_ok(), exact, "{name}: standard public key from_bytes, {len} bytes");
        let low = frodokem_lowmemory::FrodoKEMPublicKey::<P>::from_bytes(&input);
        assert_eq!(low.is_ok(), exact, "{name}: low-memory public key from_bytes, {len} bytes");
        if exact {
            assert!(std.unwrap() == pk && low.unwrap() == lpk, "{name}: public keys round trip");
        }
        // The destinations start as the key, so that a refusal is seen to clear them.
        let (mut std_out, mut low_out) = (pk.clone(), lpk.clone());
        let std = frodokem::FrodoKEMPublicKey::<P>::from_bytes_out(&input, &mut std_out);
        assert_eq!(std.is_ok(), exact, "{name}: standard public key from_bytes_out, {len} bytes");
        let low = frodokem_lowmemory::FrodoKEMPublicKey::<P>::from_bytes_out(&input, &mut low_out);
        assert_eq!(low.is_ok(), exact, "{name}: low-memory public key from_bytes_out, {len} bytes");
        if exact {
            assert!(std_out == pk && low_out == lpk, "{name}: public keys decoded in place");
        } else {
            assert!(
                std_out == frodokem::FrodoKEMPublicKey::<P>::zeroized()
                    && low_out == frodokem_lowmemory::FrodoKEMPublicKey::<P>::zeroized(),
                "{name}: public key from_bytes_out, {len} bytes, not cleared"
            );
        }
    }

    for (input, exact) in boundaries(&sk_bytes) {
        let len = input.len();
        let decoded = frodokem::FrodoKEMPrivateKey::<P>::from_bytes(&input);
        assert_eq!(decoded.is_ok(), exact, "{name}: standard private key from_bytes, {len} bytes");
        // The destination starts as a filled key, so that a refusal is seen to clear it.
        let mut out = sk.clone();
        let result = frodokem::FrodoKEMPrivateKey::<P>::from_bytes_out(&input, &mut out);
        assert_eq!(result.is_ok(), exact, "{name}: standard from_bytes_out, {len} bytes");
        if exact {
            assert!(decoded.unwrap() == sk && out == sk, "{name}: standard private key round trip");
        } else {
            assert!(out.pk().is_err(), "{name}: standard from_bytes_out, {len} bytes, not cleared");
        }
    }

    for (input, exact) in boundaries(&seed_bytes) {
        let len = input.len();
        let decoded = frodokem_lowmemory::FrodoKEMSeedPrivateKey::<P>::from_bytes(&input);
        assert_eq!(decoded.is_ok(), exact, "{name}: seed private key from_bytes, {len} bytes");
        let mut out = lsk.clone();
        let result =
            frodokem_lowmemory::FrodoKEMSeedPrivateKey::<P>::from_bytes_out(&input, &mut out);
        assert_eq!(result.is_ok(), exact, "{name}: low-memory from_bytes_out, {len} bytes");
        if exact {
            assert!(decoded.unwrap() == lsk && out == lsk, "{name}: seed private key round trip");
        } else {
            assert!(
                out.pk().is_err(),
                "{name}: low-memory from_bytes_out, {len} bytes, not cleared"
            );
        }
    }
}

macro_rules! check_for {
    ($p:ty) => {
        check::<
            $p,
            { <$p as FrodoKEMParams>::PK_LEN },
            { <$p as FrodoKEMParams>::SK_LEN },
            { <$p as FrodoKEMParams>::KEYGEN_RND_LEN },
        >()
    };
}

#[test]
fn only_the_exact_length_decodes_and_the_rest_are_refused() {
    check_for!(FrodoKEM976SHAKEParams);
    check_for!(FrodoKEM1344SHAKEParams);
    check_for!(eFrodoKEM976SHAKEParams);
    check_for!(eFrodoKEM1344SHAKEParams);
    check_for!(FrodoKEM976AESParams);
    check_for!(FrodoKEM1344AESParams);
    check_for!(eFrodoKEM976AESParams);
    check_for!(eFrodoKEM1344AESParams);
}
