//! Known answers for ECDH over the SM2 curve, RFC 8998's key exchange, which the RFC gives no
//! vectors for. Generated, not typed: the private keys are SHAKE256 of a label, and each public
//! key and shared secret was computed by OpenSSL 3.0.13's `EC_POINT_mul` over `NID_sm2`, by
//! affine arithmetic over Python integers written from the curve equation, and by bc-java
//! 1.85.2's `ECDHBasicAgreement` over `sm2p256v1`, the three agreeing. The refused encodings
//! were built by the same script; bc-java refuses each of them too, the hybrid form apart,
//! which it reads.

use bouncycastle_core::agreement_key::AgreementKey;
use bouncycastle_core::errors::KeyDecodingError;
use bouncycastle_core::hex::decode as hex_decode;
use bouncycastle_core::kdf_params::RawSharedSecret;
use bouncycastle_core::key_material::{KeyMaterial0, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{PrivateKey, PublicKey};
use bouncycastle_digest::hkdf::HKDF_SHA256;
use bouncycastle_ec::CurveSM2;
use bouncycastle_ec::eccdh::{ECCDHPrivateKey, ECCDHPublicKey};

/// `d_A`, `Q_A` as `x`, `y`, `d_B`, `Q_B` as `x`, `y`, and `Z`. The last three rows have
/// `d_A = 1`, `d_A = n - 1`, and `d_A = 2` with `d_B = n - 2`.
const AGREEMENTS: [[&str; 7]; 9] = [
    [
        "0e1cca63f5b588e683891f758f268450447387428f04c925bae24ca02886b4f4",
        "26566aa7b717ac3c814b3cbc08417ccf25bc5548b7d071484f605416c6cfa91b",
        "a4b21bbb7c894c263f59ca637f3fe0cb64eaf4e444455e3ef270bbc0a17c5a64",
        "6633d22d39e9687e9b47629dc4ca0dd1d4db3534543a2ea0323c4b59709e0fd3",
        "df70fdf6fb70f88dcae00edceea4cfac4cf5131029ccd0fc7dd2290b29c3f520",
        "b453e3c66b69411b41531ff3e62f72eb263ca623a8bde4327dcbac252c9ee581",
        "b19a5dbf63186291f77649f8e036790c4945ba28dc64424242f3d9275824b577",
    ],
    [
        "1dbe7cbab11cd50231fb6f17cb95aa89b42dfa3d22d8fd6bf7e8915c7d1ff69d",
        "ffc40ca8d4e5416b77111550d166a17f148bfc2a20853c1e2ce50d856fd7f531",
        "6d7a8d8c025453c7d394d71129fa8eb9d7ebf1f59aa657ff79b401b5c1df8614",
        "76b60edc1c9c2a29c0e9ace7aa3ae469d664db8bd915b1d13024cd7ea20c4c77",
        "be4dd8ad137f63c9450073542c784d88b767019fc5319d3345b8732fe7ad8a49",
        "334b325358809eab8c08d0d5295f531ac2c5dc55da17d6f453a93765ad7f840a",
        "ae2ffc8fde5f28bfedcfc2a68c29ff9560f7c85d9abd4dd3229898700fbcccf4",
    ],
    [
        "9989974f96178d47fd0dca3eea2fbe9850a61cf05a0f310031beda3c8e82e84c",
        "16a0f1e1bfab1dd2a8afc26280025cb4f134f240d87c9ac1f8e9e0f99616e97a",
        "4d20c60149dc3049371eac0c4428a39870829d7db9c2b6b10ecf5d8e0cbdaa58",
        "e7d28ed07434223231a8db12b2eabfe6b75274de8be89e3df5a95ee2a7e0b7a7",
        "777ccfb946273e437235a36846df392ad32abb7f269a57ec5bf5a79181079829",
        "9680c3d4a4b247b9dda74495333c269af5f2370bf52fc47efeffae9d81439a5e",
        "7ce7368435033c2dbb109ca0fee52c1a00b82d419e67b7204705888969b9268f",
    ],
    [
        "6c40cc7e3758b662f73c889d0617b5ead381d2a08186f7a7613a0b193b50ffb7",
        "6f61f380a8ef30d2265dd43e087df62e741970d20b1ec9c4d9e8492ad571c46c",
        "0e2fff3cd13a6ce467c41bcf738346e0f5c6a3ab7e6da9c4b1b98b945e4189b9",
        "75b35c54c53cefead7a4e29887484bdc7699b6f82cd6de3e2e5e709ce9c49c0f",
        "7e1bcfe798e75af7f83ea89a688aba4ec14c5792399901dc291c08511945ca79",
        "d0a45490668b16f4421abd9e21a4a307f4dfd4332226e406647599153082c6c1",
        "3c89a3011b28bcf5b9fa4a32c785194233334d688334648a4867d9b7e7e42782",
    ],
    [
        "7f28820779060c5dd52d65414cb6efd9f3472bb19a972553be304ca346b068b1",
        "21ce0e1d6503d4f53037d65eafe96a54a505067976a65cc1dc2386f44f99b223",
        "32856d27382baca2114c4c0520b8704d0a41559cb32a779a572477356a36129d",
        "b927945cfd490aa5933380f24309dfa150b8240e6d152e85c3e5f91cda94c491",
        "23b48578690bcd47b7c242d613acda214de4c83f2007c2fc58c2f4dcf1ef8ca7",
        "860e9f12c771f361f7f1a142b848de1498f126ddd8e51b8306f47c6c8ebd57d3",
        "bec5ebb33edb26027ebb6b452aaa62ec67bb1bb07da2cbaefc230dc583784685",
    ],
    [
        "06e25162a3cf31d6dbe7ada47796b624d3366409b9db7c4a2ab92aeb99ce32d3",
        "1cae04bfc2c361c2b1ca7c0042bc04764f7fbb6f1c1febf8d3c9aa44de03c145",
        "ddd73f445b36f86721be57ea477a299339540ba5dff8250ad7c46ea46fa0ef91",
        "13fa837614f4c2fad75b947b40a39c4ba8c6d6293f434e290b8e4fd8d1b357fc",
        "025035e52729efed337a9c62bfac882a8fe22102a2a9660df6beacc7b0c37b58",
        "8390c98a89b745258fa808c85139a331a655212ebeb76406162a591ad03c5977",
        "95965b7fb9355e5461c84538afa416ea3912444b853edab636e71be8d2783aee",
    ],
    [
        "0000000000000000000000000000000000000000000000000000000000000001",
        "32c4ae2c1f1981195f9904466a39c9948fe30bbff2660be1715a4589334c74c7",
        "bc3736a2f4f6779c59bdcee36b692153d0a9877cc62a474002df32e52139f0a0",
        "9323ebd0b1d03ded6ee67e24a8c290256535513cb59f13f56178ddb5fc7e6ab2",
        "4920f852f7c47a262695f99f238bedc2825a746232724f7ba516e772775c68a9",
        "3ddde1663ab1ceaea4e9b6bdc9276c842d0ac3570e071ce89e0a3f06e3cbff31",
        "4920f852f7c47a262695f99f238bedc2825a746232724f7ba516e772775c68a9",
    ],
    [
        "fffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54122",
        "32c4ae2c1f1981195f9904466a39c9948fe30bbff2660be1715a4589334c74c7",
        "43c8c95c0b098863a642311c9496deac2f56788239d5b8c0fd20cd1adec60f5f",
        "bd9a9afbf685783694b32728f005dd837c95f97053fdd562736a65848281b6dd",
        "8f06620f0589aca7b1d2a96c3f5724f50960a7589d4b52e903670367d8a55e91",
        "bca002df3d33e3f59ca2028f921ad0ee33f4a6d2c32632f7273a35100238dacc",
        "8f06620f0589aca7b1d2a96c3f5724f50960a7589d4b52e903670367d8a55e91",
    ],
    [
        "0000000000000000000000000000000000000000000000000000000000000002",
        "56cefd60d7c87c000d58ef57fa73ba4d9c0dfa08c08a7331495c2e1da3f2bd52",
        "31b7e7e6cc8189f668535ce0f8eaf1bd6de84c182f6c8e716f780d3a970a23c3",
        "fffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54121",
        "56cefd60d7c87c000d58ef57fa73ba4d9c0dfa08c08a7331495c2e1da3f2bd52",
        "ce481818337e760997aca31f07150e429217b3e6d093718f9087f2c568f5dc3c",
        "c239507105c683242a81052ff641ed69009a084ad5cc937db21646cd34a0ced5",
    ],
];

/// Encodings that are not a public key, each with what is wrong with it.
const REFUSED: [(&str, &str); 17] = [
    (
        "y + 1: off the curve",
        "04e4ad341f7217007cf45df21639a46f7948ebaff4292e0cba1023c31a6d1c95a4778f4a8312b76c0e31b972aa239a0be98524badd4a34d3334f4ef078aa6e12dc",
    ),
    (
        "x + 1: off the curve",
        "04e4ad341f7217007cf45df21639a46f7948ebaff4292e0cba1023c31a6d1c95a5778f4a8312b76c0e31b972aa239a0be98524badd4a34d3334f4ef078aa6e12db",
    ),
    (
        "on the curve with b + 1",
        "0400000000000000000000000000000000000000000000000000000000000000013b0a3a94dc537b22cffb49043e11b41ba6a0d83d0f18aff465690f40dd8babe2",
    ),
    (
        "x = p, y arbitrary: coordinate out of range",
        "04fffffffeffffffffffffffffffffffffffffffff00000000ffffffffffffffff778f4a8312b76c0e31b972aa239a0be98524badd4a34d3334f4ef078aa6e12db",
    ),
    (
        "y = p: coordinate out of range",
        "04e4ad341f7217007cf45df21639a46f7948ebaff4292e0cba1023c31a6d1c95a4fffffffeffffffffffffffffffffffffffffffff00000000ffffffffffffffff",
    ),
    (
        "x = p with the y of the valid point (0, sqrt b): non-canonical",
        "04fffffffeffffffffffffffffffffffffffffffff00000000fffffffffffffffffd4511e81736a60f07e88a83d6cf5a167fae6d1a9c9330e76e232e00f5cdc154",
    ),
    (
        "x = 2^256 - 1",
        "04ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff778f4a8312b76c0e31b972aa239a0be98524badd4a34d3334f4ef078aa6e12db",
    ),
    (
        "04 and all zeros",
        "0400000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    ),
    (
        "65 zero octets (the identity's 00, padded)",
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    ),
    ("the identity, 00", "00"),
    (
        "hybrid 07 of a valid point",
        "07e4ad341f7217007cf45df21639a46f7948ebaff4292e0cba1023c31a6d1c95a4778f4a8312b76c0e31b972aa239a0be98524badd4a34d3334f4ef078aa6e12db",
    ),
    (
        "tag 05",
        "05e4ad341f7217007cf45df21639a46f7948ebaff4292e0cba1023c31a6d1c95a4778f4a8312b76c0e31b972aa239a0be98524badd4a34d3334f4ef078aa6e12db",
    ),
    (
        "64 octets, the tag missing",
        "e4ad341f7217007cf45df21639a46f7948ebaff4292e0cba1023c31a6d1c95a4778f4a8312b76c0e31b972aa239a0be98524badd4a34d3334f4ef078aa6e12db",
    ),
    (
        "66 octets",
        "04e4ad341f7217007cf45df21639a46f7948ebaff4292e0cba1023c31a6d1c95a4778f4a8312b76c0e31b972aa239a0be98524badd4a34d3334f4ef078aa6e12db00",
    ),
    ("empty", ""),
    (
        "compressed, x with no point on the curve",
        "02e4ad341f7217007cf45df21639a46f7948ebaff4292e0cba1023c31a6d1c95a5",
    ),
    ("compressed, x = p", "02fffffffeffffffffffffffffffffffffffffffff00000000ffffffffffffffff"),
];

/// A valid point's compressed and uncompressed encodings.
const COMPRESSED: &str = "03e4ad341f7217007cf45df21639a46f7948ebaff4292e0cba1023c31a6d1c95a4";
const UNCOMPRESSED: &str = "04e4ad341f7217007cf45df21639a46f7948ebaff4292e0cba1023c31a6d1c95a4778f4a8312b76c0e31b972aa239a0be98524badd4a34d3334f4ef078aa6e12db";

/// `(0, sqrt b)`, a valid point with a zero coordinate.
const ZERO_X_POINT: &str = "040000000000000000000000000000000000000000000000000000000000000000fd4511e81736a60f07e88a83d6cf5a167fae6d1a9c9330e76e232e00f5cdc154";

fn pk(x: &str, y: &str) -> ECCDHPublicKey<CurveSM2> {
    let encoded = [&[0x04u8][..], &hex_decode(x).unwrap(), &hex_decode(y).unwrap()].concat();
    ECCDHPublicKey::<CurveSM2>::from_bytes(&encoded).unwrap()
}

#[test]
fn the_agreements() {
    for (i, [d_a, x_a, y_a, d_b, x_b, y_b, z]) in AGREEMENTS.iter().enumerate() {
        let sk_a = ECCDHPrivateKey::<CurveSM2>::from_bytes(&hex_decode(d_a).unwrap()).unwrap();
        let sk_b = ECCDHPrivateKey::<CurveSM2>::from_bytes(&hex_decode(d_b).unwrap()).unwrap();
        let (pk_a, pk_b) = (pk(x_a, y_a), pk(x_b, y_b));
        assert_eq!(sk_a.pub_key().unwrap(), pk_a, "Q_A = [d_A]G, vector {i}");
        assert_eq!(sk_b.pub_key().unwrap(), pk_b, "Q_B = [d_B]G, vector {i}");
        assert_eq!(hex_decode(x_a).unwrap(), pk_a.encode()[1..33], "the encoding, vector {i}");

        let z = hex_decode(z).unwrap();
        let from_a = sk_a.agree(&pk_b, RawSharedSecret).unwrap();
        let from_b = sk_b.agree(&pk_a, RawSharedSecret).unwrap();
        assert_eq!(from_a.ref_to_bytes(), z.as_slice(), "Z from A, vector {i}");
        assert_eq!(from_b.ref_to_bytes(), z.as_slice(), "Z from B, vector {i}");
        assert_eq!(from_a.key_type(), KeyType::SharedSecret);
        assert_eq!(from_a.security_strength(), SecurityStrength::_128bit);
        // What TLS 1.3 does with Z: HKDF-Extract credits it as a key.
        let absent = KeyMaterial0::new();
        let prk = HKDF_SHA256::extract(&absent, &from_a).unwrap();
        assert_eq!(prk.key_type(), KeyType::CryptographicRandom);
        assert_eq!(prk.security_strength(), SecurityStrength::_128bit);
    }
}

#[test]
fn what_is_not_a_public_key_is_refused() {
    for (why, encoding) in REFUSED {
        assert!(
            matches!(
                ECCDHPublicKey::<CurveSM2>::from_bytes(&hex_decode(encoding).unwrap()),
                Err(KeyDecodingError(_))
            ),
            "{why}"
        );
    }
}

#[test]
fn a_compressed_encoding_is_the_same_key() {
    let compressed = ECCDHPublicKey::<CurveSM2>::from_bytes(&hex_decode(COMPRESSED).unwrap());
    let uncompressed = hex_decode(UNCOMPRESSED).unwrap();
    let key = ECCDHPublicKey::<CurveSM2>::from_bytes(&uncompressed).unwrap();
    assert_eq!(compressed.unwrap(), key);
    assert_eq!(key.encode().as_slice(), uncompressed.as_slice());
}

/// A coordinate of zero is a field element like any other: the point is a key, and a private
/// key agrees with it.
#[test]
fn a_point_with_a_zero_coordinate_is_a_key() {
    let encoded = hex_decode(ZERO_X_POINT).unwrap();
    let key = ECCDHPublicKey::<CurveSM2>::from_bytes(&encoded).unwrap();
    assert_eq!(key.encode().as_slice(), encoded.as_slice());
    let sk = ECCDHPrivateKey::<CurveSM2>::from_bytes(&hex_decode(AGREEMENTS[0][0]).unwrap());
    assert!(sk.unwrap().agree(&key, RawSharedSecret).is_ok());
}
